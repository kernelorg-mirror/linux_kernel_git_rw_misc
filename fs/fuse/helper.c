// SPDX-License-Identifier: GPL-2.0-only
/*
 * Helper functions used by userspace backed devices like CUSE and MUSE
 *
 * Copyright (C) 2008-2009  SUSE Linux Products GmbH
 * Copyright (C) 2008-2009  Tejun Heo <tj@kernel.org>
 *
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/export.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "dev.h"
#include "fuse_i.h"
#include "fuse_dev_i.h"

/*
 * A connection which does not belong to a filesystem but to a device which
 * is implemented by a userspace server. The device driver sees only an
 * opaque struct fuse_conn, see <net/fuse.h>.
 */
struct fuse_dev_conn {
	struct fuse_conn fc;
	struct fuse_mount fm;	/* Dummy mount referencing fc */
	void (*release)(void *priv);
	void *priv;
};

static struct fuse_dev_conn *to_dev_conn(struct fuse_conn *fc)
{
	return container_of(fc, struct fuse_dev_conn, fc);
}

static void fuse_dev_conn_release(struct fuse_conn *fc)
{
	struct fuse_dev_conn *dc = to_dev_conn(fc);

	if (dc->release)
		dc->release(dc->priv);
	kfree(dc);
}

/**
 * fuse_conn_new_dev - create a connection for a userspace backed device
 * @user_ns: user namespace of the connection
 * @release: called when the last reference to the connection is dropped,
 *	     can be NULL
 * @priv: private data of the caller, see fuse_conn_priv()
 *
 * The caller owns the returned reference and drops it with fuse_conn_put().
 * @release is called from an RCU callback. A module which passes one has to
 * call rcu_barrier() before it goes away.
 *
 * RETURNS:
 * The new connection or NULL if out of memory.
 */
struct fuse_conn *fuse_conn_new_dev(struct user_namespace *user_ns,
				    void (*release)(void *priv), void *priv)
{
	struct fuse_chan *fch __free(fuse_chan_free) = fuse_dev_chan_new();
	struct fuse_dev_conn *dc;

	if (!fch)
		return NULL;

	dc = kzalloc_obj(*dc);
	if (!dc)
		return NULL;

	fuse_conn_init(&dc->fc, &dc->fm, user_ns, no_free_ptr(fch));
	dc->fc.release = fuse_dev_conn_release;
	dc->release = release;
	dc->priv = priv;

	return &dc->fc;
}
EXPORT_SYMBOL_GPL(fuse_conn_new_dev);

/**
 * fuse_conn_priv - private data of a connection
 * @fc: connection created by fuse_conn_new_dev()
 *
 * RETURNS:
 * The @priv pointer passed to fuse_conn_new_dev().
 */
void *fuse_conn_priv(struct fuse_conn *fc)
{
	return to_dev_conn(fc)->priv;
}
EXPORT_SYMBOL_GPL(fuse_conn_priv);

/*
 * For CUSE, which opens files on the dummy mount of its connection. Not part
 * of the interface for users outside of fs/fuse/.
 */
struct fuse_mount *fuse_conn_dev_mount(struct fuse_conn *fc)
{
	return &to_dev_conn(fc)->fm;
}
EXPORT_SYMBOL_GPL(fuse_conn_dev_mount);

/**
 * fuse_conn_install_dev - attach a connection to its control device
 * @fc: connection created by fuse_conn_new_dev()
 *
 * To be called from the open method of the control device. On success the
 * connection accepts requests. Store the result in file->private_data,
 * fuse_dev_operations and fuse_dev_release() take it from there. If open
 * fails later, drop it with fuse_dev_put().
 *
 * RETURNS:
 * The FUSE device or NULL if out of memory.
 */
struct fuse_dev *fuse_conn_install_dev(struct fuse_conn *fc)
{
	struct fuse_dev *fud;

	fud = fuse_dev_alloc_install(fc->chan);
	if (!fud)
		return NULL;

	/* Pairs with smp_load_acquire() readers of fch->initialized */
	smp_store_release(&fc->chan->initialized, 1);

	return fud;
}
EXPORT_SYMBOL_GPL(fuse_conn_install_dev);

/**
 * fuse_conn_from_file - connection of an open control device
 * @file: file with the result of fuse_conn_install_dev() as private data
 *
 * RETURNS:
 * The connection, valid until fuse_dev_release() got called for @file.
 */
struct fuse_conn *fuse_conn_from_file(struct file *file)
{
	return fuse_dev_chan_get(fuse_file_to_fud(file))->conn;
}
EXPORT_SYMBOL_GPL(fuse_conn_from_file);

/**
 * fuse_conn_send - send a request and wait for the reply
 * @fc: connection created by fuse_conn_new_dev()
 * @args: the request
 *
 * RETURNS:
 * A negative error code if the request failed. Otherwise 0, or the size of
 * the last output argument if @args->out_argvar is set.
 */
ssize_t fuse_conn_send(struct fuse_conn *fc, struct fuse_args *args)
{
	return fuse_simple_request(&to_dev_conn(fc)->fm, args);
}
EXPORT_SYMBOL_GPL(fuse_conn_send);

/**
 * fuse_conn_send_bg - send a request without waiting for the reply
 * @fc: connection created by fuse_conn_new_dev()
 * @args: the request, @args->end is called when it is done
 * @gfp_flags: allocation flags
 *
 * RETURNS:
 * 0 if the request got queued, -errno otherwise.
 */
int fuse_conn_send_bg(struct fuse_conn *fc, struct fuse_args *args,
		      gfp_t gfp_flags)
{
	return fuse_simple_background(&to_dev_conn(fc)->fm, args, gfp_flags);
}
EXPORT_SYMBOL_GPL(fuse_conn_send_bg);

/**
 * fuse_conn_abort - abort all requests and refuse new ones
 * @fc: connection created by fuse_conn_new_dev()
 */
void fuse_conn_abort(struct fuse_conn *fc)
{
	fuse_chan_abort(fc->chan, false);
}
EXPORT_SYMBOL_GPL(fuse_conn_abort);

/**
 * fuse_kv_parse_one - parse one key=value pair
 * @pp: i/o parameter for the current position
 * @end: points to one past the end of the packed string
 * @keyp: out parameter for key
 * @valp: out parameter for value
 *
 * *@pp points to packed strings - "key0=val0\0key1=val1\0" which ends
 * at @end - 1.  This function parses one pair and set *@keyp to the
 * start of the key and *@valp to the start of the value.  Note that
 * the original string is modified such that the key string is
 * terminated with '\0'.  *@pp is updated to point to the next string.
 *
 * RETURNS:
 * 1 on successful parse, 0 on EOF, -errno on failure.
 */
int fuse_kv_parse_one(char **pp, char *end, char **keyp, char **valp)
{
	char *p = *pp;
	char *key, *val;

	while (p < end && *p == '\0')
		p++;
	if (p == end)
		return 0;

	if (end[-1] != '\0') {
		pr_err("info not properly terminated\n");
		return -EINVAL;
	}

	key = val = p;
	p += strlen(p);

	if (valp) {
		strsep(&val, "=");
		if (!val)
			val = key + strlen(key);
		key = strstrip(key);
		val = strstrip(val);
	} else
		key = strstrip(key);

	if (!strlen(key)) {
		pr_err("zero length info key specified\n");
		return -EINVAL;
	}

	*pp = p;
	*keyp = key;
	if (valp)
		*valp = val;

	return 1;
}
EXPORT_SYMBOL_GPL(fuse_kv_parse_one);
