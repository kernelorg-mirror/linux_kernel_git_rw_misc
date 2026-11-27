/* SPDX-License-Identifier: GPL-2.0 */
/*
 * FUSE transport interface for users outside of fs/fuse/.
 *
 * This is the bare minimum a driver needs to implement a device which is
 * backed by a userspace server, like MUSE does for MTD. Such a driver owns a
 * control device (a clone of fuse_dev_operations). Every open of it creates
 * a FUSE connection the driver uses to send requests to the server which
 * opened the control device.
 */

#ifndef _NET_FUSE_H
#define _NET_FUSE_H

#include <linux/types.h>

struct file;
struct file_operations;
struct fuse_conn;
struct fuse_dev;
struct inode;
struct user_namespace;

/** One input argument of a request */
struct fuse_in_arg {
	unsigned size;
	const void *value;
};

/** One output argument of a request */
struct fuse_arg {
	unsigned size;
	void *value;
};

struct fuse_args {
	u64 nodeid;
	u32 opcode;
	u32 uid;
	u32 gid;
	u32 pid;
	u8 in_numargs;
	u8 out_numargs;
	u8 ext_idx;
	bool force:1;
	bool noreply:1;
	bool nocreds:1;
	bool in_pages:1;
	bool out_pages:1;
	bool user_pages:1;
	bool out_argvar:1;
	bool page_zeroing:1;
	bool may_block:1;
	bool is_ext:1;
	bool is_pinned:1;
	bool invalidate_vmap:1;
	bool abort_on_kill:1;
	/* server requested io-uring zero-copy for this op */
	bool zero_copy:1;
	struct fuse_in_arg in_args[4];
	struct fuse_arg out_args[3];
	void (*end)(struct fuse_args *args, int error);
	/* Used for kvec iter backed by vmalloc address */
	void *vmap_base;
};

#define FUSE_ARGS(args) struct fuse_args args = {}

/** Device operations */
extern const struct file_operations fuse_dev_operations;

int fuse_dev_release(struct inode *inode, struct file *file);
void fuse_dev_put(struct fuse_dev *fud);

/**
 * Acquire reference to fuse_conn
 */
struct fuse_conn *fuse_conn_get(struct fuse_conn *fc);

/**
 * Release reference to fuse_conn
 */
void fuse_conn_put(struct fuse_conn *fc);

/* Connections of userspace backed devices, see fs/fuse/helper.c */
struct fuse_conn *fuse_conn_new_dev(struct user_namespace *user_ns,
				    void (*release)(void *priv), void *priv);
void *fuse_conn_priv(struct fuse_conn *fc);
struct fuse_dev *fuse_conn_install_dev(struct fuse_conn *fc);
struct fuse_conn *fuse_conn_from_file(struct file *file);
ssize_t fuse_conn_send(struct fuse_conn *fc, struct fuse_args *args);
int fuse_conn_send_bg(struct fuse_conn *fc, struct fuse_args *args,
		      gfp_t gfp_flags);
void fuse_conn_abort(struct fuse_conn *fc);

int fuse_kv_parse_one(char **pp, char *end, char **keyp, char **valp);

#endif /* _NET_FUSE_H */
