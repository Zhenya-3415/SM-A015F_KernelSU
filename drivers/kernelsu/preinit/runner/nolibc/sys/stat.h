/* SPDX-License-Identifier: LGPL-2.1 OR MIT */
/*
 * stat definition for NOLIBC
 * Copyright (C) 2017-2021 Willy Tarreau <w@1wt.eu>
 */

/* make sure to include all global symbols */
#include "../nolibc.h"

#ifndef _NOLIBC_SYS_STAT_H
#define _NOLIBC_SYS_STAT_H

#include "../arch.h"
#include "../types.h"
#include "../sys.h"

/*
 * int statx(int fd, const char *path, int flags, unsigned int mask, struct statx *buf);
 * int stat(const char *path, struct stat *buf);
 * int fstatat(int fd, const char *path, struct stat *buf, int flag);
 * int fstat(int fildes, struct stat *buf);
 * int lstat(const char *path, struct stat *buf);
 */

static __attribute__((unused))
int sys_statx(int fd, const char *path, int flags, unsigned int mask, struct statx *buf)
{
#ifdef __NR_statx
	return my_syscall5(__NR_statx, fd, path, flags, mask, buf);
#else
	return __nolibc_enosys(__func__, fd, path, flags, mask, buf);
#endif
}

static __attribute__((unused))
int statx(int fd, const char *path, int flags, unsigned int mask, struct statx *buf)
{
	return __sysret(sys_statx(fd, path, flags, mask, buf));
}


/* statx появился в 4.11, поэтому newfstatat (раскладка asm-generic, arm64) */
struct nolibc_k64_stat {
	unsigned long dev, ino;
	unsigned int mode, nlink, uid, gid;
	unsigned long rdev, pad1;
	long size;
	int blksize, pad2;
	long blocks;
	long atime;
	unsigned long atime_nsec;
	long mtime;
	unsigned long mtime_nsec;
	long ctime;
	unsigned long ctime_nsec;
	unsigned int unused4, unused5;
};

static __attribute__((unused))
int fstatat(int fd, const char *path, struct stat *buf, int flag)
{
	struct nolibc_k64_stat k;
	long ret;

	ret = __sysret(my_syscall4(__NR_newfstatat, fd, path, &k, flag));
	if (ret == -1)
		return ret;

	buf->st_dev          = k.dev;
	buf->st_ino          = k.ino;
	buf->st_mode         = k.mode;
	buf->st_nlink        = k.nlink;
	buf->st_uid          = k.uid;
	buf->st_gid          = k.gid;
	buf->st_rdev         = k.rdev;
	buf->st_size         = k.size;
	buf->st_blksize      = k.blksize;
	buf->st_blocks       = k.blocks;
	buf->st_atim.tv_sec  = k.atime;
	buf->st_atim.tv_nsec = k.atime_nsec;
	buf->st_mtim.tv_sec  = k.mtime;
	buf->st_mtim.tv_nsec = k.mtime_nsec;
	buf->st_ctim.tv_sec  = k.ctime;
	buf->st_ctim.tv_nsec = k.ctime_nsec;

	return 0;
}

static __attribute__((unused))
int stat(const char *path, struct stat *buf)
{
	return fstatat(AT_FDCWD, path, buf, 0);
}

static __attribute__((unused))
int fstat(int fildes, struct stat *buf)
{
	return fstatat(fildes, "", buf, AT_EMPTY_PATH);
}

static __attribute__((unused))
int lstat(const char *path, struct stat *buf)
{
	return fstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW);
}

#endif /* _NOLIBC_SYS_STAT_H */
