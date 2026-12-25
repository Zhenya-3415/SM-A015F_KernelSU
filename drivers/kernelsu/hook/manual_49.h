/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __KSU_H_MANUAL_49
#define __KSU_H_MANUAL_49
#include <linux/types.h>

struct file;
struct filename;
struct kstat;
struct user_arg_ptr;

struct file *ksu_manual_execve(int fd, struct filename *filename, struct user_arg_ptr *argv, int flags,
                               const char __user *const __user *argv_user, void **log);
void ksu_manual_execve_done(void *log, int retval);
void ksu_manual_su_path(const char __user **filename_user);
void ksu_manual_vfs_read(struct file *file);
void ksu_manual_vfs_fstat(struct file *file, struct kstat *stat);
void ksu_manual_input(unsigned int *type, unsigned int *code, int *value);
void ksu_manual_setresuid(uid_t old_uid);
void ksu_manual_reboot(int magic1, int magic2, void __user *arg);
bool ksu_manual_seccomp_allow(int nr);
#endif
