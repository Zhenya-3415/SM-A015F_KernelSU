/* SPDX-License-Identifier: GPL-2.0-only */
/* API, которых нет в 4.9. Подключается через -include только для старых ядер. */
#ifndef __KSU_COMPAT_49_H
#define __KSU_COMPAT_49_H

#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 14, 0)
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/poll.h>
#include <linux/fs.h>
#include <linux/string.h>

typedef unsigned int __poll_t;
#define EPOLLIN POLLIN
#define EPOLLRDNORM POLLRDNORM
#define EPOLLHUP POLLHUP
#define EPOLLERR POLLERR
#define TWA_RESUME true

/*
 * *_nofault: не спят и не уходят в page fault handler.
 * USER_DS выставляется явно, access_ok не даёт подсунуть адрес ядра.
 */
static inline long copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
    long ret = -EFAULT;
    mm_segment_t old_fs = get_fs();

    set_fs(USER_DS);
    if (access_ok(VERIFY_READ, src, size)) {
        pagefault_disable();
        ret = __copy_from_user_inatomic(dst, src, size) ? -EFAULT : 0;
        pagefault_enable();
    }
    set_fs(old_fs);
    return ret;
}

static inline long copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
    long ret = -EFAULT;
    mm_segment_t old_fs = get_fs();

    set_fs(USER_DS);
    if (access_ok(VERIFY_WRITE, dst, size)) {
        pagefault_disable();
        ret = __copy_to_user_inatomic(dst, src, size) ? -EFAULT : 0;
        pagefault_enable();
    }
    set_fs(old_fs);
    return ret;
}

/* Возвращает длину вместе с NUL, как в новых ядрах. */
static inline long strncpy_from_user_nofault(char *dst, const void __user *src, long count)
{
    mm_segment_t old_fs = get_fs();
    long ret;

    if (count <= 0)
        return 0;
    set_fs(USER_DS);
    pagefault_disable();
    ret = strncpy_from_user(dst, src, count);
    pagefault_enable();
    set_fs(old_fs);

    if (ret >= count) {
        ret = count;
        dst[ret - 1] = '\0';
    } else if (ret >= 0) {
        ret++;
    }
    return ret;
}

/*
 * До 4.14 у kernel_read/kernel_write другой порядок аргументов.
 * Приводим вызовы KernelSU к новой семантике (позиция по указателю).
 */
static inline ssize_t ksu_compat_kernel_read(struct file *f, void *buf, size_t count, loff_t *pos)
{
    mm_segment_t old_fs = get_fs();
    ssize_t ret;

    set_fs(get_ds());
    ret = vfs_read(f, (char __user *)buf, count, pos);
    set_fs(old_fs);
    return ret;
}

static inline ssize_t ksu_compat_kernel_write(struct file *f, const void *buf, size_t count, loff_t *pos)
{
    mm_segment_t old_fs = get_fs();
    ssize_t ret;

    set_fs(get_ds());
    ret = vfs_write(f, (const char __user *)buf, count, pos);
    set_fs(old_fs);
    return ret;
}
#define kernel_read(f, b, c, p) ksu_compat_kernel_read(f, b, c, p)
#define kernel_write(f, b, c, p) ksu_compat_kernel_write(f, b, c, p)

#ifndef fallthrough
#define fallthrough do {} while (0)
#endif

static inline void strscpy_pad(char *dst, const char *src, size_t size)
{
    ssize_t len = strscpy(dst, src, size);

    if (len >= 0 && (size_t)len + 1 < size)
        memset(dst + len + 1, 0, size - len - 1);
}

static inline void *kvmalloc_array(size_t n, size_t size, gfp_t flags)
{
    void *p;
    size_t bytes;

    if (size != 0 && n > SIZE_MAX / size)
        return NULL;
    bytes = n * size;
    p = kmalloc(bytes, flags | __GFP_NOWARN);
    if (p || (flags & GFP_KERNEL) != GFP_KERNEL)
        return p;
    return (flags & __GFP_ZERO) ? vzalloc(bytes) : vmalloc(bytes);
}
static inline void *kvcalloc(size_t n, size_t size, gfp_t flags)
{
    return kvmalloc_array(n, size, flags | __GFP_ZERO);
}
#endif
#endif
