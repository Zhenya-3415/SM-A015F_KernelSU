// SPDX-License-Identifier: GPL-2.0-only
/*
 * selinux_hide для ядер <5.1 без struct selinux_policy. Прячет только
 * оракул /sys/fs/selinux/{context,access} от недоверенных uid (>=10000):
 * вместо ответа по текущей (с правилами KernelSU) политике используется
 * снимок политики, снятый при включении функции.
 *
 * Чего здесь НЕТ по сравнению с апстримом, и почему:
 *   - selinux_setprocattr / inode_setxattr: апстрим в 5.10+ подменяет
 *     только значение сравнения (struct selinux_policy указывается явно
 *     в каждом вызове), а в 4.9 эквивалентных проверок с явным параметром
 *     политики нет. Единственный способ получить то же поведение —
 *     подменять глобальную policydb на время произвольного syscall
 *     (exec/setxattr), который не ограничен одним файловым узлом и может
 *     занять заметное время: другие CPU в этот момент получали бы решения
 *     AVC по чужой политике. Это системный риск, а не точечная подмена,
 *     поэтому не реализовано.
 *   - Статусная страница /sys/fs/selinux/status: страница общая на всех
 *     читателей (mmap), а в 4.9 нет той информации о стадии загрузки,
 *     которая в апстриме решает, когда отдавать настоящий, а когда
 *     поддельный счётчик перезагрузок политики. Без неё поддельная
 *     страница с равной вероятностью введёт в заблуждение init или
 *     auditd, которые реально следят за перезагрузками политики.
 */
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "ksu.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/feature.h"
#include "uapi/feature.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)

extern int ksu_selinux_hide_snapshot(void);
extern void ksu_selinux_hide_drop_snapshot(void);
extern int ksu_selinux_hide_run_with_backup(int (*fn)(void *), void *arg);

typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

enum { SEL_CONTEXT = 4, SEL_ACCESS = 5 };

static write_op_fn *ksu_write_op_table;
static write_op_fn ksu_orig_context_write;
static write_op_fn ksu_orig_access_write;
static DEFINE_MUTEX(ksu_hide_state_mutex);
static bool ksu_hide_running;
static bool ksu_hide_keep_backup;

struct ksu_hide_call_ctx {
    write_op_fn orig;
    struct file *file;
    char *buf;
    size_t size;
    ssize_t ret;
};

static int ksu_hide_call_thunk(void *arg)
{
    struct ksu_hide_call_ctx *c = arg;

    c->ret = c->orig(c->file, c->buf, c->size);
    return 0;
}

static ssize_t ksu_hide_write_wrap(struct file *file, char *buf, size_t size, write_op_fn orig)
{
    struct ksu_hide_call_ctx ctx = { orig, file, buf, size, 0 };

    if (likely(current_uid().val < 10000))
        return orig(file, buf, size);

    if (ksu_selinux_hide_run_with_backup(ksu_hide_call_thunk, &ctx))
        return orig(file, buf, size); /* нет снимка: ведём себя как обычно */
    return ctx.ret;
}

static ssize_t ksu_hide_write_context(struct file *file, char *buf, size_t size)
{
    return ksu_hide_write_wrap(file, buf, size, ksu_orig_context_write);
}

static ssize_t ksu_hide_write_access(struct file *file, char *buf, size_t size)
{
    return ksu_hide_write_wrap(file, buf, size, ksu_orig_access_write);
}

static int ksu_selinux_hide_enable(void)
{
    int ret;

    if (ksu_hide_running)
        return 0;

    if (!ksu_write_op_table) {
        ksu_write_op_table = (write_op_fn *)kallsyms_lookup_name("write_op");
        if (!ksu_write_op_table) {
            pr_err("selinux_hide: write_op not found\n");
            return -ENOENT;
        }
    }

    ret = ksu_selinux_hide_snapshot();
    if (ret) {
        pr_err("selinux_hide: snapshot failed: %d\n", ret);
        return ret;
    }

    ksu_orig_context_write = ksu_write_op_table[SEL_CONTEXT];
    ksu_orig_access_write = ksu_write_op_table[SEL_ACCESS];
    /* write_op — обычный .data, не __ro_after_init: пишем напрямую */
    WRITE_ONCE(ksu_write_op_table[SEL_CONTEXT], ksu_hide_write_context);
    WRITE_ONCE(ksu_write_op_table[SEL_ACCESS], ksu_hide_write_access);
    ksu_hide_running = true;
    return 0;
}

static void ksu_selinux_hide_disable(void)
{
    if (!ksu_hide_running)
        return;
    WRITE_ONCE(ksu_write_op_table[SEL_CONTEXT], ksu_orig_context_write);
    WRITE_ONCE(ksu_write_op_table[SEL_ACCESS], ksu_orig_access_write);
    ksu_hide_running = false;
    if (!ksu_hide_keep_backup)
        ksu_selinux_hide_drop_snapshot();
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = ksu_hide_running ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    int ret;

    mutex_lock(&ksu_hide_state_mutex);
    ksu_hide_keep_backup = !!value;
    ret = value ? ksu_selinux_hide_enable() : (ksu_selinux_hide_disable(), 0);
    mutex_unlock(&ksu_hide_state_mutex);
    return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init(void)
{
    if (ksu_register_feature_handler(&selinux_hide_handler))
        pr_err("selinux_hide: failed to register feature handler\n");
}

void __exit ksu_selinux_hide_exit(void)
{
    mutex_lock(&ksu_hide_state_mutex);
    ksu_selinux_hide_disable();
    ksu_selinux_hide_drop_snapshot();
    mutex_unlock(&ksu_hide_state_mutex);
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
    mutex_lock(&ksu_hide_state_mutex);
    if (!ksu_hide_keep_backup && !ksu_hide_running)
        ksu_selinux_hide_drop_snapshot();
    mutex_unlock(&ksu_hide_state_mutex);
}

void ksu_selinux_hide_handle_second_stage(void)
{
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
}
#endif
