// SPDX-License-Identifier: GPL-2.0-only
/*
 * selinux_hide для ядер <5.1 без struct selinux_policy.
 *
 * Что скрыто и как (зачем — см. комментарий у ksu_hide_backup_pdb в
 * security/selinux/ss/services.c):
 *   - /sys/fs/selinux/{context,access}: ответы для недоверенных uid (>=10000)
 *     считаются по независимому, неизменяемому снимку политики, снятому в
 *     момент включения функции. Эти вычисления никогда не трогают живые
 *     policydb/sidtab, поэтому не влияют на решения SELinux для остальной
 *     системы ни на миг.
 *   - /sys/fs/selinux/status: для недоверенных uid подменяется file_operations
 *     ТОЛЬКО на одном уже существующем inode (у него нет __ro_after_init,
 *     это обычное поле struct inode), и только .open — при открытии такому
 *     процессу подставляется отдельная, замороженная на момент включения
 *     страница. Доверенные читатели (root, система) получают тот же код и
 *     ту же общую страницу, что и без этой функции: их путь не меняется.
 *
 * Что НЕ реализовано и почему:
 *   - selinux_setprocattr / inode_setxattr. В апстриме (5.10+) это безопасно,
 *     потому что там вся проверка идёт через явно переданный параметр
 *     struct selinux_policy. В 4.9 эквивалента нет: единственные способы -
 *     подменять глобальную policydb на время этих вызовов (мы уже отказались
 *     от подмены глобального состояния выше по разговору) или целиком
 *     переписать эти два хука (несколько сотен строк, включая may_create_key,
 *     security_bounded_transition, домены zygote). Ошибка в таком переписанном
 *     хуке ломает не только детектор, а вообще смену контекста для ЛЮБОГО
 *     процесса в системе, включая zygote при старте приложений. Такой риск
 *     того не стоит ради одного частного пути обнаружения.
 */
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "ksu.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/feature.h"
#include "selinux/selinux.h"
#include "uapi/feature.h"
#include "avc.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)

extern int ksu_selinux_hide_snapshot(void);
extern void ksu_selinux_hide_drop_snapshot(void);
extern int ksu_selinux_hide_context_to_sid(const char *scontext, u32 scontext_len, u32 *sid);
extern int ksu_selinux_hide_sid_to_context(u32 sid, char **scontext, u32 *scontext_len);
extern int ksu_selinux_hide_compute_av(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);
extern struct page *selinux_kernel_status_page(void);

typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

enum { SEL_CONTEXT = 4, SEL_ACCESS = 5 };

static write_op_fn *ksu_write_op_table;
static write_op_fn ksu_orig_context_write;
static write_op_fn ksu_orig_access_write;
static DEFINE_MUTEX(ksu_hide_state_mutex);
static bool ksu_hide_running;
static bool ksu_hide_keep_backup;

/* /sys/fs/selinux/status: отдельная страница для недоверенных процессов */
static struct dentry *ksu_status_dentry;
static const struct file_operations *ksu_status_orig_fops;
static struct file_operations ksu_status_fake_fops;
static struct page *ksu_status_fake_page;

static bool ksu_is_untrusted(void)
{
    return current_uid().val >= 10000;
}

/* --- /sys/fs/selinux/context, /sys/fs/selinux/access --- */

static ssize_t ksu_hide_context_write(struct file *file, char *buf, size_t size)
{
    char *scon = NULL;
    u32 sid, len;
    ssize_t ret;

    if (likely(!ksu_is_untrusted()))
        return ksu_orig_context_write(file, buf, size);

    if (!size || size >= PAGE_SIZE)
        return -ENOMEM;
    if (buf[size - 1] == '\n')
        size--;
    if (ksu_selinux_hide_context_to_sid(buf, size, &sid))
        return ksu_orig_context_write(file, buf, size); /* нет снимка: как обычно */
    if (ksu_selinux_hide_sid_to_context(sid, &scon, &len))
        return -EINVAL;
    ret = simple_transaction_get(file, buf, size) ? -EINVAL : 0;
    if (!ret) {
        memcpy(file->private_data, scon, len);
        simple_transaction_set(file, len);
        ret = size;
    }
    kfree(scon);
    return ret;
}

static ssize_t ksu_hide_access_write(struct file *file, char *buf, size_t size)
{
    char *scon;
    u32 ssid, tsid;
    u16 tclass;
    struct av_decision avd;
    ssize_t length;
    char *cp;

    if (likely(!ksu_is_untrusted()))
        return ksu_orig_access_write(file, buf, size);

    length = -ENOMEM;
    scon = kzalloc(size + 1, GFP_KERNEL);
    if (!scon)
        return length;
    memcpy(scon, buf, size);

    length = -EINVAL;
    cp = strchr(scon, ' ');
    if (!cp)
        goto out;
    *cp++ = 0;
    if (ksu_selinux_hide_context_to_sid(scon, strlen(scon), &ssid))
        goto fallback;
    {
        char *tcon = cp;

        cp = strchr(tcon, ' ');
        if (!cp)
            goto out;
        *cp++ = 0;
        if (ksu_selinux_hide_context_to_sid(tcon, strlen(tcon), &tsid))
            goto fallback;
    }
    if (sscanf(cp, "%hu", &tclass) != 1)
        goto out;
    if (ksu_selinux_hide_compute_av(ssid, tsid, tclass, &avd))
        goto fallback;

    length = simple_transaction_get(file, buf, size) ? -EINVAL : 0;
    if (!length) {
        length = scnprintf((char *)file->private_data, SIMPLE_TRANSACTION_LIMIT,
                            "%x %x %x %x %u %x", avd.allowed, 0xffffffff, avd.auditallow, avd.auditdeny,
                            avd.seqno, avd.flags);
        simple_transaction_set(file, length);
        length = size;
    }
out:
    kfree(scon);
    return length;
fallback:
    kfree(scon);
    return ksu_orig_access_write(file, buf, size);
}

static int ksu_selinux_hide_find_write_op(void)
{
    if (ksu_write_op_table)
        return 0;
    ksu_write_op_table = (write_op_fn *)kallsyms_lookup_name("write_op");
    if (!ksu_write_op_table) {
        pr_err("selinux_hide: write_op not found\n");
        return -ENOENT;
    }
    return 0;
}

/* --- /sys/fs/selinux/status: страница только для этого одного inode --- */

static int ksu_status_fake_open(struct inode *inode, struct file *filp)
{
    if (ksu_is_untrusted() && ksu_status_fake_page) {
        filp->private_data = ksu_status_fake_page;
        return 0;
    }
    return ksu_status_orig_fops->open(inode, filp);
}

static int ksu_selinux_hide_setup_status(void)
{
    struct path path;
    struct page *real;
    int ret;

    ret = kern_path("/sys/fs/selinux/status", LOOKUP_FOLLOW, &path);
    if (ret)
        return ret; /* узел ещё не смонтирован: не критично, попробуем позже */

    if (!ksu_status_fake_page) {
        ksu_status_fake_page = alloc_page(GFP_KERNEL);
        if (!ksu_status_fake_page) {
            path_put(&path);
            return -ENOMEM;
        }
        real = selinux_kernel_status_page();
        if (real)
            memcpy(page_address(ksu_status_fake_page), page_address(real), PAGE_SIZE);
    }

    ksu_status_dentry = path.dentry;
    ksu_status_orig_fops = path.dentry->d_inode->i_fop;
    ksu_status_fake_fops = *ksu_status_orig_fops;
    ksu_status_fake_fops.open = ksu_status_fake_open;
    /* i_fop — обычное поле struct inode, не защищённая память */
    path.dentry->d_inode->i_fop = &ksu_status_fake_fops;
    dget(path.dentry);
    path_put(&path);
    return 0;
}

static void ksu_selinux_hide_teardown_status(void)
{
    if (ksu_status_dentry) {
        ksu_status_dentry->d_inode->i_fop = ksu_status_orig_fops;
        dput(ksu_status_dentry);
        ksu_status_dentry = NULL;
    }
    if (ksu_status_fake_page) {
        __free_page(ksu_status_fake_page);
        ksu_status_fake_page = NULL;
    }
}

static int ksu_selinux_hide_enable(void)
{
    int ret;

    if (ksu_hide_running)
        return 0;

    ret = ksu_selinux_hide_find_write_op();
    if (ret)
        return ret;

    ret = ksu_selinux_hide_snapshot();
    if (ret) {
        pr_err("selinux_hide: snapshot failed: %d\n", ret);
        return ret;
    }

    ksu_orig_context_write = ksu_write_op_table[SEL_CONTEXT];
    ksu_orig_access_write = ksu_write_op_table[SEL_ACCESS];
    /* write_op — обычный .data, не __ro_after_init: пишем напрямую */
    WRITE_ONCE(ksu_write_op_table[SEL_CONTEXT], ksu_hide_context_write);
    WRITE_ONCE(ksu_write_op_table[SEL_ACCESS], ksu_hide_access_write);

    ret = ksu_selinux_hide_setup_status();
    if (ret)
        pr_warn("selinux_hide: status page not hooked yet: %d\n", ret);

    ksu_hide_running = true;
    return 0;
}

static void ksu_selinux_hide_disable(void)
{
    if (!ksu_hide_running)
        return;
    WRITE_ONCE(ksu_write_op_table[SEL_CONTEXT], ksu_orig_context_write);
    WRITE_ONCE(ksu_write_op_table[SEL_ACCESS], ksu_orig_access_write);
    ksu_selinux_hide_teardown_status();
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

/* selinuxfs обычно монтируется раньше нас, но на всякий случай: если на
 * этапе enable() /sys/fs/selinux/status ещё не было, пробуем ещё раз здесь. */
void ksu_selinux_hide_drop_backup_if_unused(void)
{
    mutex_lock(&ksu_hide_state_mutex);
    if (ksu_hide_running && !ksu_status_dentry)
        ksu_selinux_hide_setup_status();
    if (!ksu_hide_keep_backup && !ksu_hide_running)
        ksu_selinux_hide_drop_snapshot();
    mutex_unlock(&ksu_hide_state_mutex);
}

void ksu_selinux_hide_handle_second_stage(void)
{
    ksu_selinux_hide_drop_backup_if_unused();
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
    ksu_selinux_hide_drop_backup_if_unused();
}
#endif
