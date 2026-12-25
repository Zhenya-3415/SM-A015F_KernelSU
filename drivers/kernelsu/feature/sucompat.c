#include "linux/file.h"
#include "linux/fcntl.h"
#include "linux/namei.h"
#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/binfmts.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "policy/app_profile.h"
#include "hook/manual_49.h"
#include "sulog/event.h"
#include "preinit/preinit.h"
#include "selinux/selinux.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
#include "ksu.h"
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    ksu_su_compat_enabled = enable;
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

static const char su_path[] = SU_PATH;

/* faccessat/stat: для разрешённых uid /system/bin/su "существует". */
void ksu_manual_su_path(const char __user **filename_user)
{
    static const char sh_path[] = SH_PATH;
    char path[sizeof(su_path) + 1] = { 0 };
    char __user *p;

    if (!ksu_su_compat_enabled || !ksu_is_allow_uid_for_current(current_uid().val))
        return;
    strncpy_from_user_nofault(path, *filename_user, sizeof(path));
    if (likely(memcmp(path, su_path, sizeof(su_path))))
        return;
    p = userspace_stack_buffer(sh_path, sizeof(sh_path));
    if (p)
        *filename_user = p;
}

/*
 * Вызывается в начале do_execveat_common, до prepare_bprm_creds().
 * Возвращает открытый ksud, если надо запустить его вместо su, иначе NULL.
 */
struct file *ksu_manual_execve(int fd, struct filename *filename, struct user_arg_ptr *argv, int flags,
                               const char __user *const __user *argv_user, void **log)
{
    const struct cred *old_cred;
    struct file *ksud;
    int ret;

    if (IS_ERR(filename))
        return NULL;

    ksud = ksu_preinit_take(filename->name, argv_user);
    if (unlikely(ksud))
        return ksud;

    /* sulog: всё, что запускают из-под root (только из userspace) */
    if (current_euid().val == 0 && filename->uptr)
        *log = ksu_sulog_capture_root_execve(filename->uptr, argv_user, GFP_KERNEL);

    if (ksu_ksud_execve_active)
        ksu_handle_execveat_ksud(filename->name, argv);

    /* init запускает ksud из init.rc */
    if (current->pid != 1 && is_init(current_cred())) {
        if (!strcmp(filename->name, KSUD_PATH))
            escape_to_root_for_init();
        return NULL;
    }

    if (!ksu_su_compat_enabled || fd != AT_FDCWD || flags != 0)
        return NULL;
    if (likely(strcmp(filename->name, su_path)))
        return NULL;
    if (!ksu_is_allow_uid_for_current(current_uid().val))
        return NULL;

    old_cred = override_creds(ksu_cred);
    ksud = open_exec(KSUD_PATH);
    revert_creds(old_cred);
    if (IS_ERR(ksud)) {
        pr_err("open ksud err: %ld\n", PTR_ERR(ksud));
        return NULL;
    }

    if (!*log && filename->uptr)
        *log = ksu_sulog_capture_sucompat(filename->uptr, argv_user, GFP_KERNEL);

    ret = escape_with_root_profile();
    if (ret) {
        /* Без применённого профиля ksud не запускаем. */
        pr_err("escape_with_root_profile failed: %d\n", ret);
        allow_write_access(ksud);
        fput(ksud);
        return NULL;
    }
    ret = ksu_install_su_fd();
    if (ret < 0)
        pr_warn("install su session fd failed: %d\n", ret);
    return ksud;
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
}

void __exit ksu_sucompat_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
