// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ручные хуки для 4.9. Ничего не патчится в рантайме: ядро само вызывает
 * эти функции из fs/, kernel/ и drivers/input/.
 */
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/kallsyms.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <asm/ptrace.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

#include "uapi/supercall.h"
#include "hook/manual_49.h"
#include "hook/setuid_hook.h"
#include "sulog/event.h"
#include "policy/allowlist.h"
#include "manager/manager_identity.h"
#include "infra/file_wrapper.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

void ksu_manual_setresuid(uid_t old_uid)
{
    ksu_handle_setresuid(old_uid, current_uid().val);
}

/*
 * Фильтр seccomp не отключается: пропускается только reboot() с магией
 * KernelSU и только для менеджера или uid из allowlist.
 */
bool ksu_manual_seccomp_allow(int nr)
{
    unsigned long args[6];
    uid_t uid = current_uid().val;
    int reboot_nr = is_compat_task() ? 88 /* arm32 __NR_reboot */ : __NR_reboot;

    if (nr != reboot_nr)
        return false;
    syscall_get_arguments(current, task_pt_regs(current), 0, 6, args);
    if ((u32)args[0] != KSU_INSTALL_MAGIC1 || (u32)args[1] != KSU_INSTALL_MAGIC2)
        return false;
    return is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid);
}

/* Поиск символов ядра. Адреса отдаются только через root-only ioctl. */
unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
    return kallsyms_lookup_name(symbol_name);
}

int ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count)
{
    u32 i;

    for (i = 0; i < count; i++)
        addrs[i] = kallsyms_lookup_name(names[i]);
    return 0;
}

void ksu_manual_execve_done(void *log, int retval)
{
    if (log)
        ksu_sulog_emit_pending(log, retval, GFP_KERNEL);
}
