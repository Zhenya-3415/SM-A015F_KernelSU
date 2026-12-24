#ifndef __KSU_H_KSUD
#define __KSU_H_KSUD

#include <asm/syscall.h>

#define KSUD_PATH "/data/adb/ksud"

extern bool ksu_ksud_execve_active;
struct user_arg_ptr;
void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv);
void ksu_stop_ksud_execve_hook(void);

void ksu_ksud_init();
void ksu_ksud_exit();

void ksu_execve_hook_ksud(const struct pt_regs *regs);
void ksu_execveat_hook_ksud(const struct pt_regs *regs);
void ksu_stop_input_hook_runtime(void);

#endif
