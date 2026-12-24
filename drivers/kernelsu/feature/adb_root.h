#ifndef __KSU_H_ADB_ROOT
#define __KSU_H_ADB_ROOT
/* root для adbd вырезан из этой сборки: вместо него заглушки. */
struct pt_regs;

static inline long ksu_adb_root_handle_execve(struct pt_regs *regs) { return 0; }
static inline long ksu_adb_root_handle_execveat(struct pt_regs *regs) { return 0; }
static inline void ksu_adb_root_init(void) { }
static inline void ksu_adb_root_exit(void) { }
#endif
