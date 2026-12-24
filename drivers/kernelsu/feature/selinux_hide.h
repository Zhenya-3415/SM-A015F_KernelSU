#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE
/* selinux_hide не портирован: заглушки */
static inline void ksu_selinux_hide_init(void) {}
static inline void ksu_selinux_hide_exit(void) {}
static inline void ksu_selinux_hide_drop_backup_if_unused(void) {}
static inline void ksu_selinux_hide_handle_second_stage(void) {}
static inline void ksu_selinux_hide_handle_post_fs_data(void) {}
#endif
