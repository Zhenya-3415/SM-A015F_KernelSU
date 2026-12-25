# SM-A015F_KernelSU

KernelSU v3.3.2 для Galaxy A01 (arm64-ядро 4.9, arm32 userspace). Пока: сборка arm32 ksud и менеджера.

## Ядро 4.9 (в работе, целиком НЕ собирается)
`patches/a015f-ksu-4.9-wip.patch`: `git apply` поверх стокового дерева A015FXXS6CWG1.
Готово: SELinux-часть, базовый compat. Осталось: ручные хуки, fsnotify, file_wrapper, мелочи.

`bin/arm/busybox` в патче: BusyBox 1.36.1 (GPLv2), статическая сборка из тега 1_36_1 github.com/mirror/busybox.
