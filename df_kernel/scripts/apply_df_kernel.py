#!/usr/bin/env python3
"""Apply df_kernel per-UID read-layer sources and hooks to a Linux 6.1 GKI tree.

Compatible with both vanilla AOSP android14-6.1 (6.1.172) and SUSFS v2.4.0
patched trees. Every anchor must match uniquely or the script exits non-zero.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path


def read_unix(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def write_unix(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def ensure_include(text: str, rel: str, after_line: str, include_line: str) -> str:
    if include_line in text:
        return text
    cnt = text.count(after_line)
    if cnt != 1:
        raise RuntimeError(f"[{rel}] include anchor count={cnt} (expected 1): {after_line!r}")
    return text.replace(after_line, after_line + "\n" + include_line, 1)


def replace_exact_once(text: str, rel: str, tag: str, old: str, new: str, guard: str) -> str:
    if guard in text:
        return text
    cnt = text.count(old)
    if cnt != 1:
        raise RuntimeError(f"[{rel}:{tag}] anchor count={cnt} (expected 1)")
    return text.replace(old, new, 1)


def replace_in_function(
    text: str,
    rel: str,
    tag: str,
    func_start_marker: str,
    func_end_marker: str,
    old: str,
    new: str,
    guard: str,
) -> str:
    start_idx = text.find(func_start_marker)
    if start_idx < 0:
        raise RuntimeError(f"[{rel}:{tag}] function start marker not found: {func_start_marker!r}")
    if text.find(func_start_marker, start_idx + 1) >= 0:
        raise RuntimeError(f"[{rel}:{tag}] function start marker not unique: {func_start_marker!r}")

    end_idx = text.find(func_end_marker, start_idx + len(func_start_marker))
    if end_idx < 0:
        raise RuntimeError(f"[{rel}:{tag}] function end marker not found: {func_end_marker!r}")

    body = text[start_idx:end_idx]
    if guard in body:
        return text
    cnt = body.count(old)
    if cnt != 1:
        raise RuntimeError(f"[{rel}:{tag}] scoped anchor count={cnt} (expected 1)")
    body = body.replace(old, new, 1)
    return text[:start_idx] + body + text[end_idx:]


def patch_fs_makefile(root: Path) -> list[str]:
    rel = "fs/Makefile"
    p = root / rel
    text = read_unix(p)
    text = replace_exact_once(
        text,
        rel,
        "add_df_kernel_obj",
        "\t\tkernel_read_file.o remap_range.o\n",
        "\t\tkernel_read_file.o remap_range.o\n\nobj-y += df_kernel.o\n",
        "df_kernel.o",
    )
    write_unix(p, text)
    return ["add_df_kernel_obj"]


def patch_kernel_reboot(root: Path) -> list[str]:
    rel = "kernel/reboot.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uaccess.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "sys_reboot_ctrl",
        "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,",
        "\t/* For safety, we require \"magic\" arguments. */",
        "\t/* We only trust the superuser with rebooting the system. */",
        (
            "\tret = df_handle_sys_reboot(magic1, magic2, cmd, arg);\n"
            "\tif (ret != 1)\n"
            "\t\treturn ret;\n"
            "\tret = 0;\n\n"
            "\t/* We only trust the superuser with rebooting the system. */"
        ),
        "df_handle_sys_reboot(",
    )
    write_unix(p, text)
    return ["include", "sys_reboot_ctrl"]


def patch_kernel_sys(root: Path) -> list[str]:
    rel = "kernel/sys.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/utsname.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "setreuid_vma_remap",
        "long __sys_setreuid(uid_t ruid, uid_t euid)",
        "SYSCALL_DEFINE2(setreuid, uid_t, ruid, uid_t, euid)",
        "\tflag_nproc_exceeded(new);\n\treturn commit_creds(new);",
        (
            "\tflag_nproc_exceeded(new);\n"
            "\tretval = commit_creds(new);\n"
            "\tif (!retval)\n"
            "\t\tdf_on_uid_change();\n"
            "\treturn retval;"
        ),
        "df_on_uid_change()",
    )
    text = replace_in_function(
        text,
        rel,
        "setuid_vma_remap",
        "long __sys_setuid(uid_t uid)",
        "SYSCALL_DEFINE1(setuid, uid_t, uid)",
        "\tflag_nproc_exceeded(new);\n\treturn commit_creds(new);",
        (
            "\tflag_nproc_exceeded(new);\n"
            "\tretval = commit_creds(new);\n"
            "\tif (!retval)\n"
            "\t\tdf_on_uid_change();\n"
            "\treturn retval;"
        ),
        "df_on_uid_change()",
    )
    text = replace_in_function(
        text,
        rel,
        "setresuid_vma_remap",
        "long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)",
        "SYSCALL_DEFINE3(setresuid, uid_t, ruid, uid_t, euid, uid_t, suid)",
        "\tflag_nproc_exceeded(new);\n\treturn commit_creds(new);",
        (
            "\tflag_nproc_exceeded(new);\n"
            "\tretval = commit_creds(new);\n"
            "\tif (!retval)\n"
            "\t\tdf_on_uid_change();\n"
            "\treturn retval;"
        ),
        "df_on_uid_change()",
    )
    text = replace_in_function(
        text,
        rel,
        "prctl_df_v5_gate",
        "SYSCALL_DEFINE5(prctl, int, option, unsigned long, arg2, unsigned long, arg3,",
        "\tcase PR_SET_PDEATHSIG:",
        "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);",
        (
            "\tif ((u32)option == DF_CTRL_MAGIC1 && (u32)arg2 == DF_CTRL_MAGIC2) {\n"
            "\t\tlong df_ret = df_handle_sys_reboot((int)option, (int)arg2, (unsigned int)arg3, (void __user *)arg4);\n"
            "\t\tif (df_ret != 1)\n"
            "\t\t\treturn df_ret;\n"
            "\t}\n\n"
            "\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);"
        ),
        "(u32)option == DF_CTRL_MAGIC1",
    )
    text = replace_in_function(
        text,
        rel,
        "prctl_set_name_settings",
        "\tcase PR_SET_NAME:",
        "\tcase PR_GET_NAME:",
        "\t\tset_task_comm(me, comm);\n\t\tproc_comm_connector(me);\n\t\tbreak;",
        (
            "\t\tset_task_comm(me, comm);\n"
            "\t\tproc_comm_connector(me);\n"
            "\t\tdf_on_comm_change(comm);\n"
            "\t\tbreak;"
        ),
        "df_on_comm_change(comm)",
    )
    text = replace_in_function(
        text,
        rel,
        "newuname_align",
        "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)",
        "#ifdef __ARCH_WANT_SYS_OLD_UNAME",
        "\tup_read(&uts_sem);\n\tif (copy_to_user(name, &tmp, sizeof(tmp)))",
        "\tup_read(&uts_sem);\n\tdf_apply_uname(&tmp);\n\tif (copy_to_user(name, &tmp, sizeof(tmp)))",
        "df_apply_uname(&tmp)",
    )
    text = replace_in_function(
        text,
        rel,
        "sys_times_uptime_align",
        "SYSCALL_DEFINE1(times, struct tms __user *, tbuf)",
        "#ifdef CONFIG_COMPAT",
        "\treturn (long) jiffies_64_to_clock_t(get_jiffies_64());",
        "\treturn (long) df_adjust_jiffies_clock_t(jiffies_64_to_clock_t(get_jiffies_64()));",
        "df_adjust_jiffies_clock_t(",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_sys_times_uptime_align",
        "COMPAT_SYSCALL_DEFINE1(times, struct compat_tms __user *, tbuf)",
        "SYSCALL_DEFINE2(setpgid,",
        "\treturn compat_jiffies_to_clock_t(jiffies);",
        "\treturn (compat_clock_t) df_adjust_jiffies_clock_t((u64)compat_jiffies_to_clock_t(jiffies));",
        "df_adjust_jiffies_clock_t(",
    )
    text = replace_in_function(
        text,
        rel,
        "do_sysinfo_align",
        "static int do_sysinfo(struct sysinfo *info)",
        "SYSCALL_DEFINE1(sysinfo, struct sysinfo __user *, info)",
        "out:\n\treturn 0;",
        "out:\n\tdf_apply_sysinfo(info);\n\treturn 0;",
        "df_apply_sysinfo(info)",
    )
    write_unix(p, text)
    return [
        "include",
        "setreuid_vma_remap",
        "setuid_vma_remap",
        "setresuid_vma_remap",
        "prctl_df_v5_gate",
        "prctl_set_name_settings",
        "newuname_align",
        "sys_times_uptime_align",
        "compat_sys_times_uptime_align",
        "do_sysinfo_align",
    ]


def patch_utsname_sysctl(root: Path) -> list[str]:
    rel = "kernel/utsname_sysctl.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/rwsem.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "proc_do_uts_string_align",
        "static int proc_do_uts_string(struct ctl_table *table, int write,",
        "static DEFINE_CTL_TABLE_POLL(hostname_poll);",
        "\tdown_read(&uts_sem);\n\tmemcpy(tmp_data, get_uts(table), sizeof(tmp_data));\n\tup_read(&uts_sem);\n\tr = proc_dostring(&uts_table, write, buffer, lenp, ppos);",
        (
            "\tdown_read(&uts_sem);\n"
            "\tmemcpy(tmp_data, get_uts(table), sizeof(tmp_data));\n"
            "\tup_read(&uts_sem);\n"
            "\tif (!write)\n"
            "\t\tdf_apply_uts_sysctl(table->procname, tmp_data, sizeof(tmp_data));\n"
            "\tr = proc_dostring(&uts_table, write, buffer, lenp, ppos);"
        ),
        "df_apply_uts_sysctl(",
    )
    write_unix(p, text)
    return ["include", "proc_do_uts_string_align"]


def patch_posix_timers(root: Path) -> list[str]:
    rel = "kernel/time/posix-timers.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "monotonic_ts64_align",
        (
            "static int posix_get_monotonic_timespec(clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        (
            "static int posix_get_monotonic_timespec(clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\tdf_adjust_boottime_ts64(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        "ktime_get_ts64(tp);\n\ttimens_add_monotonic(tp);\n\tdf_adjust_boottime_ts64(tp);",
    )
    text = replace_exact_once(
        text,
        rel,
        "monotonic_raw_align",
        (
            "static int posix_get_monotonic_raw(clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_raw_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        (
            "static int posix_get_monotonic_raw(clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_raw_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\tdf_adjust_boottime_ts64(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        "ktime_get_raw_ts64(tp);\n\ttimens_add_monotonic(tp);\n\tdf_adjust_boottime_ts64(tp);",
    )
    text = replace_exact_once(
        text,
        rel,
        "monotonic_coarse_align",
        (
            "static int posix_get_monotonic_coarse(clockid_t which_clock,\n"
            "\t\t\t\t\t\tstruct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_coarse_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        (
            "static int posix_get_monotonic_coarse(clockid_t which_clock,\n"
            "\t\t\t\t\t\tstruct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_coarse_ts64(tp);\n"
            "\ttimens_add_monotonic(tp);\n"
            "\tdf_adjust_boottime_ts64(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        "ktime_get_coarse_ts64(tp);\n\ttimens_add_monotonic(tp);\n\tdf_adjust_boottime_ts64(tp);",
    )
    text = replace_exact_once(
        text,
        rel,
        "boottime_ts64_align",
        (
            "static int posix_get_boottime_timespec(const clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_boottime_ts64(tp);\n"
            "\ttimens_add_boottime(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        (
            "static int posix_get_boottime_timespec(const clockid_t which_clock, struct timespec64 *tp)\n"
            "{\n"
            "\tktime_get_boottime_ts64(tp);\n"
            "\ttimens_add_boottime(tp);\n"
            "\tdf_adjust_boottime_ts64(tp);\n"
            "\treturn 0;\n"
            "}"
        ),
        "ktime_get_boottime_ts64(tp);\n\ttimens_add_boottime(tp);\n\tdf_adjust_boottime_ts64(tp);",
    )
    text = replace_in_function(
        text,
        rel,
        "common_timer_set_ktime_host",
        "int common_timer_set(struct k_itimer *timr, int flags,",
        "static int do_timer_settime(",
        "\tif (flags & TIMER_ABSTIME)\n\t\texpires = timens_ktime_to_host(timr->it_clock, expires);",
        (
            "\tif (flags & TIMER_ABSTIME) {\n"
            "\t\texpires = timens_ktime_to_host(timr->it_clock, expires);\n"
            "\t\texpires = df_ktime_to_host(timr->it_clock, expires);\n"
            "\t}"
        ),
        "df_ktime_to_host(timr->it_clock, expires)",
    )
    text = replace_in_function(
        text,
        rel,
        "common_nsleep_timens_ktime_host",
        "static int common_nsleep_timens(const clockid_t which_clock, int flags,",
        "SYSCALL_DEFINE4(clock_nanosleep,",
        "\tif (flags & TIMER_ABSTIME)\n\t\ttexp = timens_ktime_to_host(which_clock, texp);",
        (
            "\tif (flags & TIMER_ABSTIME) {\n"
            "\t\ttexp = timens_ktime_to_host(which_clock, texp);\n"
            "\t\ttexp = df_ktime_to_host(which_clock, texp);\n"
            "\t}"
        ),
        "df_ktime_to_host(which_clock, texp)",
    )
    write_unix(p, text)
    return [
        "include",
        "monotonic_ts64_align",
        "monotonic_raw_align",
        "monotonic_coarse_align",
        "boottime_ts64_align",
        "common_timer_set_ktime_host",
        "common_nsleep_timens_ktime_host",
    ]


def patch_alarmtimer(root: Path) -> list[str]:
    rel = "kernel/time/alarmtimer.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "alarm_clock_get_timespec_boottime",
        "static int alarm_clock_get_timespec(clockid_t which_clock, struct timespec64 *tp)",
        "static ktime_t alarm_clock_get_ktime(",
        "\tbase->get_timespec(tp);\n\n\treturn 0;",
        (
            "\tbase->get_timespec(tp);\n"
            "\tif (which_clock == CLOCK_BOOTTIME_ALARM)\n"
            "\t\tdf_adjust_boottime_ts64(tp);\n\n"
            "\treturn 0;"
        ),
        "df_adjust_boottime_ts64(tp)",
    )
    text = replace_in_function(
        text,
        rel,
        "alarm_timer_nsleep_ktime_host",
        "static int alarm_timer_nsleep(const clockid_t which_clock, int flags,",
        "const struct k_clock alarm_clock =",
        "\t} else {\n\t\texp = timens_ktime_to_host(which_clock, exp);\n\t}",
        (
            "\t} else {\n"
            "\t\texp = timens_ktime_to_host(which_clock, exp);\n"
            "\t\texp = df_ktime_to_host(which_clock, exp);\n"
            "\t}"
        ),
        "df_ktime_to_host(which_clock, exp)",
    )
    write_unix(p, text)
    return ["include", "alarm_clock_get_timespec_boottime", "alarm_timer_nsleep_ktime_host"]


def patch_futex_syscalls(root: Path) -> list[str]:
    rel = "kernel/futex/syscalls.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "futex_init_timeout_ktime_host",
        "futex_init_timeout(u32 cmd, u32 op, struct timespec64 *ts, ktime_t *t)",
        "SYSCALL_DEFINE6(futex,",
        "\telse if (cmd != FUTEX_LOCK_PI && !(op & FUTEX_CLOCK_REALTIME))\n\t\t*t = timens_ktime_to_host(CLOCK_MONOTONIC, *t);",
        (
            "\telse if (cmd != FUTEX_LOCK_PI && !(op & FUTEX_CLOCK_REALTIME)) {\n"
            "\t\t*t = timens_ktime_to_host(CLOCK_MONOTONIC, *t);\n"
            "\t\t*t = df_ktime_to_host(CLOCK_MONOTONIC, *t);\n"
            "\t}"
        ),
        "df_ktime_to_host(CLOCK_MONOTONIC, *t)",
    )
    write_unix(p, text)
    return ["include", "futex_init_timeout_ktime_host"]


def patch_fs_timerfd(root: Path) -> list[str]:
    rel = "fs/timerfd.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "timerfd_setup_ktime_host",
        "static int timerfd_setup(struct timerfd_ctx *ctx, int flags,",
        "static int timerfd_release(",
        "\t\tif (flags & TFD_TIMER_ABSTIME)\n\t\t\ttexp = timens_ktime_to_host(clockid, texp);",
        (
            "\t\tif (flags & TFD_TIMER_ABSTIME) {\n"
            "\t\t\ttexp = timens_ktime_to_host(clockid, texp);\n"
            "\t\t\ttexp = df_ktime_to_host(clockid, texp);\n"
            "\t\t}"
        ),
        "df_ktime_to_host(clockid, texp)",
    )
    write_unix(p, text)
    return ["include", "timerfd_setup_ktime_host"]


def patch_arm64_vdso(root: Path) -> list[str]:
    rel = "arch/arm64/kernel/vdso.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <asm/vdso.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "df_vvar_fallback_store",
        "struct vdso_data *vdso_data = vdso_data_store.data;",
        (
            "struct vdso_data *vdso_data = vdso_data_store.data;\n\n"
            "static union {\n"
            "\tstruct vdso_data\tdata[CS_BASES];\n"
            "\tu8\t\t\tpage[PAGE_SIZE];\n"
            "} df_vvar_fallback_store __page_aligned_data = {\n"
            "\t.data = {\n"
            "\t\t[CS_HRES_COARSE] = {\n"
            "\t\t\t.seq = 0,\n"
            "\t\t\t.clock_mode = VDSO_CLOCKMODE_NONE,\n"
            "\t\t\t.hrtimer_res = 1,\n"
            "\t\t},\n"
            "\t\t[CS_RAW] = {\n"
            "\t\t\t.seq = 0,\n"
            "\t\t\t.clock_mode = VDSO_CLOCKMODE_NONE,\n"
            "\t\t\t.hrtimer_res = 1,\n"
            "\t\t},\n"
            "\t},\n"
            "};"
        ),
        "df_vvar_fallback_store",
    )
    text = replace_in_function(
        text,
        rel,
        "vvar_fault_df_bypass",
        "static vm_fault_t vvar_fault(const struct vm_special_mapping *sm,",
        "static int __setup_additional_pages(",
        "\tcase VVAR_DATA_PAGE_OFFSET:\n\t\tif (timens_page)",
        (
            "\tcase VVAR_DATA_PAGE_OFFSET:\n"
            "\t\tif (likely(vma->vm_mm == current->mm) && df_is_target_uid_current()) {\n"
            "\t\t\tpfn = sym_to_pfn(df_vvar_fallback_store.data);\n"
            "\t\t\tbreak;\n"
            "\t\t}\n"
            "\t\tif (timens_page)"
        ),
        "sym_to_pfn(df_vvar_fallback_store.data)",
    )
    text = replace_in_function(
        text,
        rel,
        "vvar_fault_timens_df_bypass",
        "static vm_fault_t vvar_fault(const struct vm_special_mapping *sm,",
        "static int __setup_additional_pages(",
        "\t\tif (!timens_page)\n\t\t\treturn VM_FAULT_SIGBUS;\n\t\tpfn = sym_to_pfn(vdso_data);",
        (
            "\t\tif (!timens_page)\n"
            "\t\t\treturn VM_FAULT_SIGBUS;\n"
            "\t\tif (likely(vma->vm_mm == current->mm) && df_is_target_uid_current()) {\n"
            "\t\t\tpfn = sym_to_pfn(df_vvar_fallback_store.data);\n"
            "\t\t\tbreak;\n"
            "\t\t}\n"
            "\t\tpfn = sym_to_pfn(vdso_data);"
        ),
        "if (!timens_page)\n\t\t\treturn VM_FAULT_SIGBUS;\n\t\tif (likely(vma->vm_mm == current->mm) && df_is_target_uid_current())",
    )
    text = replace_exact_once(
        text,
        rel,
        "df_zap_vvar_vmas_fn",
        "static int __setup_additional_pages(enum vdso_abi abi,",
        (
            "void df_zap_vvar_vmas(struct mm_struct *mm)\n"
            "{\n"
            "\tif (!mm)\n"
            "\t\treturn;\n\n"
            "\t{\n"
            "\t\tstruct vm_area_struct *vma;\n"
            "\t\tVMA_ITERATOR(vmi, mm, 0);\n\n"
            "\t\tmmap_read_lock(mm);\n"
            "\t\tfor_each_vma(vmi, vma) {\n"
            "\t\t\tunsigned long size = vma->vm_end - vma->vm_start;\n\n"
            "\t\t\tif (vdso_info[VDSO_ABI_AA64].dm &&\n"
            "\t\t\t    vma_is_special_mapping(vma, vdso_info[VDSO_ABI_AA64].dm))\n"
            "\t\t\t\tzap_page_range(vma, vma->vm_start, size);\n"
            "#ifdef CONFIG_COMPAT_VDSO\n"
            "\t\t\tif (vdso_info[VDSO_ABI_AA32].dm &&\n"
            "\t\t\t    vma_is_special_mapping(vma, vdso_info[VDSO_ABI_AA32].dm))\n"
            "\t\t\t\tzap_page_range(vma, vma->vm_start, size);\n"
            "#endif\n"
            "\t\t}\n"
            "\t\tmmap_read_unlock(mm);\n"
            "\t}\n"
            "}\n\n"
            "static int __setup_additional_pages(enum vdso_abi abi,"
        ),
        "void df_zap_vvar_vmas(struct mm_struct *mm)",
    )
    write_unix(p, text)
    return ["include", "df_vvar_fallback_store", "vvar_fault_df_bypass", "df_zap_vvar_vmas_fn"]


def patch_lib_vdso_gettimeofday(root: Path) -> list[str]:
    rel = "lib/vdso/gettimeofday.c"
    p = root / rel
    text = read_unix(p)
    text = replace_in_function(
        text,
        rel,
        "do_coarse_timens_clocksource_ok",
        "#ifdef CONFIG_TIME_NS\nstatic __always_inline int do_coarse_timens(const struct vdso_data *vdns, clockid_t clk,",
        "#else\nstatic __always_inline int do_coarse_timens(",
        "\t\tseq = vdso_read_begin(vd);\n\t\tsec = vdso_ts->sec;",
        (
            "\t\tseq = vdso_read_begin(vd);\n\n"
            "\t\tif (unlikely(READ_ONCE(vd->clock_mode) == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\treturn -1;\n\n"
            "\t\tsec = vdso_ts->sec;"
        ),
        "READ_ONCE(vd->clock_mode) == VDSO_CLOCKMODE_NONE",
    )
    text = replace_in_function(
        text,
        rel,
        "do_coarse_clocksource_ok",
        "static __always_inline int do_coarse(const struct vdso_data *vd, clockid_t clk,",
        "__cvdso_clock_gettime_common(",
        "\t\tsmp_rmb();\n\n\t\tts->tv_sec = vdso_ts->sec;",
        (
            "\t\tsmp_rmb();\n\n"
            "\t\tif (unlikely(READ_ONCE(vd->clock_mode) == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\treturn -1;\n\n"
            "\t\tts->tv_sec = vdso_ts->sec;"
        ),
        "READ_ONCE(vd->clock_mode) == VDSO_CLOCKMODE_NONE",
    )
    text = replace_in_function(
        text,
        rel,
        "gettimeofday_tz_clocksource_ok",
        "__cvdso_gettimeofday_data(const struct vdso_data *vd,",
        "__cvdso_gettimeofday(struct __kernel_old_timeval *tv,",
        (
            "\tif (unlikely(tz != NULL)) {\n"
            "\t\tif (IS_ENABLED(CONFIG_TIME_NS) &&\n"
            "\t\t    vd->clock_mode == VDSO_CLOCKMODE_TIMENS)\n"
            "\t\t\tvd = __arch_get_timens_vdso_data(vd);\n\n"
            "\t\ttz->tz_minuteswest = vd[CS_HRES_COARSE].tz_minuteswest;\n"
            "\t\ttz->tz_dsttime = vd[CS_HRES_COARSE].tz_dsttime;\n"
            "\t}"
        ),
        (
            "\tif (unlikely(tz != NULL)) {\n"
            "\t\ts32 df_cm = READ_ONCE(vd[CS_HRES_COARSE].clock_mode);\n\n"
            "\t\tif (unlikely(df_cm == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\treturn gettimeofday_fallback(tv, tz);\n"
            "\t\tif (IS_ENABLED(CONFIG_TIME_NS) &&\n"
            "\t\t    df_cm == VDSO_CLOCKMODE_TIMENS) {\n"
            "\t\t\tvd = __arch_get_timens_vdso_data(vd);\n"
            "\t\t\tbarrier();\n"
            "\t\t\tif (unlikely(READ_ONCE(vd[CS_HRES_COARSE].clock_mode) == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\t\treturn gettimeofday_fallback(tv, tz);\n"
            "\t\t}\n\n"
            "\t\ttz->tz_minuteswest = READ_ONCE(vd[CS_HRES_COARSE].tz_minuteswest);\n"
            "\t\ttz->tz_dsttime = READ_ONCE(vd[CS_HRES_COARSE].tz_dsttime);\n"
            "\t}"
        ),
        "s32 df_cm = READ_ONCE(vd[CS_HRES_COARSE].clock_mode);",
    )
    text = replace_in_function(
        text,
        rel,
        "clock_getres_clocksource_ok",
        "int __cvdso_clock_getres_common(const struct vdso_data *vd, clockid_t clock,",
        "int __cvdso_clock_getres_data(",
        (
            "\tif (IS_ENABLED(CONFIG_TIME_NS) &&\n"
            "\t    vd->clock_mode == VDSO_CLOCKMODE_TIMENS)\n"
            "\t\tvd = __arch_get_timens_vdso_data(vd);\n\n"
            "\t/*\n"
            "\t * Convert the clockid to a bitmask and use it to check which\n"
            "\t * clocks are handled in the VDSO directly.\n"
            "\t */\n"
            "\tmsk = 1U << clock;"
        ),
        (
            "\t{\n"
            "\t\ts32 df_cm = READ_ONCE(vd[CS_HRES_COARSE].clock_mode);\n\n"
            "\t\tif (unlikely(df_cm == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\treturn -1;\n"
            "\t\tif (IS_ENABLED(CONFIG_TIME_NS) &&\n"
            "\t\t    df_cm == VDSO_CLOCKMODE_TIMENS) {\n"
            "\t\t\tvd = __arch_get_timens_vdso_data(vd);\n"
            "\t\t\tbarrier();\n"
            "\t\t\tif (unlikely(READ_ONCE(vd[CS_HRES_COARSE].clock_mode) == VDSO_CLOCKMODE_NONE))\n"
            "\t\t\t\treturn -1;\n"
            "\t\t}\n"
            "\t}\n\n"
            "\t/*\n"
            "\t * Convert the clockid to a bitmask and use it to check which\n"
            "\t * clocks are handled in the VDSO directly.\n"
            "\t */\n"
            "\tmsk = 1U << clock;"
        ),
        "s32 df_cm = READ_ONCE(vd[CS_HRES_COARSE].clock_mode);",
    )
    write_unix(p, text)
    return [
        "do_coarse_timens_clocksource_ok",
        "do_coarse_clocksource_ok",
        "gettimeofday_tz_clocksource_ok",
        "clock_getres_clocksource_ok",
    ]


def patch_random(root: Path) -> list[str]:
    rel = "drivers/char/random.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/utsname.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "proc_do_uuid_boot_id",
        (
            "\t} else {\n"
            "\t\tstatic DEFINE_SPINLOCK(bootid_spinlock);\n\n"
            "\t\tspin_lock(&bootid_spinlock);\n"
            "\t\tif (!uuid[8])\n"
            "\t\t\tgenerate_random_uuid(uuid);\n"
            "\t\tspin_unlock(&bootid_spinlock);\n"
            "\t}"
        ),
        (
            "\t} else {\n"
            "\t\tstatic DEFINE_SPINLOCK(bootid_spinlock);\n\n"
            "\t\tif (df_fill_boot_id(tmp_uuid)) {\n"
            "\t\t\tuuid = tmp_uuid;\n"
            "\t\t} else {\n"
            "\t\t\tspin_lock(&bootid_spinlock);\n"
            "\t\t\tif (!uuid[8])\n"
            "\t\t\t\tgenerate_random_uuid(uuid);\n"
            "\t\t\tspin_unlock(&bootid_spinlock);\n"
            "\t\t}\n"
            "\t}"
        ),
        "df_fill_boot_id(tmp_uuid)",
    )
    write_unix(p, text)
    return ["include", "proc_do_uuid_boot_id"]


def patch_proc_cmdline(root: Path) -> list[str]:
    rel = "fs/proc/cmdline.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/seq_file.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "cmdline_proc_show",
        (
            "static int cmdline_proc_show(struct seq_file *m, void *v)\n"
            "{\n"
            "\tseq_puts(m, saved_command_line);"
        ),
        (
            "static int cmdline_proc_show(struct seq_file *m, void *v)\n"
            "{\n"
            "\tif (df_proc_cmdline_show(m))\n"
            "\t\treturn 0;\n"
            "\tseq_puts(m, saved_command_line);"
        ),
        "df_proc_cmdline_show(m)",
    )
    write_unix(p, text)
    return ["include", "cmdline_proc_show"]


def patch_proc_bootconfig(root: Path) -> list[str]:
    rel = "fs/proc/bootconfig.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/seq_file.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "boot_config_proc_show",
        "static int boot_config_proc_show(struct seq_file *m, void *v)\n{",
        (
            "static int boot_config_proc_show(struct seq_file *m, void *v)\n"
            "{\n"
            "\tif (df_proc_bootconfig_show(m))\n"
            "\t\treturn 0;"
        ),
        "df_proc_bootconfig_show(m)",
    )
    text = replace_exact_once(
        text,
        rel,
        "boot_config_hw_serial",
        '\tproc_create_single("bootconfig", 0, NULL, boot_config_proc_show);',
        (
            "\tif (saved_boot_config)\n"
            "\t\tdf_auth_set_bootconfig(saved_boot_config);\n"
            '\tproc_create_single("bootconfig", 0, NULL, boot_config_proc_show);'
        ),
        "df_auth_set_bootconfig(saved_boot_config)",
    )
    write_unix(p, text)
    return ["include", "boot_config_proc_show", "boot_config_hw_serial"]


def patch_proc_version(root: Path) -> list[str]:
    rel = "fs/proc/version.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/utsname.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "version_proc_show",
        (
            "static int version_proc_show(struct seq_file *m, void *v)\n"
            "{\n"
            "\tseq_printf(m, linux_proc_banner,"
        ),
        (
            "static int version_proc_show(struct seq_file *m, void *v)\n"
            "{\n"
            "\tif (df_proc_version_show(m))\n"
            "\t\treturn 0;\n"
            "\tseq_printf(m, linux_proc_banner,"
        ),
        "df_proc_version_show(m)",
    )
    write_unix(p, text)
    return ["include", "version_proc_show"]


def patch_proc_cpuinfo(root: Path) -> list[str]:
    rel = "fs/proc/cpuinfo.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/seq_file.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "cpuinfo_open_blob",
        (
            "static int cpuinfo_open(struct inode *inode, struct file *file)\n"
            "{\n"
            "\treturn seq_open(file, &cpuinfo_op);\n"
            "}"
        ),
        (
            "static void *df_cpuinfo_start(struct seq_file *m, loff_t *pos)\n"
            "{\n"
            "\treturn *pos == 0 ? (void *)1 : NULL;\n"
            "}\n\n"
            "static void *df_cpuinfo_next(struct seq_file *m, void *v, loff_t *pos)\n"
            "{\n"
            "\t++*pos;\n"
            "\treturn NULL;\n"
            "}\n\n"
            "static void df_cpuinfo_stop(struct seq_file *m, void *v)\n"
            "{\n"
            "}\n\n"
            "static const struct seq_operations df_cpuinfo_op = {\n"
            "\t.start\t= df_cpuinfo_start,\n"
            "\t.next\t= df_cpuinfo_next,\n"
            "\t.stop\t= df_cpuinfo_stop,\n"
            "\t.show\t= df_cpuinfo_proc_show,\n"
            "};\n\n"
            "static int cpuinfo_open(struct inode *inode, struct file *file)\n"
            "{\n"
            "\tif (df_has_blob_for_current(DF_BLOB_CPUINFO))\n"
            "\t\treturn seq_open(file, &df_cpuinfo_op);\n"
            "\treturn seq_open(file, &cpuinfo_op);\n"
            "}"
        ),
        "df_cpuinfo_op",
    )
    write_unix(p, text)
    return ["include", "cpuinfo_open_blob"]


def patch_proc_meminfo(root: Path) -> list[str]:
    rel = "fs/proc/meminfo.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/seq_file.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "meminfo_proc_show",
        "\tsi_meminfo(&i);\n\tsi_swapinfo(&i);",
        "\tif (df_meminfo_proc_show(m))\n\t\treturn 0;\n\n\tsi_meminfo(&i);\n\tsi_swapinfo(&i);",
        "df_meminfo_proc_show(m)",
    )
    text = replace_exact_once(
        text,
        rel,
        "meminfo_scale_values",
        "\tavailable = si_mem_available();\n",
        "\tavailable = si_mem_available();\n\tdf_scale_meminfo_values(&i, &available, &cached);\n",
        "df_scale_meminfo_values(",
    )
    write_unix(p, text)
    return ["include", "meminfo_proc_show", "meminfo_scale_values"]


def patch_proc_uptime(root: Path) -> list[str]:
    rel = "fs/proc/uptime.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "uptime_skip_cpu",
        "\tfor_each_possible_cpu(i) {\n\t\tstruct kernel_cpustat kcs;\n\n\t\tkcpustat_cpu_fetch(&kcs, i);",
        "\tfor_each_possible_cpu(i) {\n\t\tstruct kernel_cpustat kcs;\n\n\t\tif (df_stat_skip_cpu(i))\n\t\t\tcontinue;\n\n\t\tkcpustat_cpu_fetch(&kcs, i);",
        "df_stat_skip_cpu(i)",
    )
    text = replace_exact_once(
        text,
        rel,
        "uptime_proc_show",
        "\tidle.tv_sec = div_u64_rem(idle_nsec, NSEC_PER_SEC, &rem);\n\tidle.tv_nsec = rem;",
        "\tidle.tv_sec = div_u64_rem(idle_nsec, NSEC_PER_SEC, &rem);\n\tidle.tv_nsec = rem;\n\tdf_adjust_uptime(&uptime, &idle);",
        "df_adjust_uptime(&uptime, &idle)",
    )
    write_unix(p, text)
    return ["include", "uptime_skip_cpu", "uptime_proc_show"]


def patch_sched_core(root: Path) -> list[str]:
    rel = "kernel/sched/core.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/syscalls.h>", "#include <linux/df_kernel.h>")
    # Patch sched_getaffinity() directly so both native SYSCALL_DEFINE3(sched_getaffinity)
    # and CONFIG_COMPAT COMPAT_SYSCALL_DEFINE3(sched_getaffinity) (kernel/compat.c) are masked.
    text = replace_in_function(
        text,
        rel,
        "sched_getaffinity_mask_cores",
        "long sched_getaffinity(pid_t pid, struct cpumask *mask)",
        "SYSCALL_DEFINE3(sched_getaffinity,",
        "out_unlock:\n\trcu_read_unlock();\n\n\treturn retval;",
        "out_unlock:\n\trcu_read_unlock();\n\n\tif (retval == 0)\n\t\tdf_mask_cpumask_for_current(mask);\n\n\treturn retval;",
        "df_mask_cpumask_for_current(mask)",
    )
    write_unix(p, text)
    return ["include", "sched_getaffinity_mask_cores"]


def patch_proc_stat(root: Path) -> list[str]:
    rel = "fs/proc/stat.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/time_namespace.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "stat_btime_align",
        "\t/* shift boot timestamp according to the timens offset */\n\ttimens_sub_boottime(&boottime);",
        (
            "\t/* shift boot timestamp according to the timens offset */\n"
            "\ttimens_sub_boottime(&boottime);\n"
            "\tboottime.tv_sec = df_adjust_btime_sec((u64)boottime.tv_sec);"
        ),
        "df_adjust_btime_sec(",
    )
    text = replace_in_function(
        text,
        rel,
        "stat_possible_cpu_trim_scale",
        "static int show_stat(struct seq_file *p, void *v)",
        "\tfor_each_online_cpu(i) {",
        (
            "\tfor_each_possible_cpu(i) {\n"
            "\t\tstruct kernel_cpustat kcpustat;\n"
            "\t\tu64 *cpustat = kcpustat.cpustat;\n\n"
            "\t\tkcpustat_cpu_fetch(&kcpustat, i);\n\n"
            "\t\tuser\t\t+= cpustat[CPUTIME_USER];\n"
            "\t\tnice\t\t+= cpustat[CPUTIME_NICE];\n"
            "\t\tsystem\t\t+= cpustat[CPUTIME_SYSTEM];\n"
            "\t\tidle\t\t+= get_idle_time(&kcpustat, i);\n"
            "\t\tiowait\t\t+= get_iowait_time(&kcpustat, i);\n"
            "\t\tirq\t\t+= cpustat[CPUTIME_IRQ];\n"
            "\t\tsoftirq\t\t+= cpustat[CPUTIME_SOFTIRQ];"
        ),
        (
            "\tfor_each_possible_cpu(i) {\n"
            "\t\tstruct kernel_cpustat kcpustat;\n"
            "\t\tu64 *cpustat = kcpustat.cpustat;\n"
            "\t\tu64 c_user, c_nice, c_system, c_idle, c_iowait, c_irq, c_softirq;\n\n"
            "\t\tif (df_stat_skip_cpu(i))\n"
            "\t\t\tcontinue;\n\n"
            "\t\tkcpustat_cpu_fetch(&kcpustat, i);\n\n"
            "\t\tc_user\t\t= cpustat[CPUTIME_USER];\n"
            "\t\tc_nice\t\t= cpustat[CPUTIME_NICE];\n"
            "\t\tc_system\t= cpustat[CPUTIME_SYSTEM];\n"
            "\t\tc_idle\t\t= get_idle_time(&kcpustat, i);\n"
            "\t\tc_iowait\t= get_iowait_time(&kcpustat, i);\n"
            "\t\tc_irq\t\t= cpustat[CPUTIME_IRQ];\n"
            "\t\tc_softirq\t= cpustat[CPUTIME_SOFTIRQ];\n"
            "\t\tdf_stat_add_cpu_offset(i, &c_user, &c_nice, &c_system,\n"
            "\t\t\t\t       &c_idle, &c_iowait, &c_irq, &c_softirq);\n\n"
            "\t\tuser\t\t+= c_user;\n"
            "\t\tnice\t\t+= c_nice;\n"
            "\t\tsystem\t\t+= c_system;\n"
            "\t\tidle\t\t+= c_idle;\n"
            "\t\tiowait\t\t+= c_iowait;\n"
            "\t\tirq\t\t+= c_irq;\n"
            "\t\tsoftirq\t\t+= c_softirq;"
        ),
        "df_stat_skip_cpu(i)",
    )
    text = replace_in_function(
        text,
        rel,
        "stat_online_cpu_trim_scale",
        "\tfor_each_online_cpu(i) {",
        "\tseq_put_decimal_ull(p, \"intr \", (unsigned long long)sum);",
        (
            "\tfor_each_online_cpu(i) {\n"
            "\t\tstruct kernel_cpustat kcpustat;\n"
            "\t\tu64 *cpustat = kcpustat.cpustat;\n\n"
            "\t\tkcpustat_cpu_fetch(&kcpustat, i);\n\n"
            "\t\t/* Copy values here to work around gcc-2.95.3, gcc-2.96 */\n"
            "\t\tuser\t\t= cpustat[CPUTIME_USER];\n"
            "\t\tnice\t\t= cpustat[CPUTIME_NICE];\n"
            "\t\tsystem\t\t= cpustat[CPUTIME_SYSTEM];\n"
            "\t\tidle\t\t= get_idle_time(&kcpustat, i);\n"
            "\t\tiowait\t\t= get_iowait_time(&kcpustat, i);\n"
            "\t\tirq\t\t= cpustat[CPUTIME_IRQ];\n"
            "\t\tsoftirq\t\t= cpustat[CPUTIME_SOFTIRQ];\n"
            "\t\tsteal\t\t= cpustat[CPUTIME_STEAL];\n"
            "\t\tguest\t\t= cpustat[CPUTIME_GUEST];\n"
            "\t\tguest_nice\t= cpustat[CPUTIME_GUEST_NICE];\n"
            "\t\tseq_printf(p, \"cpu%d\", i);"
        ),
        (
            "\tfor_each_online_cpu(i) {\n"
            "\t\tstruct kernel_cpustat kcpustat;\n"
            "\t\tu64 *cpustat = kcpustat.cpustat;\n\n"
            "\t\tif (df_stat_skip_cpu(i))\n"
            "\t\t\tcontinue;\n\n"
            "\t\tkcpustat_cpu_fetch(&kcpustat, i);\n\n"
            "\t\t/* Copy values here to work around gcc-2.95.3, gcc-2.96 */\n"
            "\t\tuser\t\t= cpustat[CPUTIME_USER];\n"
            "\t\tnice\t\t= cpustat[CPUTIME_NICE];\n"
            "\t\tsystem\t\t= cpustat[CPUTIME_SYSTEM];\n"
            "\t\tidle\t\t= get_idle_time(&kcpustat, i);\n"
            "\t\tiowait\t\t= get_iowait_time(&kcpustat, i);\n"
            "\t\tirq\t\t= cpustat[CPUTIME_IRQ];\n"
            "\t\tsoftirq\t\t= cpustat[CPUTIME_SOFTIRQ];\n"
            "\t\tsteal\t\t= cpustat[CPUTIME_STEAL];\n"
            "\t\tguest\t\t= cpustat[CPUTIME_GUEST];\n"
            "\t\tguest_nice\t= cpustat[CPUTIME_GUEST_NICE];\n"
            "\t\tdf_stat_add_cpu_offset(i, &user, &nice, &system,\n"
            "\t\t\t\t       &idle, &iowait, &irq, &softirq);\n"
            "\t\tseq_printf(p, \"cpu%d\", i);"
        ),
        "df_stat_skip_cpu(i)",
    )
    text = replace_in_function(
        text,
        rel,
        "stat_counters_scale",
        "static int show_stat(struct seq_file *p, void *v)",
        "static int stat_open(",
        (
            "\tseq_put_decimal_ull(p, \"intr \", (unsigned long long)sum);\n\n"
            "\tshow_all_irqs(p);\n\n"
            "\tseq_printf(p,\n"
            "\t\t\"\\nctxt %llu\\n\"\n"
            "\t\t\"btime %llu\\n\"\n"
            "\t\t\"processes %lu\\n\"\n"
            "\t\t\"procs_running %u\\n\"\n"
            "\t\t\"procs_blocked %u\\n\",\n"
            "\t\tnr_context_switches(),\n"
            "\t\t(unsigned long long)boottime.tv_sec,\n"
            "\t\ttotal_forks,\n"
            "\t\tnr_running(),\n"
            "\t\tnr_iowait());"
        ),
        (
            "\t{\n"
            "\t\tu64 df_ctxt = nr_context_switches();\n"
            "\t\tunsigned long df_forks = total_forks;\n\n"
            "\t\tdf_stat_adjust_counters(&sum, &df_ctxt, &df_forks,\n"
            "\t\t\t\t\t&sum_softirq, per_softirq_sums,\n"
            "\t\t\t\t\tNR_SOFTIRQS);\n\n"
            "\t\tseq_put_decimal_ull(p, \"intr \", (unsigned long long)sum);\n\n"
            "\t\tshow_all_irqs(p);\n\n"
            "\t\tseq_printf(p,\n"
            "\t\t\t\"\\nctxt %llu\\n\"\n"
            "\t\t\t\"btime %llu\\n\"\n"
            "\t\t\t\"processes %lu\\n\"\n"
            "\t\t\t\"procs_running %u\\n\"\n"
            "\t\t\t\"procs_blocked %u\\n\",\n"
            "\t\t\tdf_ctxt,\n"
            "\t\t\t(unsigned long long)boottime.tv_sec,\n"
            "\t\t\tdf_forks,\n"
            "\t\t\tnr_running(),\n"
            "\t\t\tnr_iowait());\n"
            "\t}"
        ),
        "df_stat_adjust_counters(",
    )
    write_unix(p, text)
    return [
        "include",
        "stat_btime_align",
        "stat_possible_cpu_trim_scale",
        "stat_online_cpu_trim_scale",
        "stat_counters_scale",
    ]


def patch_proc_array(root: Path) -> list[str]:
    rel = "fs/proc/array.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/ptrace.h>", "#include <linux/cred.h>")
    text = ensure_include(text, rel, "#include <linux/cred.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "task_state_hide_root_init_tracer",
        "static inline void task_state(struct seq_file *m, struct pid_namespace *ns,",
        "static inline void task_sig(",
        "\ttracer = ptrace_parent(p);\n\tif (tracer)\n\t\ttpid = task_pid_nr_ns(tracer, ns);",
        (
            "\ttracer = ptrace_parent(p);\n"
            "\tif (tracer) {\n"
            "\t\ttpid = task_pid_nr_ns(tracer, ns);\n"
            "\t\tif (tpid && !uid_eq(current_uid(), GLOBAL_ROOT_UID) &&\n"
            "\t\t    uid_eq(__task_cred(tracer)->uid, GLOBAL_ROOT_UID) &&\n"
            "\t\t    (p->tgid == 1 || ppid == 1))\n"
            "\t\t\ttpid = 0;\n"
            "\t}"
        ),
        "p->tgid == 1 || ppid == 1",
    )
    text = replace_in_function(
        text,
        rel,
        "do_task_stat_start_boottime",
        "static int do_task_stat(struct seq_file *m, struct pid_namespace *ns,",
        "int proc_tid_stat(",
        "\tstart_time =\n\t\tnsec_to_clock_t(timens_add_boottime_ns(task->start_boottime));",
        (
            "\tstart_time =\n"
            "\t\tnsec_to_clock_t(df_adjust_task_start_boottime_ns(task,\n"
            "\t\t\t\ttimens_add_boottime_ns(task->start_boottime)));"
        ),
        "df_adjust_task_start_boottime_ns(",
    )
    write_unix(p, text)
    return ["include", "task_state_hide_root_init_tracer", "do_task_stat_start_boottime"]


def patch_proc_base(root: Path) -> list[str]:
    rel = "fs/proc/base.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/cn_proc.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "do_proc_readlink_prop_rewrite",
        "static int do_proc_readlink(const struct path *path, char __user *buffer, int buflen)",
        "static int proc_pid_readlink(",
        "\tlen = tmp + PATH_MAX - 1 - pathname;",
        (
            "\t{\n"
            "\t\tchar *df_rewritten = NULL;\n"
            "\t\tsize_t df_len = 0;\n"
            "\t\tint df_rc = df_rewrite_prop_path_dup(pathname, &df_rewritten, &df_len);\n\n"
            "\t\tif (df_rc < 0) {\n"
            "\t\t\tlen = df_rc;\n"
            "\t\t\tgoto out;\n"
            "\t\t}\n"
            "\t\tif (df_rc > 0) {\n"
            "\t\t\tlen = (int)df_len;\n"
            "\t\t\tif (len > buflen)\n"
            "\t\t\t\tlen = buflen;\n"
            "\t\t\tif (copy_to_user(buffer, df_rewritten, len))\n"
            "\t\t\t\tlen = -EFAULT;\n"
            "\t\t\tkfree(df_rewritten);\n"
            "\t\t\tgoto out;\n"
            "\t\t}\n"
            "\t}\n"
            "\tlen = tmp + PATH_MAX - 1 - pathname;"
        ),
        "df_rewrite_prop_path_dup(",
    )
    text = replace_in_function(
        text,
        rel,
        "map_files_d_revalidate_hide_vma",
        "static int map_files_d_revalidate(struct dentry *dentry, unsigned int flags)",
        "static const struct dentry_operations tid_map_files_dentry_operations",
        "\t\tif (!status) {\n\t\t\texact_vma_exists = !!find_exact_vma(mm, vm_start,\n\t\t\t\t\t\t\t    vm_end);\n\t\t\tmmap_read_unlock(mm);\n\t\t}",
        (
            "\t\tif (!status) {\n"
            "\t\t\tstruct vm_area_struct *df_vma = find_exact_vma(mm, vm_start,\n"
            "\t\t\t\t\t\t\t\t       vm_end);\n\n"
            "\t\t\texact_vma_exists = (df_vma && !df_should_hide_vma(df_vma));\n"
            "\t\t\tmmap_read_unlock(mm);\n"
            "\t\t}"
        ),
        "df_should_hide_vma(df_vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "map_files_get_link_hide_vma",
        "static int map_files_get_link(struct dentry *dentry, struct path *path)",
        "struct map_files_info {",
        "\tvma = find_exact_vma(mm, vm_start, vm_end);\n\tif (vma && vma->vm_file) {",
        "\tvma = find_exact_vma(mm, vm_start, vm_end);\n\tif (vma && vma->vm_file && !df_should_hide_vma(vma)) {",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "proc_map_files_lookup_hide_vma",
        "static struct dentry *proc_map_files_lookup(",
        "static const struct inode_operations proc_map_files_inode_operations",
        "\tvma = find_exact_vma(mm, vm_start, vm_end);\n\tif (!vma)\n\t\tgoto out_no_vma;",
        "\tvma = find_exact_vma(mm, vm_start, vm_end);\n\tif (!vma || df_should_hide_vma(vma))\n\t\tgoto out_no_vma;",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "proc_map_files_readdir_hide_vma",
        "proc_map_files_readdir(struct file *file, struct dir_context *ctx)",
        "static const struct file_operations proc_map_files_operations",
        "\tfor_each_vma(vmi, vma) {\n\t\tif (!vma->vm_file)\n\t\t\tcontinue;",
        "\tfor_each_vma(vmi, vma) {\n\t\tif (!vma->vm_file || df_should_hide_vma(vma))\n\t\t\tcontinue;",
        "df_should_hide_vma(vma)",
    )
    write_unix(p, text)
    return [
        "include",
        "do_proc_readlink_prop_rewrite",
        "map_files_d_revalidate_hide_vma",
        "map_files_get_link_hide_vma",
        "proc_map_files_lookup_hide_vma",
        "proc_map_files_readdir_hide_vma",
    ]


def patch_proc_task_mmu(root: Path) -> list[str]:
    rel = "fs/proc/task_mmu.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uaccess.h>", "#include <linux/df_kernel.h>")
    hits = ["include"]
    if "SUSFS_IS_INODE_OPEN_REDIRECT(inode)" in text:
        text = replace_in_function(
            text,
            rel,
            "show_map_vma_susfs_open_redirect_ino_align",
            "if (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {",
            "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT",
            "\t\t\t\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);",
            (
                "\t\t\t\tino = df_map_vma_ino(file, ino);\n"
                "\t\t\t\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);"
            ),
            "df_map_vma_ino(file, ino)",
        )
        hits.append("show_map_vma_susfs_open_redirect_ino_align")
    text = replace_in_function(
        text,
        rel,
        "show_map_vma_ino_align",
        "show_map_vma(struct seq_file *m, struct vm_area_struct *vma)",
        "static int show_map(struct seq_file *m, void *v)",
        (
            "\tstart = vma->vm_start;\n"
            "\tend = VMA_PAD_START(vma);\n"
            "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n\n"
            "\t/*\n"
            "\t * Print the dentry name"
        ),
        (
            "\tif (file)\n"
            "\t\tino = df_map_vma_ino(file, ino);\n\n"
            "\tstart = vma->vm_start;\n"
            "\tend = VMA_PAD_START(vma);\n"
            "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n\n"
            "\t/*\n"
            "\t * Print the dentry name"
        ),
        "\tif (file)\n\t\tino = df_map_vma_ino(file, ino);",
    )
    hits.append("show_map_vma_ino_align")
    text = replace_in_function(
        text,
        rel,
        "show_map_vma_prop_path",
        "show_map_vma(struct seq_file *m, struct vm_area_struct *vma)",
        "static int show_map(struct seq_file *m, void *v)",
        "\tif (file) {\n\t\tseq_pad(m, ' ');\n\t\tseq_file_path(m, file, \"\\n\");\n\t\tgoto done;\n\t}",
        (
            "\tif (file) {\n"
            "\t\tseq_pad(m, ' ');\n"
            "\t\tif (!df_seq_file_path_prop(m, file))\n"
            "\t\t\tseq_file_path(m, file, \"\\n\");\n"
            "\t\tgoto done;\n"
            "\t}"
        ),
        "df_seq_file_path_prop(m, file)",
    )
    text = replace_exact_once(
        text,
        rel,
        "show_numa_map_prop_path",
        "\tif (file) {\n\t\tseq_puts(m, \" file=\");\n\t\tseq_file_path(m, file, \"\\n\\t= \");\n\t}",
        (
            "\tif (file) {\n"
            "\t\tseq_puts(m, \" file=\");\n"
            "\t\tif (!df_seq_file_path_prop(m, file))\n"
            "\t\t\tseq_file_path(m, file, \"\\n\\t= \");\n"
            "\t}"
        ),
        "seq_puts(m, \" file=\");\n\t\tif (!df_seq_file_path_prop(m, file))",
    )
    sm_start = "static int show_map(struct seq_file *m, void *v)"
    sm_end = "static const struct seq_operations proc_pid_maps_op"
    s_i = text.find(sm_start)
    e_i = text.find(sm_end, s_i if s_i >= 0 else 0)
    if s_i < 0 or e_i < 0:
        raise RuntimeError(f"[{rel}:show_map_hide_vma] function bounds not found")
    sm_body = text[s_i:e_i]
    if "df_should_hide_vma(" not in sm_body:
        if "\tstruct vm_area_struct *vma = v;\n" in sm_body:
            sm_body = sm_body.replace(
                "\tstruct vm_area_struct *vma = v;\n",
                "\tstruct vm_area_struct *vma = v;\n\n\tif (df_should_hide_vma(vma))\n\t\treturn 0;\n",
                1,
            )
        elif "\tshow_map_vma(m, v);" in sm_body:
            sm_body = sm_body.replace(
                "\tshow_map_vma(m, v);",
                "\tif (df_should_hide_vma(v))\n\t\treturn 0;\n\tshow_map_vma(m, v);",
                1,
            )
        else:
            raise RuntimeError(f"[{rel}:show_map_hide_vma] anchor not found in show_map")
        text = text[:s_i] + sm_body + text[e_i:]
    text = replace_in_function(
        text,
        rel,
        "show_smap_hide_vma",
        "static int show_smap(struct seq_file *m, void *v)",
        "\tshow_map_vma(m, vma);",
        "\tmemset(&mss, 0, sizeof(mss));",
        "\tif (df_should_hide_vma(vma))\n\t\treturn 0;\n\n\tmemset(&mss, 0, sizeof(mss));",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "show_numa_map_hide_vma",
        "static int show_numa_map(struct seq_file *m, void *v)",
        "\t/* Ensure we start with an empty set of numa_maps statistics. */",
        "\tif (!mm)\n\t\treturn 0;",
        "\tif (!mm || df_should_hide_vma(vma))\n\t\treturn 0;",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "show_smaps_rollup_hide_vma",
        "static int show_smaps_rollup(struct seq_file *m, void *v)",
        "if (mmap_lock_is_contended(mm))",
        "\tsmap_gather_stats(vma, &mss, 0);",
        "\tif (!df_should_hide_vma(vma))\n\t\t\tsmap_gather_stats(vma, &mss, 0);",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "show_smaps_rollup_case4_hide_vma",
        "if (mmap_lock_is_contended(mm))",
        "empty_set:",
        "\t\t\t/* Case 4 above */\n\t\t\tif (vma->vm_end > last_vma_end)",
        "\t\t\t/* Case 4 above */\n\t\t\tif (vma->vm_end > last_vma_end && !df_should_hide_vma(vma))",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "pagemap_pte_hole_hide_vma",
        "static int pagemap_pte_hole(unsigned long start, unsigned long end,",
        "static pagemap_entry_t pte_to_pagemap_entry(",
        "\t\tif (vma->vm_flags & VM_SOFTDIRTY)\n\t\t\tpme = make_pme(0, PM_SOFT_DIRTY);",
        "\t\tif ((vma->vm_flags & VM_SOFTDIRTY) && !df_should_hide_vma(vma))\n\t\t\tpme = make_pme(0, PM_SOFT_DIRTY);",
        "df_should_hide_vma(vma)",
    )
    text = replace_in_function(
        text,
        rel,
        "pagemap_pmd_range_hide_vma",
        "static int pagemap_pmd_range(pmd_t *pmdp, unsigned long addr, unsigned long end,",
        "static const struct mm_walk_ops pagemap_ops =",
        "\tint err = 0;\n#ifdef CONFIG_TRANSPARENT_HUGEPAGE\n\tbool migration = false;\n",
        (
            "\tint err = 0;\n"
            "#ifdef CONFIG_TRANSPARENT_HUGEPAGE\n"
            "\tbool migration = false;\n"
            "#endif\n\n"
            "\tif (df_should_hide_vma(vma)) {\n"
            "\t\tpagemap_entry_t pme = make_pme(0, 0);\n\n"
            "\t\tfor (; addr < end; addr += PAGE_SIZE) {\n"
            "\t\t\terr = add_to_pagemap(addr, &pme, pm);\n"
            "\t\t\tif (err)\n"
            "\t\t\t\tbreak;\n"
            "\t\t}\n"
            "\t\tcond_resched();\n"
            "\t\treturn err;\n"
            "\t}\n"
            "#ifdef CONFIG_TRANSPARENT_HUGEPAGE\n"
        ),
        "df_should_hide_vma(vma)",
    )
    write_unix(p, text)
    hits.extend(
        [
            "show_map_vma_prop_path",
            "show_numa_map_prop_path",
            "show_map_hide_vma",
            "show_smap_hide_vma",
            "show_numa_map_hide_vma",
            "show_smaps_rollup_hide_vma",
            "show_smaps_rollup_case4_hide_vma",
            "pagemap_pte_hole_hide_vma",
            "pagemap_pmd_range_hide_vma",
        ]
    )
    return hits


def patch_proc_namespace(root: Path) -> list[str]:
    rel = "fs/proc_namespace.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/sched/task.h>", "#include <linux/df_kernel.h>")

    blob_helpers = (
        "static void *df_mounts_start(struct seq_file *m, loff_t *pos)\n"
        "{\n"
        "\treturn *pos == 0 ? (void *)1 : NULL;\n"
        "}\n\n"
        "static void *df_mounts_next(struct seq_file *m, void *v, loff_t *pos)\n"
        "{\n"
        "\t++*pos;\n"
        "\treturn NULL;\n"
        "}\n\n"
        "static void df_mounts_stop(struct seq_file *m, void *v)\n"
        "{\n"
        "}\n\n"
        "static int df_mounts_show_blob(struct seq_file *m, void *v)\n"
        "{\n"
        "\treturn df_seq_write_blob(m, (u32)(unsigned long)m->private);\n"
        "}\n\n"
        "static const struct seq_operations df_mounts_blob_op = {\n"
        "\t.start\t= df_mounts_start,\n"
        "\t.next\t= df_mounts_next,\n"
        "\t.stop\t= df_mounts_stop,\n"
        "\t.show\t= df_mounts_show_blob,\n"
        "};\n\n"
        "static int df_mounts_open_blob(struct inode *inode, struct file *file, u32 slot)\n"
        "{\n"
        "\tstruct task_struct *task = get_proc_task(inode);\n"
        "\tint ret;\n\n"
        "\tif (!task)\n"
        "\t\treturn -EINVAL;\n"
        "\tput_task_struct(task);\n\n"
        "\tret = seq_open(file, &df_mounts_blob_op);\n"
        "\tif (!ret) {\n"
        "\t\tstruct seq_file *m = file->private_data;\n"
        "\t\tm->private = (void *)(unsigned long)slot;\n"
        "\t}\n"
        "\treturn ret;\n"
        "}\n\n"
    )
    text = replace_exact_once(
        text,
        rel,
        "df_mounts_blob_helpers",
        "static __poll_t mounts_poll(struct file *file, poll_table *wait)",
        blob_helpers + "static __poll_t mounts_poll(struct file *file, poll_table *wait)",
        "df_mounts_blob_op",
    )
    text = replace_in_function(
        text,
        rel,
        "mounts_poll_guard",
        "static __poll_t mounts_poll(struct file *file, poll_table *wait)",
        "struct proc_fs_opts {",
        (
            "\tstruct seq_file *m = file->private_data;\n"
            "\tstruct proc_mounts *p = m->private;\n"
            "\tstruct mnt_namespace *ns = p->ns;\n"
            "\t__poll_t res = EPOLLIN | EPOLLRDNORM;\n"
            "\tint event;"
        ),
        (
            "\tstruct seq_file *m = file->private_data;\n"
            "\tstruct proc_mounts *p;\n"
            "\tstruct mnt_namespace *ns;\n"
            "\t__poll_t res = EPOLLIN | EPOLLRDNORM;\n"
            "\tint event;\n\n"
            "\tif (m->op == &df_mounts_blob_op)\n"
            "\t\treturn res;\n"
            "\tp = m->private;\n"
            "\tns = p->ns;"
        ),
        "if (m->op == &df_mounts_blob_op)",
    )
    text = replace_in_function(
        text,
        rel,
        "mounts_release_guard",
        "static int mounts_release(struct inode *inode, struct file *file)",
        "static int mounts_open(struct inode *inode, struct file *file)",
        (
            "\tstruct seq_file *m = file->private_data;\n"
            "\tstruct proc_mounts *p = m->private;"
        ),
        (
            "\tstruct seq_file *m = file->private_data;\n"
            "\tstruct proc_mounts *p;\n\n"
            "\tif (m->op == &df_mounts_blob_op)\n"
            "\t\treturn seq_release(inode, file);\n"
            "\tp = m->private;"
        ),
        "if (m->op == &df_mounts_blob_op)",
    )
    text = replace_exact_once(
        text,
        rel,
        "mounts_open_blob",
        "static int mounts_open(struct inode *inode, struct file *file)\n{",
        (
            "static int mounts_open(struct inode *inode, struct file *file)\n{\n"
            "\tif (df_has_blob_for_current(DF_BLOB_MOUNTS))\n"
            "\t\treturn df_mounts_open_blob(inode, file, DF_BLOB_MOUNTS);"
        ),
        "DF_BLOB_MOUNTS",
    )
    text = replace_exact_once(
        text,
        rel,
        "mountinfo_open_blob",
        "static int mountinfo_open(struct inode *inode, struct file *file)\n{",
        (
            "static int mountinfo_open(struct inode *inode, struct file *file)\n{\n"
            "\tif (df_has_blob_for_current(DF_BLOB_MOUNTINFO))\n"
            "\t\treturn df_mounts_open_blob(inode, file, DF_BLOB_MOUNTINFO);"
        ),
        "DF_BLOB_MOUNTINFO",
    )
    text = replace_exact_once(
        text,
        rel,
        "mountstats_open_blob",
        "static int mountstats_open(struct inode *inode, struct file *file)\n{",
        (
            "static int mountstats_open(struct inode *inode, struct file *file)\n{\n"
            "\tif (df_has_blob_for_current(DF_BLOB_MOUNTSTATS))\n"
            "\t\treturn df_mounts_open_blob(inode, file, DF_BLOB_MOUNTSTATS);"
        ),
        "DF_BLOB_MOUNTSTATS",
    )
    write_unix(p, text)
    return [
        "include",
        "df_mounts_blob_helpers",
        "mounts_poll_guard",
        "mounts_release_guard",
        "mounts_open_blob",
        "mountinfo_open_blob",
        "mountstats_open_blob",
    ]


def patch_kernfs_file(root: Path) -> list[str]:
    rel = "fs/kernfs/file.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uio.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "kernfs_seq_show_kv",
        (
            "static int kernfs_seq_show(struct seq_file *sf, void *v)\n"
            "{\n"
            "\tstruct kernfs_open_file *of = sf->private;\n\n"
            "\tof->event = atomic_read(&of_on(of)->event);\n\n"
            "\treturn of->kn->attr.ops->seq_show(sf, v);\n"
            "}"
        ),
        (
            "static int kernfs_seq_show(struct seq_file *sf, void *v)\n"
            "{\n"
            "\tstruct kernfs_open_file *of = sf->private;\n\n"
            "\tof->event = atomic_read(&of_on(of)->event);\n\n"
            "\tif (df_kernfs_seq_show(sf, of->kn))\n"
            "\t\treturn 0;\n\n"
            "\treturn of->kn->attr.ops->seq_show(sf, v);\n"
            "}"
        ),
        "df_kernfs_seq_show(sf, of->kn)",
    )
    text = replace_in_function(
        text,
        rel,
        "kernfs_file_read_iter_bin",
        "static ssize_t kernfs_file_read_iter(struct kiocb *iocb, struct iov_iter *iter)",
        "static ssize_t kernfs_fop_read_iter(",
        (
            "\tops = kernfs_ops(of->kn);\n"
            "\tif (ops->read)\n"
            "\t\tlen = ops->read(of, buf, len, iocb->ki_pos);\n"
            "\telse\n"
            "\t\tlen = -EINVAL;"
        ),
        (
            "\tif (!df_kernfs_bin_read(of->kn, buf, len, iocb->ki_pos, &len)) {\n"
            "\t\tops = kernfs_ops(of->kn);\n"
            "\t\tif (ops->read)\n"
            "\t\t\tlen = ops->read(of, buf, len, iocb->ki_pos);\n"
            "\t\telse\n"
            "\t\t\tlen = -EINVAL;\n"
            "\t}"
        ),
        "df_kernfs_bin_read(",
    )
    write_unix(p, text)
    return ["include", "kernfs_seq_show_kv", "kernfs_file_read_iter_bin"]


def patch_proc_fd(root: Path) -> list[str]:
    rel = "fs/proc/fd.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/proc_fs.h>", "#include <linux/df_kernel.h>")
    hits = ["include"]
    text = replace_in_function(
        text,
        rel,
        "proc_fdinfo_ino_align",
        "static int seq_show(struct seq_file *m, void *v)",
        "static int proc_fdinfo_access_allowed(",
        (
            "\tseq_printf(m, \"pos:\\t%lli\\nflags:\\t0%o\\nmnt_id:\\t%i\\nino:\\t%lu\\n\",\n"
            "\t\t   (long long)file->f_pos, f_flags,\n"
            "\t\t   real_mount(file->f_path.mnt)->mnt_id,\n"
            "\t\t   file_inode(file)->i_ino);"
        ),
        (
            "\tseq_printf(m, \"pos:\\t%lli\\nflags:\\t0%o\\nmnt_id:\\t%i\\nino:\\t%lu\\n\",\n"
            "\t\t   (long long)file->f_pos, f_flags,\n"
            "\t\t   real_mount(file->f_path.mnt)->mnt_id,\n"
            "\t\t   df_map_inode_ino(file_inode(file), file_inode(file)->i_ino));"
        ),
        "df_map_inode_ino(file_inode(file), file_inode(file)->i_ino)",
    )
    hits.append("proc_fdinfo_ino_align")
    if "susfs_sus_kstat_spoof_proc_fd_seq_show(" in text:
        text = replace_in_function(
            text,
            rel,
            "proc_fdinfo_susfs_kstat_ino_align",
            "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\tif (susfs_is_current_app_uid()) {",
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT",
            "\t\t\t\t\tmnt_id,\n\t\t\t\t\tino);",
            "\t\t\t\t\tmnt_id,\n\t\t\t\t\tdf_map_inode_ino(inode, ino));",
            "df_map_inode_ino(inode, ino)",
        )
        hits.append("proc_fdinfo_susfs_kstat_ino_align")
    susfs_fd_old = "\t\t\t\t\tsusfs_get_non_sus_mnt_id_from_mnt(mnt),\n\t\t\t\t\td_backing_inode(path.dentry)->i_ino);"
    susfs_fd_new = (
        "\t\t\t\t\tsusfs_get_non_sus_mnt_id_from_mnt(mnt),\n"
        "\t\t\t\t\tdf_map_inode_ino(d_backing_inode(path.dentry), d_backing_inode(path.dentry)->i_ino));"
    )
    if susfs_fd_old in text and "df_map_inode_ino(d_backing_inode(path.dentry)" not in text:
        text = text.replace(susfs_fd_old, susfs_fd_new, 1)
        hits.append("proc_fdinfo_susfs_ino_align")
    write_unix(p, text)
    return hits


def patch_fs_readdir(root: Path) -> list[str]:
    rel = "fs/readdir.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uaccess.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "getdents_cb_df_fields",
        "struct getdents_callback {",
        "static bool filldir(",
        "\tstruct linux_dirent __user * current_dir;",
        (
            "\tstruct linux_dirent __user * current_dir;\n"
            "\tstruct super_block *df_sb;\n"
            "\tconst char *df_dir;\n"
            "\tsize_t df_dir_len;"
        ),
        "const char *df_dir;",
    )
    text = replace_in_function(
        text,
        rel,
        "filldir_hide_dirent",
        "static bool filldir(struct dir_context *ctx, const char *name, int namlen,",
        "SYSCALL_DEFINE3(getdents,",
        "\tbuf->error = verify_dirent_name(name, namlen);\n\tif (unlikely(buf->error))\n\t\treturn false;",
        (
            "\tbuf->error = verify_dirent_name(name, namlen);\n"
            "\tif (unlikely(buf->error))\n"
            "\t\treturn false;\n"
            "\tif (buf->df_dir &&\n"
            "\t    df_should_hide_dirent_name(buf->df_dir, buf->df_dir_len, name, namlen))\n"
            "\t\treturn true;"
        ),
        "df_should_hide_dirent_name(buf->df_dir",
    )
    text = replace_in_function(
        text,
        rel,
        "filldir_ino_align",
        "static bool filldir(struct dir_context *ctx, const char *name, int namlen,",
        "SYSCALL_DEFINE3(getdents,",
        "\tdirent = buf->current_dir;\n\tprev = (void __user *) dirent - prev_reclen;",
        "\td_ino = (unsigned long)df_map_dirent_ino(buf->df_sb, ino, d_type);\n\tdirent = buf->current_dir;\n\tprev = (void __user *) dirent - prev_reclen;",
        "df_map_dirent_ino(buf->df_sb",
    )
    text = replace_in_function(
        text,
        rel,
        "sys_getdents_df_alloc_var",
        "\nSYSCALL_DEFINE3(getdents, unsigned int, fd,",
        "struct getdents_callback64 {",
        "\tint error;",
        "\tint error;\n\tchar *df_alloc = NULL;",
        "char *df_alloc = NULL;",
    )
    text = replace_in_function(
        text,
        rel,
        "sys_getdents_df_hook",
        "\nSYSCALL_DEFINE3(getdents, unsigned int, fd,",
        "struct getdents_callback64 {",
        "\terror = iterate_dir(f.file, &buf.ctx);",
        (
            "\tbuf.df_sb = file_inode(f.file)->i_sb;\n"
            "\tdf_getdents_init_dir(f.file, &df_alloc, &buf.df_dir, &buf.df_dir_len);\n"
            "\terror = iterate_dir(f.file, &buf.ctx);\n"
            "\tdf_getdents_free_dir(df_alloc);"
        ),
        "df_getdents_init_dir(f.file",
    )
    text = replace_in_function(
        text,
        rel,
        "getdents_cb64_df_fields",
        "struct getdents_callback64 {",
        "static bool filldir64(",
        "\tstruct linux_dirent64 __user * current_dir;",
        (
            "\tstruct linux_dirent64 __user * current_dir;\n"
            "\tstruct super_block *df_sb;\n"
            "\tconst char *df_dir;\n"
            "\tsize_t df_dir_len;"
        ),
        "const char *df_dir;",
    )
    text = replace_in_function(
        text,
        rel,
        "filldir64_hide_dirent",
        "static bool filldir64(struct dir_context *ctx, const char *name, int namlen,",
        "\nSYSCALL_DEFINE3(getdents64,",
        "\tbuf->error = verify_dirent_name(name, namlen);\n\tif (unlikely(buf->error))\n\t\treturn false;",
        (
            "\tbuf->error = verify_dirent_name(name, namlen);\n"
            "\tif (unlikely(buf->error))\n"
            "\t\treturn false;\n"
            "\tif (buf->df_dir &&\n"
            "\t    df_should_hide_dirent_name(buf->df_dir, buf->df_dir_len, name, namlen))\n"
            "\t\treturn true;"
        ),
        "df_should_hide_dirent_name(buf->df_dir",
    )
    text = replace_in_function(
        text,
        rel,
        "filldir64_ino_align",
        "static bool filldir64(struct dir_context *ctx, const char *name, int namlen,",
        "\nSYSCALL_DEFINE3(getdents64,",
        "\tdirent = buf->current_dir;\n\tprev = (void __user *)dirent - prev_reclen;",
        "\tino = df_map_dirent_ino(buf->df_sb, ino, d_type);\n\tdirent = buf->current_dir;\n\tprev = (void __user *)dirent - prev_reclen;",
        "df_map_dirent_ino(buf->df_sb",
    )
    text = replace_in_function(
        text,
        rel,
        "sys_getdents64_df_alloc_var",
        "\nSYSCALL_DEFINE3(getdents64, unsigned int, fd,",
        "#ifdef CONFIG_COMPAT",
        "\tint error;",
        "\tint error;\n\tchar *df_alloc = NULL;",
        "char *df_alloc = NULL;",
    )
    text = replace_in_function(
        text,
        rel,
        "sys_getdents64_df_hook",
        "\nSYSCALL_DEFINE3(getdents64, unsigned int, fd,",
        "#ifdef CONFIG_COMPAT",
        "\terror = iterate_dir(f.file, &buf.ctx);",
        (
            "\tbuf.df_sb = file_inode(f.file)->i_sb;\n"
            "\tdf_getdents_init_dir(f.file, &df_alloc, &buf.df_dir, &buf.df_dir_len);\n"
            "\terror = iterate_dir(f.file, &buf.ctx);\n"
            "\tdf_getdents_free_dir(df_alloc);"
        ),
        "df_getdents_init_dir(f.file",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_getdents_cb_df_fields",
        "struct compat_getdents_callback {",
        "static bool compat_filldir(",
        "\tstruct compat_linux_dirent __user *current_dir;",
        (
            "\tstruct compat_linux_dirent __user *current_dir;\n"
            "\tstruct super_block *df_sb;\n"
            "\tconst char *df_dir;\n"
            "\tsize_t df_dir_len;"
        ),
        "const char *df_dir;",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_filldir_hide_dirent",
        "static bool compat_filldir(struct dir_context *ctx, const char *name, int namlen,",
        "COMPAT_SYSCALL_DEFINE3(getdents,",
        "\tbuf->error = verify_dirent_name(name, namlen);\n\tif (unlikely(buf->error))\n\t\treturn false;",
        (
            "\tbuf->error = verify_dirent_name(name, namlen);\n"
            "\tif (unlikely(buf->error))\n"
            "\t\treturn false;\n"
            "\tif (buf->df_dir &&\n"
            "\t    df_should_hide_dirent_name(buf->df_dir, buf->df_dir_len, name, namlen))\n"
            "\t\treturn true;"
        ),
        "df_should_hide_dirent_name(buf->df_dir",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_filldir_ino_align",
        "static bool compat_filldir(struct dir_context *ctx, const char *name, int namlen,",
        "COMPAT_SYSCALL_DEFINE3(getdents,",
        "\tdirent = buf->current_dir;\n\tprev = (void __user *) dirent - prev_reclen;",
        "\td_ino = (compat_ulong_t)df_map_dirent_ino(buf->df_sb, ino, d_type);\n\tdirent = buf->current_dir;\n\tprev = (void __user *) dirent - prev_reclen;",
        "df_map_dirent_ino(buf->df_sb",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_sys_getdents_df_alloc_var",
        "COMPAT_SYSCALL_DEFINE3(getdents, unsigned int, fd,",
        "\tfdput_pos(f);",
        "\tint error;",
        "\tint error;\n\tchar *df_alloc = NULL;",
        "char *df_alloc = NULL;",
    )
    text = replace_in_function(
        text,
        rel,
        "compat_sys_getdents_df_hook",
        "COMPAT_SYSCALL_DEFINE3(getdents, unsigned int, fd,",
        "\tfdput_pos(f);",
        "\terror = iterate_dir(f.file, &buf.ctx);",
        (
            "\tbuf.df_sb = file_inode(f.file)->i_sb;\n"
            "\tdf_getdents_init_dir(f.file, &df_alloc, &buf.df_dir, &buf.df_dir_len);\n"
            "\terror = iterate_dir(f.file, &buf.ctx);\n"
            "\tdf_getdents_free_dir(df_alloc);"
        ),
        "df_getdents_init_dir(f.file",
    )
    write_unix(p, text)
    return [
        "include",
        "getdents_cb_df_fields",
        "filldir_hide_dirent",
        "filldir_ino_align",
        "sys_getdents_df_alloc_var",
        "sys_getdents_df_hook",
        "getdents_cb64_df_fields",
        "filldir64_hide_dirent",
        "filldir64_ino_align",
        "sys_getdents64_df_alloc_var",
        "sys_getdents64_df_hook",
        "compat_getdents_cb_df_fields",
        "compat_filldir_hide_dirent",
        "compat_filldir_ino_align",
        "compat_sys_getdents_df_alloc_var",
        "compat_sys_getdents_df_hook",
    ]


def patch_kernfs_dir(root: Path) -> list[str]:
    rel = "fs/kernfs/dir.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/hash.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "kernfs_dop_revalidate_filter",
        "static int kernfs_dop_revalidate(struct dentry *dentry, unsigned int flags)",
        "const struct dentry_operations kernfs_dops =",
        "\tup_read(&root->kernfs_rwsem);\n\treturn 1;",
        (
            "\tif (kn->parent && df_kernfs_should_filter_child(kn->parent, kn)) {\n"
            "\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\treturn -ENOENT;\n"
            "\t}\n\n"
            "\tup_read(&root->kernfs_rwsem);\n"
            "\treturn 1;"
        ),
        "df_kernfs_should_filter_child(kn->parent, kn)",
    )
    text = replace_in_function(
        text,
        rel,
        "kernfs_iop_lookup_filter",
        "static struct dentry *kernfs_iop_lookup(struct inode *dir,",
        "static int kernfs_iop_mkdir(",
        (
            "\t\tif (!kernfs_active(kn)) {\n"
            "\t\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\t\treturn NULL;\n"
            "\t\t}"
        ),
        (
            "\t\tif (!kernfs_active(kn)) {\n"
            "\t\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\t\treturn NULL;\n"
            "\t\t}\n"
            "\t\tif (df_kernfs_should_filter_child(parent, kn)) {\n"
            "\t\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\t\treturn ERR_PTR(-ENOENT);\n"
            "\t\t}"
        ),
        "df_kernfs_should_filter_child(parent, kn)",
    )
    text = replace_in_function(
        text,
        rel,
        "kernfs_fop_readdir_filter",
        "static int kernfs_fop_readdir(struct file *file, struct dir_context *ctx)",
        "const struct file_operations kernfs_dir_fops =",
        (
            "\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\tif (!dir_emit(ctx, name, len, ino, type))\n"
            "\t\t\treturn 0;\n"
            "\t\tdown_read(&root->kernfs_rwsem);"
        ),
        (
            "\t\tup_read(&root->kernfs_rwsem);\n"
            "\t\tif (!df_kernfs_should_filter_child(parent, pos)) {\n"
            "\t\t\tif (!dir_emit(ctx, name, len, ino, type))\n"
            "\t\t\t\treturn 0;\n"
            "\t\t}\n"
            "\t\tdown_read(&root->kernfs_rwsem);"
        ),
        "df_kernfs_should_filter_child(parent, pos)",
    )
    write_unix(p, text)
    return [
        "include",
        "kernfs_dop_revalidate_filter",
        "kernfs_iop_lookup_filter",
        "kernfs_fop_readdir_filter",
    ]


def patch_fs_open(root: Path) -> list[str]:
    rel = "fs/open.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/compat.h>", "#include <linux/df_kernel.h>")
    hits = ["include"]

    # 1) do_faccessat: support both SUSFS branch and vanilla/#else branch (single-pass)
    facc_start = "static long do_faccessat(int dfd, const char __user *filename, int mode, int flags)"
    facc_end = "\tif (res)\n\t\tgoto out;\n\n\tinode = d_backing_inode(path.dentry);"
    s_idx = text.find(facc_start)
    e_idx = text.find(facc_end, s_idx if s_idx >= 0 else 0)
    if s_idx < 0 or e_idx < 0:
        raise RuntimeError(f"[{rel}:do_faccessat] function bounds not found")
    facc_body = text[s_idx:e_idx]

    susfs_anchor = (
        "orig_flow:\n"
        "\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n"
        "\tputname(fname);"
    )
    susfs_repl = (
        "orig_flow:\n"
        "\tif (!IS_ERR(fname)) {\n"
        "\t\tstruct filename *df_alt = NULL;\n\n"
        "\t\tres = df_check_open_path_at(dfd, fname->name, lookup_flags, &df_alt);\n"
        "\t\tif (!res) {\n"
        "\t\t\tif (df_alt) {\n"
        "\t\t\t\tres = filename_lookup(dfd, df_alt, lookup_flags, &path, NULL);\n"
        "\t\t\t\tputname(df_alt);\n"
        "\t\t\t\tif (res == -ENOENT)\n"
        "\t\t\t\t\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n"
        "\t\t\t} else {\n"
        "\t\t\t\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tputname(fname);\n"
        "\t} else {\n"
        "\t\tres = PTR_ERR(fname);\n"
        "\t}"
    )
    vanilla_anchor = "\tres = user_path_at(dfd, filename, lookup_flags, &path);"
    vanilla_repl = (
        "\t{\n"
        "\t\tstruct filename *df_fn = getname_flags(filename, lookup_flags, NULL);\n\n"
        "\t\tif (!IS_ERR(df_fn)) {\n"
        "\t\t\tstruct filename *df_alt = NULL;\n\n"
        "\t\t\tres = df_check_open_path_at(dfd, df_fn->name, lookup_flags, &df_alt);\n"
        "\t\t\tif (!res) {\n"
        "\t\t\t\tif (df_alt) {\n"
        "\t\t\t\t\tres = filename_lookup(dfd, df_alt, lookup_flags, &path, NULL);\n"
        "\t\t\t\t\tputname(df_alt);\n"
        "\t\t\t\t\tif (res == -ENOENT)\n"
        "\t\t\t\t\t\tres = filename_lookup(dfd, df_fn, lookup_flags, &path, NULL);\n"
        "\t\t\t\t} else {\n"
        "\t\t\t\t\tres = filename_lookup(dfd, df_fn, lookup_flags, &path, NULL);\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tputname(df_fn);\n"
        "\t\t} else {\n"
        "\t\t\tres = PTR_ERR(df_fn);\n"
        "\t\t}\n"
        "\t}"
    )

    if "df_check_open_path_at(" not in facc_body:
        matched_any = False
        if susfs_anchor in facc_body:
            if facc_body.count(susfs_anchor) != 1:
                raise RuntimeError(f"[{rel}:do_faccessat_susfs] non-unique anchor")
            facc_body = facc_body.replace(susfs_anchor, susfs_repl, 1)
            hits.append("do_faccessat_susfs")
            matched_any = True
        if vanilla_anchor in facc_body:
            if facc_body.count(vanilla_anchor) != 1:
                raise RuntimeError(f"[{rel}:do_faccessat_vanilla] non-unique anchor")
            facc_body = facc_body.replace(vanilla_anchor, vanilla_repl, 1)
            hits.append("do_faccessat_vanilla")
            matched_any = True
        if not matched_any:
            raise RuntimeError(f"[{rel}:do_faccessat] neither SUSFS nor vanilla anchor matched")
        text = text[:s_idx] + facc_body + text[e_idx:]
    else:
        hits.append("do_faccessat_already_applied")

    # 2) sys_chdir: filter hidden paths & redirect /dev/__properties__ cleanly via getname_flags
    text = replace_in_function(
        text,
        rel,
        "sys_chdir_filter_redir",
        "SYSCALL_DEFINE1(chdir, const char __user *, filename)",
        "SYSCALL_DEFINE1(fchdir, unsigned int, fd)",
        "\terror = user_path_at(AT_FDCWD, filename, lookup_flags, &path);",
        (
            "\t{\n"
            "\t\tstruct filename *df_fn = getname_flags(filename, lookup_flags, NULL);\n\n"
            "\t\tif (!IS_ERR(df_fn)) {\n"
            "\t\t\tstruct filename *df_alt = NULL;\n\n"
            "\t\t\terror = df_check_open_path_at(AT_FDCWD, df_fn->name, lookup_flags, &df_alt);\n"
            "\t\t\tif (!error) {\n"
            "\t\t\t\tif (df_alt) {\n"
            "\t\t\t\t\terror = filename_lookup(AT_FDCWD, df_alt, lookup_flags, &path, NULL);\n"
            "\t\t\t\t\tputname(df_alt);\n"
            "\t\t\t\t\tif (error == -ENOENT)\n"
            "\t\t\t\t\t\terror = filename_lookup(AT_FDCWD, df_fn, lookup_flags, &path, NULL);\n"
            "\t\t\t\t} else {\n"
            "\t\t\t\t\terror = filename_lookup(AT_FDCWD, df_fn, lookup_flags, &path, NULL);\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t} else {\n"
            "\t\t\terror = PTR_ERR(df_fn);\n"
            "\t\t}\n"
            "\t}"
        ),
        "df_check_open_path_at(AT_FDCWD, df_fn->name, lookup_flags, &df_alt)",
    )
    hits.append("sys_chdir_filter_redir")

    # 3) do_sys_openat2 (single-pass)
    text = replace_in_function(
        text,
        rel,
        "do_sys_openat2_filter_redir",
        "static long do_sys_openat2(int dfd, const char __user *filename,",
        "long do_sys_open(int dfd, const char __user *filename, int flags, umode_t mode)",
        (
            "\tstruct filename *tmp;\n\n"
            "\tif (fd)\n"
            "\t\treturn fd;\n\n"
            "\ttmp = getname(filename);\n"
            "\tif (IS_ERR(tmp))\n"
            "\t\treturn PTR_ERR(tmp);\n\n"
            "\tfd = get_unused_fd_flags(how->flags);\n"
            "\tif (fd >= 0) {\n"
            "\t\tstruct file *f = do_filp_open(dfd, tmp, &op);\n"
            "\t\tif (IS_ERR(f)) {\n"
            "\t\t\tput_unused_fd(fd);\n"
            "\t\t\tfd = PTR_ERR(f);\n"
            "\t\t} else {\n"
            "\t\t\tfsnotify_open(f);\n"
            "\t\t\tfd_install(fd, f);\n"
            "\t\t}\n"
            "\t}\n"
            "\tputname(tmp);"
        ),
        (
            "\tstruct filename *tmp;\n"
            "\tstruct filename *df_alt = NULL;\n\n"
            "\tif (fd)\n"
            "\t\treturn fd;\n\n"
            "\ttmp = getname(filename);\n"
            "\tif (IS_ERR(tmp))\n"
            "\t\treturn PTR_ERR(tmp);\n\n"
            "\tfd = df_check_open_path_at(dfd, tmp->name, (unsigned int)op.lookup_flags, &df_alt);\n"
            "\tif (fd) {\n"
            "\t\tputname(tmp);\n"
            "\t\treturn fd;\n"
            "\t}\n\n"
            "\tfd = get_unused_fd_flags(how->flags);\n"
            "\tif (fd >= 0) {\n"
            "\t\tstruct file *f = do_filp_open(dfd, df_alt ? df_alt : tmp, &op);\n"
            "\t\tif (IS_ERR(f) && df_alt && PTR_ERR(f) == -ENOENT)\n"
            "\t\t\tf = do_filp_open(dfd, tmp, &op);\n"
            "\t\tif (IS_ERR(f)) {\n"
            "\t\t\tput_unused_fd(fd);\n"
            "\t\t\tfd = PTR_ERR(f);\n"
            "\t\t} else {\n"
            "\t\t\tfsnotify_open(f);\n"
            "\t\t\tfd_install(fd, f);\n"
            "\t\t}\n"
            "\t}\n"
            "\tif (df_alt)\n"
            "\t\tputname(df_alt);\n"
            "\tputname(tmp);"
        ),
        "df_check_open_path_at(dfd, tmp->name, (unsigned int)op.lookup_flags, &df_alt)",
    )
    hits.append("do_sys_openat2_filter_redir")
    write_unix(p, text)
    return hits


def patch_fs_stat(root: Path) -> list[str]:
    rel = "fs/stat.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/compat.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "vfs_statx_filter_redir",
        "static int vfs_statx(int dfd, struct filename *filename, int flags,",
        "int vfs_fstatat(int dfd, const char __user *filename,",
        "retry:\n\terror = filename_lookup(dfd, filename, lookup_flags, &path, NULL);",
        (
            "retry:\n"
            "\tif (!IS_ERR_OR_NULL(filename)) {\n"
            "\t\tstruct filename *df_alt = NULL;\n\n"
            "\t\terror = df_check_open_path_at(dfd, filename->name, lookup_flags, &df_alt);\n"
            "\t\tif (error)\n"
            "\t\t\tgoto out;\n"
            "\t\tif (df_alt) {\n"
            "\t\t\terror = filename_lookup(dfd, df_alt, lookup_flags, &path, NULL);\n"
            "\t\t\tputname(df_alt);\n"
            "\t\t\tif (error == -ENOENT)\n"
            "\t\t\t\terror = filename_lookup(dfd, filename, lookup_flags, &path, NULL);\n"
            "\t\t} else {\n"
            "\t\t\terror = filename_lookup(dfd, filename, lookup_flags, &path, NULL);\n"
            "\t\t}\n"
            "\t} else {\n"
            "\t\terror = filename_lookup(dfd, filename, lookup_flags, &path, NULL);\n"
            "\t}"
        ),
        "df_check_open_path_at(dfd, filename->name, lookup_flags, &df_alt)",
    )
    text = replace_in_function(
        text,
        rel,
        "vfs_getattr_anti_homo",
        "int vfs_getattr(const struct path *path, struct kstat *stat,",
        "EXPORT_SYMBOL(vfs_getattr);",
        "\treturn vfs_getattr_nosec(path, stat, request_mask, query_flags);",
        (
            "\tretval = vfs_getattr_nosec(path, stat, request_mask, query_flags);\n"
            "\tif (!retval)\n"
            "\t\tdf_apply_stat(path, stat);\n"
            "\treturn retval;"
        ),
        "df_apply_stat(path, stat)",
    )
    text = replace_in_function(
        text,
        rel,
        "do_readlinkat_filter_redir",
        "static int do_readlinkat(int dfd, const char __user *pathname,",
        "SYSCALL_DEFINE4(readlinkat,",
        "\terror = user_path_at_empty(dfd, pathname, lookup_flags, &path, &empty);",
        (
            "\t{\n"
            "\t\tstruct filename *df_fn = getname_flags(pathname, lookup_flags, &empty);\n\n"
            "\t\tif (IS_ERR(df_fn)) {\n"
            "\t\t\terror = PTR_ERR(df_fn);\n"
            "\t\t} else if (df_should_filter_path_at(dfd, df_fn->name)) {\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t\treturn -ENOENT;\n"
            "\t\t} else if (df_is_file_redir_src_at(dfd, df_fn->name)) {\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t\treturn -EINVAL;\n"
            "\t\t} else {\n"
            "\t\t\terror = filename_lookup(dfd, df_fn, lookup_flags, &path, NULL);\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t}\n"
            "\t}"
        ),
        "df_is_file_redir_src_at(dfd, df_fn->name)",
    )
    write_unix(p, text)
    return ["include", "vfs_statx_filter_redir", "vfs_getattr_anti_homo", "do_readlinkat_filter_redir"]


def patch_fs_statfs(root: Path) -> list[str]:
    rel = "fs/statfs.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/statfs.h>", "#include <linux/df_kernel.h>")
    hits = ["include"]
    text = replace_in_function(
        text,
        rel,
        "statfs_by_dentry_align",
        "static int statfs_by_dentry(struct dentry *dentry, struct kstatfs *buf)",
        "int vfs_get_fsid(struct dentry *dentry, __kernel_fsid_t *fsid)",
        "\tif (retval == 0 && buf->f_frsize == 0)\n\t\tbuf->f_frsize = buf->f_bsize;\n\treturn retval;",
        (
            "\tif (retval == 0 && buf->f_frsize == 0)\n"
            "\t\tbuf->f_frsize = buf->f_bsize;\n"
            "\tif (retval == 0)\n"
            "\t\tdf_apply_statfs(dentry, buf);\n"
            "\treturn retval;"
        ),
        "\tif (retval == 0)\n\t\tdf_apply_statfs(dentry, buf);",
    )
    hits.append("statfs_by_dentry_align")
    if "static int susfs_statfs_by_dentry(" in text:
        text = replace_in_function(
            text,
            rel,
            "susfs_statfs_by_dentry_align",
            "static int susfs_statfs_by_dentry(struct dentry *dentry, struct vfsmount *mnt, struct kstatfs *buf, bool *is_fuse)",
            "int vfs_get_fsid(struct dentry *dentry, __kernel_fsid_t *fsid)",
            (
                "\tif (!susfs_sus_kstat_spoof_vfs_statfs(d_backing_inode(dentry), buf, is_fuse)) {\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t\treturn retval;\n"
                "\t}\n"
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "\tif (retval == 0) {\n"
                "\t\tbuf->f_flags = calculate_f_flags(mnt);\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t}"
            ),
            (
                "\tif (!susfs_sus_kstat_spoof_vfs_statfs(d_backing_inode(dentry), buf, is_fuse)) {\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t\tdf_apply_statfs(dentry, buf);\n"
                "\t\treturn retval;\n"
                "\t}\n"
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "\tif (retval == 0) {\n"
                "\t\tbuf->f_flags = calculate_f_flags(mnt);\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t\tdf_apply_statfs(dentry, buf);\n"
                "\t}"
            ),
            "df_apply_statfs(dentry, buf)",
        )
        hits.append("susfs_statfs_by_dentry_align")
    text = replace_in_function(
        text,
        rel,
        "user_statfs_filter",
        "int user_statfs(const char __user *pathname, struct kstatfs *st)",
        "int fd_statfs(int fd, struct kstatfs *st)",
        "\terror = user_path_at(AT_FDCWD, pathname, lookup_flags, &path);",
        (
            "\t{\n"
            "\t\tstruct filename *df_fn = getname_flags(pathname, lookup_flags, NULL);\n\n"
            "\t\tif (IS_ERR(df_fn)) {\n"
            "\t\t\terror = PTR_ERR(df_fn);\n"
            "\t\t} else if (df_should_filter_path_at(AT_FDCWD, df_fn->name)) {\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t\treturn -ENOENT;\n"
            "\t\t} else {\n"
            "\t\t\terror = filename_lookup(AT_FDCWD, df_fn, lookup_flags, &path, NULL);\n"
            "\t\t\tputname(df_fn);\n"
            "\t\t}\n"
            "\t}"
        ),
        "df_should_filter_path_at(AT_FDCWD, df_fn->name)",
    )
    hits.append("user_statfs_filter")
    write_unix(p, text)
    return hits


def patch_fs_d_path(root: Path) -> list[str]:
    rel = "fs/d_path.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/prefetch.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "sys_getcwd_prop_rewrite",
        (
            "\t\tlen = PATH_MAX - b.len;\n"
            "\t\tif (unlikely(len > PATH_MAX))\n"
            "\t\t\terror = -ENAMETOOLONG;\n"
            "\t\telse if (unlikely(len > size))\n"
            "\t\t\terror = -ERANGE;\n"
            "\t\telse if (copy_to_user(buf, b.buf, len))\n"
            "\t\t\terror = -EFAULT;\n"
            "\t\telse\n"
            "\t\t\terror = len;"
        ),
        (
            "\t\tlen = PATH_MAX - b.len;\n"
            "\t\tif (unlikely(len > PATH_MAX)) {\n"
            "\t\t\terror = -ENAMETOOLONG;\n"
            "\t\t} else {\n"
            "\t\t\tchar *df_rewritten = NULL;\n"
            "\t\t\tsize_t df_len = 0;\n"
            "\t\t\tint df_rc = df_rewrite_prop_path_dup(b.buf, &df_rewritten, &df_len);\n\n"
            "\t\t\tif (df_rc < 0) {\n"
            "\t\t\t\terror = df_rc;\n"
            "\t\t\t} else if (df_rc > 0) {\n"
            "\t\t\t\tif (unlikely(df_len + 1 > size))\n"
            "\t\t\t\t\terror = -ERANGE;\n"
            "\t\t\t\telse if (copy_to_user(buf, df_rewritten, df_len + 1))\n"
            "\t\t\t\t\terror = -EFAULT;\n"
            "\t\t\t\telse\n"
            "\t\t\t\t\terror = (int)(df_len + 1);\n"
            "\t\t\t\tkfree(df_rewritten);\n"
            "\t\t\t} else if (unlikely(len > size)) {\n"
            "\t\t\t\terror = -ERANGE;\n"
            "\t\t\t} else if (copy_to_user(buf, b.buf, len)) {\n"
            "\t\t\t\terror = -EFAULT;\n"
            "\t\t\t} else {\n"
            "\t\t\t\terror = len;\n"
            "\t\t\t}\n"
            "\t\t}"
        ),
        "df_rewrite_prop_path_dup(b.buf",
    )
    write_unix(p, text)
    return ["include", "sys_getcwd_prop_rewrite"]


def patch_fs_exec(root: Path) -> list[str]:
    rel = "fs/exec.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uaccess.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "do_open_execat_filter",
        "static struct file *do_open_execat(int fd, struct filename *name, int flags)",
        "struct file *open_exec(const char *name)",
        "\tfile = do_filp_open(fd, name, &open_exec_flags);",
        (
            "\tif (!IS_ERR_OR_NULL(name) && df_should_filter_path_at(fd, name->name))\n"
            "\t\treturn ERR_PTR(-ENOENT);\n\n"
            "\tfile = do_filp_open(fd, name, &open_exec_flags);"
        ),
        "df_should_filter_path_at(fd, name->name)",
    )
    write_unix(p, text)
    return ["include", "do_open_execat_filter"]


def patch_fs_xattr(root: Path) -> list[str]:
    rel = "fs/xattr.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/uaccess.h>", "#include <linux/df_kernel.h>")
    xattr_old = "\terror = user_path_at(AT_FDCWD, pathname, lookup_flags, &path);"
    xattr_new = (
        "\t{\n"
        "\t\tstruct filename *df_fn = getname_flags(pathname, lookup_flags, NULL);\n\n"
        "\t\tif (IS_ERR(df_fn)) {\n"
        "\t\t\terror = PTR_ERR(df_fn);\n"
        "\t\t} else if (df_should_filter_path_at(AT_FDCWD, df_fn->name)) {\n"
        "\t\t\tputname(df_fn);\n"
        "\t\t\treturn -ENOENT;\n"
        "\t\t} else {\n"
        "\t\t\terror = filename_lookup(AT_FDCWD, df_fn, lookup_flags, &path, NULL);\n"
        "\t\t\tputname(df_fn);\n"
        "\t\t}\n"
        "\t}"
    )
    text = replace_in_function(
        text,
        rel,
        "path_setxattr_filter",
        "static int path_setxattr(const char __user *pathname,",
        "SYSCALL_DEFINE5(setxattr,",
        xattr_old,
        xattr_new,
        "df_should_filter_path_at(AT_FDCWD, df_fn->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "path_getxattr_filter",
        "static ssize_t path_getxattr(const char __user *pathname,",
        "SYSCALL_DEFINE4(getxattr,",
        xattr_old,
        xattr_new,
        "df_should_filter_path_at(AT_FDCWD, df_fn->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "path_listxattr_filter",
        "static ssize_t path_listxattr(const char __user *pathname, char __user *list,",
        "SYSCALL_DEFINE3(listxattr,",
        xattr_old,
        xattr_new,
        "df_should_filter_path_at(AT_FDCWD, df_fn->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "path_removexattr_filter",
        "static int path_removexattr(const char __user *pathname,",
        "SYSCALL_DEFINE2(removexattr,",
        xattr_old,
        xattr_new,
        "df_should_filter_path_at(AT_FDCWD, df_fn->name)",
    )
    write_unix(p, text)
    return [
        "include",
        "path_setxattr_filter",
        "path_getxattr_filter",
        "path_listxattr_filter",
        "path_removexattr_filter",
    ]


def patch_net_rtnetlink(root: Path) -> list[str]:
    rel = "net/core/rtnetlink.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/if_bridge.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "rtnl_dump_ifinfo_net_hide",
        "static int rtnl_dump_ifinfo(struct sk_buff *skb, struct netlink_callback *cb)",
        "out:\n\terr = skb->len;",
        "\t\thlist_for_each_entry(dev, head, index_hlist) {\n",
        (
            "\t\thlist_for_each_entry(dev, head, index_hlist) {\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "rtnl_getlink_net_hide",
        "static int rtnl_getlink(struct sk_buff *skb, struct nlmsghdr *nlh,",
        "static int rtnl_alt_ifname(",
        "\terr = -ENODEV;\n\tif (dev == NULL)\n\t\tgoto out;",
        (
            "\terr = -ENODEV;\n"
            "\tif (dev == NULL || df_should_hide_netdev_current(dev->name))\n"
            "\t\tgoto out;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "rtnl_stats_get_net_hide",
        "static int rtnl_stats_get(struct sk_buff *skb, struct nlmsghdr *nlh,",
        "static int rtnl_stats_dump(",
        "\tif (!dev)\n\t\treturn -ENODEV;",
        (
            "\tif (!dev || df_should_hide_netdev_current(dev->name))\n"
            "\t\treturn -ENODEV;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "rtnl_stats_dump_net_hide",
        "static int rtnl_stats_dump(struct sk_buff *skb, struct netlink_callback *cb)",
        "void rtnl_offload_xstats_notify(",
        "\t\t\tif (idx < s_idx)\n\t\t\t\tgoto cont;\n\t\t\terr = rtnl_fill_statsinfo(",
        (
            "\t\t\tif (idx < s_idx)\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\terr = rtnl_fill_statsinfo("
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    write_unix(p, text)
    return [
        "include",
        "rtnl_dump_ifinfo_net_hide",
        "rtnl_getlink_net_hide",
        "rtnl_stats_get_net_hide",
        "rtnl_stats_dump_net_hide",
    ]


def patch_net_procfs(root: Path) -> list[str]:
    rel = "net/core/net-procfs.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/wext.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "dev_seq_show_net_hide",
        "static int dev_seq_show(struct seq_file *seq, void *v)",
        "static u32 softnet_backlog_len(",
        "\telse\n\t\tdev_seq_printf_stats(seq, v);",
        (
            "\telse if (!df_should_hide_netdev_current(((struct net_device *)v)->name))\n"
            "\t\tdev_seq_printf_stats(seq, v);"
        ),
        "df_should_hide_netdev_current(",
    )
    hits = ["include", "dev_seq_show_net_hide"]
    if "static int softnet_seq_show(struct seq_file *seq, void *v)" in text:
        text = replace_in_function(
            text,
            rel,
            "softnet_seq_show_skip_cpu",
            "static int softnet_seq_show(struct seq_file *seq, void *v)",
            "static const struct seq_operations dev_seq_ops =",
            "\t/* the index is the CPU id owing this sd.",
            (
                "\tif (df_stat_skip_cpu((unsigned int)seq->index))\n"
                "\t\treturn 0;\n\n"
                "\t/* the index is the CPU id owing this sd."
            ),
            "df_stat_skip_cpu(",
        )
        hits.append("softnet_seq_show_skip_cpu")
    text = replace_in_function(
        text,
        rel,
        "dev_mc_seq_show_net_hide",
        "static int dev_mc_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations dev_mc_seq_ops =",
        "\tif (v == SEQ_START_TOKEN)\n\t\treturn 0;",
        (
            "\tif (v == SEQ_START_TOKEN)\n"
            "\t\treturn 0;\n\n"
            "\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\treturn 0;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    hits.append("dev_mc_seq_show_net_hide")
    write_unix(p, text)
    return hits


def patch_net_fib_rules(root: Path) -> list[str]:
    rel = "net/core/fib_rules.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/fib_rules.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "dump_rules_net_hide",
        "static int dump_rules(struct sk_buff *skb, struct netlink_callback *cb,",
        "static int fib_valid_dumprule_req(",
        "\t\tif (idx < cb->args[1])\n\t\t\tgoto skip;",
        (
            "\t\tif (idx < cb->args[1])\n"
            "\t\t\tgoto skip;\n\n"
            "\t\tif ((rule->iifname[0] && df_should_hide_netdev_current(rule->iifname)) ||\n"
            "\t\t    (rule->oifname[0] && df_should_hide_netdev_current(rule->oifname)))\n"
            "\t\t\tgoto skip;"
        ),
        "df_should_hide_netdev_current(rule->iifname)",
    )
    write_unix(p, text)
    return ["include", "dump_rules_net_hide"]


def patch_net_ipv4_route(root: Path) -> list[str]:
    rel = "net/ipv4/route.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/lwtunnel.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "inet_rtm_getroute_iif_hide",
        "static int inet_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "void ip_rt_multicast_event(",
        "\t\tdev = dev_get_by_index_rcu(net, iif);\n\t\tif (!dev) {\n\t\t\terr = -ENODEV;\n\t\t\tgoto errout_rcu;\n\t\t}",
        (
            "\t\tdev = dev_get_by_index_rcu(net, iif);\n"
            "\t\tif (!dev || df_should_hide_netdev_current(dev->name)) {\n"
            "\t\t\terr = -ENODEV;\n"
            "\t\t\tgoto errout_rcu;\n"
            "\t\t}"
        ),
        "!dev || df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet_rtm_getroute_oif_hide",
        "static int inet_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "void ip_rt_multicast_event(",
        "\tif (err)\n\t\tgoto errout_rcu;\n\n\tif (rtm->rtm_flags & RTM_F_NOTIFY)",
        (
            "\tif (err)\n"
            "\t\tgoto errout_rcu;\n\n"
            "\tif (rt && rt->dst.dev && df_should_hide_netdev_current(rt->dst.dev->name)) {\n"
            "\t\terr = -ENETUNREACH;\n"
            "\t\tgoto errout_rcu;\n"
            "\t}\n"
            "\tif (res.fi) {\n"
            "\t\tunsigned int df_nhsel, df_nhs = fib_info_num_path(res.fi);\n\n"
            "\t\tfor (df_nhsel = 0; df_nhsel < df_nhs; df_nhsel++) {\n"
            "\t\t\tstruct fib_nh_common *df_nhc = fib_info_nhc(res.fi, df_nhsel);\n\n"
            "\t\t\tif (df_nhc && df_nhc->nhc_dev &&\n"
            "\t\t\t    df_should_hide_netdev_current(df_nhc->nhc_dev->name)) {\n"
            "\t\t\t\terr = -ENETUNREACH;\n"
            "\t\t\t\tgoto errout_rcu;\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n\n"
            "\tif (rtm->rtm_flags & RTM_F_NOTIFY)"
        ),
        "df_should_hide_netdev_current(rt->dst.dev->name)",
    )
    write_unix(p, text)
    return ["include", "inet_rtm_getroute_iif_hide", "inet_rtm_getroute_oif_hide"]


def patch_net_igmp(root: Path) -> list[str]:
    rel = "net/ipv4/igmp.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/igmp.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "igmp_mc_seq_show_net_hide",
        "static int igmp_mc_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations igmp_mc_seq_ops =",
        "\t\tchar   *querier;\n\t\tlong delta;",
        (
            "\t\tchar   *querier;\n"
            "\t\tlong delta;\n\n"
            "\t\tif (state->dev && df_should_hide_netdev_current(state->dev->name))\n"
            "\t\t\treturn 0;"
        ),
        "df_should_hide_netdev_current(state->dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "igmp_mcf_seq_show_net_hide",
        "static int igmp_mcf_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations igmp_mcf_seq_ops =",
        "\t} else {\n\t\tseq_printf(seq,",
        (
            "\t} else {\n"
            "\t\tif (state->dev && df_should_hide_netdev_current(state->dev->name))\n"
            "\t\t\treturn 0;\n"
            "\t\tseq_printf(seq,"
        ),
        "df_should_hide_netdev_current(state->dev->name)",
    )
    write_unix(p, text)
    return ["include", "igmp_mc_seq_show_net_hide", "igmp_mcf_seq_show_net_hide"]


def patch_net_ipv6_mcast(root: Path) -> list[str]:
    rel = "net/ipv6/mcast.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/proc_fs.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "igmp6_mc_seq_show_net_hide",
        "static int igmp6_mc_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations igmp6_mc_seq_ops =",
        "\tstruct igmp6_mc_iter_state *state = igmp6_mc_seq_private(seq);",
        (
            "\tstruct igmp6_mc_iter_state *state = igmp6_mc_seq_private(seq);\n\n"
            "\tif (state->dev && df_should_hide_netdev_current(state->dev->name))\n"
            "\t\treturn 0;"
        ),
        "df_should_hide_netdev_current(state->dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "igmp6_mcf_seq_show_net_hide",
        "static int igmp6_mcf_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations igmp6_mcf_seq_ops =",
        "\t} else {\n\t\tseq_printf(seq,",
        (
            "\t} else {\n"
            "\t\tif (state->dev && df_should_hide_netdev_current(state->dev->name))\n"
            "\t\t\treturn 0;\n"
            "\t\tseq_printf(seq,"
        ),
        "df_should_hide_netdev_current(state->dev->name)",
    )
    write_unix(p, text)
    return ["include", "igmp6_mc_seq_show_net_hide", "igmp6_mcf_seq_show_net_hide"]


def patch_net_devinet(root: Path) -> list[str]:
    rel = "net/ipv4/devinet.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/ip_fib.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "devinet_ioctl_net_hide",
        "int devinet_ioctl(struct net *net, unsigned int cmd, struct ifreq *ifr)",
        "int inet_gifconf(",
        "\tdev = __dev_get_by_name(net, ifr->ifr_name);\n\tif (!dev)\n\t\tgoto done;",
        (
            "\tdev = __dev_get_by_name(net, ifr->ifr_name);\n"
            "\tif (!dev || df_should_hide_netdev_current(dev->name))\n"
            "\t\tgoto done;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet_dump_ifaddr_single_hide",
        "static int inet_dump_ifaddr(struct sk_buff *skb, struct netlink_callback *cb)",
        "static void rtmsg_ifa(",
        "\t\t\tdev = __dev_get_by_index(tgt_net, fillargs.ifindex);\n\t\t\tif (!dev) {",
        (
            "\t\t\tdev = __dev_get_by_index(tgt_net, fillargs.ifindex);\n"
            "\t\t\tif (!dev || df_should_hide_netdev_current(dev->name)) {"
        ),
        "!dev || df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet_dump_ifaddr_loop_hide",
        "static int inet_dump_ifaddr(struct sk_buff *skb, struct netlink_callback *cb)",
        "static void rtmsg_ifa(",
        "\t\thlist_for_each_entry_rcu(dev, head, index_hlist) {\n",
        (
            "\t\thlist_for_each_entry_rcu(dev, head, index_hlist) {\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
        ),
        "goto cont;\n\t\t\tif (idx < s_idx)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet_netconf_get_devconf_net_hide",
        "static int inet_netconf_get_devconf(struct sk_buff *in_skb,",
        "static int inet_netconf_dump_devconf(",
        (
            "\t\tdev = __dev_get_by_index(net, ifindex);\n"
            "\t\tif (!dev)\n"
            "\t\t\tgoto errout;\n"
            "\t\tin_dev = __in_dev_get_rtnl(dev);"
        ),
        (
            "\t\tdev = __dev_get_by_index(net, ifindex);\n"
            "\t\tif (!dev)\n"
            "\t\t\tgoto errout;\n"
            "\t\tif (df_should_hide_netdev_current(dev->name)) {\n"
            "\t\t\terr = -ENODEV;\n"
            "\t\t\tgoto errout;\n"
            "\t\t}\n"
            "\t\tin_dev = __in_dev_get_rtnl(dev);"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet_netconf_dump_devconf_net_hide",
        "static int inet_netconf_dump_devconf(struct sk_buff *skb,",
        "static void devinet_copy_dflt_conf(",
        "\t\t\tif (idx < s_idx)\n\t\t\t\tgoto cont;\n\t\t\tin_dev = __in_dev_get_rcu(dev);",
        (
            "\t\t\tif (idx < s_idx)\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tin_dev = __in_dev_get_rcu(dev);"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    write_unix(p, text)
    return [
        "include",
        "devinet_ioctl_net_hide",
        "inet_dump_ifaddr_single_hide",
        "inet_dump_ifaddr_loop_hide",
        "inet_netconf_get_devconf_net_hide",
        "inet_netconf_dump_devconf_net_hide",
    ]


def patch_net_fib_trie(root: Path) -> list[str]:
    rel = "net/ipv4/fib_trie.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/export.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "fib_route_seq_show_net_hide",
        "static int fib_route_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations fib_route_seq_ops =",
        "\t\tif (fa->tb_id != tb->tb_id)\n\t\t\tcontinue;\n\n\t\tseq_setwidth(seq, 127);",
        (
            "\t\tif (fa->tb_id != tb->tb_id)\n"
            "\t\t\tcontinue;\n\n"
            "\t\tif (fi) {\n"
            "\t\t\tunsigned int df_nhsel, df_nhs = fib_info_num_path(fi);\n"
            "\t\t\tbool df_hide = false;\n\n"
            "\t\t\tfor (df_nhsel = 0; df_nhsel < df_nhs; df_nhsel++) {\n"
            "\t\t\t\tstruct fib_nh_common *df_nhc = fib_info_nhc(fi, df_nhsel);\n\n"
            "\t\t\t\tif (df_nhc && df_nhc->nhc_dev &&\n"
            "\t\t\t\t    df_should_hide_netdev_current(df_nhc->nhc_dev->name)) {\n"
            "\t\t\t\t\tdf_hide = true;\n"
            "\t\t\t\t\tbreak;\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tif (df_hide)\n"
            "\t\t\t\tcontinue;\n"
            "\t\t}\n\n"
            "\t\tseq_setwidth(seq, 127);"
        ),
        "df_should_hide_netdev_current(df_nhc->nhc_dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "fn_trie_dump_leaf_net_hide",
        "static int fn_trie_dump_leaf(struct key_vector *l, struct fib_table *tb,",
        "int fib_table_dump(",
        "\t\tif (tb->tb_id != fa->tb_id)\n\t\t\tgoto next;",
        (
            "\t\tif (tb->tb_id != fa->tb_id)\n"
            "\t\t\tgoto next;\n\n"
            "\t\tif (fi) {\n"
            "\t\t\tunsigned int df_nhsel, df_nhs = fib_info_num_path(fi);\n"
            "\t\t\tbool df_hide = false;\n\n"
            "\t\t\tfor (df_nhsel = 0; df_nhsel < df_nhs; df_nhsel++) {\n"
            "\t\t\t\tstruct fib_nh_common *df_nhc = fib_info_nhc(fi, df_nhsel);\n\n"
            "\t\t\t\tif (df_nhc && df_nhc->nhc_dev &&\n"
            "\t\t\t\t    df_should_hide_netdev_current(df_nhc->nhc_dev->name)) {\n"
            "\t\t\t\t\tdf_hide = true;\n"
            "\t\t\t\t\tbreak;\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tif (df_hide)\n"
            "\t\t\t\tgoto next;\n"
            "\t\t}"
        ),
        "df_should_hide_netdev_current(df_nhc->nhc_dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "fib_trie_seq_show_net_hide",
        "static int fib_trie_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations fib_trie_seq_ops =",
        (
            "\t\t__be32 val = htonl(n->key);\n"
            "\t\tstruct fib_alias *fa;\n\n"
            "\t\tseq_indent(seq, iter->depth);\n"
            "\t\tseq_printf(seq, \"  |-- %pI4\\n\", &val);\n\n"
            "\t\thlist_for_each_entry_rcu(fa, &n->leaf, fa_list) {\n"
            "\t\t\tchar buf1[32], buf2[32];"
        ),
        (
            "\t\t__be32 val = htonl(n->key);\n"
            "\t\tstruct fib_alias *fa;\n"
            "\t\tbool df_printed = false;\n\n"
            "\t\thlist_for_each_entry_rcu(fa, &n->leaf, fa_list) {\n"
            "\t\t\tstruct fib_info *fi = fa->fa_info;\n"
            "\t\t\tchar buf1[32], buf2[32];\n\n"
            "\t\t\tif (fi) {\n"
            "\t\t\t\tunsigned int df_nhsel, df_nhs = fib_info_num_path(fi);\n"
            "\t\t\t\tbool df_hide = false;\n\n"
            "\t\t\t\tfor (df_nhsel = 0; df_nhsel < df_nhs; df_nhsel++) {\n"
            "\t\t\t\t\tstruct fib_nh_common *df_nhc = fib_info_nhc(fi, df_nhsel);\n\n"
            "\t\t\t\t\tif (df_nhc && df_nhc->nhc_dev &&\n"
            "\t\t\t\t\t    df_should_hide_netdev_current(df_nhc->nhc_dev->name)) {\n"
            "\t\t\t\t\t\tdf_hide = true;\n"
            "\t\t\t\t\t\tbreak;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t}\n"
            "\t\t\t\tif (df_hide)\n"
            "\t\t\t\t\tcontinue;\n"
            "\t\t\t}\n"
            "\t\t\tif (!df_printed) {\n"
            "\t\t\t\tseq_indent(seq, iter->depth);\n"
            "\t\t\t\tseq_printf(seq, \"  |-- %pI4\\n\", &val);\n"
            "\t\t\t\tdf_printed = true;\n"
            "\t\t\t}"
        ),
        "df_should_hide_netdev_current(df_nhc->nhc_dev->name)",
    )
    write_unix(p, text)
    return [
        "include",
        "fib_route_seq_show_net_hide",
        "fn_trie_dump_leaf_net_hide",
        "fib_trie_seq_show_net_hide",
    ]


def patch_net_arp(root: Path) -> list[str]:
    rel = "net/ipv4/arp.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/netfilter_arp.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "arp_format_neigh_net_hide",
        "static void arp_format_neigh_entry(struct seq_file *seq,",
        "static void arp_format_pneigh_entry(",
        "\tstruct net_device *dev = n->dev;\n\tint hatype = dev->type;",
        (
            "\tstruct net_device *dev = n->dev;\n"
            "\tint hatype = dev->type;\n\n"
            "\tif (dev && df_should_hide_netdev_current(dev->name))\n"
            "\t\treturn;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "arp_format_pneigh_net_hide",
        "static void arp_format_pneigh_entry(struct seq_file *seq,",
        "static int arp_seq_show(",
        "\tstruct net_device *dev = n->dev;\n\tint hatype = dev ? dev->type : 0;\n\tchar tbuf[16];",
        (
            "\tstruct net_device *dev = n->dev;\n"
            "\tint hatype = dev ? dev->type : 0;\n"
            "\tchar tbuf[16];\n\n"
            "\tif (dev && df_should_hide_netdev_current(dev->name))\n"
            "\t\treturn;"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    write_unix(p, text)
    return ["include", "arp_format_neigh_net_hide", "arp_format_pneigh_net_hide"]


def patch_net_addrconf(root: Path) -> list[str]:
    rel = "net/ipv6/addrconf.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <linux/capability.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "if6_seq_show_net_hide",
        "static int if6_seq_show(struct seq_file *seq, void *v)",
        "static const struct seq_operations if6_seq_ops =",
        "\tstruct inet6_ifaddr *ifp = (struct inet6_ifaddr *)v;",
        (
            "\tstruct inet6_ifaddr *ifp = (struct inet6_ifaddr *)v;\n"
            "\tif (ifp->idev && ifp->idev->dev &&\n"
            "\t    df_should_hide_netdev_current(ifp->idev->dev->name))\n"
            "\t\treturn 0;"
        ),
        "df_should_hide_netdev_current(ifp->idev->dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_dump_addr_single_hide",
        "static int inet6_dump_addr(struct sk_buff *skb, struct netlink_callback *cb,",
        "static int inet6_dump_ifaddr(",
        "\t\t\tdev = __dev_get_by_index(tgt_net, fillargs.ifindex);\n\t\t\tif (!dev) {",
        (
            "\t\t\tdev = __dev_get_by_index(tgt_net, fillargs.ifindex);\n"
            "\t\t\tif (!dev || df_should_hide_netdev_current(dev->name)) {"
        ),
        "!dev || df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_dump_addr_loop_hide",
        "static int inet6_dump_addr(struct sk_buff *skb, struct netlink_callback *cb,",
        "static int inet6_dump_ifaddr(",
        "\t\thlist_for_each_entry_rcu(dev, head, index_hlist) {\n",
        (
            "\t\thlist_for_each_entry_rcu(dev, head, index_hlist) {\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
        ),
        "goto cont;\n\t\t\tif (idx < s_idx)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_netconf_get_devconf_net_hide",
        "static int inet6_netconf_get_devconf(struct sk_buff *in_skb,",
        "static u32 inet6_base_seq(",
        (
            "\t\tdev = dev_get_by_index(net, ifindex);\n"
            "\t\tif (!dev)\n"
            "\t\t\treturn -EINVAL;\n"
            "\t\tin6_dev = in6_dev_get(dev);"
        ),
        (
            "\t\tdev = dev_get_by_index(net, ifindex);\n"
            "\t\tif (!dev)\n"
            "\t\t\treturn -EINVAL;\n"
            "\t\tif (df_should_hide_netdev_current(dev->name)) {\n"
            "\t\t\terr = -ENODEV;\n"
            "\t\t\tgoto errout;\n"
            "\t\t}\n"
            "\t\tin6_dev = in6_dev_get(dev);"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_netconf_dump_devconf_net_hide",
        "static int inet6_netconf_dump_devconf(struct sk_buff *skb,",
        "static void dev_forward_change(",
        "\t\t\tif (idx < s_idx)\n\t\t\t\tgoto cont;\n\t\t\tidev = __in6_dev_get(dev);",
        (
            "\t\t\tif (idx < s_idx)\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tidev = __in6_dev_get(dev);"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_rtm_getaddr_net_hide",
        "static int inet6_rtm_getaddr(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "static void inet6_ifa_notify(",
        (
            "\tif (ifm->ifa_index)\n"
            "\t\tdev = dev_get_by_index(tgt_net, ifm->ifa_index);\n\n"
            "\tifa = ipv6_get_ifaddr(tgt_net, addr, dev, 1);\n"
            "\tif (!ifa) {\n"
            "\t\terr = -EADDRNOTAVAIL;\n"
            "\t\tgoto errout;\n"
            "\t}"
        ),
        (
            "\tif (ifm->ifa_index) {\n"
            "\t\tdev = dev_get_by_index(tgt_net, ifm->ifa_index);\n"
            "\t\tif (dev && df_should_hide_netdev_current(dev->name)) {\n"
            "\t\t\terr = -ENODEV;\n"
            "\t\t\tgoto errout;\n"
            "\t\t}\n"
            "\t}\n\n"
            "\tifa = ipv6_get_ifaddr(tgt_net, addr, dev, 1);\n"
            "\tif (!ifa) {\n"
            "\t\terr = -EADDRNOTAVAIL;\n"
            "\t\tgoto errout;\n"
            "\t}\n"
            "\tif (ifa->idev && ifa->idev->dev &&\n"
            "\t    df_should_hide_netdev_current(ifa->idev->dev->name)) {\n"
            "\t\terr = -EADDRNOTAVAIL;\n"
            "\t\tgoto errout_ifa;\n"
            "\t}"
        ),
        "df_should_hide_netdev_current(ifa->idev->dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_dump_ifinfo_net_hide",
        "static int inet6_dump_ifinfo(struct sk_buff *skb, struct netlink_callback *cb)",
        "void inet6_ifinfo_notify(",
        "\t\t\tif (idx < s_idx)\n\t\t\t\tgoto cont;\n\t\t\tidev = __in6_dev_get(dev);",
        (
            "\t\t\tif (idx < s_idx)\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\t\tgoto cont;\n"
            "\t\t\tidev = __in6_dev_get(dev);"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    write_unix(p, text)
    return [
        "include",
        "if6_seq_show_net_hide",
        "inet6_dump_addr_single_hide",
        "inet6_dump_addr_loop_hide",
        "inet6_netconf_get_devconf_net_hide",
        "inet6_netconf_dump_devconf_net_hide",
        "inet6_rtm_getaddr_net_hide",
        "inet6_dump_ifinfo_net_hide",
    ]


def patch_net_dev_ioctl(root: Path) -> list[str]:
    rel = "net/core/dev_ioctl.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/wext.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "dev_ifname_net_hide",
        "static int dev_ifname(struct net *net, struct ifreq *ifr)",
        "int dev_ifconf(",
        "\tifr->ifr_name[IFNAMSIZ-1] = 0;\n\treturn netdev_get_name(net, ifr->ifr_name, ifr->ifr_ifindex);",
        (
            "\tint ret;\n"
            "\tifr->ifr_name[IFNAMSIZ-1] = 0;\n"
            "\tret = netdev_get_name(net, ifr->ifr_name, ifr->ifr_ifindex);\n"
            "\tif (!ret && df_should_hide_netdev_current(ifr->ifr_name)) {\n"
            "\t\tifr->ifr_name[0] = '\\0';\n"
            "\t\treturn -ENODEV;\n"
            "\t}\n"
            "\treturn ret;"
        ),
        "df_should_hide_netdev_current(ifr->ifr_name)",
    )
    text = replace_in_function(
        text,
        rel,
        "dev_ifconf_net_hide",
        "int dev_ifconf(struct net *net, struct ifconf __user *uifc)",
        "static int dev_getifmap(",
        "\tfor_each_netdev(net, dev) {\n",
        (
            "\tfor_each_netdev(net, dev) {\n"
            "\t\tif (df_should_hide_netdev_current(dev->name))\n"
            "\t\t\tcontinue;\n"
        ),
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "dev_ifsioc_locked_net_hide",
        "static int dev_ifsioc_locked(struct net *net, struct ifreq *ifr, unsigned int cmd)",
        "static int dev_eth_ioctl(",
        "\tif (!dev)\n\t\treturn -ENODEV;",
        "\tif (!dev || df_should_hide_netdev_current(dev->name))\n\t\treturn -ENODEV;",
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "dev_ifsioc_net_hide",
        "static int dev_ifsioc(struct net *net, struct ifreq *ifr, void __user *data,",
        "void dev_load(",
        "\tif (!dev)\n\t\treturn -ENODEV;",
        "\tif (!dev || df_should_hide_netdev_current(dev->name))\n\t\treturn -ENODEV;",
        "df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "dev_ioctl_hwaddr_net_hide",
        "int dev_ioctl(struct net *net, unsigned int cmd, struct ifreq *ifr,",
        "\tcase SIOCGIFFLAGS:",
        "\tcase SIOCGIFHWADDR:\n\t\tdev_load(net, ifr->ifr_name);",
        (
            "\tcase SIOCGIFHWADDR:\n"
            "\t\tif (df_should_hide_netdev_current(ifr->ifr_name)) {\n"
            "\t\t\tif (colon)\n"
            "\t\t\t\t*colon = ':';\n"
            "\t\t\treturn -ENODEV;\n"
            "\t\t}\n"
            "\t\tdev_load(net, ifr->ifr_name);"
        ),
        "df_should_hide_netdev_current(ifr->ifr_name)",
    )
    text = replace_in_function(
        text,
        rel,
        "dev_ioctl_ethtool_net_hide",
        "\tcase SIOCETHTOOL:\n",
        "\tcase SIOCGMIIPHY:\n",
        "\tcase SIOCETHTOOL:\n\t\tdev_load(net, ifr->ifr_name);",
        (
            "\tcase SIOCETHTOOL:\n"
            "\t\tif (df_should_hide_netdev_current(ifr->ifr_name)) {\n"
            "\t\t\tif (colon)\n"
            "\t\t\t\t*colon = ':';\n"
            "\t\t\treturn -ENODEV;\n"
            "\t\t}\n"
            "\t\tdev_load(net, ifr->ifr_name);"
        ),
        "df_should_hide_netdev_current(ifr->ifr_name)",
    )
    write_unix(p, text)
    return [
        "include",
        "dev_ifname_net_hide",
        "dev_ifconf_net_hide",
        "dev_ifsioc_locked_net_hide",
        "dev_ifsioc_net_hide",
        "dev_ioctl_hwaddr_net_hide",
        "dev_ioctl_ethtool_net_hide",
    ]


def patch_net_ipv6_route(root: Path) -> list[str]:
    rel = "net/ipv6/route.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/lwtunnel.h>", "#include <linux/df_kernel.h>")
    text = replace_exact_once(
        text,
        rel,
        "df_is_hidden_netdev_fib6_helper",
        (
            "struct fib6_nh_exception_dump_walker {\n"
            "\tstruct rt6_rtnl_dump_arg *dump;"
        ),
        (
            "static int df_is_hidden_netdev_fib6_nh(struct fib6_nh *nh, void *arg)\n"
            "{\n"
            "\treturn (nh && nh->fib_nh_dev &&\n"
            "\t\tdf_should_hide_netdev_current(nh->fib_nh_dev->name)) ? 1 : 0;\n"
            "}\n\n"
            "static bool df_is_hidden_netdev_fib6(const struct fib6_info *f6i)\n"
            "{\n"
            "\tif (!f6i)\n"
            "\t\treturn false;\n"
            "\tif (f6i->nh)\n"
            "\t\treturn !!nexthop_for_each_fib6_nh(f6i->nh,\n"
            "\t\t\t\t\t\t  df_is_hidden_netdev_fib6_nh, NULL);\n"
            "\tif (f6i->fib6_nh->fib_nh_dev &&\n"
            "\t    df_should_hide_netdev_current(f6i->fib6_nh->fib_nh_dev->name))\n"
            "\t\treturn true;\n"
            "\tif (READ_ONCE(f6i->fib6_nsiblings)) {\n"
            "\t\tconst struct fib6_info *sibling;\n\n"
            "\t\trcu_read_lock();\n"
            "\t\tlist_for_each_entry_rcu(sibling, &f6i->fib6_siblings,\n"
            "\t\t\t\t\tfib6_siblings) {\n"
            "\t\t\tif (sibling->fib6_nh->fib_nh_dev &&\n"
            "\t\t\t    df_should_hide_netdev_current(sibling->fib6_nh->fib_nh_dev->name)) {\n"
            "\t\t\t\trcu_read_unlock();\n"
            "\t\t\t\treturn true;\n"
            "\t\t\t}\n"
            "\t\t\tif (!READ_ONCE(f6i->fib6_nsiblings))\n"
            "\t\t\t\tbreak;\n"
            "\t\t}\n"
            "\t\trcu_read_unlock();\n"
            "\t}\n"
            "\treturn false;\n"
            "}\n\n"
            "struct fib6_nh_exception_dump_walker {\n"
            "\tstruct rt6_rtnl_dump_arg *dump;"
        ),
        "df_is_hidden_netdev_fib6(",
    )
    text = replace_in_function(
        text,
        rel,
        "rt6_dump_route_net_hide",
        "int rt6_dump_route(struct fib6_info *rt, void *p_arg, unsigned int skip)",
        "static int inet6_rtm_getroute(",
        "\tif (rt == net->ipv6.fib6_null_entry)\n\t\treturn -1;",
        (
            "\tif (rt == net->ipv6.fib6_null_entry)\n"
            "\t\treturn -1;\n"
            "\tif (df_is_hidden_netdev_fib6(rt))\n"
            "\t\treturn -1;"
        ),
        "df_is_hidden_netdev_fib6(rt)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_rtm_getroute_iif_hide",
        "static int inet6_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "void inet6_rt_notify(",
        "\t\tdev = dev_get_by_index_rcu(net, iif);\n\t\tif (!dev) {\n\t\t\trcu_read_unlock();\n\t\t\terr = -ENODEV;\n\t\t\tgoto errout;\n\t\t}",
        (
            "\t\tdev = dev_get_by_index_rcu(net, iif);\n"
            "\t\tif (!dev || df_should_hide_netdev_current(dev->name)) {\n"
            "\t\t\trcu_read_unlock();\n"
            "\t\t\terr = -ENODEV;\n"
            "\t\t\tgoto errout;\n"
            "\t\t}"
        ),
        "!dev || df_should_hide_netdev_current(dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_rtm_getroute_oif_hide",
        "static int inet6_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "void inet6_rt_notify(",
        "\tif (rt == net->ipv6.ip6_null_entry) {\n\t\terr = rt->dst.error;\n\t\tip6_rt_put(rt);\n\t\tgoto errout;\n\t}",
        (
            "\tif (rt == net->ipv6.ip6_null_entry) {\n"
            "\t\terr = rt->dst.error;\n"
            "\t\tip6_rt_put(rt);\n"
            "\t\tgoto errout;\n"
            "\t}\n\n"
            "\tif (rt->dst.dev && df_should_hide_netdev_current(rt->dst.dev->name)) {\n"
            "\t\terr = -ENETUNREACH;\n"
            "\t\tip6_rt_put(rt);\n"
            "\t\tgoto errout;\n"
            "\t}"
        ),
        "df_should_hide_netdev_current(rt->dst.dev->name)",
    )
    text = replace_in_function(
        text,
        rel,
        "inet6_rtm_getroute_from_hide",
        "static int inet6_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh,",
        "void inet6_rt_notify(",
        "\tfrom = rcu_dereference(rt->from);\n\tif (from) {\n\t\tif (fibmatch)",
        (
            "\tfrom = rcu_dereference(rt->from);\n"
            "\tif (from) {\n"
            "\t\tif (df_is_hidden_netdev_fib6(from))\n"
            "\t\t\terr = -ENETUNREACH;\n"
            "\t\telse if (fibmatch)"
        ),
        "df_is_hidden_netdev_fib6(from)",
    )
    write_unix(p, text)
    return [
        "include",
        "df_is_hidden_netdev_fib6_helper",
        "rt6_dump_route_net_hide",
        "inet6_rtm_getroute_iif_hide",
        "inet6_rtm_getroute_oif_hide",
        "inet6_rtm_getroute_from_hide",
    ]


def patch_net_ip6_fib(root: Path) -> list[str]:
    rel = "net/ipv6/ip6_fib.c"
    p = root / rel
    text = read_unix(p)
    text = ensure_include(text, rel, "#include <net/ip6_route.h>", "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "ipv6_route_native_seq_show_net_hide",
        "static int ipv6_route_native_seq_show(struct seq_file *seq, void *v)",
        "static int ipv6_route_yield(",
        "\tif (rt->nh)\n\t\tfib6_nh = nexthop_fib6_nh(rt->nh);",
        (
            "\tif (rt->nh)\n"
            "\t\tfib6_nh = nexthop_fib6_nh(rt->nh);\n\n"
            "\tif (fib6_nh && fib6_nh->fib_nh_dev &&\n"
            "\t    df_should_hide_netdev_current(fib6_nh->fib_nh_dev->name)) {\n"
            "\t\titer->w.leaf = NULL;\n"
            "\t\treturn 0;\n"
            "\t}"
        ),
        "df_should_hide_netdev_current(fib6_nh->fib_nh_dev->name)",
    )
    write_unix(p, text)
    return ["include", "ipv6_route_native_seq_show_net_hide"]


def patch_kallsyms(root: Path) -> list[str]:
    rel = "scripts/kallsyms.c"
    p = root / rel
    text = read_unix(p)
    df_prefixes = [
        "df_enabled_key",
        "df_is_target_",
        "df_parse_cpu_index_after",
        "df_is_excess_cpu_path",
        "df_apply_",
        "df_proc_version_show",
        "df_proc_cmdline_show",
        "df_proc_bootconfig_show",
        "df_proc_text_blob_show",
        "df_adjust_",
        "df_ktime_to_host",
        "df_vvar_",
        "df_zap_vvar_",
        "df_idle_",
        "df_stat_",
        "df_biject",
        "df_tri_wave",
        "df_eval_",
        "df_batt_",
        "df_fmt_",
        "df_mask_",
        "df_norm_",
        "DF_",
        "sirq_w",
        "df_fill_boot_id",
        "df_has_blob_for_current",
        "df_seq_",
        "df_cpuinfo_",
        "df_meminfo_proc_show",
        "df_scale_meminfo_values",
        "df_map_",
        "df_dirent_",
        "df_getdents_",
        "df_should_hide_",
        "df_is_hidden_netdev_",
        "df_is_stable_fs_magic",
        "df_is_file_redir_",
        "df_is_proc_",
        "df_perturb_",
        "df_shift_ts",
        "df_kernfs_",
        "df_vfs_res_",
        "df_resolve_",
        "df_sync_",
        "df_should_filter_path_",
        "df_check_open_path_",
        "df_maybe_redirect_prop_",
        "df_rewrite_prop_path_",
        "df_reset_all_locked",
        "df_handle_sys_reboot",
        "df_mounts_",
        "df_on_uid_change",
        "df_on_comm_change",
        "df_remap_prop_vmas_current",
        "df_is_prop_",
        "df_add_prop_",
        "g_df_",
        "g_uname_",
        "g_proc_version",
        "g_uptime_offset_sec",
        "g_totalram_bytes",
        "g_storage_",
        "g_target_cpu_cores",
        "g_anti_homo_",
        "g_net_hide_",
        "g_battery_",
        "g_v4_opts",
        "g_prop_only_",
        "g_boot_id",
        "g_blobs",
        "g_sysfs_",
        "g_path_rule",
        "g_prop_dir",
        "g_file_redir",
        "g_hit_",
        "df_auth_",
        "g_auth_",
        "df_register_",
        "df_sha",
        "df_ed25519_",
        "df_apk_",
        "df_parse_",
        "df_next_tok",
        "df_b64_",
        "df_hex_",
        "df_le",
        "df_extract_pkg_",
        "df_find_task_",
        "df_rotr32",
        "fe_",
        "ge_",
        "sc_",
        "slide",
        "Bi",
        "sqrtm1",
        "consttime_equal",
        "load_3",
        "load_4",
    ]
    extra_lines = "\n".join(f'\t\t"{sym}",' for sym in df_prefixes)
    text = replace_exact_once(
        text,
        rel,
        "kallsyms_ignore_df_prefixes",
        '\t\t"__kcfi_typeid_",\t/* CFI type identifiers */\n\t\tNULL',
        '\t\t"__kcfi_typeid_",\t/* CFI type identifiers */\n' + extra_lines + "\n\t\tNULL",
        '"df_handle_sys_reboot"',
    )
    write_unix(p, text)
    return ["kallsyms_ignore_df_prefixes"]


def _find_ksu_file(root: Path, rel_under_ksu: str) -> Path | None:
    for cand in (
        root / "drivers" / "kernelsu" / rel_under_ksu,
        root.parent / "KernelSU" / "kernel" / rel_under_ksu,
    ):
        if cand.is_file():
            return cand
    return None


def patch_ksu_manager_headless(root: Path) -> list[str]:
    p = _find_ksu_file(root, "manager/manager.c")
    if p is None:
        return ["skipped(no_ksu)"]
    rel = "drivers/kernelsu/manager/manager.c"
    text = read_unix(p)
    text = replace_exact_once(
        text,
        rel,
        "headless_is_manager_appid",
        (
            "bool ksu_is_manager_appid(u16 appid)\n"
            "{\n"
            "    bool found = false;\n"
            "    struct ksu_manager_node *pos;\n\n"
            "    rcu_read_lock();\n"
            "    list_for_each_entry_rcu (pos, &ksu_manager_appid_list, list) {\n"
            "        if (pos->appid == appid) {\n"
            "            found = true;\n"
            "            break;\n"
            "        }\n"
            "    }\n"
            "    rcu_read_unlock();\n\n"
            "    return found;\n"
            "}"
        ),
        (
            "bool ksu_is_manager_appid(u16 appid)\n"
            "{\n"
            "    (void)appid;\n"
            "    return false;\n"
            "}"
        ),
        "/* df_headless_mgr */",
    )
    text = replace_exact_once(
        text,
        rel,
        "headless_is_manager_uid",
        (
            "bool ksu_is_manager_uid(u32 uid)\n"
            "{\n"
            "    u16 appid = uid % PER_USER_RANGE;\n\n"
            "    return ksu_is_manager_appid(appid);\n"
            "}"
        ),
        (
            "bool ksu_is_manager_uid(u32 uid)\n"
            "{\n"
            "    /* df_headless_mgr */\n"
            "    (void)uid;\n"
            "    return false;\n"
            "}"
        ),
        "/* df_headless_mgr */",
    )
    text = replace_in_function(
        text,
        rel,
        "headless_register_manager",
        "void ksu_register_manager(u32 uid, u8 signature_index)",
        "void ksu_unregister_manager(u32 uid)",
        "    if (ksu_is_manager_uid(uid))\n        return;",
        "    if (!ksu_is_manager_uid(uid))\n        return;",
        "if (!ksu_is_manager_uid(uid))",
    )
    write_unix(p, text)
    return ["headless_is_manager_appid", "headless_is_manager_uid", "headless_register_manager"]


def patch_ksu_allowlist_df_gate(root: Path) -> list[str]:
    p = _find_ksu_file(root, "policy/allowlist.c")
    if p is None:
        return ["skipped(no_ksu)"]
    rel = "drivers/kernelsu/policy/allowlist.c"
    text = read_unix(p)
    text = ensure_include(text, rel, '#include "policy/allowlist.h"', "#include <linux/df_kernel.h>")
    text = replace_in_function(
        text,
        rel,
        "df_gate_uid_granted_root",
        "bool ksu_is_uid_granted_root(uid_t uid)",
        "bool __ksu_is_allow_uid_for_current(uid_t uid)",
        "    return __ksu_is_allow_uid(uid);",
        "    return df_auth_allow_current_su(uid);",
        "df_auth_allow_current_su(uid)",
    )
    text = replace_in_function(
        text,
        rel,
        "df_gate_allow_uid_for_current",
        "bool __ksu_is_allow_uid_for_current(uid_t uid)",
        "bool ksu_uid_should_umount(uid_t uid)",
        (
            "    if (unlikely(uid == SHELL_UID) && !ksu_shell_su_allowed_for_current()) {\n"
            "        return false;\n"
            "    }\n"
            "    return ksu_is_uid_granted_root(uid);"
        ),
        (
            "    if (unlikely(uid == 0)) {\n"
            "        return is_ksu_domain();\n"
            "    }\n"
            "    return df_auth_allow_current_su(uid);"
        ),
        "df_auth_allow_current_su(uid)",
    )
    text = replace_in_function(
        text,
        rel,
        "df_register_escape_fn",
        "void __init ksu_allowlist_init(void)",
        "void __exit ksu_allowlist_exit(void)",
        "    init_default_profiles();",
        "    init_default_profiles();\n    df_register_ksu_escape(escape_with_root_profile);",
        "df_register_ksu_escape(escape_with_root_profile)",
    )
    write_unix(p, text)
    return ["include", "df_gate_uid_granted_root", "df_gate_allow_uid_for_current", "df_register_escape_fn"]


def install_sources(src_root: Path, kernel_common: Path) -> list[str]:
    files = [
        ("include/linux/df_kernel.h", "include/linux/df_kernel.h"),
        ("fs/df_kernel.c", "fs/df_kernel.c"),
        ("fs/df_crypto_ed25519.h", "fs/df_crypto_ed25519.h"),
        ("fs/df_kernel_auth.h", "fs/df_kernel_auth.h"),
    ]
    installed: list[str] = []
    for src_rel, dst_rel in files:
        s = src_root / src_rel
        if not s.is_file():
            raise FileNotFoundError(f"missing source: {s}")
        d = kernel_common / dst_rel
        write_unix(d, read_unix(s))
        installed.append(str(d))
    return installed


def main() -> int:
    ap = argparse.ArgumentParser(description="Apply df_kernel patches to Linux 6.1 GKI tree")
    ap.add_argument("kernel_common", help="Path to kernel common/ source root")
    ap.add_argument(
        "--src",
        default=None,
        help="Path to df_kernel source root containing include/linux/df_kernel.h and fs/df_kernel.c",
    )
    args = ap.parse_args()

    kernel_common = Path(args.kernel_common).resolve()
    src_root = Path(args.src).resolve() if args.src else Path(__file__).resolve().parent.parent

    if not kernel_common.is_dir():
        raise FileNotFoundError(f"kernel_common directory not found: {kernel_common}")

    copied = install_sources(src_root, kernel_common)
    print(f"[df_kernel] installed sources: {len(copied)} files")

    patchers = [
        ("fs/Makefile", patch_fs_makefile),
        ("kernel/reboot.c", patch_kernel_reboot),
        ("kernel/sys.c", patch_kernel_sys),
        ("kernel/utsname_sysctl.c", patch_utsname_sysctl),
        ("kernel/sched/core.c", patch_sched_core),
        ("kernel/time/posix-timers.c", patch_posix_timers),
        ("kernel/time/alarmtimer.c", patch_alarmtimer),
        ("kernel/futex/syscalls.c", patch_futex_syscalls),
        ("fs/timerfd.c", patch_fs_timerfd),
        ("arch/arm64/kernel/vdso.c", patch_arm64_vdso),
        ("lib/vdso/gettimeofday.c", patch_lib_vdso_gettimeofday),
        ("drivers/char/random.c", patch_random),
        ("fs/proc/cmdline.c", patch_proc_cmdline),
        ("fs/proc/bootconfig.c", patch_proc_bootconfig),
        ("fs/proc/version.c", patch_proc_version),
        ("fs/proc/cpuinfo.c", patch_proc_cpuinfo),
        ("fs/proc/meminfo.c", patch_proc_meminfo),
        ("fs/proc/uptime.c", patch_proc_uptime),
        ("fs/proc/stat.c", patch_proc_stat),
        ("fs/proc/array.c", patch_proc_array),
        ("fs/proc/base.c", patch_proc_base),
        ("fs/proc/fd.c", patch_proc_fd),
        ("fs/proc/task_mmu.c", patch_proc_task_mmu),
        ("fs/proc_namespace.c", patch_proc_namespace),
        ("fs/kernfs/file.c", patch_kernfs_file),
        ("fs/kernfs/dir.c", patch_kernfs_dir),
        ("fs/open.c", patch_fs_open),
        ("fs/readdir.c", patch_fs_readdir),
        ("fs/stat.c", patch_fs_stat),
        ("fs/statfs.c", patch_fs_statfs),
        ("fs/d_path.c", patch_fs_d_path),
        ("fs/exec.c", patch_fs_exec),
        ("fs/xattr.c", patch_fs_xattr),
        ("net/core/rtnetlink.c", patch_net_rtnetlink),
        ("net/core/net-procfs.c", patch_net_procfs),
        ("net/core/fib_rules.c", patch_net_fib_rules),
        ("net/ipv4/devinet.c", patch_net_devinet),
        ("net/ipv4/route.c", patch_net_ipv4_route),
        ("net/ipv4/fib_trie.c", patch_net_fib_trie),
        ("net/ipv4/arp.c", patch_net_arp),
        ("net/ipv4/igmp.c", patch_net_igmp),
        ("net/ipv6/addrconf.c", patch_net_addrconf),
        ("net/ipv6/route.c", patch_net_ipv6_route),
        ("net/ipv6/ip6_fib.c", patch_net_ip6_fib),
        ("net/ipv6/mcast.c", patch_net_ipv6_mcast),
        ("net/core/dev_ioctl.c", patch_net_dev_ioctl),
        ("drivers/kernelsu/manager/manager.c", patch_ksu_manager_headless),
        ("drivers/kernelsu/policy/allowlist.c", patch_ksu_allowlist_df_gate),
        ("scripts/kallsyms.c", patch_kallsyms),
    ]

    total_anchors = 0
    for rel, fn in patchers:
        hits = fn(kernel_common)
        total_anchors += len(hits)
        print(f"  OK {rel:30s} -> {', '.join(hits)}")

    print(f"[df_kernel] ALL {len(patchers)} files patched cleanly ({total_anchors} anchors hit).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
