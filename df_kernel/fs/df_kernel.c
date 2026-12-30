// SPDX-License-Identifier: GPL-2.0
/*
 * Per-UID virtualized device profile read-layer for Linux 6.1 GKI.
 * Keeps host system services and non-scoped UIDs untouched.
 */
#include <linux/df_kernel.h>
#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/kernfs.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/sysinfo.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/userfaultfd_k.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>

#include "internal.h"
#include "df_crypto_ed25519.h"
#include "df_kernel_auth.h"

#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC	0xF2F52010
#endif
#ifndef EXT4_SUPER_MAGIC
#define EXT4_SUPER_MAGIC	0xEF53
#endif
#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC	0x65735546
#endif
#ifndef SDCARDFS_SUPER_MAGIC
#define SDCARDFS_SUPER_MAGIC	0x5dca2df5
#endif
#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1	0xE0F5E1E2
#endif
#ifndef SQUASHFS_MAGIC
#define SQUASHFS_MAGIC		0x73717368
#endif
#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC	0x794c7630
#endif

#define DF_PROP_ORIG_PREFIX	"/dev/__properties__/"
#define DF_PROP_ORIG_LEN	20

DEFINE_STATIC_KEY_FALSE(df_enabled_key);

struct df_uid_table {
	struct rcu_head rcu;
	u32 count;
	u32 uids[DF_MAX_UIDS];
};

struct df_pid_entry {
	u32 tgid;
	u32 uid;
};

struct df_pid_table {
	struct rcu_head rcu;
	u32 count;
	struct df_pid_entry entries[DF_MAX_SCOPE_PIDS];
};

struct df_blob_slot {
	char *data;
	u32 len;
};

struct df_sysfs_entry {
	char path[DF_MAX_SYSFS_PATH];
	char val[DF_MAX_SYSFS_VAL];
	u16 path_len;
	u16 val_len;
};

struct df_file_redir_entry {
	char src[DF_MAX_REDIR_SRC_LEN];
	char dst[DF_MAX_REDIR_DST_LEN];
	u16 src_len;
	u16 dst_len;
};

static struct df_uid_table __rcu *g_df_uids;
static struct df_pid_table __rcu *g_df_pids;
static DECLARE_RWSEM(g_df_sem);
static DEFINE_MUTEX(g_df_branch_lock);
static atomic_t g_df_desired_enabled = ATOMIC_INIT(0);

/* Profile state protected by g_df_sem */
static char g_uname_release[65];
static char g_uname_version[65];
static char g_uname_domainname[65];
static char g_proc_version[512];

static s64 g_uptime_offset_sec;
static u64 g_totalram_bytes;
static u64 g_storage_total_bytes;
static u64 g_storage_avail_bytes;
static u64 g_storage_reserve_bytes;
static u32 g_target_cpu_cores;

/* Lockless anti-homogenization, netdev hiding & dynamic battery state */
static u32 g_anti_homo_enabled;
static u32 g_anti_homo_ino_salt;
static u32 g_anti_homo_time_reduce_sec;
static u32 g_anti_homo_time_nsec_salt;
static u32 g_net_hide_enabled;
static u32 g_battery_enabled;
static u32 g_battery_seed;
static u64 g_battery_full_uah;
static u64 g_battery_design_uah;
static u32 g_v4_opts;

#define DF_MAX_PROP_ONLY_PIDS	16U
#define DF_MAX_VMA_REMAP_SLOTS	256U
struct df_prop_only_entry {
	u32 tgid;
	u64 start_boottime;
};
static DEFINE_SPINLOCK(g_prop_only_lock);
static struct df_prop_only_entry g_prop_only_tgids[DF_MAX_PROP_ONLY_PIDS];
static u32 g_prop_only_head;

static bool g_boot_id_valid;
static u8 g_boot_id[16];

static struct df_blob_slot g_blobs[DF_MAX_BLOB_SLOTS];

static struct df_sysfs_entry *g_sysfs_entries;
static u32 g_sysfs_count;

static char g_path_rules[DF_MAX_PATH_RULES][DF_MAX_PATH_RULE_LEN];
static u16 g_path_rule_lens[DF_MAX_PATH_RULES];
static u32 g_path_rule_count;

static char g_prop_dir[DF_MAX_PROP_DIR_LEN];
static u16 g_prop_dir_len;

static struct df_file_redir_entry *g_file_redirs;
static u32 g_file_redir_count;

/* Telemetry counters */
static atomic64_t g_hit_uname = ATOMIC64_INIT(0);
static atomic64_t g_hit_proc = ATOMIC64_INIT(0);
static atomic64_t g_hit_sysfs = ATOMIC64_INIT(0);
static atomic64_t g_hit_statfs = ATOMIC64_INIT(0);
static atomic64_t g_hit_prop_redir = ATOMIC64_INIT(0);
static atomic64_t g_hit_filter = ATOMIC64_INIT(0);
static atomic64_t g_hit_net_hide = ATOMIC64_INIT(0);
static atomic64_t g_hit_stat = ATOMIC64_INIT(0);
static atomic64_t g_hit_battery = ATOMIC64_INIT(0);
static atomic64_t g_hit_vma_remap = ATOMIC64_INIT(0);

static u64 df_is_prop_only_boottime(void)
{
	struct task_struct *leader;
	u64 bt = 0;

	rcu_read_lock();
	leader = READ_ONCE(current->group_leader);
	if (leader)
		bt = READ_ONCE(leader->start_boottime);
	rcu_read_unlock();
	return bt;
}

static bool df_is_prop_only_pid_current(void)
{
	u32 tgid = (u32)task_tgid_nr(current);
	u64 bt;
	u32 i;
	unsigned long flags;
	bool found = false;

	if (!tgid)
		return false;
	bt = df_is_prop_only_boottime();
	if (!bt)
		return false;
	spin_lock_irqsave(&g_prop_only_lock, flags);
	for (i = 0; i < DF_MAX_PROP_ONLY_PIDS; i++) {
		if (g_prop_only_tgids[i].tgid == tgid &&
		    g_prop_only_tgids[i].start_boottime == bt) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_prop_only_lock, flags);
	return found;
}

static bool df_add_prop_only_pid_current(void)
{
	u32 tgid = (u32)task_tgid_nr(current);
	u64 bt;
	u32 i, slot;
	unsigned long flags;
	bool added = false;

	if (!tgid)
		return false;
	bt = df_is_prop_only_boottime();
	if (!bt)
		return false;
	spin_lock_irqsave(&g_prop_only_lock, flags);
	for (i = 0; i < DF_MAX_PROP_ONLY_PIDS; i++) {
		if (g_prop_only_tgids[i].tgid == tgid) {
			if (g_prop_only_tgids[i].start_boottime == bt) {
				spin_unlock_irqrestore(&g_prop_only_lock, flags);
				return false;
			}
			/* Recycled PID with new start_boottime: overwrite stale entry in place */
			g_prop_only_tgids[i].start_boottime = bt;
			spin_unlock_irqrestore(&g_prop_only_lock, flags);
			return true;
		}
	}
	slot = g_prop_only_head % DF_MAX_PROP_ONLY_PIDS;
	g_prop_only_tgids[slot].tgid = tgid;
	g_prop_only_tgids[slot].start_boottime = bt;
	g_prop_only_head++;
	added = true;
	spin_unlock_irqrestore(&g_prop_only_lock, flags);
	return added;
}

bool df_is_target_uid_current(void)
{
	uid_t uid;
	struct df_uid_table *tbl;
	struct df_pid_table *ptbl;
	u32 i, tgid;
	bool found = false;

	if (!static_branch_unlikely(&df_enabled_key))
		return false;

	uid = from_kuid_munged(&init_user_ns, current_uid());
	/* Never scope system, root, shell, or HAL UIDs */
	if (uid < 10000U)
		return false;

	if (uid >= 99000U && uid <= 99999U &&
	    (READ_ONCE(g_v4_opts) & DF_V4_OPT_ISOLATED_SCOPE))
		return true;

	rcu_read_lock();
	tbl = rcu_dereference(g_df_uids);
	if (tbl) {
		for (i = 0; i < tbl->count; i++) {
			if (tbl->uids[i] == uid) {
				found = true;
				break;
			}
		}
	}
	if (!found && uid >= 99000U) {
		ptbl = rcu_dereference(g_df_pids);
		if (ptbl) {
			tgid = (u32)task_tgid_nr(current);
			for (i = 0; i < ptbl->count; i++) {
				if (ptbl->entries[i].tgid == tgid &&
				    ptbl->entries[i].uid == uid) {
					found = true;
					break;
				}
			}
		}
	}
	rcu_read_unlock();
	return found;
}

static bool df_is_prop_redir_current(void)
{
	uid_t uid;
	u32 opts;

	if (df_is_target_uid_current())
		return true;
	if (!static_branch_unlikely(&df_enabled_key))
		return false;
	opts = READ_ONCE(g_v4_opts);
	if (!opts)
		return false;
	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (uid == 2000U && (opts & DF_V4_OPT_SHELL_PROPS))
		return true;
	if (uid == 1000U && (opts & DF_V4_OPT_SETTINGS_PROPS))
		return df_is_prop_only_pid_current();
	return false;
}

static bool df_parse_cpu_index_after(const char *s, u32 *out_idx)
{
	u32 val = 0;

	if (!s || !isdigit((unsigned char)s[0]))
		return false;
	while (isdigit((unsigned char)*s)) {
		if (val > 10000U)
			return false;
		val = val * 10U + (u32)(*s - '0');
		s++;
	}
	if (*s != '\0' && *s != '/')
		return false;
	*out_idx = val;
	return true;
}

static bool df_is_excess_cpu_path(const char *p, u32 max_cores)
{
	u32 idx;

	if (!max_cores || !p)
		return false;

	if (strncmp(p, "/sys/", 5) == 0)
		p += 4; /* normalize to "/devices/..." */

	if (strncmp(p, "/devices/system/cpu/cpu", 23) == 0) {
		if (df_parse_cpu_index_after(p + 23, &idx) && idx >= max_cores)
			return true;
	} else if (strncmp(p, "/devices/system/cpu/cpufreq/policy", 34) == 0) {
		if (df_parse_cpu_index_after(p + 34, &idx) && idx >= max_cores)
			return true;
	} else if (strncmp(p, "/bus/cpu/devices/cpu", 20) == 0) {
		if (df_parse_cpu_index_after(p + 20, &idx) && idx >= max_cores)
			return true;
	}
	return false;
}

/* ==================== utsname & /proc/version ==================== */

void df_apply_uname(struct new_utsname *tmp)
{
	if (!tmp || !df_is_target_uid_current())
		return;

	down_read(&g_df_sem);
	if (g_uname_release[0])
		strscpy(tmp->release, g_uname_release, sizeof(tmp->release));
	if (g_uname_version[0])
		strscpy(tmp->version, g_uname_version, sizeof(tmp->version));
	if (g_uname_domainname[0])
		strscpy(tmp->domainname, g_uname_domainname, sizeof(tmp->domainname));
	up_read(&g_df_sem);
	atomic64_inc(&g_hit_uname);
}

void df_apply_uts_sysctl(const char *procname, char *buf, size_t buf_sz)
{
	bool applied = false;

	if (!procname || !buf || !buf_sz || !df_is_target_uid_current())
		return;

	down_read(&g_df_sem);
	if (strcmp(procname, "osrelease") == 0 && g_uname_release[0]) {
		strscpy(buf, g_uname_release, buf_sz);
		applied = true;
	} else if (strcmp(procname, "version") == 0 && g_uname_version[0]) {
		strscpy(buf, g_uname_version, buf_sz);
		applied = true;
	} else if (strcmp(procname, "domainname") == 0 && g_uname_domainname[0]) {
		strscpy(buf, g_uname_domainname, buf_sz);
		applied = true;
	}
	up_read(&g_df_sem);
	if (applied)
		atomic64_inc(&g_hit_uname);
}

bool df_proc_version_show(struct seq_file *m)
{
	bool handled = false;

	if (!m || !df_is_target_uid_current())
		return false;

	down_read(&g_df_sem);
	if (g_proc_version[0]) {
		seq_puts(m, g_proc_version);
		if (g_proc_version[strlen(g_proc_version) - 1] != '\n')
			seq_putc(m, '\n');
		handled = true;
	}
	up_read(&g_df_sem);
	if (handled)
		atomic64_inc(&g_hit_proc);
	return handled;
}

/* ==================== time / uptime / btime / /proc/stat ==================== */

static u32 df_idle_ratio_pct(void)
{
	u32 mix = READ_ONCE(g_anti_homo_ino_salt) ^ READ_ONCE(g_battery_seed);

	/* Per-account realistic idle ratio in [76%, 93%] (replaces fixed 85%) */
	return 76U + (mix % 18U);
}

static u32 df_stat_cpu_idle_pm(unsigned int cpu)
{
	u32 mix = READ_ONCE(g_anti_homo_ino_salt) ^ READ_ONCE(g_battery_seed) ^
		  ((cpu + 1U) * 2654435761U);
	s32 jitter = (s32)(mix % 41U) - 20;
	s32 pm;

	/* Little/boot cores (cpu0..3) slightly busier than big cores */
	if (cpu == 0U)
		jitter -= 18;
	else if (cpu >= 4U)
		jitter += 12;

	pm = (s32)(df_idle_ratio_pct() * 10U) + jitter;
	if (pm < 700)
		pm = 700;
	if (pm > 955)
		pm = 955;
	return (u32)pm;
}

void df_adjust_uptime(struct timespec64 *uptime, struct timespec64 *idle)
{
	s64 off;

	if (!uptime || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return;
	if (off > 315360000LL)
		off = 315360000LL;

	uptime->tv_sec += off;
	if (idle) {
		u32 npos = num_possible_cpus();
		u32 cores = READ_ONCE(g_target_cpu_cores);
		u32 c;
		u64 sum_idle_pm = 0ULL;
		u64 add_sec, rem_ms = 0ULL;

		if (!cores || cores > npos)
			cores = npos;
		if (cores > 64U)
			cores = 64U;
		for (c = 0U; c < cores; c++)
			sum_idle_pm += (u64)df_stat_cpu_idle_pm(c);
		/* Match exact sum of per-CPU idle offsets reported in /proc/stat (ms precision) */
		add_sec = div64_u64_rem((u64)off * sum_idle_pm, 1000ULL, &rem_ms);
		idle->tv_sec += (s64)add_sec;
		idle->tv_nsec += (long)(rem_ms * NSEC_PER_MSEC);
		if (idle->tv_nsec >= NSEC_PER_SEC) {
			idle->tv_sec += 1;
			idle->tv_nsec -= NSEC_PER_SEC;
		}
	}
}

void df_adjust_boottime_ts64(struct timespec64 *tp)
{
	s64 off;

	if (!tp || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 315360000LL)
		off = 315360000LL;
	if (off > 0)
		tp->tv_sec += off;
}

u64 df_adjust_btime_sec(u64 btime_sec)
{
	s64 off;

	if (!df_is_target_uid_current())
		return btime_sec;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 315360000LL)
		off = 315360000LL;
	if (off > 0 && btime_sec > (u64)off)
		return btime_sec - (u64)off;
	return btime_sec;
}

u64 df_adjust_jiffies_clock_t(u64 ticks)
{
	s64 off;

	if (!df_is_target_uid_current())
		return ticks;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return ticks;
	if (off > 315360000LL)
		off = 315360000LL;
	return ticks + (u64)off * (u64)USER_HZ;
}

u64 df_adjust_task_start_boottime_ns(const struct task_struct *task, u64 start_ns)
{
	s64 off;

	if (!df_is_target_uid_current())
		return start_ns;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return start_ns;
	if (off > 315360000LL)
		off = 315360000LL;
	/* Keep PID 1 / early kernel threads anchored near fake boot time */
	if (start_ns < (u64)NSEC_PER_SEC &&
	    (!task || task->tgid == 1 || (task->flags & PF_KTHREAD)))
		return start_ns;
	return start_ns + (u64)off * (u64)NSEC_PER_SEC;
}

ktime_t df_ktime_to_host(clockid_t clockid, ktime_t tim)
{
	s64 off;
	ktime_t off_kt;

	switch (clockid) {
	case CLOCK_MONOTONIC:
	case CLOCK_BOOTTIME:
	case CLOCK_BOOTTIME_ALARM:
		break;
	default:
		return tim;
	}
	if (!df_is_target_uid_current())
		return tim;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return tim;
	if (off > 315360000LL)
		off = 315360000LL;
	off_kt = ktime_set(off, 0);
	if (tim < off_kt)
		return 0;
	return ktime_sub(tim, off_kt);
}

bool df_stat_skip_cpu(unsigned int cpu)
{
	u32 cores;

	if (!df_is_target_uid_current())
		return false;
	cores = READ_ONCE(g_target_cpu_cores);
	return cores > 0U && cpu >= cores;
}

void df_mask_cpumask_for_current(struct cpumask *mask)
{
	u32 cores;
	unsigned int cpu;

	if (!mask || !df_is_target_uid_current())
		return;
	cores = READ_ONCE(g_target_cpu_cores);
	if (!cores || cores >= nr_cpu_ids)
		return;
	for (cpu = cores; cpu < nr_cpu_ids; cpu++)
		cpumask_clear_cpu(cpu, mask);
	if (cpumask_empty(mask))
		cpumask_set_cpu(0, mask);
}

void df_stat_add_cpu_offset(unsigned int cpu, u64 *user, u64 *nice, u64 *system,
			    u64 *idle, u64 *iowait, u64 *irq, u64 *softirq)
{
	s64 off;
	u64 off_ns, unit_ns, a_user, a_nice, a_sys, a_iowait, a_irq, a_sirq, a_idle, used;
	u32 mix, idle_pm, act_pm, w_user, w_sys, w_iow, w_nice, w_irq, w_sirq;

	if (!df_is_target_uid_current())
		return;
	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return;
	if (off > 315360000LL)
		off = 315360000LL;

	off_ns = (u64)off * (u64)NSEC_PER_SEC;
	/* NSEC_PER_SEC / 100000 == 10000 exact; prevents u64 overflow for any uptime <= 10y */
	unit_ns = (u64)off * 10000ULL;
	mix = READ_ONCE(g_anti_homo_ino_salt) ^ READ_ONCE(g_battery_seed) ^
	      ((cpu + 1U) * 2654435761U);
	idle_pm = df_stat_cpu_idle_pm(cpu);
	act_pm = 1000U - idle_pm;

	/* Guaranteed sum(w_user..w_irq) <= 97 so all 6 weights strictly sum to 100 */
	w_user = 50U + ((mix >> 6) % 9U);
	w_sys  = 22U + ((mix >> 11) % 7U);
	w_iow  = 3U + ((mix >> 15) % 4U);
	w_nice = 1U + ((mix >> 18) % 3U);
	w_irq  = 1U + ((mix >> 21) % 2U);
	w_sirq = 100U - (w_user + w_sys + w_iow + w_nice + w_irq);

	a_user   = unit_ns * (u64)act_pm * (u64)w_user;
	a_sys    = unit_ns * (u64)act_pm * (u64)w_sys;
	a_iowait = unit_ns * (u64)act_pm * (u64)w_iow;
	a_nice   = unit_ns * (u64)act_pm * (u64)w_nice;
	a_irq    = unit_ns * (u64)act_pm * (u64)w_irq;
	a_sirq   = unit_ns * (u64)act_pm * (u64)w_sirq;
	used = a_user + a_sys + a_iowait + a_nice + a_irq + a_sirq;
	a_idle = (off_ns > used) ? (off_ns - used) : 0ULL;

	if (user)
		*user += a_user;
	if (nice)
		*nice += a_nice;
	if (system)
		*system += a_sys;
	if (idle)
		*idle += a_idle;
	if (iowait)
		*iowait += a_iowait;
	if (irq)
		*irq += a_irq;
	if (softirq)
		*softirq += a_sirq;
}

void df_stat_adjust_counters(u64 *sum_intr, u64 *ctxt, unsigned long *forks,
			     u64 *sum_softirq, unsigned int *per_softirq,
			     unsigned int nr_softirqs)
{
	s64 off;
	u32 cores, mix, i;
	u64 base_sirq, add_tot = 0ULL;
	/* Typical Android softirq distribution across 10 slots (TIMER, SCHED, RCU, NET_RX dominate) */
	static const u8 sirq_w[10] = { 1, 34, 2, 14, 1, 1, 4, 23, 2, 18 };

	if (!df_is_target_uid_current())
		return;
	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return;
	if (off > 315360000LL)
		off = 315360000LL;

	cores = READ_ONCE(g_target_cpu_cores);
	if (!cores)
		cores = num_possible_cpus();
	if (!cores)
		cores = 8U;

	mix = READ_ONCE(g_anti_homo_ino_salt) ^ (READ_ONCE(g_battery_seed) * 0x9E3779B1U);

	if (sum_intr)
		*sum_intr += (u64)off * (u64)cores * (45ULL + (u64)(mix % 50U));
	if (ctxt)
		*ctxt += (u64)off * (u64)cores * (120ULL + (u64)((mix >> 8) % 140U));
	if (forks)
		*forks += (unsigned long)div64_u64((u64)off * (2ULL + (u64)((mix >> 16) % 4U)), 3ULL);

	if (sum_softirq && per_softirq && nr_softirqs > 0U) {
		base_sirq = (u64)off * (u64)cores * (18ULL + (u64)((mix >> 20) % 24U));
		/* Clamp per-slot delta so 32-bit unsigned int per_softirq_sums never wraps */
		if (base_sirq > 1800000000ULL)
			base_sirq = 1800000000ULL;
		for (i = 0U; i < nr_softirqs && i < 10U; i++) {
			u64 part = div64_u64(base_sirq * (u64)sirq_w[i], 100ULL);
			u32 room = 0xFFFFFFFFU - per_softirq[i];
			u32 add = (part > (u64)room) ? room : (u32)part;

			per_softirq[i] += add;
			add_tot += (u64)add;
		}
		*sum_softirq += add_tot;
	}
	atomic64_inc(&g_hit_proc);
}

/* ==================== sysinfo / statfs / boot_id ==================== */

void df_apply_sysinfo(struct sysinfo *info)
{
	s64 off;
	u64 target_ram;

	if (!info || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 315360000LL)
		off = 315360000LL;
	if (off > 0)
		info->uptime += off;

	target_ram = READ_ONCE(g_totalram_bytes);
	if (target_ram > 0 && info->totalram > 0) {
		u64 unit = info->mem_unit ? (u64)info->mem_unit : 1ULL;
		u64 old_total = (u64)info->totalram;
		u64 new_total = div64_u64(target_ram, unit);

		if (new_total > 0) {
			u64 new_free = mul_u64_u64_div_u64((u64)info->freeram, new_total, old_total);
			u64 new_buf = mul_u64_u64_div_u64((u64)info->bufferram, new_total, old_total);
			u64 new_shr = mul_u64_u64_div_u64((u64)info->sharedram, new_total, old_total);

			if (new_free > new_total)
				new_free = new_total / 3ULL;
			if (new_buf > new_total)
				new_buf = new_total;
			if (new_shr > new_total)
				new_shr = new_total;
			info->totalram = (unsigned long)new_total;
			info->freeram = (unsigned long)new_free;
			info->bufferram = (unsigned long)new_buf;
			info->sharedram = (unsigned long)new_shr;
		}
	}
}

static bool df_is_stable_fs_magic(unsigned long magic);
static u32 df_biject32(u32 x, u32 salt);

void df_apply_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	u64 total_b, avail_b, reserve_b, bsize;
	long magic;
	bool touched = false;

	if (!dentry || !buf || !df_is_target_uid_current())
		return;

	/* Deterministic per-account f_fsid mixing (active even when storage passthrough is used) */
	if (READ_ONCE(g_anti_homo_enabled) && df_is_stable_fs_magic((unsigned long)buf->f_type)) {
		u32 salt = READ_ONCE(g_anti_homo_ino_salt);

		if (salt) {
			u32 v0 = (u32)buf->f_fsid.val[0];
			u32 v1 = (u32)buf->f_fsid.val[1];
			u32 m0 = df_biject32(v0 ^ (u32)buf->f_type, salt);
			u32 m1 = df_biject32(v1 ^ m0, salt ^ 0xA5A55A5AU);

			buf->f_fsid.val[0] = (int)m0;
			buf->f_fsid.val[1] = (int)m1;
			touched = true;
		}
	}

	total_b = READ_ONCE(g_storage_total_bytes);
	avail_b = READ_ONCE(g_storage_avail_bytes);
	reserve_b = READ_ONCE(g_storage_reserve_bytes);
	if (!total_b && !avail_b) {
		if (touched)
			atomic64_inc(&g_hit_statfs);
		return;
	}

	magic = buf->f_type;
	if (magic != F2FS_SUPER_MAGIC && magic != EXT4_SUPER_MAGIC &&
	    magic != FUSE_SUPER_MAGIC && magic != SDCARDFS_SUPER_MAGIC) {
		if (touched)
			atomic64_inc(&g_hit_statfs);
		return;
	}

	bsize = buf->f_frsize ? (u64)buf->f_frsize : (buf->f_bsize ? (u64)buf->f_bsize : 4096ULL);
	/* Only scale large user-data partitions (>= 8 GiB) */
	if (buf->f_blocks < div64_u64(8ULL << 30, bsize)) {
		if (touched)
			atomic64_inc(&g_hit_statfs);
		return;
	}

	if (total_b > 0)
		buf->f_blocks = div64_u64(total_b, bsize);
	if (avail_b > 0) {
		u64 ab = div64_u64(avail_b, bsize);
		u64 rb = reserve_b ? div64_u64(reserve_b, bsize) : 0ULL;
		u64 fb;

		if (ab > buf->f_blocks)
			ab = buf->f_blocks / 2ULL;
		fb = (rb > buf->f_blocks - ab) ? buf->f_blocks : (ab + rb);
		buf->f_bavail = ab;
		buf->f_bfree = fb;
	} else if (total_b > 0) {
		if (buf->f_bfree > buf->f_blocks)
			buf->f_bfree = buf->f_blocks;
		if (buf->f_bavail > buf->f_bfree)
			buf->f_bavail = buf->f_bfree;
	}
	atomic64_inc(&g_hit_statfs);
}

bool df_fill_boot_id(u8 out_uuid[16])
{
	bool ok = false;

	if (!out_uuid || !df_is_target_uid_current())
		return false;

	down_read(&g_df_sem);
	if (g_boot_id_valid) {
		memcpy(out_uuid, g_boot_id, 16);
		ok = true;
	}
	up_read(&g_df_sem);
	if (ok)
		atomic64_inc(&g_hit_proc);
	return ok;
}

/* ==================== procfs blobs ==================== */

bool df_has_blob_for_current(u32 slot)
{
	bool has = false;

	if (slot >= DF_MAX_BLOB_SLOTS || !df_is_target_uid_current())
		return false;

	down_read(&g_df_sem);
	has = (g_blobs[slot].data != NULL && g_blobs[slot].len > 0);
	up_read(&g_df_sem);
	return has;
}

int df_seq_write_blob(struct seq_file *m, u32 slot)
{
	if (!m || slot >= DF_MAX_BLOB_SLOTS)
		return 0;

	down_read(&g_df_sem);
	if (g_blobs[slot].data && g_blobs[slot].len > 0)
		seq_write(m, g_blobs[slot].data, g_blobs[slot].len);
	up_read(&g_df_sem);
	atomic64_inc(&g_hit_proc);
	return 0;
}

int df_cpuinfo_proc_show(struct seq_file *m, void *v)
{
	return df_seq_write_blob(m, DF_BLOB_CPUINFO);
}

bool df_meminfo_proc_show(struct seq_file *m)
{
	bool handled = false;

	if (!m || !df_is_target_uid_current())
		return false;

	down_read(&g_df_sem);
	if (g_blobs[DF_BLOB_MEMINFO].data && g_blobs[DF_BLOB_MEMINFO].len > 0) {
		seq_write(m, g_blobs[DF_BLOB_MEMINFO].data, g_blobs[DF_BLOB_MEMINFO].len);
		handled = true;
	}
	up_read(&g_df_sem);
	if (handled)
		atomic64_inc(&g_hit_proc);
	return handled;
}

void df_scale_meminfo_values(struct sysinfo *i, long *available, long *cached)
{
	u64 target_ram, old_total, new_total;

	if (!i || !df_is_target_uid_current())
		return;

	target_ram = READ_ONCE(g_totalram_bytes);
	if (!target_ram || !i->totalram)
		return;

	old_total = (u64)i->totalram;
	new_total = target_ram >> PAGE_SHIFT;
	if (!new_total)
		return;

	i->freeram = (unsigned long)div64_u64((u64)i->freeram * new_total, old_total);
	if (i->freeram > new_total)
		i->freeram = (unsigned long)(new_total / 3ULL);
	i->bufferram = (unsigned long)div64_u64((u64)i->bufferram * new_total, old_total);
	i->sharedram = (unsigned long)div64_u64((u64)i->sharedram * new_total, old_total);
	if (available && *available > 0) {
		u64 nav = div64_u64((u64)(*available) * new_total, old_total);
		if (nav > new_total)
			nav = new_total;
		if (nav < i->freeram)
			nav = i->freeram;
		*available = (long)nav;
	}
	if (cached && *cached > 0) {
		u64 nc = div64_u64((u64)(*cached) * new_total, old_total);
		if (nc > new_total)
			nc = new_total / 2ULL;
		*cached = (long)nc;
	}
	i->totalram = (unsigned long)new_total;
	atomic64_inc(&g_hit_proc);
}

/* ==================== Ring-0 VPN netdev hiding & anti-homogenization ==================== */

bool df_is_hidden_netdev_name(const char *name)
{
	if (!name || !name[0])
		return false;
	if (strncmp(name, "tun", 3) == 0 && name[3] >= '0' && name[3] <= '9')
		return true;
	if (strncmp(name, "tap", 3) == 0 ||
	    strncmp(name, "ppp", 3) == 0 ||
	    strncmp(name, "wg", 2) == 0 ||
	    strncmp(name, "utun", 4) == 0 ||
	    strncmp(name, "ipsec", 5) == 0 ||
	    strncmp(name, "pptp", 4) == 0 ||
	    strncmp(name, "l2tp", 4) == 0 ||
	    strncmp(name, "wireguard", 9) == 0)
		return true;
	return false;
}

bool df_should_hide_netdev_current(const char *name)
{
	if (!name || !READ_ONCE(g_net_hide_enabled) || !df_is_target_uid_current())
		return false;
	if (df_is_hidden_netdev_name(name)) {
		atomic64_inc(&g_hit_net_hide);
		return true;
	}
	return false;
}

static bool df_is_hidden_netdev_sysfs_path(const char *p)
{
	const char *seg = NULL;
	char iface[32];
	size_t i = 0;

	if (!p || !READ_ONCE(g_net_hide_enabled))
		return false;

	if (strncmp(p, "/sys/", 5) == 0)
		p += 4;
	if (strncmp(p, "/devices/virtual/net/", 21) == 0)
		seg = p + 21;
	else if (strncmp(p, "/class/net/", 11) == 0)
		seg = p + 11;
	else
		return false;

	while (seg[i] && seg[i] != '/' && i < sizeof(iface) - 1) {
		iface[i] = seg[i];
		i++;
	}
	iface[i] = '\0';
	return df_is_hidden_netdev_name(iface);
}

static bool df_is_stable_fs_magic(unsigned long magic)
{
	return magic == EXT4_SUPER_MAGIC ||
	       magic == F2FS_SUPER_MAGIC ||
	       magic == EROFS_SUPER_MAGIC_V1 ||
	       magic == SQUASHFS_MAGIC ||
	       magic == OVERLAYFS_SUPER_MAGIC ||
	       magic == FUSE_SUPER_MAGIC ||
	       magic == SDCARDFS_SUPER_MAGIC;
}

/* Keyed 32-bit bijective permutation (invertible ARX/odd-mul composition) */
static u32 df_biject32(u32 x, u32 salt)
{
	u32 k1 = salt ^ 0x9E3779B9U;
	u32 k2 = (salt * 0x85EBCA6BU) ^ 0xC2B2AE35U;
	u32 m1 = ((salt ^ 0x45D9F3BU) << 1) | 1U;
	u32 m2 = (((salt >> 7) ^ 0x165667B1U) << 1) | 1U;

	x ^= k1;
	x *= m1;
	x ^= x >> 16;
	x *= m2;
	x ^= x >> 15;
	x += k2;
	return x;
}

static u64 df_perturb_ino_val(u64 orig_ino, u32 salt)
{
	u32 lo, v, guard;
	u64 hi;

	if (orig_ino < 16ULL || !salt)
		return orig_ino;

	hi = orig_ino & ~0xFFFFFFFFULL;
	lo = (u32)(orig_ino & 0xFFFFFFFFULL);
	if (hi == 0ULL) {
		/* Cycle-walking bijection on [16 .. 2^32-1]: zero collisions, non-linear delta */
		v = lo;
		for (guard = 0U; guard < 32U; guard++) {
			v = df_biject32(v, salt);
			if (v >= 16U)
				break;
		}
		if (v < 16U)
			v += 16U;
		return (u64)v;
	}
	return hi | (u64)df_biject32(lo, salt);
}

static u64 df_perturb_ino_raw(struct inode *inode, u64 orig_ino)
{
	u32 salt;

	if (!inode || !inode->i_sb || orig_ino < 16ULL)
		return orig_ino;
	if (!df_is_stable_fs_magic(inode->i_sb->s_magic))
		return orig_ino;
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
	    S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode))
		return orig_ino;

	salt = READ_ONCE(g_anti_homo_ino_salt);
	return df_perturb_ino_val(orig_ino, salt);
}

unsigned long df_map_vma_ino(struct file *file, unsigned long orig_ino)
{
	if (!file || !READ_ONCE(g_anti_homo_enabled) || !df_is_target_uid_current())
		return orig_ino;
	return (unsigned long)df_perturb_ino_raw(file_inode(file), (u64)orig_ino);
}

unsigned long df_map_inode_ino(struct inode *inode, unsigned long orig_ino)
{
	if (!inode || !READ_ONCE(g_anti_homo_enabled) || !df_is_target_uid_current())
		return orig_ino;
	return (unsigned long)df_perturb_ino_raw(inode, (u64)orig_ino);
}

u64 df_map_dirent_ino(struct super_block *sb, u64 orig_ino, unsigned int d_type)
{
	u32 salt;

	if (!sb || orig_ino < 16ULL ||
	    !READ_ONCE(g_anti_homo_enabled) || !df_is_target_uid_current())
		return orig_ino;
	if (!df_is_stable_fs_magic(sb->s_magic))
		return orig_ino;
	if (d_type == DT_CHR || d_type == DT_BLK ||
	    d_type == DT_FIFO || d_type == DT_SOCK)
		return orig_ino;
	salt = READ_ONCE(g_anti_homo_ino_salt);
	return df_perturb_ino_val(orig_ino, salt);
}

static bool df_dirent_is_exact_path(const char *dir_path, size_t dir_len,
				    const char *name, int namlen,
				    const char *target, size_t tlen)
{
	if (!tlen || namlen <= 0)
		return false;
	if (dir_len == 1 && dir_path[0] == '/')
		return tlen == (size_t)namlen + 1 &&
		       target[0] == '/' &&
		       memcmp(target + 1, name, (size_t)namlen) == 0;
	return tlen == dir_len + 1 + (size_t)namlen &&
	       memcmp(target, dir_path, dir_len) == 0 &&
	       target[dir_len] == '/' &&
	       memcmp(target + dir_len + 1, name, (size_t)namlen) == 0;
}

static bool df_dirent_matches_rule(const char *dir_path, size_t dir_len,
				   const char *name, int namlen,
				   const char *rule, size_t rlen)
{
	if (!rlen || namlen <= 0)
		return false;
	if (dir_len >= rlen && memcmp(dir_path, rule, rlen) == 0 &&
	    (dir_len == rlen || dir_path[rlen] == '/'))
		return true;
	return df_dirent_is_exact_path(dir_path, dir_len, name, namlen, rule, rlen);
}

void df_getdents_init_dir(struct file *file, char **alloc_out,
			  const char **dir_out, size_t *len_out)
{
	char *kbuf, *dp;
	size_t dlen;
	bool is_target, is_prop;

	*alloc_out = NULL;
	*dir_out = NULL;
	*len_out = 0;

	if (!file)
		return;
	is_target = df_is_target_uid_current();
	is_prop = is_target || df_is_prop_redir_current();
	if (!is_prop)
		return;
	if (!is_target && !READ_ONCE(g_prop_dir_len))
		return;
	if (is_target && !READ_ONCE(g_prop_dir_len) && !READ_ONCE(g_path_rule_count))
		return;

	kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!kbuf)
		return;
	dp = d_path(&file->f_path, kbuf, PATH_MAX);
	if (IS_ERR(dp) || dp[0] != '/') {
		kfree(kbuf);
		return;
	}
	dlen = strlen(dp);
	while (dlen > 1 && dp[dlen - 1] == '/')
		dlen--;
	*alloc_out = kbuf;
	*dir_out = dp;
	*len_out = dlen;
}

void df_getdents_free_dir(char *alloc)
{
	kfree(alloc);
}

static bool df_is_file_redir_dst_locked(const char *path, size_t len)
{
	u32 i;

	if (!path || !len || !g_file_redirs || g_file_redir_count == 0)
		return false;
	for (i = 0; i < g_file_redir_count; i++) {
		u16 dlen = g_file_redirs[i].dst_len;

		if (dlen > 0 && len >= (size_t)dlen &&
		    memcmp(path, g_file_redirs[i].dst, dlen) == 0 &&
		    (len == (size_t)dlen || path[dlen] == '/'))
			return true;
	}
	return false;
}

bool df_should_hide_dirent_name(const char *dir_path, size_t dir_len,
				const char *name, int namlen)
{
	bool is_target, hidden = false;
	u32 i;

	if (!dir_path || !dir_len || !name || namlen <= 0)
		return false;
	if ((namlen == 1 && name[0] == '.') ||
	    (namlen == 2 && name[0] == '.' && name[1] == '.'))
		return false;
	if (in_atomic() || irqs_disabled())
		return false;

	is_target = df_is_target_uid_current();
	if (!is_target && !df_is_prop_redir_current())
		return false;

	down_read(&g_df_sem);
	if (g_prop_dir_len > 0) {
		size_t plen = (size_t)g_prop_dir_len;

		/* Inside redirected /dev/__properties__ (g_prop_dir): hide only _vf */
		if (dir_len == plen && memcmp(dir_path, g_prop_dir, plen) == 0) {
			hidden = (namlen == 3 && memcmp(name, "_vf", 3) == 0);
			up_read(&g_df_sem);
			if (hidden)
				atomic64_inc(&g_hit_filter);
			return hidden;
		}
		/* Inside g_prop_dir/_vf or deeper: hide everything unless inside an active file_redir dst */
		if (dir_len >= plen + 4 &&
		    memcmp(dir_path, g_prop_dir, plen) == 0 &&
		    dir_path[plen] == '/' &&
		    memcmp(dir_path + plen + 1, "_vf", 3) == 0 &&
		    (dir_len == plen + 4 || dir_path[plen + 4] == '/')) {
			if (!(is_target && df_is_file_redir_dst_locked(dir_path, dir_len)))
				hidden = true;
		} else if (is_target &&
			   df_dirent_is_exact_path(dir_path, dir_len, name, namlen,
						   g_prop_dir, plen)) {
			/* Listing /dev: hide __df_props directory entry itself */
			hidden = true;
		}
	}
	if (!hidden && dir_len == DF_PROP_ORIG_LEN - 1 &&
	    memcmp(dir_path, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN - 1) == 0 &&
	    namlen == 3 && memcmp(name, "_vf", 3) == 0) {
		hidden = true;
	}
	if (!hidden && is_target && g_path_rule_count > 0) {
		for (i = 0; i < g_path_rule_count; i++) {
			if (df_dirent_matches_rule(dir_path, dir_len, name, namlen,
						   g_path_rules[i],
						   g_path_rule_lens[i])) {
				hidden = true;
				break;
			}
		}
	}
	up_read(&g_df_sem);

	if (hidden)
		atomic64_inc(&g_hit_filter);
	return hidden;
}

bool df_should_hide_vma(struct vm_area_struct *vma)
{
	struct file *file;
	struct dentry *dentry;
	const char *dname;
	bool hide = false;

	if (!vma || !df_is_target_uid_current())
		return false;
	file = vma->vm_file;
	if (!file)
		return false;
	dentry = file->f_path.dentry;
	if (!dentry)
		return false;
	rcu_read_lock();
	dname = (const char *)READ_ONCE(dentry->d_name.name);
	if (dname &&
	    (strncmp(dname, "memfd:art_jit_slab", 18) == 0 ||
	     strncmp(dname, "memfd:anon_jit", 14) == 0))
		hide = true;
	rcu_read_unlock();
	if (hide) {
		atomic64_inc(&g_hit_filter);
		return true;
	}
	return false;
}

static void df_shift_ts(struct timespec64 *ts, s64 now_sec, s64 red_sec, u32 nsec_mix)
{
	/* Shift realistic post-2020 timestamps older than 1 hour; leave stock 2009 epoch & fresh writes intact */
	if (ts->tv_sec > 1577836800LL && ts->tv_sec < now_sec - 3600LL) {
		s64 nv = ts->tv_sec - red_sec;
		if (nv < 1577836800LL)
			nv = 1577836800LL + (red_sec & 0xFFFLL);
		ts->tv_sec = nv;
		ts->tv_nsec = (long)(((u64)ts->tv_nsec + (u64)nsec_mix) % 1000000000ULL);
	}
}

void df_apply_stat(const struct path *path, struct kstat *stat)
{
	struct inode *inode;
	unsigned long magic;
	u32 red_base, nsec_salt;
	s64 now_sec, red_sec;
	u32 nsec_mix;
	bool skip_ts;

	if (!path || !path->dentry || !stat ||
	    !READ_ONCE(g_anti_homo_enabled) || !df_is_target_uid_current())
		return;

	inode = d_backing_inode(path->dentry);
	if (!inode || !inode->i_sb || !df_is_stable_fs_magic(inode->i_sb->s_magic))
		return;
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
	    S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode))
		return;

	stat->ino = df_perturb_ino_raw(inode, stat->ino);

	/* Partition-semantic timestamps:
	 * 1) Never time-shift files owned by the current managed UID (eliminates sandbox 1-hour time-travel).
	 * 2) Never time-shift FUSE/sdcardfs external media (already given realistic per-account causal mtimes).
	 */
	magic = inode->i_sb->s_magic;
	skip_ts = uid_eq(inode->i_uid, current_uid()) ||
		  magic == FUSE_SUPER_MAGIC ||
		  magic == SDCARDFS_SUPER_MAGIC;

	red_base = READ_ONCE(g_anti_homo_time_reduce_sec);
	nsec_salt = READ_ONCE(g_anti_homo_time_nsec_salt);
	if (!skip_ts && red_base > 0U) {
		now_sec = (s64)ktime_get_real_seconds();
		if (now_sec > 1700000000LL) {
			red_sec = (s64)red_base + (s64)((inode->i_ino ^ nsec_salt) & 0x3FFU);
			nsec_mix = (u32)((nsec_salt + (u32)(inode->i_ino * 131ULL)) % 1000000000U);
			df_shift_ts(&stat->mtime, now_sec, red_sec, nsec_mix);
			df_shift_ts(&stat->ctime, now_sec, red_sec, nsec_mix);
			df_shift_ts(&stat->atime, now_sec, red_sec, nsec_mix);
			if (stat->ctime.tv_sec < stat->mtime.tv_sec)
				stat->ctime = stat->mtime;
			if (stat->result_mask & STATX_BTIME) {
				df_shift_ts(&stat->btime, now_sec, red_sec, nsec_mix);
				if (stat->btime.tv_sec > stat->mtime.tv_sec ||
				    (stat->btime.tv_sec == stat->mtime.tv_sec &&
				     stat->btime.tv_nsec > stat->mtime.tv_nsec))
					stat->btime = stat->mtime;
			}
		}
	}
	atomic64_inc(&g_hit_stat);
}

/* ==================== v5.2 Nonlinear Battery Physics Model ==================== */
/* Bit-identical to BatteryHooker.java & AppVpnHooks.java:
 * - Per-account non-24h cycle (14h..30h) + phase offset -> eliminates UTC 00:00 fleet jump
 * - Always Discharging (all charger supplies offline, no lightning bolt on host or managed apps)
 * - 11-point Li-ion OCV voltage curve + cell offset + internal resistance IR drop
 * - Multi-frequency dynamic current_now / smoother current_avg + load-coupled smooth temperature
 * - Sub-percent continuous charge_counter
 */
struct df_batt_state {
	s32 lvl;         /* 15..99 (%) */
	u32 lvl_x100;    /* 1500..9900 (0.01% resolution) */
	s32 ocv_mv;      /* open-circuit voltage (mV) */
	s32 mv;          /* terminal voltage with IR drop (mV) */
	s32 cur_now_ua;  /* instantaneous current (uA, <0 discharging) */
	s32 cur_avg_ua;  /* smoothed average current (uA) */
	s32 temp_tenths; /* 0.1 deg C */
	u64 charge_cnt;  /* sub-percent charge_counter (uAh) */
	u64 full_uah;
	u64 design_uah;
};

static s32 df_tri_wave(u64 t, u32 period, s32 amp)
{
	u32 half = period / 2U;
	u32 ph = (u32)(t % (u64)period);
	s32 dist = (ph <= half) ? (s32)ph : (s32)(period - ph);

	return ((dist * 2 - (s32)half) * amp) / (s32)half;
}

static void df_eval_battery(u32 seed, u64 now_sec, u64 full_uah, u64 design_uah,
			    struct df_batt_state *out)
{
	static const s32 df_batt_ocv_mv[11] = {
		3420, 3620, 3710, 3765, 3810, 3860, 3930, 4020, 4120, 4250, 4385
	};
	u32 s0 = seed;
	u32 s1 = (seed * 0x9E3779B1U) ^ 0x85EBCA6BU;
	u32 s2 = (s1 * 0xC2B2AE35U) ^ (s1 >> 15);
	u32 cycle_sec = 50400U + (s0 % 57601U); /* 14h .. 30h non-UTC cycle */
	u32 phase_sec = s1 % cycle_sec;
	u32 pos = (u32)((now_sec + (u64)phase_sec) % (u64)cycle_sec);
	u32 high_x100 = (78U + (s0 % 19U)) * 100U;       /* 78% .. 96% */
	u32 low_x100 = (22U + ((s0 >> 8) % 16U)) * 100U; /* 22% .. 37% */
	u32 span = high_x100 - low_x100;
	u32 lvl_x100, idx, frac;
	s32 lvl, base_ma, w1, w2, w3, cur_now_ma, cur_avg_ma, cur_now_ua, cur_avg_ua;
	s32 ocv, cell_off, r_mohm, ir_mv, mv, base_temp, drift_t, load_t, temp;

	if (!full_uah)
		full_uah = 5000000ULL;
	if (!design_uah)
		design_uah = full_uah;

	lvl_x100 = high_x100 - (u32)div64_u64((u64)pos * (u64)span, (u64)cycle_sec);
	if (lvl_x100 < 1500U)
		lvl_x100 = 1500U;
	if (lvl_x100 > 9900U)
		lvl_x100 = 9900U;
	lvl = (s32)((lvl_x100 + 50U) / 100U);
	if (lvl < 15)
		lvl = 15;
	if (lvl > 99)
		lvl = 99;

	base_ma = 190 + (s32)(s2 % 170U);
	w1 = df_tri_wave(now_sec + (u64)(s1 & 0xFFU), 47U, 42);
	w2 = df_tri_wave(now_sec + (u64)((s1 >> 8) & 0xFFU), 193U, 65);
	w3 = df_tri_wave(now_sec + (u64)((s1 >> 16) & 0xFFU), 751U, 55);

	cur_avg_ma = base_ma + w2 + w3;
	if (cur_avg_ma < 105)
		cur_avg_ma = 105;
	if (cur_avg_ma > 620)
		cur_avg_ma = 620;
	cur_now_ma = cur_avg_ma + w1;
	if (cur_now_ma < 95)
		cur_now_ma = 95;
	if (cur_now_ma > 680)
		cur_now_ma = 680;
	cur_now_ua = -(cur_now_ma * 1000 + (s32)((now_sec * 37ULL + (u64)s2) % 997ULL));
	cur_avg_ua = -(cur_avg_ma * 1000 + (s32)((now_sec * 13ULL + (u64)s1) % 997ULL));

	idx = lvl_x100 / 1000U;
	if (idx > 9U)
		idx = 9U;
	frac = lvl_x100 - idx * 1000U;
	ocv = df_batt_ocv_mv[idx] +
	      ((df_batt_ocv_mv[idx + 1U] - df_batt_ocv_mv[idx]) * (s32)frac) / 1000;
	cell_off = (s32)((s2 >> 12) % 49U) - 24;
	ocv += cell_off;
	r_mohm = 65 + (s32)((s2 >> 20) % 45U);
	ir_mv = ((cur_now_ua / 1000) * r_mohm) / 1000;
	mv = ocv + ir_mv;
	if (mv < 3400)
		mv = 3400;
	if (mv > 4440)
		mv = 4440;

	base_temp = 262 + (s32)((s1 >> 16) % 58U); /* 26.2 .. 31.9 C */
	drift_t = df_tri_wave(now_sec + (u64)(s2 & 0x3FFU), 1447U, 14);
	load_t = (cur_avg_ma > 200) ? ((cur_avg_ma - 200) / 35) : 0;
	if (load_t > 14)
		load_t = 14;
	temp = base_temp + drift_t + load_t;
	if (temp < 235)
		temp = 235;
	if (temp > 395)
		temp = 395;

	out->lvl = lvl;
	out->lvl_x100 = lvl_x100;
	out->ocv_mv = ocv;
	out->mv = mv;
	out->cur_now_ua = cur_now_ua;
	out->cur_avg_ua = cur_avg_ua;
	out->temp_tenths = temp;
	out->full_uah = full_uah;
	out->design_uah = design_uah;
	out->charge_cnt = div64_u64(full_uah * (u64)lvl_x100, 10000ULL);
}

/* Deterministic virtual battery serial derived from g_battery_seed */
static void df_fmt_batt_serial(u32 seed, char *buf, size_t sz)
{
	static const char alnum[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
	u32 x = (seed * 0x9E3779B1U) ^ 0xA5A55A5AU;
	size_t i;

	if (sz < 17) {
		if (sz > 0)
			buf[0] = '\0';
		return;
	}
	for (i = 0; i < 16; i++) {
		x = x * 1664525U + 1013904223U + (u32)(i * 0x45D9F3BU);
		buf[i] = alnum[(x >> 16) % 34U];
	}
	buf[16] = '\0';
}

/* Dynamic Ring-0 battery sysfs matching BatteryHooker.java & AppVpnHooks.java v5.5 formula */
static bool df_kernfs_try_battery_show(struct seq_file *sf, const char *kpath)
{
	const char *ps, *slash, *attr, *cap_lvl;
	struct df_batt_state bs;
	char sname[40];
	char bser[20];
	size_t slen, clen;
	u32 seed, cycle_cnt;

	if (!READ_ONCE(g_battery_enabled) || !kpath)
		return false;

	ps = strstr(kpath, "/power_supply/");
	if (!ps)
		return false;
	ps += 14; /* points to "<supply>/<attr>" */
	slash = strchr(ps, '/');
	if (!slash || !slash[1] || strchr(slash + 1, '/'))
		return false;
	attr = slash + 1;
	slen = (size_t)(slash - ps);

	/* All non-battery/non-fuel-gauge charger supplies stay offline */
	if (!((slen == 7 && memcmp(ps, "battery", 7) == 0) ||
	      (slen == 5 && memcmp(ps, "maxfg", 5) == 0))) {
		if (strcmp(attr, "online") == 0 ||
		    strcmp(attr, "present") == 0 ||
		    strcmp(attr, "current_max") == 0 ||
		    strcmp(attr, "voltage_max") == 0 ||
		    strcmp(attr, "voltage_now") == 0 ||
		    strcmp(attr, "current_now") == 0 ||
		    strcmp(attr, "input_current_limit") == 0) {
			seq_puts(sf, "0\n");
			atomic64_inc(&g_hit_battery);
			return true;
		}
		if (strcmp(attr, "status") == 0) {
			seq_puts(sf, "Not charging\n");
			atomic64_inc(&g_hit_battery);
			return true;
		}
		if (strcmp(attr, "usb_type") == 0) {
			seq_puts(sf, "[Unknown]\n");
			atomic64_inc(&g_hit_battery);
			return true;
		}
		if (strcmp(attr, "uevent") == 0) {
			clen = slen < (sizeof(sname) - 1) ? slen : (sizeof(sname) - 1);
			memcpy(sname, ps, clen);
			sname[clen] = '\0';
			seq_printf(sf,
				   "POWER_SUPPLY_NAME=%s\n"
				   "POWER_SUPPLY_ONLINE=0\n"
				   "POWER_SUPPLY_PRESENT=0\n"
				   "POWER_SUPPLY_STATUS=Not charging\n"
				   "POWER_SUPPLY_CURRENT_MAX=0\n"
				   "POWER_SUPPLY_VOLTAGE_MAX=0\n",
				   sname);
			atomic64_inc(&g_hit_battery);
			return true;
		}
		return false;
	}

	seed = READ_ONCE(g_battery_seed);
	df_eval_battery(seed,
			(u64)ktime_get_real_seconds(),
			READ_ONCE(g_battery_full_uah),
			READ_ONCE(g_battery_design_uah),
			&bs);
	cap_lvl = bs.lvl >= 95 ? "Full" :
		  bs.lvl >= 80 ? "High" :
		  bs.lvl >= 15 ? "Normal" : "Low";
	cycle_cnt = 18U + (((seed * 0x45D9F3BU) ^ (seed >> 11)) % 145U);
	df_fmt_batt_serial(seed, bser, sizeof(bser));

	if (strcmp(attr, "status") == 0) {
		seq_puts(sf, "Discharging\n");
	} else if (strcmp(attr, "capacity") == 0) {
		seq_printf(sf, "%d\n", bs.lvl);
	} else if (strcmp(attr, "capacity_level") == 0) {
		seq_printf(sf, "%s\n", cap_lvl);
	} else if (strcmp(attr, "voltage_now") == 0) {
		seq_printf(sf, "%d\n", bs.mv * 1000);
	} else if (strcmp(attr, "voltage_ocv") == 0) {
		seq_printf(sf, "%d\n", bs.ocv_mv * 1000);
	} else if (strcmp(attr, "current_now") == 0) {
		seq_printf(sf, "%d\n", bs.cur_now_ua);
	} else if (strcmp(attr, "current_avg") == 0) {
		seq_printf(sf, "%d\n", bs.cur_avg_ua);
	} else if (strcmp(attr, "temp") == 0) {
		seq_printf(sf, "%d\n", bs.temp_tenths);
	} else if (strcmp(attr, "charge_counter") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)bs.charge_cnt);
	} else if (strcmp(attr, "charge_full") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)bs.full_uah);
	} else if (strcmp(attr, "charge_full_design") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)bs.design_uah);
	} else if (strcmp(attr, "cycle_count") == 0) {
		seq_printf(sf, "%u\n", cycle_cnt);
	} else if (strcmp(attr, "serial_number") == 0) {
		seq_printf(sf, "%s\n", bser);
	} else if (strcmp(attr, "present") == 0) {
		seq_puts(sf, "1\n");
	} else if (strcmp(attr, "health") == 0) {
		seq_puts(sf, "Good\n");
	} else if (strcmp(attr, "charge_type") == 0) {
		seq_puts(sf, "N/A\n");
	} else if (strcmp(attr, "voltage_avg") == 0) {
		seq_printf(sf, "%d\n", bs.mv * 1000);
	} else if (strcmp(attr, "capacity_raw") == 0) {
		seq_printf(sf, "%u\n", bs.lvl_x100);
	} else if (strcmp(attr, "constant_charge_current_max") == 0 ||
		   strcmp(attr, "constant_charge_voltage_max") == 0) {
		seq_puts(sf, "0\n");
	} else if (strcmp(attr, "time_to_full_now") == 0) {
		seq_puts(sf, "-1\n");
	} else if (strcmp(attr, "time_to_empty_now") == 0) {
		seq_printf(sf, "%d\n", bs.lvl * 380);
	} else if (strcmp(attr, "manufacturer") == 0) {
		seq_puts(sf, "ATL\n");
	} else if (strcmp(attr, "model_name") == 0) {
		seq_puts(sf, "Li-ion\n");
	} else if (strcmp(attr, "manufacture_date") == 0) {
		seq_puts(sf, "2025-06-15\n");
	} else if (strcmp(attr, "first_usage_date") == 0) {
		seq_puts(sf, "2025-08-01\n");
	} else if (strcmp(attr, "uevent") == 0) {
		clen = slen < (sizeof(sname) - 1) ? slen : (sizeof(sname) - 1);
		memcpy(sname, ps, clen);
		sname[clen] = '\0';
		seq_printf(sf,
			   "POWER_SUPPLY_NAME=%s\n"
			   "POWER_SUPPLY_TYPE=Battery\n"
			   "POWER_SUPPLY_STATUS=Discharging\n"
			   "POWER_SUPPLY_PRESENT=1\n"
			   "POWER_SUPPLY_HEALTH=Good\n"
			   "POWER_SUPPLY_CAPACITY=%d\n"
			   "POWER_SUPPLY_CAPACITY_LEVEL=%s\n"
			   "POWER_SUPPLY_VOLTAGE_NOW=%d\n"
			   "POWER_SUPPLY_VOLTAGE_OCV=%d\n"
			   "POWER_SUPPLY_CURRENT_NOW=%d\n"
			   "POWER_SUPPLY_CURRENT_AVG=%d\n"
			   "POWER_SUPPLY_TEMP=%d\n"
			   "POWER_SUPPLY_TECHNOLOGY=Li-ion\n"
			   "POWER_SUPPLY_CHARGE_COUNTER=%llu\n"
			   "POWER_SUPPLY_CHARGE_FULL=%llu\n"
			   "POWER_SUPPLY_CHARGE_FULL_DESIGN=%llu\n"
			   "POWER_SUPPLY_CYCLE_COUNT=%u\n"
			   "POWER_SUPPLY_SERIAL_NUMBER=%s\n",
			   sname,
			   bs.lvl,
			   cap_lvl,
			   bs.mv * 1000,
			   bs.ocv_mv * 1000,
			   bs.cur_now_ua,
			   bs.cur_avg_ua,
			   bs.temp_tenths,
			   (unsigned long long)bs.charge_cnt,
			   (unsigned long long)bs.full_uah,
			   (unsigned long long)bs.design_uah,
			   cycle_cnt,
			   bser);
	} else {
		return false;
	}

	atomic64_inc(&g_hit_battery);
	return true;
}

static bool df_proc_text_blob_show(struct seq_file *m, u32 slot)
{
	bool handled = false;

	if (!m || slot >= DF_MAX_BLOB_SLOTS || !df_is_target_uid_current())
		return false;

	down_read(&g_df_sem);
	if (g_blobs[slot].data && g_blobs[slot].len > 0) {
		seq_write(m, g_blobs[slot].data, g_blobs[slot].len);
		if (g_blobs[slot].data[g_blobs[slot].len - 1] != '\n')
			seq_putc(m, '\n');
		handled = true;
	}
	up_read(&g_df_sem);
	if (handled)
		atomic64_inc(&g_hit_proc);
	return handled;
}

bool df_proc_cmdline_show(struct seq_file *m)
{
	return df_proc_text_blob_show(m, DF_BLOB_CMDLINE);
}

bool df_proc_bootconfig_show(struct seq_file *m)
{
	return df_proc_text_blob_show(m, DF_BLOB_BOOTCONFIG);
}

/* ==================== kernfs (sysfs) read-layer ==================== */

bool df_kernfs_seq_show(struct seq_file *sf, struct kernfs_node *kn)
{
	char kpath[DF_MAX_SYSFS_PATH];
	int plen;
	u32 i;
	bool handled = false;

	if (!sf || !kn || !df_is_target_uid_current())
		return false;

	plen = kernfs_path_from_node(kn, NULL, kpath, sizeof(kpath));
	if (plen <= 0 || plen >= (int)sizeof(kpath))
		return false;

	if (df_kernfs_try_battery_show(sf, kpath))
		return true;

	down_read(&g_df_sem);
	if (g_sysfs_entries && g_sysfs_count > 0) {
		for (i = 0; i < g_sysfs_count; i++) {
			if (g_sysfs_entries[i].path_len == (u16)plen &&
			    memcmp(g_sysfs_entries[i].path, kpath, plen) == 0) {
				if (READ_ONCE(g_battery_enabled) &&
				    g_sysfs_entries[i].val_len == 20 &&
				    memcmp(g_sysfs_entries[i].val, "__DF_BATT_TEMP_MC__\n", 20) == 0) {
					struct df_batt_state bs;
					df_eval_battery(READ_ONCE(g_battery_seed),
							(u64)ktime_get_real_seconds(),
							READ_ONCE(g_battery_full_uah),
							READ_ONCE(g_battery_design_uah),
							&bs);
					seq_printf(sf, "%d\n", bs.temp_tenths * 100);
				} else {
					seq_write(sf, g_sysfs_entries[i].val,
						  g_sysfs_entries[i].val_len);
				}
				handled = true;
				break;
			}
		}
	}
	up_read(&g_df_sem);

	if (handled)
		atomic64_inc(&g_hit_sysfs);
	return handled;
}

/* Intercept sysfs bin_attribute reads (e.g. /sys/firmware/devicetree/base/...) */
bool df_kernfs_bin_read(struct kernfs_node *kn, char *buf, size_t count,
			loff_t pos, ssize_t *out_len)
{
	char kpath[DF_MAX_SYSFS_PATH];
	int plen;
	u32 i;
	bool handled = false;

	if (!kn || !buf || !out_len || !df_is_target_uid_current())
		return false;

	plen = kernfs_path_from_node(kn, NULL, kpath, sizeof(kpath));
	if (plen <= 0 || plen >= (int)sizeof(kpath))
		return false;

	down_read(&g_df_sem);
	if (g_sysfs_entries && g_sysfs_count > 0) {
		for (i = 0; i < g_sysfs_count; i++) {
			if (g_sysfs_entries[i].path_len == (u16)plen &&
			    memcmp(g_sysfs_entries[i].path, kpath, plen) == 0) {
				size_t vlen = g_sysfs_entries[i].val_len;

				if (pos < 0) {
					*out_len = -EINVAL;
				} else if ((size_t)pos >= vlen) {
					*out_len = 0;
				} else {
					size_t n = min_t(size_t, count, vlen - (size_t)pos);
					memcpy(buf, g_sysfs_entries[i].val + pos, n);
					*out_len = (ssize_t)n;
				}
				handled = true;
				break;
			}
		}
	}
	up_read(&g_df_sem);

	if (handled)
		atomic64_inc(&g_hit_sysfs);
	return handled;
}

bool df_kernfs_should_filter_child(struct kernfs_node *parent, struct kernfs_node *child)
{
	char kpath[DF_MAX_SYSFS_PATH];
	int plen;
	u32 cores, i;
	bool filtered = false;

	if (!parent || !child || !df_is_target_uid_current())
		return false;

	plen = kernfs_path_from_node(child, NULL, kpath, sizeof(kpath));
	if (plen <= 0 || plen >= (int)sizeof(kpath))
		return false;

	cores = READ_ONCE(g_target_cpu_cores);
	if (cores && df_is_excess_cpu_path(kpath, cores)) {
		atomic64_inc(&g_hit_filter);
		return true;
	}

	if (df_is_hidden_netdev_sysfs_path(kpath)) {
		atomic64_inc(&g_hit_net_hide);
		return true;
	}

	down_read(&g_df_sem);
	for (i = 0; i < g_path_rule_count; i++) {
		const char *rule = g_path_rules[i];
		u16 rlen = g_path_rule_lens[i];

		if (rlen >= 4 && strncmp(rule, "/sys", 4) == 0) {
			rule += 4;
			rlen -= 4;
		}
		if (rlen > 0 && plen >= rlen && strncmp(kpath, rule, rlen) == 0 &&
		    (plen == rlen || kpath[rlen] == '/')) {
			filtered = true;
			break;
		}
	}
	up_read(&g_df_sem);

	if (filtered)
		atomic64_inc(&g_hit_filter);
	return filtered;
}

/* ==================== path rules & property redirection ==================== */

#define DF_VFS_RES_BUCKETS	16U
#define DF_VFS_RES_BUCKET_SLOTS	32U

struct df_vfs_res_bucket {
	spinlock_t lock;
	pid_t pids[DF_VFS_RES_BUCKET_SLOTS];
};

#define DF_VFS_RES_BUCKET_INIT(n) \
	{ .lock = __SPIN_LOCK_UNLOCKED(g_df_vfs_res_buckets[n].lock) }

static struct df_vfs_res_bucket g_df_vfs_res_buckets[DF_VFS_RES_BUCKETS] = {
	DF_VFS_RES_BUCKET_INIT(0),  DF_VFS_RES_BUCKET_INIT(1),
	DF_VFS_RES_BUCKET_INIT(2),  DF_VFS_RES_BUCKET_INIT(3),
	DF_VFS_RES_BUCKET_INIT(4),  DF_VFS_RES_BUCKET_INIT(5),
	DF_VFS_RES_BUCKET_INIT(6),  DF_VFS_RES_BUCKET_INIT(7),
	DF_VFS_RES_BUCKET_INIT(8),  DF_VFS_RES_BUCKET_INIT(9),
	DF_VFS_RES_BUCKET_INIT(10), DF_VFS_RES_BUCKET_INIT(11),
	DF_VFS_RES_BUCKET_INIT(12), DF_VFS_RES_BUCKET_INIT(13),
	DF_VFS_RES_BUCKET_INIT(14), DF_VFS_RES_BUCKET_INIT(15),
};

static inline u32 df_vfs_res_bucket_idx(pid_t pid)
{
	return ((u32)pid * 2654435761U) >> 28;
}

static bool df_resolve_vfs_enter(pid_t pid)
{
	struct df_vfs_res_bucket *bk = &g_df_vfs_res_buckets[df_vfs_res_bucket_idx(pid)];
	unsigned long flags;
	u32 i, free_slot = DF_VFS_RES_BUCKET_SLOTS;
	bool ok = false;

	spin_lock_irqsave(&bk->lock, flags);
	for (i = 0; i < DF_VFS_RES_BUCKET_SLOTS; i++) {
		if (bk->pids[i] == pid) {
			spin_unlock_irqrestore(&bk->lock, flags);
			return false;
		}
		if (free_slot == DF_VFS_RES_BUCKET_SLOTS && bk->pids[i] == 0)
			free_slot = i;
	}
	if (free_slot < DF_VFS_RES_BUCKET_SLOTS) {
		bk->pids[free_slot] = pid;
		ok = true;
	}
	spin_unlock_irqrestore(&bk->lock, flags);
	return ok;
}

static void df_resolve_vfs_exit(pid_t pid)
{
	struct df_vfs_res_bucket *bk = &g_df_vfs_res_buckets[df_vfs_res_bucket_idx(pid)];
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&bk->lock, flags);
	for (i = 0; i < DF_VFS_RES_BUCKET_SLOTS; i++) {
		if (bk->pids[i] == pid) {
			bk->pids[i] = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&bk->lock, flags);
}

/* Lexically canonicalize absolute path: collapse '//', '/./', and resolve '/../'.
 * Returns NULL on buffer overflow instead of silently truncating trailing segments. */
static const char *df_norm_path(const char *in, char *buf, size_t bsz, size_t *out_len)
{
	size_t oi = 0;
	const char *p = in;

	if (!in || bsz < 2) {
		if (out_len)
			*out_len = 0;
		return NULL;
	}
	if (in[0] != '/') {
		if (out_len)
			*out_len = strlen(in);
		return in;
	}
	if (!strstr(in, "//") && !strstr(in, "/.")) {
		size_t l = strlen(in);
		if (l <= 1 || in[l - 1] != '/') {
			if (out_len)
				*out_len = l;
			return in;
		}
	}

	buf[oi++] = '/';
	while (*p) {
		const char *seg;
		size_t slen;

		while (*p == '/')
			p++;
		if (!*p)
			break;
		seg = p;
		while (*p && *p != '/')
			p++;
		slen = (size_t)(p - seg);
		if (slen == 1 && seg[0] == '.')
			continue;
		if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
			if (oi > 1) {
				while (oi > 1 && buf[oi - 1] != '/')
					oi--;
				if (oi > 1)
					oi--;
			}
			continue;
		}
		if (oi > 1) {
			if (oi + 1 >= bsz) {
				if (out_len)
					*out_len = 0;
				return NULL;
			}
			buf[oi++] = '/';
		}
		if (oi + slen >= bsz) {
			if (out_len)
				*out_len = 0;
			return NULL;
		}
		memcpy(buf + oi, seg, slen);
		oi += slen;
	}
	if (oi > 1 && buf[oi - 1] == '/')
		oi--;
	buf[oi] = '\0';
	if (out_len)
		*out_len = oi;
	return buf;
}

#define DF_BASE_PROP_DIR   (1U << 0)
#define DF_BASE_REDIR_DST  (1U << 1)

/* Resolve relative (dfd, rel) or absolute path to canonical form without large stack buffers.
 * If *alloc_out is non-NULL, caller must kfree(*alloc_out).
 * If base_flags_out is non-NULL, sets DF_BASE_PROP_DIR when path_str is relative and
 * dfd/pwd resolves to g_prop_dir, and DF_BASE_REDIR_DST when dfd/pwd is at/under a
 * registered g_file_redirs[].dst directory. */
static const char *df_resolve_at_path(int dfd, const char *path_str,
				      char **alloc_out, size_t *out_len,
				      unsigned int *base_flags_out)
{
	char *out_buf = NULL, *dp_buf = NULL, *joined = NULL, *base;
	const char *res;
	size_t base_len, path_len, joined_sz;

	*alloc_out = NULL;
	if (out_len)
		*out_len = 0;
	if (base_flags_out)
		*base_flags_out = 0;
	if (!path_str || !path_str[0])
		return NULL;

	if (path_str[0] == '/') {
		if (!strstr(path_str, "//") && !strstr(path_str, "/.")) {
			size_t l = strlen(path_str);
			if (l <= 1 || path_str[l - 1] != '/') {
				if (out_len)
					*out_len = l;
				return path_str;
			}
		}
		out_buf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!out_buf)
			return NULL;
		res = df_norm_path(path_str, out_buf, PATH_MAX, out_len);
		if (!res) {
			kfree(out_buf);
			return NULL;
		}
		if (res == out_buf)
			*alloc_out = out_buf;
		else
			kfree(out_buf);
		return res;
	}

	dp_buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!dp_buf)
		return NULL;

	if (dfd == AT_FDCWD) {
		struct path pwd;

		if (!current->fs) {
			kfree(dp_buf);
			return NULL;
		}
		get_fs_pwd(current->fs, &pwd);
		base = d_path(&pwd, dp_buf, PATH_MAX);
		path_put(&pwd);
	} else if (dfd >= 0) {
		struct fd f = fdget_raw(dfd);

		if (!f.file) {
			kfree(dp_buf);
			return NULL;
		}
		base = d_path(&f.file->f_path, dp_buf, PATH_MAX);
		fdput(f);
	} else {
		kfree(dp_buf);
		return NULL;
	}

	if (IS_ERR(base) || base[0] != '/') {
		kfree(dp_buf);
		return NULL;
	}

	base_len = strlen(base);
	while (base_len > 1 && base[base_len - 1] == '/')
		base_len--;
	if (base_flags_out &&
	    (READ_ONCE(g_prop_dir_len) > 0 || READ_ONCE(g_file_redir_count) > 0)) {
		down_read(&g_df_sem);
		if (g_prop_dir_len > 0 && base_len == (size_t)g_prop_dir_len &&
		    memcmp(base, g_prop_dir, base_len) == 0)
			*base_flags_out |= DF_BASE_PROP_DIR;
		if (df_is_file_redir_dst_locked(base, base_len))
			*base_flags_out |= DF_BASE_REDIR_DST;
		up_read(&g_df_sem);
	}

	path_len = strlen(path_str);
	if (base_len > PATH_MAX || path_len > PATH_MAX) {
		kfree(dp_buf);
		return NULL;
	}
	joined_sz = base_len + 1 + path_len + 1;
	joined = kmalloc(joined_sz, GFP_KERNEL);
	out_buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!joined || !out_buf) {
		kfree(joined);
		kfree(out_buf);
		kfree(dp_buf);
		return NULL;
	}
	memcpy(joined, base, base_len);
	joined[base_len] = '/';
	memcpy(joined + base_len + 1, path_str, path_len + 1);
	kfree(dp_buf);
	dp_buf = NULL;

	res = df_norm_path(joined, out_buf, PATH_MAX, out_len);
	if (!res) {
		kfree(joined);
		kfree(out_buf);
		return NULL;
	}
	if (res == joined) {
		size_t rlen = out_len ? *out_len : strlen(joined);

		if (rlen >= PATH_MAX) {
			kfree(joined);
			kfree(out_buf);
			if (out_len)
				*out_len = 0;
			return NULL;
		}
		memcpy(out_buf, joined, rlen + 1);
		res = out_buf;
	}
	kfree(joined);
	*alloc_out = out_buf;
	return res;
}

/* Resolve symlinks and symlink/'..' traversal via VFS lookup to real canonical path.
 * Only called in sleepable syscall entry with no locks held; caller must kfree(*alloc_out). */
static const char *df_resolve_vfs_path(int dfd, const char *path_str,
				       unsigned int lookup_flags,
				       char **alloc_out, size_t *out_len)
{
	struct path p;
	pid_t pid;
	char *kbuf, *dp;
	int err;

	*alloc_out = NULL;
	if (out_len)
		*out_len = 0;
	if (!path_str || !path_str[0])
		return NULL;
	if (in_atomic() || irqs_disabled() || !current->fs)
		return NULL;

	pid = current->pid;
	if (!pid || !df_resolve_vfs_enter(pid))
		return NULL;

	{
		struct filename *fn = getname_kernel(path_str);

		if (IS_ERR(fn)) {
			err = PTR_ERR(fn);
		} else {
			err = filename_lookup(dfd, fn, lookup_flags, &p, NULL);
			putname(fn);
		}
	}

	df_resolve_vfs_exit(pid);

	if (err)
		return NULL;

	kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!kbuf) {
		path_put(&p);
		return NULL;
	}
	dp = d_path(&p, kbuf, PATH_MAX);
	path_put(&p);
	if (IS_ERR(dp) || dp[0] != '/') {
		kfree(kbuf);
		return NULL;
	}
	*alloc_out = kbuf;
	if (out_len)
		*out_len = strlen(dp);
	return dp;
}

#define DF_FLT_ALLOW_PROP_CHILD   (1U << 0)
#define DF_FLT_ALLOW_PROC_BACKING (1U << 1)
#define DF_FLT_ALLOW_REDIR_CHILD  (1U << 2)

static bool df_is_prop_vf_rest(const char *rest, size_t rlen)
{
	return rlen >= 3 && memcmp(rest, "_vf", 3) == 0 &&
	       (rlen == 3 || rest[3] == '/');
}

/* Return true if relative path never escapes above its starting directory via '..'. */
static bool df_resolve_rel_within_base(const char *rel)
{
	int depth = 0;
	const char *p = rel;

	if (!rel || rel[0] == '/')
		return false;
	while (*p) {
		const char *seg;
		size_t slen;

		while (*p == '/')
			p++;
		if (!*p)
			break;
		seg = p;
		while (*p && *p != '/')
			p++;
		slen = (size_t)(p - seg);
		if (slen == 1 && seg[0] == '.')
			continue;
		if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
			depth--;
			if (depth < 0)
				return false;
		} else {
			depth++;
		}
	}
	return true;
}

static bool df_is_proc_digits_seg(const char *s, size_t len)
{
	size_t i;

	if (!len)
		return false;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return false;
	}
	return true;
}

/* Match exact procfs magic symlinks to an already-open fd/cwd/VMA:
 *   /proc/<pid|self|thread-self>[/task/<tid>]/(cwd | fd/<n> | map_files/<range>)
 * Never matches /proc/.../root/... or deeper traversals like /proc/self/cwd/_vf. */
static bool df_is_proc_magic_fd_link(const char *np, size_t plen)
{
	const char *p, *end, *sl;
	size_t seglen;

	if (!np || plen < 11 || memcmp(np, "/proc/", 6) != 0)
		return false;
	p = np + 6;
	end = np + plen;

	sl = memchr(p, '/', (size_t)(end - p));
	if (!sl)
		return false;
	seglen = (size_t)(sl - p);
	if (!((seglen == 4 && memcmp(p, "self", 4) == 0) ||
	      (seglen == 11 && memcmp(p, "thread-self", 11) == 0) ||
	      df_is_proc_digits_seg(p, seglen)))
		return false;
	p = sl + 1;

	if ((size_t)(end - p) > 5 && memcmp(p, "task/", 5) == 0) {
		p += 5;
		sl = memchr(p, '/', (size_t)(end - p));
		if (!sl)
			return false;
		if (!df_is_proc_digits_seg(p, (size_t)(sl - p)))
			return false;
		p = sl + 1;
	}

	seglen = (size_t)(end - p);
	if (seglen == 3 && memcmp(p, "cwd", 3) == 0)
		return true;
	if (seglen > 3 && memcmp(p, "fd/", 3) == 0)
		return df_is_proc_digits_seg(p + 3, seglen - 3);
	if (seglen > 10 && memcmp(p, "map_files/", 10) == 0)
		return memchr(p + 10, '/', seglen - 10) == NULL;
	return false;
}

static bool df_should_filter_path_resolved(const char *np, size_t plen,
					   unsigned int filter_flags)
{
	u32 cores, i;
	bool filtered = false;

	cores = READ_ONCE(g_target_cpu_cores);
	if (cores && df_is_excess_cpu_path(np, cores)) {
		atomic64_inc(&g_hit_filter);
		return true;
	}

	if (df_is_hidden_netdev_sysfs_path(np)) {
		atomic64_inc(&g_hit_net_hide);
		return true;
	}

	if (plen >= DF_PROP_ORIG_LEN + 3 &&
	    memcmp(np, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) == 0 &&
	    df_is_prop_vf_rest(np + DF_PROP_ORIG_LEN, plen - DF_PROP_ORIG_LEN)) {
		atomic64_inc(&g_hit_filter);
		return true;
	}

	down_read(&g_df_sem);
	if (g_prop_dir_len > 0 && plen >= (size_t)g_prop_dir_len &&
	    memcmp(np, g_prop_dir, g_prop_dir_len) == 0 &&
	    (plen == (size_t)g_prop_dir_len || np[g_prop_dir_len] == '/')) {
		if (filter_flags & DF_FLT_ALLOW_PROC_BACKING) {
			/* Procfs magic link to virtualized fd/cwd/VMA; do_proc_readlink rewrites it */
		} else if (filter_flags & DF_FLT_ALLOW_REDIR_CHILD) {
			if (!df_is_file_redir_dst_locked(np, plen))
				filtered = true;
		} else if (filter_flags & DF_FLT_ALLOW_PROP_CHILD) {
			if (plen > (size_t)g_prop_dir_len + 1 &&
			    df_is_prop_vf_rest(np + g_prop_dir_len + 1,
					       plen - (size_t)g_prop_dir_len - 1))
				filtered = true;
		} else {
			filtered = true;
		}
	}
	for (i = 0; !filtered && i < g_path_rule_count; i++) {
		u16 rlen = g_path_rule_lens[i];
		if (rlen > 0 && plen >= rlen &&
		    memcmp(np, g_path_rules[i], rlen) == 0 &&
		    (plen == rlen || np[rlen] == '/')) {
			filtered = true;
			break;
		}
	}
	up_read(&g_df_sem);

	if (filtered)
		atomic64_inc(&g_hit_filter);
	return filtered;
}

bool df_should_filter_path_at(int dfd, const char *path_str)
{
	char *lex_alloc = NULL, *vfs_alloc = NULL;
	const char *np, *vp;
	size_t plen = 0, vlen = 0;
	unsigned int base_flags = 0;
	unsigned int lex_flags = 0, vfs_flags;
	bool filtered = false;

	if (!path_str || !path_str[0] || !df_is_target_uid_current())
		return false;
	if (!READ_ONCE(g_target_cpu_cores) && !READ_ONCE(g_net_hide_enabled) &&
	    !READ_ONCE(g_path_rule_count) && !READ_ONCE(g_prop_dir_len))
		return false;

	np = df_resolve_at_path(dfd, path_str, &lex_alloc, &plen, &base_flags);
	if (base_flags && df_resolve_rel_within_base(path_str)) {
		if (base_flags & DF_BASE_PROP_DIR)
			lex_flags |= DF_FLT_ALLOW_PROP_CHILD;
		if (base_flags & DF_BASE_REDIR_DST)
			lex_flags |= DF_FLT_ALLOW_REDIR_CHILD;
	}
	if (np && np[0] == '/' && df_should_filter_path_resolved(np, plen, lex_flags)) {
		kfree(lex_alloc);
		return true;
	}

	vfs_flags = lex_flags;
	if (np && df_is_proc_magic_fd_link(np, plen))
		vfs_flags |= DF_FLT_ALLOW_PROC_BACKING;

	vp = df_resolve_vfs_path(dfd, path_str, LOOKUP_FOLLOW, &vfs_alloc, &vlen);
	if (vp && vp[0] == '/' &&
	    (!np || vlen != plen || memcmp(vp, np, vlen) != 0)) {
		filtered = df_should_filter_path_resolved(vp, vlen, vfs_flags);
	}
	kfree(vfs_alloc);
	kfree(lex_alloc);
	return filtered;
}

bool df_should_filter_path_name(const char *path_str)
{
	return df_should_filter_path_at(AT_FDCWD, path_str);
}

static bool df_is_file_redir_src_resolved(const char *np, size_t plen)
{
	u32 i;
	bool matched = false;

	if (!np || !plen || !READ_ONCE(g_file_redir_count))
		return false;

	down_read(&g_df_sem);
	if (g_file_redirs && g_file_redir_count > 0) {
		for (i = 0; i < g_file_redir_count; i++) {
			u16 slen = g_file_redirs[i].src_len;

			if (plen >= slen &&
			    memcmp(np, g_file_redirs[i].src, slen) == 0 &&
			    (plen == slen || np[slen] == '/')) {
				matched = true;
				break;
			}
		}
	}
	up_read(&g_df_sem);
	return matched;
}

bool df_is_file_redir_src_at(int dfd, const char *path_str)
{
	char *lex_alloc = NULL, *vfs_alloc = NULL;
	const char *np, *vp;
	size_t plen = 0, vlen = 0;
	bool matched = false;

	if (!path_str || !path_str[0] || !df_is_target_uid_current())
		return false;
	if (!READ_ONCE(g_file_redir_count))
		return false;

	np = df_resolve_at_path(dfd, path_str, &lex_alloc, &plen, NULL);
	if (np && np[0] == '/' && df_is_file_redir_src_resolved(np, plen)) {
		kfree(lex_alloc);
		return true;
	}

	/* Resolve parent symlinks without following the final symlink component */
	vp = df_resolve_vfs_path(dfd, path_str, 0, &vfs_alloc, &vlen);
	if (vp && vp[0] == '/' &&
	    (!np || vlen != plen || memcmp(vp, np, vlen) != 0)) {
		matched = df_is_file_redir_src_resolved(vp, vlen);
	}
	kfree(vfs_alloc);
	kfree(lex_alloc);
	return matched;
}

static struct filename *df_maybe_redirect_prop_resolved(const char *np, size_t orig_len,
							bool is_target)
{
	const char *rest;
	size_t rest_len;
	char *alt = NULL;
	struct filename *fn = NULL;
	u32 i;

	/* Handle both exact "/dev/__properties__" (len 19) and "/dev/__properties__/..." */
	if (orig_len == DF_PROP_ORIG_LEN - 1 &&
	    memcmp(np, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN - 1) == 0) {
		down_read(&g_df_sem);
		if (g_prop_dir_len > 0 && (size_t)g_prop_dir_len + 1 < PATH_MAX) {
			alt = kmalloc((size_t)g_prop_dir_len + 1, GFP_KERNEL);
			if (alt)
				memcpy(alt, g_prop_dir, g_prop_dir_len + 1);
		}
		up_read(&g_df_sem);

		if (alt) {
			fn = getname_kernel(alt);
			kfree(alt);
			if (IS_ERR(fn))
				fn = NULL;
		}
		if (fn)
			atomic64_inc(&g_hit_prop_redir);
		return fn;
	}

	if (orig_len >= DF_PROP_ORIG_LEN &&
	    memcmp(np, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) == 0) {
		rest = np + DF_PROP_ORIG_LEN;
		if (!*rest)
			return NULL;
		rest_len = orig_len - DF_PROP_ORIG_LEN;
		if (df_is_prop_vf_rest(rest, rest_len))
			return NULL;

		down_read(&g_df_sem);
		if (g_prop_dir_len > 0 &&
		    (size_t)g_prop_dir_len + 1 + rest_len + 1 < PATH_MAX) {
			alt = kmalloc((size_t)g_prop_dir_len + 1 + rest_len + 1, GFP_KERNEL);
			if (alt) {
				memcpy(alt, g_prop_dir, g_prop_dir_len);
				alt[g_prop_dir_len] = '/';
				memcpy(alt + g_prop_dir_len + 1, rest, rest_len + 1);
			}
		}
		up_read(&g_df_sem);

		if (alt) {
			fn = getname_kernel(alt);
			kfree(alt);
			if (IS_ERR(fn))
				fn = NULL;
		}
		if (fn)
			atomic64_inc(&g_hit_prop_redir);
		return fn;
	}

	if (!is_target || !READ_ONCE(g_file_redir_count))
		return NULL;

	down_read(&g_df_sem);
	if (g_file_redirs && g_file_redir_count > 0) {
		for (i = 0; i < g_file_redir_count; i++) {
			u16 slen = g_file_redirs[i].src_len;
			u16 dlen = g_file_redirs[i].dst_len;

			if (orig_len == slen &&
			    memcmp(np, g_file_redirs[i].src, slen) == 0) {
				if ((size_t)dlen + 1 < PATH_MAX) {
					alt = kmalloc((size_t)dlen + 1, GFP_KERNEL);
					if (alt)
						memcpy(alt, g_file_redirs[i].dst, dlen + 1);
				}
				break;
			}
			if (orig_len > slen && np[slen] == '/' &&
			    memcmp(np, g_file_redirs[i].src, slen) == 0) {
				rest = np + slen;
				rest_len = orig_len - slen;
				if ((size_t)dlen + rest_len + 1 < PATH_MAX) {
					alt = kmalloc((size_t)dlen + rest_len + 1, GFP_KERNEL);
					if (alt) {
						memcpy(alt, g_file_redirs[i].dst, dlen);
						memcpy(alt + dlen, rest, rest_len + 1);
					}
				}
				break;
			}
		}
	}
	up_read(&g_df_sem);

	if (alt) {
		fn = getname_kernel(alt);
		kfree(alt);
		if (IS_ERR(fn))
			fn = NULL;
	}
	if (fn)
		atomic64_inc(&g_hit_prop_redir);
	return fn;
}

struct filename *df_maybe_redirect_prop_at(int dfd, const char *orig_name)
{
	char *lex_alloc = NULL, *vfs_alloc = NULL;
	const char *np, *vp;
	size_t orig_len = 0, vlen = 0;
	struct filename *fn = NULL;
	bool is_target, is_prop_redir;

	if (!orig_name || !orig_name[0])
		return NULL;

	is_target = df_is_target_uid_current();
	is_prop_redir = is_target || df_is_prop_redir_current();
	if (!is_prop_redir)
		return NULL;
	if (!READ_ONCE(g_prop_dir_len) && (!is_target || !READ_ONCE(g_file_redir_count)))
		return NULL;

	np = df_resolve_at_path(dfd, orig_name, &lex_alloc, &orig_len, NULL);
	if (np && np[0] == '/') {
		fn = df_maybe_redirect_prop_resolved(np, orig_len, is_target);
		if (fn) {
			kfree(lex_alloc);
			return fn;
		}
	}

	vp = df_resolve_vfs_path(dfd, orig_name, LOOKUP_FOLLOW, &vfs_alloc, &vlen);
	if (vp && vp[0] == '/' &&
	    (!np || vlen != orig_len || memcmp(vp, np, vlen) != 0)) {
		fn = df_maybe_redirect_prop_resolved(vp, vlen, is_target);
	}
	kfree(vfs_alloc);
	kfree(lex_alloc);
	return fn;
}

/* Combined path filter + property/file redirect in a single lexical + VFS pass.
 * Respects LOOKUP_FOLLOW (and LOOKUP_NO_SYMLINKS) so lstat/open(O_NOFOLLOW)/faccessat2
 * never dereference a final symlink component while still resolving parent directory symlinks.
 * Returns -ENOENT if the path must be hidden; 0 otherwise with *alt_out set if redirected. */
int df_check_open_path_at(int dfd, const char *orig_name,
			  unsigned int lookup_flags, struct filename **alt_out)
{
	char *lex_alloc = NULL, *vfs_alloc = NULL;
	const char *np, *vp;
	size_t plen = 0, vlen = 0;
	bool is_target, is_prop_redir, need_filter, need_redir;
	unsigned int base_flags = 0;
	unsigned int lex_flags = 0, vfs_flags;
	unsigned int vfs_lookup_flags = lookup_flags & (LOOKUP_FOLLOW | LOOKUP_NO_SYMLINKS);

	if (alt_out)
		*alt_out = NULL;
	if (!orig_name || !orig_name[0])
		return 0;

	is_target = df_is_target_uid_current();
	is_prop_redir = is_target || df_is_prop_redir_current();
	if (!is_prop_redir)
		return 0;

	need_filter = is_target &&
		      (READ_ONCE(g_target_cpu_cores) || READ_ONCE(g_net_hide_enabled) ||
		       READ_ONCE(g_path_rule_count) || READ_ONCE(g_prop_dir_len));
	need_redir = READ_ONCE(g_prop_dir_len) ||
		     (is_target && READ_ONCE(g_file_redir_count));
	if (!need_filter && !need_redir)
		return 0;

	np = df_resolve_at_path(dfd, orig_name, &lex_alloc, &plen, &base_flags);
	if (base_flags && df_resolve_rel_within_base(orig_name)) {
		if (base_flags & DF_BASE_PROP_DIR)
			lex_flags |= DF_FLT_ALLOW_PROP_CHILD;
		if (base_flags & DF_BASE_REDIR_DST)
			lex_flags |= DF_FLT_ALLOW_REDIR_CHILD;
	}
	if (np && np[0] == '/') {
		if (need_filter && df_should_filter_path_resolved(np, plen, lex_flags)) {
			kfree(lex_alloc);
			return -ENOENT;
		}
		if (need_redir && alt_out) {
			struct filename *fn = df_maybe_redirect_prop_resolved(np, plen, is_target);

			if (fn) {
				*alt_out = fn;
				kfree(lex_alloc);
				return 0;
			}
		}
	}

	vfs_flags = lex_flags;
	if (np && df_is_proc_magic_fd_link(np, plen))
		vfs_flags |= DF_FLT_ALLOW_PROC_BACKING;

	vp = df_resolve_vfs_path(dfd, orig_name, vfs_lookup_flags, &vfs_alloc, &vlen);
	if (vp && vp[0] == '/' &&
	    (!np || vlen != plen || memcmp(vp, np, vlen) != 0)) {
		if (need_filter && df_should_filter_path_resolved(vp, vlen, vfs_flags)) {
			kfree(vfs_alloc);
			kfree(lex_alloc);
			return -ENOENT;
		}
		if (need_redir && alt_out)
			*alt_out = df_maybe_redirect_prop_resolved(vp, vlen, is_target);
	}
	kfree(vfs_alloc);
	kfree(lex_alloc);
	return 0;
}

struct filename *df_maybe_redirect_prop_name(const char *orig_name)
{
	return df_maybe_redirect_prop_at(AT_FDCWD, orig_name);
}

bool df_rewrite_prop_path_buf(const char *in_path, char *out_buf, size_t out_sz)
{
	bool rewritten = false;
	bool is_target;
	size_t in_len, match_len;
	u32 i;

	if (!in_path || !out_buf || out_sz < DF_PROP_ORIG_LEN + 2)
		return false;

	is_target = df_is_target_uid_current();
	if (!is_target && !df_is_prop_redir_current())
		return false;

	in_len = strlen(in_path);
	match_len = in_len;
	/* Strip trailing " (deleted)" (10 bytes) so hot-swapped _vf / prop_area mappings never leak */
	if (match_len > 10 && memcmp(in_path + match_len - 10, " (deleted)", 10) == 0)
		match_len -= 10;

	down_read(&g_df_sem);
	if (is_target && g_file_redirs && g_file_redir_count > 0) {
		for (i = 0; i < g_file_redir_count; i++) {
			u16 dlen = g_file_redirs[i].dst_len;
			u16 slen = g_file_redirs[i].src_len;

			if (match_len == dlen &&
			    memcmp(in_path, g_file_redirs[i].dst, dlen) == 0) {
				if ((size_t)slen + 1 <= out_sz) {
					memcpy(out_buf, g_file_redirs[i].src, slen);
					out_buf[slen] = '\0';
					rewritten = true;
				}
				break;
			}
			if (match_len > dlen && in_path[dlen] == '/' &&
			    memcmp(in_path, g_file_redirs[i].dst, dlen) == 0) {
				size_t rlen = match_len - dlen;
				if ((size_t)slen + rlen + 1 <= out_sz) {
					memcpy(out_buf, g_file_redirs[i].src, slen);
					memcpy(out_buf + slen, in_path + dlen, rlen);
					out_buf[slen + rlen] = '\0';
					rewritten = true;
				}
				break;
			}
		}
	}
	if (!rewritten && g_prop_dir_len > 0 &&
	    (match_len == (size_t)g_prop_dir_len ||
	     (match_len == (size_t)g_prop_dir_len + 1 && in_path[g_prop_dir_len] == '/')) &&
	    memcmp(in_path, g_prop_dir, g_prop_dir_len) == 0) {
		if (DF_PROP_ORIG_LEN <= out_sz) {
			memcpy(out_buf, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN - 1);
			out_buf[DF_PROP_ORIG_LEN - 1] = '\0';
			rewritten = true;
		}
	} else if (!rewritten && g_prop_dir_len > 0 &&
	    match_len > (size_t)g_prop_dir_len + 1 &&
	    memcmp(in_path, g_prop_dir, g_prop_dir_len) == 0 &&
	    in_path[g_prop_dir_len] == '/') {
		const char *rest = in_path + g_prop_dir_len + 1;
		size_t rlen = match_len - (size_t)g_prop_dir_len - 1;

		/* Never leak internal _vf paths; fall back to /dev/null if redir rule was cleared */
		if (df_is_prop_vf_rest(rest, rlen)) {
			if (is_target && out_sz >= 10) {
				memcpy(out_buf, "/dev/null", 10);
				rewritten = true;
			}
		} else if (DF_PROP_ORIG_LEN + rlen + 1 <= out_sz) {
			memcpy(out_buf, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN);
			memcpy(out_buf + DF_PROP_ORIG_LEN, rest, rlen);
			out_buf[DF_PROP_ORIG_LEN + rlen] = '\0';
			rewritten = true;
		}
	}
	up_read(&g_df_sem);
	return rewritten;
}

int df_rewrite_prop_path_dup(const char *in_path, char **out_buf, size_t *out_len)
{
	char *buf;

	if (out_buf)
		*out_buf = NULL;
	if (out_len)
		*out_len = 0;
	if (!in_path || !out_buf || !df_is_prop_redir_current())
		return 0;
	if (!READ_ONCE(g_prop_dir_len) && !READ_ONCE(g_file_redir_count))
		return 0;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (!df_rewrite_prop_path_buf(in_path, buf, PATH_MAX)) {
		kfree(buf);
		return 0;
	}
	*out_buf = buf;
	if (out_len)
		*out_len = strlen(buf);
	return 1;
}

bool df_seq_file_path_prop(struct seq_file *m, struct file *file)
{
	char *tmp, *p, *rewritten;
	char fallback[256];
	char *dst;
	size_t dst_sz;
	bool ok = false;

	if (!m || !file || !df_is_prop_redir_current())
		return false;

	if (!READ_ONCE(g_prop_dir_len) && !READ_ONCE(g_file_redir_count))
		return false;

	tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!tmp)
		return false;

	rewritten = kmalloc(PATH_MAX, GFP_KERNEL);
	dst = rewritten ? rewritten : fallback;
	dst_sz = rewritten ? PATH_MAX : sizeof(fallback);

	p = d_path(&file->f_path, tmp, PATH_MAX);
	if (!IS_ERR(p) && df_rewrite_prop_path_buf(p, dst, dst_sz)) {
		seq_puts(m, dst);
		ok = true;
	}
	kfree(rewritten);
	kfree(tmp);
	return ok;
}

/* ==================== v4 kernel-space /dev/__properties__ VMA auto-remap ==================== */

struct df_vma_remap_item {
	unsigned long start;
	unsigned long len;
	unsigned long pgoff;
	char base[160];
};

static void df_remap_prop_vmas_current(void)
{
	struct mm_struct *mm = current->mm;
	struct df_vma_remap_item *items;
	char *path_buf;
	char prop_dir[DF_MAX_PROP_DIR_LEN];
	u16 prop_dir_len;
	struct vm_area_struct *vma;
	u32 cnt = 0, i, remapped = 0;

	if (!mm || !READ_ONCE(g_prop_dir_len))
		return;
	/* Strictly single-threaded only: multi-threaded MAP_FIXED replacement can fault sibling threads */
	if (get_nr_threads(current) != 1)
		return;

	down_read(&g_df_sem);
	prop_dir_len = g_prop_dir_len;
	if (prop_dir_len > 0 && prop_dir_len < sizeof(prop_dir))
		memcpy(prop_dir, g_prop_dir, prop_dir_len + 1);
	else
		prop_dir_len = 0;
	up_read(&g_df_sem);

	if (!prop_dir_len)
		return;

	items = kvcalloc(DF_MAX_VMA_REMAP_SLOTS, sizeof(*items), GFP_KERNEL);
	path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!items || !path_buf) {
		kvfree(items);
		kfree(path_buf);
		return;
	}

	mmap_read_lock(mm);
	{
		VMA_ITERATOR(vmi, mm, 0);
		for_each_vma(vmi, vma) {
			char *p;
			const char *base;
			size_t blen;

			if (cnt >= DF_MAX_VMA_REMAP_SLOTS)
				break;
			if (!vma->vm_file)
				continue;
			/* Only remap read-only shared Bionic property areas (O_RDONLY MAP_SHARED clears VM_SHARED, keeping VM_MAYSHARE) */
			if ((vma->vm_flags & VM_WRITE) || !(vma->vm_flags & VM_MAYSHARE))
				continue;

			p = d_path(&vma->vm_file->f_path, path_buf, PATH_MAX);
			if (IS_ERR(p) || strncmp(p, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) != 0)
				continue;
			base = p + DF_PROP_ORIG_LEN;
			blen = strlen(base);
			if (blen > 10 && memcmp(base + blen - 10, " (deleted)", 10) == 0)
				blen -= 10;
			if (!blen || blen >= sizeof(items[cnt].base))
				continue;
			if (df_is_prop_vf_rest(base, blen))
				continue;
			memcpy(items[cnt].base, base, blen);
			items[cnt].base[blen] = '\0';
			if (strchr(items[cnt].base, '/') || strstr(items[cnt].base, ".."))
				continue;

			items[cnt].start = vma->vm_start;
			items[cnt].len = vma->vm_end - vma->vm_start;
			items[cnt].pgoff = vma->vm_pgoff;
			cnt++;
		}
	}
	mmap_read_unlock(mm);

	for (i = 0; i < cnt; i++) {
		char alt[DF_MAX_PROP_DIR_LEN + 164];
		struct file *f;
		loff_t fsz;
		u64 off_bytes, req_bytes;
		size_t base_len = strlen(items[i].base);
		unsigned long populate = 0;
		unsigned long res = 0;
		LIST_HEAD(uf);

		if ((size_t)prop_dir_len + 1 + base_len + 1 >= sizeof(alt))
			continue;
		snprintf(alt, sizeof(alt), "%s/%s", prop_dir, items[i].base);

		f = filp_open(alt, O_RDONLY, 0);
		if (IS_ERR(f))
			continue;

		fsz = i_size_read(file_inode(f));
		off_bytes = (u64)items[i].pgoff << PAGE_SHIFT;
		req_bytes = off_bytes + (u64)items[i].len;

		if (items[i].pgoff > (ULONG_MAX >> PAGE_SHIFT) ||
		    req_bytes < off_bytes ||
		    fsz <= 0 ||
		    (u64)fsz > (U64_MAX - PAGE_SIZE + 1) ||
		    PAGE_ALIGN((u64)fsz) < req_bytes) {
			fput(f);
			continue;
		}

		if (security_mmap_file(f, PROT_READ, MAP_SHARED | MAP_FIXED)) {
			fput(f);
			continue;
		}

		if (mmap_write_lock_killable(mm)) {
			fput(f);
			break;
		}

		/* Re-verify VMA identity under mmap_write_lock to prevent MAP_FIXED TOCTOU */
		vma = find_vma(mm, items[i].start);
		if (vma &&
		    vma->vm_start == items[i].start &&
		    vma->vm_end == items[i].start + items[i].len &&
		    vma->vm_pgoff == items[i].pgoff &&
		    vma->vm_file &&
		    !(vma->vm_flags & VM_WRITE) &&
		    (vma->vm_flags & VM_MAYSHARE)) {
			char *p = d_path(&vma->vm_file->f_path, path_buf, PATH_MAX);

			if (!IS_ERR(p) && strncmp(p, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) == 0) {
				const char *cur_base = p + DF_PROP_ORIG_LEN;
				size_t cur_blen = strlen(cur_base);

				if (cur_blen > 10 &&
				    memcmp(cur_base + cur_blen - 10, " (deleted)", 10) == 0)
					cur_blen -= 10;
				if (cur_blen == base_len &&
				    memcmp(cur_base, items[i].base, cur_blen) == 0) {
					res = do_mmap(f, items[i].start, items[i].len,
						      PROT_READ, MAP_SHARED | MAP_FIXED,
						      items[i].pgoff, &populate, &uf);
					if (!IS_ERR_VALUE(res))
						remapped++;
				}
			}
		}

		mmap_write_unlock(mm);
		userfaultfd_unmap_complete(mm, &uf);
		if (populate && !IS_ERR_VALUE(res))
			mm_populate(res, populate);
		fput(f);
	}

	if (remapped > 0)
		atomic64_add(remapped, &g_hit_vma_remap);

	kvfree(items);
	kfree(path_buf);
}

#define DF_VVAR_ZAP_BATCH	512U

static bool df_is_target_task_rcu(struct task_struct *p)
{
	const struct cred *cred;
	struct df_uid_table *tbl;
	struct df_pid_table *ptbl;
	uid_t uid;
	u32 i, tgid;

	if (!p || !static_branch_unlikely(&df_enabled_key))
		return false;

	cred = __task_cred(p);
	if (!cred)
		return false;
	uid = from_kuid_munged(&init_user_ns, cred->uid);
	if (uid < 10000U)
		return false;

	if (uid >= 99000U && uid <= 99999U &&
	    (READ_ONCE(g_v4_opts) & DF_V4_OPT_ISOLATED_SCOPE))
		return true;

	tbl = rcu_dereference(g_df_uids);
	if (tbl) {
		for (i = 0; i < tbl->count; i++) {
			if (tbl->uids[i] == uid)
				return true;
		}
	}
	if (uid >= 99000U) {
		ptbl = rcu_dereference(g_df_pids);
		if (ptbl) {
			tgid = (u32)task_tgid_nr(p);
			for (i = 0; i < ptbl->count; i++) {
				if (ptbl->entries[i].tgid == tgid &&
				    ptbl->entries[i].uid == uid)
					return true;
			}
		}
	}
	return false;
}

/* Zap vvar PTEs on already-running scoped tasks (or all app tasks on disable/reset)
 * so next vDSO call faults in the right vvar page.
 * Must be called strictly OUTSIDE g_df_sem and any non-sleepable lock. */
static void df_zap_vvar_scoped_tasks(bool zap_all_apps)
{
	struct task_struct **tasks;
	struct task_struct *p;
	u32 cnt = 0, i;

	if (!zap_all_apps && !static_branch_unlikely(&df_enabled_key))
		return;

	tasks = kmalloc_array(DF_VVAR_ZAP_BATCH, sizeof(*tasks), GFP_KERNEL);
	if (!tasks)
		return;

	rcu_read_lock();
	for_each_process(p) {
		if (cnt >= DF_VVAR_ZAP_BATCH)
			break;
		if ((p->flags & PF_KTHREAD) || !READ_ONCE(p->mm))
			continue;
		if (zap_all_apps) {
			const struct cred *cred = __task_cred(p);
			if (!cred || from_kuid_munged(&init_user_ns, cred->uid) < 10000U)
				continue;
		} else if (!df_is_target_task_rcu(p)) {
			continue;
		}
		if (refcount_inc_not_zero(&p->usage))
			tasks[cnt++] = p;
	}
	rcu_read_unlock();

	for (i = 0; i < cnt; i++) {
		struct mm_struct *mm = get_task_mm(tasks[i]);

		if (mm) {
			df_zap_vvar_vmas(mm);
			mmput(mm);
		}
		put_task_struct(tasks[i]);
	}
	kfree(tasks);
}

void df_on_uid_change(void)
{
	if (!static_branch_unlikely(&df_enabled_key))
		return;
	if (!thread_group_leader(current) || !current->mm)
		return;
	if (!df_is_target_uid_current())
		return;
	df_zap_vvar_vmas(current->mm);
	if (READ_ONCE(g_v4_opts) & DF_V4_OPT_AUTO_VMA_REMAP)
		df_remap_prop_vmas_current();
}

void df_on_comm_change(const char *comm)
{
	uid_t uid;

	if (!comm || !static_branch_unlikely(&df_enabled_key))
		return;
	if (!(READ_ONCE(g_v4_opts) & DF_V4_OPT_SETTINGS_PROPS))
		return;
	if (!thread_group_leader(current) || !current->mm)
		return;
	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (uid != 1000U)
		return;
	if (strcmp(comm, "ndroid.settings") != 0 &&
	    strcmp(comm, "com.android.set") != 0)
		return;
	if (df_add_prop_only_pid_current())
		df_remap_prop_vmas_current();
}

/* ==================== Root-only control channel ==================== */

static void df_reset_all_locked(void)
{
	struct df_uid_table *old_tbl;
	struct df_pid_table *old_ptbl;
	u32 i;

	old_tbl = rcu_dereference_protected(g_df_uids, lockdep_is_held(&g_df_sem));
	rcu_assign_pointer(g_df_uids, NULL);
	if (old_tbl)
		kfree_rcu(old_tbl, rcu);

	old_ptbl = rcu_dereference_protected(g_df_pids, lockdep_is_held(&g_df_sem));
	rcu_assign_pointer(g_df_pids, NULL);
	if (old_ptbl)
		kfree_rcu(old_ptbl, rcu);

	g_uname_release[0] = '\0';
	g_uname_version[0] = '\0';
	g_uname_domainname[0] = '\0';
	g_proc_version[0] = '\0';

	WRITE_ONCE(g_uptime_offset_sec, 0);
	WRITE_ONCE(g_totalram_bytes, 0);
	WRITE_ONCE(g_storage_total_bytes, 0);
	WRITE_ONCE(g_storage_avail_bytes, 0);
	WRITE_ONCE(g_storage_reserve_bytes, 0);
	WRITE_ONCE(g_target_cpu_cores, 0);
	WRITE_ONCE(g_anti_homo_enabled, 0);
	WRITE_ONCE(g_anti_homo_ino_salt, 0);
	WRITE_ONCE(g_anti_homo_time_reduce_sec, 0);
	WRITE_ONCE(g_anti_homo_time_nsec_salt, 0);
	WRITE_ONCE(g_net_hide_enabled, 0);
	WRITE_ONCE(g_battery_enabled, 0);
	WRITE_ONCE(g_battery_seed, 0);
	WRITE_ONCE(g_battery_full_uah, 0);
	WRITE_ONCE(g_battery_design_uah, 0);
	WRITE_ONCE(g_v4_opts, 0);
	{
		unsigned long pflags;
		spin_lock_irqsave(&g_prop_only_lock, pflags);
		memset(g_prop_only_tgids, 0, sizeof(g_prop_only_tgids));
		g_prop_only_head = 0;
		spin_unlock_irqrestore(&g_prop_only_lock, pflags);
	}

	g_boot_id_valid = false;
	memset(g_boot_id, 0, sizeof(g_boot_id));

	for (i = 0; i < DF_MAX_BLOB_SLOTS; i++) {
		vfree(g_blobs[i].data);
		g_blobs[i].data = NULL;
		g_blobs[i].len = 0;
	}

	g_sysfs_count = 0;
	WRITE_ONCE(g_path_rule_count, 0);
	WRITE_ONCE(g_file_redir_count, 0);
	g_prop_dir[0] = '\0';
	WRITE_ONCE(g_prop_dir_len, 0);
	atomic_set(&g_df_desired_enabled, 0);
}

/* Synchronize df_enabled_key strictly OUTSIDE g_df_sem to eliminate
 * cpu_hotplug_lock -> kernfs_rwsem -> g_df_sem -> cpu_hotplug_lock deadlock. */
static void df_sync_static_branches(void)
{
	bool want;

	mutex_lock(&g_df_branch_lock);
	want = atomic_read(&g_df_desired_enabled) != 0;
	if (want) {
		if (!static_key_enabled(&df_enabled_key))
			static_branch_enable(&df_enabled_key);
	} else {
		if (static_key_enabled(&df_enabled_key))
			static_branch_disable(&df_enabled_key);
	}
	mutex_unlock(&g_df_branch_lock);
}

int df_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user *arg)
{
	int ret = 0;

	if ((u32)magic1 != DF_CTRL_MAGIC1 || (u32)magic2 != DF_CTRL_MAGIC2)
		return 1; /* not ours -> continue original sys_reboot */

	/* Managed target apps must never probe df_kernel presence or query hw_serial */
	if (df_is_target_uid_current())
		return 1;

	/* v5 headless auth commands perform their own cryptographic / APK-cert access control */
	switch (cmd) {
	case DF_CMD_LOAD_GRANT:
		return df_auth_cmd_load_grant(arg);
	case DF_CMD_LOAD_OPS:
		return df_auth_cmd_load_ops(arg);
	case DF_CMD_ELEVATE:
		return df_auth_cmd_elevate();
	case DF_CMD_GET_GRANT_STATUS:
		return df_auth_cmd_get_status(arg);
	case DF_CMD_GET_CHACHA_KEY:
		return df_auth_cmd_get_chacha_key(arg);
	case DF_CMD_GET_LAST_DENY:
		return df_auth_cmd_get_last_deny(arg);
	default:
		break;
	}

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID)) {
		uid_t caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caps = DF_CAPS_NONE;
		bool ok = false;

		if (caller_uid == 2000U && df_auth_shell_allowed())
			ok = true;
		else if (caller_uid >= 10000U && df_auth_check_app_caps(caller_uid, &caps))
			ok = true;
		if (!ok)
			return 1;
	}

	switch (cmd) {
	case DF_CMD_PING: {
		u32 ver = DF_KERNEL_API_VERSION;
		if (arg && copy_to_user(arg, &ver, sizeof(ver)))
			return -EFAULT;
		return 0;
	}

	case DF_CMD_RESET:
		atomic_set(&g_df_desired_enabled, 0);
		df_sync_static_branches();
		down_write(&g_df_sem);
		df_reset_all_locked();
		up_write(&g_df_sem);
		df_sync_static_branches();
		df_zap_vvar_scoped_tasks(true);
		return 0;

	case DF_CMD_SET_ENABLE: {
		u32 en = 0;
		if (!arg || copy_from_user(&en, arg, sizeof(en)))
			return -EFAULT;
		atomic_set(&g_df_desired_enabled, en ? 1 : 0);
		df_sync_static_branches();
		df_zap_vvar_scoped_tasks(!en);
		return 0;
	}

	case DF_CMD_SET_UIDS: {
		struct df_cmd_uids *req;
		struct df_uid_table *ntbl, *otbl;
		u32 i, cnt = 0;

		req = kmalloc(sizeof(*req), GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (!arg || copy_from_user(req, arg, sizeof(*req))) {
			kfree(req);
			return -EFAULT;
		}
		if (req->count > DF_MAX_UIDS) {
			kfree(req);
			return -EINVAL;
		}
		ntbl = kzalloc(sizeof(*ntbl), GFP_KERNEL);
		if (!ntbl) {
			kfree(req);
			return -ENOMEM;
		}
		for (i = 0; i < req->count; i++) {
			if (req->uids[i] >= 10000U)
				ntbl->uids[cnt++] = req->uids[i];
		}
		ntbl->count = cnt;
		kfree(req);

		down_write(&g_df_sem);
		otbl = rcu_dereference_protected(g_df_uids, lockdep_is_held(&g_df_sem));
		rcu_assign_pointer(g_df_uids, ntbl);
		up_write(&g_df_sem);
		if (otbl)
			kfree_rcu(otbl, rcu);
		df_zap_vvar_scoped_tasks(true);
		return 0;
	}

	case DF_CMD_SET_UNAME: {
		struct df_cmd_uname *req = kmalloc(sizeof(*req), GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (!arg || copy_from_user(req, arg, sizeof(*req))) {
			kfree(req);
			return -EFAULT;
		}
		req->release[sizeof(req->release) - 1] = '\0';
		req->version[sizeof(req->version) - 1] = '\0';
		req->proc_version[sizeof(req->proc_version) - 1] = '\0';

		down_write(&g_df_sem);
		strscpy(g_uname_release, req->release, sizeof(g_uname_release));
		strscpy(g_uname_version, req->version, sizeof(g_uname_version));
		strscpy(g_proc_version, req->proc_version, sizeof(g_proc_version));
		up_write(&g_df_sem);
		kfree(req);
		return 0;
	}

	case DF_CMD_SET_TIME: {
		struct df_cmd_time req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		if (req.uptime_offset_sec < 0)
			req.uptime_offset_sec = 0;
		if (req.uptime_offset_sec > 315360000LL)
			req.uptime_offset_sec = 315360000LL;
		WRITE_ONCE(g_uptime_offset_sec, req.uptime_offset_sec);
		return 0;
	}

	case DF_CMD_SET_MEM_STORAGE: {
		struct df_cmd_mem_storage req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		WRITE_ONCE(g_totalram_bytes, req.totalram_bytes);
		WRITE_ONCE(g_storage_total_bytes, req.storage_total_bytes);
		WRITE_ONCE(g_storage_avail_bytes, req.storage_avail_bytes);
		WRITE_ONCE(g_storage_reserve_bytes, req.storage_reserve_bytes);
		WRITE_ONCE(g_target_cpu_cores, req.target_cpu_cores);
		return 0;
	}

	case DF_CMD_SET_BOOT_ID: {
		struct df_cmd_boot_id req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		down_write(&g_df_sem);
		g_boot_id_valid = (req.valid != 0);
		memcpy(g_boot_id, req.uuid, 16);
		up_write(&g_df_sem);
		return 0;
	}

	case DF_CMD_SET_PROC_BLOB: {
		struct df_cmd_blob req;
		char *nbuf = NULL;

		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		if (req.slot >= DF_MAX_BLOB_SLOTS || req.len > DF_MAX_BLOB_SIZE)
			return -EINVAL;
		if (req.len > 0) {
			nbuf = vmalloc(req.len + 1);
			if (!nbuf)
				return -ENOMEM;
			if (copy_from_user(nbuf, (const void __user *)(unsigned long)req.user_ptr, req.len)) {
				vfree(nbuf);
				return -EFAULT;
			}
			nbuf[req.len] = '\0';
		}
		down_write(&g_df_sem);
		vfree(g_blobs[req.slot].data);
		g_blobs[req.slot].data = nbuf;
		g_blobs[req.slot].len = req.len;
		up_write(&g_df_sem);
		return 0;
	}

	case DF_CMD_CLEAR_SYSFS:
		down_write(&g_df_sem);
		g_sysfs_count = 0;
		up_write(&g_df_sem);
		return 0;

	case DF_CMD_ADD_SYSFS_KV: {
		struct df_cmd_sysfs_kv *req;
		const char *p;
		size_t plen, vlen;
		u32 i;

		req = kmalloc(sizeof(*req), GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (!arg || copy_from_user(req, arg, sizeof(*req))) {
			kfree(req);
			return -EFAULT;
		}
		req->path[DF_MAX_SYSFS_PATH - 1] = '\0';
		req->val[DF_MAX_SYSFS_VAL - 1] = '\0';

		p = req->path;
		if (strncmp(p, "/sys/", 5) == 0)
			p += 4;
		plen = strlen(p);
		vlen = strlen(req->val);
		if (plen == 0 || plen >= DF_MAX_SYSFS_PATH) {
			kfree(req);
			return -EINVAL;
		}

		down_write(&g_df_sem);
		if (!g_sysfs_entries) {
			g_sysfs_entries = vzalloc(sizeof(*g_sysfs_entries) * DF_MAX_SYSFS_ENTRIES);
			if (!g_sysfs_entries) {
				up_write(&g_df_sem);
				kfree(req);
				return -ENOMEM;
			}
		}
		/* Update existing entry if present */
		for (i = 0; i < g_sysfs_count; i++) {
			if (g_sysfs_entries[i].path_len == (u16)plen &&
			    memcmp(g_sysfs_entries[i].path, p, plen) == 0) {
				memcpy(g_sysfs_entries[i].val, req->val, vlen + 1);
				g_sysfs_entries[i].val_len = (u16)vlen;
				up_write(&g_df_sem);
				kfree(req);
				return 0;
			}
		}
		if (g_sysfs_count >= DF_MAX_SYSFS_ENTRIES) {
			up_write(&g_df_sem);
			kfree(req);
			return -ENOSPC;
		}
		memcpy(g_sysfs_entries[g_sysfs_count].path, p, plen + 1);
		g_sysfs_entries[g_sysfs_count].path_len = (u16)plen;
		memcpy(g_sysfs_entries[g_sysfs_count].val, req->val, vlen + 1);
		g_sysfs_entries[g_sysfs_count].val_len = (u16)vlen;
		g_sysfs_count++;
		up_write(&g_df_sem);
		kfree(req);
		return 0;
	}

	case DF_CMD_CLEAR_PATH_RULES:
		down_write(&g_df_sem);
		WRITE_ONCE(g_path_rule_count, 0);
		up_write(&g_df_sem);
		return 0;

	case DF_CMD_ADD_PATH_RULE: {
		struct df_cmd_path_rule req;
		size_t plen;
		u32 i;

		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		req.prefix[DF_MAX_PATH_RULE_LEN - 1] = '\0';
		plen = strlen(req.prefix);
		if (plen == 0 || req.prefix[0] != '/')
			return -EINVAL;

		down_write(&g_df_sem);
		/* Deduplicate identical path rules */
		for (i = 0; i < g_path_rule_count; i++) {
			if (g_path_rule_lens[i] == (u16)plen &&
			    memcmp(g_path_rules[i], req.prefix, plen) == 0) {
				up_write(&g_df_sem);
				return 0;
			}
		}
		if (g_path_rule_count >= DF_MAX_PATH_RULES) {
			up_write(&g_df_sem);
			return -ENOSPC;
		}
		memcpy(g_path_rules[g_path_rule_count], req.prefix, plen + 1);
		g_path_rule_lens[g_path_rule_count] = (u16)plen;
		WRITE_ONCE(g_path_rule_count, g_path_rule_count + 1);
		up_write(&g_df_sem);
		return 0;
	}

	case DF_CMD_SET_PROP_DIR: {
		struct df_cmd_prop_dir req;
		size_t dlen;

		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		req.dir[DF_MAX_PROP_DIR_LEN - 1] = '\0';
		dlen = strlen(req.dir);
		while (dlen > 1 && req.dir[dlen - 1] == '/') {
			req.dir[--dlen] = '\0';
		}
		if (dlen > 0 && (dlen <= 1 || req.dir[0] != '/'))
			return -EINVAL;

		down_write(&g_df_sem);
		if (dlen == 0) {
			g_prop_dir[0] = '\0';
			WRITE_ONCE(g_prop_dir_len, 0);
		} else {
			memcpy(g_prop_dir, req.dir, dlen + 1);
			WRITE_ONCE(g_prop_dir_len, (u16)dlen);
		}
		up_write(&g_df_sem);
		return 0;
	}

	case DF_CMD_GET_STATS: {
		struct df_cmd_stats st;
		struct df_uid_table *tbl;

		memset(&st, 0, sizeof(st));
		st.api_version = DF_KERNEL_API_VERSION;
		st.enabled = static_key_enabled(&df_enabled_key) ? 1U : 0U;

		down_read(&g_df_sem);
		tbl = rcu_dereference_protected(g_df_uids, lockdep_is_held(&g_df_sem));
		st.uid_count = tbl ? tbl->count : 0U;
		st.sysfs_count = g_sysfs_count;
		st.rule_count = g_path_rule_count;
		st.target_cpu_cores = READ_ONCE(g_target_cpu_cores);
		up_read(&g_df_sem);

		st.hit_uname = (u64)atomic64_read(&g_hit_uname);
		st.hit_proc = (u64)atomic64_read(&g_hit_proc);
		st.hit_sysfs = (u64)atomic64_read(&g_hit_sysfs);
		st.hit_statfs = (u64)atomic64_read(&g_hit_statfs);
		st.hit_prop_redir = (u64)atomic64_read(&g_hit_prop_redir);
		st.hit_filter = (u64)atomic64_read(&g_hit_filter);
		st.hit_net_hide = (u64)atomic64_read(&g_hit_net_hide);
		st.hit_stat = (u64)atomic64_read(&g_hit_stat);
		st.hit_battery = (u64)atomic64_read(&g_hit_battery);
		st.anti_homo_enabled = READ_ONCE(g_anti_homo_enabled);
		st.net_hide_enabled = READ_ONCE(g_net_hide_enabled);
		st.battery_enabled = READ_ONCE(g_battery_enabled);
		st.v4_opts = READ_ONCE(g_v4_opts);
		st.hit_vma_remap = (u64)atomic64_read(&g_hit_vma_remap);

		if (!arg || copy_to_user(arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}

	case DF_CMD_CLEAR_FILE_REDIR:
		down_write(&g_df_sem);
		WRITE_ONCE(g_file_redir_count, 0);
		up_write(&g_df_sem);
		return 0;

	case DF_CMD_ADD_FILE_REDIR: {
		struct df_cmd_file_redir *req;
		size_t slen, dlen;
		u32 i;

		req = kmalloc(sizeof(*req), GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (!arg || copy_from_user(req, arg, sizeof(*req))) {
			kfree(req);
			return -EFAULT;
		}
		req->src[DF_MAX_REDIR_SRC_LEN - 1] = '\0';
		req->dst[DF_MAX_REDIR_DST_LEN - 1] = '\0';
		slen = strlen(req->src);
		dlen = strlen(req->dst);
		while (slen > 1 && req->src[slen - 1] == '/')
			req->src[--slen] = '\0';
		while (dlen > 1 && req->dst[dlen - 1] == '/')
			req->dst[--dlen] = '\0';
		if (slen <= 1 || dlen <= 1 || req->src[0] != '/' || req->dst[0] != '/') {
			kfree(req);
			return -EINVAL;
		}

		down_write(&g_df_sem);
		if (!g_file_redirs) {
			g_file_redirs = vzalloc(sizeof(*g_file_redirs) * DF_MAX_FILE_REDIRS);
			if (!g_file_redirs) {
				up_write(&g_df_sem);
				kfree(req);
				return -ENOMEM;
			}
		}
		for (i = 0; i < g_file_redir_count; i++) {
			if (g_file_redirs[i].src_len == (u16)slen &&
			    memcmp(g_file_redirs[i].src, req->src, slen) == 0) {
				memcpy(g_file_redirs[i].dst, req->dst, dlen + 1);
				g_file_redirs[i].dst_len = (u16)dlen;
				up_write(&g_df_sem);
				kfree(req);
				return 0;
			}
		}
		if (g_file_redir_count >= DF_MAX_FILE_REDIRS) {
			up_write(&g_df_sem);
			kfree(req);
			return -ENOSPC;
		}
		memcpy(g_file_redirs[g_file_redir_count].src, req->src, slen + 1);
		g_file_redirs[g_file_redir_count].src_len = (u16)slen;
		memcpy(g_file_redirs[g_file_redir_count].dst, req->dst, dlen + 1);
		g_file_redirs[g_file_redir_count].dst_len = (u16)dlen;
		WRITE_ONCE(g_file_redir_count, g_file_redir_count + 1);
		up_write(&g_df_sem);
		kfree(req);
		return 0;
	}

	case DF_CMD_CLEAR_SCOPE_PIDS: {
		struct df_pid_table *otbl;
		down_write(&g_df_sem);
		otbl = rcu_dereference_protected(g_df_pids, lockdep_is_held(&g_df_sem));
		rcu_assign_pointer(g_df_pids, NULL);
		up_write(&g_df_sem);
		if (otbl)
			kfree_rcu(otbl, rcu);
		df_zap_vvar_scoped_tasks(true);
		return 0;
	}

	case DF_CMD_ADD_SCOPE_PID: {
		struct df_cmd_scope_pid req;
		struct df_pid_table *ntbl, *otbl;
		u32 i, cnt = 0;
		bool exists = false, evicted = false;

		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		if (req.tgid == 0 || req.uid < 99000U)
			return -EINVAL;

		ntbl = kzalloc(sizeof(*ntbl), GFP_KERNEL);
		if (!ntbl)
			return -ENOMEM;

		down_write(&g_df_sem);
		otbl = rcu_dereference_protected(g_df_pids, lockdep_is_held(&g_df_sem));
		if (otbl) {
			for (i = 0; i < otbl->count; i++) {
				if (otbl->entries[i].tgid == req.tgid &&
				    otbl->entries[i].uid == req.uid) {
					exists = true;
				}
				if (cnt < DF_MAX_SCOPE_PIDS)
					ntbl->entries[cnt++] = otbl->entries[i];
			}
		}
		if (!exists) {
			if (cnt >= DF_MAX_SCOPE_PIDS) {
				memmove(&ntbl->entries[0], &ntbl->entries[1],
					sizeof(ntbl->entries[0]) * (DF_MAX_SCOPE_PIDS - 1));
				cnt = DF_MAX_SCOPE_PIDS - 1;
				evicted = true;
			}
			ntbl->entries[cnt].tgid = req.tgid;
			ntbl->entries[cnt].uid = req.uid;
			cnt++;
		}
		ntbl->count = cnt;
		rcu_assign_pointer(g_df_pids, ntbl);
		up_write(&g_df_sem);
		if (otbl)
			kfree_rcu(otbl, rcu);
		df_zap_vvar_scoped_tasks(evicted);
		return 0;
	}

	case DF_CMD_SET_ANTI_HOMO: {
		struct df_cmd_anti_homo req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		req.domainname[sizeof(req.domainname) - 1] = '\0';
		down_write(&g_df_sem);
		strscpy(g_uname_domainname, req.domainname, sizeof(g_uname_domainname));
		WRITE_ONCE(g_anti_homo_ino_salt, req.ino_salt);
		WRITE_ONCE(g_anti_homo_time_reduce_sec, req.time_reduce_sec);
		WRITE_ONCE(g_anti_homo_time_nsec_salt, req.time_nsec_salt);
		WRITE_ONCE(g_anti_homo_enabled, req.enabled ? 1U : 0U);
		up_write(&g_df_sem);
		return 0;
	}

	case DF_CMD_SET_NET_HIDE: {
		struct df_cmd_net_hide req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		WRITE_ONCE(g_net_hide_enabled, req.enabled ? 1U : 0U);
		return 0;
	}

	case DF_CMD_SET_BATTERY: {
		struct df_cmd_battery req;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		WRITE_ONCE(g_battery_seed, req.seed);
		WRITE_ONCE(g_battery_full_uah, req.full_uah);
		WRITE_ONCE(g_battery_design_uah, req.design_uah);
		WRITE_ONCE(g_battery_enabled, req.enabled ? 1U : 0U);
		return 0;
	}

	case DF_CMD_SET_V4_OPTS: {
		struct df_cmd_v4_opts req;
		u32 old_opts;
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		old_opts = xchg(&g_v4_opts, req.flags);
		if ((old_opts ^ req.flags) & DF_V4_OPT_ISOLATED_SCOPE)
			df_zap_vvar_scoped_tasks(!(req.flags & DF_V4_OPT_ISOLATED_SCOPE));
		else if (req.flags & DF_V4_OPT_ISOLATED_SCOPE)
			df_zap_vvar_scoped_tasks(false);
		return 0;
	}

	default:
		ret = -EINVAL;
		break;
	}
	return ret;
}
