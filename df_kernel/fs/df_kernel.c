// SPDX-License-Identifier: GPL-2.0
/*
 * Per-UID virtualized device profile read-layer for Linux 6.1 GKI.
 * Keeps host system services and non-scoped UIDs untouched.
 */
#include <linux/df_kernel.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/kernfs.h>
#include <linux/ktime.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/path.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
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
#include <linux/utsname.h>
#include <linux/vmalloc.h>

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
static DEFINE_SPINLOCK(g_prop_only_lock);
static u32 g_prop_only_tgids[DF_MAX_PROP_ONLY_PIDS];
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

static bool df_is_prop_only_pid_current(void)
{
	u32 tgid = (u32)task_tgid_nr(current);
	u32 i;
	unsigned long flags;
	bool found = false;

	if (!tgid)
		return false;
	spin_lock_irqsave(&g_prop_only_lock, flags);
	for (i = 0; i < DF_MAX_PROP_ONLY_PIDS; i++) {
		if (g_prop_only_tgids[i] == tgid) {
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
	u32 i;
	unsigned long flags;
	bool added = false;

	if (!tgid)
		return false;
	spin_lock_irqsave(&g_prop_only_lock, flags);
	for (i = 0; i < DF_MAX_PROP_ONLY_PIDS; i++) {
		if (g_prop_only_tgids[i] == tgid) {
			spin_unlock_irqrestore(&g_prop_only_lock, flags);
			return false;
		}
	}
	g_prop_only_tgids[g_prop_only_head % DF_MAX_PROP_ONLY_PIDS] = tgid;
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

/* ==================== time / uptime / btime ==================== */

void df_adjust_uptime(struct timespec64 *uptime, struct timespec64 *idle)
{
	s64 off;

	if (!uptime || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off <= 0)
		return;

	uptime->tv_sec += off;
	if (idle) {
		u32 cores = READ_ONCE(g_target_cpu_cores);
		if (!cores)
			cores = num_possible_cpus();
		/* Keep idle time consistent with multi-core uptime */
		idle->tv_sec += (off * (s64)cores * 85LL) / 100LL;
	}
}

void df_adjust_boottime_ts64(struct timespec64 *tp)
{
	s64 off;

	if (!tp || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 0)
		tp->tv_sec += off;
}

u64 df_adjust_btime_sec(u64 btime_sec)
{
	s64 off;

	if (!df_is_target_uid_current())
		return btime_sec;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 0 && btime_sec > (u64)off)
		return btime_sec - (u64)off;
	return btime_sec;
}

/* ==================== sysinfo / statfs / boot_id ==================== */

void df_apply_sysinfo(struct sysinfo *info)
{
	s64 off;
	u64 target_ram;

	if (!info || !df_is_target_uid_current())
		return;

	off = READ_ONCE(g_uptime_offset_sec);
	if (off > 0)
		info->uptime += off;

	target_ram = READ_ONCE(g_totalram_bytes);
	if (target_ram > 0 && info->totalram > 0) {
		u64 unit = info->mem_unit ? (u64)info->mem_unit : 1ULL;
		u64 old_total = (u64)info->totalram;
		u64 new_total = div64_u64(target_ram, unit);

		if (new_total > 0) {
			u64 new_free = div64_u64((u64)info->freeram * new_total, old_total);
			u64 new_buf = div64_u64((u64)info->bufferram * new_total, old_total);
			u64 new_shr = div64_u64((u64)info->sharedram * new_total, old_total);

			if (new_free > new_total)
				new_free = new_total / 3ULL;
			info->totalram = (unsigned long)new_total;
			info->freeram = (unsigned long)new_free;
			info->bufferram = (unsigned long)new_buf;
			info->sharedram = (unsigned long)new_shr;
		}
	}
}

void df_apply_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	u64 total_b, avail_b, reserve_b, bsize;
	long magic;

	if (!dentry || !buf || !df_is_target_uid_current())
		return;

	total_b = READ_ONCE(g_storage_total_bytes);
	avail_b = READ_ONCE(g_storage_avail_bytes);
	reserve_b = READ_ONCE(g_storage_reserve_bytes);
	if (!total_b && !avail_b)
		return;

	magic = buf->f_type;
	if (magic != F2FS_SUPER_MAGIC && magic != EXT4_SUPER_MAGIC &&
	    magic != FUSE_SUPER_MAGIC && magic != SDCARDFS_SUPER_MAGIC)
		return;

	bsize = buf->f_bsize ? (u64)buf->f_bsize : 4096ULL;
	/* Only scale large user-data partitions (>= 8 GiB) */
	if (buf->f_blocks < div64_u64(8ULL << 30, bsize))
		return;

	if (total_b > 0)
		buf->f_blocks = div64_u64(total_b, bsize);
	if (avail_b > 0) {
		u64 ab = div64_u64(avail_b, bsize);
		u64 rb = reserve_b ? div64_u64(reserve_b, bsize) : 0ULL;
		u64 fb;

		if (ab > buf->f_blocks)
			ab = buf->f_blocks / 2ULL;
		fb = ab + rb;
		if (fb > buf->f_blocks)
			fb = buf->f_blocks;
		buf->f_bavail = ab;
		buf->f_bfree = fb;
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

static u64 df_perturb_ino_raw(struct inode *inode, u64 orig_ino)
{
	u32 salt;
	u64 delta;

	if (!inode || !inode->i_sb || orig_ino < 16ULL)
		return orig_ino;
	if (!df_is_stable_fs_magic(inode->i_sb->s_magic))
		return orig_ino;
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode) ||
	    S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode))
		return orig_ino;

	salt = READ_ONCE(g_anti_homo_ino_salt);
	if (!salt)
		return orig_ino;
	delta = (u64)(salt & 0x000FFFFFU) + 17ULL;
	return orig_ino + delta;
}

unsigned long df_map_vma_ino(struct file *file, unsigned long orig_ino)
{
	if (!file || !READ_ONCE(g_anti_homo_enabled) || !df_is_target_uid_current())
		return orig_ino;
	return (unsigned long)df_perturb_ino_raw(file_inode(file), (u64)orig_ino);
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
	u32 red_base, nsec_salt;
	s64 now_sec, red_sec;
	u32 nsec_mix;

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

	red_base = READ_ONCE(g_anti_homo_time_reduce_sec);
	nsec_salt = READ_ONCE(g_anti_homo_time_nsec_salt);
	if (red_base > 0) {
		now_sec = (s64)ktime_get_real_seconds();
		if (now_sec > 1700000000LL) {
			red_sec = (s64)red_base + (s64)((inode->i_ino ^ nsec_salt) & 0x3FFU);
			nsec_mix = (u32)((nsec_salt + (u32)(inode->i_ino * 131ULL)) % 1000000000U);
			df_shift_ts(&stat->mtime, now_sec, red_sec, nsec_mix);
			df_shift_ts(&stat->ctime, now_sec, red_sec, nsec_mix);
			df_shift_ts(&stat->atime, now_sec, red_sec, nsec_mix);
		}
	}
	atomic64_inc(&g_hit_stat);
}

/* Dynamic Ring-0 battery sysfs matching BatteryHooker.java exact formula & UTC wall-clock */
static bool df_kernfs_try_battery_show(struct seq_file *sf, const char *kpath)
{
	const char *ps, *slash, *attr;
	u32 seed, base_lvl, floor_lvl, sec_of_day;
	s32 lvl, temp_tenths, temp_now, cur_ua, mv;
	u64 now_sec, full_uah, design_uah, charge_cnt;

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

	/* Charger supplies (usb, ac, wireless, gcpm, tcpm*, dc): report offline while discharging */
	if (!((slash - ps) == 7 && memcmp(ps, "battery", 7) == 0)) {
		if (strcmp(attr, "online") == 0) {
			seq_puts(sf, "0\n");
			atomic64_inc(&g_hit_battery);
			return true;
		}
		if (strcmp(attr, "current_max") == 0 || strcmp(attr, "voltage_max") == 0) {
			seq_puts(sf, "0\n");
			atomic64_inc(&g_hit_battery);
			return true;
		}
		return false;
	}

	seed = READ_ONCE(g_battery_seed);
	base_lvl = 42U + ((seed & 0x7fffffffU) % 48U);
	floor_lvl = 25U + (seed & 7U);
	temp_tenths = 250 + (s32)(((seed >> 8) & 0x7fffffffU) % 80U);
	cur_ua = -(180000 + (s32)(((seed >> 16) & 0x7fffffffU) % 160000U));
	now_sec = (u64)ktime_get_real_seconds();
	sec_of_day = (u32)(now_sec % 86400ULL);
	lvl = (s32)base_lvl - (s32)(sec_of_day / 1320U);
	if (lvl < (s32)floor_lvl)
		lvl = (s32)floor_lvl;
	mv = 3350 + lvl * 10;
	temp_now = temp_tenths + (s32)((now_sec / 300ULL) % 5ULL) - 2;
	full_uah = READ_ONCE(g_battery_full_uah);
	if (!full_uah)
		full_uah = 5000000ULL;
	design_uah = READ_ONCE(g_battery_design_uah);
	if (!design_uah)
		design_uah = full_uah;
	charge_cnt = div64_u64(full_uah * (u64)lvl, 100ULL);

	if (strcmp(attr, "status") == 0) {
		seq_puts(sf, "Discharging\n");
	} else if (strcmp(attr, "capacity") == 0) {
		seq_printf(sf, "%d\n", lvl);
	} else if (strcmp(attr, "capacity_level") == 0) {
		seq_puts(sf, lvl >= 95 ? "Full\n" : lvl >= 80 ? "High\n" : lvl >= 15 ? "Normal\n" : "Low\n");
	} else if (strcmp(attr, "voltage_now") == 0 || strcmp(attr, "voltage_ocv") == 0) {
		seq_printf(sf, "%d\n", mv * 1000);
	} else if (strcmp(attr, "current_now") == 0 || strcmp(attr, "current_avg") == 0) {
		seq_printf(sf, "%d\n", cur_ua);
	} else if (strcmp(attr, "temp") == 0) {
		seq_printf(sf, "%d\n", temp_now);
	} else if (strcmp(attr, "charge_counter") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)charge_cnt);
	} else if (strcmp(attr, "charge_full") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)full_uah);
	} else if (strcmp(attr, "charge_full_design") == 0) {
		seq_printf(sf, "%llu\n", (unsigned long long)design_uah);
	} else if (strcmp(attr, "present") == 0) {
		seq_puts(sf, "1\n");
	} else if (strcmp(attr, "health") == 0) {
		seq_puts(sf, "Good\n");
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
				seq_write(sf, g_sysfs_entries[i].val,
					  g_sysfs_entries[i].val_len);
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
		if (rlen > 0 && plen >= rlen && strncmp(kpath, rule, rlen) == 0) {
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

bool df_should_filter_path_name(const char *path_str)
{
	u32 cores, i;
	size_t plen;
	bool filtered = false;

	if (!path_str || path_str[0] != '/' || !df_is_target_uid_current())
		return false;

	cores = READ_ONCE(g_target_cpu_cores);
	if (cores && df_is_excess_cpu_path(path_str, cores)) {
		atomic64_inc(&g_hit_filter);
		return true;
	}

	if (df_is_hidden_netdev_sysfs_path(path_str)) {
		atomic64_inc(&g_hit_net_hide);
		return true;
	}

	plen = strlen(path_str);
	down_read(&g_df_sem);
	for (i = 0; i < g_path_rule_count; i++) {
		u16 rlen = g_path_rule_lens[i];
		if (rlen > 0 && plen >= rlen &&
		    memcmp(path_str, g_path_rules[i], rlen) == 0) {
			filtered = true;
			break;
		}
	}
	up_read(&g_df_sem);

	if (filtered)
		atomic64_inc(&g_hit_filter);
	return filtered;
}

struct filename *df_maybe_redirect_prop_name(const char *orig_name)
{
	char alt[512];
	const char *rest;
	size_t orig_len, rest_len;
	struct filename *fn = NULL;
	u32 i;

	if (!orig_name || orig_name[0] != '/')
		return NULL;

	if (strncmp(orig_name, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) == 0) {
		if (!df_is_prop_redir_current())
			return NULL;
		rest = orig_name + DF_PROP_ORIG_LEN;
		if (!*rest || strstr(rest, ".."))
			return NULL;
		rest_len = strlen(rest);

		down_read(&g_df_sem);
		if (g_prop_dir_len > 0 &&
		    (size_t)g_prop_dir_len + 1 + rest_len + 1 < sizeof(alt)) {
			memcpy(alt, g_prop_dir, g_prop_dir_len);
			alt[g_prop_dir_len] = '/';
			memcpy(alt + g_prop_dir_len + 1, rest, rest_len + 1);
			fn = getname_kernel(alt);
			if (IS_ERR(fn))
				fn = NULL;
		}
		up_read(&g_df_sem);

		if (fn)
			atomic64_inc(&g_hit_prop_redir);
		return fn;
	}

	if (!df_is_target_uid_current())
		return NULL;

	if (!READ_ONCE(g_file_redir_count) || strstr(orig_name, ".."))
		return NULL;

	orig_len = strlen(orig_name);
	down_read(&g_df_sem);
	if (g_file_redirs && g_file_redir_count > 0) {
		for (i = 0; i < g_file_redir_count; i++) {
			u16 slen = g_file_redirs[i].src_len;
			u16 dlen = g_file_redirs[i].dst_len;

			if (orig_len == slen &&
			    memcmp(orig_name, g_file_redirs[i].src, slen) == 0) {
				if ((size_t)dlen + 1 < sizeof(alt)) {
					memcpy(alt, g_file_redirs[i].dst, dlen + 1);
					fn = getname_kernel(alt);
					if (IS_ERR(fn))
						fn = NULL;
				}
				break;
			}
			if (orig_len > slen && orig_name[slen] == '/' &&
			    memcmp(orig_name, g_file_redirs[i].src, slen) == 0) {
				rest = orig_name + slen;
				rest_len = orig_len - slen;
				if ((size_t)dlen + rest_len + 1 < sizeof(alt)) {
					memcpy(alt, g_file_redirs[i].dst, dlen);
					memcpy(alt + dlen, rest, rest_len + 1);
					fn = getname_kernel(alt);
					if (IS_ERR(fn))
						fn = NULL;
				}
				break;
			}
		}
	}
	up_read(&g_df_sem);

	if (fn)
		atomic64_inc(&g_hit_prop_redir);
	return fn;
}

bool df_rewrite_prop_path_buf(const char *in_path, char *out_buf, size_t out_sz)
{
	bool rewritten = false;
	bool is_target;
	size_t in_len;
	u32 i;

	if (!in_path || !out_buf || out_sz < DF_PROP_ORIG_LEN + 2)
		return false;

	is_target = df_is_target_uid_current();
	if (!is_target && !df_is_prop_redir_current())
		return false;

	in_len = strlen(in_path);
	down_read(&g_df_sem);
	if (is_target && g_file_redirs && g_file_redir_count > 0) {
		for (i = 0; i < g_file_redir_count; i++) {
			u16 dlen = g_file_redirs[i].dst_len;
			u16 slen = g_file_redirs[i].src_len;

			if (in_len == dlen &&
			    memcmp(in_path, g_file_redirs[i].dst, dlen) == 0) {
				if ((size_t)slen + 1 <= out_sz) {
					memcpy(out_buf, g_file_redirs[i].src, slen + 1);
					rewritten = true;
				}
				break;
			}
			if (in_len > dlen && in_path[dlen] == '/' &&
			    memcmp(in_path, g_file_redirs[i].dst, dlen) == 0) {
				size_t rlen = in_len - dlen;
				if ((size_t)slen + rlen + 1 <= out_sz) {
					memcpy(out_buf, g_file_redirs[i].src, slen);
					memcpy(out_buf + slen, in_path + dlen, rlen + 1);
					rewritten = true;
				}
				break;
			}
		}
	}
	if (!rewritten && g_prop_dir_len > 0 &&
	    strncmp(in_path, g_prop_dir, g_prop_dir_len) == 0 &&
	    in_path[g_prop_dir_len] == '/') {
		const char *rest = in_path + g_prop_dir_len + 1;
		size_t rlen = strlen(rest);

		if (DF_PROP_ORIG_LEN + rlen + 1 <= out_sz) {
			memcpy(out_buf, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN);
			memcpy(out_buf + DF_PROP_ORIG_LEN, rest, rlen + 1);
			rewritten = true;
		}
	}
	up_read(&g_df_sem);
	return rewritten;
}

bool df_seq_file_path_prop(struct seq_file *m, struct file *file)
{
	char *tmp, *p;
	char rewritten[256];
	bool ok = false;

	if (!m || !file || !df_is_prop_redir_current())
		return false;

	if (!READ_ONCE(g_prop_dir_len) && !READ_ONCE(g_file_redir_count))
		return false;

	tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!tmp)
		return false;

	p = d_path(&file->f_path, tmp, PATH_MAX);
	if (!IS_ERR(p) && df_rewrite_prop_path_buf(p, rewritten, sizeof(rewritten))) {
		seq_puts(m, rewritten);
		ok = true;
	}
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
			/* Only remap read-only shared Bionic property areas */
			if ((vma->vm_flags & VM_WRITE) || !(vma->vm_flags & VM_SHARED))
				continue;

			p = d_path(&vma->vm_file->f_path, path_buf, PATH_MAX);
			if (IS_ERR(p) || strncmp(p, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) != 0)
				continue;
			base = p + DF_PROP_ORIG_LEN;
			if (!*base || strchr(base, '/') || strstr(base, ".."))
				continue;
			blen = strlen(base);
			if (blen >= sizeof(items[cnt].base))
				continue;

			items[cnt].start = vma->vm_start;
			items[cnt].len = vma->vm_end - vma->vm_start;
			items[cnt].pgoff = vma->vm_pgoff;
			memcpy(items[cnt].base, base, blen + 1);
			cnt++;
		}
	}
	mmap_read_unlock(mm);

	for (i = 0; i < cnt; i++) {
		char alt[DF_MAX_PROP_DIR_LEN + 164];
		struct file *f;
		unsigned long res;

		if ((size_t)prop_dir_len + 1 + strlen(items[i].base) + 1 >= sizeof(alt))
			continue;
		snprintf(alt, sizeof(alt), "%s/%s", prop_dir, items[i].base);

		f = filp_open(alt, O_RDONLY, 0);
		if (IS_ERR(f))
			continue;
		if (i_size_read(file_inode(f)) > 0) {
			res = vm_mmap(f, items[i].start, items[i].len,
				      PROT_READ, MAP_SHARED | MAP_FIXED,
				      items[i].pgoff << PAGE_SHIFT);
			if (!IS_ERR_VALUE(res))
				remapped++;
		}
		fput(f);
	}

	if (remapped > 0)
		atomic64_add(remapped, &g_hit_vma_remap);

	kvfree(items);
	kfree(path_buf);
}

void df_on_uid_change(void)
{
	if (!static_branch_unlikely(&df_enabled_key))
		return;
	if (!(READ_ONCE(g_v4_opts) & DF_V4_OPT_AUTO_VMA_REMAP))
		return;
	if (!thread_group_leader(current) || !current->mm)
		return;
	if (!df_is_target_uid_current())
		return;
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
	g_path_rule_count = 0;
	WRITE_ONCE(g_file_redir_count, 0);
	g_prop_dir[0] = '\0';
	WRITE_ONCE(g_prop_dir_len, 0);

	if (static_key_enabled(&df_enabled_key))
		static_branch_disable(&df_enabled_key);
}

int df_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user *arg)
{
	int ret = 0;

	if ((u32)magic1 != DF_CTRL_MAGIC1 || (u32)magic2 != DF_CTRL_MAGIC2)
		return 1; /* not ours -> continue original sys_reboot */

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
		down_write(&g_df_sem);
		df_reset_all_locked();
		up_write(&g_df_sem);
		return 0;

	case DF_CMD_SET_ENABLE: {
		u32 en = 0;
		if (!arg || copy_from_user(&en, arg, sizeof(en)))
			return -EFAULT;
		down_write(&g_df_sem);
		if (en) {
			if (!static_key_enabled(&df_enabled_key))
				static_branch_enable(&df_enabled_key);
		} else {
			if (static_key_enabled(&df_enabled_key))
				static_branch_disable(&df_enabled_key);
		}
		up_write(&g_df_sem);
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
		g_path_rule_count = 0;
		up_write(&g_df_sem);
		return 0;

	case DF_CMD_ADD_PATH_RULE: {
		struct df_cmd_path_rule req;
		size_t plen;

		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		req.prefix[DF_MAX_PATH_RULE_LEN - 1] = '\0';
		plen = strlen(req.prefix);
		if (plen == 0 || req.prefix[0] != '/')
			return -EINVAL;

		down_write(&g_df_sem);
		if (g_path_rule_count >= DF_MAX_PATH_RULES) {
			up_write(&g_df_sem);
			return -ENOSPC;
		}
		memcpy(g_path_rules[g_path_rule_count], req.prefix, plen + 1);
		g_path_rule_lens[g_path_rule_count] = (u16)plen;
		g_path_rule_count++;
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
		if (slen == 0 || dlen == 0 || req->src[0] != '/' || req->dst[0] != '/') {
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
		return 0;
	}

	case DF_CMD_ADD_SCOPE_PID: {
		struct df_cmd_scope_pid req;
		struct df_pid_table *ntbl, *otbl;
		u32 i, cnt = 0;
		bool exists = false;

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
		if (!arg || copy_from_user(&req, arg, sizeof(req)))
			return -EFAULT;
		WRITE_ONCE(g_v4_opts, req.flags);
		return 0;
	}

	default:
		ret = -EINVAL;
		break;
	}
	return ret;
}
