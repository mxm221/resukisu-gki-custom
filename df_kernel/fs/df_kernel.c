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
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/kernfs.h>
#include <linux/ktime.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/mount.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/sysinfo.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>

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
static char g_proc_version[512];

static s64 g_uptime_offset_sec;
static u64 g_totalram_bytes;
static u64 g_storage_total_bytes;
static u64 g_storage_avail_bytes;
static u32 g_target_cpu_cores;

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
	u64 total_b, avail_b, bsize;
	long magic;

	if (!dentry || !buf || !df_is_target_uid_current())
		return;

	total_b = READ_ONCE(g_storage_total_bytes);
	avail_b = READ_ONCE(g_storage_avail_bytes);
	if (!total_b && !avail_b)
		return;

	magic = buf->f_type;
	if (magic != F2FS_SUPER_MAGIC && magic != EXT4_SUPER_MAGIC &&
	    magic != FUSE_SUPER_MAGIC && magic != SDCARDFS_SUPER_MAGIC)
		return;

	bsize = buf->f_bsize ? (u64)buf->f_bsize : 4096ULL;
	/* Only scale large user-data partitions (>= 16 GiB) */
	if (buf->f_blocks < div64_u64(16ULL << 30, bsize))
		return;

	if (total_b > 0)
		buf->f_blocks = div64_u64(total_b, bsize);
	if (avail_b > 0) {
		u64 ab = div64_u64(avail_b, bsize);
		if (ab > buf->f_blocks)
			ab = buf->f_blocks / 2ULL;
		buf->f_bavail = ab;
		buf->f_bfree = ab;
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

	if (!orig_name || orig_name[0] != '/' || !df_is_target_uid_current())
		return NULL;

	if (strncmp(orig_name, DF_PROP_ORIG_PREFIX, DF_PROP_ORIG_LEN) == 0) {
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
	size_t in_len;
	u32 i;

	if (!in_path || !out_buf || out_sz < DF_PROP_ORIG_LEN + 2 ||
	    !df_is_target_uid_current())
		return false;

	in_len = strlen(in_path);
	down_read(&g_df_sem);
	if (g_file_redirs && g_file_redir_count > 0) {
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

	if (!m || !file || !df_is_target_uid_current())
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
	g_proc_version[0] = '\0';

	WRITE_ONCE(g_uptime_offset_sec, 0);
	WRITE_ONCE(g_totalram_bytes, 0);
	WRITE_ONCE(g_storage_total_bytes, 0);
	WRITE_ONCE(g_storage_avail_bytes, 0);
	WRITE_ONCE(g_target_cpu_cores, 0);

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

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return 1;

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

	default:
		ret = -EINVAL;
		break;
	}
	return ret;
}
