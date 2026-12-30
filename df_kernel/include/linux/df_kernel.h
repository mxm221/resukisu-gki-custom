/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_DF_KERNEL_H
#define _LINUX_DF_KERNEL_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/jump_label.h>
#include <linux/ktime.h>
#else
#include <stdint.h>
#ifdef __linux__
#include <linux/types.h>
#else
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int64_t  __s64;
typedef uint8_t  __u8;
#endif
#endif

/* Private control channel via sys_prctl (and legacy sys_reboot) */
#define DF_CTRL_MAGIC1           0xDF158001U
#define DF_CTRL_MAGIC2           0x20261225U
#define DF_KERNEL_API_VERSION    0x0001000DU /* v5.12 */

/* Commands */
#define DF_CMD_PING              0x01U
#define DF_CMD_RESET             0x02U
#define DF_CMD_SET_ENABLE        0x03U
#define DF_CMD_SET_UIDS          0x04U
#define DF_CMD_SET_UNAME         0x05U
#define DF_CMD_SET_TIME          0x06U
#define DF_CMD_SET_MEM_STORAGE   0x07U
#define DF_CMD_SET_BOOT_ID       0x08U
#define DF_CMD_SET_PROC_BLOB     0x09U
#define DF_CMD_CLEAR_SYSFS       0x0AU
#define DF_CMD_ADD_SYSFS_KV      0x0BU
#define DF_CMD_CLEAR_PATH_RULES  0x0CU
#define DF_CMD_ADD_PATH_RULE     0x0DU
#define DF_CMD_SET_PROP_DIR      0x0EU
#define DF_CMD_GET_STATS         0x0FU
#define DF_CMD_CLEAR_FILE_REDIR  0x10U
#define DF_CMD_ADD_FILE_REDIR    0x11U
#define DF_CMD_ADD_SCOPE_PID     0x12U
#define DF_CMD_CLEAR_SCOPE_PIDS  0x13U
#define DF_CMD_SET_ANTI_HOMO     0x14U
#define DF_CMD_SET_NET_HIDE      0x15U
#define DF_CMD_SET_BATTERY       0x16U
#define DF_CMD_SET_V4_OPTS       0x17U
/* v5: headless server-signed Root + offline ops unlock + encrypted SO key vault */
#define DF_CMD_LOAD_GRANT        0x18U
#define DF_CMD_LOAD_OPS          0x19U
#define DF_CMD_ELEVATE           0x1AU
#define DF_CMD_GET_GRANT_STATUS  0x1BU
#define DF_CMD_GET_CHACHA_KEY    0x1CU
#define DF_CMD_GET_LAST_DENY     0x1DU

#define DF_ROLE_PROD             0U
#define DF_ROLE_DEV              1U
#define DF_CAPS_NONE             0U
#define DF_CAPS_DFCTL_ONLY       1U
#define DF_CAPS_FULL_ROOT        2U
#define DF_MAX_GRANT_BLOB        4096U
#define DF_MAX_ROOT_RULES        32U

/* v4 feature flags */
#define DF_V4_OPT_AUTO_VMA_REMAP (1U << 0)
#define DF_V4_OPT_ISOLATED_SCOPE (1U << 1)
#define DF_V4_OPT_SETTINGS_PROPS (1U << 2)
#define DF_V4_OPT_SHELL_PROPS    (1U << 3)

/* Limits */
#define DF_MAX_UIDS              256U
#define DF_MAX_SCOPE_PIDS        64U
#define DF_MAX_BLOB_SLOTS        7U
#define DF_MAX_BLOB_SIZE         (256U * 1024U)
#define DF_MAX_SYSFS_ENTRIES     512U
#define DF_MAX_SYSFS_PATH        192U
#define DF_MAX_SYSFS_VAL         512U
#define DF_MAX_PATH_RULES        512U
#define DF_MAX_PATH_RULE_LEN     160U
#define DF_MAX_PROP_DIR_LEN      128U
#define DF_MAX_FILE_REDIRS       128U
#define DF_MAX_REDIR_SRC_LEN     160U
#define DF_MAX_REDIR_DST_LEN     192U

/* Proc blob slot IDs */
#define DF_BLOB_CPUINFO          0U
#define DF_BLOB_MEMINFO          1U
#define DF_BLOB_MOUNTS           2U
#define DF_BLOB_MOUNTINFO        3U
#define DF_BLOB_MOUNTSTATS       4U
#define DF_BLOB_CMDLINE          5U
#define DF_BLOB_BOOTCONFIG       6U

struct df_cmd_uids {
	__u32 count;
	__u32 flags; /* reserved, 0 = strict whitelist */
	__u32 uids[DF_MAX_UIDS];
};

struct df_cmd_uname {
	char release[65];
	char version[65];
	char proc_version[512];
};

struct df_cmd_time {
	__s64 uptime_offset_sec;
};

struct df_cmd_mem_storage {
	__u64 totalram_bytes;
	__u64 storage_total_bytes;
	__u64 storage_avail_bytes;
	__u32 target_cpu_cores;
	__u32 reserved;
	__u64 storage_reserve_bytes;
};

struct df_cmd_boot_id {
	__u8  valid;
	__u8  pad[3];
	__u8  uuid[16];
};

struct df_cmd_blob {
	__u32 slot;
	__u32 len;
	__u64 user_ptr; /* const char __user * */
};

struct df_cmd_sysfs_kv {
	char path[DF_MAX_SYSFS_PATH]; /* with or without leading "/sys" */
	char val[DF_MAX_SYSFS_VAL];
};

struct df_cmd_path_rule {
	char prefix[DF_MAX_PATH_RULE_LEN];
};

struct df_cmd_prop_dir {
	char dir[DF_MAX_PROP_DIR_LEN]; /* e.g. "/dev/__df_props", "" disables */
};

struct df_cmd_file_redir {
	char src[DF_MAX_REDIR_SRC_LEN]; /* exact file or directory prefix */
	char dst[DF_MAX_REDIR_DST_LEN]; /* target path under /dev/__df_props/_vf */
};

struct df_cmd_scope_pid {
	__u32 tgid;
	__u32 uid;
};

struct df_cmd_anti_homo {
	__u32 enabled;
	__u32 ino_salt;
	__u32 time_reduce_sec;
	__u32 time_nsec_salt;
	char  domainname[65];
	__u8  pad[7];
};

struct df_cmd_net_hide {
	__u32 enabled;
	__u32 reserved;
};

struct df_cmd_battery {
	__u32 enabled;
	__u32 seed;
	__u64 full_uah;
	__u64 design_uah;
};

struct df_cmd_v4_opts {
	__u32 flags;
	__u32 reserved;
};

struct df_cmd_grant_blob {
	__u32 len;
	__u32 flags;
	__u64 user_ptr; /* const u8 __user * (64B Ed25519 sig || ASCII payload) */
};

struct df_cmd_grant_status {
	__u32 api_version;
	__u32 grant_valid;
	__u32 role;               /* DF_ROLE_PROD or DF_ROLE_DEV */
	__u32 epoch;
	__u32 rule_count;
	__u32 ops_active;
	__u64 grant_remain_sec;
	__u64 ops_remain_sec;
	char  hw_serial[64];
};

struct df_cmd_chacha_key {
	__u8  key[32];
};

struct df_cmd_last_deny {
	__u32 count;
	__u32 uid;
	__u32 reason;
	__u32 reserved;
	__u64 ktime_sec;
	char  pkg[96];
	char  cert_hex[17];
	__u8  pad[7];
};

struct df_cmd_stats {
	__u32 api_version;
	__u32 enabled;
	__u32 uid_count;
	__u32 sysfs_count;
	__u32 rule_count;
	__u32 target_cpu_cores;
	__u64 hit_uname;
	__u64 hit_proc;
	__u64 hit_sysfs;
	__u64 hit_statfs;
	__u64 hit_prop_redir;
	__u64 hit_filter;
	__u64 hit_net_hide;
	__u64 hit_stat;
	__u64 hit_battery;
	__u32 anti_homo_enabled;
	__u32 net_hide_enabled;
	__u32 battery_enabled;
	__u32 v4_opts;
	__u64 hit_vma_remap;
};

#ifdef __KERNEL__

struct seq_file;
struct new_utsname;
struct sysinfo;
struct kstatfs;
struct dentry;
struct timespec64;
struct kernfs_node;
struct filename;
struct file;
struct path;
struct kstat;
struct vm_area_struct;
struct cpumask;
struct super_block;
struct inode;
struct task_struct;
struct mm_struct;

extern struct static_key_false df_enabled_key;

bool df_is_target_uid_current(void);
int df_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user *arg);

/* uname / /proc/version / utsname sysctl */
void df_apply_uname(struct new_utsname *tmp);
void df_apply_uts_sysctl(const char *procname, char *buf, size_t buf_sz);
bool df_proc_version_show(struct seq_file *m);

/* time / uptime / btime / boottime / /proc/stat / /proc/<pid>/stat / vDSO */
void df_adjust_uptime(struct timespec64 *uptime, struct timespec64 *idle);
void df_adjust_boottime_ts64(struct timespec64 *tp);
u64  df_adjust_btime_sec(u64 btime_sec);
u64  df_adjust_jiffies_clock_t(u64 ticks);
u64  df_adjust_task_start_boottime_ns(const struct task_struct *task, u64 start_ns);
ktime_t df_ktime_to_host(clockid_t clockid, ktime_t tim);
#ifdef CONFIG_ARM64
void df_zap_vvar_vmas(struct mm_struct *mm);
#else
static inline void df_zap_vvar_vmas(struct mm_struct *mm) {}
#endif
bool df_stat_skip_cpu(unsigned int cpu);
void df_mask_cpumask_for_current(struct cpumask *mask);
void df_stat_add_cpu_offset(unsigned int cpu, u64 *user, u64 *nice, u64 *system,
			    u64 *idle, u64 *iowait, u64 *irq, u64 *softirq);
void df_stat_adjust_counters(u64 *sum_intr, u64 *ctxt, unsigned long *forks,
			     u64 *sum_softirq, unsigned int *per_softirq,
			     unsigned int nr_softirqs);

/* sysinfo / statfs / boot_id */
void df_apply_sysinfo(struct sysinfo *info);
void df_apply_statfs(struct dentry *dentry, struct kstatfs *buf);
bool df_fill_boot_id(u8 out_uuid[16]);

/* /proc blobs (cpuinfo / meminfo / mounts / mountinfo / mountstats / cmdline / bootconfig) */
bool df_has_blob_for_current(u32 slot);
int  df_seq_write_blob(struct seq_file *m, u32 slot);
int  df_cpuinfo_proc_show(struct seq_file *m, void *v);
bool df_meminfo_proc_show(struct seq_file *m);
void df_scale_meminfo_values(struct sysinfo *i, long *available, long *cached);
bool df_proc_cmdline_show(struct seq_file *m);
bool df_proc_bootconfig_show(struct seq_file *m);

/* anti-homogenization synchronized stat / maps / fdinfo / getdents inode & timestamps + VMA stealth */
void df_apply_stat(const struct path *path, struct kstat *stat);
unsigned long df_map_vma_ino(struct file *file, unsigned long orig_ino);
unsigned long df_map_inode_ino(struct inode *inode, unsigned long orig_ino);
u64  df_map_dirent_ino(struct super_block *sb, u64 orig_ino, unsigned int d_type);
void df_getdents_init_dir(struct file *file, char **alloc_out,
			  const char **dir_out, size_t *len_out);
void df_getdents_free_dir(char *alloc);
bool df_should_hide_dirent_name(const char *dir_path, size_t dir_len,
				const char *name, int namlen);
bool df_should_hide_vma(struct vm_area_struct *vma);

/* Ring-0 VPN / tunnel netdev hiding */
bool df_is_hidden_netdev_name(const char *name);
bool df_should_hide_netdev_current(const char *name);

/* /sys (kernfs) KV, bin_attribute & filtering */
bool df_kernfs_seq_show(struct seq_file *sf, struct kernfs_node *kn);
bool df_kernfs_bin_read(struct kernfs_node *kn, char *buf, size_t count,
			loff_t pos, ssize_t *out_len);
bool df_kernfs_should_filter_child(struct kernfs_node *parent, struct kernfs_node *child);

/* path filtering & /dev/__properties__ per-UID redirection */
bool df_should_filter_path_name(const char *path_str);
bool df_should_filter_path_at(int dfd, const char *path_str);
bool df_is_file_redir_src_at(int dfd, const char *path_str);
int  df_check_open_path_at(int dfd, const char *orig_name,
			   unsigned int lookup_flags, struct filename **alt_out);
struct filename *df_maybe_redirect_prop_name(const char *orig_name);
struct filename *df_maybe_redirect_prop_at(int dfd, const char *orig_name);
bool df_rewrite_prop_path_buf(const char *in_path, char *out_buf, size_t out_sz);
int  df_rewrite_prop_path_dup(const char *in_path, char **out_buf, size_t *out_len);
bool df_seq_file_path_prop(struct seq_file *m, struct file *file);

/* v4 auto VMA remap & display-only process scope hooks */
void df_on_uid_change(void);
void df_on_comm_change(const char *comm);

/* v5 headless server-signed Root authorization gate (called by KernelSU allowlist) */
bool df_auth_allow_current_su(uid_t uid);
void df_register_ksu_escape(int (*fn)(void));
void df_auth_set_bootconfig(const char *bc);

#endif /* __KERNEL__ */
#endif /* _LINUX_DF_KERNEL_H */
