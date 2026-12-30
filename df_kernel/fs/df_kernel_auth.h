/* SPDX-License-Identifier: GPL-2.0 */
/*
 * df_kernel v5 headless authorization & APK v2/v3 signing certificate verifier.
 *
 * Security model:
 *  - Business Ed25519 pubkey verifies VPS v2 root-grant blobs:
 *      v2|<serial>|<role:prod|dev>|<epoch>|<iat_sec>|<exp_sec>|<nonce>|<chacha_b64>|<rules_csv>
 *      rules_csv: pkg:certSha256(64hex):minVer:caps;...
 *  - Offline Ops Ed25519 pubkey verifies local admin timed debug blobs:
 *      ops1|<serial>|<ttl_sec>|<iat_sec>|<nonce>
 *      (ttl_sec == 0 immediately locks shell debug; >0 unlocks uid=2000 for ttl_sec monotonic seconds)
 *  - App elevation (uid >= 10000) locates the running /data/app/.../base.apk struct file *
 *    directly from current (or same-uid ancestor) mm VMA list (zero TOCTOU), reads its
 *    APK Signing Block v2/v3 certificate DER via kernel_read(), hashes with SHA-256, and
 *    matches against the Ed25519-verified rules in kernel memory.
 */
#ifndef _DF_KERNEL_AUTH_H
#define _DF_KERNEL_AUTH_H

#ifdef __KERNEL__

#define DF_APK_SIG_BLOCK_MAGIC  "APK Sig Block 42"
#define DF_APK_V2_ID            0x7109871AU
#define DF_APK_V3_ID            0xF05368C0U
#define DF_APK_V31_ID           0x1B93AD61U
#define DF_APK_HOST_MIN_SDK     34U /* Android 14 */
#define DF_APK_HOST_MAX_SDK     37U /* Android 17 */
#define DF_APK_CACHE_SLOTS      32U
#define DF_UID_POS_SLOTS        64U
#define DF_UID_NEG_SETS         256U
#define DF_UID_NEG_WAYS         4U
#define DF_OPS_NONCE_RING       16U
#define DF_GRANT_NONCE_RING     32U
#define DF_ED25519_RL_MAX_PER_S 8U

/* VPS business Ed25519 public key (372dfd5e585a4932cf8dd0755a3887f6aefd05c3c44cff4253a3a915e5197010) */
static const u8 df_auth_biz_pub[32] = {
	0x37, 0x2d, 0xfd, 0x5e, 0x58, 0x5a, 0x49, 0x32,
	0xcf, 0x8d, 0xd0, 0x75, 0x5a, 0x38, 0x87, 0xf6,
	0xae, 0xfd, 0x05, 0xc3, 0xc4, 0x4c, 0xff, 0x42,
	0x53, 0xa3, 0xa9, 0x15, 0xe5, 0x19, 0x70, 0x10
};

/* Local offline Ops Ed25519 public key (2c8de6d3b6dc492298ef7fcc8c08bbc861d4e9ffc017e13ebd4aa88c9ce47028) */
static const u8 df_auth_ops_pub[32] = {
	0x2c, 0x8d, 0xe6, 0xd3, 0xb6, 0xdc, 0x49, 0x22,
	0x98, 0xef, 0x7f, 0xcc, 0x8c, 0x08, 0xbb, 0xc8,
	0x61, 0xd4, 0xe9, 0xff, 0xc0, 0x17, 0xe1, 0x3e,
	0xbd, 0x4a, 0xa8, 0x8c, 0x9c, 0xe4, 0x70, 0x28
};

/* Pinned Panda master controller APK for bootstrap hw_serial recovery when !grant_live */
static const char df_auth_bootstrap_pkg[] = "com.android.google.calander";
static const u8 df_auth_bootstrap_cert[32] = {
	0x22, 0x27, 0x99, 0xeb, 0x50, 0x7b, 0x80, 0x53,
	0xf2, 0xea, 0x46, 0x8b, 0xe3, 0x56, 0x04, 0x69,
	0x76, 0xf1, 0x00, 0x18, 0xd3, 0xaa, 0xc8, 0x89,
	0xe8, 0x85, 0xa2, 0xdc, 0x63, 0x52, 0x4d, 0x7b
};

struct df_root_rule {
	char pkg[96];
	u8   cert_sha256[32];
	u32  min_ver;
	u32  caps; /* DF_CAPS_DFCTL_ONLY or DF_CAPS_FULL_ROOT */
};

struct df_apk_sig_cache_entry {
	u32    valid;
	u32    uid;
	u32    pkg_ver;
	u64    ino;
	s64    mtime_sec;
	long   mtime_nsec;
	loff_t fsize;
	char   pkg[96];
	u8     cert_sha256[32];
};

struct df_uid_dec_slot {
	u32 valid;
	u32 uid;
	u32 gen;
	u32 caps;
	u64 exp_ktime;
};

struct df_uid_neg_slot {
	u32 valid;
	u32 uid;
	u32 gen;
	u64 exp_ktime;
};

static DEFINE_RWLOCK(g_auth_lock);
static DEFINE_MUTEX(g_auth_apk_mtx);

static int (*g_auth_ksu_escape_fn)(void);
static char g_auth_hw_serial[64];
static bool g_auth_hw_serial_ready;

static bool g_auth_grant_valid;
static bool g_auth_early_boot_used;
static u32  g_auth_role = DF_ROLE_PROD;
static u32  g_auth_epoch;
static u32  g_auth_min_epoch;
static u32  g_auth_gen;
static u32  g_auth_pkglist_gen;
static u64  g_auth_grant_exp_ktime;
static s64  g_auth_boot_real_floor;
static u64  g_auth_last_iat_sec;
static u64  g_auth_last_exp_sec;
static char g_auth_grant_nonces[DF_GRANT_NONCE_RING][64];
static u32  g_auth_grant_nonce_idx;
static u8   g_auth_chacha_key[32];
static bool g_auth_chacha_valid;
static u32  g_auth_rule_count;
static struct df_root_rule g_auth_rules[DF_MAX_ROOT_RULES];
static struct df_uid_dec_slot g_auth_uid_pos[DF_UID_POS_SLOTS];
static u32  g_auth_uid_pos_rr;
static struct df_uid_neg_slot g_auth_uid_neg[DF_UID_NEG_SETS][DF_UID_NEG_WAYS];
static u8   g_auth_uid_neg_rr[DF_UID_NEG_SETS];
static u64  g_auth_grant_rl_sec;
static u32  g_auth_grant_rl_cnt;
static u64  g_auth_ops_rl_sec;
static u32  g_auth_ops_rl_cnt;

static u64  g_auth_ops_until_ktime;
static char g_auth_ops_nonces[DF_OPS_NONCE_RING][40];
static u32  g_auth_ops_nonce_idx;

static struct df_apk_sig_cache_entry g_auth_apk_cache[DF_APK_CACHE_SLOTS];
static u32  g_auth_apk_cache_next;

static char *g_auth_pkglist_buf;
static size_t g_auth_pkglist_len;
static u64   g_auth_pkglist_ino;
static s64   g_auth_pkglist_mtime;
static long  g_auth_pkglist_mtime_nsec;

static struct df_cmd_last_deny g_auth_last_deny;

void df_register_ksu_escape(int (*fn)(void))
{
	WRITE_ONCE(g_auth_ksu_escape_fn, fn);
}

static void df_auth_parse_serial_from_bootconfig(const char *bc)
{
	const char *p;
	char tmp[sizeof(g_auth_hw_serial)];
	size_t i = 0;
	unsigned long flags;

	if (!bc)
		return;
	p = strstr(bc, "androidboot.serialno");
	if (!p)
		return;
	p += 20;
	while (*p == ' ' || *p == '\t' || *p == '=')
		p++;
	if (*p == '"' || *p == '\'')
		p++;
	while (i < sizeof(tmp) - 1 &&
	       p[i] && p[i] != '"' && p[i] != '\'' &&
	       p[i] != ' ' && p[i] != '\t' && p[i] != '\n' && p[i] != '\r') {
		tmp[i] = p[i];
		i++;
	}
	tmp[i] = '\0';
	if (!i)
		return;
	write_lock_irqsave(&g_auth_lock, flags);
	if (!g_auth_hw_serial[0])
		memcpy(g_auth_hw_serial, tmp, i + 1);
	write_unlock_irqrestore(&g_auth_lock, flags);
}

void df_auth_set_bootconfig(const char *bc)
{
	unsigned long flags;
	bool has_sn = false;

	df_auth_parse_serial_from_bootconfig(bc);
	read_lock_irqsave(&g_auth_lock, flags);
	has_sn = (g_auth_hw_serial[0] != '\0');
	read_unlock_irqrestore(&g_auth_lock, flags);
	if (has_sn)
		WRITE_ONCE(g_auth_hw_serial_ready, true);
}

static void df_auth_init_hw_serial(void)
{
	const char *p;
	char tmp[sizeof(g_auth_hw_serial)];
	size_t i = 0;
	unsigned long flags;

	if (READ_ONCE(g_auth_hw_serial_ready))
		return;
	if (saved_command_line) {
		p = strstr(saved_command_line, "androidboot.serialno=");
		if (p) {
			p += 21;
			while (i < sizeof(tmp) - 1 &&
			       p[i] && p[i] != ' ' && p[i] != '\t' && p[i] != '\n') {
				tmp[i] = p[i];
				i++;
			}
			tmp[i] = '\0';
		}
	}
	write_lock_irqsave(&g_auth_lock, flags);
	if (!g_auth_hw_serial[0] && i > 0)
		memcpy(g_auth_hw_serial, tmp, i + 1);
	write_unlock_irqrestore(&g_auth_lock, flags);
	WRITE_ONCE(g_auth_hw_serial_ready, true);
}

static bool df_auth_serial_matches(const char *s, size_t len)
{
	unsigned long flags;
	bool ok = false;

	df_auth_init_hw_serial();
	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_hw_serial[0] && strlen(g_auth_hw_serial) == len &&
	    memcmp(g_auth_hw_serial, s, len) == 0)
		ok = true;
	read_unlock_irqrestore(&g_auth_lock, flags);
	return ok;
}

static u64 df_auth_ktime_sec(void)
{
	s64 s = ktime_get_boottime_seconds();
	return s > 0 ? (u64)s : 0ULL;
}

static bool df_auth_parse_u64(const char *s, size_t len, u64 *out)
{
	u64 v = 0;
	size_t i;

	if (len == 0 || len > 20)
		return false;
	for (i = 0; i < len; i++) {
		u64 d;

		if (s[i] < '0' || s[i] > '9')
			return false;
		d = (u64)(s[i] - '0');
		if (v > (U64_MAX - d) / 10ULL)
			return false;
		v = v * 10ULL + d;
	}
	*out = v;
	return true;
}

/* Rate-limit non-root Ed25519 verification with independent grant/ops buckets */
static bool df_auth_ed25519_rl_allow(uid_t caller_uid, bool is_ops)
{
	unsigned long flags;
	u64 k_now = df_auth_ktime_sec();
	u64 *rl_sec = is_ops ? &g_auth_ops_rl_sec : &g_auth_grant_rl_sec;
	u32 *rl_cnt = is_ops ? &g_auth_ops_rl_cnt : &g_auth_grant_rl_cnt;
	bool ok = true;

	if (caller_uid == 0)
		return true;
	write_lock_irqsave(&g_auth_lock, flags);
	if (*rl_sec != k_now) {
		*rl_sec = k_now;
		*rl_cnt = 1;
	} else if (*rl_cnt >= DF_ED25519_RL_MAX_PER_S) {
		ok = false;
	} else {
		(*rl_cnt)++;
	}
	write_unlock_irqrestore(&g_auth_lock, flags);
	return ok;
}

/* Compute monotonic wall-clock effective timestamp (defeats non-root Settings clock rollback) */
static s64 df_auth_effective_real_sec(u64 k_now)
{
	s64 now_real = ktime_get_real_seconds();
	s64 eff = now_real;
	unsigned long flags;

	write_lock_irqsave(&g_auth_lock, flags);
	if (now_real >= 1700000000LL) {
		s64 cand_floor = now_real - (s64)k_now;
		if (cand_floor > g_auth_boot_real_floor)
			g_auth_boot_real_floor = cand_floor;
	}
	if (g_auth_boot_real_floor > 0) {
		s64 floored = g_auth_boot_real_floor + (s64)k_now;
		if (floored > eff)
			eff = floored;
	}
	write_unlock_irqrestore(&g_auth_lock, flags);
	return eff;
}

static bool df_auth_pos_cache_get_locked(uid_t uid, u32 cur_gen, u64 k_now, u32 *out_caps)
{
	u32 i;

	for (i = 0; i < DF_UID_POS_SLOTS; i++) {
		struct df_uid_dec_slot *ds = &g_auth_uid_pos[i];

		if (ds->valid && ds->uid == uid && ds->gen == cur_gen &&
		    k_now < ds->exp_ktime && ds->caps != DF_CAPS_NONE) {
			if (out_caps)
				*out_caps = ds->caps;
			return true;
		}
	}
	return false;
}

static void df_auth_pos_cache_evict_locked(uid_t uid)
{
	u32 i;

	for (i = 0; i < DF_UID_POS_SLOTS; i++) {
		if (g_auth_uid_pos[i].valid && g_auth_uid_pos[i].uid == uid)
			g_auth_uid_pos[i].valid = 0;
	}
}

static void df_auth_neg_cache_evict_locked(uid_t uid)
{
	u32 set = uid & (DF_UID_NEG_SETS - 1U);
	u32 w;

	for (w = 0; w < DF_UID_NEG_WAYS; w++) {
		if (g_auth_uid_neg[set][w].valid && g_auth_uid_neg[set][w].uid == uid)
			g_auth_uid_neg[set][w].valid = 0;
	}
}

static void df_auth_pos_cache_put_locked(uid_t uid, u32 cur_gen, u32 caps, u64 exp_ktime)
{
	u32 i, slot = DF_UID_POS_SLOTS;

	if (caps == DF_CAPS_NONE)
		return;
	df_auth_neg_cache_evict_locked(uid);
	for (i = 0; i < DF_UID_POS_SLOTS; i++) {
		struct df_uid_dec_slot *ds = &g_auth_uid_pos[i];
		if (ds->valid && ds->uid == uid) {
			slot = i;
			break;
		}
		if (slot == DF_UID_POS_SLOTS && (!ds->valid || ds->gen != cur_gen))
			slot = i;
	}
	if (slot == DF_UID_POS_SLOTS) {
		slot = g_auth_uid_pos_rr % DF_UID_POS_SLOTS;
		g_auth_uid_pos_rr++;
	}
	g_auth_uid_pos[slot].valid = 1;
	g_auth_uid_pos[slot].uid = uid;
	g_auth_uid_pos[slot].gen = cur_gen;
	g_auth_uid_pos[slot].caps = caps;
	g_auth_uid_pos[slot].exp_ktime = exp_ktime;
}

static bool df_auth_neg_cache_hit_locked(uid_t uid, u32 cur_gen, u64 k_now)
{
	u32 set = uid & (DF_UID_NEG_SETS - 1U);
	u32 w;

	for (w = 0; w < DF_UID_NEG_WAYS; w++) {
		struct df_uid_neg_slot *ns = &g_auth_uid_neg[set][w];

		if (ns->valid && ns->uid == uid && ns->gen == cur_gen && k_now < ns->exp_ktime)
			return true;
	}
	return false;
}

static void df_auth_neg_cache_put_locked(uid_t uid, u32 cur_gen, u64 exp_ktime)
{
	u32 set = uid & (DF_UID_NEG_SETS - 1U);
	u32 w, slot = DF_UID_NEG_WAYS;

	df_auth_pos_cache_evict_locked(uid);
	for (w = 0; w < DF_UID_NEG_WAYS; w++) {
		struct df_uid_neg_slot *ns = &g_auth_uid_neg[set][w];
		if (ns->valid && ns->uid == uid) {
			slot = w;
			break;
		}
		if (slot == DF_UID_NEG_WAYS && (!ns->valid || ns->gen != cur_gen))
			slot = w;
	}
	if (slot == DF_UID_NEG_WAYS) {
		slot = g_auth_uid_neg_rr[set] % DF_UID_NEG_WAYS;
		g_auth_uid_neg_rr[set]++;
	}
	g_auth_uid_neg[set][slot].valid = 1;
	g_auth_uid_neg[set][slot].uid = uid;
	g_auth_uid_neg[set][slot].gen = cur_gen;
	g_auth_uid_neg[set][slot].exp_ktime = exp_ktime;
}

static bool df_auth_is_high_reason(u32 reason)
{
	return reason == 101 || reason == 201 || reason == 301 ||
	       reason == 302 || reason == 303 || reason == 304 ||
	       reason == 305 || reason == 306 || reason == 402;
}

static void df_auth_record_deny(u32 uid, u32 reason, const char *pkg, const u8 *cert)
{
	static const char hx[] = "0123456789abcdef";
	unsigned long flags;
	int i;

	write_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_last_deny.count > 0 &&
	    df_auth_is_high_reason(g_auth_last_deny.reason) &&
	    !df_auth_is_high_reason(reason)) {
		/* Preserve high-severity tamper evidence from low-priority overwrite */
		write_unlock_irqrestore(&g_auth_lock, flags);
		return;
	}
	g_auth_last_deny.count++;
	g_auth_last_deny.uid = uid;
	g_auth_last_deny.reason = reason;
	g_auth_last_deny.ktime_sec = df_auth_ktime_sec();
	if (pkg && pkg[0])
		strscpy(g_auth_last_deny.pkg, pkg, sizeof(g_auth_last_deny.pkg));
	else
		g_auth_last_deny.pkg[0] = '\0';
	if (cert) {
		for (i = 0; i < 8; i++) {
			g_auth_last_deny.cert_hex[i * 2]     = hx[(cert[i] >> 4) & 0xf];
			g_auth_last_deny.cert_hex[i * 2 + 1] = hx[cert[i] & 0xf];
		}
		g_auth_last_deny.cert_hex[16] = '\0';
	} else {
		g_auth_last_deny.cert_hex[0] = '\0';
	}
	write_unlock_irqrestore(&g_auth_lock, flags);
}

/* Split next '|'-delimited token from [*cursor .. end) */
static bool df_next_tok(const char **cursor, const char *end, const char **tok, size_t *tok_len)
{
	const char *p = *cursor;
	const char *bar;

	if (p > end)
		return false;
	*tok = p;
	bar = memchr(p, '|', (size_t)(end - p));
	if (bar) {
		*tok_len = (size_t)(bar - p);
		*cursor = bar + 1;
	} else {
		*tok_len = (size_t)(end - p);
		*cursor = end + 1;
	}
	return true;
}

static u32 df_parse_rules_csv(const char *s, size_t len, struct df_root_rule *out_rules, u32 max_rules)
{
	const char *p = s;
	const char *end = s + len;
	u32 cnt = 0;

	while (p < end && cnt < max_rules) {
		const char *semi = memchr(p, ';', (size_t)(end - p));
		const char *item_end = semi ? semi : end;
		const char *c1, *c2, *c3;
		size_t pkg_len, cert_len, ver_len, caps_len;
		u64 min_ver = 0;
		struct df_root_rule *r = &out_rules[cnt];

		if (item_end > p) {
			c1 = memchr(p, ':', (size_t)(item_end - p));
			if (c1 && c1 + 1 < item_end)
				c2 = memchr(c1 + 1, ':', (size_t)(item_end - (c1 + 1)));
			else
				c2 = NULL;
			if (c2 && c2 + 1 < item_end)
				c3 = memchr(c2 + 1, ':', (size_t)(item_end - (c2 + 1)));
			else
				c3 = NULL;

			if (c1 && c2 && c3) {
				u32 parsed_caps = DF_CAPS_NONE;

				pkg_len = (size_t)(c1 - p);
				cert_len = (size_t)(c2 - (c1 + 1));
				ver_len = (size_t)(c3 - (c2 + 1));
				caps_len = (size_t)(item_end - (c3 + 1));
				if (caps_len == 9 && memcmp(c3 + 1, "full_root", 9) == 0)
					parsed_caps = DF_CAPS_FULL_ROOT;
				else if (caps_len == 10 && memcmp(c3 + 1, "dfctl_only", 10) == 0)
					parsed_caps = DF_CAPS_DFCTL_ONLY;

				if (parsed_caps != DF_CAPS_NONE &&
				    pkg_len > 0 && pkg_len < sizeof(r->pkg) &&
				    cert_len == 64 &&
				    df_auth_parse_u64(c2 + 1, ver_len, &min_ver) &&
				    min_ver <= 0xFFFFFFFFULL &&
				    df_hex_to_bytes(c1 + 1, 64, r->cert_sha256, 32) == 0) {
					memcpy(r->pkg, p, pkg_len);
					r->pkg[pkg_len] = '\0';
					r->min_ver = (u32)min_ver;
					r->caps = parsed_caps;
					cnt++;
				}
			}
		}
		if (!semi)
			break;
		p = semi + 1;
	}
	return cnt;
}

/* Verify and load VPS v2 Ed25519 grant blob (callable from non-root!) */
static int df_auth_cmd_load_grant(void __user *arg)
{
	struct df_cmd_grant_blob hdr;
	uid_t caller_uid = from_kuid(&init_user_ns, current_uid());
	bool privileged_caller = (caller_uid == 0 || caller_uid == 2000);
	u8 *buf = NULL;
	struct df_root_rule *tmp_rules = NULL;
	const char *cur, *end;
	const char *t_ver, *t_sn, *t_role, *t_ep, *t_iat, *t_exp, *t_nonce, *t_key, *t_rules;
	size_t l_ver, l_sn, l_role, l_ep, l_iat, l_exp, l_nonce, l_key, l_rules;
	u64 epoch_val = 0, iat_sec = 0, exp_sec = 0, rem_sec = 0;
	s64 eff_real;
	u64 k_now;
	u8 chacha_key[32];
	u32 role, rule_cnt, i;
	unsigned long flags;
	bool used_early_boot = false;
	bool key_all_zero = true;
	bool is_revocation = false;
	int ret = -EINVAL;

	if (!arg || copy_from_user(&hdr, arg, sizeof(hdr)))
		return privileged_caller ? -EFAULT : 1;
	if (hdr.len < 80 || hdr.len > DF_MAX_GRANT_BLOB || !hdr.user_ptr)
		return privileged_caller ? -EINVAL : 1;

	if (!df_auth_ed25519_rl_allow(caller_uid, false))
		return privileged_caller ? -EAGAIN : 1;

	buf = kmalloc(hdr.len + 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (copy_from_user(buf, (const void __user *)(uintptr_t)hdr.user_ptr, hdr.len)) {
		ret = privileged_caller ? -EFAULT : 1;
		goto out;
	}
	buf[hdr.len] = '\0';

	if (!df_ed25519_verify(buf, buf + 64, hdr.len - 64, df_auth_biz_pub)) {
		df_auth_record_deny(caller_uid, 101, "grant_sig", NULL);
		ret = privileged_caller ? -EACCES : 1;
		goto out;
	}

	cur = (const char *)(buf + 64);
	end = (const char *)(buf + hdr.len);
	if (!df_next_tok(&cur, end, &t_ver, &l_ver) ||
	    !df_next_tok(&cur, end, &t_sn, &l_sn) ||
	    !df_next_tok(&cur, end, &t_role, &l_role) ||
	    !df_next_tok(&cur, end, &t_ep, &l_ep) ||
	    !df_next_tok(&cur, end, &t_iat, &l_iat) ||
	    !df_next_tok(&cur, end, &t_exp, &l_exp) ||
	    !df_next_tok(&cur, end, &t_nonce, &l_nonce) ||
	    !df_next_tok(&cur, end, &t_key, &l_key) ||
	    !df_next_tok(&cur, end, &t_rules, &l_rules) ||
	    cur != end + 1) {
		ret = privileged_caller ? -EINVAL : 1;
		goto out;
	}

	if (l_ver != 2 || memcmp(t_ver, "v2", 2) != 0) {
		ret = privileged_caller ? -EINVAL : 1;
		goto out;
	}
	if (!df_auth_serial_matches(t_sn, l_sn)) {
		df_auth_record_deny(caller_uid, 102, "serial_mismatch", NULL);
		ret = -EACCES;
		goto out;
	}
	if (l_role == 3 && memcmp(t_role, "dev", 3) == 0)
		role = DF_ROLE_DEV;
	else if (l_role == 4 && memcmp(t_role, "prod", 4) == 0)
		role = DF_ROLE_PROD;
	else {
		ret = -EINVAL;
		goto out;
	}
	if (!df_auth_parse_u64(t_ep, l_ep, &epoch_val) ||
	    epoch_val > 0xFFFFFFFFULL ||
	    !df_auth_parse_u64(t_iat, l_iat, &iat_sec) ||
	    !df_auth_parse_u64(t_exp, l_exp, &exp_sec) ||
	    exp_sec <= iat_sec ||
	    l_nonce < 8 || l_nonce >= sizeof(g_auth_grant_nonces[0])) {
		ret = -EINVAL;
		goto out;
	}
	if (df_b64_decode(t_key, l_key, chacha_key, sizeof(chacha_key)) != 32) {
		ret = -EINVAL;
		goto out;
	}
	for (i = 0; i < 32; i++) {
		if (chacha_key[i] != 0) {
			key_all_zero = false;
			break;
		}
	}

	/* Compute remaining monotonic duration safely (defeats wall-clock rollback) */
	k_now = df_auth_ktime_sec();
	eff_real = df_auth_effective_real_sec(k_now);

	if (eff_real >= 1700000000LL) {
		if ((u64)eff_real >= exp_sec) {
			if (caller_uid != 0)
				df_auth_record_deny(caller_uid, 103, "grant_expired", NULL);
			ret = -ETIME;
			goto out;
		}
		if ((u64)eff_real + 900ULL < iat_sec) {
			if (caller_uid != 0)
				df_auth_record_deny(caller_uid, 104, "clock_rollback", NULL);
			ret = -ETIME;
			goto out;
		}
		rem_sec = exp_sec - (u64)eff_real;
		if (rem_sec > (exp_sec - iat_sec))
			rem_sec = exp_sec - iat_sec;
	} else {
		/* Early boot before RTC sync: one-shot root-only cold boot within 120s uptime */
		if (caller_uid != 0 || k_now >= 120ULL || READ_ONCE(g_auth_early_boot_used)) {
			if (caller_uid != 0)
				df_auth_record_deny(caller_uid, 104, "clock_rollback", NULL);
			ret = -ETIME;
			goto out;
		}
		used_early_boot = true;
		rem_sec = exp_sec - iat_sec;
		if (rem_sec > 600ULL)
			rem_sec = 600ULL;
	}
	/* Hard cap single ticket to 30 days */
	if (rem_sec > 30ULL * 86400ULL)
		rem_sec = 30ULL * 86400ULL;

	tmp_rules = kzalloc(sizeof(struct df_root_rule) * DF_MAX_ROOT_RULES, GFP_KERNEL);
	if (!tmp_rules) {
		ret = -ENOMEM;
		goto out;
	}
	rule_cnt = df_parse_rules_csv(t_rules, l_rules, tmp_rules, DF_MAX_ROOT_RULES);
	if (l_rules > 0 && rule_cnt == 0) {
		ret = -EINVAL;
		goto out;
	}
	is_revocation = (l_rules == 0 && rule_cnt == 0 && key_all_zero);

	/* Lock order: always g_auth_apk_mtx -> g_auth_lock (never invert). */
	mutex_lock(&g_auth_apk_mtx);
	write_lock_irqsave(&g_auth_lock, flags);
	if ((u32)epoch_val < g_auth_min_epoch) {
		write_unlock_irqrestore(&g_auth_lock, flags);
		mutex_unlock(&g_auth_apk_mtx);
		df_auth_record_deny(caller_uid, 105, "grant_revoked", NULL);
		ret = -EACCES;
		goto out;
	}
	{
		u32 last_idx = (g_auth_grant_nonce_idx + DF_GRANT_NONCE_RING - 1U) % DF_GRANT_NONCE_RING;
		for (i = 0; i < DF_GRANT_NONCE_RING; i++) {
			if (g_auth_grant_nonces[i][0] &&
			    strlen(g_auth_grant_nonces[i]) == l_nonce &&
			    memcmp(g_auth_grant_nonces[i], t_nonce, l_nonce) == 0) {
				bool same_live = (caller_uid == 0 && !is_revocation &&
						  g_auth_grant_valid && i == last_idx &&
						  k_now < g_auth_grant_exp_ktime &&
						  (u32)epoch_val == g_auth_epoch &&
						  iat_sec == g_auth_last_iat_sec &&
						  exp_sec == g_auth_last_exp_sec);
				write_unlock_irqrestore(&g_auth_lock, flags);
				mutex_unlock(&g_auth_apk_mtx);
				ret = same_live ? 0 : -EACCES; /* idempotent live reload vs replay */
				goto out;
			}
		}
	}
	if (g_auth_last_iat_sec > 0 &&
	    (u32)epoch_val == g_auth_epoch &&
	    (iat_sec < g_auth_last_iat_sec ||
	     (!is_revocation && iat_sec == g_auth_last_iat_sec && exp_sec < g_auth_last_exp_sec))) {
		write_unlock_irqrestore(&g_auth_lock, flags);
		mutex_unlock(&g_auth_apk_mtx);
		df_auth_record_deny(caller_uid, 105, "grant_stale", NULL);
		ret = -EACCES;
		goto out;
	}
	if (used_early_boot) {
		if (g_auth_early_boot_used) {
			write_unlock_irqrestore(&g_auth_lock, flags);
			mutex_unlock(&g_auth_apk_mtx);
			ret = -ETIME;
			goto out;
		}
		g_auth_early_boot_used = true;
	}
	memcpy(g_auth_grant_nonces[g_auth_grant_nonce_idx], t_nonce, l_nonce);
	g_auth_grant_nonces[g_auth_grant_nonce_idx][l_nonce] = '\0';
	g_auth_grant_nonce_idx = (g_auth_grant_nonce_idx + 1) % DF_GRANT_NONCE_RING;

	if (is_revocation) {
		if ((u32)epoch_val > g_auth_epoch) {
			g_auth_last_iat_sec = iat_sec;
			g_auth_last_exp_sec = exp_sec;
		} else {
			if (iat_sec > g_auth_last_iat_sec)
				g_auth_last_iat_sec = iat_sec;
			if (exp_sec > g_auth_last_exp_sec)
				g_auth_last_exp_sec = exp_sec;
		}
		g_auth_min_epoch = (u32)epoch_val;
		g_auth_epoch = (u32)epoch_val;
		g_auth_gen++;
		memset(g_auth_uid_pos, 0, sizeof(g_auth_uid_pos));
		memset(g_auth_uid_neg, 0, sizeof(g_auth_uid_neg));
		g_auth_rule_count = 0;
		memset(g_auth_rules, 0, sizeof(g_auth_rules));
		memzero_explicit(g_auth_chacha_key, sizeof(g_auth_chacha_key));
		g_auth_chacha_valid = false;
		g_auth_grant_valid = false;
		g_auth_grant_exp_ktime = 0;
		g_auth_role = DF_ROLE_PROD;
	} else {
		g_auth_min_epoch = (u32)epoch_val;
		g_auth_epoch = (u32)epoch_val;
		g_auth_last_iat_sec = iat_sec;
		g_auth_last_exp_sec = exp_sec;
		g_auth_gen++;
		memset(g_auth_uid_pos, 0, sizeof(g_auth_uid_pos));
		memset(g_auth_uid_neg, 0, sizeof(g_auth_uid_neg));
		/* Keep g_auth_apk_cache across grant load/renewal; entries are validated by (uid,pkg,ver,ino,mtime,size). */
		g_auth_role = role;
		g_auth_grant_exp_ktime = k_now + rem_sec;
		memcpy(g_auth_chacha_key, chacha_key, 32);
		g_auth_chacha_valid = !key_all_zero;
		g_auth_rule_count = rule_cnt;
		memset(g_auth_rules, 0, sizeof(g_auth_rules));
		if (rule_cnt)
			memcpy(g_auth_rules, tmp_rules, sizeof(struct df_root_rule) * rule_cnt);
		g_auth_grant_valid = true;
	}
	write_unlock_irqrestore(&g_auth_lock, flags);
	mutex_unlock(&g_auth_apk_mtx);
	ret = 0;

out:
	memzero_explicit(chacha_key, sizeof(chacha_key));
	kfree(tmp_rules);
	kfree(buf);
	return ret;
}

/* Verify and load local offline Ops Ed25519 timed unlock blob (root or adb shell only) */
static int df_auth_cmd_load_ops(void __user *arg)
{
	struct df_cmd_grant_blob hdr;
	uid_t caller_uid = from_kuid(&init_user_ns, current_uid());
	u8 *buf = NULL;
	const char *cur, *end;
	const char *t_ver, *t_sn, *t_ttl, *t_iat, *t_nonce;
	size_t l_ver, l_sn, l_ttl, l_iat, l_nonce;
	u64 ttl_sec = 0, iat_sec = 0;
	u64 k_now;
	unsigned long flags;
	u32 i;
	int ret = -EINVAL;

	/* Hide ops unlock channel from untrusted apps (prevents presence oracle & DoS) */
	if (caller_uid != 0 && caller_uid != 2000)
		return 1;

	if (!arg || copy_from_user(&hdr, arg, sizeof(hdr)))
		return -EFAULT;
	if (hdr.len < 76 || hdr.len > 512 || !hdr.user_ptr)
		return -EINVAL;

	if (!df_auth_ed25519_rl_allow(caller_uid, true))
		return -EAGAIN;

	buf = kmalloc(hdr.len + 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (copy_from_user(buf, (const void __user *)(uintptr_t)hdr.user_ptr, hdr.len)) {
		ret = -EFAULT;
		goto out;
	}
	buf[hdr.len] = '\0';

	if (!df_ed25519_verify(buf, buf + 64, hdr.len - 64, df_auth_ops_pub)) {
		df_auth_record_deny(caller_uid, 201, "ops_sig", NULL);
		ret = -EACCES;
		goto out;
	}

	cur = (const char *)(buf + 64);
	end = (const char *)(buf + hdr.len);
	if (!df_next_tok(&cur, end, &t_ver, &l_ver) ||
	    !df_next_tok(&cur, end, &t_sn, &l_sn) ||
	    !df_next_tok(&cur, end, &t_ttl, &l_ttl) ||
	    !df_next_tok(&cur, end, &t_iat, &l_iat) ||
	    !df_next_tok(&cur, end, &t_nonce, &l_nonce) ||
	    cur != end + 1) {
		ret = -EINVAL;
		goto out;
	}
	if (l_ver != 4 || memcmp(t_ver, "ops1", 4) != 0) {
		ret = -EINVAL;
		goto out;
	}
	if (!df_auth_serial_matches(t_sn, l_sn)) {
		ret = -EACCES;
		goto out;
	}
	if (!df_auth_parse_u64(t_ttl, l_ttl, &ttl_sec) ||
	    !df_auth_parse_u64(t_iat, l_iat, &iat_sec) ||
	    l_nonce < 8 || l_nonce >= sizeof(g_auth_ops_nonces[0])) {
		ret = -EINVAL;
		goto out;
	}
	if (ttl_sec > 86400ULL)
		ttl_sec = 86400ULL;

	k_now = df_auth_ktime_sec();
	if (ttl_sec > 0) {
		s64 eff_real = df_auth_effective_real_sec(k_now);
		if (eff_real < 1700000000LL) {
			ret = -ETIME;
			goto out;
		}
		{
			u64 max_age = (ttl_sec > 900ULL ? ttl_sec : 900ULL) + 600ULL;
			if ((u64)eff_real > iat_sec + max_age ||
			    iat_sec > (u64)eff_real + 600ULL) {
				ret = -ETIME;
				goto out;
			}
		}
	}

	write_lock_irqsave(&g_auth_lock, flags);
	for (i = 0; i < DF_OPS_NONCE_RING; i++) {
		if (g_auth_ops_nonces[i][0] &&
		    strlen(g_auth_ops_nonces[i]) == l_nonce &&
		    memcmp(g_auth_ops_nonces[i], t_nonce, l_nonce) == 0) {
			write_unlock_irqrestore(&g_auth_lock, flags);
			ret = -EACCES; /* replay */
			goto out;
		}
	}
	memcpy(g_auth_ops_nonces[g_auth_ops_nonce_idx], t_nonce, l_nonce);
	g_auth_ops_nonces[g_auth_ops_nonce_idx][l_nonce] = '\0';
	g_auth_ops_nonce_idx = (g_auth_ops_nonce_idx + 1) % DF_OPS_NONCE_RING;

	if (ttl_sec == 0)
		g_auth_ops_until_ktime = 0;
	else
		g_auth_ops_until_ktime = k_now + ttl_sec;
	write_unlock_irqrestore(&g_auth_lock, flags);
	ret = 0;

out:
	kfree(buf);
	return ret;
}

static inline u32 df_le32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline u64 df_le64(const u8 *p)
{
	return (u64)df_le32(p) | ((u64)df_le32(p + 4) << 32);
}

static int df_parse_apk_signer_cert_sha256(u32 pair_id, const u8 *val, u32 vlen, u8 out_sha256[32])
{
	u32 signers_len;
	const u8 *pos, *signers_end;
	u32 matched = 0;
	u8 matched_hash[32];

	if (vlen < 4)
		return -EINVAL;
	signers_len = df_le32(val);
	if (signers_len < 4 || signers_len != vlen - 4)
		return -EINVAL;
	pos = val + 4;
	signers_end = pos + signers_len;

	if (pair_id == DF_APK_V2_ID) {
		u32 signer_len, signed_len, digests_len, certs_len, cert_len;
		const u8 *p, *sg_end, *sd_end, *certs_end;

		if ((size_t)(signers_end - pos) < 4)
			return -EINVAL;
		signer_len = df_le32(pos);
		if (signer_len < 4 || (size_t)signer_len != (size_t)(signers_end - pos) - 4)
			return -EINVAL;
		p = pos + 4;
		sg_end = p + signer_len;

		if ((size_t)(sg_end - p) < 4)
			return -EINVAL;
		signed_len = df_le32(p);
		if (signed_len < 8 || signed_len > (size_t)(sg_end - p) - 4)
			return -EINVAL;
		p += 4;
		sd_end = p + signed_len;

		/* skip digests sequence */
		if ((size_t)(sd_end - p) < 8)
			return -EINVAL;
		digests_len = df_le32(p);
		if (digests_len > (size_t)(sd_end - p) - 8)
			return -EINVAL;
		p += 4 + digests_len;

		/* read certificates sequence */
		if ((size_t)(sd_end - p) < 4)
			return -EINVAL;
		certs_len = df_le32(p);
		if (certs_len < 4 || certs_len > (size_t)(sd_end - p) - 4)
			return -EINVAL;
		p += 4;
		certs_end = p + certs_len;

		if ((size_t)(certs_end - p) < 4)
			return -EINVAL;
		cert_len = df_le32(p);
		if (cert_len < 64 || cert_len > 16384 || cert_len > (size_t)(certs_end - p) - 4)
			return -EINVAL;
		df_sha256(p + 4, cert_len, out_sha256);
		return 0;
	}

	if (pair_id != DF_APK_V3_ID && pair_id != DF_APK_V31_ID)
		return -EINVAL;

	while (pos < signers_end) {
		u32 signer_len, signed_len, digests_len, certs_len, cert_len;
		u32 s_min_sdk, s_max_sdk, o_min_sdk, o_max_sdk;
		const u8 *sg_start, *sg_end, *sd_p, *sd_end, *certs_p, *cert_ptr;

		if ((size_t)(signers_end - pos) < 4)
			return -EINVAL;
		signer_len = df_le32(pos);
		pos += 4;
		if (signer_len < 12 || signer_len > (size_t)(signers_end - pos))
			return -EINVAL;
		sg_start = pos;
		sg_end = pos + signer_len;
		pos = sg_end;

		signed_len = df_le32(sg_start);
		if (signed_len < 16 || signed_len > (size_t)(sg_end - sg_start) - 4)
			return -EINVAL;
		sd_p = sg_start + 4;
		sd_end = sd_p + signed_len;

		/* skip digests sequence */
		if ((size_t)(sd_end - sd_p) < 4)
			return -EINVAL;
		digests_len = df_le32(sd_p);
		if (digests_len > (size_t)(sd_end - sd_p) - 4)
			return -EINVAL;
		sd_p += 4 + digests_len;

		/* read certificates sequence, extract first leaf cert */
		if ((size_t)(sd_end - sd_p) < 4)
			return -EINVAL;
		certs_len = df_le32(sd_p);
		if (certs_len < 4 || certs_len > (size_t)(sd_end - sd_p) - 4)
			return -EINVAL;
		certs_p = sd_p + 4;
		cert_len = df_le32(certs_p);
		if (cert_len < 64 || cert_len > 16384 || cert_len > certs_len - 4)
			return -EINVAL;
		cert_ptr = certs_p + 4;
		sd_p += 4 + certs_len;

		/* signed_data minSdk / maxSdk immediately follow certificates */
		if ((size_t)(sd_end - sd_p) < 8)
			return -EINVAL;
		s_min_sdk = df_le32(sd_p);
		s_max_sdk = df_le32(sd_p + 4);

		/* outer signer minSdk / maxSdk immediately follow signed_data */
		if ((size_t)(sg_end - sd_end) < 8)
			return -EINVAL;
		o_min_sdk = df_le32(sd_end);
		o_max_sdk = df_le32(sd_end + 4);

		if (s_min_sdk != o_min_sdk || s_max_sdk != o_max_sdk ||
		    s_min_sdk == 0U || s_min_sdk > 0x7FFFFFFFU || s_max_sdk > 0x7FFFFFFFU ||
		    s_min_sdk > s_max_sdk)
			return -EINVAL;

		/* Disjoint from supported Android 14..17 [34, 37] host window -> skip */
		if (s_max_sdk < DF_APK_HOST_MIN_SDK || s_min_sdk > DF_APK_HOST_MAX_SDK)
			continue;

		/* Partial overlap within [34, 37] -> fail closed to prevent host/kernel divergence */
		if (s_min_sdk > DF_APK_HOST_MIN_SDK || s_max_sdk < DF_APK_HOST_MAX_SDK)
			return -EINVAL;

		matched++;
		if (matched > 1U)
			return -EINVAL;
		df_sha256(cert_ptr, cert_len, matched_hash);
	}

	if (pos != signers_end)
		return -EINVAL;
	if (matched == 0U)
		return -ENOENT;
	memcpy(out_sha256, matched_hash, 32);
	return 0;
}

/* Kernel-space APK Signing Block v2/v3/v3.1 certificate SHA-256 extractor */
static int df_apk_extract_cert_sha256(struct file *filp, u8 out_sha256[32])
{
	loff_t fsize, pos, block_start, eocd_off;
	size_t tail_len;
	u8 *tail = NULL, *blk = NULL;
	ssize_t rd;
	int i, eocd = -1;
	u32 cd_offset;
	u64 size_footer, size_header, blk_total;
	u64 off, end_off;
	u32 seen_v2 = 0, seen_v3 = 0, seen_v31 = 0;
	bool got_v2 = false, got_v3 = false, got_v31 = false;
	u8 v2_hash[32], v3_hash[32], v31_hash[32];
	int ret = -EINVAL;

	fsize = i_size_read(file_inode(filp));
	if (fsize < 128 || fsize > (2ULL * 1024ULL * 1024ULL * 1024ULL))
		return -EINVAL;

	tail_len = (fsize > 65560) ? 65560 : (size_t)fsize;
	tail = kvmalloc(tail_len, GFP_KERNEL);
	if (!tail)
		return -ENOMEM;

	pos = fsize - (loff_t)tail_len;
	rd = __kernel_read(filp, tail, tail_len, &pos);
	if (rd != (ssize_t)tail_len) {
		ret = -EIO;
		goto out;
	}

	for (i = (int)tail_len - 22; i >= 0; i--) {
		if (tail[i] == 0x50 && tail[i + 1] == 0x4b &&
		    tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
			u16 clen = (u16)tail[i + 20] | ((u16)tail[i + 21] << 8);
			if ((size_t)i + 22U + (size_t)clen == tail_len) {
				eocd = i;
				break;
			}
		}
	}
	if (eocd < 0)
		goto out;

	eocd_off = fsize - (loff_t)tail_len + (loff_t)eocd;
	cd_offset = df_le32(tail + eocd + 16);
	if (cd_offset < 32 || (loff_t)cd_offset > eocd_off)
		goto out;

	/* Read 24 bytes immediately before Central Directory: [size_footer(8) | "APK Sig Block 42"(16)] */
	{
		u8 foot[24];
		pos = (loff_t)cd_offset - 24;
		if (__kernel_read(filp, foot, 24, &pos) != 24) {
			ret = -EIO;
			goto out;
		}
		if (memcmp(foot + 8, DF_APK_SIG_BLOCK_MAGIC, 16) != 0)
			goto out;
		size_footer = df_le64(foot);
	}

	if (size_footer < 32 || size_footer > (256ULL * 1024ULL))
		goto out;
	if ((u64)cd_offset < size_footer + 8ULL)
		goto out;

	block_start = (loff_t)((u64)cd_offset - size_footer - 8ULL);
	blk_total = size_footer + 8ULL;
	blk = kvmalloc((size_t)blk_total, GFP_KERNEL);
	if (!blk) {
		ret = -ENOMEM;
		goto out;
	}
	pos = block_start;
	if (__kernel_read(filp, blk, (size_t)blk_total, &pos) != (ssize_t)blk_total) {
		ret = -EIO;
		goto out;
	}
	size_header = df_le64(blk);
	if (size_header != size_footer)
		goto out;

	off = 8;
	end_off = blk_total - 24;
	if (df_le64(blk + end_off) != size_footer ||
	    memcmp(blk + end_off + 8, DF_APK_SIG_BLOCK_MAGIC, 16) != 0)
		goto out;
	while (off < end_off) {
		u64 pair_len;
		u32 pair_id;
		int rc;

		if (end_off - off < 12ULL) {
			ret = -EINVAL;
			goto out;
		}
		pair_len = df_le64(blk + off);
		off += 8;
		if (pair_len < 4ULL || pair_len > end_off - off) {
			ret = -EINVAL;
			goto out;
		}
		pair_id = df_le32(blk + off);
		if (pair_id == DF_APK_V31_ID) {
			seen_v31++;
			if (seen_v31 > 1U) {
				ret = -EINVAL;
				goto out;
			}
			rc = df_parse_apk_signer_cert_sha256(DF_APK_V31_ID,
							     blk + off + 4,
							     (u32)(pair_len - 4ULL),
							     v31_hash);
			if (rc == 0) {
				got_v31 = true;
			} else if (rc != -ENOENT) {
				ret = -EINVAL;
				goto out;
			}
		} else if (pair_id == DF_APK_V3_ID) {
			seen_v3++;
			if (seen_v3 > 1U) {
				ret = -EINVAL;
				goto out;
			}
			rc = df_parse_apk_signer_cert_sha256(DF_APK_V3_ID,
							     blk + off + 4,
							     (u32)(pair_len - 4ULL),
							     v3_hash);
			if (rc == 0) {
				got_v3 = true;
			} else if (rc != -ENOENT) {
				ret = -EINVAL;
				goto out;
			}
		} else if (pair_id == DF_APK_V2_ID) {
			seen_v2++;
			if (seen_v2 > 1U) {
				ret = -EINVAL;
				goto out;
			}
			rc = df_parse_apk_signer_cert_sha256(DF_APK_V2_ID,
							     blk + off + 4,
							     (u32)(pair_len - 4ULL),
							     v2_hash);
			if (rc != 0) {
				ret = -EINVAL;
				goto out;
			}
			got_v2 = true;
		}
		off += pair_len;
	}
	if (off != end_off) {
		ret = -EINVAL;
		goto out;
	}

	/* Strict priority: v3.1 (SDK-matched) -> v3 (SDK-matched) -> v2 */
	if (got_v31) {
		memcpy(out_sha256, v31_hash, 32);
		ret = 0;
	} else if (got_v3) {
		memcpy(out_sha256, v3_hash, 32);
		ret = 0;
	} else if (got_v2) {
		memcpy(out_sha256, v2_hash, 32);
		ret = 0;
	}

out:
	kvfree(blk);
	kvfree(tail);
	return ret;
}

/* Extract packageName from "/data/app/~~xxx==/<pkg>-yyy==/base.apk" or "/data/app/<pkg>-xxx/base.apk" */
static bool df_extract_pkg_from_apk_path(const char *path, char *out_pkg, size_t out_sz)
{
	const char *p, *slash, *dash;
	size_t len, plen;

	if (!path)
		return false;
	len = strlen(path);
	if (len < 20 || strncmp(path, "/data/app/", 10) != 0)
		return false;
	if (strcmp(path + len - 9, "/base.apk") != 0)
		return false;

	/* Find segment directly before "/base.apk" */
	p = path + len - 9;
	slash = p;
	while (slash > path && *(slash - 1) != '/')
		slash--;
	if (slash >= p)
		return false;

	/* Package directory is "<pkg>-<b64rand>" -> take substring before first '-' */
	dash = memchr(slash, '-', (size_t)(p - slash));
	plen = dash ? (size_t)(dash - slash) : (size_t)(p - slash);
	if (plen == 0 || plen >= out_sz)
		return false;
	memcpy(out_pkg, slash, plen);
	out_pkg[plen] = '\0';
	return true;
}

/* Refresh cached /data/system/packages.list under kernel cred (caller holds g_auth_apk_mtx) */
static int df_auth_refresh_pkglist_locked(void)
{
	struct cred *kcred;
	const struct cred *old_cred;
	struct file *filp;
	struct inode *ino_p;
	loff_t fsize, pos = 0;
	char *nbuf = NULL;
	ssize_t rd;
	int ret = 0;

	kcred = prepare_kernel_cred(&init_task);
	if (!kcred)
		return -ENOMEM;
	old_cred = override_creds(kcred);
	filp = filp_open("/data/system/packages.list", O_RDONLY, 0);
	if (IS_ERR(filp)) {
		ret = PTR_ERR(filp);
		goto out_cred;
	}
	ino_p = file_inode(filp);
	fsize = i_size_read(ino_p);
	if (fsize <= 0 || fsize > (2ULL * 1024ULL * 1024ULL)) {
		ret = -EINVAL;
		goto out_fput;
	}
	if (g_auth_pkglist_buf &&
	    g_auth_pkglist_ino == ino_p->i_ino &&
	    g_auth_pkglist_mtime == ino_p->i_mtime.tv_sec &&
	    g_auth_pkglist_mtime_nsec == ino_p->i_mtime.tv_nsec &&
	    g_auth_pkglist_len == (size_t)fsize) {
		goto out_fput;
	}
	nbuf = kvmalloc((size_t)fsize + 1, GFP_KERNEL);
	if (!nbuf) {
		ret = -ENOMEM;
		goto out_fput;
	}
	rd = kernel_read(filp, nbuf, (size_t)fsize, &pos);
	if (rd != (ssize_t)fsize) {
		kvfree(nbuf);
		ret = -EIO;
		goto out_fput;
	}
	nbuf[fsize] = '\0';
	kvfree(g_auth_pkglist_buf);
	g_auth_pkglist_buf = nbuf;
	g_auth_pkglist_len = (size_t)fsize;
	g_auth_pkglist_ino = ino_p->i_ino;
	g_auth_pkglist_mtime = ino_p->i_mtime.tv_sec;
	g_auth_pkglist_mtime_nsec = ino_p->i_mtime.tv_nsec;

	/* Unconditionally flush g_auth_apk_cache whenever packages.list changes.
	 * Caller holds g_auth_apk_mtx; lock order g_auth_apk_mtx -> g_auth_lock is strictly preserved. */
	memset(g_auth_apk_cache, 0, sizeof(g_auth_apk_cache));
	g_auth_apk_cache_next = 0;
	{
		unsigned long flags;

		write_lock_irqsave(&g_auth_lock, flags);
		g_auth_gen++;
		WRITE_ONCE(g_auth_pkglist_gen, g_auth_pkglist_gen + 1);
		memset(g_auth_uid_pos, 0, sizeof(g_auth_uid_pos));
		memset(g_auth_uid_neg, 0, sizeof(g_auth_uid_neg));
		write_unlock_irqrestore(&g_auth_lock, flags);
	}

out_fput:
	fput(filp);
out_cred:
	revert_creds(old_cred);
	put_cred(kcred);
	return ret;
}

/* Unforgeable uid -> (packageName, versionCode) lookup from /data/system/packages.list.
 * Prefers prefer_pkg (if non-NULL) over any other ruled package (handles sharedUserId cleanly). */
static bool df_auth_lookup_uid_pkg_ex(uid_t uid, const char *prefer_pkg,
				      char *out_pkg, size_t out_sz,
				      u32 *out_ver, bool *out_in_rules,
				      bool *out_shared_uid,
				      u32 *out_pkglist_gen)
{
	const char *p, *end;
	bool found_any = false, matched_rule = false, matched_pref = false;
	u32 uid_pkg_cnt = 0;
	char first_pkg[96];
	u32 first_ver = 0;

	first_pkg[0] = '\0';
	*out_pkg = '\0';
	if (out_ver)
		*out_ver = 0;
	if (out_in_rules)
		*out_in_rules = false;
	if (out_shared_uid)
		*out_shared_uid = false;
	if (out_pkglist_gen)
		*out_pkglist_gen = 0;

	mutex_lock(&g_auth_apk_mtx);
	if (df_auth_refresh_pkglist_locked() != 0 || !g_auth_pkglist_buf) {
		mutex_unlock(&g_auth_apk_mtx);
		return false;
	}
	if (out_pkglist_gen)
		*out_pkglist_gen = READ_ONCE(g_auth_pkglist_gen);
	p = g_auth_pkglist_buf;
	end = g_auth_pkglist_buf + g_auth_pkglist_len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *lend = nl ? nl : end;
		const char *sp1 = memchr(p, ' ', (size_t)(lend - p));
		if (sp1 && sp1 > p && sp1 + 1 < lend) {
			const char *uid_s = sp1 + 1;
			const char *sp2 = memchr(uid_s, ' ', (size_t)(lend - uid_s));
			size_t ulen = sp2 ? (size_t)(sp2 - uid_s) : (size_t)(lend - uid_s);
			u64 parsed_uid = 0;
			if (df_auth_parse_u64(uid_s, ulen, &parsed_uid) && (uid_t)parsed_uid == uid) {
				size_t plen = (size_t)(sp1 - p);
				uid_pkg_cnt++;
				if (plen > 0 && plen < sizeof(first_pkg)) {
					char cand[96];
					u64 vcode = 0;
					const char *q = sp2 ? sp2 + 1 : lend;
					int field = 2;
					unsigned long flags;
					bool in_rule = false;
					bool is_pref = false;
					u32 i;

					memcpy(cand, p, plen);
					cand[plen] = '\0';
					/* Field 7 (0-indexed): versionCode in Android packages.list */
					while (q < lend && field < 7) {
						const char *nsp = memchr(q, ' ', (size_t)(lend - q));
						if (!nsp) {
							q = lend;
							break;
						}
						q = nsp + 1;
						field++;
					}
					if (field == 7 && q < lend) {
						const char *vend = memchr(q, ' ', (size_t)(lend - q));
						size_t vlen = vend ? (size_t)(vend - q) : (size_t)(lend - q);
						df_auth_parse_u64(q, vlen, &vcode);
					}
					if (prefer_pkg && strcmp(cand, prefer_pkg) == 0)
						is_pref = true;
					read_lock_irqsave(&g_auth_lock, flags);
					for (i = 0; i < g_auth_rule_count; i++) {
						if (strcmp(g_auth_rules[i].pkg, cand) == 0) {
							in_rule = true;
							break;
						}
					}
					read_unlock_irqrestore(&g_auth_lock, flags);
					if (is_pref) {
						strscpy(out_pkg, cand, out_sz);
						if (out_ver)
							*out_ver = (u32)vcode;
						if (out_in_rules)
							*out_in_rules = in_rule;
						matched_pref = true;
						matched_rule = true;
						found_any = true;
						if (!out_shared_uid || uid_pkg_cnt > 1)
							break;
					} else if (in_rule && !matched_rule && !matched_pref) {
						strscpy(out_pkg, cand, out_sz);
						if (out_ver)
							*out_ver = (u32)vcode;
						if (out_in_rules)
							*out_in_rules = true;
						matched_rule = true;
						found_any = true;
						if (!prefer_pkg && (!out_shared_uid || uid_pkg_cnt > 1))
							break;
					} else if (!found_any) {
						strscpy(first_pkg, cand, sizeof(first_pkg));
						first_ver = (u32)vcode;
						found_any = true;
					}
				}
			}
		}
		if (!nl)
			break;
		p = nl + 1;
	}
	mutex_unlock(&g_auth_apk_mtx);

	if (out_shared_uid)
		*out_shared_uid = (uid_pkg_cnt > 1);
	if (!matched_rule && found_any) {
		strscpy(out_pkg, first_pkg, out_sz);
		if (out_ver)
			*out_ver = first_ver;
	}
	return found_any;
}

static bool df_auth_lookup_uid_pkg(uid_t uid, char *out_pkg, size_t out_sz,
				   u32 *out_ver, bool *out_in_rules,
				   bool *out_shared_uid,
				   u32 *out_pkglist_gen)
{
	return df_auth_lookup_uid_pkg_ex(uid, NULL, out_pkg, out_sz, out_ver,
					 out_in_rules, out_shared_uid,
					 out_pkglist_gen);
}

/* Find running base.apk struct file * matching exact owner_pkg from task or up to 4 same-uid ancestors */
static struct file *df_find_task_base_apk_for_pkg(uid_t uid, const char *want_pkg)
{
	struct task_struct *t = current;
	struct file *found = NULL;
	char *pbuf;
	char vma_pkg[96];
	int depth;

	pbuf = kmalloc(512, GFP_KERNEL);
	if (!pbuf)
		return NULL;

	for (depth = 0; depth < 5 && t && !found; depth++) {
		struct mm_struct *mm;
		struct task_struct *parent = NULL;

		if (from_kuid(&init_user_ns, task_uid(t)) != uid)
			break;

		mm = get_task_mm(t);
		if (mm) {
			struct vm_area_struct *vma;

			mmap_read_lock(mm);
			{
				VMA_ITERATOR(vmi, mm, 0);
				for_each_vma(vmi, vma) {
					char *dp;
					if (!vma->vm_file)
						continue;
					dp = d_path(&vma->vm_file->f_path, pbuf, 512);
					if (IS_ERR(dp))
						continue;
					if (df_extract_pkg_from_apk_path(dp, vma_pkg, sizeof(vma_pkg)) &&
					    strcmp(vma_pkg, want_pkg) == 0) {
						found = get_file(vma->vm_file);
						break;
					}
				}
			}
			mmap_read_unlock(mm);
			mmput(mm);
		}
		if (found)
			break;

		rcu_read_lock();
		parent = pid_alive(t) ? rcu_dereference(t->real_parent) : NULL;
		if (!parent || parent == t ||
		    from_kuid(&init_user_ns, task_uid(parent)) != uid ||
		    !refcount_inc_not_zero(&parent->usage))
			parent = NULL;
		rcu_read_unlock();

		if (depth > 0)
			put_task_struct(t);
		t = parent;
	}
	if (depth > 0 && t && t != current)
		put_task_struct(t);

	kfree(pbuf);
	return found;
}

/* Extract/cache APK v2/v3/v3.1 cert SHA-256 for (uid, pkg, pkg_ver) given an open base.apk struct file * */
static bool df_auth_get_cert_for_file(uid_t uid, const char *pkg, u32 pkg_ver,
				      struct file *apk_file, u8 out_sha256[32])
{
	struct inode *ino_ptr = file_inode(apk_file);
	u64 ino_num = ino_ptr->i_ino;
	s64 mtime_sec = ino_ptr->i_mtime.tv_sec;
	long mtime_nsec = ino_ptr->i_mtime.tv_nsec;
	loff_t fsize = i_size_read(ino_ptr);
	bool cache_hit = false;
	u32 i;

	mutex_lock(&g_auth_apk_mtx);
	for (i = 0; i < DF_APK_CACHE_SLOTS; i++) {
		struct df_apk_sig_cache_entry *ce = &g_auth_apk_cache[i];
		if (ce->valid && ce->uid == uid && ce->pkg_ver == pkg_ver &&
		    ce->ino == ino_num && ce->mtime_sec == mtime_sec &&
		    ce->mtime_nsec == mtime_nsec && ce->fsize == fsize &&
		    strcmp(ce->pkg, pkg) == 0) {
			memcpy(out_sha256, ce->cert_sha256, 32);
			cache_hit = true;
			break;
		}
	}
	if (!cache_hit) {
		u32 match_idx = DF_APK_CACHE_SLOTS;
		u32 free_idx = DF_APK_CACHE_SLOTS;
		int ext_ret = df_apk_extract_cert_sha256(apk_file, out_sha256);

		/* Invalidate all stale/duplicate slots for matching (uid, pkg) even on extract failure */
		for (i = 0; i < DF_APK_CACHE_SLOTS; i++) {
			struct df_apk_sig_cache_entry *ce = &g_auth_apk_cache[i];
			if (ce->valid && ce->uid == uid && strcmp(ce->pkg, pkg) == 0) {
				if (match_idx == DF_APK_CACHE_SLOTS)
					match_idx = i;
				ce->valid = 0;
			} else if (!ce->valid && free_idx == DF_APK_CACHE_SLOTS) {
				free_idx = i;
			}
		}

		if (ext_ret == 0) {
			u32 slot_idx;
			struct df_apk_sig_cache_entry *slot;

			if (match_idx < DF_APK_CACHE_SLOTS) {
				slot_idx = match_idx;
			} else if (free_idx < DF_APK_CACHE_SLOTS) {
				slot_idx = free_idx;
			} else {
				slot_idx = g_auth_apk_cache_next;
				g_auth_apk_cache_next = (g_auth_apk_cache_next + 1) % DF_APK_CACHE_SLOTS;
			}
			slot = &g_auth_apk_cache[slot_idx];
			slot->valid = 1;
			slot->uid = uid;
			slot->pkg_ver = pkg_ver;
			slot->ino = ino_num;
			slot->mtime_sec = mtime_sec;
			slot->mtime_nsec = mtime_nsec;
			slot->fsize = fsize;
			strscpy(slot->pkg, pkg, sizeof(slot->pkg));
			memcpy(slot->cert_sha256, out_sha256, 32);
			cache_hit = true;
		}
	}
	mutex_unlock(&g_auth_apk_mtx);
	return cache_hit;
}

/* Verify if current task matches the pinned Panda bootstrap controller APK certificate */
static bool df_auth_is_pinned_bootstrap_app(uid_t uid)
{
	char pkg[96];
	u32 pkg_ver = 0;
	u32 lookup_pkglist_gen = 0;
	u8 cert_sha256[32];
	struct file *apk_file;
	bool ok = false;

	if (uid < 10000)
		return false;
	if (!df_auth_lookup_uid_pkg_ex(uid, df_auth_bootstrap_pkg, pkg, sizeof(pkg),
				       &pkg_ver, NULL, NULL, &lookup_pkglist_gen))
		return false;
	if (strcmp(pkg, df_auth_bootstrap_pkg) != 0)
		return false;
	apk_file = df_find_task_base_apk_for_pkg(uid, pkg);
	if (!apk_file)
		return false;
	if (df_auth_get_cert_for_file(uid, pkg, pkg_ver, apk_file, cert_sha256) &&
	    consttime_equal(cert_sha256, df_auth_bootstrap_cert)) {
		unsigned long flags;

		read_lock_irqsave(&g_auth_lock, flags);
		if (g_auth_pkglist_gen == lookup_pkglist_gen)
			ok = true;
		read_unlock_irqrestore(&g_auth_lock, flags);
	}
	fput(apk_file);
	return ok;
}

static bool df_auth_check_app_caps_ex(uid_t uid, u32 *out_caps, bool record_deny,
				      bool *out_allow_disk_fallback, bool allow_uid_cache)
{
	char pkg[96];
	u32 pkg_ver = 0;
	bool in_rules = false;
	bool shared_uid = false;
	u32 lookup_pkglist_gen = 0;
	u8 cert_sha256[32];
	struct file *apk_file = NULL;
	bool cache_hit = false;
	bool pkglist_stale = false;
	u32 i, matched_caps = DF_CAPS_NONE, cur_gen = 0;
	unsigned long flags;
	u64 k_now = df_auth_ktime_sec();

	if (out_allow_disk_fallback)
		*out_allow_disk_fallback = false;

	/* Quick pre-check; sleepable control-plane callers pass allow_uid_cache=false
	 * so UID-level caches never short-circuit packages.list / VMA / stat verification. */
	read_lock_irqsave(&g_auth_lock, flags);
	if (!g_auth_grant_valid || k_now >= g_auth_grant_exp_ktime || g_auth_rule_count == 0) {
		read_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}
	cur_gen = g_auth_gen;
	if (allow_uid_cache) {
		u32 cached_caps = DF_CAPS_NONE;
		if (df_auth_pos_cache_get_locked(uid, cur_gen, k_now, &cached_caps)) {
			read_unlock_irqrestore(&g_auth_lock, flags);
			if (out_caps)
				*out_caps = cached_caps;
			return true;
		}
		if (df_auth_neg_cache_hit_locked(uid, cur_gen, k_now)) {
			read_unlock_irqrestore(&g_auth_lock, flags);
			return false;
		}
	}
	read_unlock_irqrestore(&g_auth_lock, flags);

	/* 1) Resolve unforgeable uid -> owner packageName + versionCode from /data/system/packages.list */
	if (!df_auth_lookup_uid_pkg(uid, pkg, sizeof(pkg), &pkg_ver, &in_rules, &shared_uid,
				    &lookup_pkglist_gen)) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		write_unlock_irqrestore(&g_auth_lock, flags);
		if (record_deny)
			df_auth_record_deny(uid, 306, "pkglist_miss", NULL);
		return false;
	}
	if (!in_rules) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		if (g_auth_gen == cur_gen && g_auth_pkglist_gen == lookup_pkglist_gen)
			df_auth_neg_cache_put_locked(uid, cur_gen, k_now + 30ULL);
		write_unlock_irqrestore(&g_auth_lock, flags);
		if (record_deny)
			df_auth_record_deny(uid, 304, pkg, NULL);
		return false;
	}

	/* 2) Locate THIS package's own base.apk VMA (skips icon-loaded third-party APKs) */
	apk_file = df_find_task_base_apk_for_pkg(uid, pkg);
	if (!apk_file) {
		/* Allow disk fallback strictly for non-sharedUserId single-package UIDs */
		if (out_allow_disk_fallback && !shared_uid)
			*out_allow_disk_fallback = true;
		if (record_deny)
			df_auth_record_deny(uid, 301, pkg, NULL);
		return false;
	}

	cache_hit = df_auth_get_cert_for_file(uid, pkg, pkg_ver, apk_file, cert_sha256);
	fput(apk_file);

	if (!cache_hit) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		write_unlock_irqrestore(&g_auth_lock, flags);
		if (record_deny)
			df_auth_record_deny(uid, 302, pkg, NULL);
		return false;
	}

	k_now = df_auth_ktime_sec();
	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_pkglist_gen != lookup_pkglist_gen) {
		pkglist_stale = true;
	} else if (g_auth_grant_valid && k_now < g_auth_grant_exp_ktime) {
		cur_gen = g_auth_gen;
		for (i = 0; i < g_auth_rule_count; i++) {
			if (strcmp(g_auth_rules[i].pkg, pkg) == 0 &&
			    consttime_equal(g_auth_rules[i].cert_sha256, cert_sha256) &&
			    (g_auth_rules[i].min_ver == 0 || pkg_ver >= g_auth_rules[i].min_ver)) {
				if (g_auth_rules[i].caps > matched_caps)
					matched_caps = g_auth_rules[i].caps;
			}
		}
	}
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (pkglist_stale)
		return false;

	/* Update atomic-path UID caches (never populate UID-wide pos cache for sharedUserId) */
	write_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_pkglist_gen != lookup_pkglist_gen) {
		pkglist_stale = true;
	} else if (g_auth_gen == cur_gen) {
		if (matched_caps != DF_CAPS_NONE) {
			if (!shared_uid)
				df_auth_pos_cache_put_locked(uid, cur_gen, matched_caps, k_now + 30ULL);
			else
				df_auth_pos_cache_evict_locked(uid);
		} else if (g_auth_grant_valid && k_now < g_auth_grant_exp_ktime) {
			df_auth_neg_cache_put_locked(uid, cur_gen, k_now + 30ULL);
		}
	}
	write_unlock_irqrestore(&g_auth_lock, flags);

	if (pkglist_stale)
		return false;

	if (matched_caps == DF_CAPS_NONE) {
		if (record_deny)
			df_auth_record_deny(uid, 303, pkg, cert_sha256);
		return false;
	}
	if (out_caps)
		*out_caps = matched_caps;
	return true;
}

static bool df_auth_check_app_caps(uid_t uid, u32 *out_caps)
{
	return df_auth_check_app_caps_ex(uid, out_caps, true, NULL, false);
}

static bool df_auth_shell_allowed(void)
{
	unsigned long flags;
	u64 k_now = df_auth_ktime_sec();
	bool ok = false;

	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_ops_until_ktime > k_now)
		ok = true;
	else if (g_auth_grant_valid && g_auth_role == DF_ROLE_DEV && k_now < g_auth_grant_exp_ktime)
		ok = true;
	read_unlock_irqrestore(&g_auth_lock, flags);
	return ok;
}

/* Scan any live process owned by uid for its own mapped base.apk (sleepable context only) */
static struct file *df_auth_find_any_task_base_apk(uid_t uid, const char *want_pkg)
{
	struct task_struct *cands[16];
	struct task_struct *p;
	struct file *found = NULL;
	char *pbuf;
	char vma_pkg[96];
	u32 cnt = 0, i;

	if (!want_pkg || !want_pkg[0])
		return NULL;
	pbuf = kmalloc(512, GFP_KERNEL);
	if (!pbuf)
		return NULL;

	rcu_read_lock();
	for_each_process(p) {
		const struct cred *cred;

		if (cnt >= ARRAY_SIZE(cands))
			break;
		if ((p->flags & PF_KTHREAD) || !READ_ONCE(p->mm))
			continue;
		cred = __task_cred(p);
		if (!cred || from_kuid(&init_user_ns, cred->uid) != uid)
			continue;
		if (refcount_inc_not_zero(&p->usage))
			cands[cnt++] = p;
	}
	rcu_read_unlock();

	for (i = 0; i < cnt && !found; i++) {
		struct mm_struct *mm = get_task_mm(cands[i]);

		if (mm) {
			struct vm_area_struct *vma;

			mmap_read_lock(mm);
			{
				VMA_ITERATOR(vmi, mm, 0);
				for_each_vma(vmi, vma) {
					char *dp;

					if (!vma->vm_file)
						continue;
					dp = d_path(&vma->vm_file->f_path, pbuf, 512);
					if (IS_ERR(dp))
						continue;
					if (df_extract_pkg_from_apk_path(dp, vma_pkg, sizeof(vma_pkg)) &&
					    strcmp(vma_pkg, want_pkg) == 0) {
						found = get_file(vma->vm_file);
						break;
					}
				}
			}
			mmap_read_unlock(mm);
			mmput(mm);
		}
	}
	for (i = 0; i < cnt; i++)
		put_task_struct(cands[i]);

	kfree(pbuf);
	return found;
}

#define DF_AUTH_MAX_APP_CONTAINERS 512U

struct df_auth_app_container {
	char name[96];
};

struct df_auth_dir_scan_ctx {
	struct dir_context ctx;
	const char *want_pkg;
	size_t want_len;
	struct df_auth_app_container *containers;
	u32 container_cnt;
	char match[160];
	bool found;
};

static bool df_auth_dir_matches_pkg(const char *name, int namlen,
				    const char *want_pkg, size_t want_len)
{
	if (namlen <= 0 || (size_t)namlen < want_len)
		return false;
	if (memcmp(name, want_pkg, want_len) != 0)
		return false;
	return (size_t)namlen == want_len || name[want_len] == '-';
}

static bool df_auth_top_dir_actor(struct dir_context *ctx, const char *name, int namlen,
				  loff_t offset, u64 ino, unsigned int d_type)
{
	struct df_auth_dir_scan_ctx *sc = container_of(ctx, struct df_auth_dir_scan_ctx, ctx);

	(void)offset;
	(void)ino;
	if (namlen <= 0 || (namlen == 1 && name[0] == '.') ||
	    (namlen == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (d_type != DT_DIR && d_type != DT_UNKNOWN)
		return true;
	if (df_auth_dir_matches_pkg(name, namlen, sc->want_pkg, sc->want_len)) {
		if ((size_t)namlen < sizeof(sc->match)) {
			memcpy(sc->match, name, (size_t)namlen);
			sc->match[namlen] = '\0';
			sc->found = true;
			return false;
		}
	}
	if (sc->containers && sc->container_cnt < DF_AUTH_MAX_APP_CONTAINERS &&
	    namlen >= 2 && name[0] == '~' && name[1] == '~' &&
	    (size_t)namlen < sizeof(sc->containers[0].name)) {
		memcpy(sc->containers[sc->container_cnt].name, name, (size_t)namlen);
		sc->containers[sc->container_cnt].name[namlen] = '\0';
		sc->container_cnt++;
	}
	return true;
}

static bool df_auth_sub_dir_actor(struct dir_context *ctx, const char *name, int namlen,
				  loff_t offset, u64 ino, unsigned int d_type)
{
	struct df_auth_dir_scan_ctx *sc = container_of(ctx, struct df_auth_dir_scan_ctx, ctx);

	(void)offset;
	(void)ino;
	if (namlen <= 0 || (namlen == 1 && name[0] == '.') ||
	    (namlen == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (d_type != DT_DIR && d_type != DT_UNKNOWN)
		return true;
	if (df_auth_dir_matches_pkg(name, namlen, sc->want_pkg, sc->want_len) &&
	    (size_t)namlen < sizeof(sc->match)) {
		memcpy(sc->match, name, (size_t)namlen);
		sc->match[namlen] = '\0';
		sc->found = true;
		return false;
	}
	return true;
}

static struct file *df_auth_open_verified_apk_path(const char *path)
{
	struct file *f;
	struct inode *ino_p;
	uid_t owner;

	f = filp_open(path, O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(f))
		return NULL;
	ino_p = file_inode(f);
	owner = from_kuid(&init_user_ns, ino_p->i_uid);
	if (!S_ISREG(ino_p->i_mode) || (owner != 0U && owner != 1000U)) {
		fput(f);
		return NULL;
	}
	return f;
}

/* Cold-boot / cache-miss fallback: locate /data/app/[~~rand==/]<pkg>-.../base.apk under kernel creds */
static struct file *df_auth_find_disk_apk_for_pkg(const char *want_pkg)
{
	struct cred *kcred;
	const struct cred *old_cred;
	struct file *dirf = NULL, *found = NULL;
	struct df_auth_dir_scan_ctx *sc = NULL;
	struct df_auth_app_container *containers = NULL;
	char *pbuf = NULL;
	u32 i;

	if (!want_pkg || !want_pkg[0])
		return NULL;

	sc = kzalloc(sizeof(*sc), GFP_KERNEL);
	containers = kvcalloc(DF_AUTH_MAX_APP_CONTAINERS, sizeof(*containers), GFP_KERNEL);
	pbuf = kmalloc(384, GFP_KERNEL);
	if (!sc || !containers || !pbuf) {
		kfree(pbuf);
		kvfree(containers);
		kfree(sc);
		return NULL;
	}

	kcred = prepare_kernel_cred(&init_task);
	if (!kcred) {
		kfree(pbuf);
		kvfree(containers);
		kfree(sc);
		return NULL;
	}
	old_cred = override_creds(kcred);

	dirf = filp_open("/data/app", O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
	if (!IS_ERR(dirf)) {
		sc->ctx.actor = df_auth_top_dir_actor;
		sc->ctx.pos = 0;
		sc->want_pkg = want_pkg;
		sc->want_len = strlen(want_pkg);
		sc->containers = containers;
		sc->container_cnt = 0;
		sc->found = false;
		iterate_dir(dirf, &sc->ctx);
		fput(dirf);

		if (sc->found) {
			snprintf(pbuf, 384, "/data/app/%s/base.apk", sc->match);
			found = df_auth_open_verified_apk_path(pbuf);
		}
		for (i = 0; !found && i < sc->container_cnt; i++) {
			struct file *subf;

			snprintf(pbuf, 384, "/data/app/%s", containers[i].name);
			subf = filp_open(pbuf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
			if (IS_ERR(subf))
				continue;
			sc->ctx.actor = df_auth_sub_dir_actor;
			sc->ctx.pos = 0;
			sc->found = false;
			sc->match[0] = '\0';
			iterate_dir(subf, &sc->ctx);
			fput(subf);
			if (sc->found) {
				snprintf(pbuf, 384, "/data/app/%s/%s/base.apk",
					 containers[i].name, sc->match);
				found = df_auth_open_verified_apk_path(pbuf);
			}
		}
	}

	revert_creds(old_cred);
	put_cred(kcred);
	kfree(pbuf);
	kvfree(containers);
	kfree(sc);
	return found;
}

/* Fallback for Zygote early-start / cross-UID KernelSU umount query using live/disk APK + stat-validated cert cache */
static bool df_auth_check_cached_apk_cert_for_uid(uid_t uid, u32 *out_caps)
{
	char pkg[96];
	u32 pkg_ver = 0;
	bool in_rules = false;
	bool shared_uid = false;
	u32 lookup_pkglist_gen = 0;
	u8 cert_sha256[32];
	struct file *apk_file;
	bool found_cert = false;
	bool pkglist_stale = false;
	u32 i, matched_caps = DF_CAPS_NONE, cur_gen = 0;
	unsigned long flags;
	u64 k_now;

	if (in_atomic() || irqs_disabled() || rcu_preempt_depth() > 0)
		return false;

	if (!df_auth_lookup_uid_pkg(uid, pkg, sizeof(pkg), &pkg_ver, &in_rules, &shared_uid,
				    &lookup_pkglist_gen) || !in_rules) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		write_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}

	apk_file = df_auth_find_any_task_base_apk(uid, pkg);
	if (!apk_file)
		apk_file = df_auth_find_disk_apk_for_pkg(pkg);
	if (!apk_file) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		write_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}

	found_cert = df_auth_get_cert_for_file(uid, pkg, pkg_ver, apk_file, cert_sha256);
	fput(apk_file);
	if (!found_cert) {
		write_lock_irqsave(&g_auth_lock, flags);
		df_auth_pos_cache_evict_locked(uid);
		write_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}

	k_now = df_auth_ktime_sec();
	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_pkglist_gen != lookup_pkglist_gen) {
		pkglist_stale = true;
	} else if (g_auth_grant_valid && k_now < g_auth_grant_exp_ktime) {
		cur_gen = g_auth_gen;
		for (i = 0; i < g_auth_rule_count; i++) {
			if (strcmp(g_auth_rules[i].pkg, pkg) == 0 &&
			    consttime_equal(g_auth_rules[i].cert_sha256, cert_sha256) &&
			    (g_auth_rules[i].min_ver == 0 || pkg_ver >= g_auth_rules[i].min_ver)) {
				if (g_auth_rules[i].caps > matched_caps)
					matched_caps = g_auth_rules[i].caps;
			}
		}
	}
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (pkglist_stale)
		return false;

	if (matched_caps == DF_CAPS_NONE) {
		write_lock_irqsave(&g_auth_lock, flags);
		if (g_auth_pkglist_gen == lookup_pkglist_gen) {
			if (g_auth_gen == cur_gen &&
			    g_auth_grant_valid && k_now < g_auth_grant_exp_ktime)
				df_auth_neg_cache_put_locked(uid, cur_gen, k_now + 30ULL);
			else
				df_auth_pos_cache_evict_locked(uid);
		}
		write_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}
	write_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_pkglist_gen != lookup_pkglist_gen) {
		pkglist_stale = true;
	} else if (g_auth_gen == cur_gen) {
		if (!shared_uid)
			df_auth_pos_cache_put_locked(uid, cur_gen, matched_caps, k_now + 30ULL);
		else
			df_auth_pos_cache_evict_locked(uid);
	}
	write_unlock_irqrestore(&g_auth_lock, flags);
	if (pkglist_stale)
		return false;
	if (out_caps)
		*out_caps = matched_caps;
	return true;
}

/* Primary KernelSU allowlist replacement gate for all non-root UIDs.
 * Atomic/non-sleepable callers use g_auth_uid_pos/g_auth_uid_neg; sleepable callers
 * always validate packages.list + stat-validated APK cert so changes take effect immediately. */
bool df_auth_allow_current_su(uid_t uid)
{
	u32 caps = DF_CAPS_NONE;
	bool allow_disk_fallback = false;
	bool atomic_ctx;
	unsigned long flags;
	u64 k_now;
	u32 cur_gen;

	if (uid == 0)
		return true;
	if (uid == 2000)
		return df_auth_shell_allowed();
	if (uid < 10000)
		return false;

	atomic_ctx = in_atomic() || irqs_disabled() || rcu_preempt_depth() > 0;
	k_now = df_auth_ktime_sec();
	read_lock_irqsave(&g_auth_lock, flags);
	if (!g_auth_grant_valid || k_now >= g_auth_grant_exp_ktime || g_auth_rule_count == 0) {
		read_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}
	if (atomic_ctx) {
		cur_gen = g_auth_gen;
		if (df_auth_pos_cache_get_locked(uid, cur_gen, k_now, &caps)) {
			read_unlock_irqrestore(&g_auth_lock, flags);
			return caps == DF_CAPS_FULL_ROOT;
		}
		if (df_auth_neg_cache_hit_locked(uid, cur_gen, k_now)) {
			read_unlock_irqrestore(&g_auth_lock, flags);
			return false;
		}
		read_unlock_irqrestore(&g_auth_lock, flags);
		return false;
	}
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (from_kuid(&init_user_ns, current_uid()) == uid) {
		if (df_auth_check_app_caps_ex(uid, &caps, false, &allow_disk_fallback, false) &&
		    caps == DF_CAPS_FULL_ROOT)
			return true;
		if (allow_disk_fallback && df_auth_check_cached_apk_cert_for_uid(uid, &caps) &&
		    caps == DF_CAPS_FULL_ROOT)
			return true;
		return false;
	}

	/* Cross-UID query (e.g. Zygote ksu_uid_should_umount): never scan current->mm */
	if (df_auth_check_cached_apk_cert_for_uid(uid, &caps) && caps == DF_CAPS_FULL_ROOT)
		return true;
	return false;
}

static int df_auth_cmd_elevate(void)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	int (*esc_fn)(void);
	u32 caps = DF_CAPS_NONE;

	if (uid == 0)
		return 0;
	if (uid == 2000) {
		if (!df_auth_shell_allowed()) {
			df_auth_record_deny(uid, 401, "shell_elevate", NULL);
			return -EACCES;
		}
	} else if (uid >= 10000) {
		if (!df_auth_check_app_caps_ex(uid, &caps, true, NULL, false))
			return df_auth_is_pinned_bootstrap_app(uid) ? -EACCES : 1;
		if (caps != DF_CAPS_FULL_ROOT) {
			df_auth_record_deny(uid, 305, "caps_insufficient", NULL);
			return -EACCES;
		}
	} else {
		df_auth_record_deny(uid, 402, "uid_denied", NULL);
		return 1;
	}
	esc_fn = READ_ONCE(g_auth_ksu_escape_fn);
	if (!esc_fn)
		return -ENOSYS;
	return esc_fn();
}

static int df_auth_cmd_get_status(void __user *arg)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	struct df_cmd_grant_status st;
	unsigned long flags;
	u64 k_now = df_auth_ktime_sec();
	bool grant_live = false;
	u32 caps = DF_CAPS_NONE;

	if (!arg)
		return (uid == 0 || uid == 2000) ? -EINVAL : 1;

	read_lock_irqsave(&g_auth_lock, flags);
	grant_live = (g_auth_grant_valid && k_now < g_auth_grant_exp_ktime);
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (uid != 0 && uid != 2000) {
		if (uid < 10000)
			return 1;
		if (grant_live) {
			if (!df_auth_check_app_caps_ex(uid, &caps, false, NULL, false) &&
			    !df_auth_is_pinned_bootstrap_app(uid))
				return 1;
		} else {
			/* Close prctl presence oracle when !grant_live: allow ONLY pinned Panda bootstrap APK
			 * so Panda can still fetch hw_serial to re-activate after clear-data / expiry. */
			if (!df_auth_is_pinned_bootstrap_app(uid))
				return 1;
		}
	}

	df_auth_init_hw_serial();
	memset(&st, 0, sizeof(st));
	st.api_version = DF_KERNEL_API_VERSION;

	k_now = df_auth_ktime_sec();
	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_grant_valid && k_now < g_auth_grant_exp_ktime) {
		st.grant_valid = 1;
		st.role = g_auth_role;
		st.epoch = g_auth_epoch;
		st.rule_count = g_auth_rule_count;
		st.grant_remain_sec = g_auth_grant_exp_ktime - k_now;
	}
	if (g_auth_ops_until_ktime > k_now) {
		st.ops_active = 1;
		st.ops_remain_sec = g_auth_ops_until_ktime - k_now;
	}
	strscpy(st.hw_serial, g_auth_hw_serial, sizeof(st.hw_serial));
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (copy_to_user(arg, &st, sizeof(st)))
		return -EFAULT;
	return 0;
}

static int df_auth_cmd_get_chacha_key(void __user *arg)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	struct df_cmd_chacha_key out;
	unsigned long flags;
	u64 k_now;
	u32 caps = DF_CAPS_NONE;
	bool valid = false;

	if (!arg)
		return (uid == 0 || uid == 2000) ? -EINVAL : 1;
	if (uid != 0) {
		if (uid == 2000) {
			if (!df_auth_shell_allowed())
				return 1;
		} else if (uid < 10000 || !df_auth_check_app_caps(uid, &caps) ||
			   caps != DF_CAPS_FULL_ROOT) {
			return 1;
		}
	}

	k_now = df_auth_ktime_sec();
	read_lock_irqsave(&g_auth_lock, flags);
	if (g_auth_grant_valid && g_auth_chacha_valid && k_now < g_auth_grant_exp_ktime) {
		memcpy(out.key, g_auth_chacha_key, 32);
		valid = true;
	}
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (!valid)
		return (uid == 0 || uid == 2000) ? -EACCES : 1;
	if (copy_to_user(arg, &out, sizeof(out))) {
		memzero_explicit(&out, sizeof(out));
		return -EFAULT;
	}
	memzero_explicit(&out, sizeof(out));
	return 0;
}

static int df_auth_cmd_get_last_deny(void __user *arg)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	struct df_cmd_last_deny out;
	unsigned long flags;
	u32 caps = DF_CAPS_NONE;

	if (!arg)
		return (uid == 0 || uid == 2000) ? -EINVAL : 1;
	if (uid != 0) {
		if (uid == 2000) {
			if (!df_auth_shell_allowed())
				return 1;
		} else if (uid < 10000 || !df_auth_check_app_caps(uid, &caps)) {
			return 1;
		}
	}

	read_lock_irqsave(&g_auth_lock, flags);
	out = g_auth_last_deny;
	read_unlock_irqrestore(&g_auth_lock, flags);

	if (copy_to_user(arg, &out, sizeof(out)))
		return -EFAULT;
	return 0;
}

#endif /* __KERNEL__ */
#endif /* _DF_KERNEL_AUTH_H */
