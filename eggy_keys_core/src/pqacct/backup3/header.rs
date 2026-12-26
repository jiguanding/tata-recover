//! 备份文件头 v3（公链格式包第二部分 v3.1 1.2；恢复码锁两行照第三部分 v2.1 4.3、4.5）：顶层正好 13 个键，
//! `format`、`v`、`env`、`backupId`、`seq`、`createdAt`、`updatedAt`、`kdf`、`oprf`、`rcLock`、`pw`、`rc`、`payload`。
//! 读在 [super::header_parse]；这里是类型和写（RFC 8785 JCS，键序由 JCS 排，值是 null 的照写）。
//!
//! 写的一头和读的一头同一套规矩：写以前 [HeaderV3::check] 核同有同无、长度、界，写不出读不进的文件。

use crate::error::{Result, shape, weak};
use crate::hexs::{hex_bare, hex0x};
use crate::jcs::{self, J};
use crate::seed::KeyEnv;

use super::super::xwing;

/// 文件头 `format`。
pub const FORMAT: &str = "eggy-seed";
/// 文件头 `v`。
pub const V: &str = "3";
/// `oprf.suite`、`oprf.mode` 只收这一种（VOPRF）。
pub const OPRF_SUITE: &str = "ristretto255-SHA512";
pub const OPRF_MODE: &str = "1";
/// `kdf.alg`、`kdf.ver`、`kdf.p`。
pub const KDF_ALG: &str = "argon2id";
pub const KDF_VER: &str = "19";
pub const KDF_P: u32 = 4;
/// 读的一头的 Argon2id 界（出界 stage `params`）。
pub const MKIB_MIN: u32 = 65_536;
pub const MKIB_MAX: u32 = 262_144;
pub const T_MIN: u32 = 3;
pub const T_MAX: u32 = 8;
/// 整份文件上限：v3 的 rc.enc 1,120 字节、内容里两把恢复码公钥 3,200 字节、EGGY 条目 100 条，十六进制以后比 v1 的 64 KiB 大，放到 512 KiB。
pub const MAX_FILE: usize = 512 * 1024;

/// `kdf` 块。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfV3 {
    pub m_kib: u32,
    pub t: u32,
    pub salt: [u8; 16],
}

/// `oprf` 块（suite、mode 固定）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OprfV3 {
    /// 1–65535（第二部分 2.2 里写 2 字节大端）。
    pub key_version: u16,
    pub pk_commit: [u8; 32],
    pub z_salt: [u8; 32],
    /// 16 位小写十六进制 = 8 字节。
    pub zk: [u8; 8],
}

/// 文件头 v3。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderV3 {
    pub env: KeyEnv,
    pub backup_id: [u8; 16],
    pub seq: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub kdf: Option<KdfV3>,
    pub oprf: Option<OprfV3>,
    /// `rcLock.lockFingerprint`（`hpke` 只有 "25722-1-2" 一种，不另存）。
    pub rc_lock_fp: Option<[u8; 32]>,
    /// `pw` = (nonce 12, ct 48)。
    pub pw: Option<([u8; 12], [u8; 48])>,
    /// `rc` = (enc 1,120, ct 48)。
    pub rc: Option<(Vec<u8>, [u8; 48])>,
    /// `payload` = (nonce 12, ct ≥ 16)。
    pub payload: ([u8; 12], Vec<u8>),
}

impl KdfV3 {
    /// 读的一头的界（stage `params`）：65,536 ≤ mKiB ≤ 262,144、3 ≤ t ≤ 8（p 固定 4，读的时候另核）。
    pub fn bounded(&self) -> Result<()> {
        if (MKIB_MIN..=MKIB_MAX).contains(&self.m_kib) && (T_MIN..=T_MAX).contains(&self.t) {
            Ok(())
        } else {
            Err(weak("params"))
        }
    }
}

impl HeaderV3 {
    /// 读写一个口径，先后照第二部分 1.7 第 1 步：字段写法（`shape`）→ kdf 界（`params`）→ 同有同无（`shape`）。
    pub fn check(&self) -> Result<()> {
        if self.seq == 0
            || self.oprf.as_ref().is_some_and(|x| x.key_version == 0)
            || self
                .rc
                .as_ref()
                .is_some_and(|(e, _)| e.len() != xwing::ENC_LEN)
            || self.payload.1.len() < 16
        {
            return Err(shape("shape"));
        }
        self.kdf.as_ref().map_or(Ok(()), KdfV3::bounded)?;
        self.presence()
    }

    /// 同有同无：`kdf`、`oprf`、`pw` 三样同有同无；`rcLock`、`rc` 同有同无；`pw`、`rc` 至少一个（stage `shape`）。
    pub fn presence(&self) -> Result<()> {
        let (k, o, p) = (self.kdf.is_some(), self.oprf.is_some(), self.pw.is_some());
        if k != o || k != p {
            return Err(shape("shape"));
        }
        if self.rc_lock_fp.is_some() != self.rc.is_some() || (!p && self.rc.is_none()) {
            return Err(shape("shape"));
        }
        Ok(())
    }

    /// 文件名：正式 `eggy-backup-<backupId 前 8 字节>.v1.json`，测试 `….test.v1.json`（第二部分 1.1，名字里的 v1 不跟 `v` 走）。
    #[must_use]
    pub fn file_name(&self) -> String {
        let head = hex_bare(self.backup_id.get(..8).unwrap_or_default());
        match self.env {
            KeyEnv::Main => format!("eggy-backup-{head}.v1.json"),
            KeyEnv::Test => format!("eggy-backup-{head}.test.v1.json"),
        }
    }

    /// 写（JCS）。写以前先 [Self::check]。
    pub fn encode(&self) -> Result<String> {
        self.check()?;
        let s = Strs::of(self);
        let kdf = self.kdf.as_ref().map_or(J::Null, |_| s.kdf());
        let oprf = self.oprf.as_ref().map_or(J::Null, |_| s.oprf());
        let rc_lock = self.rc_lock_fp.map_or(J::Null, |_| s.rc_lock());
        let pw = self.pw.map_or(J::Null, |_| {
            J::Obj(vec![("ct", J::Str(&s.pw_ct)), ("nonce", J::Str(&s.pw_n))])
        });
        let rc = self.rc.as_ref().map_or(J::Null, |_| {
            J::Obj(vec![("ct", J::Str(&s.rc_ct)), ("enc", J::Str(&s.rc_enc))])
        });
        jcs::to_string(&J::Obj(vec![
            ("format", J::Str(FORMAT)),
            ("v", J::Str(V)),
            ("env", J::Str(self.env.wire())),
            ("backupId", J::Str(&s.backup_id)),
            ("seq", J::Str(&s.seq)),
            ("createdAt", J::Str(&s.created)),
            ("updatedAt", J::Str(&s.updated)),
            ("kdf", kdf),
            ("oprf", oprf),
            ("rcLock", rc_lock),
            ("pw", pw),
            ("rc", rc),
            (
                "payload",
                J::Obj(vec![("ct", J::Str(&s.pl_ct)), ("nonce", J::Str(&s.pl_n))]),
            ),
        ]))
    }
}

/// 写和上下文值共用的字符串（JCS 只借）。
pub(super) struct Strs {
    pub(super) backup_id: String,
    seq: String,
    created: String,
    updated: String,
    m: String,
    t: String,
    salt: String,
    kv: String,
    pk_commit: String,
    z_salt: String,
    zk: String,
    fp: String,
    pw_n: String,
    pw_ct: String,
    rc_enc: String,
    rc_ct: String,
    pl_n: String,
    pl_ct: String,
}

impl Strs {
    pub(super) fn of(h: &HeaderV3) -> Self {
        let (k, o) = (h.kdf.as_ref(), h.oprf.as_ref());
        Self {
            backup_id: hex0x(&h.backup_id),
            seq: h.seq.to_string(),
            created: h.created_at.to_string(),
            updated: h.updated_at.to_string(),
            m: k.map(|x| x.m_kib.to_string()).unwrap_or_default(),
            t: k.map(|x| x.t.to_string()).unwrap_or_default(),
            salt: k.map(|x| hex0x(&x.salt)).unwrap_or_default(),
            kv: o.map(|x| x.key_version.to_string()).unwrap_or_default(),
            pk_commit: o.map(|x| hex0x(&x.pk_commit)).unwrap_or_default(),
            z_salt: o.map(|x| hex0x(&x.z_salt)).unwrap_or_default(),
            zk: o.map(|x| hex_bare(&x.zk)).unwrap_or_default(),
            fp: h.rc_lock_fp.map(|x| hex0x(&x)).unwrap_or_default(),
            pw_n: h.pw.map(|x| hex0x(&x.0)).unwrap_or_default(),
            pw_ct: h.pw.map(|x| hex0x(&x.1)).unwrap_or_default(),
            rc_enc: h.rc.as_ref().map(|x| hex0x(&x.0)).unwrap_or_default(),
            rc_ct: h.rc.as_ref().map(|x| hex0x(&x.1)).unwrap_or_default(),
            pl_n: hex0x(&h.payload.0),
            pl_ct: hex0x(&h.payload.1),
        }
    }

    /// `kdf` 块（有 kdf 时才调）。
    pub(super) fn kdf(&self) -> J<'_> {
        J::Obj(vec![
            ("alg", J::Str(KDF_ALG)),
            ("mKiB", J::Str(&self.m)),
            ("p", J::Str("4")),
            ("salt", J::Str(&self.salt)),
            ("t", J::Str(&self.t)),
            ("ver", J::Str(KDF_VER)),
        ])
    }

    /// `oprf` 块（有 oprf 时才调）。
    pub(super) fn oprf(&self) -> J<'_> {
        J::Obj(vec![
            ("keyVersion", J::Str(&self.kv)),
            ("mode", J::Str(OPRF_MODE)),
            ("pkCommit", J::Str(&self.pk_commit)),
            ("suite", J::Str(OPRF_SUITE)),
            ("zSalt", J::Str(&self.z_salt)),
            ("zk", J::Str(&self.zk)),
        ])
    }

    /// `rcLock` 块（有恢复码锁时才调）。
    pub(super) fn rc_lock(&self) -> J<'_> {
        J::Obj(vec![
            ("hpke", J::Str(xwing::SUITE)),
            ("lockFingerprint", J::Str(&self.fp)),
        ])
    }
}
