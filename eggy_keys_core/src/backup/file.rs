//! 备份文件的解析和生成（照 Dart `backupFileFromMap` / `SeedBackupFile.toMap`，逐字节一样）：
//! - 整份是 RFC 8785 规范 JSON，值是 null 的键照样写；文件名 `eggy-backup-<backupId 前 8 字节>.v1.json`。
//! - 三个上下文值 ctxPw / ctxRc / ctxPl 各自绑进 AES-GCM / HPKE 的附加数据，改文件头任何相关字段都解不开（T9）。
//! - Argon2id 参数下限编在这里：低于 64 MiB、少于 3 次、并行 ≠ 4、盐不是 16 字节一律拒（T5）；`v`、`env` 不认识就拒；
//!   文件不超过 64 KiB。比 Dart 多拒的：顶层和各个对象里有不认识的键、suite 不是字符串。

use crate::error::Result;
use crate::hash::sha256;
use crate::hexs::{hex_bare, hex0x};
use crate::jcs::{self, J};
use crate::seed::KeyEnv;

pub const MAX_FILE: usize = 64 * 1024;
pub const FLOOR_MKIB: u32 = 65_536;
pub const DEFAULT_MKIB: u32 = 131_072;
/// Argon2 参数的上限（审查 11-03 第 8 条）：别人给的、被改过的文件头里写几个 GB，手机上分配失败会直接中止进程（catch_unwind
/// 接不住），所以读文件和算之前都卡住。App 只写 64 / 128 MiB、t = [write_t]（读的一头照旧 3–8 都收）。
pub const CEIL_MKIB: u32 = 262_144;
pub const CEIL_T: u32 = 8;
/// keyhard 块 4（LK-4，创始人 11-30 定、公链 ea99d88 3.3 参数注）：设、换备份密码时写的迭代次数，两档内存各一个；
/// 小米调试机实测哪一档 t = 5 过 1 秒那一档退回 4（实测数在 docs/23 keyhard 节）。别的重写照抄文件里原来的 kdf。
pub const WRITE_T_128: u32 = 5;
pub const WRITE_T_64: u32 = 5;

/// 设、换密码时用的 t：64 MiB 那一档（及以下）用 [WRITE_T_64]，别的用 [WRITE_T_128]。测试库里生成器能钉住（[super::kdf_pin]）。
#[must_use]
pub fn write_t(m_kib: u32) -> u32 {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(t) = super::kdf_pin::pinned() {
        return t;
    }
    if m_kib <= FLOOR_MKIB {
        WRITE_T_64
    } else {
        WRITE_T_128
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: [u8; 16],
}

impl Argon2Params {
    #[must_use]
    pub fn acceptable(&self) -> bool {
        self.m_kib >= FLOOR_MKIB && self.t >= 3 && self.p == 4
    }

    /// 没超上限（[CEIL_MKIB]、[CEIL_T]）。
    #[must_use]
    pub fn bounded(&self) -> bool {
        self.m_kib <= CEIL_MKIB && self.t <= CEIL_T
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OprfHeader {
    pub suite: String,
    pub key_version: String,
    pub server_pub: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedBackupFile {
    pub env: KeyEnv,
    pub backup_id: [u8; 16],
    pub seq: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub kdf: Option<Argon2Params>,
    pub oprf: Option<OprfHeader>,
    pub rc_lock_fingerprint: Option<[u8; 32]>,
    pub pw: Option<([u8; 12], [u8; 48])>,
    pub rc: Option<([u8; 65], [u8; 48])>,
    pub payload: ([u8; 12], Vec<u8>),
}

fn int_str(n: u64) -> String {
    n.to_string()
}

struct Strs {
    backup_id: String,
    seq: String,
    created: String,
    updated: String,
    m: String,
    t: String,
    p: String,
    salt: String,
    server_pub: String,
    fp: String,
    pw_n: String,
    pw_c: String,
    rc_e: String,
    rc_c: String,
    pl_n: String,
    pl_c: String,
}

impl SeedBackupFile {
    /// 正式环境 `eggy-backup-<前 8 字节>.v1.json`，测试环境（文件头 env = test，和打包环境一样）`….test.v1.json`
    /// （公链 11-04 c3e14d3，《首发钱包》附 1「文件名」）。
    #[must_use]
    pub fn file_name(&self) -> String {
        let n = file_name_of(&self.backup_id);
        match self.env {
            KeyEnv::Test => n.replacen(".v1.json", ".test.v1.json", 1),
            KeyEnv::Main => n,
        }
    }

    fn strs(&self) -> Strs {
        let (kd, pw, rc) = (self.kdf.as_ref(), self.pw.as_ref(), self.rc.as_ref());
        Strs {
            backup_id: hex0x(&self.backup_id),
            seq: int_str(self.seq),
            created: int_str(self.created_at),
            updated: int_str(self.updated_at),
            m: kd.map(|k| k.m_kib.to_string()).unwrap_or_default(),
            t: kd.map(|k| k.t.to_string()).unwrap_or_default(),
            p: kd.map(|k| k.p.to_string()).unwrap_or_default(),
            salt: kd.map(|k| hex0x(&k.salt)).unwrap_or_default(),
            server_pub: self
                .oprf
                .as_ref()
                .map(|o| hex0x(&o.server_pub))
                .unwrap_or_default(),
            fp: self
                .rc_lock_fingerprint
                .map(|f| hex0x(&f))
                .unwrap_or_default(),
            pw_n: pw.map(|x| hex0x(&x.0)).unwrap_or_default(),
            pw_c: pw.map(|x| hex0x(&x.1)).unwrap_or_default(),
            rc_e: rc.map(|x| hex0x(&x.0)).unwrap_or_default(),
            rc_c: rc.map(|x| hex0x(&x.1)).unwrap_or_default(),
            pl_n: hex0x(&self.payload.0),
            pl_c: hex0x(&self.payload.1),
        }
    }

    fn head<'a>(&self, s: &'a Strs) -> Vec<(&'a str, J<'a>)> {
        vec![
            ("format", J::Str("eggy-seed")),
            ("v", J::Str("1")),
            ("env", J::Str(self.env.wire())),
            ("backupId", J::Str(&s.backup_id)),
        ]
    }

    fn kdf_j<'a>(&self, s: &'a Strs) -> J<'a> {
        match &self.kdf {
            None => J::Null,
            Some(_) => J::Obj(vec![
                ("alg", J::Str("argon2id")),
                ("ver", J::Str("19")),
                ("mKiB", J::Str(&s.m)),
                ("t", J::Str(&s.t)),
                ("p", J::Str(&s.p)),
                ("salt", J::Str(&s.salt)),
            ]),
        }
    }

    fn oprf_j<'a>(&'a self, s: &'a Strs) -> J<'a> {
        match &self.oprf {
            None => J::Null,
            Some(o) => J::Obj(vec![
                ("suite", J::Str(&o.suite)),
                ("mode", J::Str("1")),
                ("keyVersion", J::Str(&o.key_version)),
                ("serverPub", J::Str(&s.server_pub)),
            ]),
        }
    }

    fn rc_lock_j<'a>(&self, s: &'a Strs) -> J<'a> {
        match self.rc_lock_fingerprint {
            None => J::Null,
            Some(_) => J::Obj(vec![
                ("lockFingerprint", J::Str(&s.fp)),
                ("hpke", J::Str("16-1-2")),
            ]),
        }
    }

    /// ctxPw = SHA-256("EGGY-SEED-PW-V1" ‖ JCS({format, v, env, backupId, kdf, oprf}))。
    pub fn ctx_pw(&self) -> Result<[u8; 32]> {
        let s = self.strs();
        let mut o = self.head(&s);
        o.push(("kdf", self.kdf_j(&s)));
        o.push(("oprf", self.oprf_j(&s)));
        ctx("EGGY-SEED-PW-V1", J::Obj(o))
    }

    /// ctxRc = SHA-256("EGGY-SEED-RC-V1" ‖ JCS({format, v, env, backupId, rcLock}))。
    pub fn ctx_rc(&self) -> Result<[u8; 32]> {
        let s = self.strs();
        let mut o = self.head(&s);
        o.push(("rcLock", self.rc_lock_j(&s)));
        ctx("EGGY-SEED-RC-V1", J::Obj(o))
    }

    /// ctxPl = SHA-256("EGGY-SEED-PL-V1" ‖ JCS({format, v, env, backupId}))。
    pub fn ctx_pl(&self) -> Result<[u8; 32]> {
        ctx_pl_of(self.env, &self.backup_id)
    }

    /// 整份文件（RFC 8785）。
    pub fn encode(&self) -> Result<String> {
        let s = self.strs();
        let mut o = self.head(&s);
        o.push(("seq", J::Str(&s.seq)));
        o.push(("createdAt", J::Str(&s.created)));
        o.push(("updatedAt", J::Str(&s.updated)));
        o.push(("kdf", self.kdf_j(&s)));
        o.push(("oprf", self.oprf_j(&s)));
        o.push(("rcLock", self.rc_lock_j(&s)));
        o.push((
            "pw",
            match self.pw {
                None => J::Null,
                Some(_) => J::Obj(vec![("nonce", J::Str(&s.pw_n)), ("ct", J::Str(&s.pw_c))]),
            },
        ));
        o.push((
            "rc",
            match self.rc {
                None => J::Null,
                Some(_) => J::Obj(vec![("enc", J::Str(&s.rc_e)), ("ct", J::Str(&s.rc_c))]),
            },
        ));
        o.push((
            "payload",
            J::Obj(vec![("nonce", J::Str(&s.pl_n)), ("ct", J::Str(&s.pl_c))]),
        ));
        jcs::to_string(&J::Obj(o))
    }
}

/// 列出来的文件这个包认不认（公链 11-04 c3e14d3《首发钱包》附 1「文件名」，11-06 对抗复查钥匙 ①：不看开关、按打包的环境）：
/// 正式环境只认 `^eggy-backup-[0-9a-f]{16}\.v1\.json$`，测试环境只认 `^eggy-backup-[0-9a-f]{16}\.test\.v1\.json$`。
/// 名字只是第二道：筛完以后照样读文件头 env（[parse] 带着期望的环境核）。和 Dart `SeedBackupFile.listedName`、原生
/// `BackupFiles` 的 ownName 同一条（钥匙第 4 轮块 4）。
#[must_use]
pub fn listed_name(name: &str, env: KeyEnv) -> bool {
    let rest = match env {
        KeyEnv::Test => ".test.v1.json",
        KeyEnv::Main => ".v1.json",
    };
    name.strip_prefix("eggy-backup-")
        .and_then(|r| r.strip_suffix(rest))
        .is_some_and(|h| {
            h.len() == 16
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

#[must_use]
pub fn file_name_of(backup_id: &[u8; 16]) -> String {
    format!(
        "eggy-backup-{}.v1.json",
        hex_bare(backup_id.get(..8).unwrap_or_default())
    )
}

fn ctx(tag: &str, o: J<'_>) -> Result<[u8; 32]> {
    let j = jcs::to_string(&o)?;
    Ok(sha256(&[tag.as_bytes(), j.as_bytes()]))
}

pub fn ctx_pl_of(env: KeyEnv, backup_id: &[u8; 16]) -> Result<[u8; 32]> {
    let id = hex0x(backup_id);
    ctx(
        "EGGY-SEED-PL-V1",
        J::Obj(vec![
            ("format", J::Str("eggy-seed")),
            ("v", J::Str("1")),
            ("env", J::Str(env.wire())),
            ("backupId", J::Str(&id)),
        ]),
    )
}

pub use super::file_parse::{parse, sha_of};
