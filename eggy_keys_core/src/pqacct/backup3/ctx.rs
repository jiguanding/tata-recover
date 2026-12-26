//! 三个上下文值 v3（公链格式包第二部分 v3.1 1.3）：
//!
//! ```text
//! ctxPw = SHA-256("EGGY-SEED-PW-V3" ‖ JCS({backupId, env, format, kdf, oprf, v}))
//! ctxRc = SHA-256("EGGY-SEED-RC-V3" ‖ JCS({backupId, env, format, rcLock, v}))
//! ctxPl = SHA-256("EGGY-SEED-PL-V3" ‖ JCS({backupId, env, format, v}))
//! ```
//!
//! 按解析后的值重新写成 JCS 算（不照文件的字面字节）；`kdf`、`oprf`、`rcLock` 没有时写 null。
//! `oprf` 里的 pkCommit、zSalt、zk 都绑进 ctxPw（改任何一个密码锁都开不了）。

use crate::error::Result;
use crate::hash::sha256;
use crate::jcs::{self, J};

use super::header::{FORMAT, HeaderV3, Strs, V};

pub const PW_TAG: &[u8] = b"EGGY-SEED-PW-V3";
pub const RC_TAG: &[u8] = b"EGGY-SEED-RC-V3";
pub const PL_TAG: &[u8] = b"EGGY-SEED-PL-V3";

/// ctxPw 的 JCS 原文（参考值 1.9 钉了原文）。
pub fn pw_jcs(h: &HeaderV3) -> Result<String> {
    let s = Strs::of(h);
    jcs::to_string(&J::Obj(vec![
        ("backupId", J::Str(&s.backup_id)),
        ("env", J::Str(h.env.wire())),
        ("format", J::Str(FORMAT)),
        ("kdf", h.kdf.as_ref().map_or(J::Null, |_| s.kdf())),
        ("oprf", h.oprf.as_ref().map_or(J::Null, |_| s.oprf())),
        ("v", J::Str(V)),
    ]))
}

/// ctxRc 的 JCS 原文。
pub fn rc_jcs(h: &HeaderV3) -> Result<String> {
    let s = Strs::of(h);
    jcs::to_string(&J::Obj(vec![
        ("backupId", J::Str(&s.backup_id)),
        ("env", J::Str(h.env.wire())),
        ("format", J::Str(FORMAT)),
        ("rcLock", h.rc_lock_fp.map_or(J::Null, |_| s.rc_lock())),
        ("v", J::Str(V)),
    ]))
}

/// ctxPl 的 JCS 原文。
pub fn pl_jcs(h: &HeaderV3) -> Result<String> {
    let s = Strs::of(h);
    jcs::to_string(&J::Obj(vec![
        ("backupId", J::Str(&s.backup_id)),
        ("env", J::Str(h.env.wire())),
        ("format", J::Str(FORMAT)),
        ("v", J::Str(V)),
    ]))
}

/// ctxPw（密码锁的 aad、KEK 的 salt）。
pub fn ctx_pw(h: &HeaderV3) -> Result<[u8; 32]> {
    Ok(sha256(&[PW_TAG, pw_jcs(h)?.as_bytes()]))
}

/// ctxRc（恢复码锁的 aad）。
pub fn ctx_rc(h: &HeaderV3) -> Result<[u8; 32]> {
    Ok(sha256(&[RC_TAG, rc_jcs(h)?.as_bytes()]))
}

/// ctxPl（内容的 aad）。
pub fn ctx_pl(h: &HeaderV3) -> Result<[u8; 32]> {
    Ok(sha256(&[PL_TAG, pl_jcs(h)?.as_bytes()]))
}
