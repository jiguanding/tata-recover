//! 恢复码锁 v3（公链格式包第三部分 v2.1 4.3、4.6 第 1–4 步；第二部分 v3.1 1.4、1.7 读第 2 步「恢复码」）：
//!
//! **开**（[open]）：
//! 1. 读码：按字节读，去空格和 `-`、转大写、O → 0、I / L → 1；第一个不认的字节马上 `code-char`，再不够 28 位 `code-short`，
//!    再超过 28 位或 12 位校验不对 `code-typo`（复用 [crate::recovery::code::decode]）；
//! 2. chainId 照文件头 `env`，照 4.1 推 xwSeed 和 X-Wing 公钥（[RcPqKeys]）；
//! 3. lockFingerprint("25722-1-2", 公钥) = 文件头 `rcLock.lockFingerprint`，不等 → `rc-code-mismatch`（另一串校验也对的码、别的环境的锁），
//!    不往下解；
//! 4. X-Wing 标准 Decapsulate（隐式拒绝）→ HPKE KeySchedule（info `EGGY-SEED-RCLOCK-V3`）→ AES-256-GCM 开 `rc.ct`（aad ctxRc）→ DK；
//!    enc / ct 被改、aad 不对一律 `tag`。
//!
//! **封**（[seal]，改写时照抄恢复码锁）：封给内容里的 `rcLock.pub`（新设备只信内容）；封以前核 ① 长度 1,216、② ML-KEM 封装钥匙的
//! 模检查（FIPS 203 7.2，自己写，不靠库）、③ lockFingerprint = 文件头的；不过就不封、不写（`rc-pub`）。

use crate::error::{Result, bad_input, locked, not_allowed};
use crate::recovery::code::{self, Check};
use crate::rng::CoreRng;
use crate::secret::{Secret16, Secret32};

use super::super::{Chain, RcPqKeys, xwing};
use super::ctx;
use super::header::HeaderV3;

/// 恢复码开锁的结果：DK 和这串码推出的两把钥匙（LK-2 (b) 接着用）。
pub struct RcOpened {
    pub dk: Secret32,
    pub keys: RcPqKeys,
}

impl core::fmt::Debug for RcOpened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RcOpened { [redacted] }")
    }
}

/// 读码 → 熵（stage `code-char` → `code-short` → `code-typo`）。
pub fn read_code(input: &[u8]) -> Result<Secret16> {
    code::decode(input).map_err(|c| match c {
        Check::BadChar => bad_input("code-char"),
        Check::Short => bad_input("code-short"),
        Check::Typo | Check::Ok => bad_input("code-typo"),
    })
}

/// 用恢复码开文件头 v3 的恢复码锁（4.6 第 1–4 步）。文件没有恢复码锁回 NotAllowed（`no-rc-lock`）。
pub fn open(h: &HeaderV3, input: &[u8]) -> Result<RcOpened> {
    let (Some(fp), Some((enc, ct))) = (h.rc_lock_fp, h.rc.as_ref()) else {
        return Err(not_allowed("no-rc-lock"));
    };
    let entropy = read_code(input)?;
    let keys = RcPqKeys::derive(&entropy, Chain::from_key_env(h.env))?;
    if keys.lock_fp()? != fp {
        return Err(locked("rc-code-mismatch"));
    }
    let dk = xwing::open(keys.xw_seed(), enc, ct, &ctx::ctx_rc(h)?)?;
    Ok(RcOpened { dk, keys })
}

/// 封以前核要封给的公钥（① 长度、② 模检查、③ 指纹 = 文件头）。不过回 BadInput（`rc-pub`）。
pub fn reseal_check(pub_: &[u8], header_fp: &[u8; 32]) -> Result<()> {
    xwing::ek_check(pub_)?;
    if xwing::suite_fingerprint(pub_)? != *header_fp {
        return Err(bad_input("rc-pub"));
    }
    Ok(())
}

/// 改写时照抄恢复码锁：核过公钥再封 DK（新 eseed），回 (enc 1,120, ct 48)。[ctx_rc] 是新文件头的 ctxRc。
pub fn seal(
    pub_: &[u8],
    header_fp: &[u8; 32],
    ctx_rc: &[u8; 32],
    dk: &Secret32,
    r: &mut CoreRng,
) -> Result<(Vec<u8>, [u8; xwing::CT_LEN])> {
    reseal_check(pub_, header_fp)?;
    xwing::seal(pub_, ctx_rc, dk, r)
}

/// 固定 eseed 的 [seal]：只给测试和向量（`rc-lock-1` rc-reseal）。
#[cfg(any(test, feature = "test-hooks"))]
pub fn seal_fixed(
    pub_: &[u8],
    header_fp: &[u8; 32],
    ctx_rc: &[u8; 32],
    dk: &Secret32,
    eseed: &[u8; 64],
) -> Result<(Vec<u8>, [u8; xwing::CT_LEN])> {
    reseal_check(pub_, header_fp)?;
    xwing::seal_fixed(pub_, ctx_rc, dk, eseed)
}
