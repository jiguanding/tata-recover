//! clacct：抗量子钥匙推导的 HKDF 底座（公链格式包第一部分 v4 1.2；第三部分 v2.1 4.1 的恢复码推导用同一个 info）。
//! - PRK = HMAC-SHA-512(key = salt, msg = IKM)（HKDF-Extract）：账户种子用 `EGGY-PQ-SEED-V1`（IKM = 64 字节种子），恢复码用
//!   `EGGY-PQ-RC-V1`（IKM = 16 字节恢复码熵）；PRK 64 字节，放在 [Prk] 里（drop 清零，补上 clmldsa 第 11 节「PRK 不清零」那条残留）。
//! - info = `EGGY-PQ-KDF-V1` 14 ‖ keyType 2 ‖ alg 2 ‖ use 1 ‖ chainId 4 ‖ index 4 ‖ gen 2 = 29 字节，整数一律大端。
//! - OKM = HMAC-SHA-512(PRK, info ‖ 0x01) 的前 32 字节（HKDF-Expand，L = 32 只要一块）。
//!
//! 只在 cfg(test)、test-hooks、cfg(eggy_mldsa) 里编（pqacct/mod.rs 用 #[path] 挂成 `crate::pqacct::pq_info`；seed/mod.rs 在开源恢复工具的清单里，不动）。
//! 第三十二批合并：clstmt2 也有一份同名文件（只有 info 和常量），合并取本份；`crate::pq::pq_info` 改成 re-export 这一个（pq/mod.rs，不再 #[path] 编两次），
//! clstmt2 的参考值测试 `reference_infos` 并在下面。
//! 这里的串只在开关开着的库里有（tool/release_check_acct.py 核默认档手机库里没有 `EGGY-PQ-` 开头的串）。

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::{Result, bad_input, internal};
use crate::secret::{Secret16, Secret32, Secret64};

/// info 开头的标签（14 字节）。
pub const KDF_LABEL: &[u8; 14] = b"EGGY-PQ-KDF-V1";
/// 同 [KDF_LABEL]（clstmt2 自己那份 pq_info.rs 叫这个名字；合并批留本线这份时它照样编得过，审查发现 1）。
pub const KDF_TAG: &[u8; 14] = KDF_LABEL;
/// 账户种子那一把 PRK 的 salt（15 字节，区分大小写）。
pub const SALT_SEED: &[u8] = b"EGGY-PQ-SEED-V1";
/// 恢复码那一把 PRK 的 salt（13 字节，第三部分 4.1）。
pub const SALT_RC: &[u8] = b"EGGY-PQ-RC-V1";
/// info 长度。
pub const INFO_LEN: usize = 29;

/// keyType：账户钥匙 / 恢复码签名钥匙的组合类型 ML-DSA-65 + Ed25519（第一部分 3.2）。
pub const KT_MLDSA65_ED25519: u16 = 0x0101;
/// keyType：不是签名钥匙（use 0x03 的 KEM 种子，第三部分 4.1）。
pub const KT_NONE: u16 = 0x0000;
/// alg：ML-DSA-65 那一半。
pub const ALG_MLDSA65: u16 = 0x0011;
/// alg：Ed25519 那一半。
pub const ALG_ED25519: u16 = 0x0003;
/// alg：后备秘密 r（use 0x02）。
pub const ALG_FALLBACK: u16 = 0x0000;
/// alg：use 0x03 时填 HPKE KEM 注册号，X-Wing = 0x647a（和签名算法号不是同一个号段）。
pub const ALG_HPKE_XWING: u16 = 0x647a;
/// use：签名钥匙的一半。
pub const USE_SIGN: u8 = 0x01;
/// use：后备秘密。
pub const USE_FALLBACK: u8 = 0x02;
/// use：KEM 解封钥匙的种子（只在恢复码推导里）。
pub const USE_KEM_SEED: u8 = 0x03;
/// chainId：主网。
pub const CHAIN_MAIN: u32 = 9988;
/// chainId：测试网。
pub const CHAIN_TEST: u32 = 9989;
/// 账户序号上限（0–99，0 是身份账户；第一部分 1.4）。
pub const INDEX_MAX: u32 = 99;

/// 29 字节 info（不核取值范围；要核用 [check_chain_index]）。
#[must_use]
pub fn info(
    key_type: u16,
    alg: u16,
    use_: u8,
    chain_id: u32,
    index: u32,
    key_gen: u16,
) -> [u8; INFO_LEN] {
    let mut out = [0u8; INFO_LEN];
    let parts: [&[u8]; 7] = [
        KDF_LABEL,
        &key_type.to_be_bytes(),
        &alg.to_be_bytes(),
        &[use_],
        &chain_id.to_be_bytes(),
        &index.to_be_bytes(),
        &key_gen.to_be_bytes(),
    ];
    let mut at = 0usize;
    for p in parts {
        if let Some(dst) = out.get_mut(at..at + p.len()) {
            dst.copy_from_slice(p);
        }
        at += p.len();
    }
    out
}

/// chainId 只收 9988 / 9989（stage `chain-id`）；index 只收 0–99（stage `index-range`，推导前就拒）。
pub fn check_chain_index(chain_id: u32, index: u32) -> Result<()> {
    if chain_id != CHAIN_MAIN && chain_id != CHAIN_TEST {
        return Err(bad_input("chain-id"));
    }
    if index > INDEX_MAX {
        return Err(bad_input("index-range"));
    }
    Ok(())
}

/// HKDF-Extract 的输出（64 字节，drop 清零，Debug 打码）。
pub struct Prk(Secret64);

impl core::fmt::Debug for Prk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Prk([redacted])")
    }
}

impl Prk {
    /// 只给测试和向量核 PRK 那一格。
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn expose(&self) -> &[u8; 64] {
        self.0.expose()
    }
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Result<Secret64> {
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(key).map_err(|_| internal("hmac"))?;
    for p in parts {
        m.update(p);
    }
    let mut out = m.finalize().into_bytes();
    let s = Secret64::from_slice(&out);
    out.zeroize();
    s
}

/// 账户种子（BIP-39 的 64 字节种子，或只导私钥用户的随机 64 字节）→ PRK。额外密码永远为空：这里没有这个参数。
pub fn prk_seed(seed: &Secret64) -> Result<Prk> {
    Ok(Prk(hmac512(SALT_SEED, &[seed.expose()])?))
}

/// 恢复码熵（16 字节）→ rcPRK（第三部分 4.1）。
pub fn prk_rc(entropy: &Secret16) -> Result<Prk> {
    Ok(Prk(hmac512(SALT_RC, &[entropy.expose()])?))
}

/// OKM(info, 32) = HMAC-SHA-512(PRK, info ‖ 0x01) 的前 32 字节。
pub fn okm32(prk: &Prk, info: &[u8; INFO_LEN]) -> Result<Secret32> {
    expand32(prk, info)
}

fn expand32(prk: &Prk, info: &[u8]) -> Result<Secret32> {
    let t1 = hmac512(prk.0.expose(), &[info, &[0x01]])?;
    let head = t1.expose().get(..32).ok_or(internal("okm"))?;
    Secret32::from_slice(head)
}

/// 任意 salt / IKM / info 的 HKDF-SHA-512 前 32 字节（= Extract + [okm32]，字节一样）。只给 `mldsa::xi_hkdf` 这个合并过渡的旧名字用（审查发现 1）。
pub(crate) fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Secret32> {
    expand32(&Prk(hmac512(salt, &[ikm])?), info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::{hex_bare, hex0x};

    /// 第一部分 1.2 的参考值：ξ 的 info 逐字节、salt 长度、index / chainId 守门。
    #[test]
    fn info_bytes_and_guards() {
        let i = info(KT_MLDSA65_ED25519, ALG_MLDSA65, USE_SIGN, CHAIN_MAIN, 0, 0);
        assert_eq!(
            hex_bare(&i),
            "454747592d50512d4b44462d5631010100110100002704000000000000"
        );
        let x = info(KT_NONE, ALG_HPKE_XWING, USE_KEM_SEED, CHAIN_TEST, 0, 0);
        assert_eq!(
            hex_bare(&x),
            "454747592d50512d4b44462d56310000647a0300002705000000000000"
        );
        assert_eq!(
            (SALT_SEED.len(), SALT_RC.len(), KDF_LABEL.len()),
            (15, 13, 14)
        );
        assert!(check_chain_index(CHAIN_TEST, INDEX_MAX).is_ok());
        assert_eq!(
            check_chain_index(CHAIN_MAIN, 100).unwrap_err().reason,
            "index-range"
        );
        assert_eq!(check_chain_index(1, 0).unwrap_err().reason, "chain-id");
        assert_eq!(
            format!("{:?}", prk_rc(&Secret16::zero()).unwrap()),
            "Prk([redacted])"
        );
        // 合并过渡的 hkdf32（mldsa::xi_hkdf）和 prk_rc + okm32 逐字节一样。
        let e = Secret16::from_slice(&[0x5a; 16]).unwrap();
        assert_eq!(
            hkdf32(SALT_RC, e.expose(), &x).unwrap().expose(),
            okm32(&prk_rc(&e).unwrap(), &x).unwrap().expose()
        );
    }

    /// clstmt2 st2-4 的参考值（第三十二批合并并过来）：第一部分 1.2（ξ 的 info，主网 index 0 gen 0）、第三部分 4.9（ξ_rc 两网、xwSeed）。
    #[test]
    fn reference_infos() {
        let xi = "0x454747592d50512d4b44462d5631010100110100002704000000000000";
        assert_eq!(hex0x(&info(0x0101, 0x0011, USE_SIGN, 9988, 0, 0)), xi);
        assert_eq!(
            hex0x(&info(0x0101, 0x0011, USE_SIGN, 9989, 0, 0)),
            xi.replace("00002704", "00002705")
        );
        assert_eq!(
            hex0x(&info(0x0000, 0x647a, USE_KEM_SEED, 9988, 0, 0)),
            "0x454747592d50512d4b44462d56310000647a0300002704000000000000"
        );
        let i = info(0xa1b2, 0xc3d4, USE_FALLBACK, 0x0102_0304, 99, 0x0506);
        assert_eq!(
            hex0x(&i[14..]),
            "0xa1b2c3d402010203040000006305 06".replace(' ', "")
        );
        assert_eq!(KDF_TAG, KDF_LABEL);
    }
}
