//! SLIP-0010 ed25519 派生（https://github.com/satoshilabs/slips/blob/master/slip-0010.md）：Solana `m/44'/501'/i'/0'`（《首发钱包》2.6 一，Phantom 同一条）。
//! - 主钥匙：I = HMAC-SHA512(key = "ed25519 seed", 种子)，IL 是私钥（ed25519 种子）、IR 是链码；
//! - 子钥匙：I = HMAC-SHA512(链码, 0x00 ‖ k ‖ ser32(i))，**只收硬化段**（ed25519 没有普通派生，SLIP-0010 规定不硬化就是错）；
//! - 公钥 = RFC 8032 从种子算的那个（[crate::sol::ed25519::public_key]），SLIP-0010 写法前面多一个 0x00。
//!
//! 中间的 I、k、链码都在 Zeroizing（[Secret32] / [Secret64]）里。路径只从 [KeyEnv::sol_path] 来（测试里另外喂官方向量的路径）。

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

use super::{HARD, KeyEnv, bip39};
use crate::error::{Result, bad_input, internal};
use crate::secret::{Secret16, Secret32, Secret64, SecretArr};

type HmacSha512 = Hmac<Sha512>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<Secret64> {
    let mut m = <HmacSha512 as hmac::KeyInit>::new_from_slice(key).map_err(|_| internal("hmac"))?;
    for p in parts {
        m.update(p);
    }
    let mut out = m.finalize().into_bytes();
    let s = SecretArr::<64>::from_slice(&out);
    out.zeroize();
    s
}

fn split(i: &Secret64) -> Result<(Secret32, Secret32)> {
    let (l, r) = i.expose().split_at(32);
    Ok((Secret32::from_slice(l)?, Secret32::from_slice(r)?))
}

/// 任意长度的种子（官方向量 16 / 64 字节；BIP-39 的 64 字节）→ 路径上的 (私钥种子, 链码)。有不硬化的段回 BadInput。
pub(crate) fn derive(seed: &[u8], path: &[u32]) -> Result<(Secret32, Secret32)> {
    if path.iter().any(|i| i & HARD == 0) {
        return Err(bad_input("slip10 needs hardened"));
    }
    let (mut k, mut c) = split(&hmac(b"ed25519 seed", &[seed])?)?;
    for i in path {
        let (k2, c2) = split(&hmac(c.expose(), &[&[0u8], k.expose(), &i.to_be_bytes()])?)?;
        k = k2;
        c = c2;
    }
    Ok((k, c))
}

/// 熵 → Solana 第 i 个 (32 字节 ed25519 种子, 32 字节公钥)。公钥的 base58 就是地址。
pub fn sol_keypair(entropy: &Secret16, env: KeyEnv, i: u32) -> Result<(Secret32, [u8; 32])> {
    sol_keypair_from_seed(&bip39::seed(entropy)?, env, i)
}

/// BIP-39 种子 → Solana 第 i 个（一次读好多个下标时先算一次种子）。
pub(crate) fn sol_keypair_from_seed(
    seed: &Secret64,
    env: KeyEnv,
    i: u32,
) -> Result<(Secret32, [u8; 32])> {
    let (k, _chain) = derive(seed.expose(), &env.sol_path(i)?)?;
    let public = crate::sol::ed25519::public_key(&k);
    Ok((k, public))
}

/// 熵 → Solana 第 i 个地址（base58）。
pub fn sol_address(entropy: &Secret16, env: KeyEnv, i: u32) -> Result<String> {
    Ok(crate::sol::b58::encode(&sol_keypair(entropy, env, i)?.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::{hex_bare, unhex_bare};

    /// SLIP-0010「Test vector 1 for ed25519」「Test vector 2 for ed25519」逐字照抄（tests/data/slip10_ed25519.json；
    /// 出处 satoshilabs/slips slip-0010.md，2026-11-20 取，另用 Node crypto 独立算过一遍）：每一级的链码、私钥、公钥（前面带 00）。
    #[test]
    fn official_ed25519_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/data/slip10_ed25519.json")).unwrap();
        let mut n = 0;
        for tv in v["vectors"].as_array().unwrap() {
            let seed = unhex_bare(tv["seed"].as_str().unwrap()).unwrap();
            for ch in tv["chains"].as_array().unwrap() {
                let path: Vec<u32> = ch["path"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| u32::try_from(x.as_u64().unwrap()).unwrap() | HARD)
                    .collect();
                let (k, c) = derive(&seed, &path).unwrap();
                assert_eq!(
                    hex_bare(c.expose()),
                    ch["chainCode"].as_str().unwrap(),
                    "{path:?}"
                );
                assert_eq!(
                    hex_bare(k.expose()),
                    ch["private"].as_str().unwrap(),
                    "{path:?}"
                );
                let pubk = crate::sol::ed25519::public_key(&k);
                assert_eq!(
                    format!("00{}", hex_bare(&pubk)),
                    ch["public"].as_str().unwrap()
                );
                n += 1;
            }
        }
        assert_eq!(n, 12);
    }

    #[test]
    fn not_hardened_refused() {
        assert!(derive(&[0u8; 16], &[HARD, 0]).is_err());
        assert!(derive(&[0u8; 16], &[1]).is_err());
    }

    /// abandon×11 about（全 0 熵）的 m/44'/501'/0'/0'：Phantom 的第一个账户；frontend/tool/dline_derive_check.mjs 照 SLIP-0010 用 Node crypto 独立算。
    #[test]
    fn abandon_about_phantom_first() {
        let e = Secret16::zero();
        assert_eq!(
            sol_address(&e, KeyEnv::Main, 0).unwrap(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        // 测试路径（币种 1）和正式的不一样。
        assert_ne!(
            sol_address(&e, KeyEnv::Test, 0).unwrap(),
            sol_address(&e, KeyEnv::Main, 0).unwrap()
        );
    }
}
