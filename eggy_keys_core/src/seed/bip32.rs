//! BIP-32 CKDpriv（只有私钥这一半）：主钥匙 HMAC-SHA512("Bitcoin seed", 种子)，每一级
//! `I = HMAC-SHA512(链码, 0x00 ‖ k ‖ i)`（加固）或 `HMAC-SHA512(链码, 压缩公钥 ‖ i)`（普通），子钥匙 = IL + k (mod n)。
//! 标量运算用 k256 0.14；IL ≥ n 或子钥匙 = 0 回 Internal（概率约 2^-127，BIP-32 说这个 i 不合法、调用方跳下一个，这里直接不建）。

use hmac::{Hmac, Mac};
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{NonZeroScalar, ProjectivePoint, Scalar};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::{Result, internal};
use crate::secret::{Secret32, Secret64, SecretArr};

type HmacSha512 = Hmac<Sha512>;

/// (私钥, 链码)。
struct Node {
    key: Secret32,
    chain: Secret32,
}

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

fn scalar(b: &Secret32) -> Option<Scalar> {
    Option::from(Scalar::from_repr((*b.expose()).into()))
}

fn master(seed: &Secret64) -> Result<Node> {
    let i = hmac(b"Bitcoin seed", &[seed.expose()])?;
    let (key, chain) = split(&i)?;
    // audit1b BIP-3：主钥匙 IL = 0 或 ≥ n 照 BIP-32 视为不合法、报错（概率约 2^-127）；这里不自动重试，
    // 建账户那一步直接回错（ops/create.rs），用户再点一次时才换新熵（规范「换新熵重来」）。
    match scalar(&key) {
        Some(k) if !bool::from(k.is_zero()) => Ok(Node { key, chain }),
        _ => Err(internal("bip32 master")),
    }
}

/// 压缩公钥（33 字节）。
pub(crate) fn compressed_pub(key: &Secret32) -> Result<[u8; 33]> {
    let k = scalar(key).ok_or(internal("bip32 key"))?;
    let nz = Option::<NonZeroScalar>::from(NonZeroScalar::new(k)).ok_or(internal("bip32 zero"))?;
    let p = (ProjectivePoint::GENERATOR * *nz)
        .to_affine()
        .to_sec1_point(true);
    p.as_bytes().try_into().map_err(|_| internal("bip32 pub"))
}

fn child(n: &Node, index: u32) -> Result<Node> {
    let ser = index.to_be_bytes();
    let i = if index & 0x8000_0000 != 0 {
        hmac(n.chain.expose(), &[&[0u8], n.key.expose(), &ser])?
    } else {
        let pubk = compressed_pub(&n.key)?;
        hmac(n.chain.expose(), &[&pubk, &ser])?
    };
    let (il, chain) = split(&i)?;
    // audit1b BIP-3：IL ≥ n 或子钥匙 = 0 照 BIP-32 视为这个 i 不合法、报错，不自己跳到 i + 1（概率约 2^-127）。
    // 和 @scure/bip32 一样；和 ethers 6.17 不一样（它直接 mod n、不查 IL ≥ n），这个概率下没有实际差别。
    // 碰上的下标永远派生不出（地址下标由调用方定，不悄悄换成别的下标，免得和别的钱包对不上）。
    let il_s = scalar(&il).ok_or(internal("bip32 il >= n"))?;
    let k = scalar(&n.key).ok_or(internal("bip32 key"))?;
    let mut c = il_s + k;
    if bool::from(c.is_zero()) {
        return Err(internal("bip32 child zero"));
    }
    let mut bytes: [u8; 32] = c.to_repr().into();
    let key = Secret32::from_array(bytes);
    bytes.zeroize();
    c.zeroize();
    Ok(Node { key, chain })
}

/// 种子 → 路径上的私钥。路径只从 [super::KeyEnv::path] 来（crate 里的测试另外喂官方向量的路径）。
pub(crate) fn derive(seed: &Secret64, path: &[u32]) -> Result<Secret32> {
    Ok(derive_node(seed, path)?.key)
}

fn derive_node(seed: &Secret64, path: &[u32]) -> Result<Node> {
    let mut n = master(seed)?;
    for i in path {
        n = child(&n, *i)?;
    }
    Ok(n)
}

#[cfg(test)]
pub(crate) fn derive_with_chain(seed: &[u8], path: &[u32]) -> Result<([u8; 32], [u8; 32])> {
    // 官方向量的种子不是 64 字节：这里直接从任意长度的种子起。
    let i = hmac(b"Bitcoin seed", &[seed])?;
    let (key, chain) = split(&i)?;
    let mut n = Node { key, chain };
    for idx in path {
        n = child(&n, *idx)?;
    }
    Ok((*n.key.expose(), *n.chain.expose()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::{hex_bare, unhex_bare};
    use bip32::{Prefix, XPrv};
    use core::str::FromStr;

    const H: u32 = 0x8000_0000;

    /// BIP-32 官方向量 1–4（bitcoin/bips bip-0032.mediawiki，tests/data/bip32_official.json）：
    /// 每一级的 ext prv 用 bip32 0.5.3（只在测试里）解出私钥和链码，和我们派生的逐字节比。
    /// 向量 5 是「不合法的扩展钥匙」解析测试，我们不解析 xprv（只从种子派生），不适用。
    #[test]
    fn official_vectors_1_to_4() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/data/bip32_official.json")).unwrap();
        let mut n = 0;
        for tv in v.as_array().unwrap() {
            let seed = unhex_bare(tv["seed"].as_str().unwrap()).unwrap();
            for ch in tv["chains"].as_array().unwrap() {
                let path: Vec<u32> = ch["path"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| u32::try_from(x.as_u64().unwrap()).unwrap())
                    .collect();
                let x = XPrv::from_str(ch["xprv"].as_str().unwrap()).unwrap();
                let (k, c) = derive_with_chain(&seed, &path).unwrap();
                assert_eq!(hex_bare(&k), hex_bare(&x.to_bytes()), "{path:?}");
                assert_eq!(hex_bare(&c), hex_bare(&x.attrs().chain_code), "{path:?}");
                assert_eq!(
                    x.to_string(Prefix::XPRV).as_str(),
                    ch["xprv"].as_str().unwrap()
                );
                n += 1;
            }
        }
        assert_eq!(n, 6 + 6 + 2 + 3);
    }

    /// test/fixtures/keys/bip32_node.json（Node 现算的）：BIP-32 向量 1 和 6 组钱包（两条路径的私钥）。
    #[test]
    fn node_fixture() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../test/fixtures/keys/bip32_node.json"
        ))
        .unwrap();
        for w in v["wallets"].as_array().unwrap() {
            let e = crate::secret::Secret16::from_slice(
                &unhex_bare(w["entropy"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!(
                super::super::bip39::mnemonic(&e).unwrap().expose(),
                w["mnemonic"].as_str().unwrap()
            );
            let seed = super::super::bip39::seed(&e).unwrap();
            assert_eq!(hex_bare(seed.expose()), w["seed"].as_str().unwrap());
            for (env, kk, ak) in [
                (super::super::KeyEnv::Main, "key60", "address60"),
                (super::super::KeyEnv::Test, "key1", "address1"),
            ] {
                let k = derive(&seed, &env.path()).unwrap();
                assert_eq!(hex_bare(k.expose()), w[kk].as_str().unwrap());
                assert_eq!(
                    crate::account::address::of_secret(&k).unwrap(),
                    w[ak].as_str().unwrap()
                );
            }
        }
        for row in v["bip32tv1"].as_array().unwrap() {
            let path_s = row[0].as_str().unwrap();
            let path: Vec<u32> = path_s
                .split('/')
                .skip(1)
                .map(|p| {
                    p.strip_suffix('\'').map_or_else(
                        || p.parse::<u32>().unwrap(),
                        |q| q.parse::<u32>().unwrap() | H,
                    )
                })
                .collect();
            let (k, _) = derive_with_chain(
                &unhex_bare("000102030405060708090a0b0c0d0e0f").unwrap(),
                &path,
            )
            .unwrap();
            assert_eq!(
                hex_bare(&k),
                row[1].as_str().unwrap().trim_start_matches("0x"),
                "{path_s}"
            );
        }
    }

    /// 差分：固定种子的伪随机种子、路径（1,000 组，确定性：SHA-256 计数器），和 bip32 0.6.0 一样。
    #[test]
    fn differential_against_bip32_crate() {
        let mut g = crate::rng::hooks::Det::new([0x32; 32]);
        for _ in 0..1000 {
            let mut seed = [0u8; 64];
            g.fill(&mut seed);
            let mut n = [0u8; 1];
            g.fill(&mut n);
            let path: Vec<u32> = (0..n[0] % 6)
                .map(|_| {
                    let mut b = [0u8; 4];
                    g.fill(&mut b);
                    u32::from_le_bytes(b)
                })
                .collect();
            let (k, _) = derive_with_chain(&seed, &path).unwrap();
            let mut x = XPrv::new(&seed).unwrap();
            for i in &path {
                x = x.derive_child(bip32::ChildNumber(*i)).unwrap();
            }
            assert_eq!(hex_bare(&k), hex_bare(&x.to_bytes()), "{path:?}");
        }
    }
}
