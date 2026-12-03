//! Ed25519 签名（RFC 8032 第 5.1.5、5.1.6 节），写在 curve25519-dalek 5 + sha2 Sha512 上，不加新 crate（和 [crate::config::ed25519] 验签同一套）。
//! 私钥是 32 字节种子（SLIP-0010 派生出来的那个，[crate::seed::slip10]）：
//! 1. h = SHA-512(种子)；s = clamp(h[0..32])（低 3 位清零、最高位清零、次高位置 1）；prefix = h[32..64]；A = [s]B；
//! 2. r = SHA-512(prefix ‖ M) mod L；R = [r]B；k = SHA-512(R ‖ A ‖ M) mod L；S = r + k·s mod L；签名 = R ‖ S。
//!
//! 中间的 h、s、prefix、r 都在 Zeroizing 里。签完马上用 [crate::config::ed25519::verify]（比 RFC 更严的那个）自验一遍，
//! 过不了回 Internal（不把坏签名交出去：故障注入、位翻转也挡在这里）。

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, internal};
use crate::secret::Secret32;

/// 展开的私钥：clamp 过的标量和 prefix（都是秘密）、公钥。
struct Expanded {
    s: Zeroizing<Scalar>,
    prefix: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let mut d = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&d);
    d.as_mut_slice().zeroize();
    out
}

fn expand(seed: &Secret32) -> Expanded {
    let h = sha512(&[seed.expose()]);
    let mut lo = Zeroizing::new([0u8; 32]);
    lo.copy_from_slice(h.get(..32).unwrap_or(&[0u8; 32]));
    if let Some(b) = lo.first_mut() {
        *b &= 248;
    }
    if let Some(b) = lo.last_mut() {
        *b = (*b & 127) | 64;
    }
    let s = Zeroizing::new(Scalar::from_bytes_mod_order(*lo));
    let mut prefix = Zeroizing::new([0u8; 32]);
    prefix.copy_from_slice(h.get(32..).unwrap_or(&[0u8; 32]));
    let public = EdwardsPoint::mul_base(&s).compress().0;
    Expanded { s, prefix, public }
}

fn wide(h: &[u8; 64]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(h)
}

/// 种子 → 公钥（32 字节，就是 Solana 地址的原文）。
#[must_use]
pub fn public_key(seed: &Secret32) -> [u8; 32] {
    expand(seed).public
}

/// 签一段消息（Solana 签的是整段消息字节）。回 (签名, 公钥)；自验不过回 Internal。
pub fn sign(seed: &Secret32, msg: &[u8]) -> Result<([u8; 64], [u8; 32])> {
    let x = expand(seed);
    let r = Zeroizing::new(wide(&sha512(&[x.prefix.as_slice(), msg])));
    let rb = EdwardsPoint::mul_base(&r).compress().0;
    let k = wide(&sha512(&[&rb, &x.public, msg]));
    let big_s = *r + k * *x.s;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rb);
    sig[32..].copy_from_slice(big_s.as_bytes());
    if !crate::config::ed25519::verify(&x.public, msg, &sig) {
        return Err(internal("ed25519 self-verify"));
    }
    Ok((sig, x.public))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::unhex_bare;

    /// RFC 8032 第 7.1 节 TEST 1、2、3（SECRET KEY / PUBLIC KEY / MESSAGE / SIGNATURE 逐字照抄；
    /// https://www.rfc-editor.org/rfc/rfc8032#section-7.1）。
    const RFC: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    #[test]
    fn rfc8032_test_1_to_3() {
        for (i, (sk, pk, msg, sig)) in RFC.iter().enumerate() {
            let seed = Secret32::from_slice(&unhex_bare(sk).unwrap()).unwrap();
            let msg = unhex_bare(msg).unwrap();
            assert_eq!(
                public_key(&seed).to_vec(),
                unhex_bare(pk).unwrap(),
                "第 {} 条公钥",
                i + 1
            );
            let (s, a) = sign(&seed, &msg).unwrap();
            assert_eq!(a.to_vec(), unhex_bare(pk).unwrap());
            assert_eq!(s.to_vec(), unhex_bare(sig).unwrap(), "第 {} 条签名", i + 1);
        }
    }

    /// 和只在测试里的 [crate::config::ed25519::test_sign] 对拍（不同写法的同一个算法）：随机种子、随机长度消息 200 组。
    #[test]
    fn same_as_test_sign() {
        let mut g = crate::rng::hooks::Det::new([0x25; 32]);
        for n in 0..200usize {
            let mut sk = [0u8; 32];
            g.fill(&mut sk);
            let mut msg = vec![0u8; n * 7 % 300];
            g.fill(&mut msg);
            let (a, s) = crate::config::ed25519::test_sign(&sk, &msg);
            let (s2, a2) = sign(&Secret32::from_array(sk), &msg).unwrap();
            assert_eq!((a, s), (a2, s2));
            assert!(crate::config::ed25519::verify(&a2, &msg, &s2));
        }
    }

    /// 签名只管这段消息：改一个字节、换一把钥匙都验不过（Solana 交易签名范围 = 整段消息字节）。
    #[test]
    fn signature_scope_is_the_whole_message() {
        let seed = Secret32::from_array([7u8; 32]);
        let msg = b"\x01\x00\x01\x03solana message bytes".to_vec();
        let (sig, a) = sign(&seed, &msg).unwrap();
        for i in 0..msg.len() {
            let mut m = msg.clone();
            m[i] ^= 0x80;
            assert!(
                !crate::config::ed25519::verify(&a, &m, &sig),
                "改第 {i} 字节"
            );
        }
        let other = public_key(&Secret32::from_array([8u8; 32]));
        assert!(!crate::config::ed25519::verify(&other, &msg, &sig));
    }
}
