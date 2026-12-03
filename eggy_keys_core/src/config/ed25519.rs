//! Ed25519 验签（RFC 8032 第 5.1.7 节），自己写在 curve25519-dalek 5 + sha2 Sha512 上，不加新 crate（docs/23 第 28.3 节）。
//! 比 RFC 更严的几处（都写在测试里）：
//! - S 必须规范（S < L，`Scalar::from_canonical_bytes`）；
//! - A、R 必须是规范编码（解开再压回去逐字节一样，拒 y ≥ p 和「x = 0 却带符号位」）、不能是小阶点；
//! - 不乘余因子：算 R' = [S]B − [k]A，压缩以后和 R 逐字节比（RFC 8032 允许的两种之一里更严的那种）。
//!
//! 只验签，没有签名（签全局配置的私钥在服务器的密钥管理服务里；测试用的签名在 [test_sign]，只在测试里）。

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

fn point(b: &[u8; 32]) -> Option<EdwardsPoint> {
    let c = CompressedEdwardsY(*b);
    let p = c.decompress()?;
    if p.compress().0 != *b || p.is_small_order() {
        return None;
    }
    Some(p)
}

fn k_of(r: &[u8], a: &[u8], msg: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r);
    h.update(a);
    h.update(msg);
    let d = h.finalize();
    let mut w = [0u8; 64];
    w.copy_from_slice(&d);
    Scalar::from_bytes_mod_order_wide(&w)
}

/// 验一份签名：公钥 32 字节、签名 64 字节；哪一条不对都回 false。
#[must_use]
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(a_bytes), Some(r_bytes), Some(s_bytes)) = (
        <[u8; 32]>::try_from(public),
        sig.get(..32).and_then(|b| <[u8; 32]>::try_from(b).ok()),
        sig.get(32..).and_then(|b| <[u8; 32]>::try_from(b).ok()),
    ) else {
        return false;
    };
    if sig.len() != 64 {
        return false;
    }
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
        return false;
    };
    let (Some(a), Some(_r)) = (point(&a_bytes), point(&r_bytes)) else {
        return false;
    };
    let k = k_of(&r_bytes, &a_bytes, msg);
    // R' = [S]B + [−k]A
    let r2 = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-k), &a, &s);
    r2.compress().0 == r_bytes
}

/// 只给测试：RFC 8032 第 5.1.6 节签名（拼 JWS 夹具、反例用）。手机库里没有。
#[cfg(any(test, feature = "test-hooks"))]
#[must_use]
pub fn test_sign(seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    let h = Sha512::digest(seed);
    let mut lo = [0u8; 32];
    lo.copy_from_slice(h.get(..32).unwrap_or(&[0u8; 32]));
    lo[0] &= 248;
    lo[31] &= 127;
    lo[31] |= 64;
    let a_s = Scalar::from_bytes_mod_order(lo);
    let a = EdwardsPoint::mul_base(&a_s).compress().0;
    let mut hr = Sha512::new();
    hr.update(h.get(32..).unwrap_or(&[]));
    hr.update(msg);
    let mut w = [0u8; 64];
    w.copy_from_slice(&hr.finalize());
    let r = Scalar::from_bytes_mod_order_wide(&w);
    let rb = EdwardsPoint::mul_base(&r).compress().0;
    let k = k_of(&rb, &a, msg);
    let s = r + k * a_s;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rb);
    sig[32..].copy_from_slice(s.as_bytes());
    (a, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::unhex_bare;

    /// RFC 8032 第 7.1 节 TEST 1、2、3、SHA(abc)（TEST 1024 的消息 1,023 字节，没抄）（secret / public / message / signature 逐字照抄）。
    const RFC: [(&str, &str, &str, &str); 4] = [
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
        (
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];

    #[test]
    fn rfc8032_section_7_1() {
        for (i, (sk, pk, msg, sig)) in RFC.iter().enumerate() {
            let (sk, pk, msg, sig) = (
                unhex_bare(sk).unwrap(),
                unhex_bare(pk).unwrap(),
                unhex_bare(msg).unwrap(),
                unhex_bare(sig).unwrap(),
            );
            assert!(verify(&pk, &msg, &sig), "第 {i} 条");
            let (a, s) = test_sign(&sk.clone().try_into().unwrap(), &msg);
            assert_eq!(a.as_slice(), pk.as_slice(), "第 {i} 条公钥");
            assert_eq!(s.as_slice(), sig.as_slice(), "第 {i} 条签名");
            // 改一位就不过。
            let mut bad = sig.clone();
            bad[i % 64] ^= 1;
            assert!(!verify(&pk, &msg, &bad));
            let mut m2 = msg.clone();
            m2.push(0);
            assert!(!verify(&pk, &m2, &sig));
        }
    }

    #[test]
    fn non_canonical_s_and_small_order_refused() {
        let (_, pk, msg, sig) = RFC[1];
        let (pk, msg, mut sig) = (
            unhex_bare(pk).unwrap(),
            unhex_bare(msg).unwrap(),
            unhex_bare(sig).unwrap(),
        );
        // S + L：数学上同一个签名，非规范，拒。
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            sig[32 + i] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        assert!(!verify(&pk, &msg, &sig));
        // 小阶公钥（单位元 y = 1）和小阶 R 都拒。
        let mut ident = [0u8; 32];
        ident[0] = 1;
        let fake = [ident.as_slice(), &[0u8; 32]].concat();
        assert!(!verify(&ident, b"", &fake));
        // 长度不对。
        assert!(!verify(&pk[..31], &msg, &sig));
        assert!(!verify(&pk, &msg, &sig[..63]));
    }

    #[test]
    fn non_canonical_point_encoding_refused() {
        // y = p（= 0 的非规范写法）：解得开也拒（压回去不一样）。
        let mut y = [0xffu8; 32];
        y[0] = 0xed;
        y[31] = 0x7f;
        assert!(point(&y).is_none());
    }
}
