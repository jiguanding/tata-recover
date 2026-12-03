//! 恢复码 → 两把 P-256 钥匙（《首发钱包》附 2、附 3；《衔接方案》附录 A 签名类型 5）：
//!   rcPRK = HKDF-Extract(salt = "EGGY-RC-V1", IKM = 16 字节熵)
//!   恢复锁钥匙     = RFC 9180 7.1.3 DeriveKeyPair(HKDF-Expand(rcPRK, "EGGY-RC-DEC-V1", 32))（DHKEM(P-256)，hpke 0.15）
//!   恢复码签名钥匙 = 同样办法，"EGGY-RC-SIGN-V1"
//!   lockFingerprint = SHA-256(恢复锁公钥 65 字节)；签名钥匙的 keyId = SHA-256(codePubKey)

use hkdf::Hkdf;
use hpke::kem::{DhP256HkdfSha256, Kem as KemTrait};
use hpke::{Deserializable, Serializable};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::{Result, internal};
use crate::hash::sha256;
use crate::p256k;
use crate::secret::{Secret16, Secret32};

pub type HpkeSk = <DhP256HkdfSha256 as KemTrait>::PrivateKey;
pub type HpkePk = <DhP256HkdfSha256 as KemTrait>::PublicKey;

/// 一把 P-256：私钥（秘密）和未压缩公钥。
pub struct P256Pair {
    pub sk: Secret32,
    pub pub_key: [u8; 65],
}

impl core::fmt::Debug for P256Pair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("P256Pair([redacted])")
    }
}

/// RFC 9180 7.1.3 DeriveKeyPair（hpke 0.15 的实现），私钥拷进 [Secret32]。
pub fn derive_keypair(ikm: &[u8]) -> Result<P256Pair> {
    let (sk, pk) = DhP256HkdfSha256::derive_keypair(ikm);
    let mut skb = sk.to_bytes();
    let s = Secret32::from_slice(&skb);
    skb.zeroize();
    let pub_key: [u8; 65] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| internal("hpke pub"))?;
    Ok(P256Pair { sk: s?, pub_key })
}

/// 恢复码的两把钥匙。
pub struct RecoveryKeys {
    pub lock: P256Pair,
    pub sign: P256Pair,
}

impl RecoveryKeys {
    pub fn of(entropy: &Secret16) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(Some(b"EGGY-RC-V1"), entropy.expose());
        let mut dec = Secret32::zero();
        let mut sig = Secret32::zero();
        hk.expand(b"EGGY-RC-DEC-V1", dec.expose_mut())
            .map_err(|_| internal("hkdf"))?;
        hk.expand(b"EGGY-RC-SIGN-V1", sig.expose_mut())
            .map_err(|_| internal("hkdf"))?;
        let lock = derive_keypair(dec.expose())?;
        let sign = derive_keypair(sig.expose())?;
        // 派生出来的签名钥匙再核一遍（hpke 的标量 ↔ p256 的签名钥匙一致）。
        if p256k::public_key(&sign.sk)? != sign.pub_key
            || p256k::public_key(&lock.sk)? != lock.pub_key
        {
            return Err(internal("rc derive"));
        }
        Ok(Self { lock, sign })
    }

    #[must_use]
    pub fn lock_fingerprint(&self) -> [u8; 32] {
        sha256(&[&self.lock.pub_key])
    }

    #[must_use]
    pub fn sign_key_id(&self) -> [u8; 32] {
        sha256(&[&self.sign.pub_key])
    }

    /// hpke 的收件人私钥（开恢复码锁）。
    pub fn lock_hpke_sk(&self) -> Result<HpkeSk> {
        HpkeSk::from_bytes(self.lock.sk.expose()).map_err(|_| internal("hpke sk"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::{hex_bare, unhex_bare};

    /// CFRG HPKE 官方向量（test/fixtures/hpke_p256.json）：ikmR → skRm / pkRm，ikmE → skEm / pkEm。
    #[test]
    fn cfrg_derive_keypair() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../../test/fixtures/hpke_p256.json")).unwrap();
        for x in v["vectors"].as_array().unwrap() {
            for (ikm, sk, pk) in [("ikmR", "skRm", "pkRm"), ("ikmE", "skEm", "pkEm")] {
                let p = derive_keypair(&unhex_bare(x[ikm].as_str().unwrap()).unwrap()).unwrap();
                assert_eq!(hex_bare(p.sk.expose()), x[sk].as_str().unwrap());
                assert_eq!(hex_bare(&p.pub_key), x[pk].as_str().unwrap());
            }
        }
    }

    /// evm-first / key-rules 向量里的恢复码签名公钥：key-rules 用的是 P-256 私钥 2（不是从恢复码派生的），这里只核
    /// 派生稳定、两把不同、keyId / 指纹是公钥哈希。
    #[test]
    fn shape() {
        let k = RecoveryKeys::of(&Secret16::from_array([9; 16])).unwrap();
        assert_ne!(k.lock.pub_key, k.sign.pub_key);
        assert_eq!(k.lock_fingerprint(), sha256(&[&k.lock.pub_key]));
        assert_eq!(k.sign_key_id(), sha256(&[&k.sign.pub_key]));
        let again = RecoveryKeys::of(&Secret16::from_array([9; 16])).unwrap();
        assert_eq!(again.sign.pub_key, k.sign.pub_key);
    }
}
