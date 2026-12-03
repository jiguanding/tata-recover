//! P-256（p256 0.14.0）：恢复码签名钥匙签名、验签、公钥。RFC 6979 确定性；**p256 默认不规范 s**，这里显式
//! `normalize_s` 成低 s（和后端、@noble/curves `lowS: true` 一样）。只签核心自己算出来的 32 字节（`pub(crate)`）。

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

use crate::error::{Result, bad_input, internal};
use crate::hash::sha256;
use crate::secret::Secret32;

fn signing_key(sk: &Secret32) -> Result<SigningKey> {
    SigningKey::from_bytes(sk.expose().into()).map_err(|_| internal("p256 key"))
}

/// 签 32 字节（已经是 SHA-256(前缀 ‖ 摘要)）：r‖s 64 字节，低 s。
pub(crate) fn sign_prehash(sk: &Secret32, h: &[u8; 32]) -> Result<[u8; 64]> {
    let key = signing_key(sk)?;
    let sig: Signature = key.sign_prehash(h).map_err(|_| internal("p256 sign"))?;
    let sig = sig.normalize_s();
    sig.to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| internal("p256 sig"))
}

/// 前缀 + 摘要再签（STMT-V1 / REQ-V1……）。只签 [crate::prefix::ALL] 里的（D 线块 2：`EGGY-ADDR-CLAIM-V1` 这类不是 R / B 前缀的一律拒）。
pub(crate) fn sign_prefixed(sk: &Secret32, prefix: &str, digest: &[u8; 32]) -> Result<[u8; 64]> {
    if !crate::prefix::signable(prefix) {
        return Err(crate::error::not_allowed("p256 prefix"));
    }
    sign_prehash(sk, &sha256(&[prefix.as_bytes(), digest]))
}

/// 未压缩公钥 65 字节。
pub(crate) fn public_key(sk: &Secret32) -> Result<[u8; 65]> {
    let key = signing_key(sk)?;
    key.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .map_err(|_| internal("p256 pub"))
}

/// 验签（低 s 才收）。不碰秘密。
#[must_use]
pub fn verify_prehash(pubkey: &[u8], h: &[u8; 32], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pubkey) else {
        return false;
    };
    let Ok(s) = Signature::from_slice(sig) else {
        return false;
    };
    if s.normalize_s() != s {
        return false;
    }
    vk.verify_prehash(h, &s).is_ok()
}

/// 公钥在不在曲线上（未压缩 65 字节）。
pub fn check_pub(pubkey: &[u8]) -> Result<[u8; 65]> {
    let arr: [u8; 65] = pubkey
        .try_into()
        .map_err(|_| bad_input("p256 pub length"))?;
    if arr.first() != Some(&4) || VerifyingKey::from_sec1_bytes(&arr).is_err() {
        return Err(bad_input("p256 pub"));
    }
    Ok(arr)
}

/// keyId = SHA-256(未压缩公钥)。
#[must_use]
pub fn key_id(pubkey: &[u8; 65]) -> [u8; 32] {
    sha256(&[pubkey])
}

#[cfg(any(test, feature = "test-hooks"))]
pub fn test_sign(sk: &[u8; 32], h: &[u8; 32]) -> Result<[u8; 64]> {
    sign_prehash(&Secret32::from_slice(sk)?, h)
}
