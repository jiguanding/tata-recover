//! secp256k1（k256 0.14.0）：RFC 6979 确定性、低 s、可恢复签名，输出 65 字节 r‖s‖v（v = 27 / 28），链上 `ecrecover` 能验。
//! 只收「核心自己算出来的 32 字节」：这个函数是 `pub(crate)`，C 接口里没有「签任意 32 字节」。

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

use crate::error::{Result, bad_input, internal};
use crate::secret::Secret32;

fn signing_key(key: &Secret32) -> Result<SigningKey> {
    SigningKey::from_bytes(key.expose().into()).map_err(|_| internal("secp key"))
}

/// 签 32 字节摘要（核心内部算出来的）。
pub(crate) fn sign_digest(key: &Secret32, digest: &[u8; 32]) -> Result<[u8; 65]> {
    let sk = signing_key(key)?;
    let (sig, rid) = sk.sign_prehash_recoverable(digest);
    // k256 已经把 s 规范到低半区（`NORMALIZE_S`，并相应翻转 recid）；再核一次。
    if sig.normalize_s() != sig {
        return Err(internal("secp high s"));
    }
    let mut out = [0u8; 65];
    let (rs, v) = out.split_at_mut(64);
    rs.copy_from_slice(&sig.to_bytes());
    let v0 = 27 + rid.to_byte();
    v.fill(v0);
    Ok(out)
}

/// 未压缩公钥 65 字节（04 ‖ x ‖ y）。
pub(crate) fn public_key(key: &Secret32) -> Result<[u8; 65]> {
    let sk = signing_key(key)?;
    let p = sk.verifying_key().to_sec1_point(false);
    p.as_bytes().try_into().map_err(|_| internal("secp pub"))
}

/// ecrecover：65 字节签名 → 未压缩公钥。只给测试和自检。
pub fn recover(digest: &[u8; 32], sig65: &[u8]) -> Result<[u8; 65]> {
    let (rs, v) = sig65.split_at_checked(64).ok_or(bad_input("sig length"))?;
    let v = match v {
        [27] => 0u8,
        [28] => 1u8,
        _ => return Err(bad_input("sig v")),
    };
    let sig = Signature::from_slice(rs).map_err(|_| bad_input("sig"))?;
    let rid = RecoveryId::from_byte(v).ok_or(bad_input("sig v"))?;
    let vk =
        VerifyingKey::recover_from_prehash(digest, &sig, rid).map_err(|_| bad_input("recover"))?;
    vk.to_sec1_point(false)
        .as_bytes()
        .try_into()
        .map_err(|_| internal("secp pub"))
}

#[cfg(any(test, feature = "test-hooks"))]
pub fn test_sign(key: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 65]> {
    sign_digest(&Secret32::from_slice(key)?, digest)
}
