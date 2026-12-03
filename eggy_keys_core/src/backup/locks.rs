//! 两把锁和内容（附 1、附 2；Dart `SeedBackupFile.kekPw / sealPayload / openWithKek / openWithRecovery`）：
//! - 密码锁：KEK_pw = HKDF-SHA256(salt = ctxPw, IKM = Argon2 输出 ‖ OPRF 输出, info = "EGGY-SEED-KEK-V1", 32)，
//!   AES-256-GCM(KEK_pw, nonce, DK, aad = ctxPw) → 48 字节。
//! - 恢复码锁：HPKE 16-1-2 base（hpke 0.15：DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM），
//!   info = "EGGY-SEED-RC-V1"，aad = ctxRc → enc 65、ct 48。
//! - 内容：AES-256-GCM(DK, nonce, JCS(内容), aad = ctxPl)。
//! - 本机核对值：HKDF-SHA256(salt = "EGGY-PW-VERIFY-V1", IKM = Argon2 输出, 32)，AES-GCM(DK, nonce, ·, aad = 同一串) 封起来。

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Tag};
use hkdf::Hkdf;
use hpke::aead::{AeadTag, AesGcm256};
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use sha2::Sha256;

use crate::error::{Result, bad_input, internal, locked};
use crate::recovery::keys::{HpkePk, HpkeSk};
use crate::rng::CoreRng;
use crate::secret::{Secret32, SecretBytes};

pub const RC_INFO: &[u8] = b"EGGY-SEED-RC-V1";
pub const KEK_INFO: &[u8] = b"EGGY-SEED-KEK-V1";
pub const VERIFY_TAG: &[u8] = b"EGGY-PW-VERIFY-V1";

fn cipher(key: &Secret32) -> Aes256Gcm {
    Aes256Gcm::new(key.expose().into())
}

fn nonce_of(n: &[u8; 12]) -> aes_gcm::aead::Nonce<Aes256Gcm> {
    (*n).into()
}

fn tag_of(t: &[u8]) -> Result<Tag> {
    Tag::try_from(t).map_err(|_| locked("aes tag"))
}

/// AES-256-GCM 封 32 字节秘密 → 48 字节（密文 ‖ 标签）。
pub fn seal32(key: &Secret32, nonce: &[u8; 12], pt: &Secret32, aad: &[u8]) -> Result<[u8; 48]> {
    let mut buf = Secret32::from_slice(pt.expose())?;
    let tag = cipher(key)
        .encrypt_inout_detached(
            &nonce_of(nonce),
            aad,
            buf.expose_mut().as_mut_slice().into(),
        )
        .map_err(|_| internal("aes seal"))?;
    let mut out = [0u8; 48];
    let (a, b) = out.split_at_mut(32);
    a.copy_from_slice(buf.expose());
    b.copy_from_slice(&tag);
    Ok(out)
}

/// 开 48 字节 → 32 字节秘密（对不上回 Locked）。
pub fn open32(key: &Secret32, nonce: &[u8; 12], ct: &[u8; 48], aad: &[u8]) -> Result<Secret32> {
    let (c, t) = ct.split_at(32);
    let mut buf = Secret32::from_slice(c)?;
    cipher(key)
        .decrypt_inout_detached(
            &nonce_of(nonce),
            aad,
            buf.expose_mut().as_mut_slice().into(),
            &tag_of(t)?,
        )
        .map_err(|_| locked("aes open"))?;
    Ok(buf)
}

/// 封变长明文（内容）。
pub fn seal_bytes(
    key: &Secret32,
    nonce: &[u8; 12],
    pt: &SecretBytes,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = SecretBytes::from_slice(pt.expose());
    let tag = cipher(key)
        .encrypt_inout_detached(&nonce_of(nonce), aad, buf.vec_mut().as_mut_slice().into())
        .map_err(|_| internal("aes seal"))?;
    let mut out = Vec::with_capacity(buf.len() + 16);
    out.extend_from_slice(buf.expose());
    out.extend_from_slice(&tag);
    Ok(out)
}

/// 开变长密文 → 秘密缓冲（对不上回 Locked）。
pub fn open_bytes(key: &Secret32, nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<SecretBytes> {
    let n = ct.len().checked_sub(16).ok_or(locked("aes short"))?;
    let (c, t) = ct.split_at(n);
    let mut buf = SecretBytes::from_slice(c);
    let tag = tag_of(t)?;
    cipher(key)
        .decrypt_inout_detached(
            &nonce_of(nonce),
            aad,
            buf.vec_mut().as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| locked("aes open"))?;
    Ok(buf)
}

/// KEK_pw。
pub fn kek_pw(ctx_pw: &[u8; 32], argon2: &Secret32, oprf_out: &SecretBytes) -> Result<Secret32> {
    let mut ikm = SecretBytes::with_capacity(32 + oprf_out.len());
    ikm.push_slice(argon2.expose())?;
    ikm.push_slice(oprf_out.expose())?;
    let hk = Hkdf::<Sha256>::new(Some(ctx_pw), ikm.expose());
    let mut out = Secret32::zero();
    hk.expand(KEK_INFO, out.expose_mut())
        .map_err(|_| internal("hkdf"))?;
    Ok(out)
}

/// 本机核对值。
pub fn pw_verifier(argon2: &Secret32) -> Result<Secret32> {
    let hk = Hkdf::<Sha256>::new(Some(VERIFY_TAG), argon2.expose());
    let mut out = Secret32::zero();
    hk.expand(&[], out.expose_mut())
        .map_err(|_| internal("hkdf"))?;
    Ok(out)
}

/// 恢复码锁：HPKE Seal(恢复锁公钥, DK)。
pub fn seal_rc(
    lock_pub: &[u8; 65],
    dk: &Secret32,
    ctx_rc: &[u8; 32],
    rng: &mut CoreRng,
) -> Result<([u8; 65], [u8; 48])> {
    let pk = HpkePk::from_bytes(lock_pub).map_err(|_| bad_input("rc lock pub"))?;
    let mut buf = Secret32::from_slice(dk.expose())?;
    let (enc, tag) =
        hpke::single_shot_seal_inout_detached_with_rng::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(
            &OpModeS::Base,
            &pk,
            RC_INFO,
            buf.expose_mut().as_mut_slice().into(),
            ctx_rc,
            &mut rng.infallible(),
        )
        .map_err(|_| internal("hpke seal"))?;
    let enc_b: [u8; 65] = enc
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| internal("hpke enc"))?;
    let mut ct = [0u8; 48];
    let (a, b) = ct.split_at_mut(32);
    a.copy_from_slice(buf.expose());
    b.copy_from_slice(&tag.to_bytes());
    Ok((enc_b, ct))
}

/// 恢复码锁：HPKE Open → DK（对不上回 Locked）。
pub fn open_rc(sk: &HpkeSk, enc: &[u8; 65], ct: &[u8; 48], ctx_rc: &[u8; 32]) -> Result<Secret32> {
    let encapped = <DhP256HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(enc)
        .map_err(|_| locked("hpke enc"))?;
    let (c, t) = ct.split_at(32);
    let tag = AeadTag::<AesGcm256>::from_bytes(t).map_err(|_| locked("hpke tag"))?;
    let mut buf = Secret32::from_slice(c)?;
    hpke::single_shot_open_inout_detached::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(
        &OpModeR::Base,
        sk,
        &encapped,
        RC_INFO,
        buf.expose_mut().as_mut_slice().into(),
        ctx_rc,
        &tag,
    )
    .map_err(|_| locked("hpke open"))?;
    Ok(buf)
}
