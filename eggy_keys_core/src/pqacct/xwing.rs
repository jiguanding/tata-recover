//! 恢复码锁的 X-Wing HPKE 套件（公链格式包第三部分 v2.1 4.3、4.4）：RFC 9180 base 模式；KEM 0x647a X-Wing（ML-KEM-768 + X25519）、
//! KDF 0x0001 HKDF-SHA256、AEAD 0x0002 AES-256-GCM；文件头写 `"25722-1-2"`。走已锁的 `hpke =0.15.0`（开 mlkem + x25519 两个特性）。
//! - 私钥就是 xwSeed（32 字节，[super::rc_keys] 推），**只许 `PrivateKey::from_bytes(xwSeed)`**，绝不调 HPKE 的 derive_keypair /
//!   gen_keypair（各家 DeriveKeyPair 做法不同，两种都钉成拒例，单测核「不同」）；
//! - 封：info `EGGY-SEED-RCLOCK-V3`、aad = ctxRc（32）、明文 DK（32）→ enc 1,120 + ct 48。封以前核公钥（[ek_check]：长度 1,216、
//!   FIPS 203 7.2 模检查自己写，不靠库的行为）；eseed（64 字节）从 [CoreRng] 取，再经只吐一次的固定随机数交给 hpke（和向量那条路同一条）；
//! - 开：标准 Decapsulate（隐式拒绝），坏 enc 最后落在 GCM 不过（Locked，stage `tag`）；
//! - lockFingerprint = SHA-256("EGGY-PQ-RCLOCK-FP-V1" 20 ‖ kemId 2 ‖ kdfId 2 ‖ aeadId 2 ‖ len(pub) 2 ‖ pub)，X-Wing 时输入 1,244 字节。

use hpke::aead::{AeadTag, AesGcm256};
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::rand_core::{TryCryptoRng, TryRng, UnwrapErr};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

use crate::error::{Result, bad_input, internal, locked, shape};
use crate::hash::sha256;
use crate::rng::{CoreRng, RngFail};
use crate::secret::{Secret32, Secret64};

type Pk = <XWing as hpke::Kem>::PublicKey;
type Sk = <XWing as hpke::Kem>::PrivateKey;
type Enc = <XWing as hpke::Kem>::EncappedKey;

/// 文件头 `rcLock.hpke` 的写法（0x647a = 25722）。
pub const SUITE: &str = "25722-1-2";
pub const KEM_ID: u16 = 0x647a;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0002;
/// X-Wing 公钥 = ML-KEM-768 封装钥匙 1,184 ‖ X25519 公钥 32。
pub const PUB_LEN: usize = 1216;
/// enc = ML-KEM 密文 1,088 ‖ X25519 临时公钥 32。
pub const ENC_LEN: usize = 1120;
/// rc.ct = AES-256-GCM(DK 32) ‖ tag 16。
pub const CT_LEN: usize = 48;
/// HPKE info（第二部分预留，不和 ctxRc 的前缀 `EGGY-SEED-RC-V3` 共用）。
pub const INFO: &[u8] = b"EGGY-SEED-RCLOCK-V3";
/// lockFingerprint 的标签（20 字节）。
pub const FP_LABEL: &[u8] = b"EGGY-PQ-RCLOCK-FP-V1";
/// ML-KEM-768 封装钥匙里 ByteEncode₁₂(t̂) 那一段（k = 3 × 384）；后面 32 字节是 ρ。
const EK_POLY: usize = 1152;
/// ML-KEM 的模 q。
const Q: u16 = 3329;

/// xwSeed → X-Wing 公钥（1,216）：(d ‖ z ‖ skX) = SHAKE256(xwSeed, 96) 由 x-wing 那一层做。
pub fn public_key(xw_seed: &Secret32) -> Result<Vec<u8>> {
    let sk = Sk::from_bytes(xw_seed.expose()).map_err(|_| internal("xwing sk"))?;
    Ok(XWing::sk_to_pk(&sk).to_bytes().to_vec())
}

/// lockFingerprint（带标签、套件、长度）。公钥超过 65,535 字节回 BadInput。
pub fn lock_fingerprint(kem: u16, kdf: u16, aead: u16, pub_: &[u8]) -> Result<[u8; 32]> {
    let n = u16::try_from(pub_.len()).map_err(|_| bad_input("rc-pub"))?;
    Ok(sha256(&[
        FP_LABEL,
        &kem.to_be_bytes(),
        &kdf.to_be_bytes(),
        &aead.to_be_bytes(),
        &n.to_be_bytes(),
        pub_,
    ]))
}

/// 本套件（25722-1-2）下的 lockFingerprint。
pub fn suite_fingerprint(pub_: &[u8]) -> Result<[u8; 32]> {
    lock_fingerprint(KEM_ID, KDF_ID, AEAD_ID, pub_)
}

/// 封以前核公钥（第三部分 4.3「封的一方核公钥」①②）：长度 1,216；ML-KEM 封装钥匙的模检查（FIPS 203 7.2：
/// ByteEncode₁₂(ByteDecode₁₂(ekM)) = ekM，等价于每个 12 位系数 < 3329）。不过回 BadInput（stage `rc-pub`）。
pub fn ek_check(pub_: &[u8]) -> Result<()> {
    if pub_.len() != PUB_LEN {
        return Err(bad_input("rc-pub"));
    }
    let poly = pub_.get(..EK_POLY).ok_or(bad_input("rc-pub"))?;
    for &[b0, b1, b2] in poly.as_chunks::<3>().0 {
        let (b0, b1, b2) = (u16::from(b0), u16::from(b1), u16::from(b2));
        let d1 = b0 | ((b1 & 0x0f) << 8);
        let d2 = (b1 >> 4) | (b2 << 4);
        if d1 >= Q || d2 >= Q {
            return Err(bad_input("rc-pub"));
        }
    }
    Ok(())
}

/// 只吐一次 64 字节 eseed 的「随机数」：hpke 0.15.0 的 X-Wing 封装正好一次取 64 字节（单测钉住）；多取、长度不对回错
/// （经 rand_core 的 UnwrapErr 会 panic，FFI 边界接住；锁了 hpke =0.15.0，单测走过这条路）。
struct Fixed<'a>(Option<&'a [u8; 64]>);

impl TryRng for Fixed<'_> {
    type Error = RngFail;

    fn try_next_u32(&mut self) -> core::result::Result<u32, RngFail> {
        Err(RngFail)
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, RngFail> {
        Err(RngFail)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), RngFail> {
        match self.0.take() {
            Some(e) if dst.len() == e.len() => {
                dst.copy_from_slice(e);
                Ok(())
            }
            _ => Err(RngFail),
        }
    }
}

impl TryCryptoRng for Fixed<'_> {}

fn seal_eseed(
    pub_: &[u8],
    aad: &[u8; 32],
    dk: &Secret32,
    eseed: &[u8; 64],
) -> Result<(Vec<u8>, [u8; CT_LEN])> {
    ek_check(pub_)?;
    let pk = Pk::from_bytes(pub_).map_err(|_| bad_input("rc-pub"))?;
    let mut buf = Secret32::from_slice(dk.expose())?;
    let (enc, tag) =
        hpke::single_shot_seal_inout_detached_with_rng::<AesGcm256, HkdfSha256, XWing>(
            &OpModeS::Base,
            &pk,
            INFO,
            buf.expose_mut().as_mut_slice().into(),
            aad,
            &mut UnwrapErr(Fixed(Some(eseed))),
        )
        .map_err(|_| internal("hpke seal"))?;
    let enc = enc.to_bytes().to_vec();
    if enc.len() != ENC_LEN {
        return Err(internal("hpke enc"));
    }
    let mut ct = [0u8; CT_LEN];
    let (a, b) = ct.split_at_mut(32);
    a.copy_from_slice(buf.expose());
    b.copy_from_slice(&tag.to_bytes());
    Ok((enc, ct))
}

/// 封 DK：回 (enc 1,120, rc.ct 48)。eseed 从系统随机数取（拿不到回 Rng）。
pub fn seal(
    pub_: &[u8],
    aad: &[u8; 32],
    dk: &Secret32,
    r: &mut CoreRng,
) -> Result<(Vec<u8>, [u8; CT_LEN])> {
    let mut eseed = Secret64::zero();
    r.fill(eseed.expose_mut())?;
    seal_eseed(pub_, aad, dk, eseed.expose())
}

/// 固定 eseed 的封装：只给测试和向量（第三部分 4.9 的封装样例）。
#[cfg(any(test, feature = "test-hooks"))]
pub fn seal_fixed(
    pub_: &[u8],
    aad: &[u8; 32],
    dk: &Secret32,
    eseed: &[u8; 64],
) -> Result<(Vec<u8>, [u8; CT_LEN])> {
    seal_eseed(pub_, aad, dk, eseed)
}

/// 用 xwSeed 开：长度不对回 Shape（`rc-len`）；enc 被改、ct 被改、aad 不对一律在 GCM 那一步不过（Locked，`tag`）。
pub fn open(xw_seed: &Secret32, enc: &[u8], ct: &[u8], aad: &[u8; 32]) -> Result<Secret32> {
    if enc.len() != ENC_LEN || ct.len() != CT_LEN {
        return Err(shape("rc-len"));
    }
    let sk = Sk::from_bytes(xw_seed.expose()).map_err(|_| internal("xwing sk"))?;
    let encapped = Enc::from_bytes(enc).map_err(|_| locked("tag"))?;
    let (c, t) = ct.split_at(32);
    let tag = AeadTag::<AesGcm256>::from_bytes(t).map_err(|_| locked("tag"))?;
    let mut buf = Secret32::from_slice(c)?;
    hpke::single_shot_open_inout_detached::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &encapped,
        INFO,
        buf.expose_mut().as_mut_slice().into(),
        aad,
        &tag,
    )
    .map_err(|_| locked("tag"))?;
    Ok(buf)
}
