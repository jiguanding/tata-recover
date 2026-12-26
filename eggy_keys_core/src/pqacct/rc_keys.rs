//! 恢复码的两把钥匙（公链格式包第三部分 v2.1 4.1–4.3）：
//! - rcPRK = HKDF-Extract(SHA-512, salt = `EGGY-PQ-RC-V1`, IKM = 恢复码熵 16)；rcOKM(keyType, alg, use) 用第一部分 1.2 同一个 info
//!   （chainId 照环境，index 0、gen 0）；
//! - ξ_rc = rcOKM(0x0101, 0x0011, 0x01)、edSeed_rc = rcOKM(0x0101, 0x0003, 0x01)：恢复码签名钥匙 codeKeyType 0x0101，
//!   codePubKey = ML-DSA-65 公钥 1,952 ‖ Ed25519 公钥 32 = 1,984，codeKeyId = keyId(0x0101, codePubKey)（签法归 clstmt2）；
//! - xwSeed = rcOKM(0x0000, 0x647a, 0x03)：恢复码锁的 X-Wing 私钥本身（[super::xwing]）；公钥 1,216、lockFingerprint。
//!
//! 推出来的 ξ_rc、edSeed_rc、xwSeed 只在这里（[Secret32]，drop 清零）；手机照旧只存恢复码熵（rcEntropyWrapped）。

use super::keys::halves_pub;
use super::pq_info::{
    self, ALG_ED25519, ALG_HPKE_XWING, ALG_MLDSA65, KT_MLDSA65_ED25519, KT_NONE, USE_KEM_SEED,
    USE_SIGN,
};
use super::{Chain, id, xwing};
use crate::error::Result;
use crate::secret::{Secret16, Secret32};

/// 一串恢复码在某个环境下推出的两把钥匙。
pub struct RcPqKeys {
    chain: Chain,
    xi_rc: Secret32,
    ed_seed_rc: Secret32,
    xw_seed: Secret32,
    code_mldsa_pub: Vec<u8>,
    code_ed_pub: [u8; 32],
    xw_pub: Vec<u8>,
}

impl core::fmt::Debug for RcPqKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RcPqKeys {{ chain: {:?}, keys: [redacted] }}",
            self.chain
        )
    }
}

impl RcPqKeys {
    /// 恢复码熵（16 字节，码已经核过校验）→ 两把钥匙。Ed25519 半照账户钥匙一样自核。
    pub fn derive(entropy: &Secret16, chain: Chain) -> Result<Self> {
        let prk = pq_info::prk_rc(entropy)?;
        let okm = |kt: u16, alg: u16, use_: u8| {
            pq_info::okm32(&prk, &pq_info::info(kt, alg, use_, chain.id(), 0, 0))
        };
        let xi_rc = okm(KT_MLDSA65_ED25519, ALG_MLDSA65, USE_SIGN)?;
        let ed_seed_rc = okm(KT_MLDSA65_ED25519, ALG_ED25519, USE_SIGN)?;
        let xw_seed = okm(KT_NONE, ALG_HPKE_XWING, USE_KEM_SEED)?;
        let (code_mldsa_pub, code_ed_pub) = halves_pub(&xi_rc, &ed_seed_rc)?;
        let xw_pub = xwing::public_key(&xw_seed)?;
        Ok(Self {
            chain,
            xi_rc,
            ed_seed_rc,
            xw_seed,
            code_mldsa_pub,
            code_ed_pub,
            xw_pub,
        })
    }

    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// codePubKey（1,984）。
    #[must_use]
    pub fn code_pub(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(id::PUB_LEN_0101);
        v.extend_from_slice(&self.code_mldsa_pub);
        v.extend_from_slice(&self.code_ed_pub);
        v
    }

    /// Ed25519 那一半（32）。
    #[must_use]
    pub const fn code_ed_pub(&self) -> &[u8; 32] {
        &self.code_ed_pub
    }

    /// ML-DSA-65 那一半（1,952）。
    #[must_use]
    pub fn code_mldsa_pub(&self) -> &[u8] {
        &self.code_mldsa_pub
    }

    /// codeKeyId = keyId(0x0101, codePubKey)（和账户编号同一个式子、同一个命名空间：绝不拿它反查账户）。
    #[must_use]
    pub fn code_key_id(&self) -> [u8; 32] {
        id::key_id(id::TYPE_NAME_0101, &self.code_pub())
    }

    /// X-Wing 公钥（1,216）。
    #[must_use]
    pub fn xw_pub(&self) -> &[u8] {
        &self.xw_pub
    }

    /// 本套件下的 lockFingerprint（文件头 rcLock.lockFingerprint、RecoveryLockSet、本机 pwCheck.rcFp 同一个值）。
    pub fn lock_fp(&self) -> Result<[u8; 32]> {
        xwing::suite_fingerprint(&self.xw_pub)
    }

    /// 恢复码锁的私钥（X-Wing 解封钥匙本身；第 2 块开锁用）。
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "test-hooks", eggy_acct_v3)),
        allow(
            dead_code,
            reason = "只有备份 v3（backup3/rclock.rs，开关 eggy_acct_v3）用"
        )
    )]
    pub(crate) const fn xw_seed(&self) -> &Secret32 {
        &self.xw_seed
    }

    /// 恢复码签名钥匙 ML-DSA 那一半的 ξ_rc（给 clstmt2 签 who 5）。
    #[must_use]
    #[allow(
        dead_code,
        reason = "clstmt2 的 who 5 签法（recovery/sign_v2.rs）合并以后调"
    )]
    pub(crate) const fn xi_rc(&self) -> &Secret32 {
        &self.xi_rc
    }

    /// 恢复码签名钥匙 Ed25519 那一半的私钥（给 clstmt2 签 who 5）。
    #[must_use]
    #[allow(
        dead_code,
        reason = "clstmt2 的 who 5 签法（recovery/sign_v2.rs）合并以后调"
    )]
    pub(crate) const fn ed_seed_rc(&self) -> &Secret32 {
        &self.ed_seed_rc
    }
}
