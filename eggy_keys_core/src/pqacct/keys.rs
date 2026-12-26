//! 账户钥匙 0x0101（公链格式包第一部分 v4 1.2–1.5、1.7、2.4）：同一份 64 字节种子推三样（info 的 keyType 都是 0x0101）：
//!
//! | 推什么 | alg | use | 怎么用 |
//! |---|---|---|---|
//! | ML-DSA-65 的 ξ | 0x0011 | 0x01 | FIPS 204 KeyGen_internal(ξ)，私钥只以 ξ 存在 |
//! | Ed25519 种子 | 0x0003 | 0x01 | RFC 8032 的 32 字节私钥（[crate::sol::ed25519]，不加库） |
//! | 后备秘密 r | 0x0000 | 0x02 | 只进 fbCommit（[super::fb]） |
//!
//! 组合公钥 = ML-DSA-65 公钥 1,952 ‖ Ed25519 公钥 32 = 1,984 字节；keyId 按这一代的公钥算，账户编号**永远按第 0 代**算（gen ≥ 1 时另推一次
//! 第 0 代的公钥）。Ed25519 那一半推出来先自核（规范编码、不是小阶点、[L]A = O；第一部分 2.4、3.4 ②′），不过回 Internal、不出钥匙
//! （诚实推导一定过）。私钥材料（ξ、Ed25519 种子、r）只在 [Secret32] 里，Debug 打码；签名在 clstmt2（`pub(crate)` 的 [AcctKeys::mldsa]、
//! [AcctKeys::ed_seed]）。

use curve25519_dalek::edwards::CompressedEdwardsY;

use super::pq_info::{
    self, ALG_ED25519, ALG_FALLBACK, ALG_MLDSA65, KT_MLDSA65_ED25519, USE_FALLBACK, USE_SIGN,
};
use super::{Chain, fb, id};
use crate::error::{Result, internal};
use crate::mldsa::{MlDsaKey, PK_LEN};
use crate::secret::{Secret32, Secret64};
use crate::sol::ed25519;

/// 一个 EGGY 账户（index 0–99）某一代的组合钥匙。
pub struct AcctKeys {
    chain: Chain,
    index: u32,
    key_gen: u16,
    xi: Secret32,
    ed_seed: Secret32,
    r: Secret32,
    mldsa_pub: Vec<u8>,
    ed_pub: [u8; 32],
    account: [u8; 32],
}

impl core::fmt::Debug for AcctKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AcctKeys {{ chain: {:?}, index: {}, gen: {}, account: {}, keys: [redacted] }}",
            self.chain,
            self.index,
            self.key_gen,
            id::account_hex(&self.account)
        )
    }
}

/// Ed25519 公钥自核（第一部分 3.4 ①②②′）：规范编码（解得开、再压回来逐字节一样）、不是小阶点、[L]A = O（没有挠部分）。
#[must_use]
pub fn ed25519_pub_ok(a: &[u8; 32]) -> bool {
    let c = CompressedEdwardsY(*a);
    match c.decompress() {
        Some(p) => p.compress().0 == *a && !p.is_small_order() && p.is_torsion_free(),
        None => false,
    }
}

/// (ξ, Ed25519 种子) → (ML-DSA 公钥, Ed25519 公钥)；Ed25519 半自核不过回 Internal。
pub(crate) fn halves_pub(xi: &Secret32, ed_seed: &Secret32) -> Result<(Vec<u8>, [u8; 32])> {
    let m = MlDsaKey::from_xi(xi).public_key();
    let e = ed25519::public_key(ed_seed);
    if m.len() != PK_LEN || !ed25519_pub_ok(&e) {
        return Err(internal("ed25519-A"));
    }
    Ok((m, e))
}

fn okm(
    prk: &pq_info::Prk,
    alg: u16,
    use_: u8,
    chain: Chain,
    index: u32,
    key_gen: u16,
) -> Result<Secret32> {
    let inf = pq_info::info(KT_MLDSA65_ED25519, alg, use_, chain.id(), index, key_gen);
    pq_info::okm32(prk, &inf)
}

fn compose(m: &[u8], e: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(id::PUB_LEN_0101);
    v.extend_from_slice(m);
    v.extend_from_slice(e);
    v
}

impl AcctKeys {
    /// 64 字节种子（BIP-39 种子，或只导私钥用户的随机 64 字节）→ 第 gen 代、第 index 个账户的钥匙。index > 99 推导前就拒
    /// （stage `index-range`）。
    pub fn derive(seed: &Secret64, chain: Chain, index: u32, key_gen: u16) -> Result<Self> {
        pq_info::check_chain_index(chain.id(), index)?;
        let prk = pq_info::prk_seed(seed)?;
        let xi = okm(&prk, ALG_MLDSA65, USE_SIGN, chain, index, key_gen)?;
        let ed_seed = okm(&prk, ALG_ED25519, USE_SIGN, chain, index, key_gen)?;
        let r = okm(&prk, ALG_FALLBACK, USE_FALLBACK, chain, index, key_gen)?;
        let (mldsa_pub, ed_pub) = halves_pub(&xi, &ed_seed)?;
        let account = if key_gen == 0 {
            id::account_id(&compose(&mldsa_pub, &ed_pub))?
        } else {
            let xi0 = okm(&prk, ALG_MLDSA65, USE_SIGN, chain, index, 0)?;
            let ed0 = okm(&prk, ALG_ED25519, USE_SIGN, chain, index, 0)?;
            let (m0, e0) = halves_pub(&xi0, &ed0)?;
            id::account_id(&compose(&m0, &e0))?
        };
        Ok(Self {
            chain,
            index,
            key_gen,
            xi,
            ed_seed,
            r,
            mldsa_pub,
            ed_pub,
            account,
        })
    }

    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    #[must_use]
    pub const fn key_gen(&self) -> u16 {
        self.key_gen
    }

    /// 这一代的组合公钥（1,984 字节）。
    #[must_use]
    pub fn pub_value(&self) -> Vec<u8> {
        compose(&self.mldsa_pub, &self.ed_pub)
    }

    /// ML-DSA-65 那一半公钥（1,952）。
    #[must_use]
    pub fn mldsa_pub(&self) -> &[u8] {
        &self.mldsa_pub
    }

    /// Ed25519 那一半公钥（32）。
    #[must_use]
    pub const fn ed_pub(&self) -> &[u8; 32] {
        &self.ed_pub
    }

    /// 账户编号（按第 0 代算，换钥不变）。
    #[must_use]
    pub const fn account(&self) -> [u8; 32] {
        self.account
    }

    /// 这一代钥匙的 keyId（gen 0 时 = 账户编号）。
    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        id::key_id(id::TYPE_NAME_0101, &self.pub_value())
    }

    /// 这一代的后备承诺 fbCommit(chainId, 账户编号, gen, r)（第一部分 1.5）。
    #[must_use]
    pub fn fb_commit(&self) -> [u8; 32] {
        fb::fb_commit(self.chain, &self.account, self.key_gen, &self.r)
    }

    /// ML-DSA-65 那一半的签名钥匙（给 clstmt2 的组合签名；用完就丢，drop 清零）。
    #[must_use]
    #[allow(dead_code, reason = "clstmt2 的组合签名（pq/compose.rs）合并以后调")]
    pub(crate) fn mldsa(&self) -> MlDsaKey {
        MlDsaKey::from_xi(&self.xi)
    }

    /// Ed25519 那一半的 32 字节私钥（给 clstmt2 的组合签名）。
    #[must_use]
    #[allow(dead_code, reason = "clstmt2 的组合签名（pq/compose.rs）合并以后调")]
    pub(crate) const fn ed_seed(&self) -> &Secret32 {
        &self.ed_seed
    }

    /// 后备秘密 r（只进 fbCommit 和后备换钥承诺 h）。
    #[must_use]
    #[allow(dead_code, reason = "只有测试和 test-hooks 的后备换钥承诺 h 用")]
    pub(crate) const fn r(&self) -> &Secret32 {
        &self.r
    }

    /// ξ（测试、向量核那一格；clacct2：v3 新建地址签 AddressClaim v2 的 who 1，[crate::pqacct::life::addr3]）。
    #[cfg(any(test, feature = "test-hooks", eggy_acct_v3))]
    pub(crate) const fn xi(&self) -> &Secret32 {
        &self.xi
    }
}
