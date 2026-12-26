//! 钱包抗量子签名底座（clmldsa，12-05 创始人定 A 全做；公链原则 decisions-1205-0055 第 1–4 条）：FIPS 204 ML-DSA-65。
//! - ξ（32 字节，FIPS 204 KeyGen_internal 的种子）照公链格式包第一部分 v4 1.2（clacct 换成真值）：PRK = HMAC-SHA-512(key = [XI_SALT]
//!   `EGGY-PQ-SEED-V1`, msg = 64 字节种子)，ξ = OKM(info(keyType 0x0101, alg 0x0011, use 0x01, chainId, index, gen), 32)，info 29 字节
//!   （`crate::pqacct::pq_info`）。纯哈希：不经 secp256k1、不挂 m/44'/60'、不照 SLIP-0010 自造曲线；推导口子没有额外密码这个参数。
//! - 导入私钥的用户：[seed_random] 用系统随机数另生成 **64 字节种子**（代替 BIP-39 种子），由调用方存进加密备份（内容 v3 的 pqSeed），
//!   再照同一条 [xi_from_seed] 推；绝不从导入的 secp256k1 私钥推（第一部分 1.1、1.6）。
//! - 签名：纯 ML-DSA + FIPS 204 的 ctx（≤ 255 字节）做域分隔。手机上默认带随机（hedged，rnd 来自 [CoreRng] = 系统随机数），
//!   确定性只给测试和向量（[MlDsaKey::sign_deterministic]，cfg(test) / test-hooks）；[verify] 两种都认。
//! - 私钥材料：ξ 在 [Secret32]（Zeroizing），PRK 在 `pq_info::Prk`（drop 清零），ml-dsa 的 SigningKey 开了 zeroize 特性，我们这一层的
//!   B32、rnd 用完清零。**已知残留**（docs/23 clmldsa 第 11 节）：ml-dsa 不开 alloc 时 SigningKey（约 66 KiB）整块在栈上，按值搬动时
//!   旧位置不清零，上游 from_seed 里的 rhoprime、s1、s2、t 这些中间量也不清零。
//!
//! 整块只在 cfg(test)、test-hooks（电脑上的对拍库）、cfg(eggy_mldsa)（build.rs 照 EGGY_KEYS_MLDSA=1 开，默认关、没有哪一档给）里编；
//! clacct 起真值了，正式（9988）库开开关也编得出来，开不开由开关管（A 档切换那天打开）。模块路径 `eggy_keys_core::mldsa`（lib.rs 挂）。

use ml_dsa::{B32, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

use crate::error::{Result, bad_input, internal, rng};
use crate::pqacct::pq_info;
use crate::rng::{CoreRng, RngFail};
use crate::secret::{Secret32, Secret64};

/// HKDF-Extract 的 salt（第一部分 1.2，15 字节）。启动自测 black_box 它：开关开着的库里一定找得到（release_check_acct.py）。
pub const XI_SALT: &[u8] = pq_info::SALT_SEED;
/// ξ 长度（FIPS 204 KeyGen 的 32 字节种子）。
pub const XI_LEN: usize = 32;
/// ML-DSA-65 公钥（pkEncode）长度。
pub const PK_LEN: usize = 1952;
/// ML-DSA-65 签名长度。
pub const SIG_LEN: usize = 3309;
/// FIPS 204 ctx 上限。
pub const CTX_MAX: usize = 255;

/// 64 字节种子 → 一把 32 字节 OKM（第一部分 1.2）：ξ 是 (0x0101, 0x0011, 0x01)。chainId 只收 9988 / 9989（stage `chain-id`），
/// index > 99 推导前就拒（stage `index-range`）。
pub fn xi_from_seed(
    seed: &Secret64,
    key_type: u16,
    alg: u16,
    use_: u8,
    chain_id: u32,
    index: u32,
    key_gen: u16,
) -> Result<Secret32> {
    pq_info::check_chain_index(chain_id, index)?;
    let inf = pq_info::info(key_type, alg, use_, chain_id, index, key_gen);
    pq_info::okm32(&pq_info::prk_seed(seed)?, &inf)
}

/// 合并过渡（审查发现 1）：clstmt2 的 recovery/keys_v2.rs 照旧名字调 `xi_hkdf(熵, "EGGY-PQ-RC-V1", info)` 推 ξ_rc / edSeed_rc；本线删了这个函数，
/// 合并以后那边就编不过。留一个同名、字节一样的（HKDF-SHA-512 Extract + Expand 前 32 字节，[pq_info::okm32] 那一条）；合并批让 keys_v2 改调
/// `pqacct::RcPqKeys::derive` 以后删掉这个函数（docs/23 clacct「合并注意」第 1 条）。
#[allow(
    dead_code,
    reason = "clstmt2 的 recovery/keys_v2.rs 合并以后调；合并批改调 pqacct::RcPqKeys 以后删"
)]
pub(crate) fn xi_hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Secret32> {
    pq_info::hkdf32(salt, ikm, info)
}

/// 导入私钥的用户：系统随机数另生成 64 字节种子（代替 BIP-39 种子；调用方负责存进加密备份，备份字段等公链格式包第二部分）。
/// ξ 一律再走 [xi_from_seed]（和助记词用户同一条推导，以后的 Ed25519 种子、后备秘密也从这 64 字节推）。
pub fn seed_random(r: &mut CoreRng) -> Result<Secret64> {
    let mut seed = Secret64::zero();
    r.fill(seed.expose_mut())?;
    Ok(seed)
}

/// 一把 ML-DSA-65 签名钥匙（只在内存里，drop 时清零）。不提供取私钥 / 取展开私钥的函数。
pub struct MlDsaKey(SigningKey<MlDsa65>);

impl MlDsaKey {
    /// ξ → 钥匙（FIPS 204 Algorithm 6 ML-DSA.KeyGen_internal）。
    #[must_use]
    pub fn from_xi(xi: &Secret32) -> Self {
        let mut s = B32::default();
        s.copy_from_slice(xi.expose());
        let k = SigningKey::<MlDsa65>::from_seed(&s);
        s.zeroize();
        Self(k)
    }

    /// 公钥（pkEncode，1952 字节）。
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }

    /// 带随机的签名（FIPS 204 Algorithm 2，hedged）：rnd 32 字节从 [CoreRng] 取（手机上就是系统随机数），拿不到回 Rng。
    pub fn sign(&self, msg: &[u8], ctx: &[u8], r: &mut CoreRng) -> Result<Vec<u8>> {
        check_ctx(ctx)?;
        let mut rnd = [0u8; 32];
        r.fill(&mut rnd).map_err(|_| rng("os rng"))?;
        let s = self.sign_with_rnd(msg, ctx, &rnd);
        rnd.zeroize();
        s
    }

    /// 给定 rnd 的 ML-DSA.Sign（ACVP 带随机的向量、和 libcrux 逐字节对拍用；rnd 全 0 就是确定性那一种）。
    pub(crate) fn sign_with_rnd(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>> {
        check_ctx(ctx)?;
        let mut once = Once(Some(*rnd));
        let sig = self
            .0
            .expanded_key()
            .sign_randomized(msg, ctx, &mut once)
            .map_err(|_| internal("ml-dsa sign"))?;
        once.0.zeroize();
        Ok(sig.encode().to_vec())
    }

    /// 确定性签名（FIPS 204 的可选确定性变体，rnd = 0³²）：只给测试和向量，手机上不用。
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_rnd(msg, ctx, &[0u8; 32])
    }

    /// 给定 rnd 的带随机签名：只给测试和对拍（libcrux 对照、向量），手机上一律 [MlDsaKey::sign]。
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn sign_hedged_with(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>> {
        self.sign_with_rnd(msg, ctx, rnd)
    }
}

fn check_ctx(ctx: &[u8]) -> Result<()> {
    if ctx.len() > CTX_MAX {
        return Err(bad_input("ml-dsa ctx > 255"));
    }
    Ok(())
}

/// 验签（FIPS 204 Algorithm 3 ML-DSA.Verify，带随机和确定性的签名都认）。公钥不是 1952 字节、ctx 超 255 回 BadInput；
/// 签名长度不对、解不开（提示位不合规）、验不过都回 Ok(false)。
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<bool> {
    check_ctx(ctx)?;
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk).map_err(|_| bad_input("ml-dsa pk"))?;
    if sig.len() != SIG_LEN {
        return Ok(false);
    }
    let Ok(s) = Signature::<MlDsa65>::try_from(sig) else {
        return Ok(false);
    };
    Ok(VerifyingKey::<MlDsa65>::decode(&enc).verify_with_context(msg, ctx, &s))
}

/// 只吐一次 32 字节 rnd 的「随机数」（ml-dsa 的 sign_randomized 正好取 32 字节）；多取回错，不补零。
struct Once(Option<[u8; 32]>);

impl TryRng for Once {
    type Error = RngFail;

    fn try_next_u32(&mut self) -> core::result::Result<u32, RngFail> {
        Err(RngFail)
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, RngFail> {
        Err(RngFail)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), RngFail> {
        match self.0.take() {
            Some(mut b) if dst.len() == b.len() => {
                dst.copy_from_slice(&b);
                b.zeroize();
                Ok(())
            }
            _ => Err(RngFail),
        }
    }
}

impl TryCryptoRng for Once {}

#[cfg(test)]
#[path = "mldsa_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "mldsa_tests_data.rs"]
mod tests_data;
