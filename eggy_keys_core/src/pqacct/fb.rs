//! 后备凭据（公链格式包第一部分 v4 1.5）：
//! - r = OKM(info(K_g, 0x0000, 0x02, chainId, index, g), 32)（[super::keys] 推）；
//! - fbCommit = SHA-256("EGGY-PQ-FALLBACK-V1" 19 ‖ chainId 4 ‖ account 32 ‖ g 2 ‖ r 32)，输入 89 字节；
//! - 本人 App 每次从种子恢复后自己重算、和日志里登记的比（[fb_check]），对不上只告警、照样找回（不把钱困在 App 里）；
//! - 后备换钥的承诺 h（两步）由链在格子紧急模式下执行，App 现在只算 fbCommit：[fb_rotate_h] 只在测试 / test-hooks 里（向量核拼法）。

use super::keys::AcctKeys;
use super::{Chain, id};
use crate::error::{Result, bad_input};
use crate::hash::sha256;
use crate::secret::{Secret32, Secret64};

/// fbCommit 的标签（19 字节）。
pub const FB_LABEL: &[u8] = b"EGGY-PQ-FALLBACK-V1";

/// fbCommit(chainId, account, g, r)。
#[must_use]
pub fn fb_commit(chain: Chain, account: &[u8; 32], g: u16, r: &Secret32) -> [u8; 32] {
    sha256(&[
        FB_LABEL,
        &chain.id().to_be_bytes(),
        account,
        &g.to_be_bytes(),
        r.expose(),
    ])
}

/// 本人自核的结果：一样 / 对不上（对不上说明登记时出错或被换过，App 告警，不挡找回）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FbCheck {
    Same,
    Mismatch,
}

/// 从种子按 gen 0 重算第 index 个账户的 fbCommit，和日志里登记的比（首发只有 g = 0）。
pub fn fb_check(
    seed: &Secret64,
    chain: Chain,
    index: u32,
    registered: &[u8; 32],
) -> Result<FbCheck> {
    let k = AcctKeys::derive(seed, chain, index, 0)?;
    Ok(if &k.fb_commit() == registered {
        FbCheck::Same
    } else {
        FbCheck::Mismatch
    })
}

/// 本人 App 按日志里的 acctKeyGen 推出的组合公钥要 = 登记的那一把（不 = 回 BadInput，stage `not-current-key`）。
pub fn own_key_check(
    seed: &Secret64,
    chain: Chain,
    index: u32,
    key_gen: u16,
    registered_pub: &[u8],
) -> Result<()> {
    if registered_pub.len() != id::PUB_LEN_0101 {
        return Err(bad_input("pub-len"));
    }
    let k = AcctKeys::derive(seed, chain, index, key_gen)?;
    if k.pub_value() != registered_pub {
        return Err(bad_input("not-current-key"));
    }
    Ok(())
}

/// 后备换钥的承诺标签（20 字节）。
#[cfg(any(test, feature = "test-hooks"))]
pub const FB_ROTATE_LABEL: &[u8] = b"EGGY-PQ-FB-ROTATE-V1";

/// h = SHA-256("EGGY-PQ-FB-ROTATE-V1" 20 ‖ chainId 4 ‖ account 32 ‖ g 2 ‖ r 32 ‖ newKeyType 2 ‖ SHA-256(新公钥值) 32 ‖ fbCommit′ 32)，
/// 输入 156 字节。只给测试和对拍（链在格子紧急模式下核，App 现在不交 h）。
#[cfg(any(test, feature = "test-hooks"))]
#[must_use]
pub fn fb_rotate_h(
    chain: Chain,
    account: &[u8; 32],
    g: u16,
    r: &Secret32,
    new_key_type: u16,
    new_pub: &[u8],
    fb_next: &[u8; 32],
) -> [u8; 32] {
    sha256(&[
        FB_ROTATE_LABEL,
        &chain.id().to_be_bytes(),
        account,
        &g.to_be_bytes(),
        r.expose(),
        &new_key_type.to_be_bytes(),
        &sha256(&[new_pub]),
        fb_next,
    ])
}

/// 链那一侧公开时的两道核（只给测试照向量走一遍）：① fbCommit(chainId, account, g, r) = 登记的（不 = `fb-mismatch`）；
/// ② 公开的值打得开那条 h（不 = `h-mismatch`）。
#[cfg(any(test, feature = "test-hooks"))]
#[allow(
    clippy::too_many_arguments,
    reason = "照链上公开那一笔的字段逐个给，只在测试里"
)]
pub fn fb_rotate_open(
    chain: Chain,
    account: &[u8; 32],
    registered: &[u8; 32],
    committed_h: &[u8; 32],
    g: u16,
    r: &Secret32,
    new_key_type: u16,
    new_pub: &[u8],
    fb_next: &[u8; 32],
) -> Result<()> {
    if &fb_commit(chain, account, g, r) != registered {
        return Err(bad_input("fb-mismatch"));
    }
    if &fb_rotate_h(chain, account, g, r, new_key_type, new_pub, fb_next) != committed_h {
        return Err(bad_input("h-mismatch"));
    }
    Ok(())
}
