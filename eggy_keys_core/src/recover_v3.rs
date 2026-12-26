//! clacct2 块 2：开源恢复工具 tata-recover 0.2 读备份 v3 的门面（公链格式包第三部分 v2.1 4.6 第 1–6 步、4.8；第二部分 v3.1 1.2–1.7）。
//! **每一份库都编**：开关关着（不是单测、不带 test-hooks、不带 cfg(eggy_acct_v3)，默认）时 [precheck] / [open_rc] 回 NotAllowed `acct-v3-off`，
//! 一行抗量子代码都不引用；开着时转到 `pqacct::backup3` 的读路径（文件头 → 恢复码锁 → 内容 → LK-2 (b)），和 App 找回走的是同一份代码。App 自己不调它（手机库里只多这几个空壳）；公开仓库的子集用 build.rs 打开 `eggy_acct_v3`、`eggy_mldsa` 两个 cfg。
//!
//! 错误的 reason 就是规范的 stage 名（`shape`、`version`、`env`、`params`、`no-rc-lock`、`code-char`、`code-short`、`code-typo`、
//! `rc-code-mismatch`、`tag`、`content-version`、`keys0`、`account-mismatch`），工具照它出自己的错误代码。DK 不出这个文件；助记词、私钥、pqSeed 只进 [SecretString]。LK-2 (b) 两道在这里只回「对不对得上」，不拒（工具只警告、照样给助记词）。

use crate::error::Result;
use crate::secret::SecretString;
use crate::seed::KeyEnv;

/// 这一份库读不读得了 v3（工具的测试看它跳过 v3 用例）。
pub const ON: bool = cfg!(any(test, feature = "test-hooks", eggy_acct_v3));

/// 文件头 v3 允许的最大文件（字节），= `pqacct::backup3::header::MAX_FILE`（开着时单测核）。
pub const MAX_FILE: usize = 512 * 1024;

/// 一个 EVM / Solana 地址。`index` None = 只导私钥用户的 `imported` 那一条。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addr {
    /// `evm` 或 `solana`。
    pub chain: &'static str,
    pub index: Option<u32>,
    pub path: String,
    pub address: String,
}

/// 一个 EGGY 账户（第 0 代算的账户编号和 `eggy1…`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eggy {
    pub index: u32,
    pub account: [u8; 32],
    pub address: String,
}

/// 内容 `secret` 拿出来的东西。
pub enum Recovered {
    /// bip39：助记词（12–24 个词，单空格分开）。
    Phrase(SecretString),
    /// 只导私钥：EVM 私钥和推 EGGY 账户钥匙用的 64 字节 pqSeed（`0x` + 小写十六进制），两样都要抄。
    Key {
        key: SecretString,
        pq_seed: SecretString,
    },
}

/// 打开以后的全部结果。
pub struct RecoverV3 {
    pub env: KeyEnv,
    pub backup_id: [u8; 16],
    pub seq: u64,
    pub updated_at: u64,
    pub has_password_lock: bool,
    pub gen_mark: Option<String>,
    pub origin: &'static str,
    pub created_at: u64,
    /// 内容顶层 `account`（= 种子推的 index 0 账户编号，已核）。
    pub account: [u8; 32],
    pub secret: Recovered,
    /// 从种子（不看 keys）推的：bip39 是 EVM 第 0 个、Solana 第 0 个；只导私钥是私钥的 EVM 地址。
    pub derived: Vec<Addr>,
    /// 内容 `keys` 里留下的 EVM / Solana 条目（逐条重推过），照内容的顺序。
    pub listed: Vec<Addr>,
    /// index 0 和内容 `keys` 里留下的 EGGY 条目（index 升序）。
    pub eggy: Vec<Eggy>,
    /// 内容 `keys[1..]` 丢掉了几条（写法错、重推对不上、重复、不该有的）。
    pub keys_dropped: u32,
    /// LK-2 (b) 第一道：这串码推的签名公钥 = 内容 `rcSign.pub`、`t` = 0x0101。
    pub sign_ok: bool,
    /// LK-2 (b) 第二道：这串码推的 X-Wing 公钥 = 内容 `rcLock.pub`、`hpke` = 文件头的。
    pub lock_ok: bool,
}

impl core::fmt::Debug for RecoverV3 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoverV3")
            .field("env", &self.env)
            .field("secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// 要恢复码以前的核对：文件头 v3（先按 main 读，环境不对再按 test）、有恢复码锁、词表没被改过。
pub fn precheck(text: &[u8]) -> Result<KeyEnv> {
    #[cfg(any(test, feature = "test-hooks", eggy_acct_v3))]
    let r = on::header(text).and_then(|h| on::rc_ok(&h).map(|()| h.env));
    #[cfg(not(any(test, feature = "test-hooks", eggy_acct_v3)))]
    let r = {
        let _ = text;
        Err(crate::error::not_allowed("acct-v3-off"))
    };
    r
}

/// 用恢复码（照原样，空格、`-` 都可以有）开 v3 备份文件。
pub fn open_rc(text: &[u8], code: &[u8]) -> Result<RecoverV3> {
    #[cfg(any(test, feature = "test-hooks", eggy_acct_v3))]
    let r = on::open(text, code);
    #[cfg(not(any(test, feature = "test-hooks", eggy_acct_v3)))]
    let r = {
        let _ = (text, code);
        Err(crate::error::not_allowed("acct-v3-off"))
    };
    r
}

/// 文件 JSON 里 `path` 处的串（工具出错时看 `v`、kdf 用；同文件头那套严格读法，转义已解码）。开关关着回 None。
pub fn header_str(text: &[u8], path: &[&str]) -> Option<String> {
    #[cfg(any(test, feature = "test-hooks", eggy_acct_v3))]
    let r = crate::pqacct::backup3::sjson::str_at(text, path);
    #[cfg(not(any(test, feature = "test-hooks", eggy_acct_v3)))]
    let r = {
        let _ = (text, path);
        None
    };
    r
}

#[cfg(any(test, feature = "test-hooks", eggy_acct_v3))]
mod on {
    use super::{Addr, Eggy, RecoverV3, Recovered};
    use crate::backup::content_keys::Family;
    use crate::backup::content_v2::derive_address;
    use crate::error::{Kind, Result, internal, not_allowed};
    use crate::hexs::{secret_hex0x, unhex0x_lower_n};
    use crate::pqacct::backup3::content::{self, KeyV3, RC_SIGN_T, SecretV3};
    use crate::pqacct::backup3::header::HeaderV3;
    use crate::pqacct::backup3::{content_parse, entropy, header_parse, rclock, sjson};
    use crate::pqacct::{id, xwing};
    use crate::secret::Secret64;
    use crate::seed::KeyEnv;

    pub(super) fn header(text: &[u8]) -> Result<HeaderV3> {
        match header_parse::parse(text, KeyEnv::Main) {
            Err(e) if e.kind == Kind::Env => header_parse::parse(text, KeyEnv::Test),
            r => r,
        }
    }

    pub(super) fn rc_ok(h: &HeaderV3) -> Result<()> {
        if h.rc.is_none() {
            return Err(not_allowed("no-rc-lock"));
        }
        if !entropy::wordlist_ok() {
            return Err(internal("words"));
        }
        Ok(())
    }

    pub(super) fn open(text: &[u8], code: &[u8]) -> Result<RecoverV3> {
        let h = header(text)?;
        rc_ok(&h)?;
        let opened = rclock::open(&h, code)?;
        let pt = content::open_payload(&h, &opened.dk)?;
        // 工具没有「这次登录的账户」：拿内容自己写的 account（同一套严格读法、转义已解码；读不出时内容第 1 步自己会拒）当登录账户，剩下的一道就是「种子推的 index 0 = 顶层 account」。
        let login = sjson::str_at(pt.expose(), &["account"])
            .and_then(|s| unhex0x_lower_n::<32>(&s).ok())
            .unwrap_or([0; 32]);
        let (c, warn) = content_parse::decode(&pt, h.env, &login)?;
        let keys = &opened.keys;
        let sign_ok = c
            .rc_sign
            .as_ref()
            .is_some_and(|s| s.t == RC_SIGN_T && s.pub_key == keys.code_pub());
        let lock_ok = c
            .rc_lock
            .as_ref()
            .is_some_and(|l| l.hpke == xwing::SUITE && l.pub_key == keys.xw_pub());
        let seed = c.seed()?;
        let (secret, derived) = secret_of(&c.secret, &seed, h.env)?;
        let mut listed = Vec::new();
        let mut eggy = vec![Eggy {
            index: 0,
            account: c.account,
            address: id::eggy_address(&c.account),
        }];
        for k in c.keys.iter().skip(1) {
            match k {
                KeyV3::Eggy { account, index, .. } => eggy.push(Eggy {
                    index: *index,
                    account: *account,
                    address: id::eggy_address(account),
                }),
                KeyV3::Evm { index, address } => listed.push(Addr {
                    chain: "evm",
                    index: *index,
                    path: match index {
                        Some(i) => h.env.evm_path_str(*i)?,
                        None => "imported".to_owned(),
                    },
                    address: address.clone(),
                }),
                KeyV3::Sol { index, address } => listed.push(Addr {
                    chain: "solana",
                    index: Some(*index),
                    path: h.env.sol_path_str(*index)?,
                    address: address.clone(),
                }),
            }
        }
        eggy.sort_by_key(|e| e.index);
        Ok(RecoverV3 {
            env: h.env,
            backup_id: h.backup_id,
            seq: h.seq,
            updated_at: h.updated_at,
            has_password_lock: h.pw.is_some(),
            gen_mark: c.gen_mark.clone(),
            origin: c.origin.wire(),
            created_at: c.created_at,
            account: c.account,
            secret,
            derived,
            listed,
            eggy,
            keys_dropped: warn.keys_dropped,
            sign_ok,
            lock_ok,
        })
    }

    /// 秘密写出来，加上从种子 / 私钥推的地址（不看 keys）。
    fn secret_of(s: &SecretV3, seed: &Secret64, env: KeyEnv) -> Result<(Recovered, Vec<Addr>)> {
        match s {
            SecretV3::Bip39(e) => {
                let mut d = Vec::with_capacity(2);
                for (chain, fam) in [("evm", Family::Evm), ("solana", Family::Sol)] {
                    d.push(Addr {
                        chain,
                        index: Some(0),
                        path: match fam {
                            Family::Evm => env.evm_path_str(0)?,
                            Family::Sol => env.sol_path_str(0)?,
                        },
                        address: derive_address(seed, env, fam, 0)?,
                    });
                }
                Ok((Recovered::Phrase(entropy::mnemonic(e)?), d))
            }
            SecretV3::Secp { key, pq_seed } => {
                let d = vec![Addr {
                    chain: "evm",
                    index: None,
                    path: "imported".to_owned(),
                    address: crate::account::address::of_secret(key)?,
                }];
                let r = Recovered::Key {
                    key: secret_hex0x(key.expose())?,
                    pq_seed: secret_hex0x(pq_seed.expose())?,
                };
                Ok((r, d))
            }
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn max_file_is_the_header_limit() {
            assert_eq!(
                super::super::MAX_FILE,
                crate::pqacct::backup3::header::MAX_FILE
            );
            assert!(core::hint::black_box(super::super::ON));
        }
    }
}
