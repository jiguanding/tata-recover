//! 备份内容（DK 加密的那一份，附 1；Dart `SeedContent`）：`JCS({v:"1", address, secret:{kind:"bip39", entropy}, keys:[{curve:"secp256k1",
//! path, address}], rcLockPub, rcSignPub, exports:[], origin, createdAt})`。v2（多地址、chainsOn、exports 带地址）和读在 [super::content_v2]。
//! 生成方标记 `gen`（第 2 轮第二份加；公链 11-04 c3e14d3 定、写进《首发钱包》附 1）：`"gen": "eggy-keys-core/<代数>"`，代数是
//! 十进制 1–9999、不带前导 0（`^eggy-keys-core/[1-9][0-9]{0,3}$`，别的写法回 Shape）。意思是**这份秘密是哪一代核心生成或导入的**：
//! 建钥匙、导入时写当前值（[crate::build::GEN]）；设恢复码、换恢复码、改密码重封一律**照抄**解开那份的 gen，原来没有就不写，
//! 不补、不升级（[SeedContent::encode] 只在 gen_tag 有值时写它）。读时照收（别的未知字段照样拒），正式包（requireGen）读到没有
//! 它的回 Legacy；内容里的路径（环境）也要等于打包时的环境。
//! 写：整份进事先按确切长度 reserve 好的秘密缓冲。读：用借来的 `&str` 解（不经过 serde_json::Value），熵直接解进
//! [Secret16]；解开以后核：种子派生出的地址 = 内容里的地址 =（调用方期望的地址）。

use std::collections::BTreeMap;

pub use super::content_carry::{Kept, KeptChains};
pub use super::content_keys::{ChainOn, ExportRec, KeyEntry};
pub use super::content_v2::ContentWarn;
use crate::error::{Result, shape};
use crate::hexs::{hex0x, secret_hex0x};
use crate::jcs::{self, J};
use crate::secret::{Secret16, SecretBytes};
use crate::seed::{self, KeyEnv};

/// 解开的内容（熵是秘密）。
pub struct SeedContent {
    pub address: String,
    pub entropy: Secret16,
    pub env: KeyEnv,
    pub created_at: u64,
    pub rc_lock_pub: Option<[u8; 65]>,
    pub rc_sign_pub: Option<[u8; 65]>,
    pub origin: String,
    /// 生成方标记：新建时是 [crate::build::GEN]，解开的是内容里那个（没有就是 None）。重封照抄它（None 就不写）。
    pub gen_tag: Option<String>,
    /// 派生过的全部地址（keys[0] = EVM 第 0 个 = address）；重封照抄。
    pub keys: Vec<KeyEntry>,
    /// 链键 → 开没开、同步的下标；重封照这台手机钥匙串里的那份写（2.6 五末）。
    pub chains_on: BTreeMap<String, ChainOn>,
    /// 这个环境认不得的链键（原文）：每次写都原样带过去（zero5 十七 ⑩，[super::content_carry]）。
    pub chains_kept: KeptChains,
    /// 导出过的记录；重封照抄。
    pub exports: Vec<ExportRec>,
    /// 读的时候丢掉了几条（不写进内容）。
    pub warn: ContentWarn,
}

impl core::fmt::Debug for SeedContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeedContent")
            .field("address", &self.address)
            .field("entropy", &"[redacted]")
            .finish()
    }
}

impl SeedContent {
    /// JCS 明文（秘密缓冲）。按需升 v2：只有一个钥匙、chainsOn 空、exports 里没有带 path / address 的（WL 照公链 d79b349 2.6 十六 ⑥
    /// 的建议：只导过助记词的照旧 v1，v1 的 exports 本来就收 {at, kind}，别的手机上的老版本还读得了）照旧写 v1（exports 空时一个字节不变）。
    pub fn encode(&self) -> Result<SecretBytes> {
        if self.keys.len() != 1
            || !self.chains_on.is_empty()
            || !self.chains_kept.is_empty()
            || self.exports.iter().any(|e| e.key.is_some())
        {
            return super::content_v2::encode_v2(self);
        }
        let at: Vec<String> = self.exports.iter().map(|e| e.at.to_string()).collect();
        let ent = secret_hex0x(self.entropy.expose())?;
        let created = self.created_at.to_string();
        let lock = self.rc_lock_pub.map(|p| hex0x(&p));
        let sign = self.rc_sign_pub.map(|p| hex0x(&p));
        let mut fields = vec![
            ("v", J::Str("1")),
            ("address", J::Str(&self.address)),
            (
                "secret",
                J::Obj(vec![
                    ("kind", J::Str("bip39")),
                    ("entropy", J::Str(ent.expose())),
                ]),
            ),
            (
                "keys",
                J::Arr(vec![J::Obj(vec![
                    ("curve", J::Str("secp256k1")),
                    ("path", J::Str(self.env.path_str())),
                    ("address", J::Str(&self.address)),
                ])]),
            ),
            ("rcLockPub", lock.as_deref().map_or(J::Null, J::Str)),
            ("rcSignPub", sign.as_deref().map_or(J::Null, J::Str)),
            (
                "exports",
                super::content_keys::exports_json(self.env, &self.exports, &at)?,
            ),
            ("origin", J::Str(&self.origin)),
            ("createdAt", J::Str(&created)),
        ];
        // 照抄：原来没有就不写（不补、不升级）。JCS 自己排序，放哪儿都一样。
        if let Some(g) = self.gen_tag.as_deref() {
            if !gen_ok(g) {
                return Err(shape("gen"));
            }
            fields.push(("gen", J::Str(g)));
        }
        jcs::to_secret(&J::Obj(fields))
    }

    /// 新建（建钥匙时）。
    pub fn generated(entropy: Secret16, env: KeyEnv, created_at: u64) -> Result<Self> {
        let address = seed::address_of(&entropy, env)?;
        Ok(Self {
            entropy,
            env,
            created_at,
            rc_lock_pub: None,
            rc_sign_pub: None,
            origin: "generated".into(),
            gen_tag: Some(crate::build::GEN.into()),
            keys: vec![super::content_v2::first_key(env, &address)?],
            address,
            chains_on: BTreeMap::new(),
            chains_kept: KeptChains::new(),
            exports: Vec::new(),
            warn: ContentWarn::default(),
        })
    }
}

/// 解内容（v1、v2 都读，[super::content_v2::decode]）。[expect_address] 给了就再核一遍（调用方期望的这个账户）。
pub fn decode(pt: &SecretBytes, expect_address: Option<&str>) -> Result<SeedContent> {
    super::content_v2::decode(pt, expect_address, true)
}

/// 只认 v1 的解码器（以前的版本那样）：v2 回 Version。只给向量和测试。
#[cfg(any(test, feature = "test-hooks"))]
pub fn decode_v1_only(pt: &SecretBytes, expect_address: Option<&str>) -> Result<SeedContent> {
    super::content_v2::decode(pt, expect_address, false)
}

/// `^eggy-keys-core/[1-9][0-9]{0,3}$`：代数 1–9999、不带前导 0（`/0`、`/01` 回 Shape；公链 11-04 c3e14d3）。
pub(crate) fn gen_ok(g: &str) -> bool {
    g.strip_prefix("eggy-keys-core/").is_some_and(|v| {
        (1..=4).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0')
    })
}

#[cfg(test)]
#[path = "tests_content_exports.rs"]
mod tests_exports;
