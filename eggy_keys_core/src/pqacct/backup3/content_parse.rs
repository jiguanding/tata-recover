//! 读内容 v3（公链格式包第二部分 v3.1 1.7 读第 3、6 步；第三部分 v2.1 4.5 的 `rcLock` / `rcSign` 写法；guard2 照公链 12-11 22:58
//! ③④⑤⑥⑦ 和 run-3 改）。先后（向量 `pq/backup-v3-1` content 19 例、`pq/rc-lock-1` 的内容那几例、opentool-4 / -5 照这个钉）：
//!
//! 1. （GCM 已过，[super::content::open_payload]）[super::sjson] 读不出（不是 UTF-8、开头 BOM、孤立代理项、解码后重复键、超过
//!    16 层，对象、数组都算层，最外层第 1 层）→ `shape`；根不是对象 → `shape`；`v` 有但不是串（null 也算）→ `shape`；没有 `v`
//!    或者不是 "3" → `content-version`；
//! 2. 顶层正好 11 个键（解码后的键名；main 必有 `gen`、test 可以没有），多键、少键 → `shape`；
//! 3. 各字段写法（含顶层 `account` 大写、`secret` 长度、`origin` 和 secret 种类对不上、`rcLock` / `rcSign` 写法和同有同无、
//!    `exports`、`gen`（main 写 null 也算）、`createdAt`、`keys` 是数组且 ≤ 400 条）→ `shape`；
//! 4. keys[0]：不是对象或写法错 `shape`，不是 EGGY index 0 / keyGen 0 / 0x0101 或 account ≠ 顶层 → `keys0`；
//! 5. 推种子 → index 0 账户编号 ≠ 顶层 `account`，或顶层 ≠ 这次登录的账户 → `account-mismatch`（登录账户必给，拿不到就不读）；
//! 6. keys[1..] 逐条重推，坏的（含不是对象的，原因 `shape`）丢掉、计数（[super::content_keys]），整份照读。
//!
//! 秘密（熵、私钥、pqSeed）只从树上的串（借明文缓冲，或带转义时解码进清零的缓冲）解进 [crate::secret] 的类型，不进
//! `serde_json::Value`；字段写法在 [super::content_fields]。

use serde_json::Value;

use crate::error::{CoreError, Result, address, shape, version};
use crate::secret::SecretBytes;
use crate::seed::KeyEnv;

use super::super::{AcctKeys, Chain};
use super::content::{ContentV3, ReadWarn, SecretV3, V};
pub use super::content_fields::{MAX_EXPORTS, hpke_ids};
use super::content_fields::{chains_on, exports, rc_lock, rc_sign, secret};
use super::content_keys::{self, Ctx, MAX_KEYS};
use super::header_parse::{dec_s, hexn_s};
use super::sjson::{self, J, to_value};

const SHAPE: CoreError = shape("shape");
const TOP: [&str; 11] = [
    "v",
    "account",
    "secret",
    "keys",
    "chainsOn",
    "rcLock",
    "rcSign",
    "exports",
    "origin",
    "gen",
    "createdAt",
];

/// 读内容。[env] 是文件头的环境（= 打包环境）；[login] 是这次登录的账户（服务器告诉的、日志 1 的 AccountKeySet）。
pub fn decode(pt: &SecretBytes, env: KeyEnv, login: &[u8; 32]) -> Result<(ContentV3, ReadWarn)> {
    let root = sjson::parse(pt.expose()).ok_or(SHAPE)?;
    let J::Obj(top) = &root else {
        return Err(SHAPE);
    };
    match root.get("v") {
        Some(J::Str(s)) if s.as_str() == V => {}
        None | Some(J::Str(_)) => return Err(version("content-version")),
        Some(_) => return Err(SHAPE),
    }
    let has = |k: &str| root.get(k).is_some();
    let need_gen = env == KeyEnv::Main || has("gen");
    let want = TOP.len() - usize::from(!need_gen);
    if top.len() != want || !TOP.iter().all(|k| has(k) || (*k == "gen" && !need_gen)) {
        return Err(SHAPE);
    }
    let s = |k: &str| root.get(k).and_then(J::str).ok_or(SHAPE);
    let account = hexn_s::<32>(s("account")?)?;
    let (secret, origin) = secret(root.get("secret").ok_or(SHAPE)?, s("origin")?)?;
    let imported = match &secret {
        SecretV3::Secp { key, .. } => {
            Some(crate::account::address::of_secret(key).map_err(|_| SHAPE)?)
        }
        SecretV3::Bip39(_) => None,
    };
    let gen_mark = match root.get("gen") {
        None => None,
        Some(J::Null) if env == KeyEnv::Test => None,
        Some(J::Str(g)) if crate::backup::content::gen_ok(g.as_str()) => {
            Some(g.as_str().to_owned())
        }
        Some(_) => return Err(SHAPE),
    };
    let (rc_lock, rc_sign) = (rc_lock(root.get("rcLock"))?, rc_sign(root.get("rcSign"))?);
    let keys = match root.get("keys") {
        Some(J::Arr(k)) if k.len() <= MAX_KEYS => k,
        _ => return Err(SHAPE),
    };
    if rc_lock.is_some() != rc_sign.is_some() {
        return Err(SHAPE);
    }
    let exports = exports(env, root.get("exports"))?;
    let created_at = dec_s(s("createdAt")?)?;
    let chains_on = chains_on(root.get("chainsOn"))?;
    let Value::Object(k0) = to_value(keys.first().ok_or(shape("keys0"))?) else {
        return Err(SHAPE);
    };
    let first = content_keys::first(&k0, &account)?;
    let mut c = ContentV3 {
        env,
        account,
        secret,
        keys: Vec::new(),
        chains_on,
        rc_lock,
        rc_sign,
        exports,
        origin,
        gen_mark,
        created_at,
    };
    let seed = c.seed()?;
    let derived = AcctKeys::derive(&seed, Chain::from_key_env(env), 0, 0)?.account();
    if derived != c.account || c.account != *login {
        return Err(address("account-mismatch"));
    }
    let mut drops = Vec::new();
    let cx = Ctx {
        seed: &seed,
        env,
        imported: imported.as_deref(),
    };
    let rest: Vec<Value> = keys.iter().skip(1).map(to_value).collect();
    c.keys = content_keys::rest(&cx, first, &rest, &mut drops);
    let warn = ReadWarn {
        keys_dropped: u32::try_from(drops.len()).unwrap_or(u32::MAX),
        drop_reasons: drops,
    };
    Ok((c, warn))
}
