//! 解析不是秘密的请求 JSON：大小有上限（64 KiB；带钱包状态的 256 KiB，[MAX_WALLET_JSON]）、嵌套有上限、**重复的键一律拒**（serde_json 默认让后一个盖掉前一个，
//! 两边看到的不一样就能被利用）。结构体都加 `deny_unknown_fields`。

use core::fmt;

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::error::{Result, bad_input};

pub const MAX_JSON: usize = 64 * 1024;
/// 钥匙第 5 轮修正（审查第 8 条，docs/23 第 29.13 节）：带整份钱包状态的请求（原生塞的 `wallet` 原文、钥匙串里那份本身）上限另算。
/// 各项都满（三条链各 100 个币的名单那本、spent 256、待确认 64 笔带原文……，`wallet::tests_state_size` 量）写出来约 185 KB、塞进请求
/// 转义以后约 201 KB，64 KiB 装不下——超了以后每一笔都 BadInput、钥匙串那份读成「读不到」。只给带 `wallet` 的那几个入口用（[parse_wallet]），
/// 别的请求照旧 64 KiB。
pub const MAX_WALLET_JSON: usize = 256 * 1024;
/// odds1 单开一档（公链 89afe89 ⑭）、bupcap2 从 1 MiB 放到 1.25 MiB（公链 c6826e2 ⑲ 读法 1：钱包满 + 本机那份最坏时也装得下原生的 800 条）：只给 eggy_stmt_check 顶层带 `bup` 的那一份（换新出卡 / 开会话，带钥匙日志 1 翻页取全的整份，原生最多 20 页 × 40 条）。别的请求照旧 [MAX_JSON] / [MAX_WALLET_JSON]（表在 backend/vectors/keys/SOURCES-ffi-limits-7.md）。
pub const MAX_BUP_JSON: usize = 1280 * 1024;
pub const MAX_MOVE_LOG_JSON: usize = 1280 * 1024; // w14c（公链 25eaa1f ㉛（二）4）：W-14 / 搬家读的钥匙日志 1 那一段（lock_check、mv_state / mv_move / mv_confirm / mv_check、FFI 的 read_log1）W-14 自己的常量，不和 bup 共用
pub(crate) const MAX_DEPTH: usize = 16;

/// 拒重复键的 JSON 值。
#[derive(Debug, Clone, PartialEq)]
pub struct Strict(pub Value);

struct V(usize);

impl<'de> Visitor<'de> for V {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("json")
    }
    fn visit_bool<E>(self, v: bool) -> core::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> core::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> core::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> core::result::Result<Value, E> {
        Err(E::custom("float"))
    }
    fn visit_str<E>(self, v: &str) -> core::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> core::result::Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> core::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> core::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> core::result::Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("depth"));
        }
        let mut out = Vec::new();
        while let Some(x) = a.next_element_seed(Seed(self.0 + 1))? {
            out.push(x);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> core::result::Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("depth"));
        }
        let mut m = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let v = a.next_value_seed(Seed(self.0 + 1))?;
            if m.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Value::Object(m))
    }
}

struct Seed(usize);
impl<'de> de::DeserializeSeed<'de> for Seed {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> core::result::Result<Value, D::Error> {
        d.deserialize_any(V(self.0))
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        d.deserialize_any(V(0)).map(Strict)
    }
}

/// 拒重复键的对象（请求里的 message、body）。
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StrictMap(pub Map<String, Value>);

impl<'de> Deserialize<'de> for StrictMap {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        match d.deserialize_any(V(0))? {
            Value::Object(m) => Ok(StrictMap(m)),
            _ => Err(de::Error::custom("not object")),
        }
    }
}

/// 解析一个请求（结构体自己 `deny_unknown_fields`；里面的自由对象用 [StrictMap]）。
pub fn parse<T: DeserializeOwned>(s: &[u8]) -> Result<T> {
    parse_max(s, MAX_JSON)
}

/// 带整份钱包状态的请求和钥匙串里那份（上限 [MAX_WALLET_JSON]，别的规矩和 [parse] 一样）。
pub fn parse_wallet<T: DeserializeOwned>(s: &[u8]) -> Result<T> {
    parse_max(s, MAX_WALLET_JSON)
}

pub(crate) fn parse_max<T: DeserializeOwned>(s: &[u8], max: usize) -> Result<T> {
    if s.len() > max {
        return Err(bad_input("json too large"));
    }
    // 先整体按拒重复键的规则过一遍（结构体字段重复 serde 自己会拒，嵌套对象靠这一遍）。
    let _: Strict = serde_json::from_slice(s).map_err(|_| bad_input("json"))?;
    serde_json::from_slice(s).map_err(|_| bad_input("json shape"))
}

/// 输出 JSON（不带秘密）。
pub fn to_vec<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| bad_input("json out"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct R {
        a: String,
        m: StrictMap,
    }

    #[test]
    fn rejects() {
        assert!(parse::<R>(br#"{"a":"x","m":{"k":"1"}}"#).is_ok());
        assert!(parse::<R>(br#"{"a":"x","a":"y","m":{}}"#).is_err());
        assert!(parse::<R>(br#"{"a":"x","m":{"k":"1","k":"2"}}"#).is_err());
        assert!(parse::<R>(br#"{"a":"x","m":{},"z":1}"#).is_err());
        assert!(parse::<R>(br#"{"a":"x","m":{"k":1.5}}"#).is_err());
        let deep = format!(
            "{{\"a\":\"x\",\"m\":{{\"k\":{}{}}}}}",
            "[".repeat(40),
            "]".repeat(40)
        );
        assert!(parse::<R>(deep.as_bytes()).is_err());
        assert!(parse::<R>(&vec![b' '; MAX_JSON + 1]).is_err());
    }
}
