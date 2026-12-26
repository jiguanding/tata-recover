//! guard2：备份 v3 文件头、内容共用的严格 JSON 读法（公链格式包第二部分 v3.1 1.2、1.7；FORMAT.md 第 1 节、第 4 节第 1 步；
//! 公链 12-11 22:58 回 guard1 ③⑦和 run-3 隐含的四处）。不用 serde_json 读，照规范自己读一遍：
//!
//! - 整份先核 UTF-8；空白只认 0x20 / 0x09 / 0x0A / 0x0D，所以开头的 BOM（U+FEFF）不是 JSON；
//! - RFC 8259 语法：串里不许裸控制字符；转义只认 `\" \\ \/ \b \f \n \r \t \uXXXX`，高代理项必须紧跟低代理项，孤立的高 / 低
//!   代理项都不是 JSON；字面量只认 true / false / null；根后面只许空白；
//! - 数字只按语法读（`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`），留原文、不换算，`1e400`、`1.5`、超大整数都收；
//! - 对象、数组各算一层，最外层是第 1 层，超过 16 层不是 JSON；
//! - 同一对象里按解码后的键比重复，重复就不是 JSON。
//!
//! 产出树 [J]：串不带转义时借明文缓冲，带转义时解码进 `Zeroizing<String>`（树一丢就清零），秘密不进 `serde_json::Value`；不是秘密的子树用 [to_value] 转成 `serde_json::Value` 交给原来的各处核法。

use serde_json::{Number, Value};
use zeroize::Zeroizing;

/// 最多几层（对象、数组各算一层，最外层第 1 层）。
pub const MAX_DEPTH: usize = 16;

/// 一个串：借原文（不带转义）或解码后的（带转义，清零）。
pub enum S<'a> {
    B(&'a str),
    Z(Zeroizing<String>),
}

impl S<'_> {
    pub fn as_str(&self) -> &str {
        match self {
            S::B(s) => s,
            S::Z(s) => s.as_str(),
        }
    }
}

/// 读出来的树。数字留原文；对象保留先后，键已核过不重复。
pub enum J<'a> {
    Null,
    Bool(bool),
    Num(&'a str),
    Str(S<'a>),
    Arr(Vec<J<'a>>),
    Obj(Vec<(S<'a>, J<'a>)>),
}

impl<'a> J<'a> {
    /// 对象里键 `k` 的值（不是对象回 None）。
    pub fn get(&self, k: &str) -> Option<&J<'a>> {
        match self {
            J::Obj(m) => m.iter().find(|(x, _)| x.as_str() == k).map(|(_, v)| v),
            _ => None,
        }
    }

    /// 是串就给串。
    pub fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// 读整份：不是 UTF-8、不是 JSON（照上面的规矩）回 None。
pub fn parse(text: &[u8]) -> Option<J<'_>> {
    let t = core::str::from_utf8(text).ok()?;
    let mut p = P { t, i: 0 };
    let root = p.value(0)?;
    p.ws();
    (p.i == t.len()).then_some(root)
}

/// `path` 处的串（工具的 peek、取内容自己的 account 用）；读不出、不是串回 None。
pub fn str_at(text: &[u8], path: &[&str]) -> Option<String> {
    let root = parse(text)?;
    let mut cur = &root;
    for k in path {
        cur = cur.get(k)?;
    }
    cur.str().map(str::to_owned)
}

/// 不是秘密的子树转成 `serde_json::Value`。整数写法、放得进 i64 / u64 的转成整数；别的数转成有限的 f64（∞ 夹成 ±f64::MAX），
/// 仍然是「数」，只认串 / 对象 / null 的核法照旧判它写法不对。
pub fn to_value(j: &J<'_>) -> Value {
    match j {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Num(raw) => num(raw),
        J::Str(s) => Value::String(s.as_str().to_owned()),
        J::Arr(a) => Value::Array(a.iter().map(to_value).collect()),
        J::Obj(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.as_str().to_owned(), to_value(v)))
                .collect(),
        ),
    }
}

/// 整数只认纯数字（语法已核过，没有 `+`），小数、指数写法一律走 f64。
fn num(raw: &str) -> Value {
    let int = raw.parse::<u64>().map(Value::from);
    int.or_else(|_| raw.parse::<i64>().map(Value::from))
        .unwrap_or_else(|_| {
            let f = raw.parse::<f64>().unwrap_or(0.0).clamp(-f64::MAX, f64::MAX);
            Number::from_f64(f).map_or(Value::Null, Value::Number)
        })
}

struct P<'a> {
    t: &'a str,
    i: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.t.as_bytes().get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        let ok = self.peek() == Some(b);
        if ok {
            self.i += 1;
        }
        ok
    }

    fn lit(&mut self, w: &str) -> bool {
        let ok = self.t.get(self.i..).is_some_and(|r| r.starts_with(w));
        if ok {
            self.i += w.len();
        }
        ok
    }

    fn value(&mut self, depth: usize) -> Option<J<'a>> {
        self.ws();
        match self.peek()? {
            b'{' => self.obj(depth + 1),
            b'[' => self.arr(depth + 1),
            b'"' => self.string().map(J::Str),
            b't' if self.lit("true") => Some(J::Bool(true)),
            b'f' if self.lit("false") => Some(J::Bool(false)),
            b'n' if self.lit("null") => Some(J::Null),
            _ => self.number().map(J::Num),
        }
    }

    fn arr(&mut self, depth: usize) -> Option<J<'a>> {
        (depth <= MAX_DEPTH).then_some(())?;
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.eat(b']') {
            return Some(J::Arr(out));
        }
        loop {
            out.push(self.value(depth)?);
            self.ws();
            if self.eat(b']') {
                return Some(J::Arr(out));
            }
            self.eat(b',').then_some(())?;
        }
    }

    fn obj(&mut self, depth: usize) -> Option<J<'a>> {
        (depth <= MAX_DEPTH).then_some(())?;
        self.i += 1;
        let mut out: Vec<(S<'a>, J<'a>)> = Vec::new();
        self.ws();
        if !self.eat(b'}') {
            loop {
                self.ws();
                (self.peek() == Some(b'"')).then_some(())?;
                let k = self.string()?;
                self.ws();
                self.eat(b':').then_some(())?;
                out.push((k, self.value(depth)?));
                self.ws();
                if self.eat(b'}') {
                    break;
                }
                self.eat(b',').then_some(())?;
            }
        }
        let mut ks: Vec<&str> = out.iter().map(|(k, _)| k.as_str()).collect();
        ks.sort_unstable();
        let unique = ks.windows(2).all(|w| w.first() != w.last());
        unique.then_some(J::Obj(out))
    }

    /// 数字只按语法读，回原文。
    fn number(&mut self) -> Option<&'a str> {
        let start = self.i;
        self.eat(b'-');
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => self.i += self.digits(),
            _ => return None,
        }
        if self.eat(b'.') {
            self.i += self.digits1()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            self.i += self.digits1()?;
        }
        self.t.get(start..self.i)
    }

    /// 从这里起有几个数字（不动 self.i）。
    fn digits(&self) -> usize {
        let rest = self.t.as_bytes().get(self.i..).unwrap_or_default();
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    }

    fn digits1(&self) -> Option<usize> {
        Some(self.digits()).filter(|n| *n > 0)
    }

    /// 串（self.i 在开头的引号上）。先找到收尾的引号：没有转义就借原文；有转义就解码进清零的缓冲（容量一次给够，解码后
    /// 不会比原文长，不会搬家留下没清的副本）。
    fn string(&mut self) -> Option<S<'a>> {
        let b = self.t.as_bytes();
        let start = self.i + 1;
        let mut j = start;
        let mut esc = false;
        loop {
            match b.get(j)? {
                b'"' => break,
                b'\\' => {
                    esc = true;
                    j += 2;
                }
                c if *c < 0x20 => return None,
                _ => j += 1,
            }
        }
        let raw = self.t.get(start..j)?;
        self.i = j + 1;
        if !esc {
            return Some(S::B(raw));
        }
        let mut out = Zeroizing::new(String::with_capacity(raw.len()));
        let mut r = raw;
        while let Some(at) = r.find('\\') {
            out.push_str(r.get(..at)?);
            let (c, used) = unescape(r.get(at + 1..)?)?;
            out.push(c);
            r = r.get(at + 1 + used..)?;
        }
        out.push_str(r);
        Some(S::Z(out))
    }
}

/// 反斜杠后面那一段：回解出的字和用掉几个字节。
fn unescape(r: &str) -> Option<(char, usize)> {
    let c = match r.as_bytes().first()? {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            let hi = hex4(r.get(1..5)?)?;
            return match hi {
                0xD800..=0xDBFF => {
                    let lo = hex4(r.get(5..)?.strip_prefix("\\u")?.get(..4)?)?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return None;
                    }
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    char::from_u32(cp).map(|c| (c, 11))
                }
                0xDC00..=0xDFFF => None,
                _ => char::from_u32(hi).map(|c| (c, 5)),
            };
        }
        _ => return None,
    };
    Some((c, 1))
}

fn hex4(s: &str) -> Option<u32> {
    let ok = s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| u32::from_str_radix(s, 16).ok())?
}
