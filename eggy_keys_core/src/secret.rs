//! 秘密的新类型：都包在 `Zeroizing` 里（drop 时清零），**不实现 Clone、Serialize**，Debug 只打 `[redacted]`。
//! 拼秘密的缓冲区一律先 reserve 确切长度（[`SecretBytes::with_capacity`]）或用定长数组：Vec 扩容会留下没清零的旧块。

use core::fmt;

use zeroize::Zeroizing;

use crate::error::{Result, bad_input, internal};

/// 定长秘密（种子熵 16、DK 32、私钥 32……）。
pub struct SecretArr<const N: usize>(Zeroizing<[u8; N]>);

pub type Secret16 = SecretArr<16>;
pub type Secret32 = SecretArr<32>;
pub type Secret64 = SecretArr<64>;

impl<const N: usize> SecretArr<N> {
    #[must_use]
    pub fn zero() -> Self {
        Self(Zeroizing::new([0u8; N]))
    }

    /// 拷进来（调用方自己清掉原来那份）。长度不对回 BadInput。
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if b.len() != N {
            return Err(bad_input("secret length"));
        }
        let mut s = Self::zero();
        s.0.copy_from_slice(b);
        Ok(s)
    }

    /// 拿走一个数组（原数组在调用方栈上，调用方负责清零；这里只用在已经包好的地方）。
    #[must_use]
    pub fn from_array(mut a: [u8; N]) -> Self {
        let s = Self(Zeroizing::new(a));
        zeroize::Zeroize::zeroize(&mut a);
        s
    }

    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> fmt::Debug for SecretArr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 变长秘密（NFKC 后的密码、带秘密的 JSON 明文……）。
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// 先 reserve 确切容量；往里写超过容量会回 Internal（不让 Vec 扩容留下旧块）。
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(n)))
    }

    pub fn from_slice(b: &[u8]) -> Self {
        let mut s = Self::with_capacity(b.len());
        s.0.extend_from_slice(b);
        s
    }

    /// 只在容量够的时候追加（不扩容）。
    pub fn push_slice(&mut self, b: &[u8]) -> Result<()> {
        if self.0.capacity() - self.0.len() < b.len() {
            return Err(internal("secret buffer capacity"));
        }
        self.0.extend_from_slice(b);
        Ok(())
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// 给 AEAD 原地加解密用（容量要事先留够）。
    pub fn vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 带秘密的字符串（助记词、恢复码明文）。
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(Zeroizing::new(String::with_capacity(n)))
    }

    pub fn push_str(&mut self, s: &str) -> Result<()> {
        if self.0.capacity() - self.0.len() < s.len() {
            return Err(internal("secret string capacity"));
        }
        self.0.push_str(s);
        Ok(())
    }

    pub fn push(&mut self, c: char) -> Result<()> {
        if self.0.capacity() - self.0.len() < c.len_utf8() {
            return Err(internal("secret string capacity"));
        }
        self.0.push(c);
        Ok(())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

// 编译期保证：秘密类型都没有 Clone（谁给它们加了 Clone，这里就编不过）。
trait AmbiguousIfClone<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfClone<()> for T {}
#[allow(dead_code)]
struct IsClone;
impl<T: Clone> AmbiguousIfClone<IsClone> for T {}
const _: fn() = || {
    let _ = <SecretArr<32> as AmbiguousIfClone<_>>::some_item;
    let _ = <SecretArr<16> as AmbiguousIfClone<_>>::some_item;
    let _ = <SecretBytes as AmbiguousIfClone<_>>::some_item;
    let _ = <SecretString as AmbiguousIfClone<_>>::some_item;
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = Secret32::from_array([7u8; 32]);
        assert_eq!(format!("{s:?}"), "[redacted]");
        let b = SecretBytes::from_slice(b"hunter2");
        assert_eq!(format!("{b:?}"), "[redacted]");
        let mut t = SecretString::with_capacity(4);
        t.push_str("abcd").unwrap();
        assert_eq!(format!("{t:?}"), "[redacted]");
        assert!(t.push('e').is_err(), "不扩容");
    }

    #[test]
    fn no_realloc() {
        let mut b = SecretBytes::with_capacity(4);
        b.push_slice(b"ab").unwrap();
        assert!(b.push_slice(b"cde").is_err());
        assert_eq!(b.expose(), b"ab");
    }

    #[test]
    fn length_checked() {
        assert!(Secret16::from_slice(&[0u8; 15]).is_err());
        assert!(Secret16::from_slice(&[0u8; 16]).is_ok());
    }
}
