//! 随机数：一律系统随机数（getrandom 0.4：iOS 用 `CCRandomGenerateBytes`，安卓 / Linux 用 `getrandom` 系统调用，
//! macOS 用 `getentropy`）。T13：种子、DK、backupId、盐、nonce、OPRF 盲化值、HPKE 的临时钥匙都从这里来。
//! 确定性随机数只在 `cfg(test)` 和 `test-hooks` 特性里有（电脑上的对拍 dylib），手机库里没有。

use rand_core::{TryCryptoRng, TryRng, UnwrapErr};

use crate::error::{Result, rng};

/// 核心用的随机数源。平时就是系统随机数；只有测试钩子打开时才是确定性的。
pub struct CoreRng {
    #[cfg(any(test, feature = "test-hooks"))]
    det: Option<hooks::Det>,
}

/// 系统随机数拿不到（不退回到别的源）。
#[derive(Debug, Clone, Copy)]
pub struct RngFail;

impl core::fmt::Display for RngFail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("os rng")
    }
}

impl core::error::Error for RngFail {}

impl CoreRng {
    #[must_use]
    pub fn new() -> Self {
        // d2g（公链 5c980fd【建议】「发版守门核正式包没开 test-hooks」）：带测试钩子的库里一定留下 [hooks::CORE_MARK]（每条要随机数的路都经这里，
        // 链接器丢不掉），release_check 在手机包里查没有 EGGY-TEST-HOOKS（tool/release_check_hooks.py、rust_release_check.py）。
        #[cfg(any(test, feature = "test-hooks"))]
        core::hint::black_box(&hooks::CORE_MARK);
        Self {
            #[cfg(any(test, feature = "test-hooks"))]
            det: hooks::take(),
        }
    }

    fn fill_raw(&mut self, buf: &mut [u8]) -> core::result::Result<(), RngFail> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(d) = self.det.as_mut() {
            d.fill(buf);
            return Ok(());
        }
        getrandom::fill(buf).map_err(|_| RngFail)
    }

    /// 填满 [buf]；系统随机数失败回 Rng（不退回到别的源）。
    pub fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        self.fill_raw(buf).map_err(|_| rng("os rng"))
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        self.fill(&mut a)?;
        Ok(a)
    }

    /// 给 hpke 这类要 rand_core 0.10 `CryptoRng`（不会失败的那种）的库用：系统随机数失败时在 rand_core 的 `UnwrapErr`
    /// 里 panic（FFI 边界的 catch_unwind 接住，回 99）。所以调用前先用 [CoreRng::fill] 探一次（[probe]），坏了就不往下走。
    pub fn infallible(&mut self) -> UnwrapErr<&mut Self> {
        UnwrapErr(self)
    }
}

impl Default for CoreRng {
    fn default() -> Self {
        Self::new()
    }
}

impl TryRng for CoreRng {
    type Error = RngFail;

    fn try_next_u32(&mut self) -> core::result::Result<u32, RngFail> {
        let mut b = [0u8; 4];
        self.fill_raw(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, RngFail> {
        let mut b = [0u8; 8];
        self.fill_raw(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), RngFail> {
        self.fill_raw(dst)
    }
}

impl TryCryptoRng for CoreRng {}

/// 先探一次系统随机数：拿不到就回 Rng，别让后面的库在里面 panic。
pub fn probe(r: &mut CoreRng) -> Result<()> {
    let mut b = [0u8; 16];
    r.fill(&mut b)
}

/// 拒绝采样最多抽几次（钥匙层内部审查 RNG-01）：系统随机数要是给常量，循环到顶回 Rng，不卡死。正常时到顶的概率可以忽略
/// （五处里最容易被拒的是恢复码抽查 n = 29，每次约 9.4%，64 次连着被拒约 2^-218）。
pub const REJECT_CAP: u32 = 64;

/// RNG-01：自检看系统随机数的「内容」用——直接取系统随机数，**不经 [CoreRng]**（测试库的固定随机数照旧只给下一个
/// [CoreRng::new]，冻结向量的随机数排布不变）。拿不到回 Rng。取到的只拿来比，不当秘密用。
pub fn os_sample<const N: usize>() -> Result<[u8; N]> {
    let mut a = [0u8; N];
    #[cfg(test)]
    if os_test::fill(&mut a) {
        return Ok(a);
    }
    getrandom::fill(&mut a).map_err(|_| rng("os rng"))?;
    Ok(a)
}

/// 只在 `cargo test`（不进 test-hooks 的对拍库）：让这个线程接下来的 [os_sample] 照给的字节出，核「两段一样 / 全是同一个字节」挡得住。
#[cfg(test)]
pub mod os_test {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static Q: RefCell<VecDeque<u8>> = const { RefCell::new(VecDeque::new()) };
    }

    pub fn set(bytes: &[u8]) {
        Q.with(|q| *q.borrow_mut() = bytes.iter().copied().collect());
    }

    /// 队列里够就照给、回 true；不够不动（走系统随机数）。
    pub(super) fn fill(out: &mut [u8]) -> bool {
        Q.with(|q| {
            let mut q = q.borrow_mut();
            if q.len() < out.len() {
                return false;
            }
            let n = out.len();
            for (o, b) in out.iter_mut().zip(q.drain(..n)) {
                *o = b;
            }
            true
        })
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub mod hooks {
    //! 确定性随机数（只给测试 / 对拍）：SHA-256(seed ‖ 计数器) 一块一块往外给。
    #[cfg(not(test))]
    use std::sync::Mutex;

    use crate::hash::sha256;

    /// 核心带了测试钩子（固定随机数、固定 nonce 都在这里）的标记：含 `EGGY-TEST-HOOKS`，手机包里不许有（ffi 那一串只跟 ffi 的特性走，
    /// 这一串跟核心自己的特性走，哪一层单独被打开都查得出）。
    pub static CORE_MARK: [u8; 21] = *b"EGGY-TEST-HOOKS-CORE\0";

    pub struct Det {
        /// None：固定字节给完以后走系统随机数（只固定那几样，别的照常随机）。
        seed: Option<[u8; 32]>,
        counter: u64,
        buf: [u8; 32],
        used: usize,
        /// 先原样给这些字节（对照向量：扫码换手机的临时私钥、nonce 固定成向量里的值），给完再走 SHA-256 那条。
        fixed: std::collections::VecDeque<u8>,
    }

    impl Det {
        #[must_use]
        pub fn new(seed: [u8; 32]) -> Self {
            Self {
                seed: Some(seed),
                counter: 0,
                buf: [0; 32],
                used: 32,
                fixed: std::collections::VecDeque::new(),
            }
        }

        pub fn fill(&mut self, out: &mut [u8]) {
            for b in out.iter_mut() {
                if let Some(x) = self.fixed.pop_front() {
                    *b = x;
                    continue;
                }
                let Some(seed) = self.seed else {
                    let mut one = [0u8; 1];
                    let _ = getrandom::fill(&mut one);
                    *b = one[0];
                    continue;
                };
                if self.used == 32 {
                    self.buf = sha256(&[&seed, &self.counter.to_be_bytes()]);
                    self.counter += 1;
                    self.used = 0;
                }
                *b = self.buf.get(self.used).copied().unwrap_or(0);
                self.used += 1;
            }
        }
    }

    // `cargo test` 里每个测试线程各一份（修审查那一步：放全局时别的测试线程的 CoreRng::new 会把这一个测试放的字节用掉，
    // community_notice 的向量测试偶尔「approve sig」对不上）；电脑上的对拍 dylib（test-hooks、不是 cfg(test)）照旧全局一份。
    #[cfg(not(test))]
    static NEXT: Mutex<Option<[u8; 32]>> = Mutex::new(None);
    #[cfg(not(test))]
    static FIXED: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    #[cfg(test)]
    thread_local! {
        static NEXT: std::cell::RefCell<Option<[u8; 32]>> = const { std::cell::RefCell::new(None) };
        static FIXED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
    }

    /// 下一个 [super::CoreRng::new] 用这个种子（只管一次）。
    pub fn seed_next(seed: [u8; 32]) {
        #[cfg(not(test))]
        if let Ok(mut g) = NEXT.lock() {
            *g = Some(seed);
        }
        #[cfg(test)]
        NEXT.with(|g| *g.borrow_mut() = Some(seed));
    }

    /// 下一个 [super::CoreRng::new] 先原样给出这些字节（只管一次）。
    pub fn fixed_next(bytes: Vec<u8>) {
        #[cfg(not(test))]
        if let Ok(mut g) = FIXED.lock() {
            *g = Some(bytes);
        }
        #[cfg(test)]
        FIXED.with(|g| *g.borrow_mut() = Some(bytes));
    }

    pub(super) fn take() -> Option<Det> {
        #[cfg(not(test))]
        let (fixed, seeded) = (
            FIXED.lock().ok().and_then(|mut g| g.take()),
            NEXT.lock().ok().and_then(|mut g| g.take()),
        );
        #[cfg(test)]
        let (fixed, seeded) = (
            FIXED.with(|g| g.borrow_mut().take()),
            NEXT.with(|g| g.borrow_mut().take()),
        );
        match (fixed, seeded) {
            (None, None) => None,
            (f, s) => {
                let mut d = Det::new([0; 32]);
                d.seed = s;
                d.fixed = f.unwrap_or_default().into();
                Some(d)
            }
        }
    }
}

#[cfg(test)]
mod tests_mark {
    /// d2g：核心那一串含 `EGGY-TEST-HOOKS`，手机包里查这一串的几处（rust_release_check.py、release_check_store.py、rust_build.sh、
    /// release_check_hooks.py）都查得到它。
    #[test]
    fn core_mark_carries_hooks_label() {
        let m = &super::hooks::CORE_MARK;
        assert!(m.windows(15).any(|w| w == b"EGGY-TEST-HOOKS"));
        assert!(m.starts_with(b"EGGY-TEST-HOOKS-CORE"));
    }
}

#[cfg(test)]
#[path = "tests_rng_cap.rs"]
mod tests_cap;
