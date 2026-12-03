//! Reading the recovery code. In a terminal the echo is turned off with `/bin/stty -echo` (no extra crates, no unsafe)
//! and turned back on afterwards; where that is not possible (Windows) the tool says the input will be visible.
//! From standard input the code may come in several lines: they are read until 28 characters are in (FORMAT.md
//! section 2). From a file (`--rc-file`) it warns when the file is readable by others. A UTF-8 byte-order mark at the
//! start of the code (old Windows Notepad) is dropped. Messages go to stderr without panicking when stderr is closed.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

mod stdin;
pub use stdin::{keep_typing, read_code_lines, read_code_stdin};

/// At most this many bytes are read for a code (it is 28 characters; spaces and dashes are allowed).
pub const CODE_LIMIT: u64 = LIMIT as u64;
const LIMIT: usize = 1024;

fn stty(arg: &str) -> bool {
    cfg!(unix)
        && Command::new("/bin/stty")
            .arg(arg)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// Writes `s` to stderr; a closed or broken stderr is ignored (never panics, unlike `eprintln!`).
pub fn err(s: &str) {
    let mut e = io::stderr().lock();
    let _ = e.write_all(s.as_bytes());
    let _ = e.flush();
}

fn strip_bom(mut buf: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    if buf.starts_with(b"\xEF\xBB\xBF") {
        buf.drain(..3);
    }
    buf
}

/// What the tool keeps of a code file's bytes: the first [CODE_LIMIT] bytes, a leading byte-order mark dropped. Bytes
/// after the limit are never read (FORMAT.md section 2); the vector generator and tests use this to model `--rc-file`.
pub fn code_file_bytes(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let n = usize::try_from(CODE_LIMIT).unwrap_or(usize::MAX);
    strip_bom(Zeroizing::new(raw.iter().take(n).copied().collect()))
}

/// Reads the code from a file. The bool is true when others can read the file (Unix mode not 600 / 400).
pub fn read_code_file(path: &Path) -> io::Result<(Zeroizing<Vec<u8>>, bool)> {
    let f = std::fs::File::open(path)?;
    let loose = loose_mode(&f.metadata()?);
    // Room for every byte that may be read, so the buffer never grows and leaves no unwiped copy of the code.
    let mut buf = Zeroizing::new(Vec::with_capacity(LIMIT));
    f.take(CODE_LIMIT).read_to_end(&mut buf)?;
    Ok((strip_bom(buf), loose))
}

#[cfg(unix)]
fn loose_mode(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o077 != 0
}

#[cfg(not(unix))]
fn loose_mode(_m: &std::fs::Metadata) -> bool {
    false
}

/// Reads the backup file, at most [crate::READ_LIMIT] bytes.
pub fn read_backup(path: &Path) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(crate::READ_LIMIT)
        .read_to_end(&mut buf)?;
    Ok(buf)
}
