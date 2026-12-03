//! Reading the recovery code from standard input (FORMAT.md section 2): line by line until the lines so far hold 28
//! characters, at most 1,024 bytes in all. The bytes are read one at a time straight from the descriptor (on Unix a
//! duplicate of it), not through Rust's stdin buffer: nothing after the code is read, and no unwiped copy of it is left
//! in that buffer. Moved out of tty.rs in opentool-3 so that file does not grow.

use std::io::{self, IsTerminal, Read};

use eggy_keys_core::recovery::code::{self, Check};
use zeroize::Zeroizing;

use super::{CODE_LIMIT, LIMIT, err, strip_bom, stty};
use crate::msg::{Lang, Msg, t};

/// Reading the code from standard input, while the lines so far hold fewer than 28 characters: how many are missing.
#[must_use]
pub fn keep_typing(lang: Lang, n: usize) -> String {
    const EN: &str = "to go, keep typing; if you typed one wrong, press Ctrl+C and start over";
    match lang {
        Lang::Zh => format!("还差 {n} 位，接着输入；输错了按 Ctrl+C 重来"),
        Lang::En if n == 1 => format!("1 more character {EN}"),
        Lang::En => format!("{n} more characters {EN}"),
    }
}

/// Reads the code from standard input; in a terminal with a prompt on stderr and without echo ([read_code_lines]).
pub fn read_code_stdin(lang: Lang) -> io::Result<Zeroizing<Vec<u8>>> {
    let stdin = io::stdin();
    let term = stdin.is_terminal().then(|| stty("-echo"));
    let r = read_unbuffered(&stdin, term, lang);
    if term == Some(true) {
        stty("echo");
    }
    r
}

#[cfg(unix)]
fn read_unbuffered(
    stdin: &io::Stdin,
    term: Option<bool>,
    lang: Lang,
) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::os::fd::AsFd;
    // A duplicate of descriptor 0 (same open file, same position), read without going through Rust's stdin buffer.
    let fd = stdin.as_fd().try_clone_to_owned()?;
    read_code_lines(std::fs::File::from(fd), term, lang, &mut err)
}

#[cfg(not(unix))]
fn read_unbuffered(
    stdin: &io::Stdin,
    term: Option<bool>,
    lang: Lang,
) -> io::Result<Zeroizing<Vec<u8>>> {
    read_code_lines(stdin.lock(), term, lang, &mut err)
}

/// Reads the code line by line until the lines so far hold 28 characters (FORMAT.md section 2). While they hold fewer
/// and none that is not allowed, `say` (stderr) is told how many are still missing and the next line is read; a
/// character that is not allowed stops it at once (the opening then reports `code-char`), and so do the end of the input
/// and the 1,024-byte limit, which counts every line together (fewer than 28: `code-short`). `term` is `None` when the
/// input is not a terminal, otherwise whether the echo is off; in a terminal the prompt comes first.
pub fn read_code_lines<R: Read>(
    input: R,
    term: Option<bool>,
    lang: Lang,
    say: &mut dyn FnMut(&str),
) -> io::Result<Zeroizing<Vec<u8>>> {
    if let Some(hidden) = term {
        if !hidden {
            say(&format!("{}\n", t(lang, Msg::NoHide)));
        }
        say(t(lang, Msg::Prompt));
    }
    let mut input = input.take(CODE_LIMIT);
    // Room for all the bytes that may be read, so the buffer never grows and leaves no unwiped copy of the code.
    let mut code = Zeroizing::new(Vec::with_capacity(LIMIT));
    loop {
        let r = read_line(&mut input, &mut code);
        if term == Some(true) {
            // The Enter key was not echoed.
            say("\n");
        }
        if r? == 0 || code.last() != Some(&b'\n') || input.limit() == 0 {
            break;
        }
        match missing(&code) {
            Some(n) => say(&format!("{}\n", keep_typing(lang, n))),
            None => break,
        }
    }
    Ok(strip_bom(code))
}

/// Adds one line (with its LF, if any) to `code`, a byte at a time so that nothing after it is read; gives back how many
/// bytes were added (0 at the end of the input).
fn read_line<R: Read>(input: &mut R, code: &mut Vec<u8>) -> io::Result<usize> {
    let mut byte = Zeroizing::new([0u8; 1]);
    let mut n = 0;
    loop {
        match input.read(byte.as_mut_slice()) {
            Ok(0) => return Ok(n),
            Ok(_) => {
                let [b] = *byte;
                code.push(b);
                n += 1;
                if b == b'\n' {
                    return Ok(n);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// How many characters are still missing when `typed` (read the way the opening reads it: a leading byte-order mark
/// dropped, CR ignored) holds fewer than 28 and none that is not allowed; `None` otherwise.
fn missing(typed: &[u8]) -> Option<usize> {
    let body = typed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(typed);
    let mut clean = Zeroizing::new(Vec::with_capacity(body.len()));
    clean.extend(body.iter().copied().filter(|b| *b != b'\r'));
    let (chars, check) = code::normalize_text(&clean);
    (check == Check::Short).then(|| code::LEN.saturating_sub(chars.len()))
}
