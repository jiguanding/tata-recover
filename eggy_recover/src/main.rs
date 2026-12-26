//! `tata-recover`: see `--help`. Exit codes: 0 opened, 1 usage (or text output that is not going to a terminal),
//! 2 could not open (wrong code, damaged file, ...), 3 I/O (a file could not be read, or the output could not be written).
//! Nothing here panics on bad input: arguments are read as `OsString`, and every write ignores or reports its own error.

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use eggy_recover::args::{self, Cmd, Opts};
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::tty::err;
use eggy_recover::{fail::Fail, open3::Stop};
use eggy_recover::{open3, report3, tty};

fn main() -> ExitCode {
    let parsed = args::parse(std::env::args_os().skip(1));
    let lang = parsed.lang.unwrap_or_else(|| {
        let v = |k: &str| std::env::var(k).ok();
        Lang::from_locale([v("LC_ALL"), v("LC_MESSAGES"), v("LANG")])
    });
    match parsed.cmd {
        Ok(Cmd::Help) => {
            let _ = out(&format!("{}\n", t(lang, Msg::Usage)));
            ExitCode::SUCCESS
        }
        Ok(Cmd::Version) => {
            let _ = out(&format!("tata-recover {}\n", env!("CARGO_PKG_VERSION")));
            ExitCode::SUCCESS
        }
        Ok(Cmd::Open(o)) => run(&o, lang),
        Err(e) => {
            err(&format!("tata-recover: {e}\n\n{}\n", t(lang, Msg::Usage)));
            ExitCode::from(1)
        }
    }
}

/// Writes all of `s` to stdout and flushes.
fn out(s: &str) -> std::io::Result<()> {
    let mut o = std::io::stdout().lock();
    o.write_all(s.as_bytes())?;
    o.flush()
}

fn run(o: &Opts, lang: Lang) -> ExitCode {
    // The phrase is printed only to a screen: text output into a file or a pipe is refused before anything is read.
    if !o.json && !std::io::stdout().is_terminal() {
        err(&format!("tata-recover: {}\n", t(lang, Msg::NotTerminal)));
        return ExitCode::from(1);
    }
    let result = read_inputs(o, lang).and_then(|(file, code)| open3::open(&file, &code));
    match result {
        Ok(opened) => {
            let s = if o.json {
                report3::json_ok(&opened)
            } else {
                report3::text_ok(&opened, lang)
            };
            if out(&s).is_err() {
                err(&format!("tata-recover: {}\n", t(lang, Msg::OutFail)));
                return ExitCode::from(3);
            }
            ExitCode::SUCCESS
        }
        Err(f) => {
            if o.json {
                let _ = out(&report3::json_fail(f));
            }
            err(&format!("tata-recover: {}\n", f.text(lang)));
            ExitCode::from(u8::try_from(f.exit_code()).unwrap_or(2))
        }
    }
}

type Inputs = (Vec<u8>, zeroize::Zeroizing<Vec<u8>>);

fn read_inputs(o: &Opts, lang: Lang) -> Result<Inputs, Stop> {
    let file = tty::read_backup(&o.file).map_err(|_| Fail::Io)?;
    // A file this tool cannot open is reported before the 28 characters are typed.
    open3::precheck(&file)?;
    let code = match &o.rc_file {
        Some(p) => {
            let (code, loose) = tty::read_code_file(p).map_err(|_| Fail::IoCode)?;
            if loose {
                err(&format!("{}\n", t(lang, Msg::RcFilePerm)));
            }
            code
        }
        None => tty::read_code_stdin(lang).map_err(|_| Fail::IoCode)?,
    };
    Ok((file, code))
}
