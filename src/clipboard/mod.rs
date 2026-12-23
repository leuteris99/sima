use crate::error::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyMethod {
    System(&'static str),
    Osc52,
}

impl std::fmt::Display for CopyMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System(tool) => write!(f, "{tool}"),
            Self::Osc52 => write!(f, "OSC 52"),
        }
    }
}

/// Copy `text` to the system clipboard (`wl-copy`, `xclip`, `xsel`, `pbcopy`, `clip`),
/// falling back to terminal OSC 52 escape sequence for SSH / headless terminals.
pub fn copy(text: &str) -> Result<CopyMethod> {
    #[cfg(target_os = "macos")]
    if try_pipe("pbcopy", &[], text) {
        return Ok(CopyMethod::System("pbcopy"));
    }

    #[cfg(target_os = "windows")]
    if try_pipe("clip", &[], text) {
        return Ok(CopyMethod::System("clip"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if try_pipe("wl-copy", &[], text) {
            return Ok(CopyMethod::System("wl-copy"));
        }
        if try_pipe("xclip", &["-selection", "clipboard"], text) {
            return Ok(CopyMethod::System("xclip"));
        }
        if try_pipe("xsel", &["--clipboard", "--input"], text) {
            return Ok(CopyMethod::System("xsel"));
        }
    }

    // Universal terminal fallback (works across SSH / tmux / modern terminals)
    let encoded = STANDARD.encode(text.as_bytes());
    let mut stdout = std::io::stdout();
    write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    stdout.flush()?;
    Ok(CopyMethod::Osc52)
}

fn try_pipe(bin: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(text.as_bytes()).is_err()
    {
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc52_encoding_is_valid_base64() {
        let encoded = STANDARD.encode("https://example.com");
        assert_eq!(encoded, "aHR0cHM6Ly9leGFtcGxlLmNvbQ==");
    }
}
