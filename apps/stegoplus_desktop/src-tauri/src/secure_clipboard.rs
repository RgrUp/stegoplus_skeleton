//! Copying secrets to the clipboard (3G-WIN-001).
//!
//! # Windows
//!
//! A protected copy places, in **one** clipboard session and in this order:
//!
//! 1. the documented exclusion markers (registered formats, see
//!    <https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats>,
//!    "Cloud Clipboard and Clipboard History Formats"):
//!    `ExcludeClipboardContentFromMonitorProcessing` (any data),
//!    `CanIncludeInClipboardHistory` = DWORD 0 and
//!    `CanUploadToCloudClipboard` = DWORD 0;
//! 2. a private token (random per copy) identifying this copy;
//! 3. the text.
//!
//! If any step fails the clipboard is emptied before it is closed, so the
//! secret is never left on the clipboard without its markers (fail closed);
//! the caller reports an error and nothing is copied.
//!
//! The later clear (timer or app exit) empties the clipboard only if, while
//! the clipboard is held open (so nothing else can change it in between),
//! the clipboard sequence number is still the one recorded right after the
//! copy **and** our private token is still there. Anything another
//! application put on the clipboard since is left alone. The clipboard is
//! emptied (`EmptyClipboard`) rather than overwritten with an empty string,
//! so no new blank entry is created.
//!
//! Limits: the markers ask Windows' clipboard history and cloud sync not to
//! keep the item. Third-party clipboard tools may ignore them, and any
//! program can read the current clipboard while the secret is on it.
//! Whether Windows honours markers placed before the text (same session)
//! must be confirmed on a device.
//!
//! # macOS and Linux
//!
//! Unchanged behaviour: `arboard` sets the text, keeps the clipboard owner
//! alive (needed on Linux) and clears it after the delay if it still holds
//! the same text.

// The protocol below is used by the Windows build; other builds only
// compile it for its tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::time::Duration;

#[cfg(windows)]
use std::sync::Mutex;

/// Registered format names (Microsoft documentation, see module docs).
pub const EXCLUDE_FROM_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
pub const CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";
pub const CAN_UPLOAD_TO_CLOUD: &str = "CanUploadToCloudClipboard";
/// Private format holding the per-copy token.
pub const TOKEN_FORMAT: &str = "StegoPlus.ProtectedCopyToken";

/// Serialized DWORD 0: "do not include" / "do not upload".
const DWORD_ZERO: [u8; 4] = 0u32.to_le_bytes();

/// Shown when a protected copy is not possible. Never contains the secret.
pub const PROTECTED_COPY_FAILED: &str =
    "Protected copy isn't available right now, so nothing was copied. \
     Close any program that may be using the clipboard and try again.";

/// The clipboard operations the protocol needs. Implemented with the Win32
/// clipboard on Windows and by a fake in tests.
pub trait ClipboardBackend {
    /// Opens the clipboard (with a few short retries).
    fn open(&mut self) -> Result<(), ()>;
    fn close(&mut self);
    fn empty(&mut self) -> Result<(), ()>;
    fn register(&mut self, name: &str) -> Option<u32>;
    /// Adds `data` in `format` without emptying the clipboard first.
    fn set_data(&mut self, format: u32, data: &[u8]) -> Result<(), ()>;
    /// Adds Unicode text without emptying the clipboard first.
    fn set_text(&mut self, text: &str) -> Result<(), ()>;
    /// Reads `format` (used only for our private token). The returned
    /// buffer may be longer than what was written (allocation rounding).
    fn get_data(&mut self, format: u32) -> Option<Vec<u8>>;
    /// `GetClipboardSequenceNumber`, `None` if unavailable.
    fn seq(&self) -> Option<u32>;
}

/// Identifies one protected copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyToken {
    /// Sequence number read right after the clipboard was closed.
    pub seq: Option<u32>,
    pub nonce: [u8; 16],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// Our copy was still there and has been emptied.
    Cleared,
    /// The clipboard changed since our copy; left untouched.
    NotOurs,
    /// The clipboard could not be opened or emptied.
    Failed,
}

/// Places `text` with the exclusion markers and our token (see module
/// docs). On error the clipboard has been emptied, or was never changed.
pub fn protected_copy<B: ClipboardBackend>(
    b: &mut B,
    text: &str,
    nonce: [u8; 16],
) -> Result<CopyToken, ()> {
    b.open()?;
    let placed = (|| {
        b.empty()?;
        for name in [
            EXCLUDE_FROM_MONITOR,
            CAN_INCLUDE_IN_HISTORY,
            CAN_UPLOAD_TO_CLOUD,
        ] {
            let format = b.register(name).ok_or(())?;
            b.set_data(format, &DWORD_ZERO)?;
        }
        let token_format = b.register(TOKEN_FORMAT).ok_or(())?;
        b.set_data(token_format, &nonce)?;
        // Only now, with every marker in place, the secret itself.
        b.set_text(text)
    })();
    if placed.is_err() {
        // Remove anything placed so far, before anyone else can see it. If
        // even this fails, nothing of the secret was placed (text is last).
        let _ = b.empty();
    }
    b.close();
    placed?;
    // Read after closing: if another program writes in between, the token
    // check at clear time refuses, so its content is never wiped.
    Ok(CopyToken {
        seq: b.seq(),
        nonce,
    })
}

/// Empties the clipboard only if it still holds the copy `token` refers to
/// (same sequence number, when known, and our token present). Checked while
/// the clipboard is held open, so nothing can change in between.
pub fn clear_if_ours<B: ClipboardBackend>(b: &mut B, token: &CopyToken) -> ClearOutcome {
    // Cheap pre-check without opening the clipboard.
    if let (Some(expected), Some(now)) = (token.seq, b.seq()) {
        if expected != now {
            return ClearOutcome::NotOurs;
        }
    }
    if b.open().is_err() {
        return ClearOutcome::Failed;
    }
    let ours = match (token.seq, b.seq()) {
        (Some(expected), Some(now)) if expected != now => false,
        _ => {
            let format = b.register(TOKEN_FORMAT);
            format
                .and_then(|f| b.get_data(f))
                .is_some_and(|data| data.starts_with(&token.nonce))
        }
    };
    let outcome = if !ours {
        ClearOutcome::NotOurs
    } else if b.empty().is_ok() {
        ClearOutcome::Cleared
    } else {
        ClearOutcome::Failed
    };
    b.close();
    outcome
}

/// Retries `clear_if_ours` briefly while the clipboard is busy.
pub fn clear_with_retries<B: ClipboardBackend>(
    b: &mut B,
    token: &CopyToken,
    attempts: u32,
    pause: Duration,
) -> ClearOutcome {
    let mut outcome = ClearOutcome::Failed;
    for i in 0..attempts.max(1) {
        outcome = clear_if_ours(b, token);
        if outcome != ClearOutcome::Failed {
            break;
        }
        if i + 1 < attempts {
            std::thread::sleep(pause);
        }
    }
    outcome
}

/* ---------------- Windows ---------------- */

#[cfg(windows)]
mod windows_backend {
    use super::ClipboardBackend;
    use clipboard_win::{options::NoClear, raw};
    use std::time::Duration;

    /// The Win32 clipboard via `clipboard-win` (the backend `arboard` uses).
    pub struct WinClipboard;

    impl ClipboardBackend for WinClipboard {
        fn open(&mut self) -> Result<(), ()> {
            // Another program often holds the clipboard briefly; retry with
            // short pauses (as Chromium and Firefox do).
            for _ in 0..10 {
                if raw::open().is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(())
        }
        fn close(&mut self) {
            let _ = raw::close();
        }
        fn empty(&mut self) -> Result<(), ()> {
            raw::empty().map_err(|_| ())
        }
        fn register(&mut self, name: &str) -> Option<u32> {
            raw::register_format(name).map(|f| f.get())
        }
        fn set_data(&mut self, format: u32, data: &[u8]) -> Result<(), ()> {
            raw::set_without_clear(format, data).map_err(|_| ())
        }
        fn set_text(&mut self, text: &str) -> Result<(), ()> {
            raw::set_string_with(text, NoClear).map_err(|_| ())
        }
        fn get_data(&mut self, format: u32) -> Option<Vec<u8>> {
            if !raw::is_format_avail(format) {
                return None;
            }
            let mut out = Vec::new();
            raw::get_vec(format, &mut out).ok()?;
            Some(out)
        }
        fn seq(&self) -> Option<u32> {
            raw::seq_num().map(|n| n.get())
        }
    }
}

/// The most recent protected copy, cleared on app exit if still current.
#[cfg(windows)]
static LAST_COPY: Mutex<Option<CopyToken>> = Mutex::new(None);

#[cfg(windows)]
fn random_nonce() -> [u8; 16] {
    use rand::RngCore;
    let mut n = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

/// Copies a secret and clears it after `ttl` if it is still ours.
/// On Windows the copy is protected and fails closed (see module docs).
#[cfg(windows)]
pub fn copy_secret(text: &str, ttl: Duration) -> Result<(), String> {
    let mut clipboard = windows_backend::WinClipboard;
    let token = protected_copy(&mut clipboard, text, random_nonce())
        .map_err(|_| PROTECTED_COPY_FAILED.to_string())?;
    *LAST_COPY.lock().unwrap_or_else(|p| p.into_inner()) = Some(token.clone());
    std::thread::spawn(move || {
        std::thread::sleep(ttl);
        let mut clipboard = windows_backend::WinClipboard;
        let _ = clear_with_retries(&mut clipboard, &token, 10, Duration::from_millis(200));
        let mut last = LAST_COPY.lock().unwrap_or_else(|p| p.into_inner());
        if last.as_ref() == Some(&token) {
            *last = None;
        }
    });
    Ok(())
}

/// On app exit: clears the last protected copy if it is still on the
/// clipboard (a pending timer would otherwise die with the process).
#[cfg(windows)]
pub fn clear_on_exit() {
    let token = LAST_COPY.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some(token) = token {
        let mut clipboard = windows_backend::WinClipboard;
        let _ = clear_with_retries(&mut clipboard, &token, 5, Duration::from_millis(50));
    }
}

/// User-facing notice after a successful copy.
#[cfg(windows)]
pub fn copy_notice(seconds: u64) -> String {
    format!(
        "Password copied. Windows is asked not to keep it in clipboard history or sync it to other devices \
         (other clipboard tools may ignore this). It is cleared after {seconds} seconds if still there; \
         other programs can read it until then."
    )
}

/* ---------------- macOS and Linux (unchanged behaviour) ---------------- */

/// Copies a secret and clears it after `ttl` if the clipboard still holds
/// it. Keeps the clipboard owner alive meanwhile (needed on Linux).
#[cfg(not(windows))]
pub fn copy_secret(text: &str, ttl: Duration) -> Result<(), String> {
    use arboard::Clipboard;
    use zeroize::Zeroize;
    let mut clipboard = Clipboard::new().map_err(|e| format!("Clipboard unavailable ({e})."))?;
    clipboard
        .set_text(text)
        .map_err(|e| format!("Clipboard unavailable ({e})."))?;
    let mut text = text.to_owned();
    std::thread::spawn(move || {
        std::thread::sleep(ttl);
        if let Ok(mut current) = clipboard.get_text() {
            if current == text {
                let _ = clipboard.set_text(String::new());
            }
            current.zeroize();
        }
        text.zeroize();
    });
    Ok(())
}

#[cfg(not(windows))]
pub fn clear_on_exit() {}

#[cfg(not(windows))]
pub fn copy_notice(seconds: u64) -> String {
    format!(
        "Password copied. It is cleared from the clipboard after {seconds} seconds if still there. \
         Other apps and clipboard managers can read it before then."
    )
}

#[cfg(test)]
#[path = "secure_clipboard_tests.rs"]
mod tests;
