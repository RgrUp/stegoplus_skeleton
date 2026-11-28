//! 3G-WIN-001: the protected-copy protocol, against a fake clipboard that
//! mimics the Win32 semantics the protocol relies on (formats replaced on
//! set, emptied by EmptyClipboard, a sequence number that increments on
//! every change, open/close, injected failures). Runs on every platform;
//! the real Windows behaviour still needs device verification.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use super::*;

const CF_UNICODETEXT: u32 = 13;

#[derive(Default)]
struct FakeClipboard {
    open: bool,
    formats: BTreeMap<u32, Vec<u8>>,
    seq: u32,
    registry: HashMap<String, u32>,
    /// Every operation, for ordering checks.
    log: Vec<String>,
    fail_open: u32,
    fail_set_format: Option<String>,
    fail_set_text: bool,
    fail_empty: bool,
    fail_register: Option<String>,
    /// Extra bytes returned by get_data (GlobalSize rounding).
    padding: usize,
    seq_unavailable: bool,
}

impl FakeClipboard {
    fn name(&self, format: u32) -> String {
        if format == CF_UNICODETEXT {
            return "TEXT".into();
        }
        self.registry
            .iter()
            .find(|(_, &id)| id == format)
            .map(|(n, _)| n.clone())
            .unwrap_or_default()
    }
    fn has(&self, name: &str) -> bool {
        self.registry
            .get(name)
            .is_some_and(|id| self.formats.contains_key(id))
    }
    fn text(&self) -> Option<String> {
        self.formats
            .get(&CF_UNICODETEXT)
            .map(|b| String::from_utf8(b.clone()).unwrap())
    }
    /// Another program replaces the clipboard (EmptyClipboard + set).
    fn other_app_copies(&mut self, text: &str) {
        self.formats.clear();
        self.formats
            .insert(CF_UNICODETEXT, text.as_bytes().to_vec());
        self.seq += 2;
    }
}

impl ClipboardBackend for FakeClipboard {
    fn open(&mut self) -> Result<(), ()> {
        assert!(!self.open, "opened twice");
        if self.fail_open > 0 {
            self.fail_open -= 1;
            return Err(());
        }
        self.open = true;
        self.log.push("open".into());
        Ok(())
    }
    fn close(&mut self) {
        assert!(self.open, "closed while not open");
        self.open = false;
        self.log.push("close".into());
    }
    fn empty(&mut self) -> Result<(), ()> {
        assert!(self.open);
        if self.fail_empty {
            return Err(());
        }
        self.formats.clear();
        self.seq += 1;
        self.log.push("empty".into());
        Ok(())
    }
    fn register(&mut self, name: &str) -> Option<u32> {
        if self.fail_register.as_deref() == Some(name) {
            return None;
        }
        let next = 0xC000 + self.registry.len() as u32;
        Some(*self.registry.entry(name.to_string()).or_insert(next))
    }
    fn set_data(&mut self, format: u32, data: &[u8]) -> Result<(), ()> {
        assert!(self.open, "set without open clipboard");
        let name = self.name(format);
        if self.fail_set_format.as_deref() == Some(name.as_str()) {
            return Err(());
        }
        self.formats.insert(format, data.to_vec());
        self.seq += 1;
        self.log.push(format!("set {name}"));
        Ok(())
    }
    fn set_text(&mut self, text: &str) -> Result<(), ()> {
        assert!(self.open, "set without open clipboard");
        if self.fail_set_text {
            return Err(());
        }
        self.formats
            .insert(CF_UNICODETEXT, text.as_bytes().to_vec());
        self.seq += 1;
        self.log.push("set TEXT".into());
        Ok(())
    }
    fn get_data(&mut self, format: u32) -> Option<Vec<u8>> {
        assert!(self.open, "read without open clipboard");
        let mut data = self.formats.get(&format)?.clone();
        data.extend(std::iter::repeat(0xAB).take(self.padding));
        Some(data)
    }
    fn seq(&self) -> Option<u32> {
        (!self.seq_unavailable).then_some(self.seq)
    }
}

const SECRET: &str = "SYNTHETIC-CLIPBOARD-SECRET";
const NONCE: [u8; 16] = [7; 16];

#[test]
fn markers_and_token_are_placed_before_the_text_in_one_session() {
    let mut cb = FakeClipboard::default();
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    assert_eq!(
        cb.log,
        vec![
            "open",
            "empty",
            &format!("set {EXCLUDE_FROM_MONITOR}"),
            &format!("set {CAN_INCLUDE_IN_HISTORY}"),
            &format!("set {CAN_UPLOAD_TO_CLOUD}"),
            &format!("set {TOKEN_FORMAT}"),
            "set TEXT",
            "close",
        ]
    );
    assert_eq!(cb.text().as_deref(), Some(SECRET));
    for name in [CAN_INCLUDE_IN_HISTORY, CAN_UPLOAD_TO_CLOUD] {
        assert_eq!(
            cb.formats[&cb.registry[name]],
            0u32.to_le_bytes(),
            "{name} = DWORD 0"
        );
    }
    assert!(cb.has(EXCLUDE_FROM_MONITOR));
    assert_eq!(
        token.seq,
        Some(cb.seq),
        "sequence number recorded after closing"
    );
    assert!(!cb.open);
}

#[test]
fn any_failure_before_the_text_leaves_no_secret_and_an_empty_clipboard() {
    for failing in [
        EXCLUDE_FROM_MONITOR,
        CAN_INCLUDE_IN_HISTORY,
        CAN_UPLOAD_TO_CLOUD,
        TOKEN_FORMAT,
    ] {
        // Failing set.
        let mut cb = FakeClipboard::default();
        cb.other_app_copies("previous");
        cb.fail_set_format = Some(failing.into());
        assert!(protected_copy(&mut cb, SECRET, NONCE).is_err(), "{failing}");
        assert!(
            cb.formats.is_empty(),
            "nothing left after failing {failing}: {:?}",
            cb.log
        );
        assert!(
            !cb.log.contains(&"set TEXT".to_string()),
            "text never placed"
        );
        assert!(!cb.open);

        // Failing registration.
        let mut cb = FakeClipboard {
            fail_register: Some(failing.into()),
            ..Default::default()
        };
        assert!(protected_copy(&mut cb, SECRET, NONCE).is_err());
        assert!(cb.text().is_none() && cb.formats.is_empty());
        assert!(!cb.open);
    }
}

#[test]
fn failing_text_or_open_leaves_nothing_behind() {
    let mut cb = FakeClipboard {
        fail_set_text: true,
        ..Default::default()
    };
    assert!(protected_copy(&mut cb, SECRET, NONCE).is_err());
    assert!(cb.formats.is_empty(), "markers removed too");
    assert!(!cb.open);

    // Clipboard busy: nothing is changed, the other app's content stays.
    let mut cb = FakeClipboard::default();
    cb.other_app_copies("someone else's text");
    cb.fail_open = 1;
    assert!(protected_copy(&mut cb, SECRET, NONCE).is_err());
    assert_eq!(cb.text().as_deref(), Some("someone else's text"));
}

#[test]
fn failing_empty_before_markers_still_never_places_the_text() {
    let mut cb = FakeClipboard::default();
    cb.other_app_copies("previous");
    cb.fail_empty = true;
    assert!(protected_copy(&mut cb, SECRET, NONCE).is_err());
    assert_ne!(cb.text().as_deref(), Some(SECRET));
    assert!(!cb.open);
}

#[test]
fn clear_empties_our_copy_without_writing_a_blank_entry() {
    let mut cb = FakeClipboard::default();
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.log.clear();
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::Cleared);
    assert!(cb.formats.is_empty());
    assert_eq!(
        cb.log,
        vec!["open", "empty", "close"],
        "emptied, not overwritten"
    );
}

#[test]
fn clear_leaves_other_programs_content_alone() {
    let mut cb = FakeClipboard::default();
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.other_app_copies("copied later by the user");
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::NotOurs);
    assert_eq!(cb.text().as_deref(), Some("copied later by the user"));
}

#[test]
fn write_between_our_close_and_seq_read_is_never_wiped() {
    // Simulates another program writing right after our close, before the
    // sequence number was read: the recorded seq then belongs to that
    // program, but its content lacks our token.
    let mut cb = FakeClipboard::default();
    let mut token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.other_app_copies("raced in");
    token.seq = cb.seq();
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::NotOurs);
    assert_eq!(cb.text().as_deref(), Some("raced in"));
}

#[test]
fn newer_copy_is_not_cleared_by_an_older_timer() {
    let mut cb = FakeClipboard::default();
    let first = protected_copy(&mut cb, "first-secret", [1; 16]).unwrap();
    let second = protected_copy(&mut cb, "second-secret", [2; 16]).unwrap();
    assert_eq!(clear_if_ours(&mut cb, &first), ClearOutcome::NotOurs);
    assert_eq!(cb.text().as_deref(), Some("second-secret"));
    assert_eq!(clear_if_ours(&mut cb, &second), ClearOutcome::Cleared);
}

#[test]
fn token_check_tolerates_allocation_padding_and_missing_sequence_numbers() {
    let mut cb = FakeClipboard {
        padding: 12,
        ..Default::default()
    };
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::Cleared);

    // No sequence numbers (no window-station access): the token alone decides.
    let mut cb = FakeClipboard {
        seq_unavailable: true,
        ..Default::default()
    };
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    assert_eq!(token.seq, None);
    cb.formats.clear();
    cb.formats.insert(CF_UNICODETEXT, b"other".to_vec());
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::NotOurs);
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::Cleared);
}

#[test]
fn in_place_modification_is_left_alone() {
    // A program that changes the clipboard without emptying it bumps the
    // sequence number: treated as not ours (its data is preserved; our
    // markers stay with the item).
    let mut cb = FakeClipboard::default();
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.open().unwrap();
    cb.set_data(0xBEEF, b"added by another program").unwrap();
    cb.close();
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::NotOurs);
    assert!(cb.formats.contains_key(&0xBEEF));
}

#[test]
fn busy_clipboard_is_retried_and_failures_reported() {
    let mut cb = FakeClipboard::default();
    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.fail_open = 2;
    assert_eq!(
        clear_with_retries(&mut cb, &token, 5, Duration::from_millis(1)),
        ClearOutcome::Cleared
    );

    let token = protected_copy(&mut cb, SECRET, NONCE).unwrap();
    cb.fail_open = 10;
    assert_eq!(
        clear_with_retries(&mut cb, &token, 3, Duration::from_millis(1)),
        ClearOutcome::Failed
    );
    assert_eq!(
        cb.text().as_deref(),
        Some(SECRET),
        "unchanged when it could not be opened"
    );

    cb.fail_open = 0;
    cb.fail_empty = true;
    assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::Failed);
    assert!(!cb.open, "always closed");
}

#[test]
fn notices_and_errors_never_contain_the_secret() {
    assert!(!PROTECTED_COPY_FAILED.contains(SECRET));
    let notice = copy_notice(30);
    assert!(notice.contains("30 seconds"));
}

/// Real Win32 clipboard checks. Ignored by default because they overwrite
/// the clipboard of whoever runs them; run on Windows with
/// `cargo test secure_clipboard -- --ignored --test-threads=1`.
/// They check what this program can observe (formats present, sequence
/// numbers, preservation); whether Win+V and cloud sync honour the
/// markers still needs the manual checklist.
#[cfg(windows)]
mod windows_real {
    use super::super::windows_backend::WinClipboard;
    use super::super::*;
    use clipboard_win::raw;

    fn with_open<T>(f: impl FnOnce() -> T) -> T {
        let mut cb = WinClipboard;
        cb.open().expect("open clipboard");
        let out = f();
        cb.close();
        out
    }

    fn current_text() -> Option<String> {
        with_open(|| {
            let mut out = Vec::new();
            raw::get_string(&mut out).ok()?;
            String::from_utf8(out).ok()
        })
    }

    fn format_present(name: &str) -> bool {
        let id = raw::register_format(name).unwrap().get();
        with_open(|| raw::is_format_avail(id))
    }

    #[test]
    #[ignore = "overwrites the real clipboard"]
    fn real_protected_copy_places_markers_text_and_clears() {
        let mut cb = WinClipboard;
        let token =
            protected_copy(&mut cb, "SYNTHETIC-WIN-SECRET", [9; 16]).expect("protected copy");
        assert_eq!(current_text().as_deref(), Some("SYNTHETIC-WIN-SECRET"));
        for name in [
            EXCLUDE_FROM_MONITOR,
            CAN_INCLUDE_IN_HISTORY,
            CAN_UPLOAD_TO_CLOUD,
            TOKEN_FORMAT,
        ] {
            assert!(format_present(name), "{name} present");
        }
        assert_eq!(
            token.seq,
            cb.seq(),
            "reading does not change the sequence number"
        );
        assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::Cleared);
        assert!(current_text().is_none(), "emptied, no blank text entry");
    }

    #[test]
    #[ignore = "overwrites the real clipboard"]
    fn real_clear_preserves_text_copied_afterwards() {
        let mut cb = WinClipboard;
        let token =
            protected_copy(&mut cb, "SYNTHETIC-WIN-SECRET", [8; 16]).expect("protected copy");
        clipboard_win::set_clipboard_string("ordinary text copied later").expect("plain copy");
        assert_eq!(clear_if_ours(&mut cb, &token), ClearOutcome::NotOurs);
        assert_eq!(
            current_text().as_deref(),
            Some("ordinary text copied later")
        );
        assert!(!format_present(TOKEN_FORMAT));
    }
}
