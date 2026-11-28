# 3G-WIN-001: Windows clipboard history retained passwords

- **Branch:** `feature/stegoplus-3g-windows-clipboard`, from the verified Phase 3F checkpoint `868dc45`. `master` is untouched at `ae351ef`.
- **Not pushed, merged or deployed.** No other Phase 3G work was done.
- **Status: LOCAL WINDOWS FIX ACCEPTED (2026-11-28); CLOUD SYNC UNVERIFIED.** The owner reported 7 of 8 device checks passing. Cloud clipboard sync (checklist step 8) has not been tested and is **not** claimed to be protected. See [Acceptance record](#acceptance-record).

## Problem

Desktop **Copy Password** used `arboard::set_text`, which places plain text only. Windows clipboard history (Win+V), and cloud clipboard sync if enabled, therefore kept the password. The 30-second "clear" wrote an empty string, which added a blank entry and left the history item in place.

## What changed

New module `apps/stegoplus_desktop/src-tauri/src/secure_clipboard.rs`, used by **every** desktop secret copy:
- vault Copy Password
- Hide card "Copy Password"
- Reveal card "Copy Revealed"
- the generic `copy_to_clipboard` command, not used by the page, now treated as a secret with a 30 s clear

**Windows protected copy:** one clipboard session, using `clipboard-win` 5.4.1, the backend `arboard` already uses (no new package):
1. open (with retries) and empty
2. place the documented markers (Microsoft, [Clipboard Formats → Cloud Clipboard and Clipboard History Formats](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats)):
   - `ExcludeClipboardContentFromMonitorProcessing`
   - `CanIncludeInClipboardHistory` = DWORD 0
   - `CanUploadToCloudClipboard` = DWORD 0
3. place a private per-copy token, `StegoPlus.ProtectedCopyToken` (16 random bytes)
4. **only then** place the text
5. close, then record the clipboard sequence number

**Fail closed:** if any registration or write fails, the clipboard is emptied before closing. The text is placed last, so it's never on the clipboard without its markers. The user sees *"Protected copy isn't available right now, so nothing was copied…"*. There is no unprotected fallback.

**Clearing (timer and exit):**
- **When:** the vault clears after 30 s. The Hide/Reveal buttons keep their 15 s default.
- **Check:** while holding the clipboard open, so nothing can change in between, it empties the clipboard only if
  - the sequence number still equals the one recorded after the copy, and
  - our token is still present.
- **Why a token as well as the sequence number:** the number is read after closing, because whether closing changes it isn't documented. If another program writes in that instant, the token check refuses, so its content is never wiped.
- **No blank entry:** the clipboard is emptied with `EmptyClipboard`, not overwritten with an empty string.
- **Busy clipboard:** retried 10 × 200 ms.
- **Content from other programs** is never touched. That includes a newer copy, text copied later, and in-place additions.
- **Exit:** `tauri::RunEvent::Exit` clears the last protected copy if it's still ours. Before, a pending timer died with the process and the password stayed on the clipboard.

**macOS and Linux:** unchanged behaviour (`arboard` set, owner kept alive, compare and clear). One small difference: the Hide/Reveal copy buttons now share that path, which keeps the clipboard owner alive until the clear. Before, they dropped it straight away, which on Linux can make the copied text disappear early. There is no exit clear on these platforms, as before.

**Other:**
- The Rust side no longer clones the password before copying; callers wipe their copy after the call.
- The copy notice on Windows says the markers are a request, not a guarantee.

**Files:**
- `src-tauri/src/secure_clipboard.rs` and `secure_clipboard_tests.rs` (new)
- `src-tauri/src/main.rs`: copy commands, exit hook
- `src-tauri/Cargo.toml`: `[target.'cfg(windows)'.dependencies] clipboard-win`
- `src-tauri/Cargo.lock`: one line in the app's dependency list, no new package
- this document

The core, CLI, iOS app, vault format, encryption and the desktop page are unchanged.

## Race review

| Concern | Handling |
|---|---|
| Marker order | All markers and the token precede the text in the same open/close session. Assumption to verify: Windows evaluates history and sync when the clipboard is closed, so order within the session doesn't matter. Device-verify (checklist steps 2–3). |
| Sequence number read after close | Another program writing in that instant gives us its number, but its content lacks our token → never cleared (tested). |
| Sequence number read before close (rejected) | If closing increments the number, we would never clear our own copy. |
| Check-then-clear gap | The check and `EmptyClipboard` happen while we hold the clipboard open, and other programs can't write meanwhile. |
| Several copies or timers | Each copy has its own token; an older timer never clears a newer copy (tested). |
| Exit versus a pending timer | Both use the same check and can't clear someone else's content. Exit takes the last token; a timer that finds the copy already cleared does nothing. |
| `GetClipboardSequenceNumber` unavailable (no window-station access) | Falls back to the token alone (tested). |
| `GlobalSize` rounding | The token is compared as a prefix (tested). |
| `OpenClipboard(NULL)` then `EmptyClipboard` | Same pattern as `arboard`, which already works on your Windows machine. If `SetClipboardData` ever fails because of it, the copy fails closed. |
| In-place modification by another program | Sequence number changes → not cleared. That program's data is kept, and our markers stay with the item. |

## Tests

Rust 1.89.0, Docker.

| Check | Result |
|---|---|
| Linux `cargo test` (desktop) | **19 passed:** 12 new clipboard-protocol tests and the 7 existing vault tests |
| Linux `cargo clippy --all-targets` / `cargo build` | Only the existing diceware warning (`main.rs:153`, from before 3F); builds |
| **Windows** `cargo clippy --target x86_64-pc-windows-gnu --all-targets` | Passes. The real Windows backend and the ignored real-clipboard tests type-check against `clipboard-win` 5.4.1. Only the same existing warning. |
| Windows link (MinGW) | **Not linked:** MinGW's `ld` hits "export ordinal too large" on the Tauri `cdylib` library target (a known GNU-toolchain limit; `lib.rs` is unchanged). Release builds on Windows use MSVC, so build and run on Windows (below). |
| `rustfmt --check` (new files), `git diff --check` | Clean |

The 12 protocol tests use a fake clipboard with Win32-like semantics:
- marker → token → text order in one session
- failure at every step leaves nothing and never places the text
- a busy clipboard leaves the other program's content
- the clear empties without a blank entry
- content copied later is preserved
- a write racing in between is never wiped
- an older timer never clears a newer copy
- padding and missing sequence numbers are handled
- in-place modification is left alone
- retries and failure reporting work
- messages never contain the secret

**Windows-only real-clipboard tests**, ignored by default because they overwrite your clipboard: `cargo test secure_clipboard -- --ignored --test-threads=1`. They check that the markers, token and text are present, the clear empties it, and later text is preserved.

## Limitations

- **Requests, not guarantees.** The markers ask Windows' history and cloud sync not to keep the item.
  - Third-party clipboard managers may ignore them.
  - Remote-desktop clipboard redirection and monitoring software or malware may ignore them.
  - Any program can read the current clipboard while the secret is on it, for up to 30 s (15 s for Hide/Reveal).
- **Older Windows versions** (before Windows 10 1809) have no clipboard history. The markers are harmless there.
- **Entries already in Win+V** from earlier testing are not removed. Delete them by hand (Win+V → … → Delete), or clear the history.
- **Exit clear covers normal exit only;** a crash, a kill or power loss can't clear.
- **The private token's format name** reveals to clipboard-inspecting tools that StegoPlus made the copy.
- The `ttl_ms` that the page passes for Hide/Reveal is ignored by Tauri, whose argument naming expects `ttlMs`, so the 15 s default applies. This is unchanged.

## Windows manual acceptance

**Setup:**
- Build on Windows with the MSVC toolchain (`npm run tauri build`, or `cargo build` in `apps/stegoplus_desktop/src-tauri`).
- Use a synthetic vault and synthetic passwords only.
- Delete any old StegoPlus entries from Win+V first.

1. **History on** (Settings → System → Clipboard → Clipboard history). Unlock the vault and click Copy Password, then paste with Ctrl+V into Notepad. **Expected:** it pastes.
2. Press Win+V. **Expected:** no new entry for the password.
3. Wait more than 30 s, then paste again. **Expected:** nothing pastes. In Win+V there's no password and no new blank entry.
4. **History off:** copy, paste, and confirm the 30 s clear still works.
5. Copy a password, then copy some other text within 30 s. **Expected:** after 30 s the other text still pastes, and its Win+V entry is intact.
6. Copy password A, then password B, about 10 s apart. **Expected:** B isn't cleared early by A's timer, and B is cleared about 30 s after it was copied.
7. Copy a password, then quit StegoPlus within 30 s. **Expected:** the clipboard is empty after exit.
8. **Cloud sync** (Settings → Clipboard → Sync across devices; needs a second signed-in device). **Expected:** the password doesn't arrive.
9. **Hide card:** Generate 28-char Password → Copy Password. **Reveal card:** Reveal a message → Copy Revealed. **Expected:** same as steps 1–3, with 15 s clears.
10. **Fail closed:** while another program holds the clipboard open (hard to arrange), or via a test build with a forced failure, click Copy. **Expected:** the "Protected copy isn't available…" message, and the clipboard is left unchanged or empty.
11. **Optional:** run the ignored real-clipboard tests listed above.
12. **macOS/Linux regression,** when available: copy, paste and the 30 s clear behave as before.

Record steps 2, 3 and 8 explicitly. They are the device-only confirmation that Windows honours the markers.

## Acceptance record

- **Date:** 2026-11-28. **Commit tested:** `05c9ea8`. **Device:** Windows 11 Home, version 26H2, OS build 26300.9974; built with `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1.
- **Result:** 7 of 8 checks pass. The owner accepts the local Windows clipboard fix: the Win+V history exclusion, timed clearing, preserving other programs' content, and the exit clear.
- **Unverified:** cloud clipboard sync (step 8), because no second signed-in device was tested. Until it is tested, treat the `CanUploadToCloudClipboard` marker as untested. Users who need that assurance should turn off "Sync across devices".
- **Phase 3G summary:** see [STEGOPLUS_3G_HANDOFF.md](STEGOPLUS_3G_HANDOFF.md).
- **Not covered by this protection:** third-party clipboard managers, and endpoint monitoring software or malware. These may ignore the markers or read the clipboard while the secret is on it. The limitations above still apply.
