# StegoPlus Phase 3F Handoff: Desktop and CLI Vault Integration

- **Branch:** `feature/stegoplus-3f-desktop-cli`, created from the verified Phase 3E checkpoint `d409cd3`. `master` is untouched at `ae351ef`.
- **Nothing has been pushed, merged or deployed.** Phase 3G has not been started.
- **Untracked files left untouched:** `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`
- **The desktop app has not been launched,** because there's no display here. It was compiled and its vault backend unit-tested on Linux; see "What remains untested".

## Commits (local only)

| Commit | Sub-phase |
|---|---|
| `48c0c14` | **3F-1:** never reveal a credential vault as a message (core, desktop, CLI) |
| `5d19a2b` | **3F-2:** shared `VaultSession`, desktop password vault (backend and UI) |
| *(the commit adding this file)* | **3F-3:** CLI vault commands, debug-output fix, synthetic fixtures, this handoff |

## Architecture

```
            iOS (Swift)            Desktop (Tauri)                 CLI (clap)
                │                       │                              │
     C FFI (ffi_vault.rs)     desktop_vault.rs (policy:        main.rs (one command =
                │             save-first, unsaved state,       open → change → save)
                │             copy gating, export)                     │
                └───────────────┬───────┴──────────────────────────────┘
                     stegoplus_core::vault::VaultSession            (new in 3F-2)
                                │
         persist.rs (3C: fingerprint, lock, verified atomic replace, .bak, restore)
         image.rs / codec.rs (VLT1)  ·  stego.rs (LSB)  ·  crypto.rs (AES-GCM + scrypt)
         generators (28-char password, 6-word EFF passphrase)
```

- **One session implementation.** `VaultSession` (core) holds:
  - the path
  - the zeroizing master passphrase
  - the decrypted vault
  - the fingerprint
  - the cover used for re-embedding
  - the load source (primary or backup)

  It wraps the Phase 3C persistence functions. The iOS C interface now uses it internally, so its behaviour is unchanged and all 12 FFI tests pass. Desktop and CLI call it directly.
- **No duplicated cryptography, parsing or file-writing logic.** All front ends use:
  - the same core generators
  - the same persistence API: stale-write fingerprint check, exclusive lock, verified atomic replace, encrypted `.bak`, quarantine on restore
  - the same export (`VaultSession::export_to_file`: temp file then rename, never onto the vault, its backup or lock file)
- **Unchanged:** the `VLT1` format, encryption settings and the steganography algorithm.
- **Desktop opens a vault file in place.** As on iOS, saving creates `<name>.bak` and `.<name>.lock` next to it. To move a vault, export it or copy the PNG.

## 3F-1: No plaintext dumps of credential vaults (`48c0c14`)

**Problem.** Every desktop and CLI Reveal path ran `stego::reveal_file`, which wrote any decrypted payload to a file:
- the CLI wrote `revealed.bin`
- the desktop wrote a temp `stegoplus_revealed_<pid>.bin` and read it back

Revealing a vault photo with its passphrase therefore wrote every credential to disk in plaintext. Desktop Hide also wrote the plaintext message to a temp file.

**Fix (core):**
- `stego::is_credential_vault_payload`: the `VLT1` magic plus a NUL byte, checked **after** authenticated (AES-GCM) decryption. Text messages contain no NUL, and a message that merely starts with "VLT1" is still revealed.
- `CredentialVaultPayload`, a typed error front ends can detect.
- `reveal_message_png` and `reveal_message_from_path` reveal **in memory** and refuse vault payloads, wiping them via `Zeroizing`.
- `reveal_file`:
  - decrypts and checks first, so a vault, a wrong passphrase or a damaged image never creates the output file
  - removes a partially written new file if the write fails
  - never removes a file that already existed
- `hide_bytes` hides from memory. `hide_file` now uses it.
- Message Hide refuses a serialized vault payload, so legacy Hide can't produce a vault-like message.
- `extract_and_decrypt_png` and the iOS FFI are unchanged. iOS has had its own Swift-side guard since 3E.

**Fix (front ends):**
- Desktop Reveal and Hide no longer use temp files. A vault shows "This image is a StegoPlus password vault … Its contents were not revealed or saved anywhere."
- CLI `reveal` refuses a vault with a clear message and writes nothing.
- Ordinary message Hide/Reveal, including Reveal output files the user asks for, works as before.

**Tests:**
- 7 core regression tests (`stego_message_tests.rs`):
  - detection
  - no output or temp files for vaults, wrong passphrases and damaged images
  - ordinary messages, including binary and "VLT1"-text messages
  - the Hide guard
  - an existing file is never removed
- 2 CLI binary tests (`tests/reveal_guard.rs`).

## 3F-2: Desktop password vault (`5d19a2b`)

**Core:** `vault::session::VaultSession` and `SessionError`:
- `create`, `open`, `save`, `reload`, `restore_backup`
- `export_image`, `export_to_file`
- `vault` / `vault_mut`

`ffi_vault.rs` now wraps it, with the same codes and semantics. 4 new session tests.

**Desktop backend** (`src-tauri/src/desktop_vault.rs`, Tauri-free and unit-tested), mirroring iOS policy:
- **Create:**
  - from a PNG (checked: PNG signature, 64 MiB limit, at least 60 KB of capacity, about 512 × 512, the same minimum as iOS)
  - never over an existing file
  - empty passphrases refused
- **Open:**
  - wrong passphrase, missing or damaged file give a generic "could not unlock"
  - falls back to the backup **read-only**, with Restore
- **Save first:**
  - every add, edit and delete saves immediately
  - an item added or given a new password is *unsaved* until a save succeeds
  - `password_for_copy` refuses unsaved items
  - a failed save keeps the change in memory, marked unsaved, with Try Saving Again / Discard
  - the file keeps the previous version, so a saved credential is never overwritten by a failed edit
- **Conflicts:** another program or device saved since the vault was opened → nothing written, the conflict is reported, and Discard reloads the newer version.
- **Edit:** changes only the fields that differ. An empty password keeps the current one.
- **Export:**
  - byte-for-byte through the core
  - refused while anything is unsaved or the vault is open from its backup
  - refused onto the vault, its `.bak` or its lock file
  - the message explains the export is a separate copy
- **Summaries:** never contain secrets. Ids travel as strings, because 64-bit random ids exceed JavaScript's exact integer range.
- **User-facing errors:** never contain field values.

**Tauri commands** (`main.rs`):
- `vault_create` / `open` / `lock` / `status` / `list` / `reveal` / `copy_password` / `add` / `update` / `delete` / `retry_save` / `discard_changes` / `restore_backup` / `export`
- `vault_generate_password` / `passphrase`
- `pick_png`

All vault work runs in `spawn_blocking`, never on the UI thread. One `Mutex<Option<ActiveVault>>` serializes operations; Lock waits for a running save, then drops the session, which wipes it. The clipboard copy keeps the owner alive (needed on Linux) and clears the clipboard after 30 s if it's unchanged.

**Desktop UI** (`dist/index.html`): a **Password Vault** card above the existing Analyze, Hide and Reveal cards, which are unchanged.
- **Open or create:**
  - generate a 6-word EFF passphrase (non-selectable display, plus "I have written this passphrase down"), or type your own with confirmation
- **Vault view:**
  - file name, item count, and saved / NOT SAVED / read-only state
  - Lock
  - backup and unsaved banners with Restore / Try Saving Again / Discard
  - search by service, username or website
  - list table with a "not saved" badge
  - detail pane: Show/Hide Password, Copy Password (disabled until saved), Show Notes, Edit, Delete (confirm)
  - editor with Generate 28-Character Password, Show toggle and save-first guidance
  - Export Vault PNG… with the copy, file-transfer and passphrase explanation
- **Auto-lock** after 10 minutes without activity.
- **Clearing:** Lock clears every field, the list, revealed values and passphrase inputs.
- **Safe rendering:** all values are inserted with `textContent`, never `innerHTML`, so a crafted vault can't inject markup.

**Tests:** 7 desktop backend tests (`desktop_vault_tests.rs`):
- cover checks
- save-first copy
- conflict with discard (the saved password is never overwritten)
- field-only edits and search
- byte-for-byte export with path guards
- backup read-only and restore
- refusing to overwrite on create

## 3F-3: CLI vault commands (the commit adding this handoff)

```
stegoplus_cli generate password|passphrase
stegoplus_cli vault create  <VAULT> --cover <PNG> [--generate-passphrase]
stegoplus_cli vault list    <VAULT> [--search TEXT]
stegoplus_cli vault add     <VAULT> --service S [--username U] [--url W] [--password-prompt] [--notes-prompt]
stegoplus_cli vault update  <VAULT> <ID> [--service S] [--username U] [--url W | --clear-url]
                                         [--generate-password | --password-prompt] [--notes-prompt | --clear-notes]
stegoplus_cli vault delete  <VAULT> <ID> [--yes]
stegoplus_cli vault get     <VAULT> <ID> [--field password|notes]
stegoplus_cli vault export  <VAULT> --out <PATH> [--force]
stegoplus_cli vault check   <VAULT>
stegoplus_cli vault restore <VAULT>
(every vault command also accepts --passphrase-stdin)
```

- **Master passphrase:**
  - prompted on the terminal without echo (`rpassword`)
  - or, with `--passphrase-stdin`, read from stdin, one secret per line: master passphrase, then the new password, then notes
  - never a command-line argument for vault commands
- **No secret printed by default:**
  - `list` shows id, service, username and website
  - `add` generates and saves a 28-character password **without printing it**
  - only `vault get` prints a secret, with a stderr warning about scrollback, recording, redirection and clipboard tools
  - `generate` prints by design
  - `create --generate-passphrase` shows the new master passphrase once, on **stderr**
- **Save first by construction:** each command opens, changes, saves and exits. A password can be retrieved only after the save succeeded.
- **Failures** print a clear message and write nothing:
  - conflict (rerun)
  - lock held
  - wrong passphrase
  - read-only backup (run `vault restore`)
  - unknown id
- **No plaintext temp files:** vault contents stay in memory.
- `delete` asks for confirmation on a terminal, or needs `--yes`.
- Legacy `hide` and `reveal` now accept the passphrase as an **optional** argument; omit it to be prompted without echo. The old form still works.

**Fixed while testing:** the core's debug tracing (`dprintln!`: nonce, salt, payload length) printed to **stdout** in every debug build. It mixed into CLI output, for example in front of a password printed by `vault get`. It now prints only to stderr, and only when `STEGOPLUS_DEBUG` is set in a debug build. Release builds never printed it.

**Tests:** 6 CLI binary tests (`tests/vault_cli.rs`):
- generators
- full workflow: no secret in list/add output; get, update with stdin secrets, search, delete with `--yes`; no stray files
- byte-for-byte export with `--force` and vault-path guards; the copy opens on its own
- clear errors that write nothing, including no-terminal and too-small pictures
- backup read-only, then restore
- a generated master passphrase that is shown only on stderr and works

**Synthetic cross-platform fixtures for Phase 3G:** `fixtures/portable-vault-v1/`
- `vault.png`: 3 synthetic items, including Unicode and multi-line notes
- `message.png`: an ordinary message
- `expected.json`
- `README.md`
- the published synthetic passphrase

`crates/stegoplus_core/tests/portable_fixtures.rs` checks on every run that the committed files open with the current reader, export byte-identically, and that Reveal refuses the vault but reveals the message.

## Test results (Rust 1.89.0, Docker)

All runs used `rust:1.89` (rustc 1.89.0), with `--locked`. The desktop runs used the same image plus the GTK/WebKit dev packages, in a disposable container; nothing was installed on the host.

| Check | Result |
|---|---|
| `cargo test -p stegoplus_core` (unit) | **152 passed, 0 failed** (141 before 3F, plus 7 Reveal-guard and 4 session tests) |
| `cargo test -p stegoplus_core --test portable_fixtures` | 1 passed (the fixture generator is ignored on purpose) |
| Focused: `--lib ffi` / `vault::persist_tests` / `session` / `message_tests` | 22 / 27 / 9 / 7 passed. FFI behaviour is unchanged after the refactor, and the 3C persistence guarantees are intact. |
| `cargo test -p stegoplus_cli` | **8 passed** (2 Reveal-guard, 6 vault command tests). Run twice after the test-helper fix. |
| Desktop `cargo test` (`src-tauri`) | **7 passed** |
| `cargo build --workspace` and desktop `cargo build` | Both build |
| `cargo clippy --workspace --all-targets` | Only the 3 existing warnings in `stego.rs`; nothing in 3F code |
| Desktop `cargo clippy --all-targets` | 1 existing warning (`main.rs` diceware loop, from before 3F); nothing in 3F code |
| `rustfmt --check` | Clean for every file created or rewritten in 3F. The rest of the workspace already differed from default rustfmt before 3F, so it was left alone to avoid unrelated churn. |
| Page script | `node --check` passes, and every element id the script uses exists |
| Hide/Reveal regression | Existing core stego tests pass, plus the new tests for ordinary messages through file, path and in-memory APIs, and the CLI hide/reveal binary test |
| Byte-for-byte PNG compatibility | Core session, desktop and CLI export tests, plus the committed fixtures |
| Backup, restore, stale session and conflict | Session, desktop, CLI and existing FFI/persistence tests |
| `git diff --check` | Clean |

**Verification notes:**
- An earlier run reported stale compile errors. `cp -a` preserved file timestamps, so Cargo treated old build outputs as up to date. All final runs copy the source with fresh timestamps.
- One CLI test once hit a broken pipe, because the command exited before reading its stdin. That was a test-harness race, now fixed.

## Files changed

| Area | Files |
|---|---|
| Core | `stego.rs` (guard, in-memory reveal/hide, debug macro), `stego_message_tests.rs` (new), `vault/session.rs` and `vault/session_tests.rs` (new), `vault/mod.rs`, `lib.rs`, `ffi_vault.rs` (wraps `VaultSession`), `tests/portable_fixtures.rs` (new) |
| Desktop | `src-tauri/src/main.rs` (Reveal/Hide in memory, vault commands), `src-tauri/src/desktop_vault.rs` and `desktop_vault_tests.rs` (new), `dist/index.html` (Password Vault card), `src-tauri/Cargo.lock` (+1 line: `sha2`, needed by the core since 3C) |
| CLI | `src/main.rs` (vault and generate commands, optional prompted passphrase), `Cargo.toml` (`rpassword`, `zeroize`; dev: `image`), `tests/reveal_guard.rs` and `tests/vault_cli.rs` (new) |
| Workspace | `Cargo.lock` (adds `rpassword` 7.5.5 and `rtoolbox` 0.0.6; `image` listed for the CLI) |
| Fixtures and docs | `fixtures/portable-vault-v1/*`, this handoff |

## Known security limitations

1. **JavaScript and WebView memory:** a revealed password, notes and typed passphrases exist as JS strings and can't be wiped. They're cleared from the page on hide, lock and auto-lock. Rust-side copies are zeroized where practical; the strings that serde and Tauri pass across the boundary are not.
2. **Desktop CSP is `null`,** carried over from 1.0.1. The vault UI never uses `innerHTML`, but a strict CSP would be defence in depth. Not changed, because it could affect the existing splash and video.
3. **Clipboard:** other apps and clipboard managers or history tools can read a copied password before the 30 s clear. The clear only happens while StegoPlus keeps running, and it's skipped if the clipboard changed. The UI says so.
4. **No lock on minimise or focus loss,** only explicit Lock, the 10-minute idle lock, and quitting. iOS locks on background.
5. **CLI:** `vault get` and `generate` print to stdout by request. `--passphrase-stdin` is for scripts, and the secret source (pipe or file) is the user's responsibility. The prompt reads the controlling terminal.
6. **Legacy `hide`/`reveal` and desktop Hide/Reveal** still take message passphrases in plain fields or arguments; desktop shows them as plain text, as before 3F. Only the prompted form avoids argv. The pre-existing desktop "Generate 28-char Password" and dicephrase buttons in the Hide card still use the desktop's own generator (OS RNG); the vault uses the core generators.
7. **Carried over:**
   - the detectable cleartext stego header (M2)
   - advisory locking only
   - Apple `fsync` without `F_FULLFSYNC`
   - service, username and URL are plain strings in Rust
   - no master-passphrase change
   - quarantine files are never cleaned up
   - copies diverge, with no merge (by design)
8. **Detection boundary:** a *binary* message payload that starts with `VLT1` plus a NUL byte would be refused by message Reveal. It can't be created through the message Hide functions (they refuse it), only by other tools.

## What remains untested

- **Desktop GUI:** never launched here (no display or WebView). Untested:
  - the page in a real Tauri WebView (Windows WebView2, macOS WKWebView, Linux WebKitGTK)
  - native file dialogs
  - clipboard behaviour on each OS
  - auto-lock timing
  - layout
  - packaging (`tauri build`)
- **Verified:** `cargo check`, `cargo build`, `cargo clippy` and the backend unit tests on Linux; the page script parses (`node --check`); every element id it uses exists.
- **Windows-specific:** path handling in dialogs and export, and file locking semantics (the 3C advisory `flock` maps to `LockFileEx`) were not run on Windows.
- **CLI:** run on Linux only. Terminal prompting (`rpassword`) was not exercised interactively; the automated tests use `--passphrase-stdin`.
- **iPhone ↔ desktop round trip:** not run. The fixtures and instructions below are for the owner's manual test.

## Desktop and CLI acceptance checklist

Use synthetic credentials and a throwaway passphrase only.

**Desktop: create and open**
- [ ] Create a vault from a PNG of at least 512 × 512, with a generated 6-word passphrase. Creating requires "I have written this passphrase down". A JPEG or a small PNG gets a clear error.
- [ ] Lock, then Unlock with the passphrase. A wrong passphrase gives the generic error.

**Desktop: items and copying**
- [ ] Add Item has a 28-character password pre-filled. Save → "Saved. Its password can now be copied."
- [ ] Show/Hide Password and Copy Password work. Paste elsewhere, then wait 30 s: the clipboard is cleared if it's unchanged.
- [ ] Search by service, username and website.
- [ ] Edit only the name: the password is unchanged. Edit with Generate: the item is saved and can be copied afterwards.
- [ ] Delete asks for confirmation.

**Desktop: conflicts and backup**
- [ ] Open the same vault in the CLI and `vault add` while the desktop has it open. A desktop edit then shows "Not saved … changed by another program". Copy is disabled for a changed password, and Discard loads the CLI's item.
- [ ] Damage the PNG in a copy of the folder: it opens read-only from the backup, Restore works, and a `.unreadable-*` copy is kept.

**Desktop: export, lock and Hide/Reveal**
- [ ] Export Vault PNG to a new file: it's byte-identical (`sha256sum`) and opens with the same passphrase. Export is disabled while a change is unsaved.
- [ ] Lock clears the list and every field. Idle for 10 minutes: it locks itself.
- [ ] Reveal on a vault photo shows the vault notice and no credentials, and no `.bin` appears in the temp folder.
- [ ] Hide/Reveal of a normal message still works.

**CLI**
- [ ] `vault create IMG.png --cover pic.png` prompts twice without echo.
- [ ] Run `add`, `list`, `get`, `update --generate-password`, `delete`, `export --out copy.png`, `check` and `restore` as above.
- [ ] `stegoplus_cli reveal IMG.png` refuses the vault and creates no `revealed.bin`.

## iPhone ↔ desktop compatibility test

1. **iPhone → desktop:**
   - iPhone: create a vault, add 2 items, and use Export Vault PNG to save it to Files.
   - Transfer the file to the computer **as a file** (AirDrop to a Mac, USB/Finder file sharing, or a cloud drive's file upload), not through Photos or a messenger.
   - Desktop: Open it with the same passphrase. Both items, passwords and notes match.
   - CLI: `vault list` and `vault get` match too.
2. **Desktop → iPhone:**
   - Desktop: add an item, then Export Vault PNG.
   - Copy the file to the iPhone (Files app).
   - iPhone: Library → + → Import from Files, then unlock. The new item is present.
3. **Byte identity:** `sha256sum` of the iPhone export and of the desktop's export of the same unchanged vault must be equal.
4. **Fixtures:** import `fixtures/portable-vault-v1/vault.png` on the iPhone and open it on desktop and CLI with `synthetic fixture passphrase never use`. All three show the 3 items in `expected.json`. Reveal on that file is refused everywhere, and `message.png` reveals its message.
5. **Negative test:** send the PNG through a messenger or Photos and back. Record whether it still opens; failure confirms the "move it as a file" guidance.

## Remaining work for Phase 3G

- Run the compatibility tests above on real devices: iPhone, Windows, macOS and Linux desktop.
- Launch and package the desktop app on Windows, macOS and Linux. Verify dialogs, clipboard and WebView behaviour.
- Decide on a desktop CSP and on locking on minimise or focus loss.
- Optional: make desktop Hide/Reveal passphrase fields masked; show clipboard limitations per OS.
- Optional: migrate the desktop Hide card's generators to the core generators.
- Consider moving the iOS Swift-side vault guard into the C interface, so all front ends share it.
