# StegoPlus Phase 3D Handoff: iPhone Password Vault

- **Branch:** `feature/stegoplus-3d-ios-vault`. `master` is untouched at `ae351ef`.
- **Nothing has been pushed or merged. No Codemagic build was started. Nothing was installed.**
- **Untracked files left untouched:** `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`

## Commits on this branch (local only)

| Commit | Summary |
|---|---|
| `e0e3ee1` | Phase 3D-1: C interface for the vault and the generators, with 9 FFI tests |
| `8427ba7` | Phase 3D-2: SwiftUI password vault (Library tab, unlock, list/search, detail, editor) |
| `c2202dc` | Phase 3D-3: review fix (minimum vault cover size) and this handoff |
| *(next commit)* | Acceptance corrections D1, S1, S2 (see below) |

## What was built

### 3D-1: native interface (`crates/stegoplus_core/src/ffi_vault.rs`, `include/stegoplus.h`)

13 new functions, plus the existing `stgplus_free`:

| Function | Purpose |
|---|---|
| `stgplus_generate_password` | 28-character password from the existing generator |
| `stgplus_generate_passphrase` | 6-word EFF diceware passphrase from the existing generator |
| `stgplus_vault_create` | New vault photo from a PNG cover and master passphrase; opens a session. Never overwrites. |
| `stgplus_vault_open` | Open and decrypt; falls back to the encrypted backup (flagged, read-only) |
| `stgplus_vault_close` | Lock: drop the session, zeroing the passphrase, passwords and notes |
| `stgplus_vault_list` | Summaries (id, service, username, url, updated_at), with optional search. No secrets. |
| `stgplus_vault_get_secret` | One password or notes value, by id, on request |
| `stgplus_vault_add` / `_update` / `_delete` | In-memory changes (update takes a field mask) |
| `stgplus_vault_save` | Persist through `save_vault_file` with the session fingerprint |
| `stgplus_vault_reload` | Discard in-memory changes and reload from disk |
| `stgplus_vault_restore_backup` | Make the encrypted backup the primary again (Phase 3C restore) |

Nothing here implements cryptography, generation or file writing. Every write goes through the Phase 3C functions.

### 3D-2: SwiftUI (`apps/stegoplus_ios/Sources/`)

- **Library tab** (first tab): a photo grid of the vault photos in `Application Support/Photos/`. The menu offers **New Vault Photo…** (pick a picture from Photos or Files, which is downscaled to 2048 px, then a generated six-word passphrase or your own) and **Import from Files…** (copies the encrypted PNG as-is).
- **Unlock** sheet, then the **Vault** screen: a searchable list (service, username, website), with no passwords shown.
- **Add**: a new 28-character password is generated, with Show and Regenerate.
- **Detail**: Show Password, Copy Password and Show Notes act only on tap and are forgotten when the screen closes.
- **Edit**: the current password is never prefilled. Leaving it empty keeps it; Generate New Password replaces it.
- **Delete** with confirmation, from a swipe or from the detail screen.
- **Lock** button. Backgrounding the app also locks.
- **Hide and Reveal** are unchanged, except that they now clear passphrases (and Reveal's revealed text) when the app goes to the background.

### Files changed

| Area | Files |
|---|---|
| Rust core | `src/ffi_vault.rs` (new), `src/ffi_vault_tests.rs` (new), `src/ffi.rs` (3 helpers made `pub(crate)`), `src/lib.rs`, `src/vault/mod.rs`, `src/vault/persist.rs` (load variants that also return image bytes; no write-path change) |
| C header | `include/stegoplus.h` |
| iOS | New: `VaultCore.swift`, `VaultSession.swift`, `VaultStorage.swift`, `VaultModel.swift`, `LibraryView.swift`, `NewVaultView.swift`, `VaultView.swift`, `PrivacyCover.swift`. Changed: `StegoPlusApp.swift`, `HideView.swift`, `RevealView.swift`, `ImageConversion.swift` (optional `maxPixelSize`, default unchanged), `README.md` |
| Build | `scripts/build-rust-ios.sh` now checks all 16 exported symbols. `project.yml` and `codemagic.yaml` are unchanged. |

## FFI ownership and session model

- **Inputs** are borrowed `(pointer, length)` buffers, never NUL-terminated strings. Credential fields come as a `stgplus_credential_fields` struct of `stgplus_buf`. Text is UTF-8, at most 8192 bytes per field. Every field is validated in place before any secret is copied, so an error path can never drop an unwiped copy.
- **Outputs**: every buffer is Rust-allocated, released exactly once with `stgplus_free` (which zeroes it), and is `(NULL, 0)` on every error. Handle, id and flag outputs are set to 0 on entry.
- **Handles** are opaque `uint64_t` values from a registry, never reused. A handle that is `0`, unknown or closed returns `STGPLUS_ERR_INVALID_HANDLE`, so use after close is a defined error, not undefined behaviour. Calls on one session are serialized by a per-session mutex.
- **A session holds:** the path; the master passphrase in a `Zeroizing` buffer (needed for every save, because the format derives a fresh scrypt key per encryption, so no derived key can be cached); the decrypted `Vault` (passwords and notes in `Zeroizing`); the fingerprint; the cover; and whether it came from the backup.
- **Lock = `stgplus_vault_close`**: the session is removed and dropped, wiping its secrets. Swift calls it from the Lock button, when the vault screen is dismissed, when the app goes to the background, from `VaultSession.deinit` as a safety net, and when an unlock or create finishes after its sheet was cancelled.
- **Swift side:** `VaultSession` is an actor, so every engine call runs off the main thread. The master passphrase goes to Rust once, at unlock or create, and the view clears its field at once. `VaultModel` keeps only summaries. Panics are caught at every export (`STGPLUS_ERR_PANIC`).
- **Error codes** -5 to -12 are new (`INVALID_HANDLE`, `CONFLICT`, `LOCKED`, `NOT_FOUND`, `ALREADY_EXISTS`, `IO`, `IMAGE`, `REFUSED`). A wrong passphrase and a damaged image both stay at -3, deliberately not distinguished. No error carries field text, and nothing logs.

## Persistence and conflict handling

- Add, edit and delete change memory, and the app then saves at once with `stgplus_vault_save`, which calls `save_vault_file` with the session fingerprint. All the Phase 3C guarantees apply unchanged: exclusive lock, fingerprint re-checks, verified temp file, atomic rename, and an encrypted `.bak` of the previous version.
- **Conflict** (the photo changed since it was opened): nothing is written and the change stays in memory. The app offers **Discard and Reload**. It never overwrites.
- **Locked** (another writer): nothing is written. A banner offers **Try Saving Again** or **Discard Unsaved Changes**.
- **Capacity or I/O failure**: nothing is written, and the same banner appears.
- **Backup fallback**: if the primary doesn't open but the backup does, the vault opens read-only (save returns `REFUSED`) with **Restore This Version**. Restoring keeps the unreadable primary as a `.unreadable-<n>` copy and never deletes it.
- **Re-embedding cover (a deliberate deviation from the design doc's §3 step 3):** saves re-embed into the image the session loaded, or into the clean cover for a vault created in that session. The original clean cover is never kept on disk, because a clean copy next to the stego image would make the embedding trivial to detect by comparing the two. Embedding writes fixed LSB positions, so re-embedding only overwrites them. Bits beyond a shrunken payload keep old ciphertext, whose salt and nonce are gone. As before, the photo layer adds concealment and is not the security boundary.

## Rust test results (Rust 1.89.0, `rust:1.89` Docker image)

| Run | Result |
|---|---|
| `cargo test -p stegoplus_core --locked` | **138 passed, 0 failed, 0 ignored** (129 existing plus 9 new). Doc-tests: 0. |
| `cargo test -p stegoplus_core ffi` (focused) | 19 passed (10 existing stego FFI plus 9 new vault FFI) |
| `cargo test -p stegoplus_core vault::persist_tests` (focused) | 27 passed (Phase 3C persistence guarantees unchanged) |
| `cargo build --workspace --locked` | Builds. Warnings are only the existing unused `argon2`/`indicatif` dependencies. |
| `cargo clippy -p stegoplus_core --tests` | No findings in new code. The 3 remaining are the existing ones in `stego.rs`. |
| C smoke test (`-std=c11 -Wall -Wextra -Werror -pedantic`, linked to `libstegoplus_core.a`) | Passed a full create/add/save/close/use-after-close/wrong-passphrase/open/search/secret/update/delete/reload/restore run |
| Header vs. Rust exports vs. Swift calls | Same 16 functions; error codes and field constants match |
| `codemagic.yaml`, `project.yml`, build script | YAML parses (`RUSTUP_TOOLCHAIN` = 1.89.0); every workflow step and `build-rust-ios.sh` pass `bash -n` |
| `git diff --check` | clean |

The 9 new tests cover:
- the complete workflow across two sessions, including a scan for plaintext on disk
- generators
- invalid handles, including use after close while 4 threads call into the session
- NULL and invalid arguments with no side effects
- wrong passphrase, missing and corrupted files
- stale-session conflicts, including recovery through reload
- a held lock giving `LOCKED`, with the change surviving to a later save
- failure cleanup: bad covers, a full cover, no temp files left, session intact
- backup fallback, the read-only refusal, and restore

## Swift and iOS build limitations

- **None of the Swift code has been compiled.** No Xcode or Swift toolchain is available here, and no Codemagic build was run, as instructed. I reviewed it statically for SwiftUI API availability on iOS 16, actor isolation under Swift 5 with minimal concurrency checking, C pointer bridging, and `try`/`await` placement. The first Codemagic build may still surface compile errors; I expect any to be small.
- Not verified without a device:
  - the `FileProtectionType.complete` class on files the Rust core creates (Swift re-applies it after every write as a fallback)
  - the app-switcher privacy cover
  - clipboard expiration
  - background locking
  - Photos and Files picker behaviour
  - performance: scrypt plus a 2048-px PNG re-encode on every save, expected to take about 1–2 s on an iPhone 13

## Security findings and remaining concerns

Fixed during the 3D-3 review:
- **Tiny vault covers:** a vault's picture can't be changed later, so a small cover (a screenshot, say) would cap the vault at a few dozen items and then fail every save. New vaults now need about 60 KB of capacity, roughly 512 × 512 px.
- **Unlock or create finishing after cancel or backgrounding** would have left an unlocked session staged. A cancellation token now closes it. (Fixed in 3D-2, before its commit.)

Remaining concerns:
1. **Swift strings can't be wiped.** Text fields, `CredentialInput`, and a revealed password or notes are Swift `String`s (needed for SwiftUI and `UIPasteboard`). Byte copies passed to Rust are wiped with `memset_s`, but the `String`s live until ARC frees them. This is mitigated by fetching secrets only on demand and clearing views on disappear, lock and background.
2. **Clipboard:** copies are device-only with a 60 s expiration. iOS doesn't guarantee that another app or keyboard didn't read the value first, and it can't be securely erased. The app says so after each copy.
3. **Leaving the app locks the vault,** which also discards an unsaved add or a change whose save failed. This is by design (no background saving); the editor and the banner warn about it beforehand, and such passwords cannot be copied, so none can be used elsewhere before it is saved.
4. **Concurrent close:** `stgplus_vault_close` doesn't wait for a call already running on another thread. A save in progress finishes after the lock, and that session is wiped when it ends. Swift serializes calls per session through the actor, so this only matters for other callers.
5. **Carried over from 3C:**
   - the detectable cleartext stego header (M2)
   - advisory locking only
   - Apple `fsync` without `F_FULLFSYNC`
   - service, username and URL are plain strings in Rust
   - no master-passphrase change operation
   - quarantine files are never cleaned up
6. **Concealment:** vault photos get camera-style names (`IMG_1234.png`) and the app has a photo-grid look, but on-screen labels are explicit ("Vault", "Unlock") for usability. Vault files aren't visible in Files, so they can't be exported from the app yet. A vault can be imported, but there's no export or backup action.

## iPhone 13 manual acceptance checklist

Use synthetic credentials and a throwaway master passphrase only.

**Install and basics**
- [ ] The app launches with the Library, Hide and Reveal tabs; Library is empty.

**New vault and diceware**
- [ ] Library → + → New Vault Photo… → Choose from Photos (a HEIC). The preview appears.
- [ ] Generate 6-Word Passphrase shows six words. Generate Another changes them. Create is disabled until "I have written this passphrase down" is on.
- [ ] Type My Own Instead: mismatched entries show "Passphrases do not match" and keep Create disabled.
- [ ] A very small picture (for example a 300 × 300 image) is refused as too small.
- [ ] Create Vault Photo: the vault opens, empty. Lock: the Library shows the new photo thumbnail, which looks like the original picture.
- [ ] The vault photo does not appear in Files → On My iPhone → StegoPlus.

**28-character passwords**
- [ ] + in the vault: the password is pre-generated. Show password reveals 28 characters with mixed case, digits and symbols. Generate Another changes it.
- [ ] Save with service "Example Mail", username, website and notes. The list shows service and username only, never the password.

**Save, force-close, reload**
- [ ] Add 3 items. Force-quit from the app switcher, relaunch, unlock: all 3 are present with the same passwords (check one with Show).

**Search and retrieval**
- [ ] Search by part of the service, username and website (any case): matches only. A word that appears only in a password or notes finds nothing.
- [ ] Open an item: the password shows as dots until Show Password. Copy Password, then paste in Notes.app: correct. After about 60 s, pasting gives nothing.
- [ ] Back out and reopen the item: the password is hidden again.

**Edit and delete**
- [ ] Edit: the password field is empty ("Unchanged"). Change only the username and save; Show Password still gives the old password.
- [ ] Edit → Generate New Password → Save: Show gives the new password. Clear the website: it disappears from the detail.
- [ ] Swipe-delete an item → confirm: it is gone. Force-quit and relaunch: still gone. Cancelling the confirmation keeps it.

**Wrong passphrase**
- [ ] Unlock with a wrong passphrase: an error appears and nothing opens. The correct passphrase then works.

**Lock, unlock and backgrounding**
- [ ] The Lock button returns to the Library; reopening asks for the passphrase.
- [ ] With a password shown, swipe up to the app switcher: the StegoPlus card shows the placeholder, not the vault.
- [ ] Go to the Home Screen, come back: the vault is locked and the Library is shown.
- [ ] In Hide, type the passphrases, go Home, come back: the passphrase fields are empty (the message is kept). In Reveal, a revealed message is cleared.

**Backup and recovery** (needs Files access to the container, for example with Xcode → Devices → Download Container, or by replacing the file through a test build; if that isn't practical, rely on the Rust tests)
- [ ] After at least two saves, replace `IMG_xxxx.png` in `Application Support/Photos` with a corrupt file. Unlock: a read-only warning appears, + and Edit are disabled, and the previous version is shown.
- [ ] Restore This Version: editing works again. The container now holds `IMG_xxxx.png.unreadable-<n>`.

**Corrupted and invalid files**
- [ ] Import from Files a normal PNG (not a vault): it appears in the Library, and unlocking says the passphrase may be wrong or the photo is not a vault.
- [ ] Import a PNG sent through Messages (recompressed): unlocking fails cleanly with the same message, and the app doesn't crash.

**Hide and Reveal preserved**
- [ ] Hide: a HEIC from Photos, a message and a passphrase → the saved PNG is upright in Files.
- [ ] Reveal: that PNG with the right passphrase shows the exact message; a wrong passphrase gives an error.
- [ ] A PNG from the iPhone reveals with the desktop or CLI app, and the other way round.

**Offline**
- [ ] Airplane mode: everything above still works.

## Acceptance corrections (after the independent review)

- **D1, save first:** `VaultModel` tracks `unsavedIDs`, the items added or given a new password in memory since the last successful save. In the detail view, Copy Password is disabled for those items and re-checked after the secret is fetched; an orange "Not saved yet" warning is shown. The editor shows a password only in a `SecureField` (iOS blocks copying from it) or a read-only, non-selectable preview, so a generated password cannot be copied before it is saved. "Saved …" notices appear only after `stgplus_vault_save` succeeds. A failed save keeps the item in memory with Retry/Discard. The editor footer and the banner warn that leaving the app discards unsaved changes; no background execution is used.
- **S1, controlled clipboard:** `.textSelection` is removed from the revealed password, the notes and the generated master passphrase. The Copy Password button (device-only, 60 s expiry, with an honest caveat) is the only way to copy a secret. Username and website stay selectable (not secret). Reveal's hidden-message text is unchanged.
- **S2, state clearing:** the detail and editor screens clear their own values when the app goes to the background (the editor also closes), independently of the parent vault screen being dismissed. `VaultModel.isLocked` is now published, and the vault, detail and editor screens render only a "Locked" placeholder once locked, so no content can reappear even if a presentation is not dismissed. Returning to the app always requires unlocking again (the session is closed in Rust).
- No Rust changes. Not compiled.

Checklist additions:
- [ ] Add an item: with Show on, the generated password cannot be selected or copied in the editor (no Copy in the edit menu).
- [ ] Revealed password and notes cannot be selected (long press shows no menu); Copy Password works.
- [ ] Make a save fail (for example, a nearly full small cover): the item shows "Not saved yet", Copy Password is disabled; Try Saving Again succeeds after removing the large entry, then Copy is enabled.
- [ ] Open the editor with a generated password, go Home, return: the vault is locked, and after unlocking the unsaved item is not there and no field reappears.
- [ ] A saved item is still present after Lock and unlock.

## Recommended next actions

1. Review the three Phase 3D commits.
2. With approval, push the branch and run the Codemagic **StegoPlus iOS unsigned build** on `feature/stegoplus-3d-ios-vault`. Check `02-rust-build.log` (all 16 symbols present) and `04-xcodebuild.log` (Swift compile). Fix any compile errors as a follow-up.
3. Sideload the app and run the checklist above on the iPhone 13.
4. Decide whether you want an **Export Vault Photo** action (a copy to Files, for off-device backup) and a master-passphrase change operation. Both are natural next phases.
5. Still open from 3C: a v2 header (M2) and a retention policy for quarantine files.

**READY FOR OWNER REVIEW — NO PUSH OR MERGE**
