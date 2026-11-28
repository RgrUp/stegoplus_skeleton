# StegoPlus Phase 3E Handoff: Portable Vault Export

- **Branch:** `feature/stegoplus-3e-vault-export`, created from `feature/stegoplus-3d-ios-vault` at `c758b63`. `master` is untouched at `ae351ef`.
- **Nothing has been pushed or merged. No Codemagic build was started. Nothing was deployed or installed.**
- **Untracked files left untouched:** `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`
- **No Swift code has been compiled.** No Xcode is available here. Whether it compiles is only known once Codemagic builds it.

## Commits (local only)

| Commit | Summary |
|---|---|
| `6529c79` | Export Vault PNG (Library and unlocked vault), `stgplus_vault_export_image`, Reveal vault guard, tests, README |
| *(the commit adding this file)* | This handoff |

## What was implemented

### Export from the Library
- Touch and hold a photo → **Export Vault PNG…** opens an explanation sheet, then **Export to Files…** opens the system Files exporter.
- `VaultStorage.savedBytes(of:)` reads the file fully into memory, checks the size (64 MiB) and the 8-byte PNG signature, and nothing else. No decode, resize, recompression or re-embedding.
- Saves replace the vault file by atomic `rename`, so the read always sees one complete saved version.
- If a vault was locked while a save was still running, `AppState.waitForClosingVaults()` waits for that session to close first. The export then contains the final save.
- **Not checked:** the photo is not unlocked, so Library export can't confirm the file opens. The sheet says so and points to the checked export inside the vault.

### Export from an unlocked vault
- An **Export Vault PNG…** row at the bottom of the vault list.
- It is disabled, with the reason in the footer (`VaultModel.exportBlockedReason`), when:
  - a save or export is running (`busy`)
  - there is an unsaved change (`hasUnsavedChanges` or `unsavedIDs` not empty)
  - the vault is open read-only from its backup (restore first)
  - the vault is locked
- `VaultModel.savedImageForExport()` marks the model busy, so no change can start, and calls `VaultSession.savedImage()` on the session actor, so it can't overlap a save. That calls the new Rust function `stgplus_vault_export_image`. Rust:
  - holds the session mutex
  - refuses a backup session (`REFUSED`)
  - reads the file with the existing capped, no-symlink reader
  - returns the bytes **only if their SHA-256 fingerprint equals the version this session last loaded or saved**, otherwise `CONFLICT`
- So a checked export is always exactly the data this vault successfully persisted. In-memory changes that weren't saved are never included.
- Errors show a "Not Exported" alert with a plain explanation: conflict (lock, unlock, retry), refused, missing file, or I/O.

### Shared export sheet (`VaultExportView.swift`)
- Shows the neutral file name and size, then explains in plain language:
  - the export is an **independent copy**; later changes to one copy don't reach another
  - **move it as a file** (Files, AirDrop, USB, file attachment); Photos, Messages, Mail and social apps may convert or compress it, which destroys the vault
  - the **master passphrase** is needed to unlock the copy and can't be recovered
  - how to import it on another device
- Uses the existing `PNGDocument` (`FileWrapper(regularFileWithContents:)`, bytes verbatim) with `.fileExporter(contentType: .png)`.
- Suggested name: the photo's own camera-style name (`IMG_1234`), never vault content. Nothing is logged.

### Import compatibility
- The Files import (`VaultStorage.importPhoto`) is unchanged apart from sharing the PNG check helper. It copies the bytes verbatim, and unlocking uses the same Rust reader (`stgplus_vault_open` → `open_vault`).
- The vault reader depends only on the bytes and the passphrase, not the path, file name or device. This is covered by a Rust test that opens an exported copy from a different directory under a different name.

### Reveal no longer shows a vault's contents
- **Problem found:** Reveal decrypts any StegoPlus PNG. A vault decrypts to the serialized `VLT1` blob, which is valid UTF-8 for an empty vault and can be for a populated one. Reveal would then have shown every service, username, password and note as selectable text.
- **Fix (Swift only):**
  - `RevealView.isCredentialVault` recognises the payload prefix `"VLT1"` plus a NUL byte (the high byte of the big-endian format version).
  - Such a payload is wiped (best effort, `resetBytes`) and never shown. A "Password vault" notice points to Library → Import from Files.
  - Hidden text messages never contain a NUL byte, so normal Hide/Reveal is unaffected.
- A Rust test guards the prefix the check relies on, by decrypting an exported vault through the same `stgplus_extract_decrypt_png` call that Reveal uses.

### Not changed
- Cryptography, the vault format and serialization, and the save, backup and restore algorithms.
- The storage location and file protection, and the Hide workflow.
- No cloud, sync, merge, share sheet or desktop work.

## Files changed

| File | Change |
|---|---|
| `crates/stegoplus_core/src/vault/persist.rs` | New read-only `pub(crate) read_saved_image(path, expected_fingerprint)` |
| `crates/stegoplus_core/src/vault/mod.rs` | Crate-internal re-export |
| `crates/stegoplus_core/src/ffi_vault.rs` | New `stgplus_vault_export_image` |
| `crates/stegoplus_core/include/stegoplus.h` | Declaration and contract |
| `crates/stegoplus_core/src/ffi_vault_tests.rs` | 3 new tests |
| `apps/stegoplus_ios/scripts/build-rust-ios.sh` | Checks the new symbol (17 in total) |
| `apps/stegoplus_ios/Sources/VaultExportView.swift` | **New:** `VaultExport` and the explanation/export sheet |
| `apps/stegoplus_ios/Sources/LibraryView.swift` | Long-press Export action, hint, sheet, `prepareExport` |
| `apps/stegoplus_ios/Sources/VaultView.swift` | Export row with reason, sheet, `exportVault` |
| `apps/stegoplus_ios/Sources/VaultModel.swift` | `exportBlockedReason`, `savedImageForExport`, `lock()` returns its close task, `AppState.waitForClosingVaults` |
| `apps/stegoplus_ios/Sources/VaultSession.swift` | `savedImage()` |
| `apps/stegoplus_ios/Sources/VaultCore.swift` | `exportImage(_:)` bridge |
| `apps/stegoplus_ios/Sources/VaultStorage.swift` | `pngSignature`, `looksLikePNG`, `savedBytes(of:)`, `exportName(for:)` |
| `apps/stegoplus_ios/Sources/RevealView.swift` | Vault payload guard |
| `apps/stegoplus_ios/README.md` | "Exporting and moving a vault photo"; checklist pointer |
| `STEGOPLUS_3D_HANDOFF.md` | Concern 6 now points here |

## Test results

All Rust runs use Rust 1.89.0 (the `rust:1.89` Docker image, `--locked`).

| Check | Result |
|---|---|
| `cargo test -p stegoplus_core` | **141 passed, 0 failed** (138 existing plus 3 new). Doc-tests: 0. |
| `cargo test -p stegoplus_core vault::persist_tests` | 27 passed (3C persistence guarantees unchanged) |
| `cargo test -p stegoplus_core ffi` | 22 passed |
| `cargo build --workspace` | Builds |
| `cargo clippy -p stegoplus_core --all-targets` | No findings in new code; only the 3 existing warnings in `stego.rs` |
| C header (`gcc -std=c11 -Wall -Wextra -Werror -pedantic`) | Compiles, including the new prototype |
| Header vs. Rust exports vs. build-script symbol check | Same 17 functions; every C function Swift calls exists |
| `bash -n build-rust-ios.sh` | OK |
| `git diff --check` | Clean |
| Unchanged since `c758b63` | `codemagic.yaml`, `project.yml`, `HideView`, `PNGDocument`, `ImageConversion`, `stego.rs`, vault `codec.rs` and `image.rs`, CLI, desktop. `persist.rs`: additions only. |
| Swift | **Reviewed by reading only:** iOS 16 API availability, main-actor isolation, `try`/`await` placement, `Data(buffer:)` bridging. Not compiled. |

The 3 new tests:
- **`export_returns_the_exact_saved_file_which_opens_as_an_independent_copy`:**
  - export equals the file on disk byte-for-byte, both straight after create and after a save
  - PNG signature present; no plaintext marker in the bytes
  - unsaved changes are not included; export creates no files and leaves the vault file unchanged
  - the copy, written to another directory as `IMG_1234.png`, fails with a wrong passphrase, opens with the right one, and has the same items and password
  - saving the copy leaves the original unchanged
- **`export_refuses_invalid_handles_null_outputs_stale_and_backup_sessions`:**
  - handle 0, an unknown handle and a closed handle are refused
  - NULL outputs are refused
  - a stale session gets `CONFLICT` while the fresh session exports the current file
  - a backup session gets `REFUSED`, then exports after restore
  - a missing file gives `NOT_FOUND`
- **`exported_vault_decrypted_by_reveal_starts_with_vault_marker_and_nul`:** guards the prefix used by the iOS Reveal check.

## Known limitations

1. **Swift is not compiled** and nothing ran on a device.
2. **Library export is unchecked:** it can't tell a damaged file from a good one without the passphrase. Export from inside the vault for a checked copy.
3. **No share sheet:** only Files export. AirDrop works from Files (Share on the exported file). A share sheet was left out because "Save Image" to Photos can't be excluded with `ShareLink` and may convert the file.
4. **Copies diverge:** two devices editing their own copies produce two different vaults. There is no merge, by design in this phase. Importing the same PNG twice also creates two independent copies.
5. **Memory:** the export holds the whole PNG (encrypted) in memory, typically 2–8 MB for a 2048-px cover. The Reveal guard wipes its copy of a vault payload, but Swift can't guarantee no other copies exist.
6. **Desktop and CLI reveal write a vault's plaintext to disk.** Neither has a vault reader yet, and neither has a vault guard (not changed here; out of scope).
   - The CLI's reveal writes the decrypted payload to `revealed.bin` (`apps/stegoplus_cli/src/main.rs`).
   - The desktop's `reveal_message` writes it to a temp `stegoplus_revealed_<pid>.bin`, then shows it (`apps/stegoplus_desktop/src-tauri/src/main.rs`).
   - Revealing an exported vault PNG there with its passphrase would therefore write every credential, in serialized plaintext, to a file.
   - Until fixed, don't use desktop or CLI Reveal on vault photos. This is the first item for the desktop phase: refuse `VLT1` payloads, preferably in the Rust core so every front end gets the check.
7. **Old cleartext header (M2, from 3C):** a StegoPlus PNG is detectable as such by anyone who knows the format. Exporting doesn't change this, but exported copies travel further.
8. **`AppState` closing tasks** are kept until the next Library export: a few bytes per lock, cleared on export.

## Cross-device portability risks

| Risk | Effect | Mitigation |
|---|---|---|
| Image recompression (Photos, Messages, Mail, social apps, some cloud "optimise" settings) | The hidden data is destroyed; unlock fails with the generic error | Sheet and README tell users to move it as a file; import is Files-only |
| Saved to Photos | May be stored or shared as HEIC/JPEG later | Same; import doesn't accept Photos |
| File renamed or extension changed | None for the reader; import needs `.png` to be offered in the picker | — |
| Forgotten master passphrase | The copy is permanently unreadable | Stated in the sheet |
| Stale copy restored over newer data | Lost recent entries (there is no merge) | Stated: copies are independent |
| A different StegoPlus version reading it | The format is unchanged (`VLT1`, version 1), so readers of this format open it | No format change in 3E |
| Device without StegoPlus | Can store or forward the file but can't open it | Desktop vault reader is a later phase |

## iPhone 13 manual acceptance checklist

Use synthetic credentials and a throwaway master passphrase only.

**Export from the Library**
- [ ] Touch and hold a vault photo → Export Vault PNG… → the sheet shows `IMG_####.png`, a size, and the four guidance points.
- [ ] Export to Files → On My iPhone → a folder. A confirmation appears. Cancelling the picker shows no error.
- [ ] Lock a vault immediately after tapping Save, then export it from the Library. The export contains the item just saved (check after importing).

**Export from an unlocked vault**
- [ ] The Export row is enabled with the normal footer when everything is saved.
- [ ] Force a failed save (e.g. a held lock or full storage): the row is disabled with "Save or discard your unsaved change first…". After Try Saving Again succeeds, it's enabled.
- [ ] Open a vault from its backup (corrupt primary, test build only): the row is disabled with "Restore this version first…". After Restore, export works.
- [ ] During a save the row is disabled.

**Byte-for-byte check**
- [ ] On a Mac, compare `shasum -a 256` of the exported file with the app container's copy. Download it with Xcode → Devices → app container, or compare two exports of the same unchanged vault from the Library and from inside the vault: they must be identical.

**Import and unlock**
- [ ] Same device: Library → + → Import from Files → the exported PNG. Unlock with the passphrase; all items present. Edit the copy: the original is unchanged.
- [ ] Second iPhone, transferred by AirDrop from Files: import and unlock; items and passwords match.
- [ ] Wrong passphrase on the imported copy: generic error, no files created.
- [ ] Airplane mode on both devices: export, transfer by cable or AirDrop, import and unlock all work.

**Negative (records behaviour; failures are expected and confirm the warning)**
- [ ] Save the exported PNG to Photos, then Photos → Share → Save to Files, then import and unlock. Record the result.
- [ ] Send the PNG as a photo in Messages, save it, import it. Record the result.

**Reveal**
- [ ] Reveal a vault PNG with its passphrase: the "Password vault" notice appears and no credential text is shown.
- [ ] Reveal an ordinary Hide message: the text appears as before.
- [ ] Hide → Reveal round-trip still works; wrong passphrase still errors.

**Regression**
- [ ] Phase 3D checklist items (create, add, save-first copy, lock on background, conflict) still pass.

## Recommended next actions

1. Run the Codemagic build. Fix any Swift compile errors, which are likely small: none of 3D or 3E has been compiled.
2. Run the checklist above on an iPhone 13, together with the Phase 3D checklist.
3. Owner decision before any desktop work: add a desktop vault reader, and a `VLT1` guard for desktop and CLI reveal. Today they would write a vault's plaintext to a file (limitation 6).
