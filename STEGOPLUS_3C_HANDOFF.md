# StegoPlus Phase 3C Handoff

- **Branch:** `feature/stegoplus-3c-vault-persistence` (created from `master` @ `9a5af93`; `master` not modified)
- **Commits on branch** (local only, not pushed or merged):
  - `912b8c3`: feat(core): bridge credential vault to encrypted PNG pipeline (Phase 3C-1)
  - `7b5f562`: feat(core): safe encrypted vault persistence (Phase 3C-2)
  - the commit that adds this handoff file (child of `7b5f562`; this is HEAD)
- **Untracked files left untouched:** `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`

## Stage 1: Phase 3C-1 (vault ⇄ encrypted PNG, in memory)

I reviewed the pre-existing uncommitted work and kept it:

- [vault/image.rs](crates/stegoplus_core/src/vault/image.rs): `embed_vault` / `open_vault` / `VaultImageError`
- [vault/image_tests.rs](crates/stegoplus_core/src/vault/image_tests.rs)
- module wiring in [vault/mod.rs](crates/stegoplus_core/src/vault/mod.rs) and [lib.rs](crates/stegoplus_core/src/lib.rs)

The tests confirm the full chain: Vault → VLT1 → AES-256-GCM/scrypt → PNG → decrypt → Vault. Every credential field survives unchanged, timestamps included. The existing `stego::extract_and_decrypt_png` also recovers byte-identical VLT1 data.

**Defect fixed:** `embed_vault` accepted an empty master passphrase. It now returns `VaultImageError::EmptyPassphrase` and has a test for it.

Baseline before any change: 88 passed (the 76 existing tests plus 12 image tests). After the fix: 89 passed.

## Stage 2: Branch

Created `feature/stegoplus-3c-vault-persistence` with `git checkout -b`, which carried the uncommitted work over. Committed Phase 3C-1 separately as `912b8c3`.

## Stage 3: Phase 3C-2 (file persistence)

New module: [vault/persist.rs](crates/stegoplus_core/src/vault/persist.rs). The module docs describe the full protocol and its limits.

Public API, re-exported from `vault` and partly from the crate root:

| Function | Behaviour |
|---|---|
| `create_vault_file(path, cover_png, &vault, pass)` | Creates a new vault image. Never overwrites an existing file: it places the file with `hard_link`, which fails if the path exists. |
| `load_vault_file(path, pass)` | Opens the primary image. |
| `load_vault_file_with_fallback(path, pass)` | Opens the primary, or the backup if the primary is missing or won't open. Returns `LoadSource`. Read-only. |
| `save_vault_file(path, cover_png, &vault, pass)` | Verified atomic replace that keeps `<path>.bak`. |
| `restore_vault_from_backup(path, pass)` | Restores a missing or unreadable primary from the backup. An unreadable primary is copied to `<path>.unreadable-<nanos>`, never deleted. |
| `cleanup_stale_temp_files(path)` | Removes leftover `.<name>.tmp-*` files after a crash. |

Errors are reported through `PersistError`. Like `VaultImageError`, it does not reveal whether a failure was a wrong passphrase or corruption.

**How a save works:**

1. Read the current primary and require that it opens with the given passphrase. This also catches a mistyped passphrase that would otherwise produce a vault nobody can open.
2. Encrypt and embed the new vault in memory. A capacity error stops here, before any file is written.
3. Write the result to a temp file in the destination directory (exclusive create, mode `0600`), `fsync` it, reopen it from disk, decrypt it, and check that every credential matches.
4. Write the old primary's bytes to a second temp file, `fsync` it, byte-compare it, then `rename` it over `.bak`.
5. `rename` the verified temp file over the primary and `fsync` the directory.

The primary is never truncated or deleted. Every handled error removes the temp files through a drop guard. Only encrypted PNG bytes are ever written to disk.

## Stage 4: Tests and review

### Commands and exact results

Full suite and workspace build (final run, after the review fixes):
```
docker run --rm -v "$PWD:/source:ro" -w /work rust:1 \
  sh -c 'cp -a /source/. /work/ && cargo test -p stegoplus_core && cargo build --workspace'
→ exit 0
→ test result: ok. 108 passed; 0 failed; 0 ignored  (89 existing + 19 new persist tests)
→ Doc-tests: ok. 0 passed
→ Finished `dev` profile  (workspace build)
```

Focused run of the persistence tests (before the last review fix):
```
cargo test -p stegoplus_core persist → test result: ok. 19 passed; 0 failed; 89 filtered out
```

Clippy and whitespace:
```
cargo clippy -p stegoplus_core --tests → no findings in vault/image.rs or vault/persist*.rs
git diff --check / git diff --cached --check → clean
```

The only build warnings are the pre-existing unused dependencies `argon2` (core) and `indicatif` (cli).

### Persistence tests

All 19 are in [vault/persist_tests.rs](crates/stegoplus_core/src/vault/persist_tests.rs). Each uses its own temp directory and synthetic credentials only. They cover:

- **Create and open:**
  - creating and opening a vault image
  - create refusing to overwrite an existing file
- **Saving:**
  - saving an update while preserving all credentials, with the backup byte-identical to the previous image
  - successive saves rotating the backup correctly
  - `0600` permissions on Unix
- **Bad input:**
  - wrong passphrase on load
  - save under a wrong passphrase refused, with nothing changed
  - corrupt, non-PNG and empty images
  - save over a corrupt primary refused
  - files over 64 MiB rejected
  - missing files, empty passphrase, invalid path, and a directory at the vault path
- **Capacity:** insufficient capacity on create and save writes nothing.
- **Interrupted writes:**
  - injected failures at each save stage (temp written, backup temp written, before replace): primary unchanged, no temp files left, no plaintext on disk
  - a new image corrupted on disk fails verification and is never installed
  - a corrupted backup copy fails verification, and the old backup is kept
  - interrupted create leaves no files
  - a stale truncated temp file from a simulated crash is ignored, then cleaned up without touching unrelated files
- **Recovery:**
  - corrupt primary falls back to the backup, then restore works and the damaged copy is quarantined
  - restore of a missing primary
  - restore refuses when the primary is readable, the backup is missing, the passphrase is wrong, or the backup is corrupt
  - interrupted restore leaves both files intact
- **No plaintext on disk:** several tests scan every file in the directory for the VLT1 magic and for synthetic secret markers.

### Security review findings

Fixed:

1. `embed_vault` allowed an empty master passphrase (fixed in 3C-1).
2. `read_capped` could block forever if the vault path was a FIFO. It now refuses anything that isn't a regular file.
3. Fallback-load documentation now says that a `Backup` result means a stale version, and that I/O errors don't fall back.

Pre-existing issues outside the authorized scope. These are not changed; they need an owner decision:

1. **`stego.rs` / `header.rs`:** the cleartext stego header stores `crc32` and `meta_crc32` of the plaintext payload. That lets anyone with the image test a guessed plaintext without the passphrase, and it is weak for a password vault. Fixing it changes the payload format, which is forbidden in this phase.
2. **`stego.rs` `embed_payload_into_rgba8`:** makes an unzeroized `plaintext.to_vec()` copy when compression is off. `crypto::decrypt_aes_gcm_scrypt` and the zstd path also return or produce plain `Vec`s before `vault::image` wraps them. As a result, plaintext copies inside the stego/crypto layers are not zeroized.
3. **Scrypt cost:** each `save_vault_file` runs scrypt three times (verify the old primary, encrypt, verify the new image), and each load runs it once. Debug-build tests are slow (about 150 s for the suite). Release builds should be acceptable, but this hasn't been measured on iOS.

No blocking defects remain in the new code.

## Known limitations

These are documented in the `persist.rs` module docs.

- **Atomic replace:** atomic only on POSIX filesystems (Linux, macOS, iOS/APFS). Windows `rename` is not documented as atomic, and network or FUSE filesystems may differ.
- **Durability on Apple platforms:** `fsync` there does not flush the drive cache (`F_FULLFSYNC` is not used). A power loss right after a save can lose that save, but the backup still holds the previous version.
- **Directory `fsync`:** Unix only. A failure is reported in `SaveReport::directory_synced` rather than returned as an error.
- **Read-back verification:** goes through the page cache, so it doesn't prove the bytes reached the disk.
- **No file locking:** assumes a single writer.
- **Symlinks:** a symlinked vault path is replaced by a regular file.
- **Non-UTF-8 file names:** rejected.
- **Create without hard links:** on FAT/exFAT, `create_vault_file` falls back to an existence check followed by `rename`, which can race with another writer.
- **One backup generation.**
- **Cover not reused:** `save_vault_file` needs the original cover PNG from the caller. It does not reuse the stego image as the cover.
- **No passphrase change:** `save_vault_file` cannot change the master passphrase, because it requires the existing primary to open with the given one.
- **Not exposed over FFI.** FFI signatures are unchanged, as instructed.

## Unresolved blockers

None for Phases 3C-1 and 3C-2.

## Recommended next action

1. Review commits `912b8c3` and `7b5f562` on `feature/stegoplus-3c-vault-persistence`.
2. Decide on security findings 1 and 2 (plaintext CRC in the header, unzeroized copies in stego/crypto). Both need a payload-format or crypto-layer change, which was out of scope here.
3. Then plan a passphrase-change operation and the FFI and iOS integration as a separate phase.

**READY FOR OWNER REVIEW — NO PUSH OR MERGE**
