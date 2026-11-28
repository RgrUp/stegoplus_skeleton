# StegoPlus for iOS

A minimal SwiftUI iPhone app on top of the Rust StegoPlus core.

- **Library (password vault):** a photo grid of *vault photos*. Each one is an
  ordinary-looking PNG whose hidden, encrypted payload is a credential vault.
  Create one from a picture (with a generated six-word diceware master
  passphrase, or your own), or import one from Files. Tap a photo and enter
  its master passphrase to see a searchable list of credentials. Add items
  with a generated 28-character password, edit, delete, and reveal or copy a
  password on request. Every change is saved at once through the Rust
  persistence layer. Lock, or leaving the app, wipes the unlocked session.
- **Hide:** pick a photo from Photos or Files → it is converted to PNG →
  enter a message and passphrase → the Rust engine encrypts and embeds the
  message → save the PNG in Files (for example *On My iPhone*).
- **Reveal:** pick an encrypted PNG from Files → enter the passphrase → the
  hidden message is shown.

> **Status (v0.2.0-prototype):** built with Codemagic and run on an iPhone 13
> (iOS 18.6.2). The vault round trip with Windows passed in Phase 3G; see
> [STEGOPLUS_3G_HANDOFF.md](../../STEGOPLUS_3G_HANDOFF.md). The project is
> **PARKED**; see [PROJECT_CLOSURE.md](../../PROJECT_CLOSURE.md). The notes
> under [Unverified](#unverified) were written before device testing.

## Layout

```
codemagic.yaml                   (repo root) unsigned iOS CI build, manual only
crates/stegoplus_core/include/
  stegoplus.h                    C header for the Rust FFI (matches src/ffi.rs)
  module.modulemap               lets Swift `import StegoPlusCore`
apps/stegoplus_ios/
  project.yml                    XcodeGen spec → StegoPlus.xcodeproj (generated, git-ignored)
  scripts/build-rust-ios.sh      builds libstegoplus_core.a for iOS
  Sources/
    StegoPlusApp.swift           @main app, tab bar, background lock, Files read helper
    LibraryView.swift            vault photo grid, import, unlock sheet
    NewVaultView.swift           new vault photo: cover + diceware/own master passphrase
    VaultView.swift              credential list/search, detail (reveal/copy), editor
    VaultModel.swift             AppState (lock all) and per-vault UI state
    VaultSession.swift           actor owning one native vault session handle
    VaultCore.swift              Swift wrapper over the vault C API (the only vault pointer code)
    VaultStorage.swift           app-private vault storage, file protection, thumbnails
    PrivacyCover.swift           app-switcher cover, background clearing, clipboard helper
    HideView.swift               Hide workflow
    RevealView.swift             Reveal workflow
    StegoCore.swift              Swift wrapper over the C ABI (pointers, codes, stgplus_free)
    ImageConversion.swift        HEIC/JPEG/... → PNG cover via ImageIO
    PNGDocument.swift            writes the stego PNG bytes verbatim for .fileExporter
```

## How the Rust core is integrated

1. `scripts/build-rust-ios.sh` builds the Rust `staticlib`:
   - `target/aarch64-apple-ios/release/libstegoplus_core.a` (iPhone)
   - `target/aarch64-apple-ios-sim/release/libstegoplus_core.a`
     (Apple-silicon Simulator; skipped with `--device-only`)

   The script fails if any expected `_stgplus_*` symbol (stego, generator
   and vault functions) is missing.
2. `project.yml` (XcodeGen) links that library directly, choosing the right
   one per SDK via `OTHER_LDFLAGS[sdk=…]`. It also adds
   `crates/stegoplus_core/include` to `SWIFT_INCLUDE_PATHS`, so Swift can
   `import StegoPlusCore`, and links `Security.framework`, which Rust's
   random-number source uses on Apple platforms.
3. `StegoCore.swift` is the only Swift file that touches C pointers. It:
   - passes `Data` / passphrase bytes as borrowed `(pointer, length)` pairs;
   - receives `(uint8_t *, size_t)` outputs, copies them into Swift `Data`,
     and always calls `stgplus_free(ptr, len)` exactly once (a no-op on
     error, where the core guarantees `NULL, 0`);
   - maps return codes `0 / -1 / -2 / -3 / -4` to `StegoCoreError`;
   - wipes its own passphrase byte copy with `memset_s`.
4. All engine calls and image conversion run in `Task.detached`, off the main
   thread.

### Rules that protect the hidden data

- The stego PNG returned by Rust is written **byte-for-byte** through
  `.fileExporter`. It never passes through `UIImage`, ImageIO, or Photos.
- Reveal reads the PNG **only from Files**, as raw bytes.
- Only the *cover* is converted (HEIC/JPEG → PNG). EXIF orientation is applied
  to the pixels, and metadata (including GPS) is dropped.
- Sending the PNG through Messages, Mail, social apps or the Photos library can
  recompress it and destroy the payload. Share it as a file.

## Password vault: how it is protected

- **All security logic is in Rust.** Swift never generates passwords, never
  encrypts, and never writes vault files. It calls `stgplus_generate_*` and
  the `stgplus_vault_*` session API (see `stegoplus.h`).
- **Storage.** Vault photos live in `Application Support/Photos/` inside the
  app container, not in `Documents/`, so they do not appear in the Files app.
  The directory and files get `FileProtectionType.complete`. Only encrypted
  PNGs, their encrypted `.bak` (previous version), quarantine copies of
  unreadable images, empty lock files and short-lived encrypted temp files
  are written. Plaintext is never written anywhere.
- **Session.** Unlocking passes the master passphrase to Rust once. Rust keeps
  it, with the decrypted credentials, in a session behind an opaque handle,
  because every save needs it. Swift drops its copy at once. Lock (button,
  or the app going to the background) closes the session, which zeroes the
  passphrase, passwords and notes in Rust, and closes every vault screen.
- **What Swift shows.** Lists and search use summaries (service, username,
  website) only. A password or the notes are fetched only when you tap Show,
  Copy or Edit, and are forgotten when the screen closes or the app goes to
  the background. When editing, the current password is never prefilled.
  Secrets are never selectable text: the only way to copy a password is the
  Copy button.
- **Save first.** A new or changed password can be copied only after the
  vault photo has been saved successfully. The editor shows passwords only
  in a secure field (iOS blocks copying from it) or a read-only preview. If a
  save fails, the item stays in memory and is marked "Not saved yet", with
  Copy disabled, until a retry succeeds. Leaving the app discards anything
  unsaved, as the editor and the banner warn.
- **Saving and conflicts.** Each add, edit or delete is saved at once with
  the Rust stale-write protection. If the photo was changed by another save
  since you opened it, nothing is written and you can discard your change
  and reload; it is never overwritten. If the latest photo cannot be read
  but the backup can, the vault opens read-only from the backup and offers
  "Restore This Version".
- **Clipboard.** Copy puts the password on this device's clipboard only (no
  Universal Clipboard) with a 60-second expiration. iOS does not guarantee
  that no other app or keyboard read it before it expires, and it cannot be
  securely erased.
- **App switcher.** An opaque cover is shown whenever the app is not active,
  so the snapshot iOS takes does not show credentials.

## Exporting and moving a vault photo

The encrypted PNG *is* the vault: it opens on any device with StegoPlus and
the master passphrase. No account, cloud service or network is needed.

- **Export Vault PNG** is available in two places:
  - **Library:** touch and hold a photo. The file is copied exactly as last
    saved, without unlocking (so it is not checked against a passphrase).
    If a vault was just locked while saving, export waits for that save.
  - **Inside an unlocked vault:** the Export Vault PNG row at the bottom of
    the list. The Rust engine returns the file only if it is exactly the
    version this vault last loaded or saved
    (`stgplus_vault_export_image`). It is unavailable, with the reason
    shown, while a save is running, while a change is not saved, and while
    the vault is open read-only from its backup (restore first).
- **Lossless.** The bytes are read from disk and written to the place you
  pick in Files by `PNGDocument` unchanged: no decoding, resizing,
  recompression or re-embedding. The suggested name is the photo's own
  camera-style name (`IMG_1234`), never anything from the vault.
- **It is a copy.** Changes made later to one copy never reach another.
  There is no sync or merge.
- **Move it as a file** (Files, AirDrop, USB, a file attachment). Saving to
  Photos or sending it as a picture in Messages, Mail or social apps may
  convert or compress it, which destroys the vault.
- **Import** on the other device: Library → + → Import from Files, then
  unlock with the same master passphrase.
- **Reveal** recognises a vault photo and does not display its contents; it
  points to the Library instead.

## Unsigned build on Codemagic (no Mac needed)

`codemagic.yaml` defines one workflow, **`ios-unsigned-build`** (shown as
*StegoPlus iOS unsigned build*). It:

1. prints the Xcode, SDK and macOS versions;
2. installs the pinned Rust toolchain (`1.89.0`) with rustup, adds
   `aarch64-apple-ios`, logs `rustc`/`cargo` versions, and fails if any other
   toolchain answers;
3. runs `scripts/build-rust-ios.sh --device-only` (`cargo build --locked`);
4. installs XcodeGen (Homebrew) and runs `xcodegen generate`;
5. runs `xcodebuild … -sdk iphoneos CODE_SIGNING_ALLOWED=NO build` (Release);
6. inspects the resulting `StegoPlus.app` (architecture, linked libraries,
   Info.plist).

Artifacts:

- `StegoPlus.app` (unsigned; **cannot be installed on a phone**)
- `build/logs/00-environment.log` … `05-app-inspect.log`

Settings:

| Setting | Value |
|---|---|
| Machine | `mac_mini_m2` (the only macOS machine on the free plan; 500 min/month) |
| Xcode | `26.6` (Codemagic's current default image) |
| Rust | `1.89.0`, pinned by `RUSTUP_TOOLCHAIN` in the workflow `vars` (see below) |
| Timeout | 60 min (free-plan maximum is 120) |
| Triggers | none: no `triggering` section, so push, PR and tag events never start a build |
| Signing | none: no certificates, profiles, or Apple account involved |
| Environment groups / secrets | none required |

### Start the first build

1. Commit and push `codemagic.yaml` and `apps/stegoplus_ios/` to the GitHub
   repository's default branch (or the branch you will build).
2. In Codemagic, open the StegoPlus application. If it was set up with the
   Workflow Editor, switch it to **codemagic.yaml** configuration (Codemagic
   reads the file from the branch you build).
3. Check that the app's **Scheduled builds** settings have no schedule. That
   is the one way builds can start without a `triggering` section.
4. Click **Start new build**, select the branch you pushed (for example
   `master`) and workflow
   **StegoPlus iOS unsigned build**, then **Start new build**.
5. When it finishes, open **Artifacts**. Start with `04-xcodebuild.log` if the
   build failed, or `05-app-inspect.log` if it succeeded.

### Rust toolchain

`stegoplus_core` needs Rust **1.89 or newer** (`File::try_lock`, used by vault
persistence locking). `crates/stegoplus_core/Cargo.toml` declares
`rust-version = "1.89"`, so an older compiler stops with a clear error.

The workflow pins the exact toolchain with `RUSTUP_TOOLCHAIN: "1.89.0"` in
`environment.vars`. Codemagic exports it to every step, and rustup gives it
priority over any default or preinstalled toolchain, so the plain `cargo` and
`rustc` calls in `scripts/build-rust-ios.sh` use it without changes. The
install step always runs `rustup toolchain install 1.89.0` (installing rustup
first only if missing) and checks `rustc --version`. Versions are logged in
`01-rust-toolchain.log` and at the top of `02-rust-build.log`. To move to a
newer Rust, change that one variable.

Expected cost: a few minutes for the Rust build (zstd, image, aes-gcm, scrypt
from source) plus a few minutes for Xcode, out of the 500 free M2 minutes.

## Local Mac build (when a Mac is available)

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # once
brew install xcodegen                                             # once
rustup toolchain install 1.89.0 --target aarch64-apple-ios,aarch64-apple-ios-sim  # once
RUSTUP_TOOLCHAIN=1.89.0 apps/stegoplus_ios/scripts/build-rust-ios.sh  # device + simulator libs
cd apps/stegoplus_ios && xcodegen generate && open StegoPlus.xcodeproj
```

Do not edit the generated project by hand. Change `project.yml` and
regenerate. If you raise the deployment target, keep `project.yml` and
`IPHONEOS_DEPLOYMENT_TARGET` (the script default and `codemagic.yaml`) in
sync.

### Sign and install on an iPhone 13 (free Apple account)

1. **Xcode → Settings → Accounts → +** → sign in with your Apple ID.
2. Set `PRODUCT_BUNDLE_IDENTIFIER` in `project.yml` to an identifier you own
   (for example `com.yourname.stegoplus`), then run `xcodegen generate` again.
3. **StegoPlus target → Signing & Capabilities**: tick *Automatically manage
   signing*, Team = *Your Name (Personal Team)*. Add no capabilities; this app
   needs none. To keep it across regenerations, set `DEVELOPMENT_TEAM` in
   `project.yml`.
4. Connect the iPhone by USB, unlock it, and tap **Trust This Computer**.
5. On the iPhone: **Settings → Privacy & Security → Developer Mode → On**. The
   phone restarts; confirm the prompt after it boots.
6. In Xcode, select the iPhone as the run destination and press **Run (⌘R)**.
7. On the iPhone: **Settings → General → VPN & Device Management → (your
   Apple ID) → Trust**, then open the app.

Free-account limits: the install **expires after 7 days** (re-run from Xcode
to renew). There is a limit of 3 sideloaded apps per device and 10 App IDs
per 7 days.

### On-device acceptance checklist

- [ ] Hide using a HEIC from Photos. The saved PNG appears in Files and is upright.
- [ ] Hide using a JPEG from Files.
- [ ] Save to *On My iPhone* (app folder, or any folder there).
- [ ] Reveal the saved PNG with the right passphrase and get the exact text.
- [ ] Wrong passphrase gives an error and shows no text.
- [ ] A message larger than the shown capacity is rejected before encrypting.
- [ ] The UI stays responsive (spinner animates) during encrypt and decrypt.
- [ ] Interoperability: a PNG from the iPhone reveals with the desktop or CLI
      app, and the other way round.
- [ ] Airplane mode: everything still works.
- [ ] Vault export and import: see the Phase 3E checklist in
      `STEGOPLUS_3E_HANDOFF.md` at the repository root.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `No such module 'StegoPlusCore'` | `SWIFT_INCLUDE_PATHS` does not reach `crates/stegoplus_core/include`, or `module.modulemap` is missing there. |
| `Undefined symbols: _stgplus_…` | Rust library not built for that SDK (run the script without `--device-only` for the Simulator) or the `OTHER_LDFLAGS` path is wrong. |
| Undefined system symbols (e.g. `_SecRandomCopyBytes`, `_iconv…`) | Compare with the `native-static-libs` line in `02-rust-build.log` and add the missing library to `project.yml`. |
| "built for newer iOS version" linker warnings | `IPHONEOS_DEPLOYMENT_TARGET` for Rust differs from the app's deployment target. |
| `cargo build --locked` fails | `Cargo.lock` is out of date; update and commit it. |
| `rustc 1.xx.0 is not supported by the following package: stegoplus_core … requires rustc 1.89` or `use of unstable library feature file_lock` | An older toolchain is in use. Check `01-rust-toolchain.log`; `RUSTUP_TOOLCHAIN` must be set in the workflow `vars`. |
| `error: expected rustc 1.89.0, got: …` | Something on `PATH` other than rustup's proxies answered `rustc`. Check `01-rust-toolchain.log`. |
| `brew install xcodegen` slow or failing | Homebrew network issue; rerun, or pin a XcodeGen release download. |
| Simulator build fails on an Intel Mac | Only `aarch64-apple-ios-sim` is built. Add `x86_64-apple-ios`, or use the device. |

## Unverified

Nothing below has been checked, because no Mac has run it yet:

- The Codemagic workflow end to end. This includes whether Codemagic accepts
  `xcode: "26.6"`, the rustup install and pinned `1.89.0` toolchain on the
  builder, `brew install xcodegen`, and whether artifacts are collected after
  a failed step.
- Cross-compiling the Rust core for `aarch64-apple-ios`. This includes
  `zstd-sys`, which compiles C with Xcode's clang, and the exact
  `native-static-libs` list.
- XcodeGen output from `project.yml`: generated Info.plist defaults, the
  shared scheme, and the per-SDK `OTHER_LDFLAGS` keys.
- Swift compilation of all sources with Xcode 26.6 in Swift 5 mode, and
  `import StegoPlusCore` through `SWIFT_INCLUDE_PATHS`.
- Whether `SWIFT_DEFAULT_ACTOR_ISOLATION` is honoured or ignored by the
  selected Xcode.
- Signing, installation, iPhone Files and Photos behaviour, and performance
  on an iPhone 13.
- All Phase 3D Swift code (vault UI, `VaultCore` pointer handling, actor use
  under Swift 5 mode). It was reviewed by reading, not compiled.
- File protection classes on vault files created by the Rust core, the
  app-switcher privacy cover, clipboard expiration, and background locking.
  These need a real device.

Verified on Linux only:

- `stegoplus.h` compiles with `-Wall -Wextra -Werror -pedantic`, links against
  the x86_64 library, and passes a C round-trip and error-code smoke test.
- `codemagic.yaml` and `project.yml` parse as YAML, and every script step
  passes `bash -n`.
- All paths referenced by the workflow and the project spec resolve in the
  repository.
