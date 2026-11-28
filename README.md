# StegoPlus

> **Status: PARKED: FUNCTIONAL PROTOTYPE** (`v0.2.0-prototype`). The project is paused, not abandoned. See [PROJECT_CLOSURE.md](PROJECT_CLOSURE.md).
>
> **Experimental software. Not approved for sensitive credentials.** It has had no independent security review. Don't store institutional or employer-managed credentials, including Campbell University accounts, or any password you can't afford to lose or expose.

StegoPlus encrypts data with AES-256-GCM and hides it inside ordinary PNG images. It has two uses:
- **Hide/Reveal:** hide a message in a picture, and recover it later.
- **Password vault:** a credential list sealed inside a PNG. The same file opens on iPhone, the desktop app and the command-line tool.

The original v1.0.1 capstone README is kept as [README_v1.0.1.md](README_v1.0.1.md).

## What works

These were verified by the owner on an iPhone 13 (iOS 18.6.2) and a Windows 11 Home 26H2 PC (build 26300.9974). The details are in [STEGOPLUS_3G_HANDOFF.md](STEGOPLUS_3G_HANDOFF.md).

- **iPhone ↔ Windows vault round trip:** create a vault on iPhone, export the PNG, open and edit it on Windows, then import it back.
- **Windows CLI:** create, add, list, get, update, delete, export and check a vault. The exported PNG is byte-identical to the original.
- **Backup recovery:** if the vault file is damaged, the CLI and the desktop app open the encrypted backup read-only, restore it, and keep the damaged file.
- **Conflict protection:** stale desktop edits never overwrite newer changes made elsewhere.
- **Windows clipboard:** copied passwords are kept out of Win+V history and cleared after 30 s, and other programs' clipboard content is left alone. 7 of 8 checks passed ([STEGOPLUS_3G_WIN001.md](STEGOPLUS_3G_WIN001.md)).
- **Reveal guard:** Reveal refuses to show a credential vault as a message, on every front end.
- **Hide/Reveal** of ordinary messages, password and diceware generators, and PNG capacity analysis.
- **Automated tests:** Rust core, CLI and desktop tests, on Linux.

## Known limitations

The full list, with file references, is in [STEGOPLUS_RELEASE_READINESS.md](STEGOPLUS_RELEASE_READINESS.md).

- **Master passphrase:** any passphrase is accepted, however weak, and the key-derivation cost is fixed (scrypt N=2^15). Use only the generated six-word passphrase.
- **Desktop locking:** the desktop app doesn't lock on minimise or when Windows locks the session. It locks only on Lock, after 10 minutes idle, or on quit.
- **Old copies:**
  - old copies (`.bak`, `.unreadable-*`, exports, backups) keep the credentials they held
  - the master passphrase can't be changed
- **Clipboard:**
  - Windows cloud clipboard sync exclusion is unverified
  - macOS and Linux copies have no clipboard-history protection
  - third-party clipboard managers and monitoring software aren't covered
- **Desktop app:**
  - the Content Security Policy is `null`
  - secrets in the WebView can't be wiped from memory
- **Platforms:** macOS and Linux desktop GUIs are untested.
- **Steganography:**
  - it can be detected; it hides what the data says, not that there is data
  - lossy transfer (Photos, messengers) destroys a vault, so move vaults only as files
- **Build identity:** every build reports version 1.0.1, so a build can't be traced to a commit.

## Repository layout

```
crates/stegoplus_core    Rust core: crypto, steganography, vault format, persistence, C interface
apps/stegoplus_cli       Command-line tool (hide, reveal, generate, vault …)
apps/stegoplus_desktop   Tauri desktop app (dist/ page, src-tauri/ Rust backend)
apps/stegoplus_ios       SwiftUI iPhone app (XcodeGen spec, Rust build script)
fixtures/                Synthetic portable-vault fixtures (synthetic passphrase only)
codemagic.yaml           Unsigned iOS CI build (manual)
```

## Build instructions

**Prerequisites:** Rust stable (tested with 1.89.0 on Linux and 1.93.1 MSVC on Windows) and Git. The desktop app also needs Node.js LTS.

**Core and CLI** (any platform):
```bash
cargo test --workspace --locked
cargo build -p stegoplus_cli --release --locked
./target/release/stegoplus_cli --help        # Windows: .\target\release\stegoplus_cli.exe --help
```

**Desktop app:**
- **Windows needs:** Visual Studio Build Tools ("Desktop development with C++") and WebView2.
- **Linux needs:** the WebKitGTK and GTK development packages.

```bash
cd apps/stegoplus_desktop
npm install
npm run tauri dev        # development
npm run tauri build      # release build and installers in src-tauri/target/release/bundle/
```

See [BUILD_INSTALL.md](BUILD_INSTALL.md) for Windows installer details.

**iOS app:** use Codemagic (no Mac needed) or a local Mac with Xcode and XcodeGen. See [apps/stegoplus_ios/README.md](apps/stegoplus_ios/README.md).

## Documentation

| Document | Content |
|---|---|
| [PROJECT_CLOSURE.md](PROJECT_CLOSURE.md) | Current state, and what's needed to resume |
| [STEGOPLUS_RELEASE_READINESS.md](STEGOPLUS_RELEASE_READINESS.md) | Security findings and readiness assessment |
| [STEGOPLUS_3G_HANDOFF.md](STEGOPLUS_3G_HANDOFF.md) | Phase 3G Windows and iPhone acceptance results |
| [STEGOPLUS_3G_WIN001.md](STEGOPLUS_3G_WIN001.md) | Windows clipboard fix |
| [STEGOPLUS_3C_HANDOFF.md](STEGOPLUS_3C_HANDOFF.md) to [STEGOPLUS_3F_HANDOFF.md](STEGOPLUS_3F_HANDOFF.md) | Earlier phase handoffs |
| [CREDENTIAL_VAULT_FORMAT_DESIGN.md](CREDENTIAL_VAULT_FORMAT_DESIGN.md) | Vault format design |
| [SECURITY_RATIONALE_v1.0.1.md](SECURITY_RATIONALE_v1.0.1.md) | Original v1.0.1 security rationale |

## License

Educational use. Not intended for malicious or unlawful purposes.
