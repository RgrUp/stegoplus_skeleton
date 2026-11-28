# StegoPlus Phase 3G Handoff: Windows and iPhone Acceptance

- **Branch:** `feature/stegoplus-3g-windows-clipboard`. `master` is untouched at `ae351ef`.
- **Scope:** this document records the owner's manual acceptance testing on Windows and iPhone. It changes no code.
- **Untracked files left untouched:** `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`
- **Status: WINDOWS ACCEPTANCE DOCUMENTED, READY FOR OWNER REVIEW.** macOS and Linux desktop testing has **not** been done.

## Executive summary

**Passed on real devices:**
- the iPhone ↔ Windows desktop credential-vault round trip
- the Windows CLI vault workflow
- CLI and desktop backup recovery
- desktop protection against overwriting newer changes made elsewhere
- the Windows clipboard fix 3G-WIN-001: 7 of 8 checks

**Fixed during 3G:** one defect, 3G-WIN-001, where copied passwords stayed in Win+V clipboard history. The fix is commit `05c9ea8`.

**Not yet verified:**
- macOS and Linux desktop GUIs
- Windows cloud clipboard sync
- Windows CLI path and quoting edge cases
- lock-held concurrency
- several desktop hardening decisions, listed under [Remaining work](#remaining-work)

**StegoPlus is not yet cleared for real credentials;** that needs an independent security review.

## Platforms tested

**Test environment (owner-verified):**
- **Mobile:** iPhone 13, iOS 18.6.2
- **Desktop:** Windows 11 Home, version 26H2, OS build 26300.9974
- **Windows toolchain:** `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1

The automated tests below ran separately, with Rust 1.89.0 on Linux in Docker.

| Platform | What was tested | Notes |
|---|---|---|
| **iPhone**, StegoPlus iOS app | create a vault, Export Vault PNG, import and unlock | iPhone 13, iOS 18.6.2 |
| **Windows**, StegoPlus Desktop (Tauri, WebView2) | open, edit, save, conflicts, backup restore, clipboard | Windows 11 Home 26H2 (build 26300.9974). Built with `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1. The clipboard checks were run on a build of `05c9ea8`. |
| **Windows**, `stegoplus_cli` release build | full vault command workflow, backup restore, Reveal guard | Windows 11 Home 26H2 (build 26300.9974); `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1 |
| macOS desktop | **Not tested** | |
| Linux desktop GUI | **Not tested** | Only compiled and unit-tested in Docker; never launched |

## Commits

| Commit | Content |
|---|---|
| `48c0c14` | 3F-1: never reveal a credential vault as a message (core, desktop, CLI) |
| `5d19a2b` | 3F-2: shared `VaultSession`, desktop password vault |
| `868dc45` | 3F-3: CLI vault commands, fixtures, [Phase 3F handoff](STEGOPLUS_3F_HANDOFF.md). This is the verified 3F checkpoint. |
| `05c9ea8` | **3G-WIN-001:** Windows protected clipboard ([details](STEGOPLUS_3G_WIN001.md)) |
| `251f3f5` | docs: 3G-WIN-001 acceptance record |
| *(the commit adding this file)* | docs: this handoff |

`05c9ea8` changes only the desktop clipboard code, its tests, the desktop `Cargo.toml` and `Cargo.lock`, and its document. The core, CLI, iOS app and vault format are the same as at `868dc45`. So the CLI and vault results below hold for either commit.

## Manual acceptance matrix

All tests used synthetic credentials and disposable vaults. No password or master passphrase is recorded here.

### Cross-platform interoperability: PASS

| Step | Result |
|---|---|
| Create an encrypted credential vault on iPhone | PASS |
| Export the vault PNG from iPhone | PASS |
| Open it in StegoPlus Desktop on Windows | PASS |
| Retrieve the original credentials on Windows | PASS |
| Add another credential on Windows and save | PASS |
| Move the updated PNG back to iPhone, import and unlock | PASS: the added credential is present |

**Result: PASS: iPhone ↔ Windows credential-vault round trip.** This covers Windows only. The same round trip has **not** been run with macOS or Linux desktop.

### Windows CLI: PASS for the steps listed

| Step | Result |
|---|---|
| Windows release build; CLI launches | PASS |
| Command help and vault subcommands | PASS |
| `vault create` with a generated six-word master passphrase | PASS |
| Interactive master-passphrase entry | PASS |
| `vault add` with a generated password | PASS |
| `vault list` shows items without passwords | PASS |
| `vault get` retrieves the password only when asked | PASS |
| `vault update` replaces the password; `get` returns the new value | PASS |
| `vault export` writes a PNG | PASS |
| Original and exported PNG have identical SHA-256 hashes | PASS |
| `reveal` refuses the credential vault | PASS |
| No `revealed.bin` created in the tested directory | PASS |
| `vault delete` asks for confirmation | PASS |
| The deletion persists after a fresh unlock | PASS |
| `vault check` opens the current primary file | PASS |

**Not run on Windows:**
- paths with spaces, backslashes or quoting in PowerShell and cmd
- a wrong passphrase, missing-file and other error-path tests
- `export` refusing the vault, its `.bak` and its `.lock`, or an existing file without `--force`
- a CLI write while another program holds the lock

These remain open. See [Remaining work](#remaining-work).

### CLI backup recovery: PASS

On an isolated disposable vault:

| Step | Result |
|---|---|
| Corrupt the primary PNG | Done |
| CLI detects the damage and opens the encrypted backup read-only | PASS |
| Backup holds the previous credential | PASS |
| `vault restore` | PASS |
| `vault check` reopens the restored primary | PASS |
| The damaged original is kept as `.unreadable-*` | PASS |

### Desktop conflict protection: PASS

| Step | Result |
|---|---|
| 1. Open a vault with one credential in Desktop | Done |
| 2. Add a second credential through the CLI | Done |
| 3. Edit the first credential in Desktop | NOT SAVED warning, with Try Saving Again and Discard Unsaved Changes |
| 4. Discard Unsaved Changes | Both credentials shown; the failed edit is discarded |

**Result: PASS: stale desktop changes did not overwrite newer CLI changes.**

### Desktop backup restoration: PASS

On another isolated disposable copy:

| Step | Result |
|---|---|
| Damage the primary PNG | Done |
| Desktop opens the backup read-only, with one recovered credential | PASS |
| Restore This Version | PASS |
| Desktop returns to saved status | PASS |
| The recovered credential is available | PASS |
| Files present afterwards: the restored PNG, the encrypted `.bak`, the `.lock`, and the kept `.unreadable-*` file | PASS |

### Windows clipboard security (3G-WIN-001): 7 of 8 PASS

The full design, race review, checklist and acceptance record are in [STEGOPLUS_3G_WIN001.md](STEGOPLUS_3G_WIN001.md#acceptance-record).

| Check | Result |
|---|---|
| Copy, then paste immediately | PASS |
| Password left out of Win+V clipboard history | PASS |
| The clipboard is cleared when the timer runs out | PASS |
| No blank clipboard-history entry is created | PASS |
| Normal app exit clears the copied password | PASS |
| New unrelated clipboard content survives the clear | PASS |
| A second copied password isn't wiped by the first copy's timer | PASS |
| Cloud clipboard sync doesn't receive the password | **NOT VERIFIED** |

**This protection does not cover:**
- third-party clipboard managers
- endpoint monitoring software or malware
- any program reading the clipboard before it clears (up to 30 s for the vault, 15 s for Hide/Reveal)
- a crash, forced kill or power loss, which skips the exit clear

Clipboard history entries made before `05c9ea8` must be deleted by hand.

## Automated tests

Run with Rust 1.89.0 in Docker, on Linux.

| Suite | Result | Where recorded |
|---|---|---|
| `stegoplus_core` unit tests | 152 passed | [3F handoff](STEGOPLUS_3F_HANDOFF.md#test-results-rust-1890-docker) |
| `stegoplus_core` portable fixtures | 1 passed (generator ignored on purpose) | 3F handoff |
| `stegoplus_cli` | 8 passed (2 Reveal-guard, 6 vault command tests) | 3F handoff |
| Desktop `cargo test` at `05c9ea8` | 19 passed: 12 clipboard-protocol tests and 7 vault tests | [3G-WIN-001](STEGOPLUS_3G_WIN001.md#tests) |
| Desktop clippy, Linux and Windows target | Only the existing diceware warning (`main.rs:153`) | 3G-WIN-001 |
| Windows link (MinGW cross-build) | Not linked: a GNU-toolchain limit. The owner built natively on Windows with `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1. | 3G-WIN-001 |

The two ignored real-clipboard tests (`cargo test secure_clipboard -- --ignored --test-threads=1`) have not been reported as run on Windows.

## Defects found and fixed

| ID | Defect | Fix |
|---|---|---|
| 3F-1 | Reveal could output a credential vault's decrypted payload as a "message" | `48c0c14`: Reveal refuses vaults on core, desktop and CLI. Confirmed on Windows CLI in 3G. |
| 3F (testing) | Core debug tracing printed to stdout in debug builds, mixing into CLI output | Fixed in `868dc45`: stderr only, only when `STEGOPLUS_DEBUG` is set |
| **3G-WIN-001** | Desktop Copy Password left passwords in Win+V history; the "clear" added a blank entry | `05c9ea8`: protected copy that fails closed, plus clears that leave other programs' content alone. Accepted 7/8 in `251f3f5`. |

No new defects were found in the 3G interoperability, CLI, conflict or backup tests.

## Remaining risks

- **Clipboard:** see the 3G-WIN-001 limitations above. Cloud sync exclusion is untested. Users who need that assurance should turn off "Sync across devices".
- **Sensitive memory:** revealed passwords, notes and typed passphrases exist as JavaScript strings in the WebView and can't be wiped. Strings passed between the page and Rust aren't zeroized. See 3F limitation 1.
- **Desktop CSP is `null`** (3F limitation 2).
- **No lock on minimise, focus loss or Windows workstation lock.** Only explicit Lock, the 10-minute idle lock and quitting lock the vault.
- **CLI output:** `vault get` prints the password to stdout, where scrollback, recording or redirection can capture it. The CLI warns about this.
- **Carried over from earlier phases:**
  - the detectable cleartext stego header
  - advisory file locking only
  - no master-passphrase change
  - `.unreadable-*` quarantine files are never cleaned up
  - copies of a vault diverge, with no merge

## Remaining work

None of these has passed yet.

| Item | Type |
|---|---|
| macOS desktop runtime tests, including the iPhone round trip, clipboard and dialogs | Acceptance |
| Linux desktop GUI runtime tests, including clipboard ownership and the clear | Acceptance |
| Windows cloud clipboard sync (3G-WIN-001 step 8; needs a second signed-in device) | Acceptance |
| Windows CLI paths with spaces, backslashes and quoting in PowerShell and cmd; error-path tests | Acceptance |
| Lock-held concurrency: a CLI write while the desktop app is mid-save, and two writers at once | Acceptance |
| Desktop Content Security Policy review | Security decision |
| Desktop lock on minimise and on Windows workstation lock | Security decision |
| Sensitive-memory and clipboard limitations above | Accepted risk, or future work |
| Independent security review before use with real credentials | Release gate |

## Recommendation for the next gate

1. **Owner review of this handoff,** then decide whether to merge the 3F and 3G branches toward `master`. Nothing has been merged.
2. **Finish acceptance on macOS and Linux** with the [3F checklist](STEGOPLUS_3F_HANDOFF.md#desktop-and-cli-acceptance-checklist), and verify Windows cloud sync if a second device is available.
3. **Make the two desktop security decisions** (CSP, lock on minimise or workstation lock) before any further feature work.
4. **Commission an independent security review** before anyone stores real credentials.

Do not start the next development phase until the owner accepts this handoff.
