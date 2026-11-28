# StegoPlus Release Baseline and Security Readiness Review

- **Reviewed revision:** `d03d722` on `feature/stegoplus-3g-windows-clipboard`
- **Review date:** 2026-11-28
- **Type:** a read-only review of the source and the recorded acceptance results. No code was changed.
- **This is not an independent security audit.** It is a self-review by the development assistant that built most of the code under review. Treat it as input to an independent review, not a substitute for one.

## Executive summary

StegoPlus has passed every manual test the owner ran on an iPhone 13 and a Windows 11 PC:
- the iPhone ↔ Windows vault round trip
- the Windows CLI workflow
- backup recovery
- conflict protection
- 7 of 8 Windows clipboard checks

The core design is sound:
- authenticated encryption (AES-256-GCM) with a fresh random salt and nonce on every save
- saves that replace the file in one step and refuse to overwrite newer changes
- a guard that stops Reveal from showing a credential vault

This review found no defect that exposes credentials in normal use. Several gaps matter before real credentials are stored, though:

1. **Any master passphrase is accepted, however weak,** and the key-derivation cost is fixed and moderate. Anyone who obtains a copy of the vault PNG can guess the passphrase offline for as long as they like (finding H1).
2. **The desktop app doesn't lock** when it is minimised, loses focus or Windows locks the session (M1).
3. **Old copies keep old credentials:** the `.bak`, quarantine files, exports and cloud or device backups. The master passphrase can't be changed (M2).
4. **Builds can't be identified:** every build reports version 1.0.1, and the exact commits of the tested builds weren't recorded (M7).
5. **No independent security review** has been done.

**Recommendations:**

| Use | Recommendation |
|---|---|
| Synthetic testing | **Ready** |
| Limited personal evaluation | **Not yet.** Acceptable after the "required before limited evaluation" items below, for low-value personal credentials that are also kept elsewhere. |
| Institutional credentials, including Campbell University or any other employer | **No** |
| Public release | **No** |

## Verified release baseline

### Git state (checked 2026-11-28)

| Item | Value |
|---|---|
| Branch | `feature/stegoplus-3g-windows-clipboard`, tracking `origin/feature/stegoplus-3g-windows-clipboard` |
| HEAD | `d03d722`, level with the remote branch (not ahead or behind) |
| `master` | `ae351ef`, unchanged. No 3D–3G work is merged. |
| Tags | `v0.1.0`, `v1.0.1`. No tag marks a 3G baseline. |
| Phase 3G documents | committed: `05c9ea8`, `251f3f5`, `7d9ad1b`, `d03d722` |
| Untracked files | `.aider.chat.history.md`, `.aider.input.history`, `.aider.tags.cache.v4/`, left untouched |

Branch history from `master` onward:
- 3D: `e0e3ee1`, `8427ba7`, `c2202dc`
- 3D corrections: `c758b63`
- 3E: `6529c79`, `d409cd3`
- 3F: `48c0c14`, `5d19a2b`, `868dc45`
- 3G: `05c9ea8`, `251f3f5`, `7d9ad1b`, `d03d722`

### Tested builds

| Build | Source revision | Evidence |
|---|---|---|
| Windows desktop, clipboard checks | `05c9ea8` | Owner-reported ([3G-WIN-001 acceptance record](STEGOPLUS_3G_WIN001.md#acceptance-record)) |
| Windows desktop, interoperability, conflict and backup tests | **NOT VERIFIED.** It must be `5d19a2b` or later, because the desktop vault first appears there. | No build identifier recorded |
| Windows desktop, debug or release build | **NOT VERIFIED** | |
| Windows CLI | **NOT VERIFIED.** It must be `868dc45` or later, because the vault commands first appear there. The owner reported a release build. | No build identifier recorded |
| iOS app on the iPhone | **NOT VERIFIED.** It must be `6529c79` or later, because Export Vault PNG first appears there. | Codemagic build number not recorded |

`05c9ea8` changes only desktop clipboard code. So any build from `868dc45` onward has the same core, CLI and vault behaviour as the reviewed revision.

**Test environment (owner-verified):**
- iPhone 13, iOS 18.6.2
- Windows 11 Home 26H2, build 26300.9974
- `x86_64-pc-windows-msvc`, Rust/Cargo 1.93.1

Automated tests ran separately with Rust 1.89.0 on Linux in Docker ([3G handoff](STEGOPLUS_3G_HANDOFF.md#automated-tests)).

## Security findings, by severity

The **Kind** column uses these four labels:
- **CONFIRMED DEFECT:** the code doesn't do what it is meant to do.
- **SECURITY RISK:** the behaviour is confirmed in the source and weakens protection.
- **UNVERIFIED:** may or may not be a problem; needs testing.
- **ACCEPTED LIMITATION:** known and documented by design.

Line numbers refer to `d03d722`.

### High

**H1: no master-passphrase strength requirement, and a fixed, moderate key-derivation cost.** SECURITY RISK.
- **Where:**
  - `crates/stegoplus_core/src/vault/image.rs:131` rejects only an empty passphrase.
  - The same applies on the desktop (`apps/stegoplus_desktop/dist/index.html:855-860`), the CLI (`apps/stegoplus_cli/src/main.rs:238`) and iOS (`apps/stegoplus_ios/Sources/NewVaultView.swift:36`).
  - scrypt uses N=2^15, r=8, p=1 (`crates/stegoplus_core/src/crypto.rs:17,46`). These values are fixed in code, not stored in the file, so they can't be raised without a format change.
- **Impact:** the vault is a portable PNG that is meant to be copied and moved, so assume an attacker can get a copy. A short or reused passphrase can then be guessed offline at GPU speed. The generated six-word passphrase (about 77 bits) is strong enough. A user-chosen passphrase may not be.
- **Minimum mitigation:**
  - **Now, by policy:** for any real credential, use only a generated six-word passphrase.
  - **In code (next gate):** require the generated passphrase, or reject weak ones with a strength estimate, on all three front ends.
  - **Later:** a new format version that stores stronger, adjustable scrypt settings. It needs its own review.

**H2: no independent security review, and the tested builds can't be identified.** UNVERIFIED.
- **Impact:** every assurance in this document comes from the people who built it. See M7 for build identity.
- **Minimum mitigation:** an independent review of the core cryptography, persistence, the C interface and the desktop IPC before any real-credential use beyond a limited personal evaluation.

### Medium

**M1: the desktop app doesn't lock on minimise, focus loss or Windows workstation lock.** SECURITY RISK, confirmed in the source.
- **Where:**
  - `apps/stegoplus_desktop/src-tauri/src/main.rs:513-585` registers no window-event or session-lock handler.
  - The only automatic lock is a JavaScript timer: 10 minutes idle, `dist/index.html:799-812`.
  - WebView2 may slow timers in hidden windows, so that lock may come late. That is UNVERIFIED.
- **Impact:** an unlocked vault stays open behind a minimised window or a locked screen. When the screen is unlocked, the credentials list is still there.
- **Minimum mitigation:**
  - **Policy:** click Lock before leaving the computer.
  - **Code:** lock on minimise and on Windows session lock, with a Rust-side idle deadline as a backstop.

**M2: old copies keep old credentials, and the master passphrase can't be changed.** SECURITY RISK.
- **Where:**
  - Each save keeps the previous version as `.bak` (`crates/stegoplus_core/src/vault/persist.rs:29,45`).
  - `.unreadable-*` files pile up and are never deleted (`persist.rs:49`).
  - Exports, cloud-synced folders (for example OneDrive version history) and iPhone backups keep further copies.
- **Impact:** a deleted or replaced credential can still be recovered from an older copy by anyone who has the master passphrase. If the passphrase leaks, every copy ever made is exposed, and the only remedy is a new vault and changing every stored password.
- **Minimum mitigation:**
  - Document this.
  - When a credential is compromised, change it at the service, not just in the vault.
  - Keep vaults out of folders with long version history, or accept it.
  - Later: a passphrase change, and an option to wipe old copies.

**M3: secrets in WebView and JavaScript memory, and legacy secrets kept until wiped by hand.** SECURITY RISK.
- **Where:**
  - Revealed passwords, notes and typed passphrases pass through JavaScript strings and Tauri IPC, which can't be zeroized ([3F limitation 1](STEGOPLUS_3F_HANDOFF.md#known-security-limitations)).
  - The Hide/Reveal "last password" and "last revealed" values (`main.rs:20-23,96-99,226`) stay in memory until the user clicks Zeroize. Vault Lock and the idle lock don't clear them.
- **Impact:** secrets can stay in process memory, and in crash dumps (L2), longer than the user expects.
- **Minimum mitigation:**
  - Clear the legacy values on vault lock, idle lock and window hide.
  - Accept the WebView string limitation, and say so in the policy.

**M4: macOS and Linux desktop copies have no clipboard-history protection.** SECURITY RISK, confirmed in the source. The effect on a device is UNVERIFIED.
- **Where:**
  - Copying uses plain `arboard` `set_text`.
  - The clear writes an empty string: `apps/stegoplus_desktop/src-tauri/src/secure_clipboard.rs:302-322`.
  - That is the behaviour 3G-WIN-001 fixed on Windows.
- **Impact:** on macOS, Universal Clipboard may send the password to nearby Apple devices. On Linux, clipboard managers may keep it.
- **Minimum mitigation:**
  - Until fixed and tested, don't evaluate on macOS or Linux desktop with real credentials.
  - Later: add the platform hints that ask clipboard managers to skip the item, and test them on devices.

**M5: Windows cloud clipboard sync exclusion not verified.** UNVERIFIED.
- **Where:** [3G-WIN-001](STEGOPLUS_3G_WIN001.md#acceptance-record), step 8.
- **Mitigation:** turn off Settings → System → Clipboard → "Sync across devices" during evaluation, or verify with a second device.

**M6: desktop Content Security Policy is `null`, and the Tauri API is exposed globally.** SECURITY RISK, defence in depth.
- **Where:** `apps/stegoplus_desktop/src-tauri/tauri.conf.json:36` (`"csp": null`) and `:10` (`withGlobalTauri: true`).
- **Impact:** any script that got into the page could call every command, including `vault_reveal`, while the vault is unlocked.
- **Mitigating factors found:**
  - The page loads no remote resources (no `http(s)://` references).
  - It writes data with `textContent`, never `innerHTML` (`dist/index.html:567`, 3F vault UI).
- **Minimum mitigation:** a strict CSP (`default-src 'self'`, no remote script), tested against the splash screen and video.

**M7: builds can't be identified.** SECURITY RISK, release process.
- **Where:** every build reports version 1.0.1 (`tauri.conf.json:4`, desktop `Cargo.toml`). No commit is stamped into the desktop, CLI or iOS builds.
- **Impact:** test results can't be tied to a binary, and a stale or modified build can't be detected.
- **Minimum mitigation:**
  - **Now:** record the commit and build number for every evaluation build.
  - **Later:** stamp the commit into About / `--version`, and tag the baseline.

### Low

**L1: WebView2 autofill could store values from the legacy Hide/Reveal fields.** UNVERIFIED.
- **Where:** the passphrase and message fields `h_pass`, `r_pass` and `h_msg` (`dist/index.html:399,411,433`) are plain-text inputs without `autocomplete="off"`. The vault fields do have it.
- **Mitigation:** add `autocomplete="off"` and use password inputs. Check the WebView2 user-data folder after use.

**L2: crash dumps and Windows Error Reporting may capture process memory.** UNVERIFIED.
- **Impact:** a crash while unlocked could write secrets into a dump file.
- **Mitigation:** accept the risk, or opt out of local dumps. Treat crash reports as sensitive.

**L3: the Hide/Reveal clear delay `ttl_ms` is ignored.** CONFIRMED DEFECT, no current impact.
- **Where:** the page sends `ttl_ms` (`dist/index.html:577,586`). Tauri expects `ttlMs` for the `copy_last_password` and `copy_last_revealed` parameters (`main.rs:238,251`), so it uses the default. That default (15 s) equals the value sent.
- **Mitigation:** rename the parameter when the page is next changed.

**L4: legacy plaintext output and passphrases on the command line.** SECURITY RISK, legacy feature.
- **Where:**
  - CLI `reveal` writes the decrypted message to `revealed.bin`, with default permissions, and silently overwrites an existing file. See `apps/stegoplus_cli/src/main.rs:668-672` and the write in `crates/stegoplus_core/src/stego.rs` (`reveal_file`, the `fs::write` around line 519).
  - The `hide` and `reveal` passphrase can still be given as a command-line argument (`main.rs:31,45`), which ends up in shell history and process listings.
  - Desktop Hide/Reveal shows passphrases in plain text (`dist/index.html:399,433`).
- **Not affected:** vaults are refused before any file is written. This was verified on Windows in 3G.
- **Mitigation:** policy: never put a credential into Hide/Reveal; use the prompt, not the argument. Later: refuse to overwrite, and owner-only permissions.

**L5: desktop logs file paths to stdout.** SECURITY RISK, minor.
- **Where:** `main.rs:28,34-37,55,78`.
- **Impact:** paths only, never secrets. Windows release builds have no console. On macOS and Linux they show up when the app is started from a terminal.

**L6: no owner-only file permissions on Windows.** ACCEPTED LIMITATION.
- **Where:** `persist.rs:790-798` sets mode 0600 on Unix only. On Windows, files take the folder's permissions.
- **Impact:** the file is encrypted, so this only exposes a copy to offline guessing (H1).

**L7: persistence boundaries.** ACCEPTED LIMITATION, partly UNVERIFIED.
- **What:**
  - locking is advisory
  - there is a small unclosed gap between the final check and the rename
  - Windows has no directory `fsync`
  - a Windows rename may fail if another program (antivirus or a sync client) holds the file open. It fails safely, with the save reported as not saved.
- **Where:** `persist.rs:55-115`.
- **Status:** a stale write was tested and refused. Lock-held concurrency is UNVERIFIED on Windows.

**L8: the steganography can be detected, and lossy transfer destroys the vault.** ACCEPTED LIMITATION.
- **Detection:** the cleartext `STG+` header (`crates/stegoplus_core/src/header.rs:4`) and LSB embedding mean anyone looking can tell the image carries data. StegoPlus hides *what* the data says, not *that* there is data.
- **Lossy transfer:** messengers and Photos recompress images, which destroys the vault. Move it only as a file ([3F handoff](STEGOPLUS_3F_HANDOFF.md#iphone--desktop-compatibility-test)).

**L9: iOS screenshots and screen recording while the app is active.** ACCEPTED LIMITATION.
- **What:** the privacy cover applies only when the app is inactive (`apps/stegoplus_ios/Sources/PrivacyCover.swift:18`). Screenshots and recordings taken while it is active are not blocked.

**L10: CLI `vault get` prints the password to stdout.** ACCEPTED LIMITATION.
- **What:** this is only on explicit request, with a warning on stderr (`main.rs:571`).

### Strengths found in the source and in testing

- **Encryption:** AES-256-GCM authenticated encryption, a random 16-byte salt and 12-byte nonce on every save, and a zeroized derived key (`crypto.rs:15-64`). A wrong passphrase and a damaged file give the same generic error.
- **Saving:** verified atomic saves, refusal of stale writes, and a verified encrypted backup with read-only fallback and restore (`persist.rs`). The 3G conflict and backup tests passed on Windows.
- **Reveal guard:** credential vaults are refused by Reveal on every front end (3F-1). This was verified on Windows CLI with no `revealed.bin` created.
- **Windows clipboard:** protected copy that fails closed. It never places the text without its markers, and on failure it empties the clipboard (`secure_clipboard.rs:103-130`). Clears leave other programs' content alone. 7 of 8 checks passed on a device.
- **iOS:**
  - files use complete data protection and live outside the Files-visible folder (`VaultStorage.swift:13,32-37`)
  - the vault locks when the app goes to the background (`StegoPlusApp.swift:30`)
  - copies stay on the device and expire (`PrivacyCover.swift:49-51`)
- **Fixtures:** the committed synthetic fixtures check on every test run that the format stays portable across platforms.

## Outstanding verification

| Item | Status |
|---|---|
| macOS desktop runtime, round trip and clipboard (M4) | NOT VERIFIED |
| Linux desktop GUI runtime and clipboard (M4) | NOT VERIFIED |
| Windows cloud clipboard sync (M5) | NOT VERIFIED |
| Windows CLI paths, quoting and error paths | NOT VERIFIED |
| Lock-held concurrency on Windows (L7) | NOT VERIFIED |
| Idle lock while minimised (M1) | NOT VERIFIED |
| WebView2 autofill and user-data contents (L1) | NOT VERIFIED |
| Source revisions of the tested Windows desktop, CLI and iOS builds (M7) | NOT VERIFIED |
| Independent security review (H2) | NOT DONE |

## Minimum corrective actions

**Before a limited personal evaluation.** Items 1–3 are procedural and can start now; item 4 needs a small code change, unless you accept the policy workaround.
1. Use only a generated six-word master passphrase for any real credential (H1).
2. Record the commit and build number of every evaluation build (M7).
3. Turn off Windows clipboard "Sync across devices" (M5), and evaluate only on iPhone and Windows (M4).
4. Desktop lock on minimise and on workstation lock (M1). **Or, by policy:** always click Lock before leaving the computer, and accept the risk.

**Before broader release**, everything above, plus:
- enforce passphrase strength in code (H1)
- clear legacy secrets on lock (M3)
- a strict CSP (M6)
- clipboard hints on macOS and Linux, tested on devices (M4)
- build stamping and a tagged baseline (M7)
- macOS and Linux acceptance
- an independent security review (H2)
- user-facing documentation of M2 and L8

## Controlled-evaluation guidance

This is the minimum safe-use policy for StegoPlus as an **experimental** credential manager.

1. **Credentials:**
   - Use synthetic credentials until the actions above are complete.
   - After that, use only **low-value personal** credentials whose loss or exposure you could tolerate.
   - Keep every credential **also** in your existing password manager, which stays the source of truth.
2. **Institutional credentials: never.** Don't store Campbell University credentials, other employer-managed credentials, or anything covered by an institutional policy. That would need the institution's explicit written authorization and compliance with its credential-management policy. No such authorization is assumed here.
3. **Master passphrase:**
   - Use only a generated six-word passphrase. Don't use it anywhere else.
   - Keep a written copy in a secure place. There is no recovery.
   - If it may have been exposed, stop using that vault. Make a new vault with a new passphrase, and change the stored passwords at each service.
4. **Copies and backups:**
   - Keep at least two encrypted PNG copies on different devices or media. Don't depend on the single copy in the iPhone app container.
   - Move vaults only as files, not through Photos or messengers.
   - After an export, check it opens, or compare SHA-256 hashes for an unchanged vault.
   - Remember that every old copy still holds the credentials it had (M2).
5. **Clipboard, screenshots and recording:**
   - Copy only when needed and paste immediately.
   - Don't use StegoPlus while screen sharing, recording or remote-desktop clipboard sharing is active.
   - Avoid machines with third-party clipboard managers.
   - Don't screenshot an unlocked vault.
6. **Computers:**
   - Use only your own, up-to-date, trusted computers and phone.
   - Never use shared, public, employer-managed or monitored machines. Endpoint monitoring can read the clipboard and screen.
   - Lock the vault, or quit, before leaving the computer.
7. **Hide/Reveal:** never put credentials into the legacy Hide/Reveal features (L4).
8. **Suspend the evaluation immediately if:**
   - the vault fails to open, or credentials are missing or wrong
   - a copied password shows up in clipboard history or on another device
   - a crash happens while the vault is unlocked
   - the passphrase may have been exposed
   - a device is lost or compromised
   - an unexpected file appears next to the vault, or it is unexpectedly missing
   - any behaviour contradicts this document

   Then stop using the vault, rely on your primary password manager, change any credential that may be affected, and report the problem.

## Release-readiness matrix

### 1. Already verified and passed

| Item | Evidence |
|---|---|
| iPhone ↔ Windows credential-vault round trip | [3G handoff](STEGOPLUS_3G_HANDOFF.md#cross-platform-interoperability-pass) |
| Windows CLI vault workflow, export hash identity, Reveal guard | [3G handoff](STEGOPLUS_3G_HANDOFF.md#windows-cli-pass-for-the-steps-listed) |
| CLI backup recovery | [3G handoff](STEGOPLUS_3G_HANDOFF.md#cli-backup-recovery-pass) |
| Desktop conflict protection | [3G handoff](STEGOPLUS_3G_HANDOFF.md#desktop-conflict-protection-pass) |
| Desktop backup restoration | [3G handoff](STEGOPLUS_3G_HANDOFF.md#desktop-backup-restoration-pass) |
| Windows clipboard, 7 of 8 local checks | [3G-WIN-001](STEGOPLUS_3G_WIN001.md#acceptance-record) |
| Automated core, CLI and desktop tests (Linux) | [3F handoff](STEGOPLUS_3F_HANDOFF.md#test-results-rust-1890-docker), [3G-WIN-001](STEGOPLUS_3G_WIN001.md#tests) |
| iOS vault, export and lossless round trip | [3D](STEGOPLUS_3D_HANDOFF.md) and [3E](STEGOPLUS_3E_HANDOFF.md) handoffs, plus the 3G round trip |

### 2. Required before limited evaluation

| Item | Finding |
|---|---|
| Use only a generated six-word passphrase (policy) | H1 |
| Record build revisions | M7 |
| Cloud clipboard sync off; iPhone and Windows only | M5, M4 |
| Desktop lock on minimise and workstation lock, or the manual-lock policy | M1 |
| Owner accepts the controlled-evaluation guidance above | — |

### 3. Required before broader release

| Item | Finding |
|---|---|
| Passphrase strength enforced in code | H1 |
| Independent security review | H2 |
| Clear legacy secrets on lock | M3 |
| Strict desktop CSP | M6 |
| macOS and Linux clipboard protection, plus acceptance testing | M4 |
| Build stamping and a tagged, merged baseline | M7 |
| Cloud sync, CLI path and lock-held verification | M5, L7 |
| User documentation of old copies, steganography detectability and file-only transfer | M2, L8 |

### 4. Optional future improvements

| Item | Finding |
|---|---|
| A format version with stronger, adjustable scrypt settings | H1 |
| Master-passphrase change; wiping old copies and quarantine files | M2 |
| Refuse to overwrite `revealed.bin`; owner-only permissions | L4 |
| `autocomplete="off"` and password inputs in Hide/Reveal; fix `ttl_ms` | L1, L3 |
| Hide the desktop window from screen capture | L9 (desktop) |
| Opt out of crash dumps | L2 |

### Suitability

| Use | Recommendation | Reason |
|---|---|---|
| **Synthetic testing** | **Ready** | Verified on iPhone and Windows. Fails safely on conflicts and damage. |
| **Limited personal evaluation** | **Conditional, not yet.** Ready once the section 2 items are done, for low-value personal credentials that are also kept elsewhere, on iPhone and Windows only. | H1, M1 and M7 are open. Everything else is a documented risk with a procedural control. |
| **Institutional credential use** | **Not suitable** | Needs institutional authorization, an independent review and the section 3 items. Campbell University and employer credentials must not be stored. |
| **Public release** | **Not suitable** | Section 3 items are open; no independent review; macOS and Linux untested; builds unidentifiable. |

## Findings that should prevent real-credential use now

- **H1:** a weak user-chosen passphrase is accepted. Until a generated passphrase is required by policy or in code, don't store real credentials.
- **M1:** no desktop lock on minimise or workstation lock. Mitigate by manual-lock policy or a code fix first.
- **M7:** tested builds aren't identified. Record them first.
- **H2:** no independent review. This blocks anything beyond a limited personal evaluation.

## Recommended next development gate

**Phase 3H, a small hardening gate**, started only on your approval:
1. Require a generated passphrase, or reject weak ones, on all three front ends (H1).
2. Lock the desktop vault on minimise and on Windows session lock, with a Rust-side idle deadline (M1).
3. Clear the legacy Hide/Reveal secrets on lock (M3), and fix `ttl_ms` (L3).
4. Stamp the commit into the desktop About screen, the CLI `--version` and the iOS build (M7).
5. Decide on and test a strict CSP (M6).

Then:
- macOS and Linux acceptance, including M4
- Windows cloud sync verification
- an independent security review before anything broader than a limited personal evaluation

A scrypt-parameter format change (H1, later) should be planned separately and reviewed on its own, because it affects vault portability.
