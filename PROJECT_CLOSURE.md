# StegoPlus Project Status: PARKED, FUNCTIONAL PROTOTYPE

- **Status:** **PARKED, not abandoned.** Development is paused at a working, tested prototype.
- **Milestone:** tag `v0.2.0-prototype`, on branch `feature/stegoplus-3g-windows-clipboard`.
- **`master`:** still at the v1.0.1 line (`ae351ef`). The 3D–3G work is not merged.
- **Approval:** **experimental, not approved for sensitive credentials.** No independent security review has been done.
- **Parked on:** 2026-11-28

## Current state

**Works and is verified on devices** (iPhone 13 with iOS 18.6.2; Windows 11 Home 26H2, build 26300.9974):
- iPhone ↔ Windows password-vault round trip
- Windows CLI vault workflow
- CLI and desktop backup recovery
- desktop conflict protection
- the Windows protected clipboard (7 of 8 checks)

See [STEGOPLUS_3G_HANDOFF.md](STEGOPLUS_3G_HANDOFF.md).

**Built but not verified:**
- macOS and Linux desktop GUIs
- Windows cloud clipboard sync exclusion
- Windows CLI path and quoting edge cases
- lock-held concurrency

**Known gaps** ([STEGOPLUS_RELEASE_READINESS.md](STEGOPLUS_RELEASE_READINESS.md)):
- master passphrase strength isn't enforced (H1)
- no independent review (H2)
- no desktop lock on minimise or workstation lock (M1)
- old copies keep credentials (M2)
- WebView secrets can't be wiped (M3)
- no macOS/Linux clipboard protection (M4)
- CSP is `null` (M6)
- builds can't be identified (M7)

**Suitability:**
- **Synthetic testing:** yes.
- **Limited personal evaluation:** not yet.
- **Institutional credentials (including Campbell University) and public release:** no.

## Milestone history

| Phase | Commits | Result |
|---|---|---|
| v1.0.1 | `master`, `ae351ef` | Desktop Hide/Reveal capstone release |
| 3C | (in earlier history) | Vault persistence: atomic save, backup, locking |
| 3D | `e0e3ee1`, `8427ba7`, `c2202dc`, `c758b63` | iOS password vault on the native core |
| 3E | `6529c79`, `d409cd3` | Lossless vault export (iOS) |
| 3F | `48c0c14`, `5d19a2b`, `868dc45` | Desktop and CLI vault, Reveal guard |
| 3G | `05c9ea8` and documentation | Windows clipboard fix; Windows and iPhone acceptance; readiness review |

## To resume development

1. **Re-establish the baseline:**
   - Check out `v0.2.0-prototype`.
   - Run `cargo test --workspace --locked` and the desktop tests.
   - Confirm the Rust toolchain still builds; the code was tested with 1.89.0 and 1.93.1.
   - Rebuild iOS on Codemagic, since the Xcode image may have changed.
2. **Decide on merging:** merge the feature branch into `master`, or keep `master` as the v1.0.1 line.
3. **Phase 3H, hardening** ([readiness review, next gate](STEGOPLUS_RELEASE_READINESS.md#recommended-next-development-gate)):
   - enforce master-passphrase strength
   - lock the desktop app on minimise and workstation lock
   - clear legacy secrets on lock
   - stamp the commit into every build
   - decide on a strict CSP
4. **Finish acceptance:**
   - macOS and Linux desktop, including clipboard protection on those platforms
   - Windows cloud sync
   - CLI edge cases
   - lock-held concurrency
5. **Independent security review** before any real-credential use beyond a limited personal evaluation.
6. **Later:**
   - a vault format version with stronger, adjustable key derivation
   - master-passphrase change
   - wiping old copies

**Constraints to keep:**
- Use synthetic credentials only in tests and documents.
- Don't change the vault format without a reviewed migration plan; the iPhone, desktop and CLI must stay compatible.
- Keep the committed fixtures in `fixtures/portable-vault-v1` passing.

**Tooling notes for resuming:**
- The desktop Windows build must be linked with MSVC. The MinGW cross-build fails at link time.
- The iOS build runs only on Codemagic or a Mac.
