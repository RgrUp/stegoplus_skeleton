# Portable vault fixtures (synthetic)

Synthetic test files for cross-platform checks (Phase 3G). **Everything here
is fake, including the published passphrase; these files protect nothing.**

| File | What it is |
|---|---|
| `vault.png` | A StegoPlus password vault photo (520 × 520 PNG) with 3 synthetic items |
| `message.png` | An ordinary hidden message in the same picture (not a vault) |
| `expected.json` | The passphrase and the exact expected contents |

Passphrase for both: `synthetic fixture passphrase never use`

Expected behaviour on every platform (iPhone, desktop, CLI):

- `vault.png` unlocks as a vault and shows the 3 items in `expected.json`.
- Exporting it from an unlocked, unchanged vault gives byte-identical bytes.
- Reveal (hidden messages) on `vault.png` refuses it and shows or writes
  nothing.
- Reveal on `message.png` shows the message; opening it as a vault fails.
- A wrong passphrase fails without creating any files.

Checked automatically by `crates/stegoplus_core/tests/portable_fixtures.rs`.
To regenerate (only if deliberately replacing them):
`STEGOPLUS_WRITE_FIXTURES=1 cargo test -p stegoplus_core --test portable_fixtures -- --ignored`

Always open a **copy**: opening a vault creates a `.lock` file (and saving
creates a `.bak`) next to it.
