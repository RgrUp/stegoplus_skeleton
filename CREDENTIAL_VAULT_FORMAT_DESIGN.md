# StegoPlus Credential Vault — Format Design (Draft)

Status: **Design only — not implemented.** No vault code exists yet. This
document specifies the target format so Phase 3B can implement it without
re-deriving these decisions, and so the existing PNG encryption engine
never has to change to support it.\
Author: Kevin Dunton\
Phase: 3A (design) → 3B (implementation, not started)

------------------------------------------------------------------------

## 1. Goal

Store many credentials (service name, username, password, notes, etc.)
as a single encrypted blob that is embedded in a PNG using the
**existing, unmodified** StegoPlus encryption + steganography pipeline
(`encrypt_aes_gcm_scrypt` → `stego::hide_*` and the reverse). The vault
format only defines what the *plaintext* looks like before it reaches
that pipeline — it adds a layer on top, not underneath.

Non-goals for this document: multi-user sharing, cloud sync, Shamir-style
secret splitting. These are noted as future work, not designed in detail.

------------------------------------------------------------------------

## 2. Relationship to the existing encryption/stego engine — zero changes required

Today, `encrypt_aes_gcm_scrypt(plaintext, passphrase)` accepts an
arbitrary `&[u8]` and produces `Encrypted { salt, nonce, ciphertext_and_tag }`,
which `stego` embeds under the existing 14-byte `STG+` header
([header.rs](crates/stegoplus_core/src/header.rs)). Neither function
knows or cares what the plaintext *means*.

The vault format is simply a specific, structured choice of plaintext:

```
cover.png ⟶ [ STG+ header | salt | nonce | AES-256-GCM(vault_blob) ]
                                              ^^^^^^^^^^
                                   this document defines vault_blob
```

Consequences of this design:

- **The `STG+` container header, its version byte, AES-256-GCM, and the
  scrypt KDF are all reused unchanged.** A vault-aware reader decrypts
  exactly as today, then hands the recovered plaintext to a vault parser.
- The outer container's `VERSION` byte (currently `0x01`) tracks the
  *image/crypto container* format, not the vault schema. The two must
  never be conflated — bumping one must not force bumping the other.
  A vault schema change (e.g. adding a field to an entry) is invisible
  to the container; only the ciphertext length changes.
- A non-vault StegoPlus payload (an arbitrary hidden message, as used
  today) and a vault payload are indistinguishable from outside the
  decrypted plaintext — this is intentional: it means the presence of a
  vault inside an image reveals nothing beyond what already leaks today.
- Existing FFI functions (`stgplus_encrypt_embed_png`,
  `stgplus_extract_decrypt_png`, `stgplus_free`) are untouched. A future
  vault FFI surface would be *additive* (new `stgplus_vault_*` symbols),
  never a modification of these.

------------------------------------------------------------------------

## 3. Vault blob layout (the plaintext handed to `encrypt_aes_gcm_scrypt`)

```
+------------------+------------------+------------------+-------------------+
| magic (4 bytes)  | vault_ver (u16)  | entry_count (u32)| entries[...]      |
| "VLT1"           | BE               | BE                |                   |
+------------------+------------------+------------------+-------------------+
```

- `magic = b"VLT1"` — lets a reader distinguish "this ciphertext decrypted
  to a vault" from "this decrypted to an arbitrary hidden message" before
  attempting to parse entries. If the four bytes don't match, treat the
  plaintext as a plain message (today's behavior) rather than failing.
- `vault_ver: u16` — the **vault schema** version, independent of the
  `STG+` container version (§2). Split into an implicit major/minor via
  convention: readers refuse to parse a `vault_ver` whose value is higher
  than the newest major version they know (a "major bump" is reserved for
  a breaking layout change); any vault schema at or below a known major
  version is parsed permissively — fields a reader doesn't recognize
  inside an entry are length-prefixed (§4) and skippable.
- `entry_count: u32` — redundant with walking the entry list, but lets a
  reader pre-allocate and sanity-check (`entry_count` vs. remaining byte
  length) before trusting attacker-controlled per-entry lengths.

Each `Entry`:

```
+-----------+------------------+----------+------------------+--------+
| id (u64)  | updated_at (i64) | field_count (u8) | fields[...]       |
+-----------+------------------+----------+------------------+--------+
```

Each `field` inside an entry is `(tag: u8, len: u16 BE, bytes: [u8; len])`
— a minimal self-describing TLV. Known tags for v1: `SERVICE=1`,
`USERNAME=2`, `PASSWORD=3`, `NOTES=4`, `URL=5`. An unrecognized tag is
skipped using its length, not an error — this is what makes adding a
field (e.g. `TOTP_SECRET=6` later) a **minor** version bump instead of a
breaking one. Removing or changing the meaning of an existing tag is a
**major** bump.

`id` is a stable local identifier, `u64` on the wire (not a UUID — no
need for global uniqueness in a single-file vault; simpler, smaller, and
avoids pulling in a UUID dependency). **As implemented in Phase 3B, a new
id is generated by drawing a random `u64` from a cryptographically
secure RNG and checking it against the ids already in the vault,
retrying on the (astronomically unlikely) collision — it is not a
monotonically-assigned counter.** This is a generation-policy choice,
not a wire-format one: the byte layout is `id: u64` either way, so a
future implementation could change how ids are assigned without bumping
`vault_ver`. The random, non-sequential assignment also means an id
never encodes insertion order or count, and (per §5 of this phase's
security requirements) is never derived from the credential's password
or username. `updated_at` is a Unix timestamp used for last-write-wins
conflict resolution (§5) and for showing the user "last changed" — it is
not a security mechanism.

Design rationale: a hand-rolled TLV format (not JSON/CBOR) was chosen to
avoid adding a serialization dependency in a phase where "additional
dependencies... should be minimal." If Phase 3B finds the hand-rolled
parser is becoming its own maintenance burden, switching to `ciborium`
(CBOR) is the recommended upgrade path — CBOR's self-describing, skip-
unknown-field semantics map directly onto the TLV design above, so the
migration is mechanical.

------------------------------------------------------------------------

## 4. Versioning and compatibility rules

| Change                                   | Version bump | Old readers |
|-------------------------------------------|--------------|-------------|
| Add a new field tag to an entry           | none needed  | skip it (unknown tag) |
| Add a new entry-level or vault-level flag  | minor        | ignore unknown flag bits |
| Change the meaning of an existing tag      | major        | must refuse, not misread |
| Change the container TLV framing itself    | major        | must refuse, not misread |

Rule: **a reader that encounters a `vault_ver` major number higher than
it supports must fail closed** (return a distinct `VaultError::UnsupportedVersion`
rather than attempting a best-effort parse) — silently misinterpreting
newer-format bytes as if they were the old format is the failure mode
that actually loses user data, as opposed to a clear "please update the
app" error.

**Current status (as implemented in Phase 3B): `vault_ver = 1` is the
only supported version.** The decoder accepts exactly `1` and rejects
every other value — `0` and anything greater than `1` both fail closed
with `VaultError::UnsupportedVersion`. This table's major/minor language
describes the *intent* for how the format should evolve, but it does not
yet specify how a major number and a minor number would actually be
packed into or read from the single `vault_ver: u16` field, nor how an
old reader is meant to "ignore unknown flag bits" of a minor bump when
the same field is also the thing it checks to fail closed on a major
bump. That split must be designed explicitly — e.g. a documented
high-byte/low-byte (or similarly explicit) encoding — **before** a
version `2` is introduced; it is not needed, and was not designed, for
this phase, since there is only one version to read or write.

The `STG+` container version (§2) only needs to bump if the
*container* changes (header layout, AEAD algorithm, KDF). It has never
needed to bump for any vault schema change so far, and shouldn't.

------------------------------------------------------------------------

## 5. Update safety

A vault update is: decrypt → modify in memory → re-encrypt → re-embed.
The risky part is step 4, because embedding writes a new PNG file, and a
crash or interrupted write mid-embed must never leave the user with a
corrupted vault and no good copy.

Required sequence (no step here depends on new crypto/image-format work;
it's purely an operational discipline on top of the existing
`stego::hide_*` / `reveal_*` functions):

1. Read and fully decrypt the **existing** vault file into memory first.
   Hold it there as the known-good fallback for the whole operation.
2. Apply the edit in memory (add/update/delete an entry), bump
   `updated_at` on the changed entry.
3. Re-encrypt (fresh random salt + nonce — never reuse the old ones) and
   re-embed into a **copy** of the original cover image, written to a
   temp path (e.g. `vault.png.tmp`) — never embed into the already-stego
   image in place, since the cover used for the *new* embed should be
   the same clean cover each time to avoid compounding LSB changes across
   repeated edits.
4. Before touching the real file: open the temp file just written and
   run it through the normal extract+decrypt path, and structurally
   parse the resulting vault blob. Only proceed if this round-trip
   reproduces the edit that was just made. This catches capacity
   overflows, truncation, and any embed/extract bug before it can
   destroy data.
5. Atomically replace the real vault file with the verified temp file
   (rename, which is atomic on the same filesystem) — never truncate
   and rewrite the original file directly.
6. Only after the rename succeeds, zeroize the in-memory plaintext
   buffers from steps 1–2.

This gives "either the update fully lands, or the previous version is
still intact on disk" — there is no window where a half-written file is
the only copy.

------------------------------------------------------------------------

## 6. Recovery

StegoPlus's whole design is zero-knowledge: the passphrase is never
stored anywhere, so **there is no backdoor recovery path for a forgotten
passphrase**, by design — the same guarantee the existing
[SECURITY_RATIONALE_v1.0.1.md](SECURITY_RATIONALE_v1.0.1.md) already
describes for the base encryption. The vault format does not weaken this.

What the vault format *does* guarantee, independent of passphrase
recovery:

- **Corruption detection, not correction.** AES-GCM's authentication tag
  (already verified on every decrypt, unchanged) means a bit-flipped or
  truncated vault fails loudly with `DecryptFailed`/`Truncated`, never a
  silent garbage read. §5's pre-replace verification step is what
  prevents that failure from ever reaching a saved file.
- **Keep-the-old-copy as the real recovery mechanism.** Since every
  update (§5) only replaces the on-disk file after the new one verifies,
  the practical recovery story for "something went wrong" is: the
  previous good vault image was never destructively overwritten *until*
  a verified replacement existed. A future enhancement could keep one
  rolling backup (`vault.png.bak`) for an extra safety margin against,
  e.g., the user's filesystem itself being unreliable — out of scope for
  this document, flagged for Phase 3B consideration.

Explicitly **not** designed here (future-enhancement candidates only,
not decided): printable paper recovery codes, a secondary "recovery
passphrase" derived via a second KDF path, or Shamir secret-sharing of
the vault key across trustees. Any of these would need their own threat-
model writeup before adoption, since each one is, by construction, an
additional way into the vault beyond "know the passphrase."

------------------------------------------------------------------------

## 7. Capacity

PNG LSB capacity is finite and already enforced by the existing stego
engine's `Capacity { needed, have }` error (unchanged,
[errors.rs](crates/stegoplus_core/src/errors.rs)). A vault with many
entries is just a larger plaintext headed into the same check. No new
capacity logic is needed — the vault layer should surface the existing
`Capacity` error to the user as "this cover image is too small for your
vault; pick a larger image or remove some entries," rather than
introducing a parallel capacity calculation that could drift from the
real one in `stego::analyze_cover`.

------------------------------------------------------------------------

## 8. Where the new password/passphrase generators fit in

[`generators::password`](crates/stegoplus_core/src/generators/password.rs)
and [`generators::passphrase`](crates/stegoplus_core/src/generators/passphrase.rs)
(this phase's deliverable) are intentionally decoupled from this vault
design: they produce a `String` and know nothing about `Entry`, TLV
encoding, or the stego pipeline. When Phase 3B implements the vault, a
"generate new password" UI action calls `generate_password(...)` and
stores the result as a `PASSWORD` field (tag `3`) — no changes to the
generators themselves are anticipated.

------------------------------------------------------------------------

## 9. Summary of what Phase 3B still needs to build

- `VaultError` type and the TLV encode/decode functions described in §3.
- The update-safety sequence in §5, as actual code (temp-file write,
  round-trip verify, atomic rename).
- A decision, confirmed with the user before implementation, on whether
  to start with the hand-rolled TLV format or go straight to a small
  serialization dependency (§3) — this document recommends starting
  hand-rolled and only reaching for a dependency if the format outgrows
  it.
- Nothing in `crypto.rs`, `header.rs`, `stego.rs`, or `ffi.rs` needs to
  change to support any of the above.
