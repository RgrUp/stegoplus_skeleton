/*
 * stegoplus.h — C interface to the StegoPlus core (libstegoplus_core.a).
 *
 * Hand-written to match crates/stegoplus_core/src/ffi.rs exactly. If a
 * signature there changes, this file must change with it.
 *
 *   Rust                        C
 *   *const u8                -> const uint8_t *
 *   *mut *mut u8             -> uint8_t **
 *   usize / *mut usize       -> size_t / size_t *
 *   i32                      -> int32_t
 *
 * ---------------------------------------------------------------------------
 * Return codes
 *   STGPLUS_OK               0  success
 *   STGPLUS_ERR_NULL_ARG    -1  a required pointer was NULL
 *   STGPLUS_ERR_INVALID_ARG -2  a length > PTRDIFF_MAX, or an empty
 *                               cover/stego image or passphrase
 *   STGPLUS_ERR_OPERATION   -3  undecodable PNG, insufficient capacity, not a
 *                               StegoPlus image, wrong passphrase, or corrupt
 *                               data (deliberately not distinguished)
 *   STGPLUS_ERR_PANIC       -4  internal Rust panic caught at the boundary
 *   Vault functions (second half of this file) add -5 ... -12; see there.
 *
 * Caller contract
 *   - Every non-NULL input pointer must be readable for its declared length
 *     for the duration of the call. Only NULL is detected; Rust cannot
 *     validate arbitrary foreign pointers.
 *   - msg_ptr may be NULL only when msg_len == 0 (empty message).
 *   - out_ptr / out_len must be valid, writable, and not overlap inputs.
 *
 * Output state
 *   - On entry, non-NULL *out_ptr / *out_len are set to NULL / 0. On every
 *     non-zero return they remain NULL / 0 and nothing needs freeing.
 *   - On success *out_ptr holds *out_len bytes. An empty result is
 *     reported as *out_ptr == NULL, *out_len == 0.
 *
 * Ownership
 *   - Inputs are borrowed, never retained.
 *   - A successful output must be released exactly once with
 *     stgplus_free(ptr, len) using the exact pointer and length returned.
 *     It is allocated by the Rust allocator: never pass it to free(), and
 *     never pass foreign memory to stgplus_free. stgplus_free(NULL, n) is a
 *     no-op. stgplus_free zeroes the buffer before releasing it.
 *
 * Threading
 *   - No global state; safe to call concurrently on distinct buffers.
 *   - Calls are CPU- and memory-heavy (scrypt key derivation, full-image
 *     decode/encode). Never call them on the UI thread.
 * ---------------------------------------------------------------------------
 */
#ifndef STEGOPLUS_H
#define STEGOPLUS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STGPLUS_OK               0
#define STGPLUS_ERR_NULL_ARG    (-1)
#define STGPLUS_ERR_INVALID_ARG (-2)
#define STGPLUS_ERR_OPERATION   (-3)
#define STGPLUS_ERR_PANIC       (-4)

/*
 * Encrypt msg with pass and embed it into the PNG cover.
 * On success *out_ptr / *out_len receive the stego PNG file bytes.
 */
int32_t stgplus_encrypt_embed_png(const uint8_t *cover_ptr, size_t cover_len,
                                  const uint8_t *msg_ptr,   size_t msg_len,
                                  const uint8_t *pass_ptr,  size_t pass_len,
                                  uint8_t **out_ptr,        size_t *out_len);

/*
 * Extract and decrypt the payload from the stego PNG using pass.
 * On success *out_ptr / *out_len receive the plaintext.
 */
int32_t stgplus_extract_decrypt_png(const uint8_t *stego_ptr, size_t stego_len,
                                    const uint8_t *pass_ptr,  size_t pass_len,
                                    uint8_t **out_ptr,        size_t *out_len);

/*
 * Zero and release a buffer returned by this library. len must be exactly
 * the length returned with ptr. NULL is a no-op.
 */
void stgplus_free(uint8_t *ptr, size_t len);

/* ===========================================================================
 * Generators and credential vault (src/ffi_vault.rs)
 * ===========================================================================
 *
 * All conventions above apply: inputs are borrowed (pointer, length) pairs,
 * never NUL-terminated strings; every returned buffer is released exactly
 * once with stgplus_free and is (NULL, 0) on any error; panics never cross
 * the boundary. Out-parameters (handles, ids, flags) are set to 0 on entry
 * and stay 0 on error. Nothing here logs, and no error carries field text.
 *
 * Sessions
 *   stgplus_vault_create / stgplus_vault_open return an opaque non-zero
 *   handle for an unlocked vault held in Rust memory: path, master
 *   passphrase (zeroizing), decrypted credentials, fingerprint, cover.
 *   stgplus_vault_close locks it: the session is dropped and its
 *   passphrase, passwords and notes are zeroed. Handles are never reused;
 *   0, unknown and closed handles return STGPLUS_ERR_INVALID_HANDLE (using
 *   a closed handle is a defined error, not undefined behaviour). Calls on
 *   one session are serialized; close does not wait for a call already
 *   running on another thread. All calls that open, save, reload or restore
 *   run scrypt and full-image PNG work: never call them on the UI thread.
 *
 * Saving
 *   add / update / delete change only memory. stgplus_vault_save writes the
 *   encrypted image with the Phase 3C protocol: exclusive lock, fingerprint
 *   check (STGPLUS_ERR_CONFLICT if the file changed since this session
 *   loaded or saved it), verified temp file, atomic replace, encrypted
 *   .bak of the previous version. On any save error nothing is written and
 *   the in-memory changes are kept: retry, or discard with
 *   stgplus_vault_reload. Conflicts are never resolved by overwriting.
 *   A session opened from the backup is read-only (save returns
 *   STGPLUS_ERR_REFUSED) until stgplus_vault_restore_backup succeeds.
 *
 * Text
 *   Credential fields and the search query are UTF-8, at most
 *   STGPLUS_MAX_FIELD_LEN bytes each. Paths are raw bytes (no NUL).
 * ------------------------------------------------------------------------- */

#define STGPLUS_ERR_INVALID_HANDLE (-5)  /* 0, never issued, or closed      */
#define STGPLUS_ERR_CONFLICT       (-6)  /* vault file changed since load   */
#define STGPLUS_ERR_LOCKED         (-7)  /* another writer holds the lock   */
#define STGPLUS_ERR_NOT_FOUND      (-8)  /* no such credential/file/backup  */
#define STGPLUS_ERR_ALREADY_EXISTS (-9)  /* create: path already exists     */
#define STGPLUS_ERR_IO             (-10) /* filesystem error                */
#define STGPLUS_ERR_IMAGE          (-11) /* not a PNG, too large, too small */
#define STGPLUS_ERR_REFUSED        (-12) /* not allowed in this state       */
/* Wrong master passphrase and corrupted/non-vault images both return
 * STGPLUS_ERR_OPERATION (-3), deliberately not distinguished. */

#define STGPLUS_MAX_FIELD_LEN 8192

/* Field selectors: an OR of these is the update mask; get_secret takes
 * exactly STGPLUS_FIELD_PASSWORD or STGPLUS_FIELD_NOTES. */
#define STGPLUS_FIELD_SERVICE  (1u << 0)
#define STGPLUS_FIELD_USERNAME (1u << 1)
#define STGPLUS_FIELD_PASSWORD (1u << 2)
#define STGPLUS_FIELD_URL      (1u << 3)
#define STGPLUS_FIELD_NOTES    (1u << 4)

/* Borrowed byte buffer. (NULL, 0) is empty; NULL with len > 0 is an error. */
typedef struct stgplus_buf {
    const uint8_t *ptr;
    size_t len;
} stgplus_buf;

/* Credential text fields. Empty url / notes mean "none". */
typedef struct stgplus_credential_fields {
    stgplus_buf service;   /* required, non-empty */
    stgplus_buf username;
    stgplus_buf password;
    stgplus_buf url;
    stgplus_buf notes;
} stgplus_credential_fields;

/* 28-character password (lower, upper, digits, symbols) from the core
 * generator. Free with stgplus_free. */
int32_t stgplus_generate_password(uint8_t **out_ptr, size_t *out_len);

/* Six-word diceware passphrase (EFF large wordlist, single spaces). */
int32_t stgplus_generate_passphrase(uint8_t **out_ptr, size_t *out_len);

/* Create an empty vault image at path from the PNG cover, sealed with pass,
 * and open a session for it. Never replaces a file (ALREADY_EXISTS). */
int32_t stgplus_vault_create(const uint8_t *path_ptr,  size_t path_len,
                             const uint8_t *cover_ptr, size_t cover_len,
                             const uint8_t *pass_ptr,  size_t pass_len,
                             uint64_t *out_handle);

/* Open and decrypt the vault at path. If only the encrypted backup opens,
 * the session comes from it and *out_from_backup = 1 (else 0; may be NULL).
 * Also removes temp files left by an interrupted save (best effort). */
int32_t stgplus_vault_open(const uint8_t *path_ptr, size_t path_len,
                           const uint8_t *pass_ptr, size_t pass_len,
                           uint64_t *out_handle, int32_t *out_from_backup);

/* Lock: end the session, zero its secrets, discard unsaved changes. */
int32_t stgplus_vault_close(uint64_t handle);

/* Persist the in-memory vault (see "Saving"). *out_synced (may be NULL) is 1
 * if every directory sync succeeded, 0 if the save is complete but might not
 * survive a sudden power loss. */
int32_t stgplus_vault_save(uint64_t handle, int32_t *out_synced);

/* Discard in-memory changes and reload from disk (with backup fallback as in
 * open; out_from_backup may be NULL). On error the session is unchanged. */
int32_t stgplus_vault_reload(uint64_t handle, int32_t *out_from_backup);

/* Replace an unreadable/missing primary with the encrypted backup. The bad
 * primary is kept as "<name>.unreadable-<n>", never deleted. REFUSED if the
 * primary still opens. Afterwards the session can save. */
int32_t stgplus_vault_restore_backup(uint64_t handle);

/* The saved vault image exactly as stored, for export (free with
 * stgplus_free). The bytes are read from disk and returned unchanged: no
 * decode, re-encode or re-embed. Returned only if they are the version this
 * session last loaded or saved, else CONFLICT; unsaved in-memory changes are
 * not included. REFUSED while the session was opened from the backup, until
 * stgplus_vault_restore_backup succeeds. */
int32_t stgplus_vault_export_image(uint64_t handle,
                                   uint8_t **out_ptr, size_t *out_len);

/* Credential summaries, never passwords or notes. A non-empty query keeps
 * entries whose service, username or url contains it (case-insensitive);
 * (NULL, 0) lists all. Output (free with stgplus_free), little-endian:
 *   uint32 count
 *   count x { uint64 id; int64 updated_at (Unix seconds);
 *             uint32 n; n bytes service;
 *             uint32 n; n bytes username;
 *             uint32 n; n bytes url (n = 0 when none) }            */
int32_t stgplus_vault_list(uint64_t handle,
                           const uint8_t *query_ptr, size_t query_len,
                           uint8_t **out_ptr, size_t *out_len);

/* One secret field (STGPLUS_FIELD_PASSWORD or STGPLUS_FIELD_NOTES) of one
 * credential, as UTF-8. Absent notes: success with (NULL, 0). Call only on
 * explicit user action; free with stgplus_free as soon as possible. */
int32_t stgplus_vault_get_secret(uint64_t handle, uint64_t id, uint32_t field,
                                 uint8_t **out_ptr, size_t *out_len);

/* Add a credential (in memory); its id goes to *out_id. */
int32_t stgplus_vault_add(uint64_t handle,
                          const stgplus_credential_fields *fields,
                          uint64_t *out_id);

/* Update the fields selected by mask (non-zero OR of STGPLUS_FIELD_*);
 * unselected members of fields are ignored. A selected empty url / notes
 * clears it; a selected service must be non-empty. */
int32_t stgplus_vault_update(uint64_t handle, uint64_t id, uint32_t mask,
                             const stgplus_credential_fields *fields);

/* Delete a credential (in memory). */
int32_t stgplus_vault_delete(uint64_t handle, uint64_t id);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* STEGOPLUS_H */
