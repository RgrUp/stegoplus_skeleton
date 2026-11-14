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

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* STEGOPLUS_H */
