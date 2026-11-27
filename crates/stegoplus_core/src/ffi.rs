//! C-compatible FFI bridge for the StegoPlus in-memory PNG API.
//!
//! This module is a thin adapter over [`crate::stego::encrypt_and_embed_png`]
//! and [`crate::stego::extract_and_decrypt_png`]. It contains no cryptography,
//! PNG, or steganography logic of its own.
//!
//! # Return codes
//!
//! | Code | Name                        | Meaning                                                         |
//! |-----:|-----------------------------|-----------------------------------------------------------------|
//! |    0 | `STGPLUS_OK`                | Success. `*out_ptr` / `*out_len` describe the result.           |
//! |   -1 | `STGPLUS_ERR_NULL_ARG`      | A required pointer was NULL.                                    |
//! |   -2 | `STGPLUS_ERR_INVALID_ARG`   | A length is invalid (> `isize::MAX`), or a required buffer is empty (cover/stego image, passphrase). |
//! |   -3 | `STGPLUS_ERR_OPERATION`     | The operation failed: undecodable PNG, insufficient capacity, not a StegoPlus image, wrong passphrase, or corrupted data. These are deliberately not distinguished. |
//! |   -4 | `STGPLUS_ERR_PANIC`         | An internal Rust panic was caught at the boundary (a bug).      |
//!
//! # Caller contract (safety)
//!
//! Rust cannot validate arbitrary foreign pointers. Only NULL is detected. The
//! caller must guarantee that:
//!
//! * every non-NULL input pointer refers to a readable buffer of at least the
//!   declared length, which stays valid and unmodified for the whole call;
//! * `out_ptr` and `out_len` (when non-NULL) are valid, writable, properly
//!   aligned locations for a `uint8_t*` and a `size_t` respectively;
//! * input buffers do not overlap `out_ptr` / `out_len`.
//!
//! A NULL input pointer is accepted only for the message buffer when
//! `msg_len == 0` (empty payload). All other NULL inputs return
//! `STGPLUS_ERR_NULL_ARG`.
//!
//! # Output state
//!
//! * On entry, whenever `out_ptr` / `out_len` are non-NULL they are set to
//!   NULL / 0 before any other work. Therefore on **every non-zero return**
//!   `*out_ptr == NULL` and `*out_len == 0` (for whichever of them was
//!   non-NULL), and nothing needs to be freed.
//! * On success, `*out_ptr` points to a Rust-allocated buffer of `*out_len`
//!   bytes. If the result is empty, `*out_ptr` is NULL and `*out_len` is 0.
//!
//! # Ownership
//!
//! * Input buffers remain owned by the caller; they are only borrowed.
//! * Output buffers are owned by the caller after success and **must** be
//!   released exactly once with `stgplus_free(ptr, len)`, passing the exact
//!   pointer and length returned. They are allocated by the Rust allocator:
//!   never pass them to C `free()`, and never pass foreign memory to
//!   `stgplus_free`. `stgplus_free(NULL, _)` is a no-op.
//! * `stgplus_free` overwrites the buffer with zeros before releasing it, so
//!   decrypted plaintext does not linger in freed memory. Copies the caller
//!   made, and transient copies inside the core pipeline (decryption and
//!   decompression intermediates), are not covered by this.
//!
//! # Panics
//!
//! Each exported function runs its body inside `std::panic::catch_unwind`, so
//! an unwinding panic is converted to `STGPLUS_ERR_PANIC` and never crosses the
//! C boundary. Limits: if the final binary is built with `panic = "abort"`, a
//! panic aborts the process instead (still no unwinding across FFI); a panic
//! raised while already unwinding also aborts. Allocation failure in Rust
//! aborts the process and cannot be reported as an error code.
//!
//! # Thread safety
//!
//! The functions hold no global state and may be called concurrently from
//! multiple threads on distinct buffers.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use zeroize::Zeroize;

use crate::stego::{encrypt_and_embed_png, extract_and_decrypt_png};

pub const STGPLUS_OK: i32 = 0;
pub const STGPLUS_ERR_NULL_ARG: i32 = -1;
pub const STGPLUS_ERR_INVALID_ARG: i32 = -2;
pub const STGPLUS_ERR_OPERATION: i32 = -3;
pub const STGPLUS_ERR_PANIC: i32 = -4;

/* ---------------- internal helpers ---------------- */

/// Reset the output slots to the documented failure state (NULL / 0).
/// Returns `false` if either slot pointer is NULL.
///
/// # Safety
/// Non-NULL arguments must be valid for writes.
pub(crate) unsafe fn init_outputs(out_ptr: *mut *mut u8, out_len: *mut usize) -> bool {
    if !out_ptr.is_null() {
        out_ptr.write(ptr::null_mut());
    }
    if !out_len.is_null() {
        out_len.write(0);
    }
    !out_ptr.is_null() && !out_len.is_null()
}

/// Borrow a caller buffer as a slice.
///
/// `allow_null_empty`: accept `(NULL, 0)` as an empty slice.
/// `allow_empty`: accept a zero length at all.
///
/// # Safety
/// A non-NULL `p` must be readable for `len` bytes for the lifetime `'a`.
pub(crate) unsafe fn borrow_input<'a>(
    p: *const u8,
    len: usize,
    allow_null_empty: bool,
    allow_empty: bool,
) -> Result<&'a [u8], i32> {
    if len > isize::MAX as usize {
        return Err(STGPLUS_ERR_INVALID_ARG);
    }
    if p.is_null() {
        return if allow_null_empty && len == 0 {
            Ok(&[])
        } else {
            Err(STGPLUS_ERR_NULL_ARG)
        };
    }
    if len == 0 && !allow_empty {
        return Err(STGPLUS_ERR_INVALID_ARG);
    }
    Ok(std::slice::from_raw_parts(p, len))
}

/// Hand a result buffer to the caller as an exact-length boxed slice.
///
/// If the `Vec` has spare capacity, the data is copied into an exact-size
/// allocation and the original (including spare capacity) is zeroized, so no
/// un-wiped copy is left behind by a reallocation.
///
/// # Safety
/// `out_ptr` / `out_len` must be valid for writes.
pub(crate) unsafe fn publish_output(mut buf: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) {
    if buf.is_empty() {
        buf.zeroize();
        return; // outputs already NULL / 0
    }
    let boxed: Box<[u8]> = if buf.len() == buf.capacity() {
        buf.into_boxed_slice()
    } else {
        let copy: Box<[u8]> = buf.as_slice().into();
        buf.zeroize();
        copy
    };
    let len = boxed.len();
    let p = Box::into_raw(boxed) as *mut u8;
    out_ptr.write(p);
    out_len.write(len);
}

/// Run `f` with panics contained. Output slots are re-reset on panic.
unsafe fn guarded<F>(out_ptr: *mut *mut u8, out_len: *mut usize, f: F) -> i32
where
    F: FnOnce() -> i32,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => {
            // The closure only writes outputs as its final step, but reset
            // defensively anyway. A buffer already published would leak
            // rather than be exposed; that path is not reachable today.
            init_outputs(out_ptr, out_len);
            STGPLUS_ERR_PANIC
        }
    }
}

/* ---------------- exported API ---------------- */

/// Encrypt `msg` with `pass` and embed it into the PNG `cover`.
/// On success `*out_ptr` / `*out_len` receive the stego PNG bytes.
///
/// # Safety
/// See the module-level caller contract.
#[no_mangle]
pub unsafe extern "C" fn stgplus_encrypt_embed_png(
    cover_ptr: *const u8,
    cover_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    guarded(out_ptr, out_len, || {
        if !init_outputs(out_ptr, out_len) {
            return STGPLUS_ERR_NULL_ARG;
        }
        let inputs = (|| {
            Ok::<_, i32>((
                borrow_input(cover_ptr, cover_len, false, false)?,
                borrow_input(msg_ptr, msg_len, true, true)?,
                borrow_input(pass_ptr, pass_len, false, false)?,
            ))
        })();
        let (cover, msg, pass) = match inputs {
            Ok(v) => v,
            Err(code) => return code,
        };
        match encrypt_and_embed_png(cover, msg, pass) {
            Ok(png) => {
                publish_output(png, out_ptr, out_len);
                STGPLUS_OK
            }
            Err(_) => STGPLUS_ERR_OPERATION,
        }
    })
}

/// Extract and decrypt the payload from the stego PNG `stego` using `pass`.
/// On success `*out_ptr` / `*out_len` receive the plaintext.
///
/// # Safety
/// See the module-level caller contract.
#[no_mangle]
pub unsafe extern "C" fn stgplus_extract_decrypt_png(
    stego_ptr: *const u8,
    stego_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    guarded(out_ptr, out_len, || {
        if !init_outputs(out_ptr, out_len) {
            return STGPLUS_ERR_NULL_ARG;
        }
        let inputs = (|| {
            Ok::<_, i32>((
                borrow_input(stego_ptr, stego_len, false, false)?,
                borrow_input(pass_ptr, pass_len, false, false)?,
            ))
        })();
        let (stego, pass) = match inputs {
            Ok(v) => v,
            Err(code) => return code,
        };
        match extract_and_decrypt_png(stego, pass) {
            Ok(pt) => {
                publish_output(pt, out_ptr, out_len);
                STGPLUS_OK
            }
            Err(_) => STGPLUS_ERR_OPERATION,
        }
    })
}

/// Zeroize and release a buffer returned by this library.
///
/// `len` must be exactly the length returned alongside `ptr_`.
/// `ptr_ == NULL` is a no-op. Calling twice on the same pointer, passing a
/// different length, or passing memory not returned by this library is
/// undefined behavior.
///
/// # Safety
/// See above and the module-level ownership rules.
#[no_mangle]
pub unsafe extern "C" fn stgplus_free(ptr_: *mut u8, len: usize) {
    if ptr_.is_null() {
        return;
    }
    // No panic is possible here: reconstructing the box, zeroizing, and
    // dropping do not panic for valid inputs.
    let slice = ptr::slice_from_raw_parts_mut(ptr_, len);
    let mut boxed: Box<[u8]> = Box::from_raw(slice);
    boxed.zeroize();
    drop(boxed);
}

/* ---------------- tests ---------------- */

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageBuffer, Rgba};
    use std::io::Cursor;

    fn make_cover_png(width: u32, height: u32) -> Vec<u8> {
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
            Rgba([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8, 255])
        });
        let mut c = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut c, image::ImageFormat::Png)
            .unwrap();
        c.into_inner()
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "stegoplus_ffi_test_{}_{}_{}",
            std::process::id(),
            nanos,
            tag
        ))
    }

    /// A non-NULL sentinel value pre-loaded into the output slot so tests can
    /// observe that error paths overwrite it. It is never dereferenced.
    fn sentinel() -> *mut u8 {
        std::ptr::NonNull::<u8>::dangling().as_ptr()
    }

    /// Call the FFI embed and return (code, owned copy of output).
    /// Frees the FFI buffer via `stgplus_free`.
    fn ffi_embed(cover: &[u8], msg: &[u8], pass: &[u8]) -> (i32, Vec<u8>) {
        let mut out: *mut u8 = sentinel();
        let mut out_len: usize = 999;
        let code = unsafe {
            stgplus_encrypt_embed_png(
                cover.as_ptr(), cover.len(),
                msg.as_ptr(), msg.len(),
                pass.as_ptr(), pass.len(),
                &mut out, &mut out_len,
            )
        };
        take(code, out, out_len)
    }

    fn ffi_extract(stego: &[u8], pass: &[u8]) -> (i32, Vec<u8>) {
        let mut out: *mut u8 = sentinel();
        let mut out_len: usize = 999;
        let code = unsafe {
            stgplus_extract_decrypt_png(
                stego.as_ptr(), stego.len(),
                pass.as_ptr(), pass.len(),
                &mut out, &mut out_len,
            )
        };
        take(code, out, out_len)
    }

    fn take(code: i32, out: *mut u8, out_len: usize) -> (i32, Vec<u8>) {
        if code != STGPLUS_OK {
            assert!(out.is_null(), "error path must leave out_ptr NULL");
            assert_eq!(out_len, 0, "error path must leave out_len 0");
            return (code, Vec::new());
        }
        if out_len == 0 {
            assert!(out.is_null());
            return (code, Vec::new());
        }
        assert!(!out.is_null());
        let v = unsafe { std::slice::from_raw_parts(out, out_len) }.to_vec();
        unsafe { stgplus_free(out, out_len) };
        (code, v)
    }

    #[test]
    fn ffi_embed_produces_valid_png() {
        let cover = make_cover_png(64, 64);
        let (code, stego) = ffi_embed(&cover, b"hello ffi", b"pw");
        assert_eq!(code, STGPLUS_OK);
        assert!(stego.starts_with(b"\x89PNG\r\n\x1a\n"), "PNG signature");
        let img = image::load_from_memory_with_format(&stego, image::ImageFormat::Png)
            .expect("decodes as PNG");
        assert_eq!((img.width(), img.height()), (64, 64));
        assert_ne!(stego, cover, "payload must change pixel data");
    }

    #[test]
    fn ffi_roundtrip_recovers_exact_payload() {
        let cover = make_cover_png(64, 64);
        let payload: Vec<u8> = (0..=255u8).cycle().take(700).collect();
        let (c1, stego) = ffi_embed(&cover, &payload, b"correct horse");
        assert_eq!(c1, STGPLUS_OK);
        let (c2, pt) = ffi_extract(&stego, b"correct horse");
        assert_eq!(c2, STGPLUS_OK);
        assert_eq!(pt, payload);
    }

    #[test]
    fn ffi_empty_message_roundtrip() {
        let cover = make_cover_png(32, 32);
        // NULL + 0 is the documented way to pass an empty message.
        let pass = b"pw";
        let mut out: *mut u8 = sentinel();
        let mut out_len = 999usize;
        let code = unsafe {
            stgplus_encrypt_embed_png(
                cover.as_ptr(), cover.len(),
                std::ptr::null(), 0,
                pass.as_ptr(), pass.len(),
                &mut out, &mut out_len,
            )
        };
        let (code, stego) = take(code, out, out_len);
        assert_eq!(code, STGPLUS_OK);
        let (code, pt) = ffi_extract(&stego, pass);
        assert_eq!(code, STGPLUS_OK);
        assert!(pt.is_empty());
    }

    #[test]
    fn ffi_output_compatible_with_file_api() {
        let cover = make_cover_png(64, 64);
        let payload = b"cross-compat payload";
        let pass = b"shared pass";

        // FFI embed -> reveal_file
        let (code, stego) = ffi_embed(&cover, payload, pass);
        assert_eq!(code, STGPLUS_OK);
        let stego_path = temp_path("ffi_stego.png");
        let out_path = temp_path("ffi_out.bin");
        std::fs::write(&stego_path, &stego).unwrap();
        crate::stego::reveal_file(&stego_path, pass, &out_path).expect("reveal_file");
        assert_eq!(std::fs::read(&out_path).unwrap(), payload);

        // hide_file (compressed, as desktop/CLI use) -> FFI extract
        let cover_path = temp_path("ffi_cover.png");
        let payload_path = temp_path("ffi_payload.bin");
        let stego2_path = temp_path("ffi_stego2.png");
        std::fs::write(&cover_path, &cover).unwrap();
        std::fs::write(&payload_path, payload).unwrap();
        crate::stego::hide_file(&cover_path, &stego2_path, pass, &payload_path, 6)
            .expect("hide_file");
        let (code, pt) = ffi_extract(&std::fs::read(&stego2_path).unwrap(), pass);
        assert_eq!(code, STGPLUS_OK);
        assert_eq!(pt, payload);

        for p in [&stego_path, &out_path, &cover_path, &payload_path, &stego2_path] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn ffi_wrong_passphrase_returns_no_plaintext() {
        let cover = make_cover_png(64, 64);
        let (_, stego) = ffi_embed(&cover, b"top secret", b"right");
        // `take` asserts out_ptr == NULL and out_len == 0 on error.
        let (code, pt) = ffi_extract(&stego, b"wrong");
        assert_eq!(code, STGPLUS_ERR_OPERATION);
        assert!(pt.is_empty());
    }

    #[test]
    fn ffi_null_arguments_return_null_arg() {
        let cover = make_cover_png(16, 16);
        let pass = b"pw";
        let msg = b"m";
        let null = std::ptr::null::<u8>();

        // Each case: (cover, msg, pass) with one required pointer NULL.
        let cases: [(*const u8, *const u8, *const u8); 3] = [
            (null, msg.as_ptr(), pass.as_ptr()),
            (cover.as_ptr(), msg.as_ptr(), null),
            // NULL message with non-zero length is not an empty message.
            (cover.as_ptr(), null, pass.as_ptr()),
        ];
        for (i, (c, m, p)) in cases.iter().enumerate() {
            let mut out: *mut u8 = sentinel();
            let mut out_len = 999usize;
            let code = unsafe {
                stgplus_encrypt_embed_png(*c, cover.len(), *m, msg.len(), *p, pass.len(), &mut out, &mut out_len)
            };
            assert_eq!(code, STGPLUS_ERR_NULL_ARG, "embed case {i}");
            assert!(out.is_null() && out_len == 0, "embed case {i} outputs");
        }

        for (s, p) in [(null, pass.as_ptr()), (cover.as_ptr(), null)] {
            let mut out: *mut u8 = sentinel();
            let mut out_len = 999usize;
            let code = unsafe {
                stgplus_extract_decrypt_png(s, cover.len(), p, pass.len(), &mut out, &mut out_len)
            };
            assert_eq!(code, STGPLUS_ERR_NULL_ARG);
            assert!(out.is_null() && out_len == 0);
        }

        // NULL output slots: the non-NULL one must still be reset.
        let mut out_len = 999usize;
        let code = unsafe {
            stgplus_encrypt_embed_png(
                cover.as_ptr(), cover.len(), msg.as_ptr(), msg.len(), pass.as_ptr(), pass.len(),
                std::ptr::null_mut(), &mut out_len,
            )
        };
        assert_eq!(code, STGPLUS_ERR_NULL_ARG);
        assert_eq!(out_len, 0);

        let mut out: *mut u8 = sentinel();
        let code = unsafe {
            stgplus_extract_decrypt_png(
                cover.as_ptr(), cover.len(), pass.as_ptr(), pass.len(),
                &mut out, std::ptr::null_mut(),
            )
        };
        assert_eq!(code, STGPLUS_ERR_NULL_ARG);
        assert!(out.is_null());
    }

    #[test]
    fn ffi_invalid_arguments_return_defined_codes() {
        let cover = make_cover_png(16, 16);
        let pass = b"pw";

        // Empty passphrase and empty cover/stego are rejected up front.
        assert_eq!(ffi_embed(&cover, b"m", b"").0, STGPLUS_ERR_INVALID_ARG);
        assert_eq!(ffi_embed(&[], b"m", pass).0, STGPLUS_ERR_INVALID_ARG);
        assert_eq!(ffi_extract(&[], pass).0, STGPLUS_ERR_INVALID_ARG);
        assert_eq!(ffi_extract(&cover, b"").0, STGPLUS_ERR_INVALID_ARG);

        // Length above isize::MAX is rejected before any slice is formed,
        // so the (valid, short) pointer is never read past its real length.
        let huge = isize::MAX as usize + 1;
        let mut out: *mut u8 = sentinel();
        let mut out_len = 999usize;
        let code = unsafe {
            stgplus_extract_decrypt_png(
                cover.as_ptr(), huge, pass.as_ptr(), pass.len(), &mut out, &mut out_len,
            )
        };
        assert_eq!(code, STGPLUS_ERR_INVALID_ARG);
        assert!(out.is_null() && out_len == 0);

        // Not a PNG / not a stego image / too small to hold the payload.
        assert_eq!(ffi_extract(b"not a png", pass).0, STGPLUS_ERR_OPERATION);
        assert_eq!(ffi_extract(&cover, pass).0, STGPLUS_ERR_OPERATION);
        assert_eq!(ffi_embed(b"not a png", b"m", pass).0, STGPLUS_ERR_OPERATION);
        assert_eq!(
            ffi_embed(&make_cover_png(4, 4), b"m", pass).0,
            STGPLUS_ERR_OPERATION
        );
    }

    #[test]
    fn ffi_free_releases_buffers_and_accepts_null() {
        let cover = make_cover_png(64, 64);
        // Allocate and release many buffers through the public API; under
        // Miri/ASan this would flag leaks or mismatched frees.
        // Kept small: each iteration runs scrypt, which is slow in debug.
        for i in 0..3u8 {
            let mut out: *mut u8 = std::ptr::null_mut();
            let mut out_len = 0usize;
            let msg = [i; 32];
            let code = unsafe {
                stgplus_encrypt_embed_png(
                    cover.as_ptr(), cover.len(), msg.as_ptr(), msg.len(), b"pw".as_ptr(), 2,
                    &mut out, &mut out_len,
                )
            };
            assert_eq!(code, STGPLUS_OK);
            assert!(!out.is_null() && out_len > 0);
            unsafe { stgplus_free(out, out_len) };
        }
        // NULL is a no-op regardless of length.
        unsafe {
            stgplus_free(std::ptr::null_mut(), 0);
            stgplus_free(std::ptr::null_mut(), 123);
        }
    }
}
