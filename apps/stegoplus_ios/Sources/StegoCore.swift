import Foundation
import StegoPlusCore // C module from StegoPlusCore.xcframework (stegoplus.h)

/// Errors mapped 1:1 from the `STGPLUS_*` return codes in stegoplus.h.
enum StegoCoreError: Error, LocalizedError, Equatable {
    case nullArgument          // -1
    case invalidArgument       // -2
    case operationFailed       // -3
    case internalPanic         // -4
    case unknown(Int32)

    init(code: Int32) {
        switch code {
        case -1: self = .nullArgument
        case -2: self = .invalidArgument
        case -3: self = .operationFailed
        case -4: self = .internalPanic
        default: self = .unknown(code)
        }
    }

    var errorDescription: String? {
        switch self {
        case .nullArgument:
            return "Internal error: a required buffer was missing."
        case .invalidArgument:
            return "The image and passphrase must not be empty."
        case .operationFailed:
            // The core deliberately does not distinguish these cases.
            return "Operation failed. The passphrase may be wrong, the image may not contain hidden data or may have been altered, or the message may be too large for this image."
        case .internalPanic:
            return "Internal error in the StegoPlus engine."
        case .unknown(let code):
            return "Unexpected engine error (\(code))."
        }
    }
}

/// Thin, synchronous Swift wrapper over the StegoPlus C ABI.
///
/// Every call is CPU-heavy (scrypt + full-image PNG decode/encode).
/// Call these only from a background task, never from the main actor.
enum StegoCore {

    /// Encrypt `message` with `passphrase` and embed it in `coverPNG`.
    /// Returns the stego PNG file bytes exactly as produced by the engine.
    /// Those bytes must be written to disk unchanged; never re-encode them.
    static func encryptAndEmbed(coverPNG: Data, message: Data, passphrase: String) throws -> Data {
        var pass = Array(passphrase.utf8)
        defer { wipe(&pass) }
        guard !coverPNG.isEmpty, !pass.isEmpty else { throw StegoCoreError.invalidArgument }

        return try callProducingBuffer { outPtr, outLen in
            coverPNG.withUnsafeBytes { (cover: UnsafeRawBufferPointer) -> Int32 in
                message.withUnsafeBytes { (msg: UnsafeRawBufferPointer) -> Int32 in
                    pass.withUnsafeBufferPointer { (p: UnsafeBufferPointer<UInt8>) -> Int32 in
                        // An empty message yields a nil base address, which
                        // the C contract accepts as (NULL, 0).
                        stgplus_encrypt_embed_png(
                            cover.bindMemory(to: UInt8.self).baseAddress, cover.count,
                            msg.bindMemory(to: UInt8.self).baseAddress, msg.count,
                            p.baseAddress, p.count,
                            outPtr, outLen)
                    }
                }
            }
        }
    }

    /// Extract and decrypt the hidden payload from `stegoPNG`.
    /// `stegoPNG` must be the original file bytes (read from Files), not an
    /// image that has passed through UIImage, Photos, or any re-encoder.
    static func extractAndDecrypt(stegoPNG: Data, passphrase: String) throws -> Data {
        var pass = Array(passphrase.utf8)
        defer { wipe(&pass) }
        guard !stegoPNG.isEmpty, !pass.isEmpty else { throw StegoCoreError.invalidArgument }

        return try callProducingBuffer { outPtr, outLen in
            stegoPNG.withUnsafeBytes { (stego: UnsafeRawBufferPointer) -> Int32 in
                pass.withUnsafeBufferPointer { (p: UnsafeBufferPointer<UInt8>) -> Int32 in
                    stgplus_extract_decrypt_png(
                        stego.bindMemory(to: UInt8.self).baseAddress, stego.count,
                        p.baseAddress, p.count,
                        outPtr, outLen)
                }
            }
        }
    }

    // MARK: - Private

    /// Owns the output-pointer protocol: pass two out-params to `body`,
    /// check the return code, copy the result into Swift-owned `Data`, and
    /// release the native buffer with `stgplus_free` exactly once.
    private static func callProducingBuffer(
        _ body: (UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, UnsafeMutablePointer<Int>) -> Int32
    ) throws -> Data {
        var outPtr: UnsafeMutablePointer<UInt8>? = nil
        var outLen: Int = 0

        let code = withUnsafeMutablePointer(to: &outPtr) { outPtrSlot in
            withUnsafeMutablePointer(to: &outLen) { outLenSlot in
                body(outPtrSlot, outLenSlot)
            }
        }

        // Free whatever came back on every path. On error the contract
        // guarantees (NULL, 0), which makes this a no-op.
        defer { stgplus_free(outPtr, outLen) }

        guard code == 0 else { throw StegoCoreError(code: code) }
        guard let ptr = outPtr, outLen > 0 else { return Data() }
        return Data(bytes: ptr, count: outLen)
    }

    /// Overwrite a byte array in a way the optimizer may not remove.
    /// Swift `String` copies of the passphrase are outside our control.
    private static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
    }
}
