import Foundation
import StegoPlusCore // stegoplus.h

/// Errors mapped from the `STGPLUS_*` return codes in stegoplus.h.
/// Messages never contain credential content.
enum VaultCoreError: Error, LocalizedError, Equatable {
    case nullArgument            // -1
    case invalidArgument         // -2
    case wrongPassphraseOrDamaged // -3 (deliberately not distinguished)
    case internalPanic           // -4
    case invalidHandle           // -5
    case conflict                // -6
    case locked                  // -7
    case notFound                // -8
    case alreadyExists           // -9
    case io                      // -10
    case image                   // -11
    case refused                 // -12
    case malformedResponse
    case unknown(Int32)

    init(code: Int32) {
        switch code {
        case -1: self = .nullArgument
        case -2: self = .invalidArgument
        case -3: self = .wrongPassphraseOrDamaged
        case -4: self = .internalPanic
        case -5: self = .invalidHandle
        case -6: self = .conflict
        case -7: self = .locked
        case -8: self = .notFound
        case -9: self = .alreadyExists
        case -10: self = .io
        case -11: self = .image
        case -12: self = .refused
        default: self = .unknown(code)
        }
    }

    var errorDescription: String? {
        switch self {
        case .nullArgument, .malformedResponse:
            return "Internal error while talking to the StegoPlus engine."
        case .invalidArgument:
            return "Some of the entered values are not allowed (a name is required, and each field is limited to 8 KB)."
        case .wrongPassphraseOrDamaged:
            return "Could not unlock. The passphrase may be wrong, or the photo is not a vault or has been damaged."
        case .internalPanic:
            return "Internal error in the StegoPlus engine."
        case .invalidHandle:
            return "This vault is locked. Unlock it again."
        case .conflict:
            return "This vault photo was changed by another save since it was opened."
        case .locked:
            return "Another save of this vault is in progress. Try again in a moment."
        case .notFound:
            return "The item or file no longer exists."
        case .alreadyExists:
            return "A file with this name already exists."
        case .io:
            return "The file could not be read or written."
        case .image:
            return "This image cannot hold the vault. Use a larger PNG photo (up to 4096 × 4096)."
        case .refused:
            return "That is not possible right now."
        case .unknown(let code):
            return "Unexpected engine error (\(code))."
        }
    }
}

/// Field selectors. Must match the STGPLUS_FIELD_* values in stegoplus.h.
enum VaultField {
    static let service: UInt32 = 1 << 0
    static let username: UInt32 = 1 << 1
    static let password: UInt32 = 1 << 2
    static let url: UInt32 = 1 << 3
    static let notes: UInt32 = 1 << 4
}

/// A credential without its password or notes: safe to list and search.
struct CredentialSummary: Identifiable, Hashable {
    let id: UInt64
    let updatedAt: Date
    let service: String
    let username: String
    /// Empty when the credential has no website.
    let url: String
}

/// Field values for add/update. Holds secrets: keep instances short-lived
/// and local; never store them in long-lived or persisted state.
struct CredentialInput {
    var service = ""
    var username = ""
    var password = ""
    var url = ""
    var notes = ""
}

/// The only Swift code that calls the vault C API. Synchronous and, for
/// open/create/save/reload/restore, CPU-heavy (scrypt + PNG work): call it
/// only through `VaultSession` (an actor) or a detached task, never on the
/// main actor.
enum VaultCore {

    // MARK: Generators (fast; safe to call anywhere)

    static func generatePassword() throws -> String {
        try withOutput({ stgplus_generate_password($0, $1) }, decodeUTF8)
    }

    static func generatePassphrase() throws -> String {
        try withOutput({ stgplus_generate_passphrase($0, $1) }, decodeUTF8)
    }

    // MARK: Sessions

    static func create(at url: URL, coverPNG: Data, passphrase: String) throws -> UInt64 {
        let path = pathBytes(url)
        var pass = Array(passphrase.utf8)
        defer { wipe(&pass) }
        var handle: UInt64 = 0
        let code = path.withUnsafeBufferPointer { p in
            coverPNG.withUnsafeBytes { (c: UnsafeRawBufferPointer) in
                pass.withUnsafeBufferPointer { s in
                    stgplus_vault_create(p.baseAddress, p.count,
                                         c.bindMemory(to: UInt8.self).baseAddress, c.count,
                                         s.baseAddress, s.count,
                                         &handle)
                }
            }
        }
        try check(code)
        return handle
    }

    /// Returns the new handle and whether it was opened from the backup.
    static func open(at url: URL, passphrase: String) throws -> (handle: UInt64, fromBackup: Bool) {
        let path = pathBytes(url)
        var pass = Array(passphrase.utf8)
        defer { wipe(&pass) }
        var handle: UInt64 = 0
        var fromBackup: Int32 = 0
        let code = path.withUnsafeBufferPointer { p in
            pass.withUnsafeBufferPointer { s in
                stgplus_vault_open(p.baseAddress, p.count, s.baseAddress, s.count, &handle, &fromBackup)
            }
        }
        try check(code)
        return (handle, fromBackup == 1)
    }

    static func close(_ handle: UInt64) {
        _ = stgplus_vault_close(handle)
    }

    /// Returns whether every directory sync succeeded.
    static func save(_ handle: UInt64) throws -> Bool {
        var synced: Int32 = 0
        try check(stgplus_vault_save(handle, &synced))
        return synced == 1
    }

    /// Returns whether the reloaded state came from the backup.
    static func reload(_ handle: UInt64) throws -> Bool {
        var fromBackup: Int32 = 0
        try check(stgplus_vault_reload(handle, &fromBackup))
        return fromBackup == 1
    }

    static func restoreBackup(_ handle: UInt64) throws {
        try check(stgplus_vault_restore_backup(handle))
    }

    /// The saved vault image, byte-for-byte as stored (see
    /// `stgplus_vault_export_image`).
    static func exportImage(_ handle: UInt64) throws -> Data {
        try withOutput({ stgplus_vault_export_image(handle, $0, $1) }) { bytes in
            bytes.isEmpty ? Data() : Data(buffer: bytes)
        }
    }

    // MARK: Credentials

    static func list(_ handle: UInt64, query: String) throws -> [CredentialSummary] {
        let q = Array(query.utf8)
        return try q.withUnsafeBufferPointer { qb in
            try withOutput({ stgplus_vault_list(handle, qb.baseAddress, qb.count, $0, $1) }, decodeSummaries)
        }
    }

    /// `field` must be `VaultField.password` or `VaultField.notes`.
    static func secret(_ handle: UInt64, id: UInt64, field: UInt32) throws -> String {
        try withOutput({ stgplus_vault_get_secret(handle, id, field, $0, $1) }, decodeUTF8)
    }

    static func add(_ handle: UInt64, _ input: CredentialInput) throws -> UInt64 {
        var id: UInt64 = 0
        let code = withFields(input) { fields in stgplus_vault_add(handle, fields, &id) }
        try check(code)
        return id
    }

    static func update(_ handle: UInt64, id: UInt64, mask: UInt32, _ input: CredentialInput) throws {
        try check(withFields(input) { fields in stgplus_vault_update(handle, id, mask, fields) })
    }

    static func delete(_ handle: UInt64, id: UInt64) throws {
        try check(stgplus_vault_delete(handle, id))
    }

    // MARK: - Private

    private static func check(_ code: Int32) throws {
        guard code == 0 else { throw VaultCoreError(code: code) }
    }

    /// Runs a call that returns a Rust buffer, hands the bytes to `consume`
    /// while they are still owned by Rust, then releases them with
    /// `stgplus_free` (which zeroes them) on every path.
    private static func withOutput<R>(
        _ call: (UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, UnsafeMutablePointer<Int>) -> Int32,
        _ consume: (UnsafeBufferPointer<UInt8>) throws -> R
    ) throws -> R {
        var outPtr: UnsafeMutablePointer<UInt8>? = nil
        var outLen: Int = 0
        let code = withUnsafeMutablePointer(to: &outPtr) { ptrSlot in
            withUnsafeMutablePointer(to: &outLen) { lenSlot in
                call(ptrSlot, lenSlot)
            }
        }
        defer { stgplus_free(outPtr, outLen) }
        try check(code)
        return try consume(UnsafeBufferPointer(start: outPtr, count: outLen))
    }

    /// Builds a `stgplus_credential_fields` that borrows UTF-8 copies of
    /// `input`. The copies are wiped when the call returns.
    private static func withFields(_ input: CredentialInput,
                                   _ body: (UnsafePointer<stgplus_credential_fields>) -> Int32) -> Int32 {
        var service = Array(input.service.utf8)
        var username = Array(input.username.utf8)
        var password = Array(input.password.utf8)
        var url = Array(input.url.utf8)
        var notes = Array(input.notes.utf8)
        defer {
            wipe(&service); wipe(&username); wipe(&password); wipe(&url); wipe(&notes)
        }
        return service.withUnsafeBufferPointer { s in
            username.withUnsafeBufferPointer { u in
                password.withUnsafeBufferPointer { p in
                    url.withUnsafeBufferPointer { w in
                        notes.withUnsafeBufferPointer { n in
                            let fields = stgplus_credential_fields(
                                service: buf(s), username: buf(u), password: buf(p), url: buf(w), notes: buf(n))
                            return withUnsafePointer(to: fields) { body($0) }
                        }
                    }
                }
            }
        }
    }

    private static func buf(_ b: UnsafeBufferPointer<UInt8>) -> stgplus_buf {
        stgplus_buf(ptr: b.baseAddress, len: b.count)
    }

    private static func decodeUTF8(_ b: UnsafeBufferPointer<UInt8>) throws -> String {
        String(decoding: b, as: UTF8.self)
    }

    /// Decodes the `stgplus_vault_list` format documented in stegoplus.h.
    private static func decodeSummaries(_ b: UnsafeBufferPointer<UInt8>) throws -> [CredentialSummary] {
        var r = Reader(bytes: b)
        let count = try r.u32()
        guard count <= 10_000 else { throw VaultCoreError.malformedResponse }
        var out: [CredentialSummary] = []
        out.reserveCapacity(Int(count))
        for _ in 0..<count {
            let id = try r.u64()
            let updated = try Int64(bitPattern: r.u64())
            let service = try r.string()
            let username = try r.string()
            let url = try r.string()
            out.append(CredentialSummary(id: id, updatedAt: Date(timeIntervalSince1970: TimeInterval(updated)),
                                         service: service, username: username, url: url))
        }
        guard r.atEnd else { throw VaultCoreError.malformedResponse }
        return out
    }

    private struct Reader {
        let bytes: UnsafeBufferPointer<UInt8>
        var pos = 0

        var atEnd: Bool { pos == bytes.count }

        mutating func take(_ n: Int) throws -> UnsafeBufferPointer<UInt8> {
            guard n >= 0, n <= bytes.count - pos else { throw VaultCoreError.malformedResponse }
            defer { pos += n }
            return UnsafeBufferPointer(rebasing: bytes[pos..<(pos + n)])
        }

        mutating func u32() throws -> UInt32 {
            try take(4).reversed().reduce(0) { ($0 << 8) | UInt32($1) }
        }

        mutating func u64() throws -> UInt64 {
            try take(8).reversed().reduce(0) { ($0 << 8) | UInt64($1) }
        }

        mutating func string() throws -> String {
            let n = try Int(u32())
            return try String(decoding: take(n), as: UTF8.self)
        }
    }

    private static func pathBytes(_ url: URL) -> [UInt8] {
        url.withUnsafeFileSystemRepresentation { p -> [UInt8] in
            guard let p else { return [] }
            return Array(UnsafeRawBufferPointer(start: p, count: strlen(p)))
        }
    }

    /// Overwrites a byte array in a way the optimizer may not remove.
    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
    }
}
