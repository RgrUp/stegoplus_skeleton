import Foundation
import ImageIO

/// App-private storage for vault photos.
///
/// Vault photos live in `Application Support/Photos/`, which is inside the
/// app container but not exposed in the Files app (unlike `Documents/`,
/// which `UIFileSharingEnabled` publishes). Only encrypted stego PNGs, their
/// encrypted `.bak` copies, empty lock files and short-lived encrypted temp
/// files are ever written there; plaintext never is.
///
/// Data protection: the directory and every vault file are given
/// `FileProtectionType.complete`, so they are unreadable while the device
/// is locked. New files created by the Rust core in this directory should
/// inherit the directory's class; `applyProtection` re-applies it after each
/// write as a fallback. Neither can be verified without a physical device.
enum VaultStorage {

    /// Largest file accepted for import; matches the Rust core's
    /// MAX_VAULT_IMAGE_BYTES (64 MiB).
    static let maxImportBytes = 64 * 1024 * 1024

    static let pngSignature: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]

    /// A PNG file within the size limit (a cheap check, not a decode).
    static func looksLikePNG(_ data: Data) -> Bool {
        data.count <= maxImportBytes && data.starts(with: pngSignature)
    }

    static func directory() throws -> URL {
        let fm = FileManager.default
        let base = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                              appropriateFor: nil, create: true)
        let dir = base.appendingPathComponent("Photos", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                   attributes: [.protectionKey: FileProtectionType.complete])
        }
        return dir
    }

    /// Vault photos, newest first. Backups (`.bak`), quarantine copies
    /// (`.unreadable-*`), lock and temp files are not listed.
    static func photos() throws -> [URL] {
        let fm = FileManager.default
        let urls = try fm.contentsOfDirectory(at: directory(),
                                              includingPropertiesForKeys: [.creationDateKey],
                                              options: [.skipsHiddenFiles])
        func created(_ u: URL) -> Date {
            (try? u.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
        }
        return urls.filter { $0.pathExtension.lowercased() == "png" }
            .sorted { created($0) > created($1) }
    }

    /// A fresh, unused file name with an ordinary camera-style name.
    static func newPhotoURL() throws -> URL {
        let dir = try directory()
        for _ in 0..<100 {
            let url = dir.appendingPathComponent(String(format: "IMG_%04d.png", Int.random(in: 1000...9999)))
            if !FileManager.default.fileExists(atPath: url.path) { return url }
        }
        return dir.appendingPathComponent("IMG_\(UUID().uuidString.prefix(8)).png")
    }

    /// Copies a vault photo picked in Files into app storage. The bytes are
    /// copied verbatim (they are already encrypted); they are not checked
    /// here, since that needs the passphrase: unlocking will verify them.
    static func importPhoto(from picked: URL) throws -> URL {
        let data = try readPickedFile(picked)
        guard looksLikePNG(data) else { throw VaultCoreError.image }
        let dest = try newPhotoURL()
        try data.write(to: dest, options: [.withoutOverwriting, .completeFileProtection])
        return dest
    }

    /// A vault photo's bytes exactly as stored, for export. Blocking: call
    /// from a detached task. Read fully into memory (not memory-mapped) and
    /// never decoded or re-encoded. Saves replace the file by atomic rename,
    /// so this sees one complete saved version.
    static func savedBytes(of url: URL) throws -> Data {
        let size = (try url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= maxImportBytes else { throw VaultCoreError.image }
        let data = try Data(contentsOf: url)
        guard looksLikePNG(data) else { throw VaultCoreError.image }
        return data
    }

    /// The suggested export file name (without extension): the photo's own
    /// neutral camera-style name, e.g. `IMG_1234`. Never derived from vault
    /// contents.
    static func exportName(for url: URL) -> String {
        url.deletingPathExtension().lastPathComponent
    }

    /// Best effort: (re)applies complete protection to a vault photo and
    /// its backup.
    static func applyProtection(to url: URL) {
        let fm = FileManager.default
        for u in [url, URL(fileURLWithPath: url.path + ".bak")] where fm.fileExists(atPath: u.path) {
            try? fm.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: u.path)
        }
    }

    /// A small display thumbnail, decoded without caching. Display only:
    /// never write it back (vault bytes must never be re-encoded).
    static func thumbnail(of url: URL, maxPixelSize: Int) -> CGImage? {
        let noCache = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithURL(url as CFURL, noCache) else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
            kCGImageSourceShouldCacheImmediately: false,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }
}
