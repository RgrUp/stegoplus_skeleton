import Foundation

/// One unlocked vault, owning a native session handle.
///
/// Being an actor, every call runs off the main thread and calls on one
/// session are serialized. The master passphrase is passed to Rust once,
/// at create/open, and retained only inside the Rust session (zeroizing
/// buffer) for later saves; this type never stores it.
///
/// `close()` locks the vault: the Rust session is dropped, which wipes its
/// passphrase, passwords and notes. Any later call throws
/// `VaultCoreError.invalidHandle`. `deinit` closes as a safety net.
actor VaultSession {
    private var handle: UInt64
    nonisolated let fileURL: URL

    private init(handle: UInt64, fileURL: URL) {
        self.handle = handle
        self.fileURL = fileURL
    }

    deinit {
        if handle != 0 { VaultCore.close(handle) }
    }

    // MARK: Opening (blocking; call from a detached task)

    /// Creates a new vault photo at `url` (never overwrites) and opens it.
    static func create(at url: URL, coverPNG: Data, passphrase: String) throws -> VaultSession {
        let handle = try VaultCore.create(at: url, coverPNG: coverPNG, passphrase: passphrase)
        VaultStorage.applyProtection(to: url)
        return VaultSession(handle: handle, fileURL: url)
    }

    /// Opens the vault photo at `url`. `fromBackup` is true when only the
    /// encrypted backup could be read (the session is then read-only until
    /// `restoreBackup()`).
    static func open(at url: URL, passphrase: String) throws -> (session: VaultSession, fromBackup: Bool) {
        let opened = try VaultCore.open(at: url, passphrase: passphrase)
        return (VaultSession(handle: opened.handle, fileURL: url), opened.fromBackup)
    }

    // MARK: Operations

    func list(matching query: String) throws -> [CredentialSummary] {
        try VaultCore.list(try live(), query: query)
    }

    /// One password or notes value. Call only on explicit user action.
    func secret(_ field: UInt32, of id: UInt64) throws -> String {
        try VaultCore.secret(try live(), id: id, field: field)
    }

    func add(_ input: CredentialInput) throws -> UInt64 {
        try VaultCore.add(try live(), input)
    }

    func update(_ id: UInt64, mask: UInt32, _ input: CredentialInput) throws {
        try VaultCore.update(try live(), id: id, mask: mask, input)
    }

    func delete(_ id: UInt64) throws {
        try VaultCore.delete(try live(), id: id)
    }

    /// Persists in-memory changes (stale-write protected). On error nothing
    /// was written and the changes are still in memory.
    func save() throws {
        // The durability flag is advisory: a completed save that might not
        // survive a sudden power loss is still the newest version on disk,
        // with the previous one kept as the encrypted backup.
        _ = try VaultCore.save(try live())
        VaultStorage.applyProtection(to: fileURL)
    }

    /// Discards in-memory changes. Returns whether the backup was loaded.
    func reload() throws -> Bool {
        try VaultCore.reload(try live())
    }

    /// The saved vault photo exactly as stored on disk, for export. The
    /// engine checks it is the version this session last loaded or saved
    /// (`.conflict` otherwise) and refuses while opened from the backup
    /// (`.refused`). Unsaved in-memory changes are not included.
    func savedImage() throws -> Data {
        try VaultCore.exportImage(try live())
    }

    func restoreBackup() throws {
        try VaultCore.restoreBackup(try live())
        VaultStorage.applyProtection(to: fileURL)
    }

    func close() {
        if handle != 0 {
            VaultCore.close(handle)
            handle = 0
        }
    }

    private func live() throws -> UInt64 {
        guard handle != 0 else { throw VaultCoreError.invalidHandle }
        return handle
    }
}
