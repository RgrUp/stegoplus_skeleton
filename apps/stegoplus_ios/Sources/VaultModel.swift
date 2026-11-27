import SwiftUI

/// App-wide state: the currently unlocked vault, if any.
///
/// Only one vault is unlocked at a time. `lockAll()` (Lock button, or the
/// app moving to the background) closes it, which wipes the Rust session,
/// and drops every view that showed its contents.
@MainActor
final class AppState: ObservableObject {
    /// Presented full screen over the tabs.
    @Published var openVault: VaultModel?
    /// Unlocked in a sheet; presented once that sheet has dismissed (two
    /// presentations must not overlap in SwiftUI).
    private(set) var pendingVault: VaultModel?

    func stage(_ vault: VaultModel) {
        pendingVault?.lock()
        pendingVault = vault
    }

    func presentPending() {
        guard let vault = pendingVault else { return }
        pendingVault = nil
        openVault = vault
    }

    func lockAll() {
        openVault?.lock()
        openVault = nil
        pendingVault?.lock()
        pendingVault = nil
    }
}

/// Something to tell the user. Never contains credential content.
struct VaultAlert: Identifiable {
    enum Action { case none, discardAndReload }
    let id = UUID()
    let title: String
    let message: String
    var action: Action = .none
}

/// Main-actor state for one unlocked vault. Holds only non-secret
/// summaries; passwords and notes are fetched on demand by the views that
/// show them and never stored here.
@MainActor
final class VaultModel: ObservableObject, Identifiable {
    nonisolated let id = UUID()
    let session: VaultSession

    /// Every credential summary, sorted by service.
    @Published private(set) var all: [CredentialSummary] = []
    /// Summaries matching `query` (search by service, username, website).
    @Published private(set) var visible: [CredentialSummary] = []
    @Published var query = "" {
        didSet { if query != oldValue { Task { await refresh() } } }
    }
    /// Opened from the encrypted backup: read-only until restored.
    @Published private(set) var fromBackup: Bool
    /// The last save failed; in-memory changes are not on disk yet.
    @Published private(set) var hasUnsavedChanges = false
    /// Items added, or given a new password, in memory since the last
    /// successful save. Their passwords must not be copied: they are not in
    /// the vault file yet and would be lost on lock.
    @Published private(set) var unsavedIDs: Set<UInt64> = []
    /// Short confirmation shown only after a save has succeeded.
    @Published var notice: String?
    @Published private(set) var busy = false
    @Published var alert: VaultAlert?
    /// Set by `lock()`. Views showing vault content render nothing once this
    /// is true, so nothing reappears even if a screen is not dismissed.
    @Published private(set) var isLocked = false

    init(session: VaultSession, fromBackup: Bool) {
        self.session = session
        self.fromBackup = fromBackup
    }

    var canEdit: Bool { !fromBackup && !isLocked }

    func summary(_ id: UInt64) -> CredentialSummary? {
        all.first { $0.id == id }
    }

    /// True if this item has changes that are not saved to the vault file.
    func isUnsaved(_ id: UInt64) -> Bool {
        unsavedIDs.contains(id)
    }

    // MARK: Reading

    func refresh() async {
        guard !isLocked else { return }
        do {
            let everything = try await session.list(matching: "")
            let q = query.trimmingCharacters(in: .whitespaces)
            var matches = everything
            if !q.isEmpty { matches = try await session.list(matching: q) }
            guard !isLocked else { return }
            all = sorted(everything)
            visible = sorted(matches)
        } catch {
            show(error)
        }
    }

    /// Password or notes for one credential, on explicit user action only.
    /// Callers keep the result only while it is on screen.
    func secret(_ field: UInt32, of id: UInt64) async -> String? {
        guard !isLocked else { return nil }
        do {
            return try await session.secret(field, of: id)
        } catch {
            show(error)
            return nil
        }
    }

    // MARK: Changes (each change is saved immediately)

    /// Returns true if the change was applied (even if saving then failed;
    /// that is reported separately and can be retried).
    @discardableResult
    func add(_ input: CredentialInput) async -> Bool {
        let name = input.service
        return await change(savedNotice: "Saved “\(name)”. Its password can now be copied.") {
            try await $0.add(input)
        }
    }

    @discardableResult
    func update(_ id: UInt64, mask: UInt32, _ input: CredentialInput) async -> Bool {
        await change(savedNotice: "Changes saved.") {
            try await $0.update(id, mask: mask, input)
            // Only a new password blocks Copy; the saved one is still valid
            // if just the name, username, website or notes changed.
            return mask & VaultField.password != 0 ? id : nil
        }
    }

    @discardableResult
    func delete(_ id: UInt64) async -> Bool {
        await change(savedNotice: "Item deleted.") {
            try await $0.delete(id)
            return nil
        }
    }

    func retrySave() async {
        guard begin() else { return }
        defer { busy = false }
        do {
            try await session.save()
            markSaved("Saved.")
        } catch {
            show(error, saving: true)
        }
        await refresh()
    }

    /// Drops unsaved changes and reloads the vault from disk.
    func discardChanges() async {
        guard begin() else { return }
        defer { busy = false }
        do {
            fromBackup = try await session.reload()
            hasUnsavedChanges = false
            unsavedIDs = []
        } catch {
            show(error)
        }
        await refresh()
    }

    /// Makes the backup the current vault photo again (after the latest one
    /// could not be read). The unreadable file is kept, never deleted.
    func restoreBackup() async {
        guard begin() else { return }
        defer { busy = false }
        do {
            try await session.restoreBackup()
            fromBackup = false
        } catch {
            show(error)
        }
        await refresh()
    }

    // MARK: Locking

    /// Closes the session (wiping it in Rust) and clears everything shown.
    func lock() {
        guard !isLocked else { return }
        isLocked = true
        all = []
        visible = []
        query = ""
        alert = nil
        notice = nil
        unsavedIDs = []
        hasUnsavedChanges = false
        let session = self.session
        Task.detached { await session.close() }
    }

    // MARK: - Private

    /// Applies `mutation` (which returns the id it added or changed, if
    /// any) in memory, then saves. The id counts as unsaved, and its password
    /// cannot be copied, until a save succeeds. Returns true if the change
    /// was applied, even if saving then failed (reported separately, retry
    /// with `retrySave()`).
    private func change(savedNotice: String,
                        _ mutation: @escaping (VaultSession) async throws -> UInt64?) async -> Bool {
        guard canEdit, begin() else { return false }
        defer { busy = false }
        notice = nil
        do {
            if let id = try await mutation(session) { unsavedIDs.insert(id) }
        } catch {
            show(error)
            await refresh()
            return false
        }
        do {
            try await session.save()
            markSaved(savedNotice)
        } catch {
            hasUnsavedChanges = true
            show(error, saving: true)
        }
        await refresh()
        return true
    }

    /// Called only after `session.save()` returned successfully.
    private func markSaved(_ message: String) {
        guard !isLocked else { return }
        hasUnsavedChanges = false
        unsavedIDs = []
        notice = message
    }

    private func begin() -> Bool {
        guard !isLocked, !busy else { return false }
        busy = true
        return true
    }

    private func sorted(_ list: [CredentialSummary]) -> [CredentialSummary] {
        list.sorted {
            let order = $0.service.localizedCaseInsensitiveCompare($1.service)
            return order == .orderedSame ? $0.username < $1.username : order == .orderedAscending
        }
    }

    private func show(_ error: Error, saving: Bool = false) {
        guard !isLocked else { return }
        let message = (error as? LocalizedError)?.errorDescription ?? "Something went wrong."
        switch error as? VaultCoreError {
        case .conflict?:
            alert = VaultAlert(
                title: "Not Saved",
                message: message + " Your change is kept on this screen but is not saved. Discard it and load the saved version?",
                action: .discardAndReload)
        case .locked? where saving:
            alert = VaultAlert(title: "Not Saved", message: message + " Use “Try Saving Again” when it has finished.")
        default:
            alert = VaultAlert(title: saving ? "Not Saved" : "Error", message: message)
        }
    }
}
