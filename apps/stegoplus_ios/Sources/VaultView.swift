import SwiftUI

/// The unlocked vault: a searchable list of credential summaries. No
/// password or notes appear here.
@MainActor
struct VaultView: View {
    @ObservedObject var model: VaultModel
    @EnvironmentObject private var app: AppState

    @State private var showAdd = false
    @State private var pendingDelete: CredentialSummary?
    @State private var exportItem: VaultExport?

    var body: some View {
        if model.isLocked {
            // Shown only if this screen outlives the lock (it is normally
            // dismissed at once). No vault content is rendered.
            LockedPlaceholder()
        } else {
            content
        }
    }

    private var content: some View {
        NavigationStack {
            List {
                if let notice = model.notice {
                    Section {
                        Label(notice, systemImage: "checkmark.circle")
                    }
                }
                if model.fromBackup {
                    Section {
                        Label("The latest version of this vault photo could not be read. You are viewing the previous saved version, read-only.",
                              systemImage: "exclamationmark.triangle")
                        Button("Restore This Version") { Task { await model.restoreBackup() } }
                    }
                }
                if model.hasUnsavedChanges {
                    Section {
                        Label("Your last change is not saved. Its password cannot be copied until it is saved, and leaving StegoPlus discards it.",
                              systemImage: "exclamationmark.circle")
                        Button("Try Saving Again") { Task { await model.retrySave() } }
                        Button("Discard Unsaved Changes", role: .destructive) { Task { await model.discardChanges() } }
                    }
                }
                Section {
                    ForEach(model.visible) { item in
                        NavigationLink(value: item.id) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.service).font(.body)
                                if !item.username.isEmpty {
                                    Text(item.username).font(.footnote).foregroundStyle(.secondary)
                                }
                            }
                        }
                        .swipeActions {
                            if model.canEdit {
                                // No destructive role: that would animate the row away
                                // before the confirmation is answered.
                                Button("Delete") { pendingDelete = item }
                                    .tint(.red)
                            }
                        }
                    }
                } footer: {
                    if model.all.isEmpty {
                        Text("No items yet. Tap + to add one with a new generated password.")
                    } else if model.visible.isEmpty {
                        Text("No matches.")
                    }
                }
                Section {
                    Button {
                        Task { await exportVault() }
                    } label: {
                        Label("Export Vault PNG…", systemImage: "square.and.arrow.up")
                    }
                    .disabled(model.exportBlockedReason != nil)
                } footer: {
                    Text(model.exportBlockedReason
                         ?? "Saves an exact copy of the encrypted vault photo, as last saved, to Files: for a backup or another device.")
                }
            }
            .searchable(text: $model.query, prompt: "Service, username or website")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .navigationTitle("Vault")
            .navigationDestination(for: UInt64.self) { id in
                CredentialDetailView(model: model, id: id)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { app.lockAll() } label: { Label("Lock", systemImage: "lock") }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button { showAdd = true } label: { Label("Add", systemImage: "plus") }
                        .disabled(!model.canEdit || model.busy)
                }
            }
            .overlay {
                if model.busy { ProgressView().controlSize(.large) }
            }
            .sheet(isPresented: $showAdd) {
                CredentialEditorView(model: model, editing: nil)
            }
            .sheet(item: $exportItem) { item in
                VaultExportView(export: item)
            }
            .confirmationDialog(
                "Delete this item?",
                isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                titleVisibility: .visible,
                presenting: pendingDelete
            ) { item in
                Button("Delete “\(item.service)”", role: .destructive) {
                    Task { await model.delete(item.id) }
                }
            } message: { _ in
                Text("Its password is removed from the vault. The previous saved version keeps it until the next change.")
            }
            .vaultAlert(model)
            .task { await model.refresh() }
            .task(id: model.notice) {
                // Hide the save confirmation after a few seconds.
                guard model.notice != nil else { return }
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                if !Task.isCancelled { model.notice = nil }
            }
        }
        .privacyCover()
    }

    /// Fetches the saved, engine-checked vault photo bytes and offers them
    /// for export. Unsaved changes, a running save, or a backup session
    /// block this (see `VaultModel.exportBlockedReason`).
    private func exportVault() async {
        guard let data = await model.savedImageForExport() else { return }
        exportItem = VaultExport(document: PNGDocument(data: data),
                                 filename: VaultStorage.exportName(for: model.session.fileURL),
                                 checked: true)
    }
}

/// Neutral placeholder for a vault screen that is still visible after the
/// vault was locked.
struct LockedPlaceholder: View {
    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "lock")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("Locked")
                .font(.headline)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// One credential. The password and notes stay hidden until the user asks
/// for them and are forgotten when the screen closes.
@MainActor
struct CredentialDetailView: View {
    @ObservedObject var model: VaultModel
    let id: UInt64
    @Environment(\.dismiss) private var dismiss

    @State private var shownPassword: String?
    @State private var shownNotes: String?
    @State private var copiedNotice = false
    @State private var showEdit = false
    @State private var confirmDelete = false

    var body: some View {
        Group {
            if model.isLocked {
                LockedPlaceholder()
            } else if let item = model.summary(id) {
                form(item)
            } else {
                Text("This item no longer exists.").foregroundStyle(.secondary)
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear(perform: forgetSecrets)
        // Clear revealed values when leaving the app, without relying on
        // the vault screen being dismissed.
        .privacyCover(onBackground: forgetSecrets)
    }

    private func form(_ item: CredentialSummary) -> some View {
        Form {
            Section {
                LabeledContent("Service", value: item.service)
                if !item.username.isEmpty {
                    LabeledContent("Username") {
                        Text(item.username).textSelection(.enabled)
                    }
                }
                if !item.url.isEmpty {
                    LabeledContent("Website") {
                        Text(item.url).textSelection(.enabled).lineLimit(2)
                    }
                }
            }

            Section {
                // Not selectable: the only way to copy is the Copy button,
                // which uses the device-only, expiring clipboard.
                Text(shownPassword ?? "••••••••••••")
                    .font(.system(.body, design: .monospaced))
                if model.isUnsaved(id) {
                    Label("Not saved yet. Do not use this password anywhere until it is saved.",
                          systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                Button(shownPassword == nil ? "Show Password" : "Hide Password") {
                    if shownPassword == nil {
                        Task { shownPassword = await model.secret(VaultField.password, of: id) }
                    } else {
                        shownPassword = nil
                    }
                }
                Button("Copy Password") {
                    Task {
                        // Re-checked after the await: never copy a password
                        // that is not in the saved vault file.
                        guard !model.isUnsaved(id),
                              let value = await model.secret(VaultField.password, of: id),
                              !model.isUnsaved(id), !model.isLocked
                        else { return }
                        SecretClipboard.copy(value)
                        copiedNotice = true
                    }
                }
                .disabled(model.isUnsaved(id) || model.isLocked)
            } header: {
                Text("Password")
            } footer: {
                if model.isUnsaved(id) {
                    Text("Copy is available once this item has been saved.")
                } else if copiedNotice {
                    Text("Copied to this device's clipboard only. iOS is asked to remove it after about \(Int(SecretClipboard.lifetime)) seconds, but another app or keyboard may read it before then, and it cannot be securely erased.")
                }
            }

            Section("Notes") {
                if let notes = shownNotes {
                    // Not selectable, like the password.
                    Text(notes.isEmpty ? "No notes" : notes)
                        .foregroundStyle(notes.isEmpty ? Color.secondary : Color.primary)
                    Button("Hide Notes") { shownNotes = nil }
                } else {
                    Button("Show Notes") {
                        Task { shownNotes = await model.secret(VaultField.notes, of: id) }
                    }
                }
            }

            if model.canEdit {
                Section {
                    Button("Delete Item", role: .destructive) { confirmDelete = true }
                }
            }
        }
        .navigationTitle(item.service)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Edit") {
                    forgetSecrets()
                    showEdit = true
                }
                .disabled(!model.canEdit || model.busy)
            }
        }
        .sheet(isPresented: $showEdit) {
            CredentialEditorView(model: model, editing: item)
        }
        .confirmationDialog("Delete “\(item.service)”?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                Task {
                    if await model.delete(id) { dismiss() }
                }
            }
        } message: {
            Text("Its password is removed from the vault. The previous saved version keeps it until the next change.")
        }
    }

    private func forgetSecrets() {
        shownPassword = nil
        shownNotes = nil
        copiedNotice = false
    }
}

/// Adds a credential with a freshly generated 28-character password, or
/// edits one. When editing, the password is left unchanged unless a new
/// one is entered or generated; the current password is never prefilled.
@MainActor
struct CredentialEditorView: View {
    @ObservedObject var model: VaultModel
    /// nil to add a new credential.
    let editing: CredentialSummary?
    @Environment(\.dismiss) private var dismiss

    @State private var service = ""
    @State private var username = ""
    @State private var website = ""
    @State private var password = ""
    @State private var notes = ""
    @State private var originalNotes = ""
    @State private var showPassword = false
    @State private var loaded = false
    @State private var saving = false

    private var isAdding: Bool { editing == nil }

    var body: some View {
        Group {
            if model.isLocked {
                LockedPlaceholder()
            } else {
                editor
            }
        }
        .interactiveDismissDisabled(saving)
        // Leaving the app locks the vault: discard everything typed here
        // (warned in the footer) and close, without relying on the parent
        // screen being dismissed.
        .privacyCover(onBackground: {
            clearFields()
            dismiss()
        })
    }

    private var editor: some View {
        NavigationStack {
            Form {
                Section("Account") {
                    TextField("Service (required)", text: $service)
                    TextField("Username or email", text: $username)
                        .keyboardType(.emailAddress)
                    TextField("Website", text: $website)
                        .keyboardType(.URL)
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

                Section {
                    // A secure field: iOS does not allow copying from it. The
                    // password can be copied only after it is saved.
                    SecureField(isAdding ? "Password" : "Unchanged", text: $password)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if showPassword && !password.isEmpty {
                        // Read-only, non-selectable preview.
                        Text(password)
                            .font(.system(.body, design: .monospaced))
                    }
                    Toggle("Show password", isOn: $showPassword)
                    Button(isAdding ? "Generate Another" : "Generate New Password", action: generate)
                } header: {
                    Text("Password")
                } footer: {
                    Text((isAdding
                          ? "A new 28-character password was generated for you. "
                          : "Leave empty to keep the current password. ")
                         + "Nothing is stored until you tap Save. Do not use a new password anywhere until it has been saved; you can copy it from the item afterwards. Leaving StegoPlus before saving discards it.")
                }

                Section("Notes") {
                    TextEditor(text: $notes)
                        .frame(minHeight: 100)
                        .autocorrectionDisabled()
                }
            }
            .navigationTitle(isAdding ? "New Item" : "Edit Item")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(!canSave)
                }
            }
            .task { await load() }
            .onDisappear(perform: clearFields)
            .vaultAlert(model)
        }
    }

    private var canSave: Bool {
        loaded && !saving && !model.busy
            && !service.trimmingCharacters(in: .whitespaces).isEmpty
            && (!isAdding || !password.isEmpty)
    }

    private func load() async {
        guard !loaded else { return }
        if let item = editing {
            service = item.service
            username = item.username
            website = item.url
            // Notes are needed to edit them; fetched because the user chose Edit.
            guard let current = await model.secret(VaultField.notes, of: item.id) else {
                dismiss()
                return
            }
            notes = current
            originalNotes = current
        } else {
            generate()
        }
        loaded = true
    }

    private func generate() {
        do {
            password = try VaultCore.generatePassword()
        } catch {
            model.alert = VaultAlert(title: "Error", message: error.localizedDescription)
        }
    }

    private func save() {
        guard canSave else { return }
        let input = CredentialInput(
            service: service.trimmingCharacters(in: .whitespaces),
            username: username.trimmingCharacters(in: .whitespaces),
            password: password,
            url: website.trimmingCharacters(in: .whitespaces),
            notes: notes)
        saving = true
        Task {
            defer { saving = false }
            let applied: Bool
            if let item = editing {
                var mask: UInt32 = 0
                if input.service != item.service { mask |= VaultField.service }
                if input.username != item.username { mask |= VaultField.username }
                if input.url != item.url { mask |= VaultField.url }
                if !input.password.isEmpty { mask |= VaultField.password }
                if input.notes != originalNotes { mask |= VaultField.notes }
                if mask == 0 {
                    applied = true
                } else {
                    applied = await model.update(item.id, mask: mask, input)
                }
            } else {
                applied = await model.add(input)
            }
            if applied { dismiss() }
        }
    }

    private func clearFields() {
        service = ""
        username = ""
        website = ""
        password = ""
        notes = ""
        originalNotes = ""
        showPassword = false
    }
}

extension View {
    /// Presents the model's alerts; a conflict offers to discard and reload.
    @MainActor
    func vaultAlert(_ model: VaultModel) -> some View {
        alert(
            model.alert?.title ?? "",
            isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } }),
            presenting: model.alert
        ) { alert in
            switch alert.action {
            case .discardAndReload:
                Button("Discard and Reload", role: .destructive) { Task { await model.discardChanges() } }
                Button("Keep for Now", role: .cancel) {}
            case .none:
                Button("OK", role: .cancel) {}
            }
        } message: { alert in
            Text(alert.message)
        }
    }
}
