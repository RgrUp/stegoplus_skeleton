import SwiftUI
import UniformTypeIdentifiers

/// A photo grid of the vault photos stored in the app. Each photo is an
/// ordinary-looking PNG; tapping one asks for its master passphrase.
@MainActor
struct LibraryView: View {
    @EnvironmentObject private var app: AppState

    @State private var photos: [URL] = []
    @State private var thumbnails: [URL: CGImage] = [:]
    @State private var showNewVault = false
    @State private var showImporter = false
    @State private var unlockTarget: PhotoItem?
    @State private var exportItem: VaultExport?
    @State private var errorText: String?

    private let columns = [GridItem(.adaptive(minimum: 100), spacing: 2)]

    var body: some View {
        NavigationStack {
            ScrollView {
                if photos.isEmpty {
                    VStack(spacing: 12) {
                        Image(systemName: "photo.on.rectangle")
                            .font(.system(size: 44))
                            .foregroundStyle(.secondary)
                        Text("No photos yet").font(.headline)
                        Text("Tap + to create a vault photo from one of your pictures, or import one from Files.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.top, 80)
                    .padding(.horizontal, 32)
                }
                LazyVGrid(columns: columns, spacing: 2) {
                    ForEach(photos, id: \.self) { url in
                        Button { unlockTarget = PhotoItem(url: url) } label: { cell(url) }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button {
                                    Task { await prepareExport(url) }
                                } label: {
                                    Label("Export Vault PNG…", systemImage: "square.and.arrow.up")
                                }
                            }
                    }
                }
                if !photos.isEmpty {
                    Text("Touch and hold a photo to export it, for a backup or another device.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                }
                if let e = errorText {
                    Text(e).font(.footnote).foregroundStyle(.red).padding()
                }
            }
            .navigationTitle("Library")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button { showNewVault = true } label: {
                            Label("New Vault Photo…", systemImage: "plus.square.on.square")
                        }
                        Button { showImporter = true } label: {
                            Label("Import from Files…", systemImage: "folder")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showNewVault, onDismiss: afterSheet) {
                NewVaultView()
            }
            .sheet(item: $unlockTarget, onDismiss: afterSheet) { item in
                UnlockView(fileURL: item.url, preview: thumbnails[item.url])
            }
            .sheet(item: $exportItem) { item in
                VaultExportView(export: item)
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.png]) { result in
                importPhoto(result)
            }
            .task { reload() }
        }
    }

    private func cell(_ url: URL) -> some View {
        Color(uiColor: .secondarySystemBackground)
            .aspectRatio(1, contentMode: .fit)
            .overlay {
                if let image = thumbnails[url] {
                    Image(decorative: image, scale: 1)
                        .resizable()
                        .scaledToFill()
                }
            }
            .clipped()
            .contentShape(Rectangle())
            .task(id: url) { await loadThumbnail(url) }
    }

    private func afterSheet() {
        reload()
        app.presentPending()
    }

    private func reload() {
        do {
            photos = try VaultStorage.photos()
            errorText = nil
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func loadThumbnail(_ url: URL) async {
        guard thumbnails[url] == nil else { return }
        let image = await Task.detached(priority: .utility) {
            VaultStorage.thumbnail(of: url, maxPixelSize: 300)
        }.value
        thumbnails[url] = image
    }

    /// Reads the photo's saved bytes exactly as stored (no decode) and
    /// offers them for export. Waits first for any just-locked vault to
    /// finish closing, so a save still in progress is included.
    private func prepareExport(_ url: URL) async {
        errorText = nil
        await app.waitForClosingVaults()
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try VaultStorage.savedBytes(of: url)
            }.value
            exportItem = VaultExport(document: PNGDocument(data: data),
                                     filename: VaultStorage.exportName(for: url),
                                     checked: false)
        } catch {
            errorText = "This photo could not be read for export."
        }
    }

    private func importPhoto(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            do {
                _ = try VaultStorage.importPhoto(from: url)
                reload()
            } catch {
                errorText = error.localizedDescription
            }
        case .failure(let error):
            errorText = error.localizedDescription
        }
    }
}

/// Set when an unlock/create sheet is cancelled or the app is
/// backgrounded, so a session finishing afterwards is closed, not shown.
final class CancelToken {
    var cancelled = false
}

struct PhotoItem: Identifiable {
    let url: URL
    var id: URL { url }
}

/// Asks for a vault photo's master passphrase and opens it.
@MainActor
struct UnlockView: View {
    let fileURL: URL
    let preview: CGImage?

    @EnvironmentObject private var app: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var passphrase = ""
    @State private var busy = false
    @State private var errorText: String?
    @State private var token = CancelToken()

    var body: some View {
        NavigationStack {
            Form {
                if let preview {
                    Section {
                        Image(decorative: preview, scale: 1)
                            .resizable()
                            .scaledToFit()
                            .frame(maxHeight: 240)
                            .frame(maxWidth: .infinity)
                    }
                }
                Section {
                    SecureField("Master passphrase", text: $passphrase)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .onSubmit(unlock)
                    Button("Unlock", action: unlock)
                        .disabled(busy || passphrase.isEmpty)
                    if busy { ProgressView("Unlocking…") }
                }
                if let e = errorText {
                    Section { Text(e).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Unlock")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        token.cancelled = true
                        dismiss()
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .privacyCover(onBackground: {
            token.cancelled = true
            passphrase = ""
            dismiss()
        })
    }

    private func unlock() {
        guard !busy, !passphrase.isEmpty else { return }
        let pass = passphrase
        passphrase = ""
        errorText = nil
        busy = true
        let url = fileURL
        let token = self.token
        Task {
            defer { busy = false }
            do {
                // scrypt + PNG decode: off the main actor.
                let opened = try await Task.detached(priority: .userInitiated) {
                    try VaultSession.open(at: url, passphrase: pass)
                }.value
                // Backgrounded or cancelled meanwhile: lock it again at once.
                if token.cancelled {
                    await opened.session.close()
                    return
                }
                app.stage(VaultModel(session: opened.session, fromBackup: opened.fromBackup))
                dismiss()
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}
