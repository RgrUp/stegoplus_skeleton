import SwiftUI
import PhotosUI
import ImageIO
import UniformTypeIdentifiers

/// Creates a new vault photo: pick a cover picture, choose a master
/// passphrase (a generated six-word diceware passphrase, or your own),
/// and the Rust engine writes the encrypted vault photo into app storage.
@MainActor
struct NewVaultView: View {
    /// Vault covers are downscaled to this longest side: plenty of capacity
    /// (about 1 MB at 2048 × 1536) and much faster to save than a full photo.
    static let coverMaxPixelSize = 2048
    /// A vault's picture cannot be changed later, so require room for a
    /// few hundred items (60 KB; a 512 × 512 picture holds about 65 KB).
    static let minimumCapacityBytes = 60_000

    @EnvironmentObject private var app: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var photoItem: PhotosPickerItem?
    @State private var showCoverImporter = false
    @State private var cover: ImageConversion.Cover?
    @State private var coverPreview: CGImage?

    @State private var passphrase = ""
    @State private var confirmPassphrase = ""
    @State private var generated = false
    @State private var wroteItDown = false

    @State private var busy = false
    @State private var errorText: String?
    @State private var token = CancelToken()

    private var passphraseReady: Bool {
        generated ? wroteItDown : (!passphrase.isEmpty && passphrase == confirmPassphrase)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PhotosPicker("Choose from Photos", selection: $photoItem, matching: .images)
                    Button("Choose from Files") { showCoverImporter = true }
                    if let coverPreview {
                        Image(decorative: coverPreview, scale: 1)
                            .resizable()
                            .scaledToFit()
                            .frame(maxHeight: 180)
                            .frame(maxWidth: .infinity)
                    }
                } header: {
                    Text("1. Picture")
                } footer: {
                    Text("The vault is hidden inside a PNG copy of this picture. Your original photo is not changed.")
                }

                Section {
                    Button(generated ? "Generate Another" : "Generate 6-Word Passphrase", action: generate)
                    if generated {
                        // Not selectable: write it down; it is never put on the clipboard.
                        Text(passphrase)
                            .font(.system(.title3, design: .monospaced))
                        Toggle("I have written this passphrase down", isOn: $wroteItDown)
                        Button("Type My Own Instead") { clearPassphrase() }
                    } else {
                        SecureField("Master passphrase", text: $passphrase)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Confirm passphrase", text: $confirmPassphrase)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !confirmPassphrase.isEmpty && passphrase != confirmPassphrase {
                            Text("Passphrases do not match").foregroundStyle(.red)
                        }
                    }
                } header: {
                    Text("2. Master passphrase")
                } footer: {
                    Text("There is no way to recover a forgotten master passphrase. A generated passphrase uses six random words from the EFF diceware list.")
                }

                Section {
                    Button("Create Vault Photo", action: create)
                        .disabled(busy || cover == nil || !passphraseReady)
                    if busy { ProgressView("Working…") }
                }

                if let e = errorText {
                    Section { Text(e).foregroundStyle(.red) }
                }
            }
            .navigationTitle("New Vault Photo")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        token.cancelled = true
                        clearPassphrase()
                        dismiss()
                    }
                }
            }
            .onChange(of: photoItem) { item in
                guard let item else { return }
                loadCover {
                    guard let data = try await item.loadTransferable(type: Data.self) else {
                        throw ImageConversionError.unreadable
                    }
                    return data
                }
            }
            .fileImporter(isPresented: $showCoverImporter, allowedContentTypes: [.image]) { result in
                switch result {
                case .success(let url): loadCover { try readPickedFile(url) }
                case .failure(let error): errorText = error.localizedDescription
                }
            }
        }
        .interactiveDismissDisabled(busy || !passphrase.isEmpty)
        .privacyCover(onBackground: {
            token.cancelled = true
            clearPassphrase()
            dismiss()
        })
    }

    // MARK: - Actions

    private func generate() {
        do {
            passphrase = try VaultCore.generatePassphrase()
            confirmPassphrase = ""
            generated = true
            wroteItDown = false
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func clearPassphrase() {
        passphrase = ""
        confirmPassphrase = ""
        generated = false
        wroteItDown = false
    }

    private func loadCover(_ fetch: @escaping () async throws -> Data) {
        errorText = nil
        cover = nil
        coverPreview = nil
        busy = true
        let maxSize = Self.coverMaxPixelSize
        Task {
            defer { busy = false }
            do {
                let raw = try await fetch()
                let converted = try await Task.detached(priority: .userInitiated) {
                    try ImageConversion.makePNGCover(from: raw, maxPixelSize: maxSize)
                }.value
                cover = converted
                coverPreview = await Task.detached(priority: .utility) {
                    CGImageSourceCreateWithData(converted.png as CFData, nil)
                        .flatMap { CGImageSourceCreateImageAtIndex($0, 0, nil) }
                }.value
            } catch {
                errorText = error.localizedDescription
            }
        }
    }

    private func create() {
        guard let cover, passphraseReady else { return }
        guard cover.capacityBytes >= Self.minimumCapacityBytes else {
            errorText = "This picture is too small to hold a vault (\(cover.width) × \(cover.height) px). Choose one at least about 512 × 512 px."
            return
        }
        let pass = passphrase
        errorText = nil
        busy = true
        let token = self.token
        Task {
            defer { busy = false }
            do {
                let url = try VaultStorage.newPhotoURL()
                // scrypt + PNG encode: off the main actor.
                let session = try await Task.detached(priority: .userInitiated) {
                    try VaultSession.create(at: url, coverPNG: cover.png, passphrase: pass)
                }.value
                clearPassphrase()
                if token.cancelled {
                    await session.close()
                    return
                }
                app.stage(VaultModel(session: session, fromBackup: false))
                dismiss()
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}
