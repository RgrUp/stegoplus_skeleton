import SwiftUI
import PhotosUI
import UniformTypeIdentifiers

@MainActor
struct HideView: View {
    @State private var photoItem: PhotosPickerItem?
    @State private var showCoverImporter = false
    @State private var cover: ImageConversion.Cover?

    @State private var message = ""
    @State private var passphrase = ""
    @State private var confirmPassphrase = ""

    @State private var busy = false
    @State private var errorText: String?
    @State private var statusText: String?

    @State private var output: PNGDocument?
    @State private var showExporter = false

    private var messageBytes: Int { message.utf8.count }

    private var canRun: Bool {
        !busy && cover != nil && !message.isEmpty
            && !passphrase.isEmpty && passphrase == confirmPassphrase
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("1. Cover image") {
                    PhotosPicker("Choose from Photos", selection: $photoItem, matching: .images)
                    Button("Choose from Files") { showCoverImporter = true }
                    if let c = cover {
                        Text("\(c.width) × \(c.height) px · holds up to \(c.capacityBytes) bytes")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    TextEditor(text: $message)
                        .frame(minHeight: 120)
                        .autocorrectionDisabled()
                } header: {
                    Text("2. Message")
                } footer: {
                    Text("\(messageBytes) bytes")
                }

                Section("3. Passphrase") {
                    SecureField("Passphrase", text: $passphrase)
                    SecureField("Confirm passphrase", text: $confirmPassphrase)
                    if !confirmPassphrase.isEmpty && passphrase != confirmPassphrase {
                        Text("Passphrases do not match").foregroundStyle(.red)
                    }
                }

                Section {
                    Button("Encrypt and Save PNG") { encrypt() }
                        .disabled(!canRun)
                    if busy { ProgressView("Encrypting…") }
                    if output != nil && !busy {
                        Button("Save Again…") { showExporter = true }
                    }
                }

                if let e = errorText {
                    Section { Text(e).foregroundStyle(.red) }
                }
                if let s = statusText {
                    Section { Text(s) }
                }
            }
            .navigationTitle("Hide")
            // Clear the passphrases when leaving the app (the message is kept).
            .privacyCover(onBackground: {
                passphrase = ""
                confirmPassphrase = ""
            })
            .onChange(of: photoItem) { item in
                guard let item else { return }
                loadFromPhotos(item)
            }
            .fileImporter(isPresented: $showCoverImporter, allowedContentTypes: [.image]) { result in
                switch result {
                case .success(let url):
                    loadCover { try readPickedFile(url) }
                case .failure(let error):
                    errorText = error.localizedDescription
                }
            }
            .fileExporter(
                isPresented: $showExporter,
                document: output,
                contentType: .png,
                defaultFilename: "stegoplus-\(Int(Date().timeIntervalSince1970))"
            ) { result in
                switch result {
                case .success(let url): statusText = "Saved \(url.lastPathComponent)"
                case .failure(let error): errorText = error.localizedDescription
                }
            }
        }
    }

    // MARK: - Actions

    private func loadFromPhotos(_ item: PhotosPickerItem) {
        loadCover {
            // The original asset bytes (HEIC/JPEG/PNG...), not a rendered copy.
            guard let data = try await item.loadTransferable(type: Data.self) else {
                throw ImageConversionError.unreadable
            }
            return data
        }
    }

    /// Fetch raw image bytes, then convert to a PNG cover off the main thread.
    private func loadCover(_ fetch: @escaping () async throws -> Data) {
        errorText = nil
        statusText = nil
        output = nil
        cover = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                let raw = try await fetch()
                cover = try await Task.detached(priority: .userInitiated) {
                    try ImageConversion.makePNGCover(from: raw)
                }.value
            } catch {
                errorText = error.localizedDescription
            }
        }
    }

    private func encrypt() {
        guard let cover else { return }
        errorText = nil
        statusText = nil

        let payload = Data(message.utf8)
        if payload.count > cover.capacityBytes {
            errorText = "Message is \(payload.count) bytes; this image holds at most \(cover.capacityBytes). Use a larger image or a shorter message."
            return
        }

        let pass = passphrase
        busy = true
        Task {
            defer { busy = false }
            do {
                // scrypt + PNG decode/encode: keep off the main actor.
                let stego = try await Task.detached(priority: .userInitiated) {
                    try StegoCore.encryptAndEmbed(coverPNG: cover.png, message: payload, passphrase: pass)
                }.value
                output = PNGDocument(data: stego)
                message = ""
                passphrase = ""
                confirmPassphrase = ""
                showExporter = true
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}
