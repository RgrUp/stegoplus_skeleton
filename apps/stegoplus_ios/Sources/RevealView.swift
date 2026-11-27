import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct RevealView: View {
    @State private var showImporter = false
    @State private var stegoData: Data?
    @State private var fileName: String?

    @State private var passphrase = ""
    @State private var busy = false
    @State private var errorText: String?
    @State private var revealed: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button("Choose PNG from Files") { showImporter = true }
                    if let name = fileName, let d = stegoData {
                        Text("\(name) · \(d.count) bytes")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("1. Encrypted PNG")
                } footer: {
                    Text("Use the original PNG file. Images sent through Messages, Mail, or social apps are usually recompressed, which destroys hidden data.")
                }

                Section("2. Passphrase") {
                    SecureField("Passphrase", text: $passphrase)
                }

                Section {
                    Button("Reveal") { reveal() }
                        .disabled(busy || stegoData == nil || passphrase.isEmpty)
                    if busy { ProgressView("Decrypting…") }
                }

                if let e = errorText {
                    Section { Text(e).foregroundStyle(.red) }
                }

                if let text = revealed {
                    Section("Hidden message") {
                        Text(text).textSelection(.enabled)
                        Button("Clear", role: .destructive) { revealed = nil }
                    }
                }
            }
            .navigationTitle("Reveal")
            // Clear the passphrase and the revealed message when leaving the app.
            .privacyCover(onBackground: {
                passphrase = ""
                revealed = nil
            })
            // Only PNG, and only through Files: the bytes arrive exactly as
            // stored, with no Photos or UIImage conversion in between.
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.png]) { result in
                errorText = nil
                revealed = nil
                switch result {
                case .success(let url):
                    do {
                        stegoData = try readPickedFile(url)
                        fileName = url.lastPathComponent
                    } catch {
                        stegoData = nil
                        fileName = nil
                        errorText = error.localizedDescription
                    }
                case .failure(let error):
                    errorText = error.localizedDescription
                }
            }
        }
    }

    private func reveal() {
        guard let data = stegoData else { return }
        errorText = nil
        revealed = nil
        let pass = passphrase
        busy = true
        Task {
            defer { busy = false }
            do {
                let plain = try await Task.detached(priority: .userInitiated) {
                    try StegoCore.extractAndDecrypt(stegoPNG: data, passphrase: pass)
                }.value
                passphrase = ""
                if let text = String(data: plain, encoding: .utf8) {
                    revealed = text
                } else {
                    revealed = "(Recovered \(plain.count) bytes that are not UTF-8 text.)"
                }
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}
