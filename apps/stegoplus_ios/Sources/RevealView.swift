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
    /// The photo held a password vault; its contents are never shown here.
    @State private var isVault = false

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

                if isVault {
                    Section("Password vault") {
                        Label("This photo is a StegoPlus password vault, so its contents are not shown here. To open it, go to Library, tap + → Import from Files, choose this PNG, then unlock it.",
                              systemImage: "lock.shield")
                    }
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
                isVault = false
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
        isVault = false
        let pass = passphrase
        busy = true
        Task {
            defer { busy = false }
            do {
                var plain = try await Task.detached(priority: .userInitiated) {
                    try StegoCore.extractAndDecrypt(stegoPNG: data, passphrase: pass)
                }.value
                passphrase = ""
                if Self.isCredentialVault(plain) {
                    // Serialized credentials: never display them. Best-effort
                    // wipe of this copy (the engine's buffer is already zeroed).
                    plain.resetBytes(in: 0..<plain.count)
                    isVault = true
                    return
                }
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

    /// True for a decrypted credential vault: the `VLT1` magic followed by
    /// the high byte (0) of its big-endian format version. Hidden text
    /// messages never contain a NUL byte, so they are not affected.
    nonisolated static func isCredentialVault(_ plain: Data) -> Bool {
        plain.starts(with: [0x56, 0x4C, 0x54, 0x31, 0x00]) // "VLT1", 0x00
    }
}
