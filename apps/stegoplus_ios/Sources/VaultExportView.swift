import SwiftUI
import UniformTypeIdentifiers

/// A vault photo ready to export: its exact saved bytes and a neutral name.
struct VaultExport: Identifiable {
    let id = UUID()
    /// Written verbatim by `PNGDocument` (no decode or re-encode).
    let document: PNGDocument
    /// Suggested file name without extension, e.g. `IMG_1234`.
    let filename: String
    /// True when exported from an unlocked vault, where the engine checked
    /// the bytes are the version that vault last loaded or saved.
    let checked: Bool
}

/// Explains what an exported vault photo is, then saves its exact encrypted
/// bytes wherever the user picks in Files. Nothing secret is shown here.
@MainActor
struct VaultExportView: View {
    let export: VaultExport

    @Environment(\.dismiss) private var dismiss
    @State private var showExporter = false
    @State private var exportedName: String?
    @State private var errorText: String?

    private var sizeText: String {
        ByteCountFormatter.string(fromByteCount: Int64(export.document.data.count), countStyle: .file)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("\(export.filename).png · \(sizeText)")
                    Button {
                        errorText = nil
                        showExporter = true
                    } label: {
                        Label("Export to Files…", systemImage: "square.and.arrow.up")
                    }
                } footer: {
                    Text(export.checked
                         ? "An exact copy of the encrypted vault photo as last saved."
                         : "An exact copy of the encrypted vault photo as last saved. It is copied without unlocking, so it is not checked here; to export a checked copy, unlock the vault and export from inside it.")
                }

                Section("Before you export") {
                    Label("The export is a separate copy. Changes you make later, here or to the copy, are not added to the other.",
                          systemImage: "doc.on.doc")
                    Label("Move it as a file: Files, AirDrop, a USB drive or a file attachment. Saving it to Photos, or sending it as a picture in Messages, Mail or social apps, may convert or compress it, which destroys the vault.",
                          systemImage: "exclamationmark.triangle")
                    Label("You need the master passphrase to unlock the copy. It cannot be recovered.",
                          systemImage: "key")
                    Label("To open it on another device: StegoPlus → Library → + → Import from Files, then unlock it.",
                          systemImage: "iphone")
                }

                if let name = exportedName {
                    Section {
                        Label("Exported \(name).", systemImage: "checkmark.circle")
                    }
                }
                if let e = errorText {
                    Section { Text(e).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Export Vault PNG")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .fileExporter(
                isPresented: $showExporter,
                document: export.document,
                contentType: .png,
                defaultFilename: export.filename
            ) { result in
                switch result {
                case .success(let url):
                    exportedName = url.lastPathComponent
                case .failure(let error):
                    if (error as? CocoaError)?.code != .userCancelled {
                        errorText = error.localizedDescription
                    }
                }
            }
        }
        // Encrypted data only, but keep the app-switcher snapshot neutral
        // like every other screen.
        .privacyCover()
    }
}
