import SwiftUI
import UniformTypeIdentifiers

/// Wraps the engine's stego PNG bytes for `.fileExporter`.
///
/// The bytes are written verbatim. There is deliberately no UIImage or
/// ImageIO step here: any re-encode could change pixel LSBs and destroy the
/// hidden payload.
struct PNGDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.png] }

    let data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        guard let d = configuration.file.regularFileContents else {
            throw CocoaError(.fileReadCorruptFile)
        }
        data = d
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
