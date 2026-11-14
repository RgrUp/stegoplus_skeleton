import SwiftUI

@main
struct StegoPlusApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                HideView()
                    .tabItem { Label("Hide", systemImage: "lock") }
                RevealView()
                    .tabItem { Label("Reveal", systemImage: "lock.open") }
            }
        }
    }
}

/// Read a user-picked file URL from `.fileImporter`, handling the
/// security-scoped access that Files locations (including On My iPhone)
/// require.
func readPickedFile(_ url: URL) throws -> Data {
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    // Read eagerly (not memory-mapped): the mapping could become invalid
    // once security-scoped access is stopped.
    return try Data(contentsOf: url)
}
