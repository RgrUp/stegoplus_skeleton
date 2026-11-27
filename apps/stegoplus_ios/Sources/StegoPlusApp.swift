import SwiftUI

@main
@MainActor
struct StegoPlusApp: App {
    @StateObject private var app = AppState()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            TabView {
                LibraryView()
                    .tabItem { Label("Library", systemImage: "photo.on.rectangle") }
                HideView()
                    .tabItem { Label("Hide", systemImage: "lock") }
                RevealView()
                    .tabItem { Label("Reveal", systemImage: "lock.open") }
            }
            .environmentObject(app)
            // However the vault screen goes away, the session is locked.
            .fullScreenCover(item: $app.openVault, onDismiss: { app.lockAll() }) { vault in
                VaultView(model: vault)
                    .environmentObject(app)
            }
            .privacyCover()
        }
        .onChange(of: scenePhase) { phase in
            // Leaving the app locks the vault: the Rust session (passphrase,
            // passwords, notes) is wiped and every vault screen is closed.
            if phase == .background { app.lockAll() }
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
