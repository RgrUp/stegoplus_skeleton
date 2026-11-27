import SwiftUI
import UIKit

/// Covers a screen with an opaque placeholder whenever the app is not
/// active, so the app-switcher snapshot iOS takes on the way to the
/// background never shows credentials or passphrases. Optionally runs
/// `onBackground` (to clear sensitive fields) when the app is backgrounded.
///
/// Apply it to every root that can show secrets, including each sheet and
/// full-screen cover: an overlay does not extend over presented views.
struct PrivacyCover: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    var onBackground: (() -> Void)?

    func body(content: Content) -> some View {
        content
            .overlay {
                if scenePhase != .active {
                    ZStack {
                        Color(uiColor: .systemBackground)
                        Image(systemName: "photo.on.rectangle.angled")
                            .font(.system(size: 56))
                            .foregroundStyle(.secondary)
                    }
                    .ignoresSafeArea()
                }
            }
            .onChange(of: scenePhase) { phase in
                if phase == .background { onBackground?() }
            }
    }
}

extension View {
    func privacyCover(onBackground: (() -> Void)? = nil) -> some View {
        modifier(PrivacyCover(onBackground: onBackground))
    }
}

/// Copies a secret to the general pasteboard for this device only (no
/// Universal Clipboard) with a system expiration. iOS removes the item when
/// it expires, but cannot guarantee another app or keyboard did not read it
/// first, and offers no secure erase.
enum SecretClipboard {
    static let lifetime: TimeInterval = 60

    @MainActor
    static func copy(_ value: String) {
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(lifetime)])
    }
}
