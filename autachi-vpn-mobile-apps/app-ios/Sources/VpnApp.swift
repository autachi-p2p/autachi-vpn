import Shared
import SwiftUI
import UIKit

@main
struct VpnApp: App {
    var body: some Scene {
        WindowGroup {
            ComposeView()
                .ignoresSafeArea(.all)
                .onOpenURL(perform: openProfile)
        }
    }
}

/// A `.autachi-vpn` network profile opened from Mail, Files, WhatsApp, Signal, ... iOS
/// copies it into the app's Inbox; the shared UI asks before importing it.
private func openProfile(_ url: URL) {
    guard url.isFileURL else { return }
    let access = url.startAccessingSecurityScopedResource()
    defer {
        if access { url.stopAccessingSecurityScopedResource() }
        try? FileManager.default.removeItem(at: url)
    }
    // A full network profile with many members and relays stays well below 1 MiB.
    // Anything else ends up as empty text, which the UI reports as no network profile.
    let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
    let data = size <= 1024 * 1024 ? try? Data(contentsOf: url) : nil
    IncomingProfiles.shared.open(text: data.flatMap { String(data: $0, encoding: .utf8) } ?? "")
}

/// Hosts the shared Compose Multiplatform UI (the same `MainUi` the Android
/// app uses) in a `UIViewController`.
private struct ComposeView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewControllerKt.MainViewController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
