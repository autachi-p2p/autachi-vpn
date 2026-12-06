import Shared
import SwiftUI
import UIKit

@main
struct VpnApp: App {
    var body: some Scene {
        WindowGroup {
            ComposeView()
                .ignoresSafeArea(.all)
        }
    }
}

/// Hosts the shared Compose Multiplatform UI (the same `MainUi` the Android
/// app uses) in a `UIViewController`.
private struct ComposeView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
