import Foundation
#if ADR_SPARKLE
import AppKit
import Sparkle
#endif

// The core may request a check or select an enum, never supply a URL, signing key or installer.
enum UpdateChannel: String {
    case stable, preview

    #if arch(arm64)
    static let architecture = "arm64"
    #else
    static let architecture = "x86_64"
    #endif
    private static let releases = "https://github.com/uber/ADR/releases/download"

    var feed: String { "\(Self.releases)/desktop-updates/\(rawValue)-\(Self.architecture).xml" }
    var interval: TimeInterval { self == .preview ? 3600 : 86400 }

    // Both feeds use the same publisher. Bind even signed items to this channel and CPU.
    func accepts(version: String, url: URL?, current: Int) -> Bool {
        guard current > 0, let next = Int(version), next > current, String(next) == version else { return false }
        let tag = "desktop-\(rawValue)-\(next)"
        return url?.absoluteString == "\(Self.releases)/\(tag)/ADR-Community-macos-\(Self.architecture).zip"
    }
}

enum UpdateMode: String { case manual, notify, automatic }

@MainActor final class ADRUpdates: NSObject {
    #if ADR_SPARKLE
    private(set) var readyBuild: String?
    var previewNotice: String? { nil }
    private var controller: SPUStandardUpdaterController?
    private var install: (() -> Void)?
    private var channel = UpdateChannel(rawValue: UserDefaults.standard.string(forKey: "ADRUpdateChannel") ?? "") ?? .stable
    private let build = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0
    #else
    private let preview = GitHubPreview()
    var readyBuild: String? { preview?.readyBuild }
    var previewNotice: String? { preview?.notice }
    #endif

    func start() {
        #if ADR_SPARKLE
        guard build > 0, Bundle.main.object(forInfoDictionaryKey: "SURequireSignedFeed") as? Bool == true,
              Bundle.main.object(forInfoDictionaryKey: "SUVerifyUpdateBeforeExtraction") as? Bool == true,
              Bundle.main.object(forInfoDictionaryKey: "SUPublicEDKey") is String else { return }
        let driver = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: self, userDriverDelegate: nil)
        controller = driver
        #endif
    }

    var status: [String: Any] {
        #if ADR_SPARKLE
        if let updater = controller?.updater {
            let mode: UpdateMode = !updater.automaticallyChecksForUpdates ? .manual :
                updater.automaticallyDownloadsUpdates ? .automatic : .notify
            var result: [String: Any] = ["available": true, "mode": mode.rawValue,
                "channel": channel.rawValue, "can_check": updater.canCheckForUpdates,
                "busy": updater.sessionInProgress, "can_install": updater.allowsAutomaticUpdates]
            if let date = updater.lastUpdateCheckDate { result["last_check"] = ISO8601DateFormatter().string(from: date) }
            if let readyBuild { result["ready"] = readyBuild }
            return result
        }
        return ["available": false]
        #else
        return preview?.status ?? ["available": false]
        #endif
    }

    func configure(_ arguments: [String: Any]) -> Bool {
        #if ADR_SPARKLE
        guard let updater = controller?.updater, !updater.sessionInProgress, install == nil,
              let name = arguments["channel"] as? String, let selected = UpdateChannel(rawValue: name),
              let setting = arguments["mode"] as? String, let mode = UpdateMode(rawValue: setting),
              mode != .automatic || updater.allowsAutomaticUpdates else { return false }
        channel = selected
        UserDefaults.standard.set(selected.rawValue, forKey: "ADRUpdateChannel")
        updater.updateCheckInterval = selected.interval
        updater.automaticallyDownloadsUpdates = mode == .automatic
        updater.automaticallyChecksForUpdates = mode != .manual
        updater.resetUpdateCycleAfterShortDelay()
        return true
        #else
        return preview?.configure(arguments) ?? false
        #endif
    }

    @discardableResult func check() -> Bool {
        #if ADR_SPARKLE
        guard let controller, controller.updater.canCheckForUpdates else { return false }
        controller.checkForUpdates(nil)
        return true
        #else
        return preview?.check() ?? false
        #endif
    }

    // Called only on a fresh, successful status poll. Distribution builds never use
    // the CI provider, including on Sparkle startup or configuration errors.
    func installIfIdle(_ value: [String: Any], nativeBusy: Bool, replace: (URL, URL) -> Void) {
        #if ADR_SPARKLE
        guard let install, let updater = controller?.updater, updater.automaticallyChecksForUpdates,
              updater.automaticallyDownloadsUpdates, !nativeBusy, NSApp.modalWindow == nil else { return }
        let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: UInt32.max)!)
        guard Self.safeToRestart(value, idle: idle) else { return }
        self.install = nil
        readyBuild = nil
        install()
        #else
        preview?.tick(value, nativeBusy: nativeBusy, replace: replace)
        #endif
    }

    func previewFailed() {
        #if !ADR_SPARKLE
        preview?.failed()
        #endif
    }

    func close() {
        #if !ADR_SPARKLE
        preview?.close()
        #endif
    }

    nonisolated static func safeToRestart(_ value: [String: Any], idle: Double) -> Bool {
        guard idle.isFinite, idle >= 300, value["running"] as? Bool == true,
              value["update_idle"] as? Bool == true, value["pending"] as? Int == 0,
              let collector = value["collector"] as? [String: Any],
              let phase = collector["phase"] as? String, let inventory = collector["inventory_phase"] as? String
        else { return false }
        return phase != "collecting" && inventory != "scanning"
    }
}

#if ADR_SPARKLE
extension ADRUpdates: SPUUpdaterDelegate {
    func feedURLString(for updater: SPUUpdater) -> String? { channel.feed }

    func updater(_ updater: SPUUpdater, shouldProceedWithUpdate item: SUAppcastItem,
                 updateCheck: SPUUpdateCheck) throws {
        guard channel.accepts(version: item.versionString, url: item.fileURL, current: build) else {
            throw NSError(domain: "org.adr.Desktop.Update", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "This update does not match your ADR channel, build or Mac."])
        }
    }

    func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem,
                 immediateInstallationBlock handler: @escaping () -> Void) -> Bool {
        guard updater.automaticallyChecksForUpdates && updater.automaticallyDownloadsUpdates else { return false }
        readyBuild = item.versionString
        install = handler
        return true
    }

    func updater(_ updater: SPUUpdater, didAbortWithError error: Error) {
        install = nil
        readyBuild = nil
    }
}
#endif
