import AppKit
#if ADR_SPARKLE
import Sparkle
#endif

// The core may select a known build, never supply a URL, signing key or installer.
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

#if ADR_SPARKLE
enum UpdateMode: String { case manual, notify, automatic }
#endif

// Only a fresh poll after staging may consume a click. Leave time for the native
// bridge to reply, and don't carry an idle override across sleep or a service outage.
struct RestartRequest {
    let build: String
    let clicked: Date
    var queued: Date?

    enum Decision { case wait, cancel, proceed }

    func decision(_ ready: String?, pollStarted: Date, now: Date) -> Decision {
        guard now >= pollStarted, (0.0...150.0).contains(now.timeIntervalSince(clicked)) else { return .cancel }
        guard let queued else { return .wait } // Still downloading.
        guard ready == build, (0.0...12.0).contains(now.timeIntervalSince(queued)) else { return .cancel }
        return pollStarted.timeIntervalSince(queued) < 0.5 ? .wait : .proceed
    }
}

@MainActor final class ADRUpdates: NSObject {
    private var request: RestartRequest?
    private var issue: String?
    #if ADR_SPARKLE
    private(set) var readyBuild: String?
    private var controller: SPUStandardUpdaterController?
    private var install: (() -> Void)?
    private var channel = UpdateChannel(rawValue: UserDefaults.standard.string(forKey: "ADRUpdateChannel") ?? "") ?? .stable
    private let build = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0
    #else
    private let preview = GitHubPreview()
    private var readyBuild: String? { preview?.readyBuild }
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
        var result = providerStatus
        if request != nil {
            result.removeValue(forKey: "install_build")
            result["can_check"] = false
            result["busy"] = true
            if request?.queued != nil { result["message"] = "Preparing to restart ADR…" }
        }
        if let issue { result["issue"] = issue }
        return result
    }

    private var providerStatus: [String: Any] {
        #if ADR_SPARKLE
        if let updater = controller?.updater {
            let mode: UpdateMode = !updater.automaticallyChecksForUpdates ? .manual :
                updater.automaticallyDownloadsUpdates ? .automatic : .notify
            var result: [String: Any] = ["available": true, "mode": mode.rawValue,
                "channel": channel.rawValue, "can_check": updater.canCheckForUpdates,
                "busy": updater.sessionInProgress, "can_install": updater.allowsAutomaticUpdates]
            if let date = updater.lastUpdateCheckDate { result["last_check"] = ISO8601DateFormatter().string(from: date) }
            if let readyBuild, install != nil {
                result["ready"] = readyBuild
                result["install_build"] = readyBuild
                result["can_check"] = false
            }
            return result
        }
        return ["available": false]
        #else
        return preview?.status ?? ["available": false]
        #endif
    }

    func configure(_ arguments: [String: Any]) -> Bool {
        guard request == nil else { return false }
        issue = nil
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
        guard request == nil else { return false }
        issue = nil
        #if ADR_SPARKLE
        guard install == nil, let controller, controller.updater.canCheckForUpdates else { return false }
        controller.checkForUpdates(nil)
        return true
        #else
        return preview?.check() ?? false
        #endif
    }

    func requestInstall(_ build: String) -> Bool {
        guard request == nil, providerStatus["install_build"] as? String == build else { return false }
        issue = nil
        let now = Date()
        request = RestartRequest(build: build, clicked: now, queued: readyBuild == nil ? nil : now)
        #if !ADR_SPARKLE
        if readyBuild == nil {
            let accepted = preview?.download(build) { [weak self] staged in
                if staged { self?.request?.queued = Date() }
                else { self?.request = nil }
            }
            guard accepted == true else { request = nil; return false }
        }
        #endif
        return true
    }

    func cancelRestart() {
        if request != nil {
            request = nil
            issue = "Couldn’t confirm ADR is ready. Try again."
        }
    }

    func poll(_ value: [String: Any], started: Date, nativeBusy: Bool, popoverOpen: Bool,
              replace: (URL, URL) -> Void) {
        #if !ADR_SPARKLE
        preview?.checkIfDue()
        #endif
        let busy = nativeBusy || NSApp.modalWindow != nil
        if let request {
            switch request.decision(readyBuild, pollStarted: started, now: Date()) {
            case .wait: return
            case .cancel: cancelRestart(); return
            case .proceed: self.request = nil
            }
            issue = busy ? "Finish the open ADR task, then try again." : Self.restartBlocker(value)
            guard issue == nil else { return }
        } else {
            #if ADR_SPARKLE
            guard readyBuild != nil, !busy, !popoverOpen else { return }
            guard let updater = controller?.updater, updater.automaticallyChecksForUpdates,
                  updater.automaticallyDownloadsUpdates else { return }
            let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: UInt32.max)!)
            guard Self.safeToRestart(value, idle: idle) else { return }
            #else
            // A blocked or expired click never falls back to installing on idle.
            return
            #endif
        }
        #if ADR_SPARKLE
        guard let install else { return }
        self.install = nil
        readyBuild = nil
        install()
        #else
        preview?.install(replace: replace)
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
        idle.isFinite && idle >= 300 && value["update_idle"] as? Bool == true && restartBlocker(value) == nil
    }

    nonisolated static func restartBlocker(_ value: [String: Any]) -> String? {
        guard value["running"] as? Bool == true, let pending = value["pending"] as? Int,
              let safe = value["update_safe"] as? Bool,
              let collector = value["collector"] as? [String: Any],
              let phase = collector["phase"] as? String, let inventory = collector["inventory_phase"] as? String
        else { return "Couldn’t confirm ADR is ready. Try again." }
        guard pending == 0 else { return "Resolve pending approvals, then try again." }
        guard safe else { return "Finish active ADR tasks or approvals, then try again." }
        guard ["idle", "ready", "partial", "error", "paused"].contains(phase),
              ["idle", "ready", "error"].contains(inventory) else { return "Wait for scans to finish, then try again." }
        return nil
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
        request = nil
        issue = nil
        install = nil
        readyBuild = nil
    }
}
#endif
