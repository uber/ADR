#if !ADR_SPARKLE
import AppKit
import CoreServices
import CryptoKit
import Darwin

// Unauthenticated, read-only client. Never reuse the core's owner-authenticated session.
private final class PreviewTransport: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        let url = request.url
        let allowed = task.originalRequest?.url?.absoluteString == PreviewBuild.url && url?.scheme == "https"
            && url?.host == "release-assets.githubusercontent.com" && url?.port == nil && url?.user == nil
        completionHandler(allowed ? request : nil)
    }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 120
        config.httpAdditionalHeaders = ["User-Agent": "ADR-Desktop-Preview"]
        return URLSession(configuration: config, delegate: PreviewTransport(), delegateQueue: nil)
    }

    static func discover(current: Int) async throws -> PreviewBuild? {
        let client = session()
        defer { client.invalidateAndCancel() }
        func get(_ path: String) async throws -> PreviewBuild.JSON {
            let (data, response) = try await client.data(from: URL(string: PreviewBuild.repository + path)!)
            if (response as? HTTPURLResponse)?.statusCode == 404 { throw PreviewBuild.Issue.unavailable }
            guard (response as? HTTPURLResponse)?.statusCode == 200, data.count < 4_194_304,
                  let value = try JSONSerialization.jsonObject(with: data) as? PreviewBuild.JSON else {
                throw PreviewBuild.Issue.download
            }
            return value
        }
        let runs = try await get("/actions/workflows/\(PreviewBuild.workflowID)/runs?branch=desktop-dev&event=push&status=success&per_page=1")
        guard let build = try PreviewBuild.latest(runs, after: current) else { return nil }
        let release = try await get("/releases/tags/\(PreviewBuild.tag)")
        let artifacts = try await get("/actions/runs/\(build.run)/artifacts?per_page=100")
        return try PreviewBuild(build: build, artifacts: artifacts, release: release)
    }

    struct Staged {
        let app: URL
        let seal: SHA256.Digest
    }

    static func stage(_ build: PreviewBuild, beside app: URL) async throws -> Staged {
        let client = session()
        defer { client.invalidateAndCancel() }
        let (archive, response) = try await client.download(from: URL(string: PreviewBuild.url)!)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              try archive.resourceValues(forKeys: [.fileSizeKey]).fileSize == build.size else {
            throw PreviewBuild.Issue.download
        }
        let hash = SHA256.hash(data: try Data(contentsOf: archive, options: .mappedIfSafe))
        guard hash.map({ String(format: "%02x", $0) }).joined() == build.digest else {
            throw PreviewBuild.Issue.mismatch
        }
        let fm = FileManager.default
        let root = app.deletingLastPathComponent().appendingPathComponent(".adr-preview-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let candidate = root.appendingPathComponent("ADR.app")
        do {
            try run("/usr/bin/ditto", ["-x", "-k", archive.path, root.path])
            let seal = try validate(candidate, build: build)
            // Keep the system's standard first-open checks for an internet download.
            try (candidate as NSURL).setResourceValue([
                kLSQuarantineTypeKey as String: kLSQuarantineTypeWebDownload as String,
                kLSQuarantineDataURLKey as String: URL(string: PreviewBuild.url)! as NSURL,
            ], forKey: .quarantinePropertiesKey)
            return Staged(app: candidate, seal: seal)
        } catch {
            try? fm.removeItem(at: root)
            throw error
        }
    }

    static func validate(_ app: URL, build: PreviewBuild) throws -> SHA256.Digest {
        guard app.resolvingSymlinksInPath().path == app.path,
              let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")) as? PreviewBuild.JSON,
              build.matches(info), let minimum = info["LSMinimumSystemVersion"] as? String,
              let major = Int(minimum.split(separator: ".").first.map(String.init) ?? ""),
              ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= major else {
            throw PreviewBuild.Issue.mismatch
        }
        for file in ["MacOS/ADR", "Resources/core/ADRCore"] {
            let path = app.appendingPathComponent("Contents/" + file)
            guard FileManager.default.isExecutableFile(atPath: path.path) else { throw PreviewBuild.Issue.mismatch }
            let handle = try FileHandle(forReadingFrom: path)
            defer { try? handle.close() }
            // CI produces thin, 64-bit Mach-O executables, not universal binaries.
            let cpu: UInt8 = UpdateChannel.architecture == "arm64" ? 12 : 7
            guard try handle.read(upToCount: 8) == Data([0xcf, 0xfa, 0xed, 0xfe, cpu, 0, 0, 1]) else {
                throw PreviewBuild.Issue.mismatch
            }
        }
        try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
        // Pin the original executable (including its embedded resource seal).
        // A different, freshly ad-hoc-signed app is not the one we downloaded.
        return SHA256.hash(data: try Data(contentsOf: app.appendingPathComponent("Contents/MacOS/ADR")))
    }

    private static func run(_ tool: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw PreviewBuild.Issue.install }
    }
}

// This provider can schedule discovery, never an installation. Keep its
// preferences separate from Sparkle, even when Sparkle uses a preview feed.
enum PreviewMode: String {
    case manual, notify

    static let key = "ADRPreviewMode"

    static func load(_ defaults: UserDefaults) -> Self {
        let saved = defaults.string(forKey: key)
        if saved == "automatic" {
            defaults.set(Self.notify.rawValue, forKey: key)
            return .notify
        }
        return Self(rawValue: saved ?? "") ?? .manual
    }
}

@MainActor final class GitHubPreview {
    private let app = Bundle.main.bundleURL
    private let current: Int
    private var mode: PreviewMode
    private var lastCheck: Date?
    private var busy = false
    private var message = "Not checked yet"
    private var candidate: PreviewTransport.Staged?
    private var available: PreviewBuild?
    private var installing = false
    private let moveHint = "Move ADR.app to a writable folder in your home directory"
    private var canInstall: Bool {
        let directory = app.deletingLastPathComponent()
        return getuid() != 0 && app.lastPathComponent == "ADR.app" && app.resolvingSymlinksInPath().path == app.path
            && directory.path.hasPrefix(FileManager.default.homeDirectoryForCurrentUser.path + "/")
            && FileManager.default.isWritableFile(atPath: directory.path)
    }

    init?() {
        guard Bundle.main.bundleIdentifier == "org.adr.Desktop",
              Bundle.main.object(forInfoDictionaryKey: "ADRPreviewUpdates") as? Bool == true,
              Bundle.main.object(forInfoDictionaryKey: "ADRBuildChannel") as? String == "development",
              let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
              let build = Int(version), build > 0 else { return nil }
        current = build
        mode = PreviewMode.load(.standard)
    }

    var readyBuild: String? { candidate == nil ? nil : available.map { String($0.number) } }
    var status: [String: Any] {
        var value: [String: Any] = ["available": true, "provider": "github", "channel": "preview",
            "mode": mode.rawValue, "can_install": canInstall, "can_check": !busy && candidate == nil,
            "busy": busy, "message": message, "has_update": available != nil]
        if let lastCheck { value["last_check"] = ISO8601DateFormatter().string(from: lastCheck) }
        if let readyBuild { value["ready"] = readyBuild }
        if let available, !busy {
            if canInstall { value["install_build"] = String(available.number) }
            else { value["message"] = moveHint }
        }
        return value
    }

    func configure(_ arguments: [String: Any]) -> Bool {
        guard !busy, arguments["channel"] as? String == "preview", let raw = arguments["mode"] as? String,
              let selection = PreviewMode(rawValue: raw) else { return false }
        if let candidate { try? FileManager.default.removeItem(at: candidate.app.deletingLastPathComponent()) }
        candidate = nil; available = nil; lastCheck = nil; message = "Not checked yet"
        mode = selection
        UserDefaults.standard.set(mode.rawValue, forKey: PreviewMode.key)
        return true
    }

    func check() -> Bool {
        guard !busy, candidate == nil else { return false }
        busy = true; available = nil; message = "Checking GitHub…"
        Task {
            defer { busy = false; lastCheck = Date() }
            do {
                guard let build = try await PreviewTransport.discover(current: current) else {
                    message = "Up to date"; return
                }
                available = build
                message = canInstall ? "Preview build \(build.number) available" : moveHint
            } catch PreviewBuild.Issue.unavailable { message = "No public Desktop Preview yet" }
            catch PreviewBuild.Issue.mismatch { message = "Preview verification failed. Nothing installed." }
            catch { message = "Could not fetch the preview. Try again later." }
        }
        return true
    }

    private func stage(_ build: PreviewBuild) async {
        do {
            candidate = try await PreviewTransport.stage(build, beside: app)
            message = "Build \(build.number) ready"
        } catch {
            // The rolling asset may have changed since discovery. Require a fresh check.
            available = nil
            message = "Could not download or verify the preview. Nothing installed. Check again."
        }
    }

    func download(_ expected: String, completion: @escaping (Bool) -> Void) -> Bool {
        guard !busy, candidate == nil, canInstall, let available, String(available.number) == expected else {
            return false
        }
        busy = true
        message = "Downloading and verifying build \(expected)…"
        Task {
            await stage(available)
            busy = false
            completion(candidate != nil)
        }
        return true
    }

    func checkIfDue() {
        if mode == .notify && Date().timeIntervalSince(lastCheck ?? .distantPast) >= 3600 {
            _ = check()
        }
    }

    func install(replace: (URL, URL) -> Void) {
        guard !busy, let candidate, let available else { return }
        // Verify again at handoff: the Mac may have been busy for hours.
        guard canInstall, let disk = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              disk["CFBundleVersion"] as? String == String(current),
              disk["CFBundleIdentifier"] as? String == "org.adr.Desktop",
              (try? PreviewTransport.validate(candidate.app, build: available)) == candidate.seal else {
            failed(); return
        }
        busy = true; installing = true
        replace(app, candidate.app)
    }

    func failed() {
        busy = false; installing = false; candidate = nil; available = nil
        message = "Could not install the preview. Check your installation and macOS permissions."
    }

    func close() {
        if !installing, let candidate { try? FileManager.default.removeItem(at: candidate.app.deletingLastPathComponent()) }
    }
}
#endif
