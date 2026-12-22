import Foundation

enum NativeSelfTests {
    static func require(_ condition: Bool) throws {
        if !condition { throw ADRNativeError.rejected("self_test_assertion_failed") }
    }
    static func rejects(_ action: () throws -> Void) throws {
        var failed = false
        do { try action() } catch { failed = true }
        try require(failed)
    }
    static func run() throws {
        try menuStatus()
        try updatePolicy()
        try previewPolicy()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let epoch = now.timeIntervalSince1970
        try require(ToolApprovalClock.deadline(expiresAt: epoch - 1, now: now) == nil)
        try require(ToolApprovalClock.deadline(expiresAt: epoch, now: now) == nil)
        try require(ToolApprovalClock.deadline(expiresAt: Double.nan, now: now) == nil)
        try require(ToolApprovalClock.deadline(expiresAt: Double.infinity, now: now) == nil)
        try require(ToolApprovalClock.deadline(expiresAt: "invalid", now: now) == nil)
        try require(ToolApprovalClock.deadline(expiresAt: epoch + 5, now: now) == now.addingTimeInterval(5))
        try require(ToolApprovalClock.deadline(expiresAt: epoch + 500, now: now) == now.addingTimeInterval(100))
        try require(ToolApprovalClock.deadline(expiresAt: nil, now: now) == now.addingTimeInterval(100))
        _ = try ServiceBoundary.origin("https://api.github.com")
        for origin in [
            "http://api.github.com", "https://127.0.0.1", "https://localhost",
            "https://api.github.com@evil.example", "https://api.github.com/path",
            "https://api.github.com:8443", "https://api.github.com#fragment",
        ] {
            try rejects { _ = try ServiceBoundary.origin(origin) }
        }
        try require(try ServiceBoundary.target("/repos/a/b?per_page=10", allowed: ["/repos"]) == "/repos/a/b?per_page=10")
        for path in [
            "//evil.example/path", "/repositories", "/repos/../secrets",
            "/repos/%2e%2e/secrets", "/repos%2fsecret", "/repos\\secret",
            "/repos/a\r\nInjected: header", "https://evil.example",
        ] {
            try rejects { _ = try ServiceBoundary.target(path, allowed: ["/repos"]) }
        }
        for address in [
            "127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.1.1",
            "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "::ffff:127.0.0.1",
            "fe80::1", "fc00::1", "2001:db8::1",
        ] { try require(!ServiceBoundary.isPublicAddress(address)) }
        try require(ServiceBoundary.isPublicAddress("140.82.112.6"))
        try require(ServiceBoundary.isPublicAddress("2606:50c0:8000::154"))
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}".utf8)
        let packet = try HTTPDecoder.packet(response, eof: false)
        try require(packet?.body == Data("{}".utf8))
        let chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".utf8)
        try require(try HTTPDecoder.packet(chunked, eof: false)?.body == Data("{}".utf8))
        for raw in [
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\ncompressed",
        ] {
            try rejects { _ = try HTTPDecoder.packet(Data(raw.utf8), eof: true) }
        }
        let profile = CredentialProfile(
            id: "01234567890123456789012345678901", name: "Synthetic", origin: "https://api.github.com",
            auth_type: "bearer", header_name: "Authorization", username: "",
            allowed_paths: ["/user"], secret: "synthetic-secret-not-used-on-network"
        )
        try profile.validate()
        let safe = HTTPPacket(status: 200, headers: [:], body: Data("{\"login\":\"synthetic\"}".utf8))
        _ = try profile.safeResult(safe)
        for body in [
            "{\"echo\":\"\(profile.secret)\"}",
            "{\"echo\":\"Bearer \(profile.secret)\"}",
            "{\"echo\":\"\(Data(profile.secret.utf8).base64EncodedString())\"}",
            "{\"echo\":\"\\u0073ynthetic-secret-not-used-on-network\"}",
        ] {
            try rejects {
                _ = try profile.safeResult(HTTPPacket(status: 200, headers: [:], body: Data(body.utf8)))
            }
        }
        try rejects {
            _ = try profile.safeResult(HTTPPacket(
                status: 200, headers: ["content-type": "text/plain; echo=\(profile.secret)"],
                body: Data("ordinary body".utf8)
            ))
        }
        try LocalVaultSelfTests.run()
    }

    private static func updatePolicy() throws {
        #if !ADR_SPARKLE
        let suite = "org.adr.Desktop.preview-test." + UUID().uuidString
        guard let defaults = UserDefaults(suiteName: suite) else {
            throw ADRNativeError.rejected("missing_preview_test_defaults")
        }
        defer { defaults.removePersistentDomain(forName: suite) }
        try require(PreviewMode.load(defaults) == .manual)
        try require(PreviewMode(rawValue: "automatic") == nil)
        defaults.set("automatic", forKey: PreviewMode.key)
        try require(PreviewMode.load(defaults) == .notify)
        try require(defaults.string(forKey: PreviewMode.key) == "notify")
        try require(PreviewMode.load(defaults) == .notify)
        defaults.set("manual", forKey: PreviewMode.key)
        try require(PreviewMode.load(defaults) == .manual)
        defaults.set("unsupported", forKey: PreviewMode.key)
        try require(PreviewMode.load(defaults) == .manual)
        #endif
        #if ADR_SPARKLE
        // The Sparkle delegate methods are optional ObjC selectors. A typo could
        // otherwise silently disable channel validation or the idle-install gate.
        for name in ["feedURLStringForUpdater:", "updater:shouldProceedWithUpdate:updateCheck:error:",
                     "updater:willInstallUpdateOnQuit:immediateInstallationBlock:"] {
            try require(ADRUpdates.instancesRespond(to: NSSelectorFromString(name)))
        }
        #endif
        let base = "https://github.com/uber/ADR/releases/download"
        let arch = UpdateChannel.architecture
        let url = URL(string: "\(base)/desktop-preview-21/ADR-Community-macos-\(arch).zip")
        let channel = UpdateChannel.preview
        try require(channel.feed == "\(base)/desktop-updates/preview-\(arch).xml")
        try require(channel.accepts(version: "21", url: url, current: 20))
        try require(!UpdateChannel.stable.accepts(version: "21", url: url, current: 20))
        try require(!channel.accepts(version: "21", url: url, current: 21))
        try require(!channel.accepts(version: "21", url: url, current: 22))
        try require(!channel.accepts(version: "22", url: url, current: 20))
        try require(!channel.accepts(version: "21", url: URL(string: "https://example.org/app.zip"), current: 20))
        let idle: [String: Any] = ["running": true, "pending": 0, "update_idle": true, "update_safe": true,
                                   "collector": ["phase": "idle", "inventory_phase": "idle"]]
        try require(ADRUpdates.safeToRestart(idle, idle: 300))
        try require(!ADRUpdates.safeToRestart(idle, idle: 299))
        try require(!ADRUpdates.safeToRestart(idle, idle: .infinity))
        try require(!ADRUpdates.safeToRestart([:], idle: 600))
        var recent = idle
        recent["update_idle"] = false
        try require(!ADRUpdates.safeToRestart(recent, idle: 600))
        try require(ADRUpdates.restartBlocker(recent) == nil)
        recent.removeValue(forKey: "update_safe")
        try require(ADRUpdates.restartBlocker(recent) != nil)
        for (field, value) in [("pending", 1 as Any), ("update_safe", false), ("running", false),
                               ("collector", ["phase": "collecting", "inventory_phase": "idle"]),
                               ("collector", ["phase": "idle", "inventory_phase": "scanning"]),
                               ("collector", ["phase": "unknown", "inventory_phase": "idle"])] as [(String, Any)] {
            var busy = idle
            busy[field] = value
            try require(!ADRUpdates.safeToRestart(busy, idle: 600))
            try require(ADRUpdates.restartBlocker(busy) != nil)
        }
        let click = Date()
        var request = RestartRequest(build: "23", clicked: click, queued: nil)
        let poll = click.addingTimeInterval(3)
        try require(request.decision(nil, pollStarted: poll, now: poll) == .wait)
        try require(request.decision(nil, pollStarted: poll, now: click.addingTimeInterval(151)) == .cancel)
        request.queued = click.addingTimeInterval(1)
        try require(request.decision("23", pollStarted: poll, now: poll) == .proceed)
        try require(request.decision("24", pollStarted: poll, now: poll) == .cancel)
        try require(request.decision(nil, pollStarted: poll, now: poll) == .cancel)
        try require(request.decision("23", pollStarted: click, now: poll) == .wait)
        try require(request.decision("23", pollStarted: poll, now: click.addingTimeInterval(14)) == .cancel)
        let staged = MenuUpdate(["ready": "23", "install_build": "23", "busy": true])
        try require(staged.ready && staged.build == "23" && !staged.canCheck)
        try require(MenuUpdate(["busy": true, "ready": "23"]).build == nil)
    }

    private static func previewPolicy() throws {
        typealias JSON = PreviewBuild.JSON
        let sha = String(repeating: "a", count: 40)
        let digest = "sha256:" + String(repeating: "b", count: 64)
        let repo: JSON = ["id": PreviewBuild.repositoryID, "full_name": "uber/ADR"]
        let run: JSON = ["workflow_id": PreviewBuild.workflowID, "path": ".github/workflows/desktop.yml",
                         "head_branch": "desktop-dev", "event": "push", "status": "completed",
                         "conclusion": "success", "repository": repo, "head_repository": repo,
                         "id": 71, "run_number": 42, "head_sha": sha]
        let result = ["workflow_runs": [run]]
        try require(try PreviewBuild.latest(result, after: 42) == nil)
        try require(try PreviewBuild.latest(result, after: 43) == nil)
        guard let next = try PreviewBuild.latest(result, after: 41) else {
            throw ADRNativeError.rejected("preview_missing")
        }
        let invalid: [(String, Any)] = [
            ("head_branch", "main"), ("event", "pull_request"), ("conclusion", "failure"),
            ("workflow_id", 1), ("head_repository", ["full_name": "fork/ADR"]), ("head_sha", "bad"),
        ]
        for (key, value) in invalid {
            var bad = run
            bad[key] = value
            try rejects { _ = try PreviewBuild.latest(["workflow_runs": [bad]], after: 41) }
        }
        let asset: JSON = ["name": PreviewBuild.zip, "state": "uploaded", "browser_download_url": PreviewBuild.url,
                           "size": 100, "digest": digest]
        let release: JSON = ["tag_name": "desktop-preview", "draft": false, "prerelease": true, "assets": [asset]]
        let source: JSON = ["name": "ADR-Desktop-dev-macos-\(UpdateChannel.architecture)-\(sha).zip",
                            "expired": false, "size_in_bytes": 100, "digest": digest,
                            "workflow_run": ["head_branch": "desktop-dev", "head_sha": sha, "id": 71,
                                             "repository_id": PreviewBuild.repositoryID,
                                             "head_repository_id": PreviewBuild.repositoryID] as JSON]
        let artifacts = ["artifacts": [source]]
        let build = try PreviewBuild(build: next, artifacts: artifacts, release: release)
        var identity: JSON = ["CFBundleIdentifier": "org.adr.Desktop", "CFBundleExecutable": "ADR",
                              "ADRBuildChannel": "development", "ADRPreviewUpdates": true,
                              "CFBundleVersion": "42", "ADRSourceRevision": sha]
        try require(build.matches(identity))
        identity["CFBundleVersion"] = "41"
        try require(!build.matches(identity))
        for key in ["name", "digest", "size", "browser_download_url"] {
            var bad = asset, changed = release
            bad[key] = "mismatch"
            changed["assets"] = [bad]
            try rejects { _ = try PreviewBuild(build: next, artifacts: artifacts, release: changed) }
        }
        for key in ["expired", "name", "workflow_run", "digest"] {
            var bad = source
            bad[key] = true
            try rejects { _ = try PreviewBuild(build: next, artifacts: ["artifacts": [bad]], release: release) }
        }
    }

    private static func menuStatus() throws {
        let hook: [String: Any] = [
            "harness": "claude", "name": "Claude Code", "installed": true,
            "available": true, "needs_update": false, "health": "active", "last_pre": "2026-12-21T09:00:00Z",
        ]
        var status: [String: Any] = [
            "running": true, "pending": 1, "collector": ["recording": false, "phase": "idle"],
            "protection": ["enabled": true, "rules": 1], "hooks": [hook],
        ]
        func snapshot() throws -> MenuSnapshot {
            guard let snapshot = MenuSnapshot(status) else { throw ADRNativeError.rejected("missing_status") }
            return snapshot
        }
        let ready = try snapshot()
        try require(ready.ruleLabel == "1 rule" && !ready.recording && !ready.captureIssue)
        try require(ready.activeAgents.count == 1 && !ready.needsAttention)
        try require(MenuStatus.running(ready).barTitle == " ADR 1")
        try require(MenuStatus.running(ready).summary == "1 credential request pending")
        status["pending"] = 0
        status["collector"] = ["recording": true, "phase": "partial", "warning": ["title": "Capture incomplete"]]
        status["protection"] = ["enabled": false, "rules": 3]
        let paused = try snapshot()
        try require(paused.recording && paused.captureIssue && paused.ruleLabel == "Paused")
        try require(paused.agents.first?.check == .paused && paused.activeAgents.isEmpty)
        try require(MenuStatus.running(paused).summary == "Capture incomplete")
        let cases: [(String, Any, MenuSnapshot.Agent.Check)] = [
            ("needs_update", true, .update),
            ("available", false, .unavailable), ("needs_repair", true, .repair),
            ("health", "restart", .restart), ("health", "waiting", .idle),
            ("last_pre", NSNull(), .idle), ("health", "unknown", .idle), ("last_pre", "", .idle),
        ]
        status["protection"] = ["enabled": true, "rules": 1]
        for (field, value, expected) in cases {
            var modified = hook
            modified["harness"] = "opencode"
            modified["name"] = "Opencode"
            modified[field] = value
            try require(MenuSnapshot.Agent(modified, rulesEnabled: true)?.check == expected)
            status["hooks"] = [hook, modified]
            let mixed = try snapshot()
            try require(mixed.activeAgents.map { $0.name } == ["Claude Code"])
            try require(mixed.needsAttention == (expected != .idle))
        }
        status["hooks"] = [["installed": false, "name": "Codex", "harness": "codex"]]
        try require(try snapshot().agents.isEmpty)
        try require(!ready.simple)
        status["settings"] = ["view_mode": "simple"]
        status["collector"] = ["recording": false]
        let simple = try snapshot()
        try require(simple.simple && MenuStatus.running(simple).summary == "Not connected")
        status["settings"] = ["view_mode": "welcome", "onboarding_complete": false] as [String: Any]
        try require(try snapshot().simple)
        status["collector"] = [:] as [String: Any]
        try require(MenuSnapshot(status) == nil)
        try require(MenuStatus.reconnecting.barTitle == " ADR !")
    }
}
