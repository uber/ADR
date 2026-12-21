import Cocoa
import CFNetwork
import Security
import ServiceManagement
import SwiftUI

signal(SIGPIPE, SIG_IGN)

enum ToolApprovalClock {
    static func deadline(expiresAt: Any?, now: Date = Date()) -> Date? {
        let expires: Double
        if let value = expiresAt {
            guard let number = value as? Double, number.isFinite else { return nil }
            expires = number
        } else {
            expires = now.timeIntervalSince1970 + 100
        }
        let remaining = min(100, expires - now.timeIntervalSince1970)
        guard remaining > 0 else { return nil }
        return now.addingTimeInterval(remaining)
    }
}

final class LocalSessionDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class LineFramer: @unchecked Sendable {
    private var buffer = Data()
    private let lock = NSLock()
    func append(_ data: Data) -> [Data] {
        lock.lock(); defer { lock.unlock() }
        buffer.append(data)
        if buffer.count > 2 * 1024 * 1024 { buffer.removeAll(); return [] }
        var lines: [Data] = []
        while let end = buffer.firstIndex(of: 10) {
            lines.append(Data(buffer[..<end]))
            buffer.removeSubrange(...end)
        }
        return lines
    }
}

@MainActor final class ADRApplication: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let menuModel = MenuModel()
    private let updates = ADRUpdates()
    private var nativeRequests = 0
    private let popover = NSPopover()
    private var statusRequest: UUID?
    private var process: Process?
    private var input: Pipe?
    private var output: Pipe?
    private var timer: Timer?
    private var ownerToken = ""
    private var port = 0
    private var quitting = false
    private var generation = UUID()
    private let vault = Vault()
    private var migrationEpoch: UUID?
    private let delegate = LocalSessionDelegate()
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 4
        configuration.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: false,
            kCFNetworkProxiesHTTPSEnable as String: false,
            kCFNetworkProxiesSOCKSEnable as String: false,
            kCFNetworkProxiesProxyAutoConfigEnable as String: false,
            kCFNetworkProxiesProxyAutoDiscoveryEnable as String: false,
        ]
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "ADR")
        statusItem.button?.image?.isTemplate = true
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePopover)
        let host = NSHostingController(rootView: StatusPopover(model: menuModel) { [weak self] action in
            self?.performMenuAction(action)
        })
        // Let the popover grow from the compact startup state to the live agent list.
        host.sizingOptions = [.standardBounds, .preferredContentSize]
        popover.contentViewController = host
        popover.behavior = .transient
        updates.start()
        syncUpdateMenu()
        launchCore()
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openPage(.insights); return true
    }

    @objc private func togglePopover() {
        guard let button = statusItem.button else { return }
        if popover.isShown { popover.performClose(nil); return }
        refreshStatus()
        if let view = popover.contentViewController?.view { popover.contentSize = view.fittingSize }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    private func performMenuAction(_ action: MenuAction) {
        switch action {
        case .capture(let enabled): setCapture(enabled)
        case .installUpdate(let build):
            // Keep progress or a blocker visible until the app actually relaunches.
            _ = updates.requestInstall(build)
            syncUpdateMenu()
        case .open(let page):
            popover.performClose(nil)
            openPage(page)
        case .checkUpdates:
            updates.check()
            syncUpdateMenu()
            if menuModel.update.notice == nil { popover.performClose(nil) }
        case .restart:
            popover.performClose(nil)
            restartService()
        case .quit: quitApp()
        case .dismiss: popover.performClose(nil)
        }
    }

    private func syncUpdateMenu() {
        let update = MenuUpdate(updates.status)
        if menuModel.update != update { menuModel.update = update }
    }

    private func updateMenu(_ status: MenuStatus) {
        if status != menuModel.status { menuModel.status = status }
        statusItem.button?.title = status.barTitle
        statusItem.button?.toolTip = "ADR Desktop — \(status.summary)"
    }

    private func resetMenu(_ status: MenuStatus) {
        statusRequest = nil
        updates.cancelRestart()
        menuModel.captureChange = .idle
        updateMenu(status)
    }

    private func launchCore() {
        guard process?.isRunning != true else { return }
        resetMenu(.starting)
        guard let resources = Bundle.main.resourceURL else {
            updateMenu(.stopped("App resources missing")); return
        }
        let executable = resources.appendingPathComponent("core/ADRCore")
        guard FileManager.default.isExecutableFile(atPath: executable.path) else {
            updateMenu(.stopped("Core missing — rebuild the app")); return
        }
        generation = UUID()
        let vault = self.vault
        vault.cancelLegacyMigrations()
        let epoch = vault.legacyMigrationEpoch()
        migrationEpoch = epoch
        let instance = generation
        let child = Process()
        let stdin = Pipe(), stdout = Pipe()
        child.executableURL = executable
        child.arguments = ["serve", "--native-bridge"]
        if let testProfile = ProcessInfo.processInfo.environment["ADR_DESKTOP_STATE_DIR"], !testProfile.isEmpty {
            child.arguments?.append(contentsOf: ["--state-dir", testProfile])
        }
        child.standardInput = stdin
        child.standardOutput = stdout
        child.standardError = FileHandle.nullDevice
        child.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
        let framer = LineFramer()
        stdout.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            for line in framer.append(data) {
                Task { @MainActor in
                    guard let value = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { return }
                    self?.receive(value, generation: instance)
                }
            }
        }
        child.terminationHandler = { [weak self] _ in
            // Keychain approval may finish while the main queue is occupied.
            // Cancel natively now; an old process cannot cancel a new epoch.
            vault.cancelLegacyMigrations(expectedEpoch: epoch)
            Task { @MainActor in
                guard let self, self.generation == instance, !self.quitting else { return }
                // Invalidate main-queue messages as well as already dispatched
                // workers. A dead core must not start a new stale migration.
                self.generation = UUID()
                self.migrationEpoch = nil
                VaultProcess.cancelAll()
                self.ownerToken = ""; self.port = 0
                self.resetMenu(.stopped("Local service stopped"))
            }
        }
        process = child; input = stdin; output = stdout
        do { try child.run() }
        catch { updateMenu(.stopped("Could not start the local service")) }
    }

    private func receive(_ message: [String: Any], generation: UUID) {
        guard generation == self.generation, !quitting, process?.isRunning == true else { return }
        if message["type"] as? String == "ready" {
            guard let port = message["port"] as? Int, (1024...65535).contains(port),
                  let token = message["owner_token"] as? String, token.count >= 40 else { return }
            self.port = port; ownerToken = token
            refreshStatus()
            let instance = self.generation
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { [weak self] in
                guard let self, self.generation == instance, !self.quitting else { return }
                if !UserDefaults.standard.bool(forKey: "hasOpenedWorkspace") {
                    self.openPage(.insights)
                    UserDefaults.standard.set(true, forKey: "hasOpenedWorkspace")
                }
            }
            return
        }
        guard message["type"] as? String == "native_request",
              let identifier = message["id"] as? String,
              let operation = message["operation"] as? String,
              let arguments = message["arguments"] as? [String: Any] else { return }
        nativeRequests += 1
        func reply(_ result: Result<[String: Any], Error>) {
            nativeRequests -= 1
            var response: [String: Any] = ["type": "native_response", "id": identifier]
            switch result {
            case .success(let value): response["ok"] = true; response["result"] = value
            case .failure(let error):
                response["ok"] = false
                response["error"] = (error as? ADRNativeError)?.code ?? "native_operation_failed"
            }
            send(response, generation: generation)
        }
        switch operation {
        case "approve_vault_migration":
            let deadline = Date().addingTimeInterval(100)
            let count = min(128, max(0, arguments["count"] as? Int ?? 0))
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "Move \(count) older credential entries to the local vault?"
            alert.informativeText = """
            ADR will copy the selected existing values from Keychain into encrypted local files. This one-time read may need a macOS Keychain approval.

            Future use will not require Keychain unlocks. Original Keychain entries stay intact. The local encryption key is stored in your private ADR profile, so this does not isolate values from other code running as your OS user.
            """
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Move to local vault")
            DispatchQueue.main.asyncAfter(deadline: .now() + 100) { [weak alert] in
                if alert?.window.isVisible == true { NSApp.abortModal() }
            }
            let result = alert.runModal()
            reply(.success(["allowed": result == .alertSecondButtonReturn && Date() < deadline]))
        case "approve_integration":
            let deadline = Date().addingTimeInterval(100)
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "Connect ADR to \(arguments["harness"] as? String ?? "this agent")?"
            alert.informativeText = arguments["protection_only"] as? Bool == true ? """
            Install protection hooks only. They check supported operations, outputs and prompts locally.
            No history search or credential use is granted. Existing ADR plugin access for this agent will be revoked.
            Restart the agent and review its trust prompts.
            """ : """
            This installs one ADR plugin for protection and conversation search.

            The agent can search and read captured conversations across all agents and projects on this device. History may contain sensitive information.

            \(arguments["credentials"] as? Bool == true
              ? "Local commands can use all saved credentials, including ones you add later, without per-key or per-project setup. ADR filters command output before returning it to the model. Your file rules still apply."
              : "This history-only connection does not grant vault credential use.")

            This does not grant permission to change ADR policies. Restart agents afterward and review any native plugin trust prompts.
            """
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Connect ADR")
            DispatchQueue.main.asyncAfter(deadline: .now() + 100) { [weak alert] in
                if alert?.window.isVisible == true { NSApp.abortModal() }
            }
            let result = alert.runModal()
            reply(.success(["allowed": result == .alertSecondButtonReturn && Date() < deadline]))
        case "approve_tool":
            // Time in the core's queue counts toward the same deadline. A
            // request that expired before reaching the main thread must not
            // open a stale approval dialog.
            guard let deadline = ToolApprovalClock.deadline(expiresAt: arguments["expires_at"]) else {
                reply(.success(["allowed": false, "reason_code": "approval_expired"])); return
            }
            let remaining = max(0, deadline.timeIntervalSinceNow)
            guard let operation = arguments["operation"] as? String,
                  operation.utf8.count <= 16384 else {
                reply(.success(["allowed": false])); return
            }
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "Allow this agent action once?"
            let agent = arguments["harness"] as? String ?? "Agent"
            let name = agent == "opencode" ? "Opencode" : agent
            alert.informativeText = "\(name) · \(arguments["tool"] as? String ?? "Tool")\nReview the complete operation below. This does not change your saved rules."
            alert.addButton(withTitle: "Deny")
            alert.addButton(withTitle: "Allow once")
            let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 500, height: 220))
            scroll.hasVerticalScroller = true
            let text = NSTextView(frame: scroll.bounds)
            text.isEditable = false; text.isSelectable = true
            text.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
            text.string = operation
            text.isVerticallyResizable = true
            text.textContainer?.widthTracksTextView = true
            text.textContainer?.containerSize = NSSize(width: 500, height: CGFloat.greatestFiniteMagnitude)
            text.autoresizingMask = [.width]
            scroll.documentView = text; alert.accessoryView = scroll
            DispatchQueue.main.asyncAfter(deadline: .now() + remaining) { [weak alert] in
                if alert?.window.isVisible == true { NSApp.abortModal() }
            }
            let result = alert.runModal()
            let expired = Date() >= deadline
            let allowed = result == .alertSecondButtonReturn && !expired
            reply(.success([
                "allowed": allowed,
                "reason_code": expired ? "approval_expired" : allowed ? "approved" : "approval_denied",
            ]))
        case "vault_prompt_store":
            do { reply(.success(try vault.promptStore(arguments: arguments))) }
            catch { reply(.failure(error)) }
        case "environment_prompt_store":
            do { reply(.success(try vault.promptEnvironment(arguments: arguments))) }
            catch { reply(.failure(error)) }
        case "vault_storage_status":
            let vault = self.vault
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { try vault.storageStatus(arguments: arguments) }
                Task { @MainActor in reply(result) }
            }
        case "vault_migrate_legacy":
            let vault = self.vault
            do {
                guard let epoch = migrationEpoch else {
                    throw ADRNativeError.rejected("vault_migration_cancelled")
                }
                // Reserve the native lifetime/gate now, not after queueing.
                // Restart/death/shutdown can then invalidate this exact job.
                let identity = try vault.beginLegacyMigration(arguments: arguments, expectedEpoch: epoch)
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = Result { try vault.migrateLegacy(identity: identity) }
                    Task { @MainActor in reply(result) }
                }
            } catch { reply(.failure(error)) }
        case "vault_check_text":
            let vault = self.vault
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { try vault.checkText(arguments: arguments) }
                Task { @MainActor in reply(result) }
            }
        case "environment_execute":
            let vault = self.vault
            let epoch = VaultProcess.epoch()
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { try vault.executeEnvironment(arguments: arguments, expectedEpoch: epoch) }
                Task { @MainActor in reply(result) }
            }
        case "vault_delete":
            guard let id = arguments["id"] as? String else {
                reply(.failure(ADRNativeError.rejected("invalid_credential_id"))); return
            }
            let vault = self.vault
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result {
                    try vault.remove(id)
                    return ["removed": true] as [String: Any]
                }
                Task { @MainActor in reply(result) }
            }
        case "vault_perform":
            let id = arguments["id"] as? String ?? "", path = arguments["path"] as? String ?? ""
            guard let environmentIDs = arguments["protection_environment_ids"] as? [String],
                  let serviceIDs = arguments["protection_service_ids"] as? [String] else {
                reply(.failure(ADRNativeError.rejected("invalid_environment_protection"))); return
            }
            let deadline = Date().addingTimeInterval(20)
            let vault = self.vault
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result {
                    try vault.perform(
                        id: id, path: path, deadline: deadline,
                        protectionEnvironmentIDs: environmentIDs, protectionServiceIDs: serviceIDs
                    )
                }
                Task { @MainActor in reply(result) }
            }
        case "choose_path":
            NSApp.activate(ignoringOtherApps: true)
            let panel = NSOpenPanel()
            panel.canChooseDirectories = true; panel.canChooseFiles = true
            panel.allowsMultipleSelection = false
            panel.message = "Choose a path for ADR. Selecting it does not change its contents."
            if panel.runModal() == .OK, let url = panel.url {
                let directory = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
                reply(.success(["path": url.path, "kind": directory ? "directory" : "file"]))
            } else { reply(.failure(ADRNativeError.rejected("cancelled"))) }
        case "file_access_identity":
            reply(.success(ADRFileAccess.identity(
                coreExecutable: Bundle.main.resourceURL?.appendingPathComponent("core/ADRCore")
            )))
        case "open_access_settings":
            do {
                reply(.success(try ADRFileAccess.openSettings(
                    target: arguments["target"] as? String ?? ""
                )))
            } catch { reply(.failure(ADRNativeError.rejected("unsupported_access_settings"))) }
        case "login_status":
            reply(.success(loginStatus()))
        case "update_status":
            reply(.success(updates.status))
        case "update_preferences":
            reply(.success(updates.configure(arguments) ? updates.status : ["accepted": false]))
        case "update_check":
            reply(.success(["accepted": updates.check()]))
        case "update_install":
            let build = arguments["build"] as? String ?? ""
            reply(.success(["accepted": arguments.count == 1 && updates.requestInstall(build)]))
            syncUpdateMenu()
        case "review_idle_status":
            let idle = CGEventSource.secondsSinceLastEventType(
                .combinedSessionState, eventType: CGEventType(rawValue: UInt32.max)!
            )
            reply(.success(["idle_seconds": idle.isFinite ? max(0, idle) : 0]))
        case "set_login":
            let enabled = arguments["enabled"] as? Bool ?? false
            Task { @MainActor in
                do {
                    if enabled { try SMAppService.mainApp.register() }
                    else { try await SMAppService.mainApp.unregister() }
                    reply(.success(loginStatus()))
                } catch { reply(.failure(ADRNativeError.rejected("login_item_change_failed"))) }
            }
        default:
            reply(.failure(ADRNativeError.rejected("unsupported_native_operation")))
        }
    }

    private func send(_ value: [String: Any], generation: UUID) {
        guard generation == self.generation, let handle = input?.fileHandleForWriting else { return }
        guard var data = try? JSONSerialization.data(withJSONObject: value), data.count < 2 * 1024 * 1024 else {
            if let id = value["id"] as? String {
                send(["type": "native_response", "id": id, "ok": false, "error": "response_too_large"], generation: generation)
            }
            return
        }
        data.append(10)
        try? handle.write(contentsOf: data)
    }

    private func loginStatus() -> [String: Any] {
        let status = SMAppService.mainApp.status
        return ["available": true, "enabled": status == .enabled, "requires_approval": status == .requiresApproval]
    }

    private func local(_ path: String, method: String = "GET", completion: @escaping ([String: Any]?) -> Void) {
        guard port != 0, !ownerToken.isEmpty, let url = URL(string: "http://127.0.0.1:\(port)\(path)") else {
            completion(nil); return
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("Bearer \(ownerToken)", forHTTPHeaderField: "Authorization")
        if method != "GET" {
            request.httpBody = Data("{}".utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let instance = generation
        session.dataTask(with: request) { [weak self] data, response, _ in
            let valid = (response as? HTTPURLResponse)?.statusCode == 200
            let value = valid ? data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } : nil
            DispatchQueue.main.async {
                guard let self, self.generation == instance, !self.quitting else { return }
                completion(value)
            }
        }.resume()
    }

    private func openPage(_ page: MenuAction.Page) {
        local("/api/control/open", method: "POST") { [weak self] value in
            guard let self, let text = value?["url"] as? String, var url = URLComponents(string: text),
                  url.scheme == "http", url.host == "127.0.0.1", url.port == self.port else { return }
            url.path = page.rawValue
            if let target = url.url { NSWorkspace.shared.open(target) }
        }
    }

    private func setCapture(_ enabled: Bool) {
        guard case .running(var snapshot) = menuModel.status, snapshot.recording != enabled,
              menuModel.captureChange != .updating else { return }
        // A poll sent before the change must not overwrite the new switch state.
        statusRequest = nil
        menuModel.captureChange = .updating
        local("/api/collector/\(enabled ? "start" : "pause")", method: "POST") { [weak self] result in
            guard let self else { return }
            let changed = result?["recording"] as? Bool == enabled
            if changed {
                snapshot.recording = enabled
                self.updateMenu(.running(snapshot))
            }
            self.menuModel.captureChange = changed ? .idle : .failed
            self.refreshStatus()
        }
    }

    private func refreshStatus() {
        guard port != 0, statusRequest == nil, menuModel.captureChange != .updating else { return }
        let request = UUID()
        let started = Date()
        statusRequest = request
        local("/api/status") { [weak self] value in
            guard let self, self.statusRequest == request else { return }
            self.statusRequest = nil
            guard let value, let snapshot = MenuSnapshot(value) else {
                self.updates.cancelRestart()
                self.updateMenu(.reconnecting); return
            }
            self.updateMenu(.running(snapshot))
            self.updates.poll(value, started: started, nativeBusy: self.nativeRequests > 0,
                              popoverOpen: self.popover.isShown, replace: self.replacePreview)
            self.syncUpdateMenu()
        }
    }

    private func replacePreview(_ app: URL, candidate: URL) {
        // Swap on the same volume. Never delete or overwrite a previous backup,
        // request elevation, or change the app path embedded in the installed hooks.
        guard app.path == Bundle.main.bundleURL.path, !quitting,
              renamex_np(app.path, candidate.path, UInt32(RENAME_SWAP)) == 0 else {
            updates.previewFailed()
            return
        }
        stopCore()
        process = nil; port = 0; ownerToken = ""
        resetMenu(.starting)
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        config.activates = false
        NSWorkspace.shared.openApplication(at: app, configuration: config) { [weak self] started, error in
            Task { @MainActor in
                guard let self else { return }
                if error == nil, let started, started.processIdentifier != getpid() {
                    self.quitApp()
                    return
                }
                self.updates.previewFailed()
                if renamex_np(candidate.path, app.path, UInt32(RENAME_SWAP)) == 0 {
                    self.launchCore()
                } else {
                    self.resetMenu(.stopped("Update failed — restore the previous app"))
                }
            }
        }
    }

    @objc private func restartService() {
        stopCore()
        ownerToken = ""; port = 0; process = nil
        launchCore()
    }

    private func stopCore() {
        generation = UUID()
        migrationEpoch = nil
        vault.cancelLegacyMigrations()
        VaultProcess.cancelAll()
        output?.fileHandleForReading.readabilityHandler = nil
        try? input?.fileHandleForWriting.close()
        if let child = process, child.isRunning {
            child.terminate()
            let deadline = Date().addingTimeInterval(4)
            while child.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
        }
    }

    @objc private func quitApp() {
        quitting = true
        timer?.invalidate()
        stopCore()
        NSApp.terminate(nil)
    }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true; updates.close(); stopCore()
    }
}

if CommandLine.arguments.contains("--self-test") {
    do {
        try NativeSelfTests.run()
        print("ADR native security tests passed")
        exit(0)
    } catch {
        fputs("ADR native security test failed\n", stderr)
        exit(1)
    }
}
if CommandLine.arguments.contains("--vault-self-test") || CommandLine.arguments.contains("--keychain-self-test") {
    do {
        try Vault.selfTest()
        print("ADR isolated local-vault security tests passed")
        exit(0)
    } catch {
        fputs("ADR local-vault synthetic self-test failed\n", stderr)
        exit(1)
    }
}
MainActor.assumeIsolated {
    let application = NSApplication.shared
    let controller = ADRApplication()
    application.delegate = controller
    withExtendedLifetime(controller) { application.run() }
}
