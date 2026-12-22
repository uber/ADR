import Foundation

// Only project the small, non-sensitive subset of /api/status needed in the menu bar.
struct MenuSnapshot: Equatable {
    struct Agent: Identifiable, Equatable {
        enum Check: String {
            case repair = "Needs repair"
            case unavailable = "CLI unavailable"
            case update = "Update needed"
            case paused = "Rules paused"
            case idle
            case restart = "Restart required"
            case active = "Active"
        }

        let id: String
        let name: String
        let check: Check

        init?(_ hook: [String: Any], rulesEnabled: Bool) {
            let repair = hook["needs_repair"] as? Bool == true
            guard hook["installed"] as? Bool == true || repair,
                  let id = hook["harness"] as? String, let name = hook["name"] as? String else { return nil }
            self.id = id
            self.name = name
            if repair { check = .repair }
            else if hook["available"] as? Bool != true { check = .unavailable }
            else if hook["needs_update"] as? Bool != false { check = .update }
            else if !rulesEnabled { check = .paused }
            else if hook["health"] as? String == "restart" { check = .restart }
            else if hook["health"] as? String == "active", let last = hook["last_pre"] as? String,
                    !last.isEmpty { check = .active }
            else { check = .idle }
        }
    }

    let agents: [Agent]
    let simple: Bool
    var activeAgents: [Agent] { agents.filter { $0.check == .active } }
    var needsAttention: Bool {
        agents.contains { [Agent.Check.repair, .unavailable, .update, .restart].contains($0.check) }
    }
    let rulesEnabled: Bool
    let ruleCount: Int
    var recording: Bool
    let captureWarning: String?
    var captureIssue: Bool { captureWarning != nil }
    let pending: Int

    init?(_ value: [String: Any]) {
        guard value["running"] as? Bool == true,
              let collector = value["collector"] as? [String: Any],
              let recording = collector["recording"] as? Bool,
              let policy = value["protection"] as? [String: Any],
              let enabled = policy["enabled"] as? Bool,
              let count = policy["rules"] as? Int, count >= 0,
              let hooks = value["hooks"] as? [[String: Any]],
              let pending = value["pending"] as? Int, pending >= 0 else { return nil }
        agents = hooks.compactMap { Agent($0, rulesEnabled: enabled) }
        let settings = value["settings"] as? [String: Any]
        let view = settings?["view_mode"] as? String
        simple = view == "simple" || (view == "welcome" && settings?["onboarding_complete"] as? Bool != true)
        rulesEnabled = enabled
        ruleCount = count
        self.recording = recording
        let warning = collector["warning"] as? [String: Any]
        captureWarning = recording ? warning?["title"] as? String : nil
        self.pending = pending
    }

    var ruleLabel: String {
        guard rulesEnabled else { return "Paused" }
        return ruleCount == 1 ? "1 rule" : "\(ruleCount) rules"
    }
}

enum MenuStatus: Equatable {
    case starting, running(MenuSnapshot), reconnecting, stopped(String)

    var barTitle: String {
        switch self {
        case .running(let snapshot) where snapshot.pending > 0: return " ADR \(snapshot.pending)"
        case .stopped, .reconnecting: return " ADR !"
        default: return " ADR"
        }
    }

    var summary: String {
        switch self {
        case .starting: return "Starting local service…"
        case .reconnecting: return "Reconnecting to local service…"
        case .stopped(let reason): return reason
        case .running(let snapshot):
            if snapshot.pending == 1 { return "1 credential request pending" }
            if snapshot.pending > 1 { return "\(snapshot.pending) credential requests pending" }
            if let warning = snapshot.captureWarning { return warning }
            if snapshot.simple {
                if snapshot.agents.isEmpty { return "Not connected" }
                if !snapshot.rulesEnabled { return "File rules paused" }
                if snapshot.needsAttention || snapshot.ruleCount == 0 { return "Check protection" }
                if snapshot.activeAgents.isEmpty { return "No recent checks" }
            }
            return "Running locally"
        }
    }
}
