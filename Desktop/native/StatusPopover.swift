import SwiftUI

enum MenuAction {
    enum Page: String {
        case insights = "/", settings = "/settings", protection = "/protection", vault = "/credentials"
    }
    case open(Page), capture(Bool), checkUpdates, installUpdate(String), restart, quit, dismiss
}

struct MenuUpdate: Equatable {
    let canCheck: Bool
    let build: String?
    let ready: Bool
    let notice: String?

    init(_ value: [String: Any]) {
        canCheck = value["can_check"] as? Bool == true
        build = value["install_build"] as? String
        ready = value["ready"] != nil
        let showMessage = build == nil && (value["busy"] as? Bool == true || value["last_check"] != nil)
        notice = value["issue"] as? String ?? (showMessage ? value["message"] as? String : nil)
    }
}

final class MenuModel: ObservableObject {
    enum CaptureChange { case idle, updating, failed }
    @Published var status: MenuStatus = .starting
    @Published var captureChange: CaptureChange = .idle
    @Published var update = MenuUpdate([:])
}

struct StatusPopover: View {
    @ObservedObject var model: MenuModel
    let perform: (MenuAction) -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var hoveredPage: MenuAction.Page?

    // Match the evergreen in ADR Insights, with a lighter ink for dark material.
    private let evergreen = Color(red: 0.08, green: 0.42, blue: 0.33)
    private var accent: Color { scheme == .dark ? .mint : evergreen }
    private var warning: Color { scheme == .dark ? .orange : Color(red: 0.57, green: 0.34, blue: 0.04) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            switch model.status {
            case .running(let snapshot):
                Divider()
                if !snapshot.simple || !snapshot.activeAgents.isEmpty { agents(snapshot) }
                if !snapshot.simple {
                    controls(snapshot)
                } else {
                    if snapshot.pending > 0 {
                        link("Review requests", icon: "key", page: .vault,
                             detail: "\(snapshot.pending) pending", attention: true)
                    }
                    if snapshot.recording {
                        Button("Pause local capture") { perform(.capture(false)) }
                            .disabled(model.captureChange == .updating)
                    }
                }
                if let build = model.update.build {
                    HStack {
                        Label(model.update.ready ? "Build \(build) ready" : "Build \(build) available",
                              systemImage: "arrow.down.circle").font(.callout).foregroundColor(accent)
                        Spacer(minLength: 0)
                        Button("Update & Restart") { perform(.installUpdate(build)) }
                            .buttonStyle(.borderedProminent).tint(evergreen)
                            .help("Install build \(build) and restart ADR now, without waiting for idle.")
                    }
                    if let issue = model.update.notice {
                        Text(issue).font(.caption).foregroundColor(warning)
                    }
                } else if let notice = model.update.notice {
                    Button { perform(.open(.settings)) } label: {
                        Label(notice, systemImage: "arrow.down.circle").font(.callout)
                    }.buttonStyle(.link)
                }
                Button { perform(.open(.insights)) } label: {
                    Label(snapshot.simple && snapshot.agents.isEmpty ? "Set up ADR" : "Open ADR Insights",
                          systemImage: "arrow.up.right.square")
                        .fontWeight(.semibold).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).tint(evergreen).controlSize(.large)
                .keyboardShortcut("o")
            case .starting:
                ProgressView().progressViewStyle(.linear)
            case .stopped, .reconnecting:
                Button { perform(.restart) } label: {
                    Label("Restart local service", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.large)
            }
        }
        .padding(16)
        .frame(width: 332)
        .fixedSize(horizontal: false, vertical: true)
        .onExitCommand { perform(.dismiss) }
    }

    private var serviceColor: Color {
        switch model.status {
        case .running(let snapshot): return snapshot.pending > 0 || snapshot.captureIssue ? .orange : .green
        case .starting: return .secondary
        case .reconnecting: return .orange
        case .stopped: return .red
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 21, weight: .medium)).foregroundColor(.white)
                .frame(width: 36, height: 36)
                .background(evergreen.gradient, in: RoundedRectangle(cornerRadius: 10))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("ADR Desktop").font(.system(size: 15, weight: .semibold))
                HStack(spacing: 5) {
                    Circle().fill(serviceColor).frame(width: 7, height: 7).accessibilityHidden(true)
                    Text(model.status.summary).font(.caption).foregroundColor(.secondary)
                }
            }
            Spacer(minLength: 0)
            if case .running(let snapshot) = model.status, !snapshot.simple {
                Button { perform(.open(.settings)) } label: {
                    Image(systemName: "gearshape").frame(width: 22, height: 24)
                }
                .buttonStyle(.plain).help("Setup & settings").accessibilityLabel("Setup & settings")
                .keyboardShortcut(",")
            }
            Menu {
                if let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String {
                    Text("ADR Desktop · Build \(build)")
                    Divider()
                }
                if case .running = model.status, let build = model.update.build {
                    Button("Update & Restart ADR") { perform(.installUpdate(build)) }
                } else if model.update.canCheck {
                    Button("Check for Updates…") { perform(.checkUpdates) }
                }
                Button("Restart local service only") { perform(.restart) }
                Divider()
                Button("Quit ADR") { perform(.quit) }.keyboardShortcut("q")
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .help("More actions").accessibilityLabel("More actions")
        }
    }

    private func agents(_ snapshot: MenuSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("AGENTS").font(.caption.weight(.semibold)).tracking(0.8).foregroundColor(.secondary)
                Spacer()
                if snapshot.needsAttention {
                    Label("Needs attention", systemImage: "exclamationmark.triangle")
                        .font(.caption).foregroundColor(warning)
                }
                if !snapshot.simple {
                    Button(snapshot.agents.isEmpty ? "Connect agents" : "Manage") { perform(.open(.settings)) }
                        .buttonStyle(.link).tint(accent).font(.callout)
                }
            }
            ForEach(snapshot.activeAgents) { agent in
                HStack {
                    agentMark(agent)
                    Text(agent.name).fontWeight(.medium)
                    Spacer()
                    badge("Active", color: accent)
                }
                .accessibilityElement(children: .combine)
                .help("Active means ADR received a pre-tool check in the last 24 hours, not that every action is protected.")
            }
        }
        .padding(.horizontal, 2)
    }

    // Keep the same short names as the session list in Insights.
    private func agentMark(_ agent: MenuSnapshot.Agent) -> some View {
        let mark: (String, Color)
        switch agent.id {
        case "claude": mark = ("Cl", scheme == .dark ? .orange : Color(red: 0.57, green: 0.28, blue: 0.16))
        case "codex": mark = ("Cx", accent)
        case "copilot": mark = ("Co", .purple)
        case "opencode": mark = ("Oc", scheme == .dark ? .cyan : .indigo)
        default: mark = (String(agent.name.prefix(2)), .secondary)
        }
        return Text(mark.0).font(.caption.weight(.semibold)).foregroundColor(mark.1)
            .frame(width: 24, height: 24)
            .background(mark.1.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
            .accessibilityHidden(true)
    }

    private func badge(_ label: String, color: Color) -> some View {
        Text(label).font(.caption.weight(.medium)).foregroundColor(color)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(color.opacity(0.12), in: Capsule())
    }

    private func controls(_ snapshot: MenuSnapshot) -> some View {
        VStack(spacing: 0) {
            link("File protection", icon: "shield", page: .protection, detail: snapshot.ruleLabel,
                 attention: !snapshot.rulesEnabled)
            Divider().padding(.leading, 37)
            HStack(spacing: 9) {
                symbol("waveform")
                Text("Local capture")
                Spacer()
                Toggle(isOn: Binding(get: { snapshot.recording }, set: { perform(.capture($0)) })) {
                    Text("Local capture")
                }
                .labelsHidden().toggleStyle(.switch).controlSize(.small)
                .disabled(model.captureChange == .updating)
                .help("Capture supported agents’ conversations locally. Pausing does not disable file rules.")
            }
            .frame(height: 35).padding(.horizontal, 10)
            if model.captureChange == .failed {
                Text("Couldn’t change capture. Check settings.")
                    .font(.caption).foregroundColor(warning).padding(.bottom, 7)
            }
            if snapshot.captureIssue {
                Button { perform(.open(.insights)) } label: {
                    Label("View capture details", systemImage: "exclamationmark.triangle")
                }
                .buttonStyle(.link).tint(warning).font(.callout).padding(.bottom, 7)
            }
            Divider().padding(.leading, 37)
            link("Credential vault", icon: "key", page: .vault,
                 detail: snapshot.pending > 0 ? "\(snapshot.pending) pending" : "",
                 attention: snapshot.pending > 0)
        }
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
    }

    private func symbol(_ name: String) -> some View {
        Image(systemName: name).foregroundColor(.secondary).frame(width: 18).accessibilityHidden(true)
    }

    private func link(_ name: String, icon: String, page: MenuAction.Page,
                      detail: String, attention: Bool) -> some View {
        Button { perform(.open(page)) } label: {
            HStack(spacing: 9) {
                symbol(icon)
                Text(name)
                Spacer()
                if attention { badge(detail, color: warning) }
                else if !detail.isEmpty { Text(detail).foregroundColor(.secondary).font(.callout) }
                Image(systemName: "chevron.right").font(.caption).foregroundColor(.secondary)
            }
            .frame(height: 35).padding(.horizontal, 10).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(Color.primary.opacity(hoveredPage == page ? 0.07 : 0), in: RoundedRectangle(cornerRadius: 8))
        .onHover { inside in hoveredPage = inside ? page : nil }
    }
}
