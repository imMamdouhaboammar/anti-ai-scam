import AppKit
import SwiftUI

struct AlertPopupView: View {
    let incident: Incident
    let onDecide: (Decision) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            AlertHeaderView(incident: incident)
            Divider()
            AlertBodyView(incident: incident)
            if let assessment = incident.aiAssessment {
                AiRiskBannerView(assessment: assessment)
            }
            Divider()
            AlertActionBar(
                recommended: incident.aiAssessment?.recommendedAction ?? .block,
                onDecide: onDecide
            )
        }
        .padding(18)
        .frame(width: 620)
    }
}

private struct AlertHeaderView: View {
    let incident: Incident

    private var badgeColor: Color {
        switch incident.severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "shield.slash.fill")
                .font(.system(size: 26))
                .foregroundStyle(badgeColor)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Anti-AI Scam Alert — Suspicious AI Activity")
                    .font(.headline)
                Text("\(incident.process.processName)\(incident.process.pid.map { " (PID \($0))" } ?? "") • \(incident.process.source)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(incident.severity.label)
                .font(.caption.bold())
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(badgeColor.opacity(0.18))
                .foregroundStyle(badgeColor)
                .clipShape(Capsule())
        }
    }
}

private struct AlertBodyView: View {
    let incident: Incident

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(incident.title)
                .font(.title3.bold())
            Text(incident.summary)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 4) {
                Text("Target")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                Text(incident.target)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.06))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
            }

            if !incident.evidence.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Evidence")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    ForEach(incident.evidence, id: \.self) { item in
                        Text("• \(item)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

private struct AiRiskBannerView: View {
    let assessment: AiAssessment

    private var riskColor: Color {
        if assessment.riskScore >= 80 { return .red }
        if assessment.riskScore >= 55 { return .orange }
        return .blue
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("AI Threat Analysis", systemImage: "brain.head.profile")
                    .font(.caption.bold())
                    .foregroundStyle(riskColor)
                Spacer()
                Text("\(assessment.formattedIntent) • \(assessment.riskScore)/100")
                    .font(.caption.bold())
                    .foregroundStyle(riskColor)
            }
            ProgressView(value: Double(assessment.riskScore), total: 100)
                .tint(riskColor)
            Text(assessment.reasoning)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text("Engine: \(assessment.analyzer) • Suggested: \(assessment.recommendedAction.displayLabel)")
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
        .padding(10)
        .background(riskColor.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

private struct AlertActionBar: View {
    let recommended: Decision
    let onDecide: (Decision) -> Void

    var body: some View {
        HStack(spacing: 8) {
            Button(role: .destructive) {
                onDecide(.blockAndKill)
            } label: {
                Text(recommended == .blockAndKill ? "Block & Kill (Recommended)" : "Block & Kill")
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .accessibilityIdentifier("anti-ai-scam.alert.blockAndKill")

            Button {
                onDecide(.block)
            } label: {
                Text("Block")
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("anti-ai-scam.alert.block")

            Spacer()

            Button {
                onDecide(.allowOnce)
            } label: {
                Text("Allow Once")
            }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("anti-ai-scam.alert.allowOnce")

            Button {
                onDecide(.allowFor30Min)
            } label: {
                Text("Allow 30m")
            }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("anti-ai-scam.alert.allowFor30Min")

            Button {
                onDecide(.alwaysAllow)
            } label: {
                Text("Always Allow")
            }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("anti-ai-scam.alert.alwaysAllow")
        }
    }
}

@MainActor
final class AlertPanelController {
    private var panel: NSPanel?

    func present(incident: Incident, onDecide: @escaping (Decision) -> Void) {
        close()

        let hosting = NSHostingController(
            rootView: AlertPopupView(incident: incident) { [weak self] decision in
                self?.close()
                onDecide(decision)
            }
        )

        let window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 620, height: 430),
            styleMask: [.titled, .nonactivatingPanel, .hudWindow],
            backing: .buffered,
            defer: false
        )
        window.title = "Anti-AI Scam Security Gate"
        window.level = .floating
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        window.isFloatingPanel = true
        window.contentViewController = hosting
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        self.panel = window
    }

    func close() {
        panel?.close()
        panel = nil
    }
}
