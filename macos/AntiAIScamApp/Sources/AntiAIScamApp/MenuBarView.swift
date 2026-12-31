import SwiftUI

struct MenuBarView: View {
    @ObservedObject var state: GuardianState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            MenuBarHeaderView(state: state)
            Divider()
            MenuBarStatsRow(
                totalCount: state.recentIncidents.count,
                blockedCount: state.blockedCount
            )
            IncidentListSection(incidents: state.recentIncidents)
            Divider()
            MenuBarFooterView(state: state)
        }
        .padding(12)
        .frame(width: 360)
    }
}

private struct MenuBarHeaderView: View {
    @ObservedObject var state: GuardianState

    var body: some View {
        HStack {
            Image(systemName: state.isPaused ? "shield.slash" : "shield.lefthalf.filled")
                .foregroundStyle(state.isPaused ? .orange : .green)
            Text("Anti-AI Scam")
                .font(.headline)
            Spacer()
            Toggle(isOn: Binding(
                get: { !state.isPaused },
                set: { state.isPaused = !$0 }
            )) {
                Text(state.isPaused ? "PAUSED" : "ACTIVE")
                    .font(.caption.bold())
                    .foregroundStyle(state.isPaused ? .orange : .green)
            }
            .toggleStyle(.switch)
            .controlSize(.mini)
            .accessibilityLabel("Toggle Anti-AI Scam protection")
        }
    }
}

private struct MenuBarStatsRow: View {
    let totalCount: Int
    let blockedCount: Int

    var body: some View {
        HStack(spacing: 12) {
            Label("\(totalCount) Events", systemImage: "waveform.path.ecg")
                .font(.caption)
                .foregroundStyle(.secondary)
            Label("\(blockedCount) Blocked", systemImage: "hand.raised.fill")
                .font(.caption)
                .foregroundStyle(blockedCount > 0 ? .red : .secondary)
            Spacer()
        }
    }
}

private struct IncidentListSection: View {
    let incidents: [Incident]

    var body: some View {
        if incidents.isEmpty {
            Text("No suspicious AI agent activity detected yet.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.vertical, 8)
        } else {
            Text("Recent Incidents")
                .font(.caption.bold())
                .foregroundStyle(.secondary)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(incidents.prefix(15)) { inc in
                        IncidentRowView(incident: inc)
                    }
                }
            }
            .frame(maxHeight: 240)
        }
    }
}

private struct IncidentRowView: View {
    let incident: Incident

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(incident.title)
                    .font(.caption.bold())
                    .lineLimit(1)
                Spacer()
                if let score = incident.aiAssessment?.riskScore {
                    Text("\(score)/100")
                        .font(.caption2.bold())
                        .foregroundStyle(score >= 80 ? .red : .orange)
                }
                Text(incident.decision?.displayLabel ?? "Pending")
                    .font(.caption2)
                    .foregroundStyle(incident.decision?.isBlocked == true ? .red : .green)
            }
            Text("\(incident.process.processName) • \(incident.target)")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(7)
        .background(Color.primary.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}

private struct MenuBarFooterView: View {
    @ObservedObject var state: GuardianState

    var body: some View {
        HStack {
            Button("Clear History") {
                state.recentIncidents.removeAll()
            }
            Spacer()
            Button("Quit Anti-AI Scam") {
                state.shutdown()
                NSApp.terminate(nil)
            }
        }
        .font(.caption)
    }
}
