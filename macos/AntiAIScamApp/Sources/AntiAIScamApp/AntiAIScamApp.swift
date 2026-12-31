import AppKit
import SwiftUI

@MainActor
final class GuardianState: ObservableObject {
    @Published var isListening = false
    @Published var isPaused = false
    @Published var recentIncidents: [Incident] = []

    var blockedCount: Int {
        recentIncidents.filter { $0.decision?.isBlocked == true }.count
    }

    private let panelController = AlertPanelController()
    private var server: UnixSocketServer?

    init() {
        let home = ProcessInfo.processInfo.environment["ANTI_AI_SCAM_HOME"]
            ?? (NSHomeDirectory() + "/.anti-ai-scam")
        let sockPath = home + "/ui.sock"

        let srv = UnixSocketServer(socketPath: sockPath) { [weak self] incident, reply in
            Task { @MainActor in
                guard let self else {
                    reply(.block)
                    return
                }
                if self.isPaused {
                    var recorded = incident
                    recorded.decision = .allowOnce
                    self.recentIncidents.insert(recorded, at: 0)
                    reply(.allowOnce)
                    return
                }
                self.panelController.present(incident: incident) { decision in
                    var recorded = incident
                    recorded.decision = decision
                    self.recentIncidents.insert(recorded, at: 0)
                    reply(decision)
                }
            }
        }
        srv.start()
        self.server = srv
        self.isListening = true
    }

    func shutdown() {
        server?.stop()
        isListening = false
    }
}

@main
struct AntiAIScamApp: App {
    @StateObject private var state = GuardianState()

    var body: some Scene {
        MenuBarExtra("Anti-AI Scam", systemImage: state.isPaused ? "shield.slash" : "shield.lefthalf.filled") {
            MenuBarView(state: state)
        }
        .menuBarExtraStyle(.window)
    }
}
