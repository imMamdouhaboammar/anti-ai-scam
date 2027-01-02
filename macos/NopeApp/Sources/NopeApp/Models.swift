import Foundation

enum Severity: String, Codable, Sendable {
    case low
    case medium
    case high
    case critical

    var label: String { rawValue.uppercased() }
}

enum Decision: String, Codable, Sendable {
    case allowOnce = "allow_once"
    case allowFor30Min = "allow_for_30_min"
    case alwaysAllow = "always_allow"
    case block = "block"
    case blockAndKill = "block_and_kill"

    var displayLabel: String {
        switch self {
        case .allowOnce: return "Allowed Once"
        case .allowFor30Min: return "Allowed (30m)"
        case .alwaysAllow: return "Always Allowed"
        case .block: return "Blocked"
        case .blockAndKill: return "Blocked & Killed"
        }
    }

    var isBlocked: Bool {
        self == .block || self == .blockAndKill
    }
}

struct AiAssessment: Codable, Sendable {
    let riskScore: UInt8
    let intent: String
    let confidence: Float
    let reasoning: String
    let recommendedAction: Decision
    let analyzer: String

    enum CodingKeys: String, CodingKey {
        case riskScore = "risk_score"
        case intent
        case confidence
        case reasoning
        case recommendedAction = "recommended_action"
        case analyzer
    }

    var formattedIntent: String {
        intent.replacingOccurrences(of: "_", with: " ").capitalized
    }
}

struct ProcessContext: Codable, Sendable {
    let pid: UInt32?
    let processName: String
    let commandLine: String?
    let source: String

    enum CodingKeys: String, CodingKey {
        case pid
        case processName = "process_name"
        case commandLine = "command_line"
        case source
    }
}

struct Incident: Codable, Identifiable, Sendable {
    let id: String
    let timestamp: String
    let severity: Severity
    let category: String
    let title: String
    let summary: String
    let process: ProcessContext
    let target: String
    let evidence: [String]
    let fingerprint: String
    var decision: Decision?
    let aiAssessment: AiAssessment?

    enum CodingKeys: String, CodingKey {
        case id
        case timestamp
        case severity
        case category
        case title
        case summary
        case process
        case target
        case evidence
        case fingerprint
        case decision
        case aiAssessment = "ai_assessment"
    }
}

struct IpcIncomingMessage: Codable, Sendable {
    let type: String
    let incident: Incident?
}

struct IpcDecisionResponse: Codable, Sendable {
    let type: String
    let incidentId: String
    let decision: Decision

    enum CodingKeys: String, CodingKey {
        case type
        case incidentId = "incident_id"
        case decision
    }
}

struct IpcPongResponse: Codable, Sendable {
    let type: String
    let version: String
}
