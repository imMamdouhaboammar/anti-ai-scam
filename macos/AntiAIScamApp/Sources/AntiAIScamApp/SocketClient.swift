import Darwin
import Foundation

final class UnixSocketServer: @unchecked Sendable {
    private let socketPath: String
    private let queue = DispatchQueue(label: "com.anti-ai-scam.ipc.server", qos: .userInitiated)
    private var serverFd: Int32 = -1
    private var running = false
    private let onIncident: @Sendable (Incident, @escaping @Sendable (Decision) -> Void) -> Void

    init(
        socketPath: String,
        onIncident: @escaping @Sendable (Incident, @escaping @Sendable (Decision) -> Void) -> Void
    ) {
        self.socketPath = socketPath
        self.onIncident = onIncident
    }

    func start() {
        queue.async { [weak self] in
            self?.runLoop()
        }
    }

    func stop() {
        running = false
        if serverFd >= 0 {
            close(serverFd)
            serverFd = -1
        }
        unlink(socketPath)
    }

    private func runLoop() {
        let dir = (socketPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        unlink(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        serverFd = fd

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = socketPath.utf8CString
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            close(fd)
            return
        }

        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                for i in 0..<pathBytes.count {
                    dst[i] = pathBytes[i]
                }
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0, listen(fd, 16) == 0 else {
            close(fd)
            return
        }
        chmod(socketPath, 0o600)

        running = true
        while running {
            let clientFd = accept(fd, nil, nil)
            if clientFd < 0 {
                continue
            }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleClient(fd: clientFd)
            }
        }
    }

    private func handleClient(fd: Int32) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            buffer.append(chunk, count: n)
            if chunk[0..<n].contains(UInt8(ascii: "\n")) {
                break
            }
        }

        guard let line = String(data: buffer, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let data = line.data(using: .utf8),
              let msg = try? JSONDecoder().decode(IpcIncomingMessage.self, from: data)
        else {
            close(fd)
            return
        }

        if msg.type == "ping" {
            let pong = IpcPongResponse(type: "pong", version: "0.2.0")
            sendJson(pong, to: fd)
            close(fd)
            return
        }

        guard msg.type == "prompt_decision", let incident = msg.incident else {
            close(fd)
            return
        }

        let semaphore = DispatchSemaphore(value: 0)
        final class DecisionBox: @unchecked Sendable {
            var value: Decision = .block
        }
        let box = DecisionBox()

        onIncident(incident) { chosen in
            box.value = chosen
            semaphore.signal()
        }

        _ = semaphore.wait(timeout: .now() + 60)
        let response = IpcDecisionResponse(
            type: "decision_made",
            incidentId: incident.id,
            decision: box.value
        )
        sendJson(response, to: fd)
        close(fd)
    }

    private func sendJson<T: Encodable>(_ value: T, to fd: Int32) {
        guard var encoded = try? JSONEncoder().encode(value) else { return }
        encoded.append(UInt8(ascii: "\n"))
        encoded.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = write(fd, base, encoded.count)
        }
    }
}
