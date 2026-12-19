import Foundation
import Network

/// Minimal RFC6455 WebSocket client over NWConnection (IP-direct, no system
/// proxy involvement). Emits one callback per complete message; handles ping
/// and fragmented server messages.
final class GatewayWSConnection {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "gateway.ws")
    private var pingTimer: DispatchSourceTimer?
    private var rxBuffer = Data()
    private var handshakeDone = false
    private var fragments: [UInt8] = []
    private var fragmentsOpcode: UInt8 = 0

    var onOpen: (() -> Void)?
    var onMessage: ((Data) -> Void)?
    var onClose: ((Error?) -> Void)?

    init(host: String, port: UInt16, path: String,
         onOpen: (() -> Void)? = nil,
         onMessage: ((Data) -> Void)? = nil,
         onClose: ((Error?) -> Void)? = nil) {
        self.onOpen = onOpen
        self.onMessage = onMessage
        self.onClose = onClose
        let endpoint = NWEndpoint.Host(host)
        connection = NWConnection(host: endpoint, port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.sendHandshake(host: host, path: path)
            case .failed(let error):
                self?.onClose?(error)
            case .cancelled:
                self?.onClose?(nil)
            default:
                break
            }
        }
    }

    func start() {
        connection.start(queue: queue)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 20, repeating: 20)
        timer.setEventHandler { [weak self] in
            self?.sendRaw(opcode: 0x9, payload: [], fin: true)
        }
        timer.resume()
        pingTimer = timer
    }

    func close() {
        pingTimer?.cancel()
        pingTimer = nil
        connection.cancel()
    }

    private func sendHandshake(host: String, path: String) {
        let key = Data((0..<16).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
        let p = path.hasPrefix("/") ? path : "/" + path
        let req = "GET \(p) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "Sec-WebSocket-Key: \(key)\r\n"
            + "Sec-WebSocket-Version: 13\r\n"
            + "\r\n"
        connection.send(content: req.data(using: .utf8), completion: .contentProcessed { _ in })
        receiveLoop()
    }

    private func receiveLoop() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 262144) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.rxBuffer.append(data)
                self.parseBuffer()
            }
            if error == nil && !isComplete {
                self.receiveLoop()
            } else {
                self.pingTimer?.cancel()
                self.pingTimer = nil
                self.onClose?(error)
            }
        }
    }

    private func parseBuffer() {
        if !handshakeDone {
            guard let range = rxBuffer.range(of: Data("\r\n\r\n".utf8)) else { return }
            let header = String(data: rxBuffer[..<range.lowerBound], encoding: .utf8) ?? ""
            rxBuffer.removeSubrange(..<range.upperBound)
            if header.contains(" 101") {
                handshakeDone = true
                DispatchQueue.main.async { self.onOpen?() }
            } else {
                onClose?(URLError(.badServerResponse))
                connection.cancel()
                return
            }
        }
        while let frame = tryParseFrame() {
            handleFrame(frame)
        }
    }

    private struct WSFrame {
        var opcode: UInt8
        var fin: Bool
        var payload: [UInt8]
    }

    private func tryParseFrame() -> WSFrame? {
        let b = [UInt8](rxBuffer)
        guard b.count >= 2 else { return nil }
        let fin = (b[0] & 0x80) != 0
        let opcode = b[0] & 0x0F
        let masked = (b[1] & 0x80) != 0
        var len = Int(b[1] & 0x7F)
        var offset = 2
        if len == 126 {
            guard b.count >= offset + 2 else { return nil }
            len = (Int(b[offset]) << 8) | Int(b[offset + 1])
            offset += 2
        } else if len == 127 {
            guard b.count >= offset + 8 else { return nil }
            len = 0
            for i in 0..<8 { len = (len << 8) | Int(b[offset + i]) }
            offset += 8
        }
        if masked { offset += 4 } // server frames are never masked
        guard b.count >= offset + len else { return nil }
        rxBuffer.removeSubrange(0..<(offset + len))
        return WSFrame(opcode: opcode, fin: fin, payload: Array(b[offset..<(offset + len)]))
    }

    private func handleFrame(_ f: WSFrame) {
        switch f.opcode {
        case 0x1, 0x2: // text / binary
            var assembled = f.payload
            if !f.fin {
                fragments = f.payload
                fragmentsOpcode = f.opcode
                return
            }
            if !fragments.isEmpty {
                assembled = fragments + f.payload
                fragments = []
            }
            DispatchQueue.main.async { self.onMessage?(Data(assembled)) }
        case 0x0: // continuation
            fragments.append(contentsOf: f.payload)
            if f.fin {
                let data = Data(fragments)
                fragments = []
                DispatchQueue.main.async { self.onMessage?(data) }
            }
        case 0x9: // ping
            sendRaw(opcode: 0xA, payload: f.payload, fin: true)
        case 0x8: // close
            onClose?(nil)
            connection.cancel()
        default:
            break
        }
    }

    func sendBinary(_ payload: Data) {
        sendRaw(opcode: 0x2, payload: [UInt8](payload), fin: true)
    }

    func sendText(_ payload: Data) {
        sendRaw(opcode: 0x1, payload: [UInt8](payload), fin: true)
    }

    private func sendRaw(opcode: UInt8, payload: [UInt8], fin: Bool) {
        var frame: [UInt8] = [(fin ? 0x80 : 0) | opcode]
        let maskBit: UInt8 = 0x80
        if payload.count < 126 {
            frame.append(maskBit | UInt8(payload.count))
        } else if payload.count <= 0xFFFF {
            frame.append(maskBit | 126)
            frame.append(UInt8((payload.count >> 8) & 0xFF))
            frame.append(UInt8(payload.count & 0xFF))
        } else {
            frame.append(maskBit | 127)
            let n = UInt64(payload.count)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((n >> UInt64(shift)) & 0xFF))
            }
        }
        let key = (0..<4).map { _ in UInt8.random(in: 0...255) }
        frame.append(contentsOf: key)
        for i in 0..<payload.count {
            frame.append(payload[i] ^ key[i % 4])
        }
        connection.send(content: Data(frame), completion: .contentProcessed { _ in })
    }
}