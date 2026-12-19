import Foundation

/// Connects outbound to the self-hosted gateway over a plain WebSocket and
/// bridges framed HTTP requests into the in-process handler. Media UDP is
/// handled natively by the host ICE stack talking to the gateway relay.
actor GatewayClient {
    private unowned let server: HostHTTPServer
    private let url: String
    private let token: String
    private let dialIP: String?
    private var ws: GatewayWSConnection?
    private var running = false
    private var authed = false
    private var stopped = false
    private var pending: [UInt32: PendingBridgeRequest] = [:]
    private var nextID: UInt32 = 0
    private let inboundStream: AsyncStream<Data>
    private let inboundContinuation: AsyncStream<Data>.Continuation

    private struct PendingBridgeRequest {
        var meta: [String: Any] = [:]
        var body = Data()
    }

    init(server: HostHTTPServer, url: String, token: String, dialIP: String? = nil) {
        self.server = server
        self.url = url
        self.token = token
        self.dialIP = dialIP
        let (stream, cont) = AsyncStream.makeStream(of: Data.self)
        self.inboundStream = stream
        self.inboundContinuation = cont
    }

    nonisolated func start() {
        let stream = inboundStream
        Task { [weak self] in
            for await data in stream {
                guard let self else { break }
                await self.handleMessage(data)
            }
        }
        Task { await self.run() }
    }

    nonisolated func stop() {
        Task { await self.markStopped() }
    }

    func markStopped() {
        stopped = true
        ws?.close()
        ws = nil
    }

    func isConnectedNow() -> Bool {
        authed && ws != nil
    }

    private func run() async {
        guard !running, !stopped else { return }
        running = true
        defer { running = false }
        var backoffNs: UInt64 = 1_000_000_000
        while true {
            if stopped { return }
            let started = Date()
            do {
                try await connectOnce()
            } catch {
                NSLog("GatewayClient: session error: %@", error.localizedDescription)
            }
            let lived = Date().timeIntervalSince(started)
            if lived > 60 { backoffNs = 1_000_000_000 }
            try? await Task.sleep(nanoseconds: backoffNs)
            if stopped { return }
            backoffNs = min(backoffNs * 2, 30_000_000_000)
        }
    }

    private func connectOnce() async throws {
        guard !stopped else { throw URLError(.cancelled) }
        authed = false
        pending.removeAll()
        var base = url.hasSuffix("/") ? String(url.dropLast()) : url
        guard var comps = URLComponents(string: base) else { throw URLError(.badURL) }
        let port = comps.port ?? 80
        if let dialIP, !dialIP.isEmpty { comps.host = dialIP }
        let dialHost = comps.host ?? "127.0.0.1"
        base = comps.url?.absoluteString ?? base
        let path = "/__agent?token=\(token)"

        let wsConn = GatewayWSConnection(host: dialHost, port: UInt16(port), path: path,
            onOpen: { [weak self] in
                guard let self else { return }
                Task { await self.sendAuth() }
            },
            onMessage: { [inboundContinuation] data in
                inboundContinuation.yield(data)
            },
            onClose: { [weak self] error in
                guard let self else { return }
                Task { await self.sessionClosed(error) }
            }
        )
        ws = wsConn
        NSLog("GatewayClient: dialing %@ (via %@)", base, dialHost)
        wsConn.start()
        // Park until the session closes; reconnect loop handles the rest.
        while ws != nil, !stopped {
            try await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    private func sessionClosed(_ error: Error?) {
        if let error {
            NSLog("GatewayClient: session error: %@", error.localizedDescription)
        }
        ws = nil
        authed = false
        Gateway.setConnectedFlag(false)
        pending.removeAll()
    }

    private func sendAuth() {
        guard let data = try? JSONSerialization.data(withJSONObject: ["token": token]) else { return }
        ws?.sendText(data)
    }

    private func handleMessage(_ data: Data) async {
        if !authed {
            guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  obj["ok"] as? Bool == true,
                  let udp = obj["udp"] as? String else {
                NSLog("GatewayClient: handshake rejected")
                await sessionClosed(nil)
                ws?.close()
                return
            }
            authed = true
            Gateway.setConnectedFlag(true)
            NSLog("GatewayClient: authed, relay endpoint %@", udp)
            return
        }
        guard data.count >= 9 else { return }
        let id = readU32(data, 0)
        let ft = data[4]
        let ln = Int(readU32(data, 5))
        guard 9 + ln <= data.count else { return }
        let payload = data.subdata(in: 9..<(9 + ln))
        switch ft {
        case 1:
            if let obj = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] {
                var req = pending[id] ?? PendingBridgeRequest()
                req.meta = obj
                pending[id] = req
            }
        case 2:
            var req = pending[id] ?? PendingBridgeRequest()
            req.body.append(payload)
            pending[id] = req
        case 3:
            guard let req = pending[id] else { return }
            pending[id] = nil
            let metaSnapshot = req.meta
            let bodySnapshot = req.body
            Task { [weak self] in
                await self?.runBridgeRequest(id: id, meta: metaSnapshot, body: bodySnapshot)
            }
        default:
            break
        }
    }

    private func runBridgeRequest(id: UInt32, meta: [String: Any], body: Data) async {
        let method = meta["method"] as? String ?? "GET"
        let fullPath = meta["path"] as? String ?? "/"
        let headers = meta["headers"] as? [String: String] ?? [:]
        let clientIP = meta["clientIP"] as? String ?? "127.0.0.1"
        do {
            let resp = try await server.gatewayDirectCall(
                method: method,
                fullPath: fullPath,
                headers: headers,
                clientIP: clientIP,
                body: body,
            )
            await sendResponse(id: id, response: resp)
        } catch {
            NSLog("GatewayClient: bridge request failed: %@", error.localizedDescription)
        }
    }

    func announceViewerUfrag(_ ufrag: String) {
        let payload = try? JSONSerialization.data(withJSONObject: ["viewerUfrag": ufrag])
        guard let payload else { return }
        sendFrame(id: 0, type: 7, payload: payload)
    }

    private func sendResponse(id: UInt32, response: HostResponse) {
        var headerMap: [String: String] = [:]
        for (k, v) in response.headers { headerMap[k] = v }
        let metaObj: [String: Any] = ["status": response.status, "headers": headerMap]
        if let meta = try? JSONSerialization.data(withJSONObject: metaObj) {
            sendFrame(id: id, type: 4, payload: meta)
        }
        let chunk = 256 * 1024
        var offset = 0
        if response.body.isEmpty {
            sendFrame(id: id, type: 5, payload: Data())
        }
        while offset < response.body.count {
            let e = min(offset + chunk, response.body.count)
            sendFrame(id: id, type: 5, payload: response.body.subdata(in: offset..<e))
            offset = e
        }
        sendFrame(id: id, type: 6, payload: Data())
    }

    private func sendFrame(id: UInt32, type: UInt8, payload: Data) {
        var frame = Data(capacity: 9 + payload.count)
        appendU32(&frame, id)
        frame.append(type)
        appendU32(&frame, UInt32(payload.count))
        frame.append(payload)
        ws?.sendBinary(frame)
    }

    private func appendU32(_ data: inout Data, _ value: UInt32) {
        var v = value.bigEndian
        withUnsafeBytes(of: v) { data.append(contentsOf: $0) }
    }

    private func readU32(_ data: Data, _ offset: Int) -> UInt32 {
        let start = data.index(data.startIndex, offsetBy: offset)
        var v: UInt32 = 0
        var shift = 24
        for idx in start..<(data.index(start, offsetBy: 4)) {
            v |= UInt32(data[idx]) << UInt32(shift)
            shift -= 8
        }
        return v
    }
}
