import Foundation

struct GatewayConfig: Equatable, Sendable {
    var enabled: Bool = false
    var url: String = ""
    var token: String = ""
    var dialIP: String = ""
    var relayPort: Int = 40000

    var host: String? {
        guard let u = URL(string: url), let h = u.host, !h.isEmpty else { return nil }
        return h
    }

    static func dictionary(from config: GatewayConfig) -> [String: Any] {
        ["enabled": config.enabled, "url": config.url, "token": config.token, "dialIP": config.dialIP, "relayPort": config.relayPort]
    }

    static func from(dictionary dict: [String: Any]) -> GatewayConfig? {
        guard let sub = dict["gateway"] as? [String: Any] else { return nil }
        var c = GatewayConfig()
        c.enabled = sub["enabled"] as? Bool ?? false
        c.url = sub["url"] as? String ?? ""
        c.token = sub["token"] as? String ?? ""
        c.dialIP = sub["dialIP"] as? String ?? ""
        c.relayPort = sub["relayPort"] as? Int ?? 40000
        return c
    }

    static func load() -> GatewayConfig {
        GatewayConfig.from(dictionary: SettingsStore.readDictionary()) ?? GatewayConfig()
    }

    static func save(_ config: GatewayConfig) throws {
        try SettingsStore.update { root in
            root["gateway"] = dictionary(from: config)
        }
    }

    static func loadEnabled() -> Bool {
        load().enabled
    }
}

enum Gateway {
    private static let lock = NSLock()
    private static var connectedFlag = false

    static func setConnectedFlag(_ value: Bool) {
        lock.lock()
        defer { lock.unlock() }
        connectedFlag = value
    }

    static func isConnectedFlag() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return connectedFlag
    }
    private static var resolveCache: (host: String, ip: String, at: Date)?
    private static let cacheTTL: TimeInterval = 600

    static func resolvedRelayIP() -> String? {
        let cfg = GatewayConfig.load()
        guard cfg.enabled, let host = cfg.host else { return nil }
        return resolvedRelayIP(forHost: host)
    }

    static func resolvedRelayIP(forHost host: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        if let c = resolveCache, c.host == host, Date().timeIntervalSince(c.at) < cacheTTL {
            return c.ip
        }
        guard let ip = lookupIPv4(host) else { return nil }
        resolveCache = (host, ip, Date())
        return ip
    }

    private static func lookupIPv4(_ host: String) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var infoOut: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &infoOut)
        guard status == 0, let first = infoOut else { return nil }
        defer { freeaddrinfo(infoOut) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor {
            guard let saPtr = current.pointee.ai_addr else { continue }
            let sa = saPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            if Int32(sa.sin_family) != AF_INET { continue }
            var ip = in_addr()
            ip.s_addr = sa.sin_addr.s_addr
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            _ = withUnsafePointer(to: &ip) { ipPtr in
                inet_ntop(AF_INET, ipPtr, &buf, socklen_t(INET_ADDRSTRLEN))
            }
            return String(cString: buf)
            cursor = current.pointee.ai_next
        }
        return nil
    }

    /// Rewrites the first UDP candidate in an SDP to the gateway relay and drops
    /// the rest, so the host ICE stack talks to the gateway directly. Returns
    /// the input unchanged when the gateway is disabled or unresolvable.
    static func relaySDP(_ sdp: String) -> String {
        let cfg = GatewayConfig.load()
        guard cfg.enabled, let host = cfg.host, let ip = resolvedRelayIP(forHost: host) else {
            return sdp
        }
        let port = cfg.relayPort
        var lines = sdp.components(separatedBy: "\n")
        var replaced = false
        for idx in lines.indices {
            var line = lines[idx]
            if line.hasSuffix("\r") { line.removeLast() }
            guard line.hasPrefix("a=candidate:") else { continue }
            var parts = line.components(separatedBy: " ")
            guard parts.count >= 6, parts[2].lowercased() == "udp" else { continue }
            if replaced {
                lines[idx] = ""
                continue
            }
            parts[4] = ip
            parts[5] = String(port)
            lines[idx] = parts.joined(separator: " ")
            replaced = true
        }
        let body = replaced ? lines.joined(separator: "\n") : sdp
        return body
    }

    private static let ufragLock = NSLock()
    private static var ufragHandler: ((String) -> Void)?

    static func setViewerUfragHandler(_ handler: ((String) -> Void)?) {
        ufragLock.lock()
        defer { ufragLock.unlock() }
        ufragHandler = handler
    }

    static func announceViewerUfrag(_ ufrag: String) {
        ufragLock.lock()
        let handler = ufragHandler
        ufragLock.unlock()
        handler?(ufrag)
    }
}
