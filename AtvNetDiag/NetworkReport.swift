// Check facts for the card screen. Device lines come from the system.
// Cloudflare lines are curl -4 / curl -6 of https://cloudflare.com/cdn-cgi/trace.
// The literal 2606:4700:4700::1111 times out on this network. Issue 64.
// Yandex (issue 87): family-pinned ipv4-internet.yandex.net and
// ipv6-internet.yandex.net GET /api/v0/ip, and yandex.ru GET /internet/region
// with no family pin. Not yandex.ru/internet/api/v0/ip: that returned
// 127.0.0.1 through a VPN. A returned 127.0.0.1 is shown as-is.

import Foundation
import Darwin
import Network
import Security

struct ResolverEndpoint: Equatable {
    var host: String
    var port: Int
}

enum DNSMode: Equatable {
    case plain
    case dot
    case unknown
}

struct InterfaceAddress: Equatable {
    var name: String
    var address: String
    var family: IPFamily
    var linkLocal: Bool
    var clat = false
}

enum IPFamily: Equatable {
    case v4
    case v6
}

struct CheckFacts: Equatable {
    var cloudflareV4 = "—"
    var cloudflareV6 = "—"
    var country = "—"
    var yandexV4 = "—"
    var yandexV6 = "—"
    var yandexRegion = "—"
    var deviceV4 = "—"
    var deviceV6 = "—"
    var dnsServers = "—"
    var router = "—"
    var mode: DNSMode = .unknown
    /// Wall clock when this snapshot finished. Empty until a check completes.
    /// collect() does not set it; ContentView stamps it after collect returns.
    var takenAt = ""

    static let placeholder = CheckFacts()
}

/// Port from the system resolver list. tvOS has no API for a DoH URL or a DDR
/// flag (NEDNSSettingsManager is unavailable), so those pills stay off.
func decideDNSMode(resolvers: [ResolverEndpoint]) -> DNSMode {
    if resolvers.isEmpty {
        return .unknown
    }
    if resolvers.contains(where: { $0.port == 853 }) {
        return .dot
    }
    if resolvers.allSatisfy({ $0.port == 53 }) {
        return .plain
    }
    return .unknown
}

func primaryAddress(_ addresses: [InterfaceAddress], family: IPFamily) -> String {
    let usable = addresses.filter { $0.family == family && !$0.linkLocal }
    let sorted = usable.sorted { lhs, rhs in
        let leftEn = lhs.name.hasPrefix("en")
        let rightEn = rhs.name.hasPrefix("en")
        if leftEn != rightEn { return leftEn }
        if lhs.name != rhs.name { return lhs.name < rhs.name }
        return lhs.address < rhs.address
    }
    return sorted.first?.address ?? "нет"
}

struct TraceHit: Equatable {
    var ip: String?
    var countryCode: String?
}

func parseTrace(_ text: String) -> TraceHit {
    var ip: String?
    var loc: String?
    for line in text.split(whereSeparator: \.isNewline) {
        if line.hasPrefix("ip=") {
            ip = String(line.dropFirst(3))
        } else if line.hasPrefix("loc=") {
            loc = String(line.dropFirst(4))
        }
    }
    return TraceHit(
        ip: ip.flatMap { $0.isEmpty ? nil : $0 },
        countryCode: loc.flatMap { $0.isEmpty ? nil : $0 }
    )
}

func countryName(_ code: String?) -> String {
    guard let code, code.count == 2 else { return "нет" }
    return Locale(identifier: "ru").localizedString(forRegionCode: code) ?? code
}

enum NetworkReport {
    static func collect() async -> CheckFacts {
        let resolvers = loadSystemResolvers()
        let interfaces = interfaceAddresses()
        // Yandex runs with the two traces and the gateway read. Check waits
        // on the slowest call, not the sum.
        async let v4 = fetchTrace(family: .v4)
        async let v6 = fetchTrace(family: .v6)
        async let gateways = readGateways()
        async let yandex4 = yandexGET(host: "ipv4-internet.yandex.net", path: "/api/v0/ip", family: .v4)
        async let yandex6 = yandexGET(host: "ipv6-internet.yandex.net", path: "/api/v0/ip", family: .v6)
        async let yandexRegionBody = yandexGET(host: "yandex.ru", path: "/internet/region", family: nil)
        let hit4 = await v4
        let hit6 = await v6
        let servers = resolvers.map { resolver in
            resolver.port == 53 ? resolver.host : "\(resolver.host):\(resolver.port)"
        }.joined(separator: " · ")
        return CheckFacts(
            cloudflareV4: hit4.ip ?? "нет",
            cloudflareV6: hit6.ip ?? "нет",
            country: countryName(hit4.countryCode ?? hit6.countryCode),
            yandexV4: yandexQuotedString(await yandex4),
            yandexV6: yandexQuotedString(await yandex6),
            yandexRegion: yandexRegionName(await yandexRegionBody),
            deviceV4: primaryAddress(interfaces, family: .v4),
            deviceV6: primaryAddress(interfaces, family: .v6),
            dnsServers: servers.isEmpty ? "нет" : servers,
            router: (await gateways).first ?? "нет",
            mode: decideDNSMode(resolvers: resolvers)
        )
    }
}

private let traceRequest = Data("GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n".utf8)

private func fetchTrace(family: IPFamily) async -> TraceHit {
    let version: NWProtocolIP.Options.Version = family == .v4 ? .v4 : .v6
    let tls = NWProtocolTLS.Options()
    sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
    let parameters = NWParameters(tls: tls)
    parameters.setPrivacyContext(DNSTools.privacyContext)
    guard let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options else {
        return TraceHit(ip: nil, countryCode: nil)
    }
    ip.version = version
    let connection = NWConnection(host: "cloudflare.com", port: 443, using: parameters)
    return await withCheckedContinuation { continuation in
        let queue = DispatchQueue(label: "atv-net-diag.trace")
        let once = OnceFlag()
        var buffer = Data()
        let finish: (TraceHit) -> Void = { hit in
            guard once.claim() else { return }
            connection.cancel()
            continuation.resume(returning: hit)
        }
        func receive() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let data { buffer.append(data) }
                if let hit = traceHitIfReady(buffer, family: family, complete: isComplete || error != nil) {
                    finish(hit)
                    return
                }
                if isComplete || error != nil {
                    finish(TraceHit(ip: nil, countryCode: nil))
                    return
                }
                receive()
            }
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: traceRequest, completion: .contentProcessed { error in
                    if error != nil {
                        finish(TraceHit(ip: nil, countryCode: nil))
                        return
                    }
                    receive()
                })
            case .failed, .cancelled:
                finish(TraceHit(ip: nil, countryCode: nil))
            default:
                break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 8) {
            finish(TraceHit(ip: nil, countryCode: nil))
        }
    }
}

// One HTTP/1.1 GET for the three Yandex calls. ALPN is http/1.1 only, same as
// fetchTrace, so the reply is not an h2 frame. family nil leaves the route unpinned.
private func yandexGET(host: String, path: String, family: IPFamily?) async -> String? {
    let tls = NWProtocolTLS.Options()
    sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
    let parameters = NWParameters(tls: tls)
    parameters.setPrivacyContext(DNSTools.privacyContext)
    if let family {
        guard let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options else {
            return nil
        }
        ip.version = family == .v4 ? .v4 : .v6
    }
    let request = Data(
        "GET \(path) HTTP/1.1\r\nHost: \(host)\r\nReferer: https://yandex.ru/internet/\r\nOrigin: https://yandex.ru\r\nConnection: close\r\n\r\n".utf8
    )
    let connection = NWConnection(host: NWEndpoint.Host(host), port: 443, using: parameters)
    return await withCheckedContinuation { continuation in
        let queue = DispatchQueue(label: "atv-net-diag.yandex")
        let once = OnceFlag()
        var buffer = Data()
        let finish: (String?) -> Void = { body in
            guard once.claim() else { return }
            connection.cancel()
            continuation.resume(returning: body)
        }
        func receive() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let data { buffer.append(data) }
                let ended = isComplete || error != nil
                switch httpBodyIfReady(buffer, complete: ended) {
                case .waiting:
                    if ended {
                        finish(nil)
                    } else {
                        receive()
                    }
                case .finished(let body):
                    finish(body)
                }
            }
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: request, completion: .contentProcessed { error in
                    if error != nil {
                        finish(nil)
                        return
                    }
                    receive()
                })
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 8) {
            finish(nil)
        }
    }
}

/// Body of /api/v0/ip is one JSON string, quotes included. 127.0.0.1 is kept.
private func yandexQuotedString(_ body: String?) -> String {
    guard let body, let data = body.data(using: .utf8),
          let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? String else {
        return "нет"
    }
    return value
}

/// Body of /internet/region is JSON with a name string. Missing name is «нет».
private func yandexRegionName(_ body: String?) -> String {
    guard let body, let data = body.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let name = object["name"] as? String,
          !name.isEmpty else {
        return "нет"
    }
    return name
}

private enum ReadyBody {
    case waiting
    case finished(String?)
}

private func httpBodyIfReady(_ data: Data, complete: Bool) -> ReadyBody {
    guard let marker = indexOfCRLFCRLF(data) else {
        return complete ? .finished(nil) : .waiting
    }
    let bodyStart = data.index(marker, offsetBy: 4)
    let headData = data[data.startIndex..<marker]
    let bodyData = data[bodyStart..<data.endIndex]
    guard let head = String(data: headData, encoding: .utf8) else {
        return complete ? .finished(nil) : .waiting
    }
    guard head.hasPrefix("HTTP/1.") else { return .finished(nil) }
    let statusLine = head.prefix { $0 != "\n" && $0 != "\r" }
    let fields = statusLine.split(separator: " ")
    guard fields.count >= 2, fields[1] == "200" else { return .finished(nil) }

    if headerValue(head, "Transfer-Encoding")?.lowercased().contains("chunked") == true {
        switch decodeChunks(Data(bodyData)) {
        case .waiting:
            return complete ? .finished(nil) : .waiting
        case .failed:
            return .finished(nil)
        case .done(let bytes):
            return .finished(String(data: bytes, encoding: .utf8))
        }
    }
    if let lengthText = headerValue(head, "Content-Length"), let length = Int(lengthText), length >= 0 {
        if bodyData.count < length {
            return complete ? .finished(nil) : .waiting
        }
        return .finished(String(data: bodyData.prefix(length), encoding: .utf8))
    }
    if complete {
        return .finished(String(data: bodyData, encoding: .utf8))
    }
    return .waiting
}

private func headerValue(_ head: String, _ name: String) -> String? {
    for line in head.split(separator: "\r\n").dropFirst() {
        guard let colon = line.firstIndex(of: ":") else { continue }
        let key = line[..<colon]
        if key.caseInsensitiveCompare(name) == .orderedSame {
            return line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
    }
    return nil
}

private func indexOfCRLFCRLF(_ data: Data) -> Data.Index? {
    guard data.count >= 4 else { return nil }
    var index = data.startIndex
    let limit = data.index(data.endIndex, offsetBy: -3)
    while index < limit {
        if data[index] == 13,
           data[data.index(index, offsetBy: 1)] == 10,
           data[data.index(index, offsetBy: 2)] == 13,
           data[data.index(index, offsetBy: 3)] == 10 {
            return index
        }
        index = data.index(after: index)
    }
    return nil
}

private enum ChunkDecode {
    case waiting
    case failed
    case done(Data)
}

private func decodeChunks(_ data: Data) -> ChunkDecode {
    var cursor = data.startIndex
    var out = Data()
    while cursor < data.endIndex {
        guard let line = crlfRange(in: data, from: cursor) else { return .waiting }
        let sizeData = data[cursor..<line.lowerBound]
        guard let sizeText = String(data: sizeData, encoding: .utf8) else { return .failed }
        let hex = sizeText.split(separator: ";", maxSplits: 1)[0].trimmingCharacters(in: .whitespaces)
        guard let size = Int(hex, radix: 16), size >= 0 else { return .failed }
        cursor = line.upperBound
        if size == 0 { return .done(out) }
        guard data.distance(from: cursor, to: data.endIndex) >= size + 2 else { return .waiting }
        let chunkEnd = data.index(cursor, offsetBy: size)
        let cr = data.index(after: chunkEnd)
        guard data[chunkEnd] == 13, data[cr] == 10 else { return .failed }
        out.append(data[cursor..<chunkEnd])
        cursor = data.index(after: cr)
    }
    return .waiting
}

private func crlfRange(in data: Data, from start: Data.Index) -> Range<Data.Index>? {
    var index = start
    while index < data.endIndex {
        let next = data.index(after: index)
        if data[index] == 13, next < data.endIndex, data[next] == 10 {
            return index..<data.index(after: next)
        }
        index = next
    }
    return nil
}

private func traceHitIfReady(_ data: Data, family: IPFamily, complete: Bool) -> TraceHit? {
    guard let text = String(data: data, encoding: .utf8),
          let split = text.range(of: "\r\n\r\n") else { return nil }
    let head = text[..<split.lowerBound]
    guard head.hasPrefix("HTTP/1.") else { return complete ? TraceHit(ip: nil, countryCode: nil) : nil }
    guard head.contains(" 200 ") else { return TraceHit(ip: nil, countryCode: nil) }
    let hit = parseTrace(String(text[split.upperBound...]))
    let ipReady = hit.ip.map { ipMatches($0, family: family) } ?? false
    if ipReady && hit.countryCode != nil {
        return hit
    }
    if complete {
        guard let ip = hit.ip, ipMatches(ip, family: family) else {
            return TraceHit(ip: nil, countryCode: hit.countryCode)
        }
        return TraceHit(ip: ip, countryCode: hit.countryCode)
    }
    return nil
}

private func ipMatches(_ ip: String, family: IPFamily) -> Bool {
    ip.withCString { pointer in
        if family == .v4 {
            var address = in_addr()
            return inet_pton(AF_INET, pointer, &address) == 1
        }
        var address = in6_addr()
        return inet_pton(AF_INET6, pointer, &address) == 1
    }
}

func loadSystemResolvers() -> [ResolverEndpoint] {
    guard let raw = atv_resolver_lines() else { return [] }
    defer { free(raw) }
    return String(cString: raw).split(whereSeparator: \.isNewline).compactMap { line in
        let parts = line.split(separator: " ")
        guard parts.count == 2, let port = Int(parts[1]), (1...65535).contains(port) else {
            return nil
        }
        return ResolverEndpoint(host: String(parts[0]), port: port)
    }
}

func interfaceAddresses() -> [InterfaceAddress] {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0, let head else { return [] }
    defer { freeifaddrs(head) }
    var found: [InterfaceAddress] = []
    var cursor: UnsafeMutablePointer<ifaddrs>? = head
    while let current = cursor {
        cursor = current.pointee.ifa_next
        let flags = current.pointee.ifa_flags
        if flags & UInt32(IFF_UP) == 0 { continue }
        if flags & UInt32(IFF_LOOPBACK) != 0 { continue }
        guard let addr = current.pointee.ifa_addr else { continue }
        guard let parsed = interfaceAddress(addr) else { continue }
        let name = current.pointee.ifa_name.map { String(cString: $0) } ?? ""
        found.append(InterfaceAddress(
            name: name,
            address: parsed.address,
            family: parsed.family,
            linkLocal: parsed.linkLocal,
            clat: parsed.clat
        ))
    }
    return found
}

private func interfaceAddress(_ addr: UnsafePointer<sockaddr>) -> (address: String, family: IPFamily, linkLocal: Bool, clat: Bool)? {
    switch addr.pointee.sa_family {
    case sa_family_t(AF_INET):
        var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &sin.sin_addr, &buffer, socklen_t(buffer.count)) != nil else {
            return nil
        }
        return (String(cString: buffer), .v4, isIPv4LinkLocal(sin.sin_addr), isCLATAddress(sin.sin_addr))
    case sa_family_t(AF_INET6):
        var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &sin6.sin6_addr, &buffer, socklen_t(buffer.count)) != nil else {
            return nil
        }
        return (String(cString: buffer), .v6, isIPv6LinkLocal(sin6.sin6_addr), false)
    default:
        return nil
    }
}

private func isIPv4LinkLocal(_ addr: in_addr) -> Bool {
    let raw = UInt32(bigEndian: addr.s_addr)
    return (raw & 0xFFFF_0000) == 0xA9FE_0000
}

/// RFC 7335 IPv4 service continuity prefix 192.0.0.0/29, where a 464XLAT CLAT address lives.
private func isCLATAddress(_ addr: in_addr) -> Bool {
    (UInt32(bigEndian: addr.s_addr) & 0xFFFF_FFF8) == 0xC000_0000
}

private func isIPv6LinkLocal(_ addr: in6_addr) -> Bool {
    withUnsafeBytes(of: addr) { bytes in
        bytes.count >= 2 && bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
    }
}

private func readGateways() async -> [String] {
    await withCheckedContinuation { continuation in
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "atv-net-diag.gateways")
        let once = OnceFlag()
        let finish: ([String]) -> Void = { hosts in
            guard once.claim() else { return }
            monitor.cancel()
            continuation.resume(returning: hosts)
        }
        monitor.pathUpdateHandler = { path in
            finish(path.gateways.map(gatewayHost))
        }
        monitor.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 3) {
            finish([])
        }
    }
}

private func gatewayHost(_ endpoint: NWEndpoint) -> String {
    switch endpoint {
    case .hostPort(let host, _):
        return hostText(host)
    case .service(let name, let type, let domain, _):
        return "\(name).\(type).\(domain)"
    case .unix(let path):
        return path
    case .url(let url):
        return url.absoluteString
    case .opaque:
        return endpoint.debugDescription
    @unknown default:
        return endpoint.debugDescription
    }
}

private func hostText(_ host: NWEndpoint.Host) -> String {
    switch host {
    case .name(let name, _):
        return name
    case .ipv4(let address):
        return numericIP(address.rawValue, family: AF_INET) ?? address.debugDescription
    case .ipv6(let address):
        return numericIP(address.rawValue, family: AF_INET6) ?? address.debugDescription
    @unknown default:
        return host.debugDescription
    }
}

private func numericIP(_ data: Data, family: Int32) -> String? {
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    let ok = data.withUnsafeBytes { raw -> Bool in
        guard let base = raw.baseAddress else { return false }
        return inet_ntop(family, base, &buffer, socklen_t(buffer.count)) != nil
    }
    guard ok else { return nil }
    return String(cString: buffer)
}

final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
