// On-demand DNS tools for the card screen (issue 76): private Network cache flush,
// direct queries to the configured resolvers (libresolv, no system cache),
// RFC 7050 NAT64 prefix discovery, CLAT detection, A/AAAA lookups.
// tvOS exposes no way to flush the system mDNSResponder cache, and the
// nw_nat64_* functions have no public header in the SDK, so neither is used.

import Foundation
import Darwin
import Network

struct DirectAnswer: Equatable {
    var address: String
    var ttl: Int
}

struct DirectResult: Equatable {
    var resolver: String
    /// DNS rcode; -1 when there was no answer (timeout, SERVFAIL, bad server).
    var rcode: Int
    var answers: [DirectAnswer]
}

struct NAT64Report: Equatable {
    var prefixes: [String] = []
    var perResolver: [String] = []
    var clat = "нет"
    var note = ""
}

struct LookupRow: Equatable, Identifiable {
    var name: String
    var family: IPFamily
    var system: String
    var direct: [String]

    var id: String { "\(name)/\(family == .v4 ? "A" : "AAAA")" }
    var title: String { "\(name) · \(family == .v4 ? "A" : "AAAA")" }
}

struct LookupReport: Equatable {
    var rows: [LookupRow] = []
    var note = ""
}

enum DNSTools {
    /// One long-lived context for the check's connections, so the flush button has something to flush.
    static let privacyContext = NWParameters.PrivacyContext(description: "atv-net-diag.check")

    static let lookupNames = ["cloudflare.com", "ipv4only.arpa", "ipv4.google.com"]

    static func flushCache() -> String {
        privacyContext.flushCache()
        let time = Date().formatted(date: .omitted, time: .standard)
        return "\(time): сброшен кеш приватного контекста Network, им пользуется Check "
            + "(запрос отправлен, применяется асинхронно). Системный кеш DNS из приложения "
            + "сбросить нельзя; кнопки ниже спрашивают серверы напрямую, мимо него."
    }

    static func discoverNAT64() async -> NAT64Report {
        let (servers, skipped) = plainResolvers()
        var report = NAT64Report(note: skipped)
        let results = await queryAll(servers, name: "ipv4only.arpa", qtype: 28)
        for result in results {
            let found = result.answers.compactMap { nat64Prefix(fromAAAA: $0.address) }
            report.perResolver.append("\(result.resolver): " + (found.first ?? describe(result)))
            for prefix in found where !report.prefixes.contains(prefix) {
                report.prefixes.append(prefix)
            }
        }
        if servers.isEmpty && skipped.isEmpty {
            report.note = "нет серверов DNS"
        }
        let clat = interfaceAddresses().filter { $0.clat }
        if !clat.isEmpty {
            report.clat = clat.map { "\($0.address) (\($0.name))" }.joined(separator: ", ")
        }
        return report
    }

    static func lookup() async -> LookupReport {
        let (servers, skipped) = plainResolvers()
        var jobs: [(Int, String, IPFamily)] = []
        for name in lookupNames {
            jobs.append((jobs.count, name, .v4))
            jobs.append((jobs.count, name, .v6))
        }
        let rows = await withTaskGroup(of: (Int, LookupRow).self) { group in
            for (index, name, family) in jobs {
                group.addTask {
                    async let system = systemLookup(name: name, family: family)
                    let direct = await queryAll(servers, name: name, qtype: family == .v4 ? 1 : 28)
                    let row = LookupRow(
                        name: name,
                        family: family,
                        system: await system,
                        direct: direct.map { "\($0.resolver): \(describe($0))" }
                    )
                    return (index, row)
                }
            }
            var out: [(Int, LookupRow)] = []
            for await item in group { out.append(item) }
            return out.sorted { $0.0 < $1.0 }.map { $0.1 }
        }
        return LookupReport(rows: rows, note: skipped)
    }
}

/// Direct queries are plain UDP/TCP on port 53; DoT resolvers (853) cannot be asked this way.
private func plainResolvers() -> (hosts: [String], skipped: String) {
    let all = loadSystemResolvers()
    let hosts = all.filter { $0.port == 53 }.map { $0.host }
    let skipped = all.filter { $0.port != 53 }.map { "\($0.host):\($0.port)" }
    return (hosts, skipped.isEmpty ? "" : "пропущены, не обычный DNS: " + skipped.joined(separator: ", "))
}

private func queryAll(_ servers: [String], name: String, qtype: Int32) async -> [DirectResult] {
    await withTaskGroup(of: (Int, DirectResult).self) { group in
        for (index, server) in servers.enumerated() {
            group.addTask { (index, await directQuery(resolver: server, name: name, qtype: qtype)) }
        }
        var out: [(Int, DirectResult)] = []
        for await item in group { out.append(item) }
        return out.sorted { $0.0 < $1.0 }.map { $0.1 }
    }
}

/// Blocks inside libresolv for up to a few seconds, so it runs on a global queue.
private func directQuery(resolver: String, name: String, qtype: Int32) async -> DirectResult {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            let raw = resolver.withCString { server in
                name.withCString { host in atv_dns_query(server, 53, host, qtype, 2) }
            }
            guard let raw else {
                continuation.resume(returning: DirectResult(resolver: resolver, rcode: -1, answers: []))
                return
            }
            let text = String(cString: raw)
            free(raw)
            continuation.resume(returning: parseDirect(text, resolver: resolver))
        }
    }
}

private func parseDirect(_ text: String, resolver: String) -> DirectResult {
    var rcode = -1
    var answers: [DirectAnswer] = []
    for line in text.split(whereSeparator: \.isNewline) {
        let parts = line.split(separator: " ")
        guard parts.count == 2 else { continue }
        if parts[0] == "rc" {
            rcode = Int(parts[1]) ?? -1
        } else if let ttl = Int(parts[1]) {
            answers.append(DirectAnswer(address: String(parts[0]), ttl: ttl))
        }
    }
    return DirectResult(resolver: resolver, rcode: rcode, answers: answers)
}

private func describe(_ result: DirectResult) -> String {
    switch result.rcode {
    case -1: return "нет ответа"
    case 3: return "NXDOMAIN"
    case 0: break
    default: return "ошибка DNS \(result.rcode)"
    }
    if result.answers.isEmpty { return "пусто" }
    return result.answers.prefix(3).map { "\($0.address) (TTL \($0.ttl))" }.joined(separator: ", ")
        + (result.answers.count > 3 ? " +\(result.answers.count - 3)" : "")
}

/// System path: getaddrinfo through mDNSResponder and its cache. Abandoned after 6 s if it hangs.
private func systemLookup(name: String, family: IPFamily) async -> String {
    await withCheckedContinuation { continuation in
        let once = OnceFlag()
        let queue = DispatchQueue.global(qos: .userInitiated)
        queue.async {
            var hints = addrinfo()
            hints.ai_family = family == .v4 ? AF_INET : AF_INET6
            hints.ai_socktype = SOCK_STREAM
            var head: UnsafeMutablePointer<addrinfo>?
            let code = getaddrinfo(name, nil, &hints, &head)
            var addresses: [String] = []
            if code == 0 {
                var cursor = head
                while let current = cursor {
                    cursor = current.pointee.ai_next
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(current.pointee.ai_addr, current.pointee.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let text = String(cString: host)
                        if !addresses.contains(text) { addresses.append(text) }
                    }
                }
            }
            if let head { freeaddrinfo(head) }
            let text: String
            if code != 0 {
                text = String(cString: gai_strerror(code))
            } else if addresses.isEmpty {
                text = "пусто"
            } else {
                text = addresses.prefix(3).joined(separator: ", ")
                    + (addresses.count > 3 ? " +\(addresses.count - 3)" : "")
            }
            if once.claim() { continuation.resume(returning: text) }
        }
        queue.asyncAfter(deadline: .now() + 6) {
            if once.claim() { continuation.resume(returning: "нет ответа (6 с)") }
        }
    }
}

/// RFC 7050: an AAAA for ipv4only.arpa embeds 192.0.0.170 or 192.0.0.171 at a position set
/// by the prefix length (RFC 6052). Returns "prefix/length" or nil if it embeds neither.
func nat64Prefix(fromAAAA text: String) -> String? {
    var address = in6_addr()
    guard inet_pton(AF_INET6, text, &address) == 1 else { return nil }
    let bytes = withUnsafeBytes(of: &address) { Array($0) }
    for length in [96, 64, 56, 48, 40, 32] {
        if length < 96 && bytes[8] != 0 { continue }
        let v4 = embeddedV4(bytes, prefixLength: length)
        if v4 == [192, 0, 0, 170] || v4 == [192, 0, 0, 171] {
            var masked = bytes
            for index in (length / 8)..<16 { masked[index] = 0 }
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let ok = masked.withUnsafeBytes { raw in
                inet_ntop(AF_INET6, raw.baseAddress, &out, socklen_t(out.count)) != nil
            }
            return ok ? "\(String(cString: out))/\(length)" : nil
        }
    }
    return nil
}

private func embeddedV4(_ b: [UInt8], prefixLength: Int) -> [UInt8] {
    switch prefixLength {
    case 32: return [b[4], b[5], b[6], b[7]]
    case 40: return [b[5], b[6], b[7], b[9]]
    case 48: return [b[6], b[7], b[9], b[10]]
    case 56: return [b[7], b[9], b[10], b[11]]
    case 64: return [b[9], b[10], b[11], b[12]]
    default: return [b[12], b[13], b[14], b[15]]
    }
}
