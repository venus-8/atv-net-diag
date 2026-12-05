import SwiftUI

struct ContentView: View {
    @State private var facts = CheckFacts.placeholder
    @State private var isChecking = false
    @State private var flushText: String?
    @State private var nat64: NAT64Report?
    @State private var lookup: LookupReport?
    @State private var isDiscovering = false
    @State private var isLooking = false

    var body: some View {
        content
            .background(Color.black)
            .task { await runCheck() }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 28) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Сеть")
                    .font(.system(size: 52, weight: .bold))
                Text(appVersionText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            // One row, none disabled. A disabled button leaves the tvOS focus
            // system, and defaultFocus pinned the remote on Check (issue 81).
            HStack(spacing: 24) {
                Button("Check") {
                    Task { await runCheck() }
                }
                Button("Сбросить DNS") {
                    flushText = DNSTools.flushCache()
                }
                Button("NAT64 / CLAT") {
                    Task { await runDiscovery() }
                }
                Button("Запросить имена") {
                    Task { await runLookup() }
                }
                if isChecking || isDiscovering || isLooking {
                    ProgressView()
                        .focusable(false)
                }
            }

            if !facts.takenAt.isEmpty {
                Text("\(facts.takenAt): Check")
                    .font(.system(size: 28))
                    .foregroundStyle(Color(white: 0.82))
            }

            if let flushText {
                Text(flushText)
                    .font(.system(size: 28))
                    .foregroundStyle(Color(white: 0.82))
            }

            // Names and NAT64 take this slot. They used to append under a
            // ScrollView, which is what the remote scrolled to (issue 87).
            if let lookup {
                lookupCard(lookup)
            } else if let nat64 {
                nat64Card(nat64)
            } else {
                HStack(alignment: .top, spacing: 24) {
                    factCard("Cloudflare") {
                        factRow("IPv4", facts.cloudflareV4)
                        factRow("IPv6", facts.cloudflareV6)
                        factRow("Страна", facts.country)
                    }
                    factCard("Яндекс") {
                        factRow("IPv4", facts.yandexV4)
                        factRow("IPv6", facts.yandexV6)
                        factRow("Регион", facts.yandexRegion)
                    }
                    factCard("Приставка") {
                        factRow("IPv4", facts.deviceV4)
                        factRow("IPv6", facts.deviceV6)
                    }
                }

                factCard("DNS") {
                    factRow("Серверы", facts.dnsServers)
                    factRow("Роутер", facts.router)
                    HStack {
                        Text("Режим")
                            .font(.system(size: 32, weight: .medium))
                            .foregroundStyle(Color(white: 0.82))
                        Spacer()
                        HStack(spacing: 12) {
                            modePill("обычный", on: facts.mode == .plain)
                            modePill("DoT", on: facts.mode == .dot)
                            modePill("DoH", on: false)
                            modePill("DDR", on: false)
                        }
                    }
                    .padding(.vertical, 14)
                }
            }
        }
        .padding(64)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private var appVersionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "v\(version) (\(build))"
    }

    private func runDiscovery() async {
        guard !isDiscovering else { return }
        isDiscovering = true
        defer { isDiscovering = false }
        let report = await DNSTools.discoverNAT64()
        lookup = nil
        nat64 = report
    }

    private func runLookup() async {
        guard !isLooking else { return }
        isLooking = true
        defer { isLooking = false }
        let report = await DNSTools.lookup()
        nat64 = nil
        lookup = report
    }

    private func nat64Card(_ report: NAT64Report) -> some View {
        factCard("NAT64 / CLAT") {
            factRow("Префикс", report.prefixes.isEmpty ? "нет (DNS64 не найден)" : report.prefixes.joined(separator: ", "))
            factRow("CLAT", report.clat)
            factRow("Система", "нет API в SDK")
            ForEach(report.perResolver, id: \.self) { line in
                Text(line).font(.system(size: 28)).foregroundStyle(Color(white: 0.82))
            }
            if !report.note.isEmpty {
                Text(report.note).font(.system(size: 26)).foregroundStyle(Color(white: 0.56))
            }
        }
    }

    private func lookupCard(_ report: LookupReport) -> some View {
        let host = soleResolverHost(in: report)
        return factCard("Имена: система и прямой запрос") {
            lookupColumns("Имя", "Система", host.map { "Прямой · \($0)" } ?? "Прямой", lines: 1, header: true)
            ForEach(report.rows) { row in
                let direct = directCell(row.direct, soleHost: host)
                lookupColumns(row.title, row.system, direct, lines: cappedLines(direct), header: false)
            }
            if !report.note.isEmpty {
                Text(report.note)
                    .font(.system(size: 26))
                    .foregroundStyle(Color(white: 0.56))
                    .lineLimit(2)
                    .minimumScaleFactor(0.5)
            }
        }
    }

    private func lookupColumns(_ name: String, _ system: String, _ direct: String, lines: Int, header: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 20) {
            Text(name)
                .frame(width: 440, alignment: .leading)
                .lineLimit(1)
                .minimumScaleFactor(0.5)
            Text(system)
                .frame(maxWidth: .infinity, alignment: .leading)
                .lineLimit(1)
                .minimumScaleFactor(0.5)
            Text(direct)
                .frame(maxWidth: .infinity, alignment: .leading)
                .lineLimit(lines)
                .minimumScaleFactor(0.5)
        }
        .font(.system(size: header ? 26 : 30, weight: header ? .medium : .semibold))
        .foregroundStyle(header ? Color(white: 0.56) : Color.primary)
        .padding(.vertical, header ? 0 : 8)
    }

    /// One resolver across every direct line, so the column can drop the repeated host.
    private func soleResolverHost(in report: LookupReport) -> String? {
        var host: String?
        for row in report.rows {
            for line in row.direct {
                guard let parsed = splitResolverLine(line) else { return nil }
                if let seen = host, seen != parsed.host { return nil }
                host = parsed.host
            }
        }
        return host
    }

    /// Direct lines are `"<resolver>: <answer>"`. The separator is colon-space, so an IPv6 resolver still splits once.
    private func splitResolverLine(_ line: String) -> (host: String, answer: String)? {
        guard let range = line.range(of: ": ") else { return nil }
        let host = String(line[..<range.lowerBound])
        guard !host.isEmpty else { return nil }
        return (host, String(line[range.upperBound...]))
    }

    private func directCell(_ lines: [String], soleHost: String?) -> String {
        if lines.isEmpty { return "нет" }
        guard let soleHost else { return lines.joined(separator: "\n") }
        return lines.map { line in
            guard let parsed = splitResolverLine(line), parsed.host == soleHost else { return line }
            return parsed.answer
        }.joined(separator: "\n")
    }

    private func cappedLines(_ text: String) -> Int {
        min(4, max(1, text.split(separator: "\n", omittingEmptySubsequences: false).count))
    }

    private func runCheck() async {
        guard !isChecking else { return }
        isChecking = true
        defer { isChecking = false }
        var next = await NetworkReport.collect()
        next.takenAt = Date().formatted(date: .omitted, time: .standard)
        facts = next
        // These cards are from the other buttons. A finished check is a new
        // snapshot, so the previous ones are not part of it.
        lookup = nil
        nat64 = nil
        flushText = nil
    }

    private func factCard<Rows: View>(_ title: String, @ViewBuilder rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 24, weight: .semibold))
                .foregroundStyle(Color(white: 0.56))
                .textCase(.uppercase)
                .padding(.bottom, 8)
            rows()
        }
        .padding(32)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(white: 0.11), in: RoundedRectangle(cornerRadius: 28, style: .continuous))
    }

    private func factRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(.system(size: 32, weight: .medium))
                .foregroundStyle(Color(white: 0.82))
            Spacer(minLength: 24)
            Text(value)
                .font(.system(size: 36, weight: .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.5)
        }
        .padding(.vertical, 14)
    }

    private func modePill(_ title: String, on: Bool) -> some View {
        Text(title)
            .font(.system(size: 28, weight: .semibold))
            .padding(.horizontal, 18)
            .padding(.vertical, 8)
            .background(on ? Color.green : Color(white: 0.17), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .foregroundStyle(on ? Color.black : Color(white: 0.56))
    }
}
