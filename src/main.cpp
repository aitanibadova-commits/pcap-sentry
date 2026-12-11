// pcap-sentry: offline intrusion detection for packet captures.
#include <algorithm>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include "ps/analyzer.hpp"
#include "ps/bytes.hpp"
#include "ps/pcap.hpp"

using namespace ps;

namespace {

std::string human_bytes(double b) {
    const char* unit[] = {"B", "KB", "MB", "GB", "TB"};
    int i = 0;
    while (b >= 1024 && i < 4) { b /= 1024; ++i; }
    char buf[32];
    std::snprintf(buf, sizeof buf, i ? "%.1f %s" : "%.0f %s", b, unit[i]);
    return buf;
}

std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o + "\"";
}

template <class Map>
auto top(const Map& m, std::size_t n) {
    std::vector<std::pair<typename Map::key_type, typename Map::mapped_type>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second > b.second; });
    if (v.size() > n) v.resize(n);
    return v;
}

void print_text(const Analyzer& a, bool color) {
    const Stats& s = a.stats();
    double dur = s.last_ts - s.first_ts;
    std::printf("Packets: %llu   Bytes: %s   Duration: %.1fs   Malformed: %llu\n",
                (unsigned long long)s.packets, human_bytes(double(s.bytes)).c_str(), dur, (unsigned long long)s.malformed);
    std::printf("Protocols:");
    for (const auto& [k, v] : s.protocols) std::printf(" %s=%llu", k.c_str(), (unsigned long long)v);
    std::printf("\n\nTop talkers:\n");
    for (const auto& [ip, b] : top(s.bytes_by_src, 5)) std::printf("  %-16s %s\n", ipv4_to_string(ip).c_str(), human_bytes(double(b)).c_str());
    std::printf("Top destination ports:\n");
    for (const auto& [port, n] : top(s.dst_ports, 5)) std::printf("  %-6u %llu\n", port, (unsigned long long)n);
    if (!s.dns_queries.empty()) {
        std::printf("Top DNS domains:\n");
        for (const auto& [d, n] : top(s.dns_queries, 5)) std::printf("  %-30s %llu\n", d.c_str(), (unsigned long long)n);
    }

    auto findings = a.findings();
    std::printf("\nFindings: %zu\n", findings.size());
    const char* colors[] = {"", "\033[36m", "\033[33m", "\033[31m", "\033[1;97;41m"};
    for (const auto& f : findings) {
        std::string sev = severity_name(f.severity);
        for (auto& c : sev) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (color) std::printf("%s%-8s\033[0m", colors[int(f.severity)], sev.c_str());
        else std::printf("%-8s", sev.c_str());
        std::printf(" %-22s %-18s -> %-22s %s\n", f.rule.c_str(), f.source.c_str(), f.target.c_str(), f.summary.c_str());
    }
}

void print_json(const Analyzer& a) {
    const Stats& s = a.stats();
    std::printf("{\"packets\":%llu,\"bytes\":%llu,\"duration\":%.3f,\"malformed\":%llu,\"protocols\":{",
                (unsigned long long)s.packets, (unsigned long long)s.bytes, s.last_ts - s.first_ts, (unsigned long long)s.malformed);
    bool first = true;
    for (const auto& [k, v] : s.protocols) { std::printf("%s%s:%llu", first ? "" : ",", json_str(k).c_str(), (unsigned long long)v); first = false; }
    std::printf("},\"findings\":[");
    first = true;
    for (const auto& f : a.findings()) {
        std::printf("%s{\"rule\":%s,\"severity\":\"%s\",\"source\":%s,\"target\":%s,\"summary\":%s,\"count\":%llu,\"first_ts\":%.6f,\"last_ts\":%.6f}",
                    first ? "" : ",", json_str(f.rule).c_str(), severity_name(f.severity), json_str(f.source).c_str(),
                    json_str(f.target).c_str(), json_str(f.summary).c_str(), (unsigned long long)f.count, f.first_ts, f.last_ts);
        first = false;
    }
    std::printf("]}\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> files;
    bool json = false;
    Thresholds t;
    for (int i = 1; i < argc; ++i) {
        std::string s = argv[i];
        if (s == "--json") json = true;
        else if (s == "--scan-ports" && i + 1 < argc) t.portscan_ports = std::stoul(argv[++i]);
        else if (s == "--synflood" && i + 1 < argc) t.synflood_syns = std::stoul(argv[++i]);
        else if (s == "-h" || s == "--help") {
            std::cout << "usage: pcap-sentry [--json] [--scan-ports N] [--synflood N] capture.pcap...\n"
                         "exit codes: 0 clean, 1 high/critical findings, 2 error\n";
            return 0;
        } else files.push_back(s);
    }
    if (files.empty()) {
        std::cerr << "usage: pcap-sentry [--json] capture.pcap...\n";
        return 2;
    }

    Analyzer analyzer(t);
    try {
        for (const auto& f : files) {
            PcapReader reader(f);
            while (auto raw = reader.next()) analyzer.feed(decode(*raw, reader.link_type()));
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }

    if (json) print_json(analyzer);
    else print_text(analyzer, ::isatty(1));

    for (const auto& f : analyzer.findings())
        if (f.severity >= Severity::High) return 1;
    return 0;
}
