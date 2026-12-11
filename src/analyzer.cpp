#include "ps/analyzer.hpp"

#include <algorithm>
#include <cmath>
#include <string_view>

#include "ps/bytes.hpp"

namespace ps {

const char* severity_name(Severity s) {
    switch (s) {
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "?";
}

std::string registered_domain(const std::string& q) {
    // Good enough without the public suffix list: keep 3 labels for "co.uk"-style suffixes.
    static const std::set<std::string> two_level = {"co.uk", "com.au", "co.jp", "com.tr", "com.az", "com.ru", "org.uk", "gov.az"};
    std::vector<std::size_t> dots;
    for (std::size_t i = 0; i < q.size(); ++i) if (q[i] == '.') dots.push_back(i);
    if (dots.size() < 2) return q;
    std::string last2 = q.substr(dots[dots.size() - 2] + 1);
    if (two_level.count(last2) && dots.size() >= 3) return q.substr(dots[dots.size() - 3] + 1);
    return last2;
}

double shannon_entropy(const std::string& s) {
    if (s.empty()) return 0;
    std::array<int, 256> freq{};
    for (unsigned char c : s) ++freq[c];
    double h = 0;
    for (int f : freq) {
        if (!f) continue;
        double p = double(f) / double(s.size());
        h -= p * std::log2(p);
    }
    return h;
}

Finding& Analyzer::upsert(const std::string& key, const std::string& rule, Severity sev, const std::string& src,
                          const std::string& dst, double ts) {
    auto [it, inserted] = findings_.try_emplace(key);
    Finding& f = it->second;
    if (inserted) {
        f.rule = rule;
        f.severity = sev;
        f.source = src;
        f.target = dst;
        f.first_ts = ts;
    }
    f.severity = std::max(f.severity, sev);
    f.last_ts = ts;
    ++f.count;
    return f;
}

void Analyzer::feed(const Packet& p) {
    ++stats_.packets;
    stats_.bytes += p.wire_len;
    if (stats_.packets == 1) stats_.first_ts = p.ts;
    stats_.last_ts = std::max(stats_.last_ts, p.ts);
    if (p.malformed) ++stats_.malformed;

    if (p.has_arp) ++stats_.protocols["ARP"];
    if (p.has_ip) {
        ++stats_.protocols[p.ip_version == 4 ? "IPv4" : "IPv6"];
        if (p.ip_version == 4) stats_.bytes_by_src[p.src_ip] += p.wire_len;
    }
    switch (p.l4) {
        case L4::Tcp: ++stats_.protocols["TCP"]; break;
        case L4::Udp: ++stats_.protocols["UDP"]; break;
        case L4::Icmp: ++stats_.protocols["ICMP"]; break;
        default: break;
    }
    if (p.has_dns) ++stats_.protocols["DNS"];
    if ((p.l4 == L4::Tcp && p.tcp_flags == tcpflag::SYN) || (p.l4 == L4::Udp && p.dst_port < 49152))
        ++stats_.dst_ports[p.dst_port];

    if (p.has_arp) arp(p);
    if (p.ip_version == 4) {
        port_scan(p);
        sweep(p);
        syn_flood(p);
        cleartext(p);
    }
    if (p.has_dns) dns(p);
}

// --- port scans -------------------------------------------------------------------
// SYN scan: SYN without ACK. Stealth scans: NULL (no flags), FIN only, XMAS (FIN+PSH+URG).
void Analyzer::port_scan(const Packet& p) {
    if (p.l4 != L4::Tcp) return;
    using namespace tcpflag;
    const char* kind = nullptr;
    std::uint8_t f = p.tcp_flags;
    if (f == SYN) kind = "SYN";
    else if (f == 0) kind = "NULL";
    else if (f == FIN) kind = "FIN";
    else if (f == (FIN | PSH | URG)) kind = "XMAS";
    if (!kind) return;

    ScanState& s = scans_[p.src_ip];
    std::uint64_t key = (std::uint64_t(p.dst_ip) << 16) | p.dst_port;
    s.probes.push_back({p.ts, key});
    ++s.window_ports[p.dst_port];
    while (!s.probes.empty() && p.ts - s.probes.front().ts > t_.portscan_window) {
        auto port = static_cast<std::uint16_t>(s.probes.front().key & 0xffff);
        if (--s.window_ports[port] == 0) s.window_ports.erase(port);
        s.probes.pop_front();
    }
    s.targets.insert(key);
    s.ports.insert(p.dst_port);
    s.hosts.insert(p.dst_ip);
    ++s.kinds[kind];

    if (s.window_ports.size() < t_.portscan_ports && !findings_.count("scan:" + std::to_string(p.src_ip))) return;

    std::string kinds;
    for (const auto& [k, n] : s.kinds) kinds += (kinds.empty() ? "" : "+") + k;
    bool stealth = s.kinds.count("NULL") || s.kinds.count("FIN") || s.kinds.count("XMAS");
    Severity sev = stealth || s.ports.size() > 500 ? Severity::High : Severity::Medium;
    std::string target = s.hosts.size() == 1 ? ipv4_to_string(p.dst_ip) : std::to_string(s.hosts.size()) + " hosts";
    Finding& fd = upsert("scan:" + std::to_string(p.src_ip), "port-scan", sev, ipv4_to_string(p.src_ip), target, p.ts);
    fd.target = target;
    fd.summary = kinds + " scan of " + std::to_string(s.ports.size()) + " ports";
}

void Analyzer::sweep(const Packet& p) {
    if (p.l4 != L4::Icmp || p.icmp_type != 8) return;  // echo request
    auto& hosts = pinged_[p.src_ip];
    hosts.insert(p.dst_ip);
    if (hosts.size() < t_.sweep_hosts) return;
    Finding& f = upsert("sweep:" + std::to_string(p.src_ip), "ping-sweep", Severity::Medium, ipv4_to_string(p.src_ip),
                        std::to_string(hosts.size()) + " hosts", p.ts);
    f.target = std::to_string(hosts.size()) + " hosts";
    f.summary = "ICMP echo to " + std::to_string(hosts.size()) + " different hosts";
}

void Analyzer::syn_flood(const Packet& p) {
    if (p.l4 != L4::Tcp || p.tcp_flags != tcpflag::SYN) return;
    std::uint64_t key = (std::uint64_t(p.dst_ip) << 16) | p.dst_port;
    auto& times = syns_to_[key];
    times.push_back(p.ts);
    auto cutoff = std::lower_bound(times.begin(), times.end(), p.ts - t_.synflood_window);
    times.erase(times.begin(), cutoff);
    auto& sources = syn_sources_[key];
    if (sources.size() < 100000) sources.insert(p.src_ip);
    if (times.size() < t_.synflood_syns) return;

    std::string dst = ipv4_to_string(p.dst_ip) + ":" + std::to_string(p.dst_port);
    bool spoofed = sources.size() > times.size() / 2;
    Finding& f = upsert("flood:" + std::to_string(key), "syn-flood", Severity::High,
                        spoofed ? std::to_string(sources.size()) + " sources" : ipv4_to_string(p.src_ip), dst, p.ts);
    f.source = std::to_string(sources.size()) + (sources.size() == 1 ? " source" : " sources");
    f.summary = std::to_string(times.size()) + " SYNs in " + std::to_string(int(t_.synflood_window)) + "s" +
                (spoofed ? ", source addresses look spoofed" : "");
}

// --- ARP ----------------------------------------------------------------------------
void Analyzer::arp(const Packet& p) {
    if (p.arp.sender_ip == 0) return;  // ARP probe
    auto it = arp_table_.find(p.arp.sender_ip);
    if (it == arp_table_.end()) {
        arp_table_[p.arp.sender_ip] = p.arp.sender_mac;
        return;
    }
    if (it->second == p.arp.sender_mac) return;
    std::string ip = ipv4_to_string(p.arp.sender_ip);
    Finding& f = upsert("arp:" + ip, "arp-spoofing", Severity::Critical, mac_to_string(p.arp.sender_mac.data()), ip, p.ts);
    f.summary = "IP " + ip + " moved from " + mac_to_string(it->second.data()) + " to " +
                mac_to_string(p.arp.sender_mac.data()) + " (possible man-in-the-middle)";
}

// --- DNS tunneling / exfiltration -----------------------------------------------------
void Analyzer::dns(const Packet& p) {
    if (p.dns.is_response || p.dns.qname.empty()) return;
    const std::string& q = p.dns.qname;
    std::string domain = registered_domain(q);
    ++stats_.dns_queries[domain];

    std::string sub = q.size() > domain.size() ? q.substr(0, q.size() - domain.size() - 1) : "";
    std::size_t longest = 0, start = 0;
    for (std::size_t i = 0; i <= sub.size(); ++i) {
        if (i == sub.size() || sub[i] == '.') { longest = std::max(longest, i - start); start = i + 1; }
    }
    auto& subs = dns_subdomains_[domain];
    if (!sub.empty() && subs.size() < 10000) subs.insert(sub);

    std::string src = ipv4_to_string(p.src_ip);
    bool long_random = longest >= t_.dns_long_label && shannon_entropy(sub) > 3.5;
    bool many = subs.size() >= t_.dns_unique_subdomains;
    bool txt = p.dns.qtype == 16 || p.dns.qtype == 10;  // TXT, NULL
    if (!long_random && !many) return;

    Finding& f = upsert("dns:" + domain, "dns-tunnel", long_random && many ? Severity::High : Severity::Medium,
                        src, domain, p.ts);
    if (long_random && many) f.severity = Severity::High;
    char ent[16];
    std::snprintf(ent, sizeof ent, "%.1f", shannon_entropy(sub));
    f.summary = std::to_string(subs.size()) + " unique subdomains, labels up to " + std::to_string(longest) +
                " chars, entropy " + ent + (txt ? ", TXT/NULL queries" : "");
}

// --- cleartext credentials --------------------------------------------------------------
void Analyzer::cleartext(const Packet& p) {
    if (p.l4 != L4::Tcp || p.payload.empty()) return;
    std::string_view data(reinterpret_cast<const char*>(p.payload.data()), std::min<std::size_t>(p.payload.size(), 512));
    std::string src = ipv4_to_string(p.src_ip), dst = ipv4_to_string(p.dst_ip) + ":" + std::to_string(p.dst_port);
    auto report = [&](const std::string& proto, const std::string& what) {
        Finding& f = upsert("clear:" + proto + ":" + src + ">" + dst, "cleartext-credentials", Severity::High, src, dst, p.ts);
        f.summary = proto + " " + what + " sent unencrypted";
    };
    if (p.dst_port == 21 && (data.rfind("USER ", 0) == 0 || data.rfind("PASS ", 0) == 0)) {
        report("FTP", "login");
    } else if ((p.dst_port == 110 || p.dst_port == 143) && (data.rfind("USER ", 0) == 0 || data.rfind("PASS ", 0) == 0 ||
                                                              data.find(" LOGIN ") != std::string_view::npos)) {
        report(p.dst_port == 110 ? "POP3" : "IMAP", "login");
    } else if (p.dst_port == 23) {
        report("Telnet", "session");
    } else if (data.find("\r\nAuthorization: Basic ") != std::string_view::npos && p.dst_port != 443) {
        report("HTTP", "Basic-auth password");
    }
    // The secret itself is never printed: the report is meant to be shareable.
}

std::vector<Finding> Analyzer::findings() const {
    std::vector<Finding> out;
    for (const auto& [k, f] : findings_) out.push_back(f);
    std::sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) {
        if (a.severity != b.severity) return a.severity > b.severity;
        return a.first_ts < b.first_ts;
    });
    return out;
}

}  // namespace ps
