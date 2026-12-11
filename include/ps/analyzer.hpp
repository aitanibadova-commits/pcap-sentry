#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "ps/decode.hpp"

namespace ps {

enum class Severity { Low = 1, Medium = 2, High = 3, Critical = 4 };
const char* severity_name(Severity s);

struct Finding {
    std::string rule;
    Severity severity;
    std::string source;
    std::string target;
    std::string summary;
    double first_ts = 0, last_ts = 0;
    std::uint64_t count = 0;
};

struct Thresholds {
    std::size_t portscan_ports = 20;     // distinct ports probed by one source ...
    double portscan_window = 60;         // ... within N seconds
    std::size_t sweep_hosts = 15;        // distinct hosts pinged / probed on one port
    std::size_t synflood_syns = 300;     // SYNs to one service ...
    double synflood_window = 10;         // ... within N seconds
    std::size_t dns_unique_subdomains = 40;
    std::size_t dns_long_label = 40;
};

struct Stats {
    std::uint64_t packets = 0, bytes = 0, malformed = 0;
    double first_ts = 0, last_ts = 0;
    std::map<std::string, std::uint64_t> protocols;
    std::unordered_map<std::uint32_t, std::uint64_t> bytes_by_src;
    std::map<std::uint16_t, std::uint64_t> dst_ports;   // TCP SYN / UDP destination ports
    std::map<std::string, std::uint64_t> dns_queries;   // registered domain -> count
};

class Analyzer {
public:
    explicit Analyzer(Thresholds t = {}) : t_(t) {}

    void feed(const Packet& p);
    std::vector<Finding> findings() const;  // sorted, most severe first
    const Stats& stats() const { return stats_; }

private:
    void port_scan(const Packet& p);
    void sweep(const Packet& p);
    void syn_flood(const Packet& p);
    void arp(const Packet& p);
    void dns(const Packet& p);
    void cleartext(const Packet& p);

    Finding& upsert(const std::string& key, const std::string& rule, Severity sev, const std::string& src,
                    const std::string& dst, double ts);

    Thresholds t_;
    Stats stats_;
    std::map<std::string, Finding> findings_;

    struct Probe { double ts; std::uint64_t key; };
    struct ScanState {
        std::deque<Probe> probes;                     // within the window
        std::unordered_map<std::uint16_t, int> window_ports;  // port -> probes in the window
        std::unordered_set<std::uint64_t> targets;    // (ip << 16 | port) ever probed
        std::set<std::uint16_t> ports;
        std::set<std::uint32_t> hosts;
        std::map<std::string, std::uint64_t> kinds;   // SYN / FIN / NULL / XMAS
    };
    std::unordered_map<std::uint32_t, ScanState> scans_;

    std::unordered_map<std::uint32_t, std::set<std::uint32_t>> pinged_;
    std::unordered_map<std::uint64_t, std::vector<double>> syns_to_;   // dst ip:port -> SYN times
    std::unordered_map<std::uint64_t, std::set<std::uint32_t>> syn_sources_;
    std::unordered_map<std::uint32_t, std::array<std::uint8_t, 6>> arp_table_;
    std::map<std::string, std::set<std::string>> dns_subdomains_;
};

std::string registered_domain(const std::string& qname);  // "a.b.example.com" -> "example.com"
double shannon_entropy(const std::string& s);

}  // namespace ps
