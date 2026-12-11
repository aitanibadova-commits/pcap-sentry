#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <iostream>
#include <random>
#include <string>
#include <vector>

#include "builder.hpp"
#include "ps/analyzer.hpp"
#include "ps/bytes.hpp"
#include "ps/decode.hpp"
#include "ps/pcap.hpp"

using namespace ps;
using namespace build;

static int failures = 0;
static std::vector<std::pair<const char*, std::function<void()>>>& registry() {
    static std::vector<std::pair<const char*, std::function<void()>>> r;
    return r;
}
struct Register { Register(const char* n, std::function<void()> f) { registry().emplace_back(n, std::move(f)); } };
#define TEST(name) static void name(); static Register reg_##name(#name, name); static void name()
#define CHECK(c) do { if (!(c)) { std::cerr << "  FAIL " << __LINE__ << ": " #c "\n"; ++failures; } } while (0)
#define CHECK_EQ(a, b) do { auto _a = (a); auto _b = (b); if (!(_a == _b)) { std::cerr << "  FAIL " << __LINE__ << ": " #a " == " #b " (got " << _a << ", expected " << _b << ")\n"; ++failures; } } while (0)

static Packet dec(const Bytes& frame, double ts = 1) {
    // Packet::payload borrows from the raw packet, so raw packets must outlive the decoded ones.
    static std::deque<RawPacket> keep;
    if (keep.size() > 64) keep.pop_front();
    RawPacket& r = keep.emplace_back();
    r.ts = ts;
    r.data = frame;
    r.orig_len = static_cast<std::uint32_t>(frame.size());
    return decode(r, LinkType::Ethernet);
}

static bool has_rule(const Analyzer& a, const std::string& rule) {
    for (auto& f : a.findings()) if (f.rule == rule) return true;
    return false;
}

// --- decoding ---------------------------------------------------------------------

TEST(decodes_tcp_and_ignores_ethernet_padding) {
    auto p = dec(eth(0x0800, ipv4(ip("10.0.0.1"), ip("10.0.0.2"), 6, tcp(1234, 80, tcpflag::SYN))));
    CHECK(p.has_ip && !p.malformed);
    CHECK_EQ(ipv4_to_string(p.src_ip), std::string("10.0.0.1"));
    CHECK_EQ(p.dst_port, 80);
    CHECK_EQ(int(p.tcp_flags), int(tcpflag::SYN));
    CHECK_EQ(p.payload.size(), std::size_t(0));  // the 6 padding bytes are not payload
}

TEST(decodes_vlan_tagged_frames) {
    Bytes inner = ipv4(ip("10.0.0.1"), ip("10.0.0.2"), 17, udp(5000, 6000, {1, 2, 3}));
    Bytes tagged = {0x00, 0x64, 0x08, 0x00};  // VLAN 100, then IPv4
    tagged.insert(tagged.end(), inner.begin(), inner.end());
    auto p = dec(eth(0x8100, tagged));
    CHECK(p.has_ip);
    CHECK_EQ(p.dst_port, 6000);
    CHECK_EQ(p.payload.size(), std::size_t(3));
}

TEST(decodes_dns_with_compression_pointer) {
    Bytes msg = dns_query("www.example.com");
    // append a second name that is just a pointer to offset 12: must not loop
    Dns d;
    CHECK(parse_dns(msg, d));
    CHECK_EQ(d.qname, std::string("www.example.com"));

    Bytes loop = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1};  // pointer to itself
    CHECK(!parse_dns(loop, d));
}

TEST(truncated_packets_never_crash) {
    Bytes full = eth(0x0800, ipv4(ip("10.0.0.1"), ip("10.0.0.2"), 6, tcp(1, 2, 0x18, "hello world")));
    for (std::size_t n = 0; n < full.size(); ++n) {
        Bytes cut(full.begin(), full.begin() + long(n));
        dec(cut);  // must not read out of bounds (run under ASan in CI)
    }
}

TEST(random_garbage_never_crashes) {
    std::mt19937 rng(1);
    Analyzer a;
    for (int i = 0; i < 20000; ++i) {
        Bytes b(rng() % 200);
        for (auto& x : b) x = std::uint8_t(rng());
        if (b.size() > 13 && i % 2) { b[12] = 0x08; b[13] = 0x00; }  // force the IPv4 path half the time
        a.feed(dec(b, i));
    }
    CHECK(a.stats().packets == 20000);
}

// --- detection --------------------------------------------------------------------

TEST(syn_scan_detected) {
    Analyzer a;
    for (int port = 1; port <= 100; ++port)
        a.feed(dec(eth(0x0800, ipv4(ip("203.0.113.9"), ip("10.0.0.5"), 6, tcp(5555, std::uint16_t(port), tcpflag::SYN))), port * 0.01));
    auto f = a.findings();
    CHECK(has_rule(a, "port-scan"));
    CHECK(f[0].summary.find("SYN scan of 100 ports") != std::string::npos);
    CHECK(f[0].severity == Severity::Medium);
}

TEST(xmas_scan_is_high) {
    Analyzer a;
    using namespace tcpflag;
    for (int port = 1; port <= 30; ++port)
        a.feed(dec(eth(0x0800, ipv4(ip("203.0.113.9"), ip("10.0.0.5"), 6, tcp(5555, std::uint16_t(port), FIN | PSH | URG))), port));
    CHECK(has_rule(a, "port-scan"));
    CHECK(a.findings()[0].severity == Severity::High);
}

TEST(normal_browsing_is_not_a_scan) {
    Analyzer a;
    for (int i = 0; i < 500; ++i)
        a.feed(dec(eth(0x0800, ipv4(ip("10.0.0.7"), ip("10.0.0.5"), 6, tcp(std::uint16_t(40000 + i), 443, tcpflag::SYN))), i * 0.1));
    CHECK(a.findings().empty());
}

TEST(arp_spoofing_detected) {
    Analyzer a;
    a.feed(dec(arp_reply(ip("10.0.0.1"), 0x01, ip("10.0.0.7"))));
    a.feed(dec(arp_reply(ip("10.0.0.1"), 0x01, ip("10.0.0.8"))));  // same MAC: fine
    CHECK(a.findings().empty());
    a.feed(dec(arp_reply(ip("10.0.0.1"), 0x66, ip("10.0.0.7"))));
    CHECK(has_rule(a, "arp-spoofing"));
    CHECK(a.findings()[0].severity == Severity::Critical);
}

TEST(dns_tunnel_detected_but_normal_dns_is_fine) {
    Analyzer a;
    for (const char* n : {"www.google.com", "mail.google.com", "docs.google.com", "github.com"})
        a.feed(dec(eth(0x0800, ipv4(ip("10.0.0.7"), ip("10.0.0.1"), 17, udp(5353, 53, dns_query(n))))));
    CHECK(a.findings().empty());

    std::mt19937 rng(3);
    for (int i = 0; i < 60; ++i) {
        std::string label;
        for (int k = 0; k < 50; ++k) label += "0123456789abcdef"[rng() % 16];
        a.feed(dec(eth(0x0800, ipv4(ip("10.0.0.7"), ip("10.0.0.1"), 17, udp(5353, 53, dns_query(label + ".t.evil.net", 16)))), i));
    }
    CHECK(has_rule(a, "dns-tunnel"));
    CHECK(a.findings()[0].target == "evil.net");
    CHECK(a.findings()[0].severity == Severity::High);
}

TEST(syn_flood_detected) {
    Analyzer a;
    for (int i = 0; i < 400; ++i)
        a.feed(dec(eth(0x0800, ipv4(ip("192.0.2.0") | std::uint32_t(i % 250 + 1), ip("10.0.0.5"), 6, tcp(std::uint16_t(1000 + i), 80, tcpflag::SYN))), i * 0.01));
    CHECK(has_rule(a, "syn-flood"));
}

TEST(cleartext_ftp_password_is_reported_but_not_printed) {
    Analyzer a;
    a.feed(dec(eth(0x0800, ipv4(ip("10.0.0.7"), ip("10.0.0.9"), 6, tcp(50000, 21, 0x18, "PASS hunter2\r\n")))));
    CHECK(has_rule(a, "cleartext-credentials"));
    for (auto& f : a.findings()) CHECK(f.summary.find("hunter2") == std::string::npos);
}

TEST(pcap_roundtrip) {
    auto path = (std::filesystem::temp_directory_path() / "ps-test.pcap").string();
    {
        PcapWriter w(path);
        w.write(100.5, eth(0x0800, ipv4(ip("1.2.3.4"), ip("5.6.7.8"), 17, udp(1, 2, {9}))));
        w.write(101.25, arp_reply(ip("1.2.3.4"), 1, ip("5.6.7.8")));
    }
    PcapReader r(path);
    auto a = r.next(), b = r.next(), c = r.next();
    CHECK(a && b && !c);
    CHECK(a->ts > 100.49 && a->ts < 100.51);
    CHECK(decode(*b, r.link_type()).has_arp);
    std::filesystem::remove(path);
}

TEST(entropy_and_domains) {
    CHECK(shannon_entropy("aaaa") == 0.0);
    CHECK(shannon_entropy("0123456789abcdef") == 4.0);
    CHECK_EQ(registered_domain("a.b.example.com"), std::string("example.com"));
    CHECK_EQ(registered_domain("www.bbc.co.uk"), std::string("bbc.co.uk"));
}

int main() {
    for (auto& [name, fn] : registry()) {
        int before = failures;
        fn();
        std::cout << (failures == before ? "  ok   " : "  FAIL ") << name << "\n";
    }
    std::cout << registry().size() << " tests, " << failures << " failure(s)\n";
    return failures ? 1 : 0;
}
