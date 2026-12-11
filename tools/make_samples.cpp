// Generates samples/attack.pcap: normal traffic with several attacks mixed in.
// Only documentation address ranges are used (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
#include <random>
#include <string>

#include "../tests/builder.hpp"
#include "ps/pcap.hpp"

using namespace build;

int main(int argc, char** argv) {
    std::string out = argc > 1 ? argv[1] : "samples/attack.pcap";
    ps::PcapWriter w(out);
    std::mt19937 rng(7);
    double t = 1765440000.0;

    auto client = [](int i) { return ip(("198.51.100." + std::to_string(10 + i % 40)).c_str()); };
    const auto server = ip("198.51.100.5"), gateway = ip("198.51.100.1");

    // background: web browsing and DNS
    for (int i = 0; i < 800; ++i) {
        t += 0.05;
        w.write(t, eth(0x0800, ipv4(client(i), server, 6, tcp(40000 + i, 443, 0x02))));
        w.write(t + 0.001, eth(0x0800, ipv4(server, client(i), 6, tcp(443, 40000 + i, 0x12))));
        w.write(t + 0.002, eth(0x0800, ipv4(client(i), server, 6, tcp(40000 + i, 443, 0x18, std::string(300, 'x')))));
        if (i % 10 == 0) {
            const char* sites[] = {"www.wikipedia.org", "github.com", "mail.google.com", "api.example.com"};
            w.write(t, eth(0x0800, ipv4(client(i), gateway, 17, udp(53000 + i, 53, dns_query(sites[i % 4])))));
        }
    }
    // the gateway announces itself normally
    w.write(t, arp_reply(gateway, 0x01, client(0)));

    // 1. stealth XMAS scan + SYN scan from an outside host
    for (int port = 1; port <= 1024; ++port) {
        t += 0.002;
        w.write(t, eth(0x0800, ipv4(ip("203.0.113.66"), server, 6, tcp(61000, std::uint16_t(port), port % 2 ? 0x02 : 0x29))));
    }
    // 2. ping sweep of the subnet
    for (int h = 1; h < 60; ++h) {
        t += 0.01;
        w.write(t, eth(0x0800, ipv4(ip("203.0.113.66"), ip(("198.51.100." + std::to_string(h)).c_str()), 1, icmp_echo())));
    }
    // 3. ARP spoofing: another MAC claims the gateway IP
    t += 1;
    w.write(t, arp_reply(gateway, 0x66, client(1)));
    // 4. DNS tunnel: data hidden in random-looking subdomains
    const char* hex = "0123456789abcdef";
    for (int i = 0; i < 80; ++i) {
        std::string label;
        for (int k = 0; k < 56; ++k) label += hex[rng() % 16];
        t += 0.2;
        w.write(t, eth(0x0800, ipv4(client(7), gateway, 17, udp(55000, 53, dns_query(label + ".x7.exfil-cdn.net", 16)))));
    }
    // 5. SYN flood against the web server from spoofed addresses
    for (int i = 0; i < 2000; ++i) {
        t += 0.001;
        std::uint32_t src = ip("192.0.2.0") | std::uint32_t(rng() % 254 + 1);
        w.write(t, eth(0x0800, ipv4(src, server, 6, tcp(std::uint16_t(1024 + rng() % 60000), 80, 0x02))));
    }
    // 6. FTP login in cleartext
    t += 2;
    w.write(t, eth(0x0800, ipv4(client(3), ip("203.0.113.21"), 6, tcp(50021, 21, 0x18, "USER backup\r\n"))));
    w.write(t + 0.1, eth(0x0800, ipv4(client(3), ip("203.0.113.21"), 6, tcp(50021, 21, 0x18, "PASS Winter2026!\r\n"))));
    return 0;
}
