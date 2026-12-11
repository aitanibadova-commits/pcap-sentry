// Builds raw Ethernet frames for tests and the sample generator.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace build {

using Bytes = std::vector<std::uint8_t>;

inline std::uint32_t ip(const char* s) {
    unsigned a, b, c, d;
    std::sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d);
    return (a << 24) | (b << 16) | (c << 8) | d;
}

inline void be16(Bytes& v, std::uint16_t x) { v.push_back(std::uint8_t(x >> 8)); v.push_back(std::uint8_t(x)); }
inline void be32(Bytes& v, std::uint32_t x) { for (int i = 3; i >= 0; --i) v.push_back(std::uint8_t(x >> (8 * i))); }

inline Bytes eth(std::uint16_t type, const Bytes& payload, std::uint8_t src_last = 0x11) {
    Bytes f = {0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, src_last};
    be16(f, type);
    f.insert(f.end(), payload.begin(), payload.end());
    while (f.size() < 60) f.push_back(0);  // Ethernet minimum size: padding the decoder must ignore
    return f;
}

inline Bytes ipv4(std::uint32_t src, std::uint32_t dst, std::uint8_t proto, const Bytes& l4) {
    Bytes p = {0x45, 0};
    be16(p, std::uint16_t(20 + l4.size()));
    be16(p, 0x1234);
    be16(p, 0x4000);  // don't fragment
    p.push_back(64);
    p.push_back(proto);
    be16(p, 0);  // checksum not verified
    be32(p, src);
    be32(p, dst);
    p.insert(p.end(), l4.begin(), l4.end());
    return p;
}

inline Bytes tcp(std::uint16_t sport, std::uint16_t dport, std::uint8_t flags, const std::string& data = "") {
    Bytes t;
    be16(t, sport);
    be16(t, dport);
    be32(t, 1000);
    be32(t, 0);
    t.push_back(5 << 4);
    t.push_back(flags);
    be16(t, 64240);
    be16(t, 0);
    be16(t, 0);
    t.insert(t.end(), data.begin(), data.end());
    return t;
}

inline Bytes udp(std::uint16_t sport, std::uint16_t dport, const Bytes& data) {
    Bytes u;
    be16(u, sport);
    be16(u, dport);
    be16(u, std::uint16_t(8 + data.size()));
    be16(u, 0);
    u.insert(u.end(), data.begin(), data.end());
    return u;
}

inline Bytes dns_query(const std::string& name, std::uint16_t qtype = 1, std::uint16_t id = 0x4242) {
    Bytes d;
    be16(d, id);
    be16(d, 0x0100);
    be16(d, 1);
    be16(d, 0); be16(d, 0); be16(d, 0);
    std::size_t start = 0;
    while (start <= name.size()) {
        std::size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        d.push_back(std::uint8_t(dot - start));
        d.insert(d.end(), name.begin() + long(start), name.begin() + long(dot));
        start = dot + 1;
    }
    d.push_back(0);
    be16(d, qtype);
    be16(d, 1);
    return d;
}

inline Bytes icmp_echo() { return {8, 0, 0, 0, 0, 1, 0, 1}; }

inline Bytes arp_reply(std::uint32_t sender_ip, std::uint8_t mac_last, std::uint32_t target_ip) {
    Bytes a;
    be16(a, 1); be16(a, 0x0800); a.push_back(6); a.push_back(4); be16(a, 2);
    Bytes mac = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, mac_last};
    a.insert(a.end(), mac.begin(), mac.end());
    be32(a, sender_ip);
    for (int i = 0; i < 6; ++i) a.push_back(0xff);
    be32(a, target_ip);
    return eth(0x0806, a, mac_last);
}

}  // namespace build
