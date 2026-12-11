#include "ps/decode.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "ps/bytes.hpp"

namespace ps {
namespace {

constexpr std::uint16_t kEthIPv4 = 0x0800, kEthArp = 0x0806, kEthVlan = 0x8100, kEthQinQ = 0x88a8, kEthIPv6 = 0x86dd;

void decode_l4(Reader& r, Packet& p, std::uint8_t proto) {
    switch (proto) {
        case 6: {  // TCP
            p.l4 = L4::Tcp;
            std::size_t start = r.pos();
            p.src_port = r.u16();
            p.dst_port = r.u16();
            r.skip(8);  // seq, ack
            std::uint8_t off = r.u8() >> 4;
            p.tcp_flags = r.u8() & 0x3f;
            if (!r.ok() || off < 5 || !r.seek(start + off * 4u)) { p.malformed = true; return; }
            p.payload = r.rest();
            break;
        }
        case 17: {  // UDP
            p.l4 = L4::Udp;
            p.src_port = r.u16();
            p.dst_port = r.u16();
            std::uint16_t len = r.u16();
            r.skip(2);
            if (!r.ok()) { p.malformed = true; return; }
            auto rest = r.rest();
            p.payload = rest.first(std::min<std::size_t>(rest.size(), len >= 8 ? len - 8u : 0u));
            if (p.src_port == 53 || p.dst_port == 53 || p.src_port == 5353 || p.dst_port == 5353)
                p.has_dns = parse_dns(p.payload, p.dns);
            break;
        }
        case 1:   // ICMP
        case 58:  // ICMPv6
            p.l4 = L4::Icmp;
            p.icmp_type = r.u8();
            if (!r.ok()) p.malformed = true;
            break;
        default:
            p.l4 = L4::Other;
    }
}

void decode_ipv4(Reader& r, Packet& p) {
    std::size_t start = r.pos();
    std::uint8_t vihl = r.u8();
    std::uint8_t ihl = vihl & 0x0f;
    r.skip(1);
    std::uint16_t total = r.u16();
    r.skip(2);
    std::uint16_t frag = r.u16();
    p.ttl = r.u8();
    std::uint8_t proto = r.u8();
    r.skip(2);
    p.src_ip = r.u32();
    p.dst_ip = r.u32();
    if (!r.ok() || (vihl >> 4) != 4 || ihl < 5) { p.malformed = true; return; }
    p.has_ip = true;
    p.ip_version = 4;
    if (!r.seek(start + ihl * 4u)) { p.malformed = true; return; }

    p.fragment = (frag & 0x1fff) != 0 || (frag & 0x2000) != 0;
    if ((frag & 0x1fff) != 0) return;  // non-first fragment: no L4 header here

    // Respect the IP total length: ignore Ethernet padding after the datagram.
    std::size_t ip_end = start + total;
    auto all = r.all();
    if (total >= ihl * 4u && ip_end <= all.size()) {
        Reader inner(all.first(ip_end));
        inner.seek(r.pos());
        decode_l4(inner, p, proto);
    } else {
        decode_l4(r, p, proto);
    }
}

void decode_ipv6(Reader& r, Packet& p) {
    std::uint32_t first = r.u32();
    r.skip(2);
    std::uint8_t next = r.u8();
    p.ttl = r.u8();
    r.skip(32);  // addresses
    if (!r.ok() || (first >> 28) != 6) { p.malformed = true; return; }
    p.has_ip = true;
    p.ip_version = 6;
    decode_l4(r, p, next);
}

void decode_arp(Reader& r, Packet& p) {
    std::uint16_t htype = r.u16(), ptype = r.u16();
    std::uint8_t hlen = r.u8(), plen = r.u8();
    p.arp.op = r.u16();
    if (!r.ok() || htype != 1 || ptype != kEthIPv4 || hlen != 6 || plen != 4) { p.malformed = true; return; }
    auto smac = r.bytes(6);
    p.arp.sender_ip = r.u32();
    r.skip(6);
    p.arp.target_ip = r.u32();
    if (!r.ok()) { p.malformed = true; return; }
    std::memcpy(p.arp.sender_mac.data(), smac.data(), 6);
    p.has_arp = true;
}

void decode_ethertype(Reader& r, Packet& p, std::uint16_t type) {
    // up to two VLAN tags
    for (int i = 0; i < 2 && (type == kEthVlan || type == kEthQinQ); ++i) {
        r.skip(2);
        type = r.u16();
    }
    if (!r.ok()) { p.malformed = true; return; }
    if (type == kEthIPv4) decode_ipv4(r, p);
    else if (type == kEthIPv6) decode_ipv6(r, p);
    else if (type == kEthArp) decode_arp(r, p);
}

}  // namespace

bool parse_dns(std::span<const std::uint8_t> msg, Dns& out) {
    Reader r(msg);
    out.id = r.u16();
    std::uint16_t flags = r.u16();
    std::uint16_t qd = r.u16();
    r.skip(6);
    if (!r.ok() || qd == 0) return false;
    out.is_response = (flags & 0x8000) != 0;

    std::string name;
    std::size_t pos = r.pos();
    std::size_t after_name = 0;
    int jumps = 0;
    while (true) {
        if (pos >= msg.size()) return false;
        std::uint8_t len = msg[pos];
        if ((len & 0xc0) == 0xc0) {             // compression pointer
            if (pos + 1 >= msg.size() || ++jumps > 16) return false;  // loop protection
            if (!after_name) after_name = pos + 2;
            pos = static_cast<std::size_t>(((len & 0x3f) << 8) | msg[pos + 1]);
            continue;
        }
        if (len > 63) return false;
        if (len == 0) { if (!after_name) after_name = pos + 1; break; }
        if (pos + 1 + len > msg.size() || name.size() + len + 1 > 255) return false;
        if (!name.empty()) name.push_back('.');
        for (std::size_t i = 0; i < len; ++i) {
            char c = static_cast<char>(msg[pos + 1 + i]);
            name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        pos += 1 + len;
    }
    if (!r.seek(after_name)) return false;
    out.qtype = r.u16();
    out.qname = std::move(name);
    return r.ok();
}

Packet decode(const RawPacket& raw, LinkType link) {
    Packet p;
    p.ts = raw.ts;
    p.wire_len = raw.orig_len;
    Reader r(raw.data);

    switch (link) {
        case LinkType::Ethernet: {
            auto dst = r.bytes(6), src = r.bytes(6);
            std::uint16_t type = r.u16();
            if (!r.ok()) { p.malformed = true; return p; }
            std::memcpy(p.dst_mac.data(), dst.data(), 6);
            std::memcpy(p.src_mac.data(), src.data(), 6);
            decode_ethertype(r, p, type);
            break;
        }
        case LinkType::LinuxSll: {
            r.skip(6);
            auto addr = r.bytes(8);
            std::uint16_t type = r.u16();
            if (!r.ok()) { p.malformed = true; return p; }
            std::memcpy(p.src_mac.data(), addr.data(), 6);
            decode_ethertype(r, p, type);
            break;
        }
        case LinkType::Raw: {
            if (raw.data.empty()) { p.malformed = true; return p; }
            if ((raw.data[0] >> 4) == 4) decode_ipv4(r, p);
            else if ((raw.data[0] >> 4) == 6) decode_ipv6(r, p);
            break;
        }
    }
    return p;
}

}  // namespace ps
