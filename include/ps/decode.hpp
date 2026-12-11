#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "ps/pcap.hpp"

namespace ps {

enum class L4 : std::uint8_t { None, Tcp, Udp, Icmp, Other };

namespace tcpflag {
constexpr std::uint8_t FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10, URG = 0x20;
}

struct Arp {
    std::uint16_t op = 0;  // 1 request, 2 reply
    std::array<std::uint8_t, 6> sender_mac{};
    std::uint32_t sender_ip = 0;
    std::uint32_t target_ip = 0;
};

struct Dns {
    bool is_response = false;
    std::uint16_t id = 0;
    std::uint16_t qtype = 0;
    std::string qname;  // lowercase, without trailing dot
};

struct Packet {
    double ts = 0;
    std::uint32_t wire_len = 0;

    std::array<std::uint8_t, 6> src_mac{}, dst_mac{};
    bool has_arp = false;
    Arp arp;

    bool has_ip = false;
    std::uint8_t ip_version = 0;
    std::uint32_t src_ip = 0, dst_ip = 0;  // IPv4 only; IPv6 is counted but not tracked by address
    std::uint8_t ttl = 0;
    bool fragment = false;

    L4 l4 = L4::None;
    std::uint16_t src_port = 0, dst_port = 0;
    std::uint8_t tcp_flags = 0;
    std::uint8_t icmp_type = 0;
    std::span<const std::uint8_t> payload;  // L4 payload: borrows from the RawPacket, keep it alive

    bool has_dns = false;
    Dns dns;

    bool malformed = false;
};

// Decodes as much as possible; never reads out of bounds. On truncation sets `malformed`.
Packet decode(const RawPacket& raw, LinkType link);

// DNS name decoding with compression pointers and loop protection.
bool parse_dns(std::span<const std::uint8_t> msg, Dns& out);

}  // namespace ps
