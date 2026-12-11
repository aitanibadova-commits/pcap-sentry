#pragma once

#include <cstdint>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace ps {

// Link-layer types we understand (https://www.tcpdump.org/linktypes.html)
enum class LinkType : std::uint32_t {
    Ethernet = 1,
    Raw = 101,        // raw IPv4/IPv6
    LinuxSll = 113,   // "any" interface captures
};

struct RawPacket {
    double ts = 0;                     // seconds since epoch
    std::uint32_t orig_len = 0;        // length on the wire
    std::vector<std::uint8_t> data;    // captured bytes (may be truncated by snaplen)
};

// Reader for the classic libpcap file format: both byte orders, micro- and
// nanosecond timestamps. pcapng is detected and reported as unsupported.
class PcapReader {
public:
    explicit PcapReader(const std::string& path);

    LinkType link_type() const { return link_; }
    std::uint32_t snaplen() const { return snaplen_; }

    // Returns std::nullopt at end of file. Throws on a corrupt record.
    std::optional<RawPacket> next();

private:
    std::uint32_t fix(std::uint32_t v) const;

    std::ifstream in_;
    bool swapped_ = false;
    bool nanos_ = false;
    LinkType link_ = LinkType::Ethernet;
    std::uint32_t snaplen_ = 0;
};

// Helper for tests and the sample generator.
class PcapWriter {
public:
    PcapWriter(const std::string& path, LinkType link = LinkType::Ethernet);
    void write(double ts, const std::vector<std::uint8_t>& frame);

private:
    std::ofstream out_;
};

}  // namespace ps
