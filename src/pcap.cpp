#include "ps/pcap.hpp"

#include <cstring>
#include <stdexcept>

#include "ps/bytes.hpp"

namespace ps {

namespace {
constexpr std::uint32_t kMagicMicros = 0xa1b2c3d4;
constexpr std::uint32_t kMagicNanos = 0xa1b23c4d;
constexpr std::uint32_t kPcapNg = 0x0a0d0d0a;
constexpr std::uint32_t kMaxRecord = 256 * 1024;  // sanity limit against corrupt files

std::uint32_t bswap(std::uint32_t v) {
    return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24);
}

std::uint32_t read_le32(std::ifstream& in, bool& ok) {
    unsigned char b[4];
    if (!in.read(reinterpret_cast<char*>(b), 4)) { ok = false; return 0; }
    return std::uint32_t(b[0]) | (std::uint32_t(b[1]) << 8) | (std::uint32_t(b[2]) << 16) | (std::uint32_t(b[3]) << 24);
}
}  // namespace

PcapReader::PcapReader(const std::string& path) : in_(path, std::ios::binary) {
    if (!in_) throw std::runtime_error("cannot open " + path);
    bool ok = true;
    std::uint32_t magic = read_le32(in_, ok);
    if (!ok) throw std::runtime_error(path + ": file too short");
    if (magic == kPcapNg) throw std::runtime_error(path + ": pcapng is not supported, convert with: editcap -F pcap in.pcapng out.pcap");

    if (magic == kMagicMicros) { swapped_ = false; nanos_ = false; }
    else if (magic == kMagicNanos) { swapped_ = false; nanos_ = true; }
    else if (bswap(magic) == kMagicMicros) { swapped_ = true; nanos_ = false; }
    else if (bswap(magic) == kMagicNanos) { swapped_ = true; nanos_ = true; }
    else throw std::runtime_error(path + ": not a pcap file");

    in_.ignore(4 + 4 + 4);  // version, thiszone, sigfigs
    snaplen_ = fix(read_le32(in_, ok));
    std::uint32_t link = fix(read_le32(in_, ok)) & 0x0fffffff;
    if (!ok) throw std::runtime_error(path + ": truncated header");
    link_ = static_cast<LinkType>(link);
    if (link_ != LinkType::Ethernet && link_ != LinkType::Raw && link_ != LinkType::LinuxSll)
        throw std::runtime_error("unsupported link type " + std::to_string(link));
}

std::uint32_t PcapReader::fix(std::uint32_t v) const { return swapped_ ? bswap(v) : v; }

std::optional<RawPacket> PcapReader::next() {
    bool ok = true;
    std::uint32_t sec = read_le32(in_, ok);
    if (!ok) return std::nullopt;  // clean end of file
    std::uint32_t frac = read_le32(in_, ok);
    std::uint32_t incl = read_le32(in_, ok);
    std::uint32_t orig = read_le32(in_, ok);
    if (!ok) throw std::runtime_error("truncated packet header");
    sec = fix(sec); frac = fix(frac); incl = fix(incl); orig = fix(orig);
    if (incl > kMaxRecord) throw std::runtime_error("corrupt record: length " + std::to_string(incl));

    RawPacket p;
    p.ts = sec + frac / (nanos_ ? 1e9 : 1e6);
    p.orig_len = orig;
    p.data.resize(incl);
    if (incl && !in_.read(reinterpret_cast<char*>(p.data.data()), incl)) throw std::runtime_error("truncated packet data");
    return p;
}

PcapWriter::PcapWriter(const std::string& path, LinkType link) : out_(path, std::ios::binary) {
    auto le32 = [&](std::uint32_t v) { for (int i = 0; i < 4; ++i) out_.put(static_cast<char>(v >> (8 * i))); };
    auto le16 = [&](std::uint16_t v) { out_.put(static_cast<char>(v)); out_.put(static_cast<char>(v >> 8)); };
    le32(kMagicMicros); le16(2); le16(4); le32(0); le32(0); le32(65535); le32(static_cast<std::uint32_t>(link));
}

void PcapWriter::write(double ts, const std::vector<std::uint8_t>& frame) {
    auto le32 = [&](std::uint32_t v) { for (int i = 0; i < 4; ++i) out_.put(static_cast<char>(v >> (8 * i))); };
    auto sec = static_cast<std::uint32_t>(ts);
    le32(sec);
    le32(static_cast<std::uint32_t>((ts - sec) * 1e6));
    le32(static_cast<std::uint32_t>(frame.size()));
    le32(static_cast<std::uint32_t>(frame.size()));
    out_.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(frame.size()));
}

std::string ipv4_to_string(std::uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 0xff) + "." +
           std::to_string((ip >> 8) & 0xff) + "." + std::to_string(ip & 0xff);
}

std::string mac_to_string(const std::uint8_t* m) {
    char buf[18];
    std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

}  // namespace ps
