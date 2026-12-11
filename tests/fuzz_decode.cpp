// libFuzzer entry point: cmake -DPS_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++ && ./ps_fuzz -max_total_time=60
#include <cstddef>
#include <cstdint>

#include "ps/analyzer.hpp"
#include "ps/decode.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static ps::Analyzer analyzer;
    ps::RawPacket raw;
    raw.data.assign(data, data + size);
    raw.orig_len = static_cast<std::uint32_t>(size);
    for (auto link : {ps::LinkType::Ethernet, ps::LinkType::Raw, ps::LinkType::LinuxSll})
        analyzer.feed(ps::decode(raw, link));
    return 0;
}
