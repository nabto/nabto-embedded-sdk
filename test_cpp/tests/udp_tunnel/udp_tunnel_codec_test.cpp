#include <boost/test/unit_test.hpp>

#include <modules/udp_tunnel/nm_udp_tunnel_codec.h>
#include <platform/np_allocator.h>

#include <nlohmann/json.hpp>

#include <map>
#include <memory>
#include <mutex>
#include <stdlib.h>
#include <string>
#include <vector>

extern const unsigned char nabtoTestUdpTunnelFragmentsJson[];
extern const size_t nabtoTestUdpTunnelFragmentsJsonSize;

namespace {

std::vector<uint8_t> fromHex(const std::string& hex)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back((uint8_t)std::stoul(hex.substr(i, 2), nullptr, 16));
    }
    return out;
}

nlohmann::json loadVectors()
{
    // test-vectors/udp_tunnel_fragments.json, compiled into the test.
    return nlohmann::json::parse(nabtoTestUdpTunnelFragmentsJson, nabtoTestUdpTunnelFragmentsJson + nabtoTestUdpTunnelFragmentsJsonSize);
}

struct Encoded {
    enum nm_udp_tunnel_split_result result;
    std::vector<std::vector<uint8_t> > packets;
};

Encoded encode(const std::vector<uint8_t>& payload, size_t maxDatagramPayload, size_t peerMaxDatagramSize, uint64_t datagramId)
{
    Encoded e;
    struct nm_udp_tunnel_split split;
    e.result = nm_udp_tunnel_split(&split, payload.data(), payload.size(), maxDatagramPayload, peerMaxDatagramSize, datagramId);
    std::vector<uint8_t> out(maxDatagramPayload);
    if (e.result == NM_UDP_TUNNEL_SPLIT_UNFRAGMENTED) {
        size_t n = nm_udp_tunnel_write_unfragmented(payload.data(), payload.size(), out.data(), out.size());
        BOOST_REQUIRE(n > 0);
        e.packets.emplace_back(out.begin(), out.begin() + n);
    } else if (e.result == NM_UDP_TUNNEL_SPLIT_FRAGMENTED) {
        for (int i = 0; i < split.fragmentCount; i++) {
            size_t n = nm_udp_tunnel_write_fragment(&split, (uint8_t)i, out.data(), out.size());
            BOOST_REQUIRE(n > 0);
            e.packets.emplace_back(out.begin(), out.begin() + n);
        }
    }
    return e;
}

std::string resultName(enum nm_udp_tunnel_split_result r)
{
    switch (r) {
        case NM_UDP_TUNNEL_SPLIT_UNFRAGMENTED: return "unfragmented";
        case NM_UDP_TUNNEL_SPLIT_FRAGMENTED: return "fragmented";
        case NM_UDP_TUNNEL_SPLIT_DROP: return "dropped";
    }
    return "";
}

/**
 * Counts the bytes allocated through the platform allocator and not freed
 * yet, and keeps the largest count.
 */
class PeakAllocator {
 public:
    PeakAllocator()
    {
        original_ = *np_allocator_get();
        struct nn_allocator counting;
        counting.calloc = &PeakAllocator::callocImpl;
        counting.free = &PeakAllocator::freeImpl;
        instance() = this;
        np_allocator_set(&counting);
    }

    ~PeakAllocator()
    {
        np_allocator_set(&original_);
        instance() = nullptr;
    }

    size_t peak()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return peak_;
    }

    size_t live()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return bytes_;
    }

 private:
    static void* callocImpl(size_t n, size_t size)
    {
        void* ptr = calloc(n, size);
        PeakAllocator* self = instance();
        if (self != nullptr && ptr != NULL) {
            std::lock_guard<std::mutex> lock(self->mutex_);
            self->live_[ptr] = n * size;
            self->bytes_ += n * size;
            if (self->bytes_ > self->peak_) {
                self->peak_ = self->bytes_;
            }
        }
        return ptr;
    }

    static void freeImpl(void* ptr)
    {
        PeakAllocator* self = instance();
        if (self != nullptr) {
            std::lock_guard<std::mutex> lock(self->mutex_);
            auto it = self->live_.find(ptr);
            if (it != self->live_.end()) {
                self->bytes_ -= it->second;
                self->live_.erase(it);
            }
        }
        free(ptr);
    }

    static PeakAllocator*& instance()
    {
        static PeakAllocator* instance = nullptr;
        return instance;
    }

    struct nn_allocator original_;
    std::mutex mutex_;
    std::map<void*, size_t> live_;
    size_t bytes_ = 0;
    size_t peak_ = 0;
};

class Receiver {
 public:
    Receiver(size_t maxDatagramSize) { nm_udp_tunnel_reassembler_init(&r_, maxDatagramSize); }
    ~Receiver() { nm_udp_tunnel_reassembler_deinit(&r_); }

    void handle(const std::vector<uint8_t>& packet, uint32_t now)
    {
        // An allocation of exactly the packet size, so ASan sees reads past
        // the end.
        std::unique_ptr<uint8_t[]> exact(new uint8_t[packet.size() == 0 ? 1 : packet.size()]);
        std::copy(packet.begin(), packet.end(), exact.get());
        nm_udp_tunnel_reassembler_handle(&r_, exact.get(), packet.size(), now, &Receiver::deliver, this);
    }

    static void deliver(const uint8_t* payload, size_t length, void* userData)
    {
        ((Receiver*)userData)->delivered_.emplace_back(payload, payload + length);
    }

    struct nm_udp_tunnel_reassembler r_;
    std::vector<std::vector<uint8_t> > delivered_;
};

std::vector<uint8_t> fragment(uint64_t id, uint8_t index, uint8_t count, size_t length, uint8_t fill)
{
    std::vector<uint8_t> p = {NM_UDP_TUNNEL_FLAG_FRAGMENTED};
    // ids below 64 are one byte varints
    BOOST_REQUIRE(id < 64);
    p.push_back((uint8_t)id);
    p.push_back(index);
    p.push_back(count);
    p.insert(p.end(), length, fill);
    return p;
}

} // namespace

BOOST_AUTO_TEST_SUITE(udp_tunnel)

BOOST_AUTO_TEST_CASE(codec_encode_vectors)
{
    nlohmann::json vectors = loadVectors();
    BOOST_REQUIRE(vectors["encode"].size() > 0u);
    for (auto& v : vectors["encode"]) {
        std::string name = v["name"].get<std::string>();
        BOOST_TEST_CONTEXT(name)
        {
            Encoded e = encode(fromHex(v["payload"].get<std::string>()), v["maxDatagramPayload"].get<size_t>(), v["peerMaxDatagramSize"].get<size_t>(), v["datagramId"].get<uint64_t>());
            BOOST_TEST(resultName(e.result) == v["result"].get<std::string>());
            std::vector<std::vector<uint8_t> > expected;
            for (auto& p : v["packets"]) {
                expected.push_back(fromHex(p.get<std::string>()));
            }
            BOOST_TEST(e.packets == expected);
        }
    }
}

BOOST_AUTO_TEST_CASE(codec_decode_vectors)
{
    nlohmann::json vectors = loadVectors();
    BOOST_REQUIRE(vectors["decode"].size() > 0u);
    for (auto& v : vectors["decode"]) {
        std::string name = v["name"].get<std::string>();
        BOOST_TEST_CONTEXT(name)
        {
            Receiver r(v["maxDatagramSize"].get<size_t>());
            for (auto& p : v["packets"]) {
                r.handle(fromHex(p.get<std::string>()), 0);
            }
            std::vector<std::vector<uint8_t> > expected;
            for (auto& d : v["delivered"]) {
                expected.push_back(fromHex(d.get<std::string>()));
            }
            BOOST_TEST(r.delivered_ == expected);
        }
    }
}

BOOST_AUTO_TEST_CASE(codec_unfragmented_out_buffer_too_small)
{
    uint8_t payload[10] = {0};
    uint8_t out[10];
    BOOST_TEST(nm_udp_tunnel_write_unfragmented(payload, sizeof(payload), out, sizeof(out)) == 0u);
    BOOST_TEST(nm_udp_tunnel_write_unfragmented(payload, sizeof(payload) - 1, out, sizeof(out)) == sizeof(out));
}

BOOST_AUTO_TEST_CASE(codec_more_than_255_fragments_dropped)
{
    // 10 bytes of data in each fragment.
    std::vector<uint8_t> payload(255 * 10 + 1, 0x42);
    struct nm_udp_tunnel_split split;
    BOOST_TEST(nm_udp_tunnel_split(&split, payload.data(), payload.size(), 14, 65507, 1) == NM_UDP_TUNNEL_SPLIT_DROP);
    BOOST_TEST(nm_udp_tunnel_split(&split, payload.data(), payload.size() - 1, 14, 65507, 1) == NM_UDP_TUNNEL_SPLIT_FRAGMENTED);
    BOOST_TEST(split.fragmentCount == 255);
}

BOOST_AUTO_TEST_CASE(codec_fragment_index_out_of_range)
{
    std::vector<uint8_t> payload(2000, 0x42);
    struct nm_udp_tunnel_split split;
    BOOST_REQUIRE(nm_udp_tunnel_split(&split, payload.data(), payload.size(), 1022, 2048, 1) == NM_UDP_TUNNEL_SPLIT_FRAGMENTED);
    uint8_t out[1022];
    BOOST_TEST(nm_udp_tunnel_write_fragment(&split, split.fragmentCount, out, sizeof(out)) == 0u);
    BOOST_TEST(nm_udp_tunnel_write_fragment(&split, 0, out, 100) == 0u);
}

BOOST_AUTO_TEST_CASE(reassembly_timeout_1s)
{
    Receiver r(2048);
    r.handle(fragment(1, 0, 2, 10, 0xAA), 5000);
    uint32_t when = 0;
    BOOST_TEST(nm_udp_tunnel_reassembler_next_expiry(&r.r_, &when));
    BOOST_TEST(when == 6000u);
    nm_udp_tunnel_reassembler_expire(&r.r_, 5999);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 1u);
    nm_udp_tunnel_reassembler_expire(&r.r_, 6000);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 0u);
    BOOST_TEST(!nm_udp_tunnel_reassembler_next_expiry(&r.r_, &when));
    // The rest of the payload arrives too late and starts a reassembly which
    // never completes.
    r.handle(fragment(1, 1, 2, 5, 0xAA), 6001);
    BOOST_TEST(r.delivered_.empty());
}

BOOST_AUTO_TEST_CASE(reassembly_timeout_checked_on_arrival)
{
    // An expired reassembly is dropped when the next fragment arrives, even
    // if expire was not called.
    Receiver r(2048);
    r.handle(fragment(1, 0, 2, 10, 0xAA), 0);
    r.handle(fragment(1, 1, 2, 5, 0xAA), 1000);
    BOOST_TEST(r.delivered_.empty());
    r.handle(fragment(2, 0, 2, 10, 0xAA), 1000);
    r.handle(fragment(2, 1, 2, 5, 0xAA), 1999);
    BOOST_TEST(r.delivered_.size() == 1u);
}

BOOST_AUTO_TEST_CASE(reassembly_timeout_across_timestamp_wrap)
{
    Receiver r(2048);
    r.handle(fragment(1, 0, 2, 10, 0xAA), 0xFFFFFF00u);
    nm_udp_tunnel_reassembler_expire(&r.r_, 0xFFFFFF00u + 999u);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 1u);
    r.handle(fragment(1, 1, 2, 5, 0xAA), 0xFFFFFF00u + 999u);
    BOOST_TEST(r.delivered_.size() == 1u);
}

BOOST_AUTO_TEST_CASE(reassembly_oldest_of_5_evicted)
{
    Receiver r(2048);
    for (uint8_t id = 1; id <= 5; id++) {
        r.handle(fragment(id, 0, 2, 10, id), id);
        BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == (id <= 4 ? id : 4u));
    }
    // id 1 was the oldest and is gone, its last fragment starts a new
    // reassembly which drops the oldest remaining one, id 2.
    r.handle(fragment(1, 1, 2, 5, 1), 10);
    BOOST_TEST(r.delivered_.empty());
    r.handle(fragment(2, 1, 2, 5, 2), 10);
    BOOST_TEST(r.delivered_.empty());
    r.handle(fragment(5, 1, 2, 5, 5), 10);
    BOOST_TEST(r.delivered_.size() == 1u);
}

BOOST_AUTO_TEST_CASE(invalid_fragment_does_not_evict_a_reassembly)
{
    // All four slots are in use. A fragment of a new datagramId whose index
    // is not below its count is invalid, it takes no slot.
    Receiver r(2048);
    for (uint8_t id = 1; id <= 4; id++) {
        r.handle(fragment(id, 0, 2, 10, id), id);
    }
    r.handle(fragment(9, 2, 2, 10, 9), 5);
    r.handle(fragment(9, 7, 3, 10, 9), 5);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 4u);
    for (uint8_t id = 1; id <= 4; id++) {
        r.handle(fragment(id, 1, 2, 5, id), 6);
    }
    BOOST_TEST(r.delivered_.size() == 4u);
    // For the datagramId of a reassembly it still drops that reassembly.
    r.handle(fragment(1, 0, 2, 10, 1), 7);
    r.handle(fragment(1, 2, 2, 10, 1), 7);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 0u);
    r.handle(fragment(1, 1, 2, 5, 1), 7);
    BOOST_TEST(r.delivered_.size() == 4u);
}

BOOST_AUTO_TEST_CASE(fragment_which_starts_no_reassembly_does_not_evict)
{
    // All four slots are in use. A fragment of a new datagramId which
    // cannot be the first fragment of a reassembly takes no slot: an empty
    // one, and one which makes the payload larger than MaxDatagramSize,
    // alone or since the fragments before a final fragment are at least
    // as large as it (3 fragments with a final one of 700 bytes are at
    // least 2100 bytes).
    Receiver r(2048);
    for (uint8_t id = 1; id <= 4; id++) {
        r.handle(fragment(id, 0, 2, 10, id), id);
    }
    r.handle(fragment(9, 0, 2, 0, 9), 5);
    r.handle(fragment(10, 1, 2, 0, 10), 5);
    r.handle(fragment(11, 0, 2, 2048, 11), 5);
    r.handle(fragment(12, 1, 2, 2049, 12), 5);
    r.handle(fragment(13, 2, 3, 700, 13), 5);
    r.handle(fragment(14, 1, 2, 1025, 14), 5);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 4u);
    for (uint8_t id = 1; id <= 4; id++) {
        r.handle(fragment(id, 1, 2, 5, id), 6);
    }
    BOOST_TEST(r.delivered_.size() == 4u);
    // A valid fragment of a new datagramId still takes the oldest slot.
    for (uint8_t id = 1; id <= 5; id++) {
        r.handle(fragment(id, 0, 2, 10, id), 7);
    }
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 4u);
    r.handle(fragment(1, 1, 2, 5, 1), 8);
    BOOST_TEST(r.delivered_.size() == 4u);
    r.handle(fragment(5, 1, 2, 5, 5), 8);
    BOOST_TEST(r.delivered_.size() == 5u);
}

BOOST_AUTO_TEST_CASE(replacing_the_oldest_reassembly_stays_within_the_memory_bound)
{
    // Four reassemblies hold a buffer of MaxDatagramSize each. The fragment
    // of a fifth datagramId replaces the oldest one: its buffer is freed
    // before the new one is allocated, so the reassembler never holds more
    // than 4 times MaxDatagramSize.
    PeakAllocator allocator;
    {
        Receiver r(2048);
        for (uint8_t id = 1; id <= 4; id++) {
            r.handle(fragment(id, 0, 2, 1024, id), id);
        }
        BOOST_TEST(allocator.live() == 4u * 2048u);
        r.handle(fragment(5, 0, 2, 1024, 5), 5);
        BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 4u);
        BOOST_TEST(allocator.live() == 4u * 2048u);
        BOOST_TEST(allocator.peak() == 4u * 2048u);
    }
    BOOST_TEST(allocator.live() == 0u);
}

BOOST_AUTO_TEST_CASE(reassembly_memory_is_bounded_by_max_datagram_size)
{
    Receiver r(100);
    // 3 fragments of 40 bytes could be 120 bytes, but the last fragment can
    // be smaller. The minimum, 81 bytes, fits, so the reassembly starts with
    // a buffer which is not larger than the max.
    r.handle(fragment(1, 0, 3, 40, 1), 0);
    BOOST_REQUIRE(nm_udp_tunnel_reassembler_count(&r.r_) == 1u);
    for (auto& a : r.r_.reassemblies) {
        if (a.active) {
            BOOST_TEST(a.bufferSize <= 100u);
        }
    }
    // A last fragment which makes the payload larger than the max drops it.
    r.handle(fragment(1, 2, 3, 21, 1), 0);
    BOOST_TEST(nm_udp_tunnel_reassembler_count(&r.r_) == 0u);
    r.handle(fragment(2, 0, 3, 40, 1), 0);
    r.handle(fragment(2, 2, 3, 20, 1), 0);
    r.handle(fragment(2, 1, 3, 40, 1), 0);
    BOOST_REQUIRE(r.delivered_.size() == 1u);
    BOOST_TEST(r.delivered_[0].size() == 100u);
}

BOOST_AUTO_TEST_CASE(reassembly_last_fragment_first_is_kept)
{
    Receiver r(2048);
    std::vector<uint8_t> last = fragment(3, 2, 3, 7, 0x33);
    r.handle(last, 0);
    r.handle(fragment(3, 0, 3, 9, 0x11), 0);
    r.handle(fragment(3, 1, 3, 9, 0x22), 0);
    BOOST_REQUIRE(r.delivered_.size() == 1u);
    std::vector<uint8_t> expected;
    expected.insert(expected.end(), 9, 0x11);
    expected.insert(expected.end(), 9, 0x22);
    expected.insert(expected.end(), 7, 0x33);
    BOOST_TEST(r.delivered_[0] == expected);
}

BOOST_AUTO_TEST_SUITE_END()
