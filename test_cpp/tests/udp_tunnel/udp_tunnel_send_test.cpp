#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_datagram.h>
#include <core/nc_packet.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>

#include <util/test_owner.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <future>
#include <vector>

namespace {

nabto::test::TestOwner testOwner;

/**
 * A datagram connection whose sender keeps the packets until the test
 * completes them.
 */
class SendFixture {
 public:
    SendFixture() : tp_(nabto::test::TestPlatform::create()), pl_(tp_->getPlatform())
    {
        run([this]() { nc_datagram_connection_init(&dc_, pl_, &SendFixture::sender, this, &testOwner.ref); });
    }
    ~SendFixture()
    {
        run([this]() {
            for (auto& s : senders_) {
                nm_udp_tunnel_sender_deinit(s.second.get());
            }
            complete();
            nc_datagram_connection_deinit(&dc_);
        });
        run([]() {});
    }

    void run(std::function<void()> fn)
    {
        struct Ctx {
            std::function<void()> fn;
            std::promise<void> done;
        } ctx{fn, {}};
        struct np_event* ev = NULL;
        np_event_queue_create_event(&pl_->eq, [](void* d) {
            Ctx* c = (Ctx*)d;
            c->fn();
            c->done.set_value();
        }, &ctx, &ev);
        np_event_queue_post(&pl_->eq, ev);
        ctx.done.get_future().get();
        np_event_queue_destroy_event(&pl_->eq, ev);
    }

    void complete()
    {
        for (auto ctx : pending_) {
            np_completion_event_resolve(&ctx->ev, NABTO_EC_OK);
        }
        pending_.clear();
    }

    enum nm_udp_tunnel_send_result send(uint64_t port, uint64_t* nextId, size_t peerMax, size_t length)
    {
        std::vector<uint8_t> payload(length, 0x42);
        return sendBytes(port, nextId, peerMax, payload);
    }

    /**
     * Send with the sender of the port, one sender for each port as for
     * each flow.
     */
    enum nm_udp_tunnel_send_result sendBytes(uint64_t port, uint64_t* nextId, size_t peerMax, const std::vector<uint8_t>& payload)
    {
        enum nm_udp_tunnel_send_result r = NM_UDP_TUNNEL_SEND_DROPPED;
        run([&]() {
            auto it = senders_.find(port);
            if (it == senders_.end()) {
                auto sender = std::unique_ptr<struct nm_udp_tunnel_sender>(new struct nm_udp_tunnel_sender);
                nm_udp_tunnel_sender_init(sender.get());
                it = senders_.emplace(port, std::move(sender)).first;
            }
            nm_udp_tunnel_sender_open(it->second.get(), &dc_, port, nextId, peerMax);
            r = nm_udp_tunnel_sender_send(it->second.get(), payload.data(), payload.size());
        });
        return r;
    }

    /**
     * Complete sends until nothing is outstanding, as DTLS sending its
     * queue. Returns the number of rounds.
     */
    size_t drain()
    {
        size_t rounds = 0;
        while (true) {
            bool any = false;
            run([&]() {
                any = !pending_.empty();
                complete();
            });
            // The completions run in their own events.
            run([]() {});
            if (!any) {
                return rounds;
            }
            rounds++;
        }
    }

    /**
     * Reassemble every packet sent so far like the client does.
     */
    std::vector<std::vector<uint8_t> > reassembled(size_t maxDatagramSize)
    {
        std::vector<std::vector<uint8_t> > out;
        struct nm_udp_tunnel_reassembler r;
        nm_udp_tunnel_reassembler_init(&r, maxDatagramSize);
        for (auto& p : sent_) {
            uint64_t port = 0;
            uint8_t portLength = 0;
            BOOST_REQUIRE(var_uint_read(p.data() + 1, (uint16_t)(p.size() - 1), &port, &portLength));
            nm_udp_tunnel_reassembler_handle(&r, p.data() + 1 + portLength, p.size() - 1 - portLength, 0, [](const uint8_t* d, size_t n, void* data) {
                ((std::vector<std::vector<uint8_t> >*)data)->emplace_back(d, d + n);
            }, &out);
        }
        nm_udp_tunnel_reassembler_deinit(&r);
        return out;
    }

    static np_error_code sender(struct np_dtls_send_context* sendCtx, void* data)
    {
        SendFixture* self = (SendFixture*)data;
        self->sent_.emplace_back(sendCtx->buffer, sendCtx->buffer + sendCtx->bufferSize);
        np_completion_event_arm(&sendCtx->ev);
        self->pending_.push_back(sendCtx);
        return NABTO_EC_OK;
    }

    /**
     * The datagramIds of the fragments sent so far, in send order.
     */
    std::vector<uint64_t> fragmentIds()
    {
        std::vector<uint64_t> ids;
        for (auto& p : sent_) {
            // application type, port, then the tunnel payload
            uint64_t port = 0;
            uint8_t portLength = 0;
            BOOST_REQUIRE(var_uint_read(p.data() + 1, (uint16_t)(p.size() - 1), &port, &portLength));
            struct nm_udp_tunnel_packet packet;
            BOOST_REQUIRE(nm_udp_tunnel_parse(p.data() + 1 + portLength, p.size() - 1 - portLength, &packet));
            if (packet.fragmented) {
                ids.push_back(packet.datagramId);
            }
        }
        return ids;
    }

    std::unique_ptr<nabto::test::TestPlatform> tp_;
    struct np_platform* pl_;
    struct nc_datagram_connection dc_;
    std::vector<std::vector<uint8_t> > sent_;
    std::vector<struct np_dtls_send_context*> pending_;
    std::map<uint64_t, std::unique_ptr<struct nm_udp_tunnel_sender> > senders_;
};

std::vector<uint8_t> pattern(size_t length, uint8_t seed)
{
    std::vector<uint8_t> p(length);
    for (size_t i = 0; i < length; i++) {
        p[i] = (uint8_t)(i * 31 + seed + (i >> 8));
    }
    return p;
}

} // namespace

BOOST_AUTO_TEST_SUITE(udp_tunnel)

BOOST_AUTO_TEST_CASE(send_unfragmented_does_not_use_a_datagram_id)
{
    SendFixture f;
    uint64_t nextId = 0;
    BOOST_TEST(f.send(1, &nextId, 2048, 1021) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 0u);
    BOOST_REQUIRE(f.sent_.size() == 1u);
    BOOST_TEST(f.sent_[0].size() == 1024u);
}

BOOST_AUTO_TEST_CASE(datagram_id_never_repeats)
{
    // Two flows on the same connection share the counter.
    SendFixture f;
    uint64_t nextId = 0;
    for (int i = 0; i < 4; i++) {
        BOOST_TEST(f.send(1, &nextId, 2048, 1472) == NM_UDP_TUNNEL_SEND_OK);
        BOOST_TEST(f.send(2, &nextId, 2048, 2048) == NM_UDP_TUNNEL_SEND_OK);
        f.run([&]() { f.complete(); });
    }
    BOOST_TEST(nextId == 8u);
    std::vector<uint64_t> ids = f.fragmentIds();
    std::vector<uint64_t> expected;
    for (uint64_t id = 0; id < 8; id++) {
        size_t fragments = (id % 2 == 0) ? 2 : 3;
        expected.insert(expected.end(), fragments, id);
    }
    BOOST_TEST(ids == expected);
}

BOOST_AUTO_TEST_CASE(connection_closes_at_varint62_max)
{
    SendFixture f;
    uint64_t nextId = NM_UDP_TUNNEL_MAX_DATAGRAM_ID - 1;
    BOOST_TEST(f.send(1, &nextId, 2048, 1472) == NM_UDP_TUNNEL_SEND_OK);
    // The largest id is used, then the connection must be closed.
    BOOST_TEST(f.send(1, &nextId, 2048, 1472) == NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION);
    BOOST_TEST(f.fragmentIds() == std::vector<uint64_t>({
        NM_UDP_TUNNEL_MAX_DATAGRAM_ID - 1, NM_UDP_TUNNEL_MAX_DATAGRAM_ID - 1,
        NM_UDP_TUNNEL_MAX_DATAGRAM_ID, NM_UDP_TUNNEL_MAX_DATAGRAM_ID}));
    size_t sent = f.sent_.size();
    // The counter never wraps, a fragmented payload is not sent anymore.
    BOOST_TEST(f.send(1, &nextId, 2048, 1472) == NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION);
    BOOST_TEST(f.sent_.size() == sent);
    // Unfragmented payloads do not need an id.
    BOOST_TEST(f.send(1, &nextId, 2048, 100) == NM_UDP_TUNNEL_SEND_OK);
}

BOOST_AUTO_TEST_CASE(send_larger_than_peer_max_dropped)
{
    SendFixture f;
    uint64_t nextId = 0;
    BOOST_TEST(f.send(1, &nextId, 2048, 2049) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(f.sent_.empty());
    BOOST_TEST(nextId == 0u);
}

BOOST_AUTO_TEST_CASE(fragments_wait_for_free_slots)
{
    SendFixture f;
    uint64_t nextId = 0;
    // Leave room for 2 datagrams.
    for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED - 2; i++) {
        BOOST_TEST(f.send(1, &nextId, 2048, 10) == NM_UDP_TUNNEL_SEND_OK);
    }
    size_t sent = f.sent_.size();
    // 3 fragments, 2 go now and the last when a slot frees.
    std::vector<uint8_t> payload = pattern(2048, 1);
    BOOST_TEST(f.sendBytes(2, &nextId, 2048, payload) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 1u);
    BOOST_TEST(f.sent_.size() == sent + 2);
    f.drain();
    BOOST_TEST(f.sent_.size() == sent + 3);
    auto out = f.reassembled(2048);
    BOOST_REQUIRE(out.size() == NC_DATAGRAM_MAX_QUEUED - 2 + 1);
    BOOST_TEST(out.back() == payload, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(payload_of_more_than_16_fragments_is_sent_whole)
{
    // 16289 bytes need 17 fragments of at most 1018 bytes, one more than
    // the send queue holds.
    SendFixture f;
    uint64_t nextId = 0;
    std::vector<uint8_t> payload = pattern(16289, 2);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, payload) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(f.sent_.size() == (size_t)NC_DATAGRAM_MAX_QUEUED);
    f.drain();
    BOOST_TEST(f.sent_.size() == 17u);
    BOOST_TEST(f.fragmentIds() == std::vector<uint64_t>(17, 0));
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST(out[0] == payload, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(largest_payload_is_sent_whole)
{
    SendFixture f;
    uint64_t nextId = 0;
    std::vector<uint8_t> payload = pattern(65507, 3);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, payload) == NM_UDP_TUNNEL_SEND_OK);
    f.drain();
    // ceil(65507 / 1018) fragments.
    BOOST_TEST(f.sent_.size() == 65u);
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST(out[0] == payload, boost::test_tools::per_element());
    BOOST_TEST(nextId == 1u);
}

BOOST_AUTO_TEST_CASE(second_waiting_payload_is_dropped_without_an_id)
{
    // The budget is one waiting payload for each flow.
    SendFixture f;
    uint64_t nextId = 0;
    std::vector<uint8_t> first = pattern(20000, 4);
    std::vector<uint8_t> second = pattern(20000, 5);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, first) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, second) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(nextId == 1u);
    // An unfragmented payload finds no free slot either.
    BOOST_TEST(f.send(1, &nextId, 65507, 100) == NM_UDP_TUNNEL_SEND_DROPPED);
    // Another flow of the connection may wait at the same time.
    std::vector<uint8_t> other = pattern(3000, 6);
    BOOST_TEST(f.sendBytes(2, &nextId, 65507, other) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 2u);
    f.drain();
    // When the first is out the flow takes a new payload with the next id.
    std::vector<uint8_t> third = pattern(3000, 7);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, third) == NM_UDP_TUNNEL_SEND_OK);
    f.drain();
    BOOST_TEST(nextId == 3u);
    auto ids = f.fragmentIds();
    // Every id is used by one payload only: 20 fragments of id 0, 3 of id
    // 1 and 3 of id 2.
    BOOST_TEST(std::count(ids.begin(), ids.end(), 0u) == 20);
    BOOST_TEST(std::count(ids.begin(), ids.end(), 1u) == 3);
    BOOST_TEST(std::count(ids.begin(), ids.end(), 2u) == 3);
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 3u);
    BOOST_TEST((std::find(out.begin(), out.end(), first) != out.end()));
    BOOST_TEST((std::find(out.begin(), out.end(), other) != out.end()));
    BOOST_TEST((std::find(out.begin(), out.end(), third) != out.end()));
}

BOOST_AUTO_TEST_CASE(waiting_payload_is_freed_when_the_sender_closes)
{
    SendFixture f;
    uint64_t nextId = 0;
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, pattern(30000, 8)) == NM_UDP_TUNNEL_SEND_OK);
    f.run([&]() { nm_udp_tunnel_sender_deinit(f.senders_[1].get()); });
    f.drain();
    BOOST_TEST(f.sent_.size() == (size_t)NC_DATAGRAM_MAX_QUEUED);
}

BOOST_AUTO_TEST_SUITE_END()
