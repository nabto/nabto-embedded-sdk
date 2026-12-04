#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_datagram.h>
#include <core/nc_packet.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>

#include <util/test_owner.hpp>

#include <functional>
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
        enum nm_udp_tunnel_send_result r = NM_UDP_TUNNEL_SEND_DROPPED;
        run([&]() { r = nm_udp_tunnel_send_payload(&dc_, port, nextId, peerMax, payload.data(), payload.size()); });
        return r;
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
};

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

BOOST_AUTO_TEST_CASE(send_dropped_when_queue_cannot_take_all_fragments)
{
    SendFixture f;
    uint64_t nextId = 0;
    // Leave room for 2 datagrams.
    for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED - 2; i++) {
        BOOST_TEST(f.send(1, &nextId, 2048, 10) == NM_UDP_TUNNEL_SEND_OK);
    }
    size_t sent = f.sent_.size();
    // 3 fragments do not fit, no fragment is sent and the id is not used.
    BOOST_TEST(f.send(1, &nextId, 2048, 2048) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(f.sent_.size() == sent);
    BOOST_TEST(nextId == 0u);
    // 2 fragments fit.
    BOOST_TEST(f.send(1, &nextId, 2048, 1472) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 1u);
}

BOOST_AUTO_TEST_SUITE_END()
