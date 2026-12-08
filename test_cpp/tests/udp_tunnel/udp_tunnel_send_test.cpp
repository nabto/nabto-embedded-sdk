#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_datagram.h>
#include <core/nc_packet.h>
#include <modules/communication_buffer/nm_communication_buffer.h>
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
 * The largest fragment threshold with the communication buffers of this
 * build, which the standard buffer module of the test platform uses.
 */
const size_t buildMaxThreshold = nm_udp_tunnel_max_fragment_threshold(NABTO_COMMUNICATION_BUFFER_LENGTH);

/**
 * Most tests send with the default fragment threshold of 1024 and expect its
 * fragment sizes, which needs a connection which can carry it with any port.
 */
boost::test_tools::assertion_result defaultThresholdFits(boost::unit_test::test_unit_id)
{
    boost::test_tools::assertion_result r(NABTO_COMMUNICATION_BUFFER_LENGTH - NC_DATAGRAM_BUFFER_OVERHEAD >= NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD + NM_UDP_TUNNEL_PACKET_OVERHEAD);
    r.message() << "the communication buffer of this build cannot carry the default fragment threshold";
    return r;
}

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
     * each flow. The sender of a port is opened at its first send, with the
     * fragment threshold of the fixture at that time.
     */
    enum nm_udp_tunnel_send_result sendBytes(uint64_t port, uint64_t* nextId, size_t peerMax, const std::vector<uint8_t>& payload)
    {
        enum nm_udp_tunnel_send_result r = NM_UDP_TUNNEL_SEND_DROPPED;
        np_error_code opened = NABTO_EC_OK;
        // No assertion on the event thread: a fatal one would throw before
        // run is told the function is done.
        run([&]() {
            auto it = senders_.find(port);
            if (it == senders_.end()) {
                auto sender = std::unique_ptr<struct nm_udp_tunnel_sender>(new struct nm_udp_tunnel_sender);
                nm_udp_tunnel_sender_init(sender.get());
                opened = nm_udp_tunnel_sender_open(sender.get(), &dc_, port, nextId, peerMax, threshold_);
                if (opened != NABTO_EC_OK) {
                    nm_udp_tunnel_sender_deinit(sender.get());
                    return;
                }
                it = senders_.emplace(port, std::move(sender)).first;
            }
            r = nm_udp_tunnel_sender_send(it->second.get(), payload.data(), payload.size());
        });
        BOOST_REQUIRE(opened == NABTO_EC_OK);
        return r;
    }

    /**
     * The tunnel payloads of the datagrams sent so far, after the
     * application type 0x06, the experimental type 0x0001 and the port, which
     * every datagram has to start with.
     */
    std::vector<std::vector<uint8_t> > tunnelPayloads()
    {
        std::vector<std::vector<uint8_t> > out;
        for (auto& p : sent_) {
            BOOST_REQUIRE(p.size() >= 4u);
            BOOST_REQUIRE(p[0] == 0x06);
            BOOST_REQUIRE(p[1] == 0x00);
            BOOST_REQUIRE(p[2] == 0x01);
            uint64_t port = 0;
            uint8_t portLength = 0;
            BOOST_REQUIRE(var_uint_read(p.data() + 3, (uint16_t)(p.size() - 3), &port, &portLength));
            out.emplace_back(p.begin() + 3 + portLength, p.end());
        }
        return out;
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
        for (auto& p : tunnelPayloads()) {
            nm_udp_tunnel_reassembler_handle(&r, p.data(), p.size(), 0, [](const uint8_t* d, size_t n, void* data) {
                ((std::vector<std::vector<uint8_t> >*)data)->emplace_back(d, d + n);
            }, &out);
        }
        nm_udp_tunnel_reassembler_deinit(&r);
        return out;
    }

    static np_error_code sender(struct np_dtls_send_context* sendCtx, void* data)
    {
        SendFixture* self = (SendFixture*)data;
        if (self->refuseSends_) {
            return NABTO_EC_FAILED_TO_SEND_PACKET;
        }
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
        for (auto& p : tunnelPayloads()) {
            struct nm_udp_tunnel_packet packet;
            BOOST_REQUIRE(nm_udp_tunnel_parse(p.data(), p.size(), &packet));
            if (packet.fragmented) {
                ids.push_back(packet.datagramId);
            }
        }
        return ids;
    }

    std::unique_ptr<nabto::test::TestPlatform> tp_;
    struct np_platform* pl_;
    struct nc_datagram_connection dc_;
    // The connection refuses every send, as when DTLS cannot send. Set on
    // the test thread while nothing is being sent.
    bool refuseSends_ = false;
    std::vector<std::vector<uint8_t> > sent_;
    std::vector<struct np_dtls_send_context*> pending_;
    std::map<uint64_t, std::unique_ptr<struct nm_udp_tunnel_sender> > senders_;
    size_t threshold_ = NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD;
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

BOOST_AUTO_TEST_CASE(send_unfragmented_does_not_use_a_datagram_id, *boost::unit_test::precondition(defaultThresholdFits))
{
    SendFixture f;
    uint64_t nextId = 0;
    BOOST_TEST(f.send(1, &nextId, 2048, 1024) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 0u);
    BOOST_REQUIRE(f.sent_.size() == 1u);
    // Application type, experimental type, 1 byte port, flags and the
    // payload.
    BOOST_TEST(f.sent_[0].size() == 1029u);
}

BOOST_AUTO_TEST_CASE(default_fragment_threshold_is_1024_for_every_port_length, *boost::unit_test::precondition(defaultThresholdFits))
{
    BOOST_TEST(NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD == 1024);
    // Ports with a 1, 2, 4 and 8 byte varint62.
    std::vector<uint64_t> ports = {1, 64, 16384, UINT64_C(1) << 30};
    for (uint64_t port : ports) {
        BOOST_TEST_CONTEXT("port " << port)
        {
            SendFixture f;
            uint64_t nextId = 0;
            std::vector<uint8_t> whole = pattern(1024, 9);
            std::vector<uint8_t> split = pattern(1025, 10);
            BOOST_TEST(f.sendBytes(port, &nextId, 2048, whole) == NM_UDP_TUNNEL_SEND_OK);
            BOOST_TEST(f.sent_.size() == 1u);
            BOOST_TEST(nextId == 0u);
            BOOST_TEST(f.sendBytes(port, &nextId, 2048, split) == NM_UDP_TUNNEL_SEND_OK);
            BOOST_TEST(f.sent_.size() == 3u);
            BOOST_TEST(nextId == 1u);
            auto out = f.reassembled(2048);
            BOOST_REQUIRE(out.size() == 2u);
            BOOST_TEST(out[0] == whole, boost::test_tools::per_element());
            BOOST_TEST(out[1] == split, boost::test_tools::per_element());
        }
    }
}

BOOST_AUTO_TEST_CASE(fragment_threshold_1200)
{
    // 1200 with the default communication buffer, the largest threshold of
    // the build if that is smaller.
    const size_t raised = std::min<size_t>(1200, buildMaxThreshold);
    for (uint64_t port : {UINT64_C(1), UINT64_C(64)}) {
        BOOST_TEST_CONTEXT("port " << port)
        {
            SendFixture f;
            f.threshold_ = raised;
            uint64_t nextId = 0;
            std::vector<uint8_t> whole = pattern(raised, 11);
            std::vector<uint8_t> split = pattern(raised + 1, 12);
            BOOST_TEST(f.sendBytes(port, &nextId, 2048, whole) == NM_UDP_TUNNEL_SEND_OK);
            BOOST_TEST(f.sent_.size() == 1u);
            BOOST_TEST(f.sendBytes(port, &nextId, 2048, split) == NM_UDP_TUNNEL_SEND_OK);
            BOOST_TEST(f.sent_.size() == 3u);
            auto payloads = f.tunnelPayloads();
            BOOST_TEST(payloads[0].size() == raised + 1);
            for (auto& p : payloads) {
                BOOST_TEST(p.size() <= raised + 1);
            }
            auto out = f.reassembled(2048);
            BOOST_REQUIRE(out.size() == 2u);
            BOOST_TEST(out[0] == whole, boost::test_tools::per_element());
            BOOST_TEST(out[1] == split, boost::test_tools::per_element());
        }
    }
}

BOOST_AUTO_TEST_CASE(largest_fragment_threshold_with_an_8_byte_port)
{
    // An unfragmented payload of the largest threshold with the largest port
    // is the largest packet the sender makes: 1 byte application type, 2
    // byte experimental type, 8 byte port, 1 byte flags and the payload.
    BOOST_TEST(NM_UDP_TUNNEL_PACKET_OVERHEAD == 12);
    SendFixture f;
    f.threshold_ = buildMaxThreshold;
    uint64_t nextId = 0;
    uint64_t port = UINT64_C(1) << 30;
    std::vector<uint8_t> whole = pattern(buildMaxThreshold, 13);
    std::vector<uint8_t> split = pattern(buildMaxThreshold + 1, 14);
    BOOST_TEST(f.sendBytes(port, &nextId, 2048, whole) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_REQUIRE(f.sent_.size() == 1u);
    BOOST_TEST(f.sent_[0].size() == buildMaxThreshold + NM_UDP_TUNNEL_PACKET_OVERHEAD);
    BOOST_TEST(f.sendBytes(port, &nextId, 2048, split) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(f.sent_.size() == 3u);
    auto out = f.reassembled(2048);
    BOOST_REQUIRE(out.size() == 2u);
    BOOST_TEST(out[0] == whole, boost::test_tools::per_element());
    BOOST_TEST(out[1] == split, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(lowered_fragment_threshold_bounds_every_datagram)
{
    SendFixture f;
    f.threshold_ = 500;
    uint64_t nextId = 0;
    std::vector<std::vector<uint8_t> > payloads = {
        pattern(0, 15), pattern(500, 16), pattern(501, 17), pattern(1472, 18), pattern(2048, 19), pattern(16000, 20)};
    for (auto& p : payloads) {
        BOOST_TEST(f.sendBytes(64, &nextId, 65507, p) == NM_UDP_TUNNEL_SEND_OK);
        f.drain();
    }
    auto sent = f.tunnelPayloads();
    // 500 bytes are unfragmented, 501 bytes are fragments.
    BOOST_REQUIRE(sent.size() > 3u);
    BOOST_TEST(sent[1].size() == 501u);
    BOOST_TEST(sent[1][0] == 0u);
    BOOST_TEST(sent[2][0] == NM_UDP_TUNNEL_FLAG_FRAGMENTED);
    for (auto& p : sent) {
        BOOST_TEST(p.size() <= 501u);
    }
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == payloads.size());
    for (size_t i = 0; i < payloads.size(); i++) {
        BOOST_TEST(out[i] == payloads[i], boost::test_tools::per_element());
    }
}

namespace {
uint16_t (*realBufferSize)(struct np_communication_buffer*) = NULL;
uint16_t smallBufferSize(struct np_communication_buffer* buf)
{
    uint16_t size = realBufferSize(buf);
    return size < 1024 ? size : 1024;
}
}

BOOST_AUTO_TEST_CASE(threshold_above_the_capacity_of_the_connection_fragments_to_fit)
{
    // With a communication buffer of at most 1024 bytes the connection
    // cannot carry a 1024 byte payload in one datagram, the sender fragments
    // it to what the connection can carry.
    const size_t capacity = std::min<size_t>(1024, NABTO_COMMUNICATION_BUFFER_LENGTH) - NC_DATAGRAM_BUFFER_OVERHEAD;
    SendFixture f;
    realBufferSize = f.pl_->buf.size;
    f.pl_->buf.size = &smallBufferSize;
    uint64_t nextId = 0;
    std::vector<uint8_t> payload = pattern(1024, 23);
    BOOST_TEST(f.sendBytes(64, &nextId, 2048, payload) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(f.sent_.size() >= 2u);
    for (auto& p : f.sent_) {
        BOOST_TEST(p.size() <= capacity);
    }
    auto out = f.reassembled(2048);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST(out[0] == payload, boost::test_tools::per_element());
    f.pl_->buf.size = realBufferSize;
}

BOOST_AUTO_TEST_CASE(fragment_threshold_of_1)
{
    SendFixture f;
    f.threshold_ = 1;
    uint64_t nextId = 0;
    BOOST_TEST(f.sendBytes(64, &nextId, 2048, pattern(1, 21)) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_REQUIRE(f.sent_.size() == 1u);
    // A fragment needs at least 4 bytes of header and 1 of data, so nothing
    // larger than 1 byte can be sent.
    BOOST_TEST(f.sendBytes(64, &nextId, 2048, pattern(2, 22)) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(f.sent_.size() == 1u);
    BOOST_TEST(nextId == 0u);
}

BOOST_AUTO_TEST_CASE(datagram_id_never_repeats, *boost::unit_test::precondition(defaultThresholdFits))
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

BOOST_AUTO_TEST_CASE(connection_closes_at_varint62_max, *boost::unit_test::precondition(defaultThresholdFits))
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

BOOST_AUTO_TEST_CASE(fragments_wait_for_free_slots, *boost::unit_test::precondition(defaultThresholdFits))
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

BOOST_AUTO_TEST_CASE(payload_of_more_than_16_fragments_is_sent_whole, *boost::unit_test::precondition(defaultThresholdFits))
{
    // 16337 bytes need 17 fragments of at most 1021 bytes, one more than
    // the send queue holds.
    SendFixture f;
    uint64_t nextId = 0;
    std::vector<uint8_t> payload = pattern(16337, 2);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, payload) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(f.sent_.size() == (size_t)NC_DATAGRAM_MAX_QUEUED);
    f.drain();
    BOOST_TEST(f.sent_.size() == 17u);
    BOOST_TEST(f.fragmentIds() == std::vector<uint64_t>(17, 0));
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST(out[0] == payload, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(largest_payload_is_sent_whole, *boost::unit_test::precondition(defaultThresholdFits))
{
    SendFixture f;
    uint64_t nextId = 0;
    std::vector<uint8_t> payload = pattern(65507, 3);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, payload) == NM_UDP_TUNNEL_SEND_OK);
    f.drain();
    // ceil(65507 / 1021) fragments.
    BOOST_TEST(f.sent_.size() == 65u);
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST(out[0] == payload, boost::test_tools::per_element());
    BOOST_TEST(nextId == 1u);
}

BOOST_AUTO_TEST_CASE(second_waiting_payload_is_dropped_without_an_id, *boost::unit_test::precondition(defaultThresholdFits))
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

BOOST_AUTO_TEST_CASE(fragmented_payload_with_no_accepted_fragment_is_dropped, *boost::unit_test::precondition(defaultThresholdFits))
{
    // The connection refuses the first fragment. Nothing of the payload is
    // sent, so the send is not reported as OK, which would count as
    // activity of the flow, and no datagramId is used.
    SendFixture f;
    f.refuseSends_ = true;
    uint64_t nextId = 7;
    BOOST_TEST(f.send(1, &nextId, 65507, 3000) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(nextId == 7u);
    // Also when the id is the last one: The connection is only closed when
    // the id has been used.
    nextId = NM_UDP_TUNNEL_MAX_DATAGRAM_ID;
    BOOST_TEST(f.send(1, &nextId, 65507, 3000) == NM_UDP_TUNNEL_SEND_DROPPED);
    BOOST_TEST(nextId == (uint64_t)NM_UDP_TUNNEL_MAX_DATAGRAM_ID);
    BOOST_TEST(f.sent_.empty());
    // The sender works again when the connection sends again.
    f.refuseSends_ = false;
    nextId = 7;
    std::vector<uint8_t> payload = pattern(3000, 9);
    BOOST_TEST(f.sendBytes(1, &nextId, 65507, payload) == NM_UDP_TUNNEL_SEND_OK);
    BOOST_TEST(nextId == 8u);
    f.drain();
    auto out = f.reassembled(65507);
    BOOST_REQUIRE(out.size() == 1u);
    BOOST_TEST((out[0] == payload));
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
