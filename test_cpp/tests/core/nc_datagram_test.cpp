#include <algorithm>
#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_client_connection.h>
#include <core/nc_datagram.h>
#include <core/nc_packet.h>
#include <core/nc_protocol_defines.h>
#include <modules/communication_buffer/nm_communication_buffer.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>

#include "../dtls/dtls_pair.hpp"

#include <util/test_owner.hpp>

#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <vector>

namespace {

nabto::test::TestOwner testOwner;

/**
 * The capacity of a connection in this build: the DTLS plaintext of the
 * communication buffer.
 */
const size_t capacity = NABTO_COMMUNICATION_BUFFER_LENGTH - NC_DATAGRAM_BUFFER_OVERHEAD;

/**
 * The packet size of a connection which nobody raised: the default, or the
 * capacity in a build whose communication buffer cannot hold the default.
 */
const size_t defaultPacketSize = std::min<size_t>(NC_DATAGRAM_DEFAULT_PACKET_SIZE, capacity);

boost::test_tools::assertion_result capacityAboveDefaultPacketSize(boost::unit_test::test_unit_id)
{
    boost::test_tools::assertion_result r(capacity > NC_DATAGRAM_DEFAULT_PACKET_SIZE);
    r.message() << "the communication buffer of this build cannot hold more than the default packet size";
    return r;
}

void runOnEventThread(struct np_platform* pl, std::function<void()> fn)
{
    struct Ctx {
        std::function<void()> fn;
        std::promise<void> done;
    } ctx{fn, {}};
    struct np_event* ev = NULL;
    np_event_queue_create_event(&pl->eq, [](void* d) {
        Ctx* c = (Ctx*)d;
        c->fn();
        c->done.set_value();
    }, &ctx, &ev);
    np_event_queue_post(&pl->eq, ev);
    ctx.done.get_future().get();
    np_event_queue_destroy_event(&pl->eq, ev);
}

/**
 * A datagram connection with a fake DTLS sender. The sender keeps the send
 * contexts until the test completes them, like a DTLS connection which has
 * not sent its queue yet. The datagram connection is the one of a client
 * connection, which only gets received experimental records, so a test sees
 * what the connection layer hands to the datagram layer.
 */
class DatagramFixture {
 public:
    DatagramFixture()
        : tp_(nabto::test::TestPlatform::create()), pl_(tp_->getPlatform()),
          conn_(static_cast<struct nc_client_connection*>(calloc(1, sizeof(struct nc_client_connection)))),
          dc_(conn_->datagrams)
    {
        run([this]() { nc_datagram_connection_init(&dc_, pl_, &DatagramFixture::sender, this, &testOwner.ref); });
    }

    ~DatagramFixture()
    {
        run([this]() {
            completeAll(NABTO_EC_OK);
            nc_datagram_connection_deinit(&dc_);
        });
        // Let the completion callbacks run.
        run([]() {});
        free(conn_);
    }

    void run(std::function<void()> fn) { runOnEventThread(pl_, fn); }

    void completeAll(np_error_code ec)
    {
        for (auto ctx : pending_) {
            np_completion_event_resolve(&ctx->ev, ec);
        }
        pending_.clear();
    }

    static np_error_code sender(struct np_dtls_send_context* sendCtx, void* data)
    {
        DatagramFixture* self = (DatagramFixture*)data;
        self->sent_.emplace_back(sendCtx->buffer, sendCtx->buffer + sendCtx->bufferSize);
        if (self->refuse_) {
            return NABTO_EC_FAILED_TO_SEND_PACKET;
        }
        np_completion_event_arm(&sendCtx->ev);
        self->pending_.push_back(sendCtx);
        return NABTO_EC_OK;
    }

    static void receive(const uint8_t* payload, size_t payloadLength, void* data)
    {
        DatagramFixture* self = (DatagramFixture*)data;
        self->received_.emplace_back(payload, payload + payloadLength);
    }

    /**
     * Handle a record of application type AT_EXPERIMENTAL as the connection
     * layer does, from an allocation of exactly its size, as DTLS hands it
     * over, so a read past the end is caught by ASan.
     */
    void handle(const std::vector<uint8_t>& packet)
    {
        BOOST_REQUIRE(!packet.empty());
        BOOST_REQUIRE(packet[0] == AT_EXPERIMENTAL);
        uint8_t* buffer = (uint8_t*)malloc(packet.size());
        memcpy(buffer, packet.data(), packet.size());
        run([&]() { nc_client_connection_handle_experimental(conn_, buffer, (uint16_t)packet.size()); });
        free(buffer);
    }

    std::unique_ptr<nabto::test::TestPlatform> tp_;
    struct np_platform* pl_;
    struct nc_client_connection* conn_;
    struct nc_datagram_connection& dc_;
    std::vector<std::vector<uint8_t> > sent_;
    std::vector<struct np_dtls_send_context*> pending_;
    std::vector<std::vector<uint8_t> > received_;
    bool refuse_ = false;
};

/**
 * A datagram record: application type 0x06 (experimental), experimental type
 * 0x0001 (datagram) big endian, varint62 port and payload.
 */
std::vector<uint8_t> packet(uint64_t port, const std::vector<uint8_t>& payload)
{
    std::vector<uint8_t> p(3 + 8 + payload.size());
    p[0] = 0x06;
    p[1] = 0x00;
    p[2] = 0x01;
    uint8_t* end = var_uint_write_forward(p.data() + 3, port);
    size_t headerLength = (size_t)(end - p.data());
    memcpy(p.data() + headerLength, payload.data(), payload.size());
    p.resize(headerLength + payload.size());
    return p;
}

std::vector<uint8_t> pattern(size_t length)
{
    std::vector<uint8_t> p(length);
    for (size_t i = 0; i < length; i++) {
        p[i] = (uint8_t)(i * 7 + 3);
    }
    return p;
}

} // namespace

BOOST_AUTO_TEST_SUITE(datagram)

BOOST_AUTO_TEST_CASE(datagrams_are_experimental_type_1_of_application_type_0x06)
{
    BOOST_TEST(AT_EXPERIMENTAL == 0x06);
    BOOST_TEST(ET_DATAGRAM == 0x0001);
}

BOOST_AUTO_TEST_CASE(other_experimental_records_are_dropped)
{
    DatagramFixture f;
    struct nc_datagram_listener l;
    f.run([&]() { nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f); });
    BOOST_REQUIRE(l.port == 64u);
    // Too short for the experimental type.
    f.handle({0x06});
    f.handle({0x06, 0x00});
    // The reserved experimental type 0x0000 and unknown ones, with what
    // would be a datagram for the port after them.
    f.handle({0x06, 0x00, 0x00, 0x40, 0x40, 0x00, 'x'});
    f.handle({0x06, 0x00, 0x02, 0x40, 0x40, 0x00, 'x'});
    f.handle({0x06, 0x01, 0x00, 0x40, 0x40, 0x00, 'x'});
    f.handle({0x06, 0xFF, 0xFF, 0x40, 0x40, 0x00, 'x'});
    // The old format without the experimental type, for port 64 with a 2
    // and an 8 byte varint and for the 1 byte port 1.
    f.handle({0x06, 0x40, 0x40, 0x00, 'x'});
    f.handle({0x06, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 'x'});
    f.handle({0x06, 0x01, 0x00, 'x'});
    BOOST_TEST(f.received_.empty());
    // Nothing is sent back.
    BOOST_TEST(f.sent_.empty());
    // The connection still takes datagrams.
    f.handle(packet(64, {0x00, 'x'}));
    BOOST_REQUIRE(f.received_.size() == 1u);
    BOOST_TEST(f.received_[0] == std::vector<uint8_t>({0x00, 'x'}));
    f.run([&]() { nc_datagram_listener_remove(&l); });
}

BOOST_AUTO_TEST_CASE(ports_never_reused_after_close)
{
    DatagramFixture f;
    std::vector<uint64_t> ports;
    std::vector<np_error_code> results;
    f.run([&]() {
        for (int i = 0; i < 5; i++) {
            struct nc_datagram_listener l;
            np_error_code ec = nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f);
            results.push_back(ec);
            if (ec != NABTO_EC_OK) {
                return;
            }
            ports.push_back(l.port);
            nc_datagram_listener_remove(&l);
        }
    });
    BOOST_TEST(results == std::vector<np_error_code>(5, NABTO_EC_OK), boost::test_tools::per_element());
    BOOST_REQUIRE(ports.size() == 5u);
    // Ports 1 to 63 are reserved for listeners on fixed ports.
    BOOST_TEST(ports.front() == 64u);
    for (size_t i = 1; i < ports.size(); i++) {
        BOOST_TEST(ports[i] == ports[i - 1] + 1);
    }
}

BOOST_AUTO_TEST_CASE(port_space_exhausted)
{
    DatagramFixture f;
    f.run([&]() {
        f.dc_.nextPort = NC_DATAGRAM_MAX_DYNAMIC_PORT;
        struct nc_datagram_listener l1;
        struct nc_datagram_listener l2;
        BOOST_TEST(nc_datagram_listen(&f.dc_, &l1, &DatagramFixture::receive, &f) == NABTO_EC_OK);
        BOOST_TEST(l1.port == (uint64_t)NC_DATAGRAM_MAX_DYNAMIC_PORT);
        BOOST_TEST(nc_datagram_listen(&f.dc_, &l2, &DatagramFixture::receive, &f) == NABTO_EC_OUT_OF_CONNECTIONS);
        nc_datagram_listener_remove(&l1);
    });
}

BOOST_AUTO_TEST_CASE(datagram_is_dispatched_to_its_port)
{
    DatagramFixture f;
    struct nc_datagram_listener a;
    struct nc_datagram_listener b;
    // One log for each listener, so a datagram given to the wrong listener
    // is seen.
    typedef std::vector<std::vector<uint8_t> > Log;
    Log receivedA;
    Log receivedB;
    nc_datagram_receive_callback toLog = [](const uint8_t* payload, size_t payloadLength, void* data) {
        ((Log*)data)->emplace_back(payload, payload + payloadLength);
    };
    f.run([&]() {
        nc_datagram_listen(&f.dc_, &a, toLog, &receivedA);
        nc_datagram_listen(&f.dc_, &b, toLog, &receivedB);
    });
    BOOST_REQUIRE(a.port != b.port);
    f.handle(packet(b.port, {1, 2, 3}));
    BOOST_TEST(receivedA.empty());
    BOOST_REQUIRE(receivedB.size() == 1u);
    BOOST_TEST(receivedB[0] == std::vector<uint8_t>({1, 2, 3}));
    f.handle(packet(a.port, {4}));
    BOOST_REQUIRE(receivedA.size() == 1u);
    BOOST_TEST(receivedA[0] == std::vector<uint8_t>({4}));
    BOOST_TEST(receivedB.size() == 1u);
    f.run([&]() {
        nc_datagram_listener_remove(&a);
        nc_datagram_listener_remove(&b);
    });
}

BOOST_AUTO_TEST_CASE(empty_payload_is_delivered)
{
    DatagramFixture f;
    struct nc_datagram_listener l;
    f.run([&]() { nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f); });
    f.handle(packet(l.port, {}));
    BOOST_REQUIRE(f.received_.size() == 1u);
    BOOST_TEST(f.received_[0].empty());
    f.run([&]() { nc_datagram_listener_remove(&l); });
}

BOOST_AUTO_TEST_CASE(datagram_for_closed_port_dropped)
{
    DatagramFixture f;
    struct nc_datagram_listener l;
    f.run([&]() { nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f); });
    uint64_t port = l.port;
    f.run([&]() { nc_datagram_listener_remove(&l); });
    f.handle(packet(port, {1, 2, 3}));
    // A port which was never opened.
    f.handle(packet(port + 100, {1, 2, 3}));
    BOOST_TEST(f.received_.empty());
    // There is no reset or error message.
    BOOST_TEST(f.sent_.empty());
}

BOOST_AUTO_TEST_CASE(malformed_packets_dropped)
{
    DatagramFixture f;
    struct nc_datagram_listener l;
    f.run([&]() { nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f); });
    // No port.
    f.handle({0x06, 0x00, 0x01});
    // A 2 byte varint port which is cut off.
    f.handle({0x06, 0x00, 0x01, 0x40});
    // An 8 byte varint port which is cut off.
    f.handle({0x06, 0x00, 0x01, 0xC0, 0, 0, 0, 0, 0, 0});
    BOOST_TEST(f.received_.empty());
    f.run([&]() { nc_datagram_listener_remove(&l); });
}

BOOST_AUTO_TEST_CASE(max_payload_depends_on_port_length)
{
    DatagramFixture f;
    f.run([&]() {
        // Application type, experimental type and port.
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == defaultPacketSize - 4);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 63) == defaultPacketSize - 4);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 64) == defaultPacketSize - 5);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 16383) == defaultPacketSize - 5);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 16384) == defaultPacketSize - 7);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, (1ull << 30) - 1) == defaultPacketSize - 7);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1ull << 30) == defaultPacketSize - 11);
    });
}

BOOST_AUTO_TEST_CASE(default_packet_size_is_1036)
{
    // Room for 1024 bytes of udp payload in a udp tunnel datagram with the
    // largest port: 1 byte application type, 2 byte experimental type, 8
    // byte port and 1 byte tunnel flags.
    BOOST_TEST(NC_DATAGRAM_DEFAULT_PACKET_SIZE == 1036);
    // A build whose communication buffer cannot hold it uses its capacity.
    DatagramFixture f;
    f.run([&]() {
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == defaultPacketSize - 4);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1ull << 30) == defaultPacketSize - 11);
    });
}

BOOST_AUTO_TEST_CASE(packet_size_is_raised_up_to_the_capacity)
{
    DatagramFixture f;
    f.run([&]() {
        // A smaller size than the current one changes nothing.
        nc_datagram_raise_packet_size(&f.dc_, 100);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == defaultPacketSize - 4);
        // 1200 with the default communication buffer, the capacity of the
        // build if that is smaller.
        const size_t raised = std::min<size_t>(1200, capacity);
        nc_datagram_raise_packet_size(&f.dc_, raised);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == raised - 4);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 64) == raised - 5);
        // The packet size never decreases.
        nc_datagram_raise_packet_size(&f.dc_, raised - 100);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == raised - 4);
        // It is capped by what the communication buffer holds.
        nc_datagram_raise_packet_size(&f.dc_, 100000);
        BOOST_TEST(nc_datagram_max_payload(&f.dc_, 1) == capacity - 4);
    });
}

BOOST_AUTO_TEST_CASE(packet_of_a_raised_packet_size_is_sent_whole, *boost::unit_test::precondition(capacityAboveDefaultPacketSize))
{
    // A send slot made for the default packet size is too small for a
    // packet of a raised packet size, which needs a capacity above the
    // default packet size to exist.
    DatagramFixture f;
    std::vector<uint8_t> small = pattern(NC_DATAGRAM_DEFAULT_PACKET_SIZE - 4);
    std::vector<uint8_t> large = pattern(capacity - 4);
    f.run([&]() {
        // The slot of this send is kept for reuse when it completes.
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, small.data(), small.size()) == NABTO_EC_OK);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, large.data(), large.size()) == NABTO_EC_INVALID_ARGUMENT);
        f.completeAll(NABTO_EC_OK);
    });
    f.run([&]() {
        nc_datagram_raise_packet_size(&f.dc_, capacity);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, large.data(), large.size()) == NABTO_EC_OK);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, small.data(), small.size()) == NABTO_EC_OK);
    });
    BOOST_REQUIRE(f.sent_.size() == 3u);
    BOOST_TEST(f.sent_[1] == packet(1, large));
    BOOST_TEST(f.sent_[2] == packet(1, small));
}

BOOST_AUTO_TEST_CASE(packet_format)
{
    DatagramFixture f;
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, 5, (const uint8_t*)"\x01\x02", 2) == NABTO_EC_OK);
        BOOST_TEST(nc_datagram_send(&f.dc_, 300, NULL, 0) == NABTO_EC_OK);
    });
    BOOST_REQUIRE(f.sent_.size() == 2u);
    BOOST_TEST(f.sent_[0] == std::vector<uint8_t>({0x06, 0x00, 0x01, 0x05, 0x01, 0x02}));
    BOOST_TEST(f.sent_[1] == std::vector<uint8_t>({0x06, 0x00, 0x01, 0x41, 0x2C}));
}

BOOST_AUTO_TEST_CASE(oversize_send_fails_without_truncation)
{
    DatagramFixture f;
    std::vector<uint8_t> max = pattern(defaultPacketSize - 4);
    std::vector<uint8_t> tooLarge = pattern(defaultPacketSize - 3);
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, tooLarge.data(), tooLarge.size()) == NABTO_EC_INVALID_ARGUMENT);
        // With a 2 byte port the largest payload is one byte smaller.
        BOOST_TEST(nc_datagram_send(&f.dc_, 64, max.data(), max.size()) == NABTO_EC_INVALID_ARGUMENT);
    });
    BOOST_TEST(f.sent_.empty());
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, max.data(), max.size()) == NABTO_EC_OK);
    });
    BOOST_REQUIRE(f.sent_.size() == 1u);
    BOOST_TEST(f.sent_[0].size() == defaultPacketSize);
    BOOST_TEST(f.sent_[0] == packet(1, max));
}

BOOST_AUTO_TEST_CASE(send_to_a_port_which_is_no_port_fails)
{
    // Port 0 is reserved and a port is a varint62: a larger value would be
    // sent as another port.
    DatagramFixture f;
    std::vector<uint8_t> payload = pattern(10);
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, 0, payload.data(), payload.size()) == NABTO_EC_INVALID_ARGUMENT);
        BOOST_TEST(nc_datagram_send(&f.dc_, (uint64_t)1 << 62, payload.data(), payload.size()) == NABTO_EC_INVALID_ARGUMENT);
        BOOST_TEST(nc_datagram_send(&f.dc_, UINT64_MAX, payload.data(), payload.size()) == NABTO_EC_INVALID_ARGUMENT);
    });
    BOOST_TEST(f.sent_.empty());
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, ((uint64_t)1 << 62) - 1, payload.data(), payload.size()) == NABTO_EC_OK);
    });
    BOOST_TEST(f.sent_.size() == 1u);
}

BOOST_AUTO_TEST_CASE(full_send_queue_drops)
{
    DatagramFixture f;
    f.run([&]() {
        for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED; i++) {
            BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_OK);
        }
        BOOST_TEST(nc_datagram_send_capacity(&f.dc_) == 0u);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"y", 1) == NABTO_EC_FAILED_TO_SEND_PACKET);
    });
    BOOST_TEST(f.sent_.size() == (size_t)NC_DATAGRAM_MAX_QUEUED);
    // Completing one send makes room for one more.
    f.run([&]() {
        np_completion_event_resolve(&f.pending_.front()->ev, NABTO_EC_OK);
        f.pending_.erase(f.pending_.begin());
    });
    f.run([&]() {
        BOOST_TEST(nc_datagram_send_capacity(&f.dc_) == 1u);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"z", 1) == NABTO_EC_OK);
    });
    BOOST_TEST(f.sent_.size() == (size_t)NC_DATAGRAM_MAX_QUEUED + 1);
}

namespace {
struct Waiter {
    struct nc_datagram_capacity_waiter waiter;
    std::vector<int>* calls;
    int id;
    static void cb(void* data)
    {
        Waiter* w = (Waiter*)data;
        w->calls->push_back(w->id);
    }
};
}

BOOST_AUTO_TEST_CASE(capacity_waiters_are_told_in_order_when_slots_free)
{
    DatagramFixture f;
    std::vector<int> calls;
    Waiter a{{}, &calls, 1};
    Waiter b{{}, &calls, 2};
    Waiter c{{}, &calls, 3};
    f.run([&]() {
        for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED; i++) {
            BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_OK);
        }
        nc_datagram_capacity_waiter_init(&a.waiter, &Waiter::cb, &a);
        nc_datagram_capacity_waiter_init(&b.waiter, &Waiter::cb, &b);
        nc_datagram_capacity_waiter_init(&c.waiter, &Waiter::cb, &c);
        nc_datagram_wait_for_capacity(&f.dc_, &a.waiter);
        nc_datagram_wait_for_capacity(&f.dc_, &b.waiter);
        // Waiting twice keeps the place in the queue.
        nc_datagram_wait_for_capacity(&f.dc_, &a.waiter);
        nc_datagram_wait_for_capacity(&f.dc_, &c.waiter);
        nc_datagram_capacity_waiter_remove(&c.waiter);
    });
    BOOST_TEST(calls.empty());
    // A freed slot goes to the first waiter. It sends nothing, so the slot is
    // still free and the next waiter is told as well, each waiter once.
    f.run([&]() {
        np_completion_event_resolve(&f.pending_.front()->ev, NABTO_EC_OK);
        f.pending_.erase(f.pending_.begin());
    });
    f.run([]() {});
    BOOST_TEST(calls == std::vector<int>({1, 2}), boost::test_tools::per_element());
    f.run([&]() {
        np_completion_event_resolve(&f.pending_.front()->ev, NABTO_EC_OK);
        f.pending_.erase(f.pending_.begin());
    });
    f.run([]() {});
    BOOST_TEST(calls.size() == 2u);
}

BOOST_AUTO_TEST_CASE(capacity_waiter_which_uses_the_slot_stops_the_round)
{
    DatagramFixture f;
    std::vector<int> calls;
    struct Sending {
        struct nc_datagram_capacity_waiter waiter;
        DatagramFixture* f;
        std::vector<int>* calls;
        static void cb(void* data)
        {
            Sending* s = (Sending*)data;
            s->calls->push_back(1);
            BOOST_TEST(nc_datagram_send(&s->f->dc_, 1, (const uint8_t*)"s", 1) == NABTO_EC_OK);
            nc_datagram_wait_for_capacity(&s->f->dc_, &s->waiter);
        }
    } sending{{}, &f, &calls};
    Waiter other{{}, &calls, 2};
    f.run([&]() {
        for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED; i++) {
            BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_OK);
        }
        nc_datagram_capacity_waiter_init(&sending.waiter, &Sending::cb, &sending);
        nc_datagram_capacity_waiter_init(&other.waiter, &Waiter::cb, &other);
        nc_datagram_wait_for_capacity(&f.dc_, &sending.waiter);
        nc_datagram_wait_for_capacity(&f.dc_, &other.waiter);
    });
    f.run([&]() {
        np_completion_event_resolve(&f.pending_.front()->ev, NABTO_EC_OK);
        f.pending_.erase(f.pending_.begin());
    });
    f.run([]() {});
    // The first waiter took the slot and queued again behind the other.
    BOOST_TEST(calls == std::vector<int>({1}), boost::test_tools::per_element());
    f.run([&]() {
        np_completion_event_resolve(&f.pending_.front()->ev, NABTO_EC_OK);
        f.pending_.erase(f.pending_.begin());
    });
    f.run([]() {});
    // The other waiter is first now and leaves the slot, so the sending
    // waiter gets it again. Each waiter is told once per freed slot.
    BOOST_TEST(calls == std::vector<int>({1, 2, 1}), boost::test_tools::per_element());
    f.run([&]() { nc_datagram_capacity_waiter_remove(&sending.waiter); });
}

BOOST_AUTO_TEST_CASE(capacity_waiters_are_not_told_after_deinit)
{
    std::vector<int> calls;
    Waiter a{{}, &calls, 1};
    {
        DatagramFixture f;
        f.run([&]() {
            for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED; i++) {
                BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_OK);
            }
            nc_datagram_capacity_waiter_init(&a.waiter, &Waiter::cb, &a);
            nc_datagram_wait_for_capacity(&f.dc_, &a.waiter);
            nc_datagram_connection_deinit(&f.dc_);
        });
    }
    BOOST_TEST(calls.empty());
    // Removing a waiter which is not waiting is allowed.
    nc_datagram_capacity_waiter_remove(&a.waiter);
}

BOOST_AUTO_TEST_CASE(refused_send_frees_the_slot)
{
    DatagramFixture f;
    f.refuse_ = true;
    f.run([&]() {
        for (size_t i = 0; i < NC_DATAGRAM_MAX_QUEUED + 2; i++) {
            BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_FAILED_TO_SEND_PACKET);
        }
        BOOST_TEST(nc_datagram_send_capacity(&f.dc_) == (size_t)NC_DATAGRAM_MAX_QUEUED);
    });
}

BOOST_AUTO_TEST_CASE(send_after_deinit_fails)
{
    DatagramFixture f;
    f.run([&]() {
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_OK);
        nc_datagram_connection_deinit(&f.dc_);
        BOOST_TEST(nc_datagram_send(&f.dc_, 1, (const uint8_t*)"x", 1) == NABTO_EC_INVALID_STATE);
        struct nc_datagram_listener l;
        BOOST_TEST(nc_datagram_listen(&f.dc_, &l, &DatagramFixture::receive, &f) == NABTO_EC_INVALID_STATE);
        // The outstanding send completes after the deinit and frees its slot.
        f.completeAll(NABTO_EC_ABORTED);
    });
    f.run([]() {});
}

#ifndef NABTO_DEVICE_DTLS_CLIENT_ONLY
BOOST_AUTO_TEST_CASE(packet_size_fits_a_dtls_record)
{
    // The largest datagram packet of the build, the packet of an
    // unfragmented udp tunnel payload of the largest fragment threshold with
    // an 8 byte port, is accepted by the DTLS modules in both directions and
    // delivered unmodified. Udp tunnels are the only user which raises the
    // packet size, so no larger packet is sent.
    const size_t largest = nm_udp_tunnel_max_fragment_threshold(NABTO_COMMUNICATION_BUFFER_LENGTH) + NM_UDP_TUNNEL_PACKET_OVERHEAD;
    BOOST_TEST(largest <= capacity);
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    pair.connect();
    std::vector<uint8_t> full = packet(UINT64_C(1) << 30, pattern(largest - 11));
    BOOST_REQUIRE(full.size() == largest);
    BOOST_TEST(pair.serverSendBytes(full) == NABTO_EC_OK);
    BOOST_TEST(pair.clientReceivedBytes_ == full);
    BOOST_TEST(pair.clientSendBytes(full) == NABTO_EC_OK);
    BOOST_TEST(pair.serverReceivedBytes_ == full);
}

namespace {
uint16_t (*realBufferSize)(struct np_communication_buffer*) = NULL;
uint16_t smallBufferSize(struct np_communication_buffer* buf)
{
    uint16_t size = realBufferSize(buf);
    return size < 1024 ? size : 1024;
}
}

BOOST_AUTO_TEST_CASE(max_payload_fits_a_small_communication_buffer)
{
    // A build with a 1024 byte communication buffer has less DTLS
    // plaintext than the default packet size, also when the packet size is
    // raised. The largest datagram the datagram layer accepts is accepted
    // by DTLS too.
    auto tp = nabto::test::TestPlatform::create();
    struct np_platform* pl = tp->getPlatform();
    realBufferSize = pl->buf.size;
    pl->buf.size = &smallBufferSize;
    {
        nabto::test::DtlsPair pair(*tp);
        pair.connect();
        struct nc_datagram_connection dc;
        // Nothing is sent on dc, it only gives the limit.
        nc_datagram_connection_init(&dc, pl, NULL, NULL, &testOwner.ref);
        nc_datagram_raise_packet_size(&dc, 100000);
        size_t max = nc_datagram_max_payload(&dc, 1);
        BOOST_TEST(max < (size_t)(NC_DATAGRAM_DEFAULT_PACKET_SIZE - 4));
        std::vector<uint8_t> largest = packet(1, pattern(max));
        BOOST_TEST(pair.serverSendBytes(largest) == NABTO_EC_OK);
        BOOST_TEST(pair.clientReceivedBytes_ == largest);
        BOOST_TEST(pair.clientSendBytes(largest) == NABTO_EC_OK);
        BOOST_TEST(pair.serverReceivedBytes_ == largest);
        nc_datagram_connection_deinit(&dc);
    }
    pl->buf.size = realBufferSize;
}
#endif

BOOST_AUTO_TEST_SUITE_END()
