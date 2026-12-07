#include <nabto/nabto_device_config.h>
#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_protocol_defines.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_platform.h>

#include "../attach/certificates.hpp"

#include <nabto/nabto_device.h>
#include <util/test_owner.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <future>
#include <mutex>
#include <thread>
#include <vector>

namespace {
// Owner of the completion events created by the tests.
nabto::test::TestOwner testOwner;
}

// In DTLS client only builds the device is the DTLS client and the test
// client would have to be a DTLS server.
#ifndef NABTO_DEVICE_DTLS_CLIENT_ONLY

namespace nabto {
namespace test {

/**
 * A device started with local access only, which records its connection
 * events.
 */
class ChannelTestDevice {
 public:
    ChannelTestDevice()
    {
        device_ = nabto_device_new();
        BOOST_REQUIRE(device_ != NULL);
        nabto_device_set_product_id(device_, "pr-12345678");
        nabto_device_set_device_id(device_, "de-12345678");
        nabto_device_set_local_port(device_, 0);
        nabto_device_set_p2p_port(device_, 0);
        nabto_device_set_basestation_attach(device_, false);
        char* key = NULL;
        BOOST_REQUIRE(nabto_device_create_private_key(device_, &key) == NABTO_DEVICE_EC_OK);
        BOOST_REQUIRE(nabto_device_set_private_key(device_, key) == NABTO_DEVICE_EC_OK);
        nabto_device_string_free(key);

        listener_ = nabto_device_listener_new(device_);
        future_ = nabto_device_future_new(device_);
        BOOST_REQUIRE(nabto_device_connection_events_init_listener(device_, listener_) == NABTO_DEVICE_EC_OK);

        nabto_device_start(device_, future_);
        BOOST_REQUIRE(nabto_device_future_wait(future_) == NABTO_DEVICE_EC_OK);
        BOOST_REQUIRE(nabto_device_get_local_port(device_, &port_) == NABTO_DEVICE_EC_OK);
    }

    ~ChannelTestDevice()
    {
        nabto_device_stop(device_);
        if (pending_) {
            nabto_device_future_wait(future_);
        }
        nabto_device_future_free(future_);
        nabto_device_listener_free(listener_);
        if (coapListener_ != NULL) {
            nabto_device_future_free(coapFuture_);
            nabto_device_listener_free(coapListener_);
        }
        nabto_device_free(device_);
    }

    uint16_t port() const { return port_; }

    /**
     * Listen for CoAP GET requests on /<path>. They are answered by the
     * test, which can then hold a response back.
     */
    void listenCoap(const char* path)
    {
        const char* segments[] = {path, NULL};
        coapListener_ = nabto_device_listener_new(device_);
        coapFuture_ = nabto_device_future_new(device_);
        BOOST_REQUIRE(nabto_device_coap_init_listener(device_, coapListener_, NABTO_DEVICE_COAP_GET, segments) == NABTO_DEVICE_EC_OK);
    }

    NabtoDeviceCoapRequest* waitCoapRequest()
    {
        NabtoDeviceCoapRequest* request = NULL;
        nabto_device_listener_new_coap_request(coapListener_, coapFuture_, &request);
        BOOST_REQUIRE(nabto_device_future_timed_wait(coapFuture_, 10000) == NABTO_DEVICE_EC_OK);
        return request;
    }

    // The connection events which have happened since the last call.
    std::vector<NabtoDeviceConnectionEvent> takeEvents()
    {
        for (;;) {
            if (!pending_) {
                nabto_device_listener_connection_event(listener_, future_, &ref_, &event_);
                pending_ = true;
            }
            if (nabto_device_future_timed_wait(future_, 100) == NABTO_DEVICE_EC_FUTURE_NOT_RESOLVED) {
                break;
            }
            pending_ = false;
            events_.push_back(event_);
        }
        std::vector<NabtoDeviceConnectionEvent> events;
        events.swap(events_);
        return events;
    }

 private:
    NabtoDevice* device_ = NULL;
    NabtoDeviceListener* listener_ = NULL;
    NabtoDeviceFuture* future_ = NULL;
    uint16_t port_ = 0;
    bool pending_ = false;
    NabtoDeviceConnectionRef ref_ = 0;
    NabtoDeviceConnectionEvent event_ = 0;
    std::vector<NabtoDeviceConnectionEvent> events_;
    NabtoDeviceListener* coapListener_ = NULL;
    NabtoDeviceFuture* coapFuture_ = NULL;
};

/**
 * A client connection to the device made the way the client SDK makes it:
 * the device is the DTLS server and every datagram starts with a 16 byte
 * connection id header whose last byte is the channel id. The test chooses
 * the channel id the client sends on, as the client SDK does when it moves a
 * connection from the relay to a direct channel.
 *
 * The DTLS client runs on the event thread of a test platform. Datagrams are
 * moved between it and a UDP socket on the test thread.
 */
class ChannelTestClient {
 public:
    struct Received {
        uint8_t channelId;
        std::vector<uint8_t> data;
    };

    // The test platform is created before the device is started: creating
    // it sets the global log function, which the device threads read.
    ChannelTestClient(TestPlatform& tp, uint16_t devicePort)
        : pl_(tp.getPlatform()), socket_(io_),
          deviceEp_(boost::asio::ip::make_address("127.0.0.1"), devicePort)
    {
        socket_.open(boost::asio::ip::udp::v4());
        connectionId_[0] = NABTO_PROTOCOL_PREFIX_CONNECTION;
        for (uint8_t i = 1; i < 15; i++) {
            connectionId_[i] = (uint8_t)(0x20 + i);
        }
        np_completion_event_init(&pl_->eq, &sendCtx_.ev, &ChannelTestClient::sent, this, &testOwner.ref);
    }

    ~ChannelTestClient()
    {
        runOnEventThread([this]() {
            if (cli_ != NULL) {
                pl_->dtlsC.destroy_connection(cli_);
            }
        });
        np_completion_event_deinit(&sendCtx_.ev);
    }

    void connect(uint8_t channelId)
    {
        channelId_ = channelId;
        const std::string& cert = localhostMultiNabtoNetCert;
        const std::string& key = privateKey;
        runOnEventThread([&]() {
            BOOST_REQUIRE(pl_->dtlsC.set_keys(pl_, (const unsigned char*)cert.c_str(), cert.size(), (const unsigned char*)key.c_str(), key.size()) == NABTO_EC_OK);
            BOOST_REQUIRE(pl_->dtlsC.create_client_connection(pl_, &cli_, &ChannelTestClient::sender, &ChannelTestClient::dataHandler, &ChannelTestClient::eventHandler, this) == NABTO_EC_OK);
            BOOST_REQUIRE(pl_->dtlsC.connect(cli_) == NABTO_EC_OK);
        });
        BOOST_REQUIRE(pumpUntil([this]() { return handshakeComplete_; }));
    }

    /**
     * Send data on a channel and wait for one application packet from the
     * device.
     */
    Received request(uint8_t channelId, std::vector<uint8_t> data)
    {
        size_t before = receivedCount();
        send(channelId, std::move(data));
        Received r;
        BOOST_REQUIRE(waitForReceived(before, r));
        return r;
    }

    /**
     * Send data on a channel and wait until DTLS has sent it.
     */
    void send(uint8_t channelId, std::vector<uint8_t> data)
    {
        channelId_ = channelId;
        payload_ = std::move(data);
        sendCtx_.buffer = payload_.data();
        sendCtx_.bufferSize = (uint16_t)payload_.size();
        sendCtx_.channelId = NP_DTLS_DEFAULT_CHANNEL_ID;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            sent_ = false;
        }
        runOnEventThread([this]() {
            BOOST_REQUIRE(pl_->dtlsC.async_send_data(cli_, &sendCtx_) == NABTO_EC_OK);
        });
        BOOST_REQUIRE(pumpUntil([this]() { return sent_; }));
    }

    /**
     * Wait for application packet number index from the device, counted
     * from 0.
     */
    bool waitForReceived(size_t index, Received& r)
    {
        if (!pumpUntil([this, index]() { return received_.size() > index; })) {
            return false;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        r = received_[index];
        return true;
    }

    /**
     * Wait for an application packet from the device, from packet number
     * index on, for which match returns true.
     */
    bool waitForMatch(size_t index, std::function<bool(const Received&)> match, Received& r)
    {
        size_t found = 0;
        bool ok = pumpUntil([&]() {
            for (size_t i = index; i < received_.size(); i++) {
                if (match(received_[i])) {
                    found = i;
                    return true;
                }
            }
            return false;
        });
        if (!ok) {
            return false;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        r = received_[found];
        return true;
    }

    size_t receivedCount()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_.size();
    }

    /**
     * Continue from a new socket and hence a new source port, as after a
     * NAT rebinding.
     */
    void moveToNewSocket()
    {
        socket_.close();
        socket_.open(boost::asio::ip::udp::v4());
    }

    // The connection id header of a datagram on a channel.
    std::vector<uint8_t> connectionIdHeader(uint8_t channelId) const
    {
        std::vector<uint8_t> h(connectionId_, connectionId_ + 15);
        h.push_back(channelId);
        return h;
    }

 private:

    /**
     * Move datagrams between the socket and the DTLS client until done
     * returns true. done is called with the mutex held.
     */
    bool pumpUntil(std::function<bool()> done)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < deadline) {
            sendOutgoing();
            while (socket_.available() > 0) {
                std::vector<uint8_t> d(1500);
                boost::asio::ip::udp::endpoint from;
                size_t n = socket_.receive_from(boost::asio::buffer(d), from);
                if (n <= NP_DTLS_CONNECTION_ID_HEADER_SIZE) {
                    continue;
                }
                uint8_t channelId = d[15];
                std::vector<uint8_t> record(d.begin() + NP_DTLS_CONNECTION_ID_HEADER_SIZE, d.begin() + (std::ptrdiff_t)n);
                runOnEventThread([&]() {
                    pl_->dtlsC.handle_packet(cli_, channelId, record.data(), (uint16_t)record.size());
                });
            }
            bool isDone = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                isDone = done();
            }
            if (isDone) {
                // The DTLS client can have queued a datagram since they were
                // sent above, e.g. the one which made done return true.
                sendOutgoing();
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }

    void sendOutgoing()
    {
        std::vector<std::vector<uint8_t> > outgoing;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            outgoing.swap(outgoing_);
        }
        for (auto& d : outgoing) {
            socket_.send_to(boost::asio::buffer(d), deviceEp_);
        }
    }

    void runOnEventThread(std::function<void()> fn)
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

    static np_error_code sender(uint8_t channelId, uint8_t* buffer, uint16_t bufferSize, struct np_completion_event* cb, void* data)
    {
        (void)channelId;
        ChannelTestClient* self = (ChannelTestClient*)data;
        std::vector<uint8_t> d(self->connectionId_, self->connectionId_ + 15);
        d.push_back(self->channelId_);
        d.insert(d.end(), buffer, buffer + bufferSize);
        {
            std::lock_guard<std::mutex> lock(self->mutex_);
            self->outgoing_.push_back(std::move(d));
        }
        np_completion_event_arm(cb);
        np_completion_event_resolve(cb, NABTO_EC_OK);
        return NABTO_EC_OK;
    }

    static void sent(np_error_code ec, void* data)
    {
        (void)ec;
        ChannelTestClient* self = (ChannelTestClient*)data;
        std::lock_guard<std::mutex> lock(self->mutex_);
        self->sent_ = true;
    }

    static void dataHandler(uint8_t channelId, uint64_t seq, uint8_t* buffer, uint16_t bufferSize, void* data)
    {
        (void)seq;
        ChannelTestClient* self = (ChannelTestClient*)data;
        std::lock_guard<std::mutex> lock(self->mutex_);
        self->received_.push_back(Received{channelId, std::vector<uint8_t>(buffer, buffer + bufferSize)});
    }

    static void eventHandler(enum np_dtls_event event, void* data)
    {
        ChannelTestClient* self = (ChannelTestClient*)data;
        if (event == NP_DTLS_EVENT_HANDSHAKE_COMPLETE) {
            std::lock_guard<std::mutex> lock(self->mutex_);
            self->handshakeComplete_ = true;
        }
    }

    struct np_platform* pl_;
    boost::asio::io_context io_;
    boost::asio::ip::udp::socket socket_;
    boost::asio::ip::udp::endpoint deviceEp_;
    uint8_t connectionId_[15];
    // The channel id the client sends on. Only changed on the test thread
    // while the event thread does not send.
    uint8_t channelId_ = 0;
    struct np_dtls_cli_connection* cli_ = NULL;
    struct np_dtls_send_context sendCtx_ = {};
    std::vector<uint8_t> payload_;

    std::mutex mutex_;
    std::vector<std::vector<uint8_t> > outgoing_;
    std::vector<Received> received_;
    bool handshakeComplete_ = false;
    bool sent_ = false;
};

// A confirmable CoAP GET of a path of four characters. The device answers
// /test, which is unknown, with an acknowledgement carrying the same message
// id.
std::vector<uint8_t> coapGet(uint16_t messageId, const char* path = "test")
{
    std::vector<uint8_t> d = {0x41, 0x01, (uint8_t)(messageId >> 8), (uint8_t)messageId, 0xAA, 0xB4};
    d.insert(d.end(), path, path + 4);
    return d;
}

/**
 * A packet from someone who knows the connection id but not the DTLS keys:
 * the connection id header followed by a DTLS application data record
 * which does not authenticate.
 */
std::vector<uint8_t> forgedPacket(const ChannelTestClient& client, uint8_t channelId)
{
    std::vector<uint8_t> d = client.connectionIdHeader(channelId);
    // content type, version, epoch 1, sequence number, length 32.
    std::vector<uint8_t> header = {0x17, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x20};
    d.insert(d.end(), header.begin(), header.end());
    d.resize(d.size() + 32, 0x5a);
    return d;
}

std::vector<uint8_t> keepAliveRequest()
{
    std::vector<uint8_t> d = {AT_KEEP_ALIVE, CT_KEEP_ALIVE_REQUEST};
    d.resize(18, 0x42);
    return d;
}

bool isCoapResponse(const ChannelTestClient::Received& r, uint16_t messageId)
{
    return r.data.size() >= 4 && r.data[0] >= AT_COAP_START && r.data[0] <= AT_COAP_END &&
           r.data[2] == (uint8_t)(messageId >> 8) && r.data[3] == (uint8_t)messageId;
}

bool isKeepAliveResponse(const ChannelTestClient::Received& r)
{
    return r.data.size() >= 2 && r.data[0] == AT_KEEP_ALIVE && r.data[1] == CT_KEEP_ALIVE_RESPONSE;
}

// A 2.05 Content response with the one byte token of coapGet.
bool isCoapContentResponse(const ChannelTestClient::Received& r)
{
    return r.data.size() >= 5 && r.data[0] >= AT_COAP_START && r.data[0] <= AT_COAP_END &&
           (r.data[0] & 0x0f) == 1 && r.data[1] == 0x45 && r.data[4] == 0xAA;
}

size_t count(const std::vector<NabtoDeviceConnectionEvent>& events, NabtoDeviceConnectionEvent event)
{
    size_t n = 0;
    for (auto e : events) {
        if (e == event) {
            n++;
        }
    }
    return n;
}

} } // namespace

BOOST_AUTO_TEST_SUITE(client_connection_channel)

BOOST_AUTO_TEST_CASE(device_sends_on_the_channel_the_client_moved_to, *boost::unit_test::timeout(60))
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::ChannelTestDevice device;
    nabto::test::ChannelTestClient client(*tp, device.port());

    // The connection is made on the relay channel.
    client.connect(1);
    auto r = client.request(1, nabto::test::coapGet(1));
    BOOST_TEST(nabto::test::isCoapResponse(r, 1));
    BOOST_TEST(r.channelId == 1);
    auto events = device.takeEvents();
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_OPENED) == 1u);
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_CHANNEL_CHANGED) == 0u);

    // The client has found a direct channel and moves to it. The device
    // must answer on it and keep using it.
    for (uint16_t id = 2; id < 5; id++) {
        r = client.request(2, nabto::test::coapGet(id));
        BOOST_TEST(nabto::test::isCoapResponse(r, id));
        BOOST_TEST(r.channelId == 2);
    }
    events = device.takeEvents();
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_CHANNEL_CHANGED) == 1u);
}

BOOST_AUTO_TEST_CASE(keep_alive_on_another_channel_does_not_move_the_device, *boost::unit_test::timeout(60))
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::ChannelTestDevice device;
    nabto::test::ChannelTestClient client(*tp, device.port());

    client.connect(1);

    // The client SDK sends keep alives on a channel it is probing. They are
    // answered on that channel but do not move the connection to it.
    auto r = client.request(2, nabto::test::keepAliveRequest());
    BOOST_TEST(r.data.size() == 18u);
    BOOST_TEST(r.data[0] == AT_KEEP_ALIVE);
    BOOST_TEST(r.data[1] == CT_KEEP_ALIVE_RESPONSE);
    BOOST_TEST(r.channelId == 2);

    r = client.request(1, nabto::test::coapGet(1));
    BOOST_TEST(nabto::test::isCoapResponse(r, 1));
    BOOST_TEST(r.channelId == 1);
    auto events = device.takeEvents();
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_CHANNEL_CHANGED) == 0u);
}

BOOST_AUTO_TEST_CASE(unauthenticated_packet_does_not_move_the_channel, *boost::unit_test::timeout(60))
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::ChannelTestDevice device;
    device.listenCoap("hold");
    nabto::test::ChannelTestClient client(*tp, device.port());

    client.connect(1);

    // A request the device answers later.
    size_t before = client.receivedCount();
    client.send(1, nabto::test::coapGet(1, "hold"));
    NabtoDeviceCoapRequest* request = device.waitCoapRequest();

    // Someone who has seen the connection id sends a packet with it on the
    // current channel from another endpoint.
    boost::asio::io_context io;
    boost::asio::ip::udp::socket attacker(io);
    attacker.open(boost::asio::ip::udp::v4());
    boost::asio::ip::udp::endpoint deviceEp(boost::asio::ip::make_address("127.0.0.1"), device.port());
    attacker.send_to(boost::asio::buffer(nabto::test::forgedPacket(client, 1)), deviceEp);

    // The device handles the datagrams on its socket in order, so the
    // forged packet has been handled when this keep alive is answered.
    nabto::test::ChannelTestClient::Received r;
    client.send(2, nabto::test::keepAliveRequest());
    BOOST_REQUIRE(client.waitForMatch(before, &nabto::test::isKeepAliveResponse, r));
    BOOST_TEST(r.channelId == 2);

    // The response must go to the client, not to the sender of the forged
    // packet.
    nabto_device_coap_response_set_code(request, 205);
    BOOST_TEST(nabto_device_coap_response_ready(request) == NABTO_DEVICE_EC_OK);
    nabto_device_coap_request_free(request);

    // The device has acknowledged the request, so the response is a
    // separate one with the token of the request.
    BOOST_REQUIRE(client.waitForMatch(before, &nabto::test::isCoapContentResponse, r));
    BOOST_TEST(r.channelId == 1);
    BOOST_TEST(attacker.available() == 0u);

    auto events = device.takeEvents();
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_CLOSED) == 0u);
    BOOST_TEST(nabto::test::count(events, NABTO_DEVICE_CONNECTION_EVENT_CHANNEL_CHANGED) == 0u);
}

BOOST_AUTO_TEST_CASE(device_follows_the_client_to_a_new_endpoint_on_the_channel, *boost::unit_test::timeout(60))
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::ChannelTestDevice device;
    nabto::test::ChannelTestClient client(*tp, device.port());

    client.connect(1);
    auto r = client.request(1, nabto::test::coapGet(1));
    BOOST_TEST(nabto::test::isCoapResponse(r, 1));

    // The client's NAT gives it a new port. The device answers on it once
    // a packet from it is authenticated.
    client.moveToNewSocket();
    r = client.request(1, nabto::test::coapGet(2));
    BOOST_TEST(nabto::test::isCoapResponse(r, 2));
    BOOST_TEST(r.channelId == 1);
    r = client.request(1, nabto::test::keepAliveRequest());
    BOOST_TEST(nabto::test::isKeepAliveResponse(r));
}

BOOST_AUTO_TEST_SUITE_END()

#endif
