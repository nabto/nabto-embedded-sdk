#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_client_connection.h>
#include <core/nc_coap_server.h>
#include <core/nc_datagram.h>
#include <core/nc_device.h>
#include <core/nc_packet.h>
#include <core/nc_protocol_defines.h>
#include <modules/communication_buffer/nm_communication_buffer.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <modules/udp_tunnel/nm_udp_tunnel_codec.h>
#include <modules/udp_tunnel/nm_udp_tunnel_coap.h>
#include <modules/udp_tunnel/nm_udp_tunnel_flow.h>
#include <platform/np_allocator.h>
#include <nabto/nabto_device.h>
#include <nabto/nabto_device_experimental.h>
#include <api/nabto_device_defines.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_logging.h>
#include <platform/np_timestamp_wrapper.h>

#include <util/failing_allocator.hpp>
#include <util/test_owner.hpp>

#include <boost/asio.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <thread>
#include <algorithm>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <vector>

namespace {

nabto::test::TestOwner flowTestOwner;

const std::chrono::milliseconds waitTimeout(5000);

boost::test_tools::assertion_result defaultThresholdFits(boost::unit_test::test_unit_id)
{
    boost::test_tools::assertion_result r(NABTO_COMMUNICATION_BUFFER_LENGTH - NC_DATAGRAM_BUFFER_OVERHEAD >= NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD + NM_UDP_TUNNEL_PACKET_OVERHEAD);
    r.message() << "the communication buffer of this build cannot carry the default fragment threshold";
    return r;
}

/**
 * Reads like Winsock: a datagram larger than the buffer fails the read with
 * WSAEMSGSIZE, which the libevent module reports as a socket error. The
 * datagram is consumed as on POSIX. A datagram of exactly the buffer size
 * is taken as too large too, the flow drops those anyway.
 */
const struct np_udp_functions* realUdp = NULL;
struct np_udp_functions wrappedUdp;

np_error_code windowsRecvFrom(struct np_udp_socket* sock, struct np_udp_endpoint* ep, uint8_t* buffer, size_t bufferSize, size_t* recvSize)
{
    np_error_code ec = realUdp->recv_from(sock, ep, buffer, bufferSize, recvSize);
    if (ec == NABTO_EC_OK && *recvSize >= bufferSize) {
        return NABTO_EC_UDP_SOCKET_ERROR;
    }
    return ec;
}

/**
 * A socket which is gone: waiting for a packet fails.
 */
void brokenRecvWait(struct np_udp_socket* sock, struct np_completion_event* completionEvent)
{
    (void)sock;
    np_completion_event_resolve(completionEvent, NABTO_EC_UDP_SOCKET_ERROR);
}

/**
 * Binding fails as when no socket can be created, e.g. out of descriptors,
 * or with another socket error.
 */
void noSocketBind(struct np_udp_socket* sock, uint16_t port, struct np_completion_event* completionEvent)
{
    (void)sock; (void)port;
    np_completion_event_resolve(completionEvent, NABTO_EC_UDP_SOCKET_CREATION_ERROR);
}

void noPortBind(struct np_udp_socket* sock, uint16_t port, struct np_completion_event* completionEvent)
{
    // A flow binds port 0, so this is what a host without a free udp port
    // answers.
    (void)sock; (void)port;
    np_completion_event_resolve(completionEvent, NABTO_EC_ADDRESS_IN_USE);
}

/**
 * Reads which fail without taking a packet from the socket, as many as the
 * test asks for. Both counters are used on the thread of the platform.
 */
int readsToFail = 0;
int failedReads = 0;
np_error_code failingRecvFrom(struct np_udp_socket* sock, struct np_udp_endpoint* ep, uint8_t* buffer, size_t bufferSize, size_t* recvSize)
{
    if (readsToFail > 0) {
        readsToFail--;
        failedReads++;
        return NABTO_EC_UDP_SOCKET_ERROR;
    }
    return realUdp->recv_from(sock, ep, buffer, bufferSize, recvSize);
}

/**
 * The OS gives a flow the port of its own service, which it can when the
 * service is not running and its port is one the OS hands out.
 */
uint16_t portOfTheService = 0;
uint16_t servicePortAsLocalPort(struct np_udp_socket* sock)
{
    (void)sock;
    return portOfTheService;
}

void faultyBind(struct np_udp_socket* sock, uint16_t port, struct np_completion_event* completionEvent)
{
    (void)sock; (void)port;
    np_completion_event_resolve(completionEvent, NABTO_EC_UDP_SOCKET_ERROR);
}

/**
 * Records when the flows log that they closed, and the reason. Installed
 * as the np_log function while it lives, the previous one is restored. It
 * must be created after the test platform, which sets np_log.
 */
class FlowCloseLog {
 public:
    struct Close {
        uint64_t port;
        std::string reason;
        std::chrono::steady_clock::time_point at;
    };

    FlowCloseLog() : previous_(np_log.log)
    {
        instance_ = this;
        np_log.log = &FlowCloseLog::log;
    }

    ~FlowCloseLog()
    {
        np_log.log = previous_;
        instance_ = NULL;
    }

    /**
     * Wait for the close of the flow with the given port.
     */
    bool waitForClose(uint64_t port, std::chrono::milliseconds timeout, Close& close)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [&]() {
            for (auto& c : closes_) {
                if (c.port == port) {
                    close = c;
                    return true;
                }
            }
            return false;
        });
    }

 private:
    static void log(uint32_t severity, uint32_t module, uint32_t line, const char* file, const char* fmt, va_list args)
    {
        (void)severity; (void)module; (void)line; (void)file;
        auto at = std::chrono::steady_clock::now();
        char buffer[512];
        vsnprintf(buffer, sizeof(buffer), fmt, args);
        unsigned long long port = 0;
        char reason[128];
        if (sscanf(buffer, "Udp tunnel flow closed, port: %llu, reason: %127[^\n]", &port, reason) == 2) {
            std::lock_guard<std::mutex> lock(instance_->mutex_);
            instance_->closes_.push_back(Close{ port, reason, at });
            instance_->cv_.notify_all();
        }
    }

    static FlowCloseLog* instance_;
    void (*previous_)(uint32_t, uint32_t, uint32_t, const char*, const char*, va_list);
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<Close> closes_;
};

FlowCloseLog* FlowCloseLog::instance_ = NULL;

enum class Sockets { REAL, WINDOWS, BROKEN, NO_SOCKET, NO_PORT, FAULTY_BIND, SERVICE_PORT, FAILING_READS };

/**
 * One flow of the udp tunnel module on a real platform. The client
 * connection is only its datagram transport, whose packets are kept by the
 * test, and the flow creation request is a virtual CoAP request whose
 * response the test reads. The service is a udp socket of the test.
 */
class FlowFixture {
 public:
    struct Response {
        nabto_coap_code code;
        std::vector<uint8_t> payload;
    };

    explicit FlowFixture(Sockets sockets = Sockets::REAL)
        : tp_(nabto::test::TestPlatform::create()), pl_(tp_->getPlatform()),
          serviceSocket_(io_, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0))
    {
        // macOS refuses udp sends above 9216 bytes with the default buffer.
        serviceSocket_.set_option(boost::asio::socket_base::send_buffer_size(70000));
        if (sockets != Sockets::REAL) {
            realUdp = pl_->udp.mptr;
            wrappedUdp = *realUdp;
            if (sockets == Sockets::WINDOWS) {
                wrappedUdp.recv_from = &windowsRecvFrom;
            } else if (sockets == Sockets::BROKEN) {
                wrappedUdp.async_recv_wait = &brokenRecvWait;
            } else if (sockets == Sockets::NO_SOCKET) {
                wrappedUdp.async_bind_port = &noSocketBind;
            } else if (sockets == Sockets::NO_PORT) {
                wrappedUdp.async_bind_port = &noPortBind;
            } else if (sockets == Sockets::SERVICE_PORT) {
                portOfTheService = serviceSocket_.local_endpoint().port();
                wrappedUdp.get_local_port = &servicePortAsLocalPort;
            } else if (sockets == Sockets::FAILING_READS) {
                readsToFail = 0;
                failedReads = 0;
                wrappedUdp.recv_from = &failingRecvFrom;
            } else {
                wrappedUdp.async_bind_port = &faultyBind;
            }
            pl_->udp.mptr = &wrappedUdp;
        }
        device_ = static_cast<struct nc_device_context*>(calloc(1, sizeof(struct nc_device_context)));
        clientConnection_ = static_cast<struct nc_client_connection*>(calloc(1, sizeof(struct nc_client_connection)));
        device_->pl = pl_;
        memset(&tunnels_, 0, sizeof(tunnels_));
        tunnels_.device = device_;
        tunnels_.maxDatagramSize = NM_UDP_TUNNEL_DEFAULT_MAX_DATAGRAM_SIZE;
        tunnels_.fragmentThreshold = NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD;
        tunnels_.idleTimeoutMs = 120000;
        nn_llist_init(&tunnels_.flows);
        nn_llist_init(&tunnels_.services);
        memset(&otherService_, 0, sizeof(otherService_));
        memset(&service_, 0, sizeof(service_));
        service_.address.type = NABTO_IPV4;
        service_.address.ip.v4[0] = 127;
        service_.address.ip.v4[3] = 1;
        service_.port = serviceSocket_.local_endpoint().port();
        service_.id = (char*)"echo";
        service_.type = (char*)"udp";
        nn_llist_append(&tunnels_.services, &service_.servicesNode, &service_);
        memset(&connection_, 0, sizeof(connection_));
        connection_.connectionRef = 1;
        nm_udp_tunnel_reassembler_init(&clientReassembler_, NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE);
        run([this]() {
            nc_datagram_connection_init(&clientConnection_->datagrams, pl_, &FlowFixture::sender, this, &flowTestOwner.ref);
        });
        liveBaseline_ = pl_->refTracker.live;
    }

    ~FlowFixture()
    {
        run([this]() {
            while (!nn_llist_empty(&tunnels_.flows)) {
                struct nn_llist_iterator it = nn_llist_begin(&tunnels_.flows);
                nm_udp_tunnel_flow_close((struct nm_udp_tunnel_flow*)nn_llist_get_item(&it), "test done");
            }
            nc_datagram_connection_deinit(&clientConnection_->datagrams);
            nm_udp_tunnel_reassembler_deinit(&clientReassembler_);
        });
        // The flows are freed when the platform has resolved their socket
        // operations.
        size_t live = 0;
        for (int i = 0; i < 1000; i++) {
            run([&]() { live = pl_->refTracker.live; });
            if (live == liveBaseline_) {
                break;
            }
        }
        BOOST_TEST(live == liveBaseline_);
        BOOST_TEST(withoutPrefix_ == 0u, "datagrams sent without the experimental datagram prefix");
        for (auto request : requests_) {
            nn_string_map_deinit(&request->virRequest->parameters);
            np_free(request->virRequest->respPayload);
            np_free(request->virRequest);
            np_free(request);
        }
        if (realUdp != NULL) {
            pl_->udp.mptr = realUdp;
            realUdp = NULL;
        }
        free(clientConnection_);
        free(device_);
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

    /**
     * Start a flow and wait for the response to its creation request.
     */
    /**
     * Use up the dynamic datagram ports of the connection.
     */
    void exhaustDatagramPorts()
    {
        run([this]() { clientConnection_->datagrams.nextPort = NC_DATAGRAM_MAX_DYNAMIC_PORT + 1; });
    }

    Response startFlow()
    {
        struct nc_coap_server_request* request = static_cast<struct nc_coap_server_request*>(np_calloc(1, sizeof(struct nc_coap_server_request)));
        struct nc_coap_server_virtual_request* virRequest = static_cast<struct nc_coap_server_virtual_request*>(np_calloc(1, sizeof(struct nc_coap_server_virtual_request)));
        BOOST_REQUIRE(request != NULL);
        BOOST_REQUIRE(virRequest != NULL);
        request->isVirtual = true;
        request->virRequest = virRequest;
        nn_string_map_init(&virRequest->parameters, np_allocator_get());
        virRequest->handler = &FlowFixture::responseReady;
        virRequest->handlerData = this;
        requests_.push_back(request);
        responded_ = std::promise<Response>();
        np_error_code ec = NABTO_EC_OK;
        run([&]() { ec = nm_udp_tunnel_flow_start(&tunnels_, &service_, &connection_, clientConnection_, 65507, request); });
        BOOST_REQUIRE(ec == NABTO_EC_OK);
        auto f = responded_.get_future();
        BOOST_REQUIRE(f.wait_for(waitTimeout) == std::future_status::ready);
        return f.get();
    }

    struct nm_udp_tunnels* tunnels() { return &tunnels_; }

    /**
     * A second service of the device, on the same host.
     */
    void addOtherService(uint16_t port)
    {
        otherService_.address = service_.address;
        otherService_.port = port;
        otherService_.id = (char*)"other";
        otherService_.type = (char*)"udp";
        nn_llist_append(&tunnels_.services, &otherService_.servicesNode, &otherService_);
    }

    struct np_platform* platform() { return pl_; }

    np_error_code setFragmentThreshold(size_t threshold)
    {
        np_error_code ec = NABTO_EC_OK;
        run([&]() { ec = nm_udp_tunnels_set_fragment_threshold(&tunnels_, threshold); });
        return ec;
    }

    size_t flowCount()
    {
        size_t n = 0;
        run([&]() { n = nm_udp_tunnels_flows_by_type(&tunnels_, "udp"); });
        return n;
    }

    /**
     * A datagram from the client with an unfragmented udp payload.
     */
    void fromClient(uint64_t port, const std::vector<uint8_t>& payload)
    {
        std::vector<uint8_t> packet(3 + 8 + 1 + payload.size());
        packet[0] = 0x06;
        packet[1] = 0x00;
        packet[2] = 0x01;
        uint8_t* end = var_uint_write_forward(packet.data() + 3, port);
        BOOST_REQUIRE(end != NULL);
        size_t header = end - packet.data();
        packet[header] = 0x00;
        std::copy(payload.begin(), payload.end(), packet.begin() + header + 1);
        packet.resize(header + 1 + payload.size());
        run([&]() { nc_client_connection_handle_experimental(clientConnection_, packet.data(), (uint16_t)packet.size()); });
    }

    /**
     * Receive on the service socket, returns false on timeout.
     */
    bool serviceReceive(std::vector<uint8_t>& payload, boost::asio::ip::udp::endpoint& from)
    {
        std::vector<uint8_t> buffer(65536);
        bool received = false;
        serviceSocket_.async_receive_from(boost::asio::buffer(buffer), from, [&](const boost::system::error_code& ec, std::size_t n) {
            if (!ec) {
                buffer.resize(n);
                received = true;
            }
        });
        io_.restart();
        io_.run_for(waitTimeout);
        if (!received) {
            serviceSocket_.cancel();
            io_.restart();
            io_.run();
            return false;
        }
        payload = buffer;
        return true;
    }

    void serviceSend(const boost::asio::ip::udp::endpoint& to, const std::vector<uint8_t>& payload)
    {
        serviceSocket_.send_to(boost::asio::buffer(payload), to);
    }

    /**
     * Wait for the flow to send the unfragmented udp payload to the client.
     */
    bool waitForPayloadToClient(const std::vector<uint8_t>& payload)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return sentCondition_.wait_for(lock, waitTimeout, [&]() {
            for (auto& p : toClient_) {
                if (p == payload) {
                    return true;
                }
            }
            return false;
        });
    }

    std::vector<std::vector<uint8_t> > payloadsToClient()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return toClient_;
    }

    /**
     * The tunnel payloads, after the application type and the port, of the
     * datagrams sent to the client so far.
     */
    std::vector<std::vector<uint8_t> > datagramsToClient()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return datagramsToClient_;
    }

    static uint64_t datagramPort(const Response& r)
    {
        auto info = nlohmann::json::from_cbor(r.payload);
        return info["DatagramPort"].get<uint64_t>();
    }

 private:
    static void responseReady(np_error_code ec, struct nc_coap_server_request* request, void* userData)
    {
        (void)ec;
        FlowFixture* self = (FlowFixture*)userData;
        struct nc_coap_server_virtual_request* v = request->virRequest;
        Response r;
        r.code = v->respStatusCode;
        if (v->respPayload != NULL) {
            const uint8_t* p = (const uint8_t*)v->respPayload;
            r.payload.assign(p, p + v->respPayloadSize);
        }
        self->responded_.set_value(r);
    }

    static void deliveredToClient(const uint8_t* payload, size_t length, void* data)
    {
        FlowFixture* self = (FlowFixture*)data;
        std::lock_guard<std::mutex> lock(self->mutex_);
        self->toClient_.emplace_back(payload, payload + length);
        self->sentCondition_.notify_all();
    }

    static np_error_code sender(struct np_dtls_send_context* sendCtx, void* data)
    {
        FlowFixture* self = (FlowFixture*)data;
        uint8_t* p = sendCtx->buffer;
        size_t n = sendCtx->bufferSize;
        uint64_t port = 0;
        uint8_t portLength = 0;
        // Every datagram starts with application type 0x06 and experimental
        // type 0x0001, a packet without them is never delivered. Counted
        // here and checked by the destructor, as Boost.Test assertions are
        // not made from the event thread.
        bool prefix = n > 3 && p[0] == 0x06 && p[1] == 0x00 && p[2] == 0x01;
        if (!prefix) {
            std::lock_guard<std::mutex> lock(self->mutex_);
            self->withoutPrefix_++;
        }
        if (prefix && var_uint_read(p + 3, (uint16_t)(n - 3), &port, &portLength) && n > 3u + portLength) {
            // The client side of the tunnel.
            {
                std::lock_guard<std::mutex> lock(self->mutex_);
                self->datagramsToClient_.emplace_back(p + 3 + portLength, p + n);
            }
            uint32_t now = np_timestamp_now_ms(&self->pl_->timestamp);
            nm_udp_tunnel_reassembler_handle(&self->clientReassembler_, p + 3 + portLength, n - 3 - portLength, now, &FlowFixture::deliveredToClient, self);
        }
        np_completion_event_arm(&sendCtx->ev);
        np_completion_event_resolve(&sendCtx->ev, NABTO_EC_OK);
        return NABTO_EC_OK;
    }

    std::unique_ptr<nabto::test::TestPlatform> tp_;
    struct np_platform* pl_;
    boost::asio::io_context io_;
    boost::asio::ip::udp::socket serviceSocket_;
    struct nc_device_context* device_ = NULL;
    struct nc_client_connection* clientConnection_ = NULL;
    struct nm_udp_tunnels tunnels_;
    struct nm_udp_tunnel_service service_;
    struct nm_udp_tunnel_service otherService_;
    struct nm_udp_tunnel_connection connection_;
    std::vector<struct nc_coap_server_request*> requests_;
    std::promise<Response> responded_;
    size_t liveBaseline_ = 0;
    std::mutex mutex_;
    std::condition_variable sentCondition_;
    std::vector<std::vector<uint8_t> > toClient_;
    std::vector<std::vector<uint8_t> > datagramsToClient_;
    size_t withoutPrefix_ = 0;
    struct nm_udp_tunnel_reassembler clientReassembler_;
};

} // namespace

BOOST_AUTO_TEST_SUITE(udp_tunnel)

BOOST_AUTO_TEST_CASE(flow_forwards_both_ways)
{
    FlowFixture f;
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);

    std::vector<uint8_t> hello = { 'h', 'e', 'l', 'l', 'o' };
    f.fromClient(port, hello);
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));
    BOOST_TEST(received == hello, boost::test_tools::per_element());

    std::vector<uint8_t> reply = { 'r', 'e', 'p', 'l', 'y' };
    f.serviceSend(flowEndpoint, reply);
    BOOST_TEST(f.waitForPayloadToClient(reply));
}

BOOST_AUTO_TEST_CASE(flows_get_dynamic_datagram_ports_from_64)
{
    // Ports 1 to 63 are reserved for listeners on fixed ports, so the flows
    // of a connection get 64, 65 and so on.
    FlowFixture f;
    FlowFixture::Response r1 = f.startFlow();
    BOOST_REQUIRE(r1.code == NABTO_COAP_CODE(2,01));
    FlowFixture::Response r2 = f.startFlow();
    BOOST_REQUIRE(r2.code == NABTO_COAP_CODE(2,01));
    BOOST_TEST(FlowFixture::datagramPort(r1) == 64u);
    BOOST_TEST(FlowFixture::datagramPort(r2) == 65u);
}

BOOST_AUTO_TEST_CASE(flow_sends_a_reply_of_1024_bytes_in_one_datagram, *boost::unit_test::precondition(defaultThresholdFits))
{
    // The default fragment threshold is 1024 bytes, also on the 2 byte port
    // of the flow.
    FlowFixture f;
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    BOOST_TEST(port >= 64u);
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    std::vector<uint8_t> whole(1024, 0x05);
    f.serviceSend(flowEndpoint, whole);
    BOOST_REQUIRE(f.waitForPayloadToClient(whole));
    BOOST_TEST(f.datagramsToClient().size() == 1u);
    std::vector<uint8_t> split(1025, 0x06);
    f.serviceSend(flowEndpoint, split);
    BOOST_REQUIRE(f.waitForPayloadToClient(split));
    BOOST_TEST(f.datagramsToClient().size() == 3u);
}

BOOST_AUTO_TEST_CASE(flow_forwards_only_packets_from_the_service)
{
    // The flow socket is bound to the wildcard address of the platform,
    // dual stack, so the service's IPv4 packets arrive in the IPv4 mapped
    // IPv6 form. A packet from another port on the same host is dropped.
    FlowFixture f;
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    boost::asio::io_context io;
    boost::asio::ip::udp::socket other(io, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    std::vector<uint8_t> intruder = { 'o', 't', 'h', 'e', 'r' };
    std::vector<uint8_t> reply = { 'r', 'e', 'p', 'l', 'y' };
    // Sent while the event queue is busy, so one wakeup reads both.
    f.run([&]() {
        other.send_to(boost::asio::buffer(intruder), flowEndpoint);
        f.serviceSend(flowEndpoint, reply);
    });
    BOOST_TEST(f.waitForPayloadToClient(reply));
    auto payloads = f.payloadsToClient();
    BOOST_TEST((std::find(payloads.begin(), payloads.end(), intruder) == payloads.end()));
}

BOOST_AUTO_TEST_CASE(flow_survives_a_failed_read)
{
    // A service reply larger than the receive buffer fails the read on
    // Windows. That packet is lost, the flow and the replies after it are
    // not.
    FlowFixture f(Sockets::WINDOWS);
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);

    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    f.serviceSend(flowEndpoint, std::vector<uint8_t>(3000, 0x02));
    std::vector<uint8_t> small = { 's', 'm', 'a', 'l', 'l' };
    f.serviceSend(flowEndpoint, small);
    BOOST_TEST(f.waitForPayloadToClient(small));
    BOOST_TEST(f.flowCount() == 1u);
}

BOOST_AUTO_TEST_CASE(flow_survives_a_batch_of_failed_reads)
{
    // More oversized replies than the reads of one wakeup, which all fail
    // on Windows. The flow and the reply after them survive.
    FlowFixture f(Sockets::WINDOWS);
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    std::vector<uint8_t> small = { 's', 'm', 'a', 'l', 'l' };
    // Sent while the event queue is busy, so one wakeup finds them all.
    f.run([&]() {
        for (int i = 0; i < 20; i++) {
            f.serviceSend(flowEndpoint, std::vector<uint8_t>(3000, 0x02));
        }
        f.serviceSend(flowEndpoint, small);
    });
    BOOST_TEST(f.waitForPayloadToClient(small));
    BOOST_TEST(f.flowCount() == 1u);
}

BOOST_AUTO_TEST_CASE(flow_reads_on_after_more_failed_reads_than_one_wakeup_makes)
{
    // 20 reads fail, which is more than the 16 reads of one wakeup, so the
    // flow has to wait for the socket again and read on. The reply which
    // is in the socket all the time arrives after them.
    FlowFixture f(Sockets::FAILING_READS);
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    std::vector<uint8_t> small = { 's', 'm', 'a', 'l', 'l' };
    f.run([&]() {
        readsToFail = 20;
        failedReads = 0;
        f.serviceSend(flowEndpoint, small);
    });
    BOOST_TEST(f.waitForPayloadToClient(small));
    int failed = 0;
    f.run([&]() { failed = failedReads; });
    BOOST_TEST(failed == 20);
    BOOST_TEST(f.flowCount() == 1u);
}

BOOST_AUTO_TEST_CASE(flow_closes_when_its_socket_fails)
{
    FlowFixture f(Sockets::BROKEN);
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    // The failed wait is resolved in an event, this one runs after it.
    f.run([]() {});
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_without_a_datagram_port_is_429)
{
    // The device cannot create more flows: 4.29, as for a flow limit.
    FlowFixture f;
    f.exhaustDatagramPorts();
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(4,29));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_without_a_socket_is_429)
{
    FlowFixture f(Sockets::NO_SOCKET);
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(4,29));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_on_the_port_of_its_service_is_refused)
{
    // A flow on the port of its own service would get its own packets back
    // and send them to the client as replies of the service, and it would
    // keep the service from starting. The flow is not created, the next
    // payload of the client asks again and gets another port.
    FlowFixture f(Sockets::SERVICE_PORT);
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(4,29));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_on_the_port_of_another_service_is_refused)
{
    // The same for the port of every other udp tunnel service of the
    // device: a flow on it would keep that service from starting.
    FlowFixture f(Sockets::SERVICE_PORT);
    f.addOtherService(40123);
    portOfTheService = 40123;
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(4,29));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_without_a_free_udp_port_is_429)
{
    FlowFixture f(Sockets::NO_PORT);
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(4,29));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_request_is_parsed_with_a_nesting_bound)
{
    // Unknown members are allowed, but a request within the size bound can
    // nest more than 100 containers and the parser goes one call deeper for
    // each. At most 4 containers are nested, the map of the request
    // included.
    size_t maxDatagramSize = 0;
    auto requestWithNesting = [](size_t arrays, bool first) {
        nlohmann::json nested = 1;
        for (size_t i = 0; i < arrays; i++) {
            nested = nlohmann::json::array({nested});
        }
        nlohmann::json body;
        // The members of a json object are sorted, so the name decides
        // whether the nested member is before MaxDatagramSize.
        body[first ? "A" : "Z"] = nested;
        body["MaxDatagramSize"] = 1000;
        return nlohmann::json::to_cbor(body);
    };
    for (bool first : {true, false}) {
        std::vector<uint8_t> allowed = requestWithNesting(3, first);
        BOOST_TEST(nm_udp_tunnel_coap_parse_flow_request(allowed.data(), allowed.size(), &maxDatagramSize));
        BOOST_TEST(maxDatagramSize == 1000u);
        std::vector<uint8_t> tooDeep = requestWithNesting(4, first);
        BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(tooDeep.data(), tooDeep.size(), &maxDatagramSize));
        std::vector<uint8_t> deepest = requestWithNesting(100, first);
        BOOST_REQUIRE(deepest.size() <= 128u);
        BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(deepest.data(), deepest.size(), &maxDatagramSize));
    }
}

BOOST_AUTO_TEST_CASE(flow_request_is_parsed_with_a_size_bound)
{
    // The request is parsed before the client is authorized and the cbor
    // parser calls itself for every nested container, so a request above
    // the bound is refused unparsed.
    nlohmann::json body;
    body["MaxDatagramSize"] = 65507;
    std::vector<uint8_t> request = nlohmann::json::to_cbor(body);
    size_t maxDatagramSize = 0;
    BOOST_TEST(nm_udp_tunnel_coap_parse_flow_request(request.data(), request.size(), &maxDatagramSize));
    BOOST_TEST(maxDatagramSize == 65507u);

    // Other keys are ignored, up to the bound.
    body["Other"] = "";
    size_t empty = nlohmann::json::to_cbor(body).size();
    body["Other"] = std::string(NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE - empty, 'x');
    request = nlohmann::json::to_cbor(body);
    // A text of 24 bytes or more has a length byte more.
    while (request.size() > NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE) {
        std::string other = body["Other"];
        other.pop_back();
        body["Other"] = other;
        request = nlohmann::json::to_cbor(body);
    }
    BOOST_REQUIRE(request.size() == NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE);
    maxDatagramSize = 0;
    BOOST_TEST(nm_udp_tunnel_coap_parse_flow_request(request.data(), request.size(), &maxDatagramSize));
    BOOST_TEST(maxDatagramSize == 65507u);
    body["Other"] = body["Other"].get<std::string>() + "x";
    request = nlohmann::json::to_cbor(body);
    BOOST_REQUIRE(request.size() == NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE + 1);
    BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(request.data(), request.size(), &maxDatagramSize));

    // A map whose first value is 1,000 arrays inside each other.
    std::vector<uint8_t> nested = { 0xa2, 0x61, 'x' };
    nested.insert(nested.end(), 1000, 0x81);
    nested.push_back(0x00);
    std::vector<uint8_t> rest = nlohmann::json::to_cbor(body["MaxDatagramSize"]);
    nested.push_back(0x6f);
    const std::string key = "MaxDatagramSize";
    nested.insert(nested.end(), key.begin(), key.end());
    nested.insert(nested.end(), rest.begin(), rest.end());
    BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(nested.data(), nested.size(), &maxDatagramSize));

    // The body is one whole map and nothing else: A map which says two
    // pairs and ends after MaxDatagramSize is not a request, and neither is
    // a map with a byte after it.
    body.erase("Other");
    request = nlohmann::json::to_cbor(body);
    BOOST_REQUIRE(request[0] == 0xa1);
    std::vector<uint8_t> truncated = request;
    truncated[0] = 0xa2;
    BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(truncated.data(), truncated.size(), &maxDatagramSize));
    std::vector<uint8_t> trailing = request;
    trailing.push_back(0x00);
    BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(trailing.data(), trailing.size(), &maxDatagramSize));
    BOOST_TEST(nm_udp_tunnel_coap_parse_flow_request(request.data(), request.size(), &maxDatagramSize));

    // Not a map, no MaxDatagramSize, not a number, no payload.
    for (const nlohmann::json& bad : { nlohmann::json(42), nlohmann::json::array({ 1 }), nlohmann::json({ { "Other", 1 } }), nlohmann::json({ { "MaxDatagramSize", "1" } }) }) {
        request = nlohmann::json::to_cbor(bad);
        BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(request.data(), request.size(), &maxDatagramSize), bad.dump());
    }
    BOOST_TEST(!nm_udp_tunnel_coap_parse_flow_request(NULL, 0, &maxDatagramSize));
}

BOOST_AUTO_TEST_CASE(flow_with_a_socket_fault_is_500)
{
    FlowFixture f(Sockets::FAULTY_BIND);
    FlowFixture::Response r = f.startFlow();
    BOOST_TEST(r.code == NABTO_COAP_CODE(5,00));
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(flow_closes_when_its_created_response_fails)
{
    FlowFixture f;
    // The CBOR response of a second flow has the same size as the first,
    // both ports are below 24.
    FlowFixture::Response first = f.startFlow();
    BOOST_REQUIRE(first.code == NABTO_COAP_CODE(2,01));
    size_t responseSize = first.payload.size();

    nabto::test::FailingAllocator allocator;
    allocator.failSize(responseSize);
    FlowFixture::Response second = f.startFlow();
    allocator.disarm();
    BOOST_TEST(allocator.failures() > 0u);
    BOOST_TEST(second.code == NABTO_COAP_CODE(5,00));
    // Only the first flow is left, the client never learned the port of the
    // second.
    BOOST_TEST(f.flowCount() == 1u);
}

BOOST_AUTO_TEST_CASE(failed_flow_limit_update_keeps_the_old_limit)
{
    // The map copies the allocator when it is initialized.
    nabto::test::FailingAllocator allocator;
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    nn_string_int_map_init(&tunnels.limitsByType, np_allocator_get());
    BOOST_TEST(nm_udp_tunnel_limit_flows_by_type(&tunnels, "udp", 1) == NABTO_EC_OK);

    allocator.failSize(sizeof(struct nn_string_int_map_item));
    np_error_code ec = nm_udp_tunnel_limit_flows_by_type(&tunnels, "udp", 5);
    allocator.disarm();
    // Either the update needs no allocation or it fails and changes
    // nothing.
    struct nn_string_int_map_iterator it = nn_string_int_map_get(&tunnels.limitsByType, "udp");
    BOOST_REQUIRE(!nn_string_int_map_is_end(&it));
    BOOST_TEST(nn_string_int_map_value(&it) == (ec == NABTO_EC_OK ? 5 : 1));
    nn_string_int_map_deinit(&tunnels.limitsByType);
}

BOOST_AUTO_TEST_CASE(failed_metadata_update_keeps_the_old_value)
{
    // The map copies the allocator when it is initialized.
    nabto::test::FailingAllocator allocator;
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    nn_llist_init(&tunnels.services);
    struct nm_udp_tunnel_service service;
    memset(&service, 0, sizeof(service));
    service.id = (char*)"echo";
    nn_string_map_init(&service.metadata, np_allocator_get());
    nn_llist_append(&tunnels.services, &service.servicesNode, &service);
    BOOST_TEST(nm_udp_tunnel_service_add_metadata(&tunnels, "echo", "key", "old") == NABTO_EC_OK);

    // No other allocation of the update has the size of this value.
    std::string value(99, 'n');
    allocator.failSize(value.size() + 1);
    BOOST_TEST(nm_udp_tunnel_service_add_metadata(&tunnels, "echo", "key", value.c_str()) == NABTO_EC_OUT_OF_MEMORY);
    allocator.disarm();
    BOOST_TEST(allocator.failures() > 0u);
    struct nn_string_map_iterator it = nn_string_map_get(&service.metadata, "key");
    BOOST_REQUIRE(!nn_string_map_is_end(&it));
    BOOST_TEST(std::string(nn_string_map_value(&it)) == "old");

    BOOST_TEST(nm_udp_tunnel_service_add_metadata(&tunnels, "echo", "key", value.c_str()) == NABTO_EC_OK);
    it = nn_string_map_get(&service.metadata, "key");
    BOOST_REQUIRE(!nn_string_map_is_end(&it));
    BOOST_TEST(std::string(nn_string_map_value(&it)) == value);
    BOOST_TEST(nn_string_map_size(&service.metadata) == 1u);
    nn_string_map_deinit(&service.metadata);
}

BOOST_AUTO_TEST_CASE(service_host_is_formatted_like_nn)
{
    // The Host of a service response is formatted into a buffer of its own,
    // the text is the one nn_ip_address_to_string gives.
    struct np_ip_address v4;
    v4.type = NABTO_IPV4;
    uint8_t a4[4] = { 10, 200, 3, 255 };
    memcpy(v4.ip.v4, a4, 4);
    struct np_ip_address v6;
    v6.type = NABTO_IPV6;
    for (uint8_t i = 0; i < 16; i++) {
        v6.ip.v6[i] = (uint8_t)(i * 17);
    }
    char host[40];
    nm_udp_tunnel_format_address(&v4, host, sizeof(host));
    BOOST_TEST(std::string(host) == "10.200.3.255");
    BOOST_TEST(std::string(host) == std::string(np_ip_address_to_string(&v4)));
    nm_udp_tunnel_format_address(&v6, host, sizeof(host));
    BOOST_TEST(std::string(host) == "0011:2233:4455:6677:8899:aabb:ccdd:eeff");
    BOOST_TEST(std::string(host) == std::string(np_ip_address_to_string(&v6)));
}

BOOST_AUTO_TEST_CASE(service_with_a_slash_in_its_id_is_rejected)
{
    // The id is one CoAP path segment, a client cannot address an id with a
    // slash.
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    nn_llist_init(&tunnels.services);
    struct np_ip_address address;
    address.type = NABTO_IPV4;
    uint8_t a4[4] = { 127, 0, 0, 1 };
    memcpy(address.ip.v4, a4, 4);
    for (const char* id : { "a/b", "/", "echo/", "/echo" }) {
        BOOST_TEST(nm_udp_tunnel_service_add(&tunnels, id, "udp", &address, 7) == NABTO_EC_INVALID_ARGUMENT, id);
    }
    // A client does not open an id above 255 bytes.
    std::string tooLong(NM_UDP_TUNNEL_MAX_SERVICE_ID_LENGTH + 1, 'a');
    BOOST_TEST(nm_udp_tunnel_service_add(&tunnels, tooLong.c_str(), "udp", &address, 7) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(nn_llist_empty(&tunnels.services));
}

BOOST_AUTO_TEST_CASE(service_with_empty_id_is_rejected)
{
    // A CoAP path drops an empty segment, such a service could never be
    // looked up or used.
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    nn_llist_init(&tunnels.services);
    struct np_ip_address address;
    address.type = NABTO_IPV4;
    uint8_t a4[4] = { 127, 0, 0, 1 };
    memcpy(address.ip.v4, a4, 4);
    BOOST_TEST(nm_udp_tunnel_service_add(&tunnels, "", "udp", &address, 7) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(nn_llist_empty(&tunnels.services));
}

BOOST_AUTO_TEST_CASE(idle_timeout_setting_is_validated)
{
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    tunnels.idleTimeoutMs = NM_UDP_TUNNEL_DEFAULT_IDLE_TIMEOUT_MS;
    // 0 would mean that every flow is idle at once, not that it never is.
    BOOST_TEST(nm_udp_tunnels_set_idle_timeout(&tunnels, 0) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(nm_udp_tunnels_set_idle_timeout(&tunnels, NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS + 1) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(tunnels.idleTimeoutMs == (uint32_t)NM_UDP_TUNNEL_DEFAULT_IDLE_TIMEOUT_MS);
    BOOST_TEST(nm_udp_tunnels_set_idle_timeout(&tunnels, 1) == NABTO_EC_OK);
    BOOST_TEST(tunnels.idleTimeoutMs == 1000u);
    BOOST_TEST(nm_udp_tunnels_set_idle_timeout(&tunnels, NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS) == NABTO_EC_OK);
    BOOST_TEST(tunnels.idleTimeoutMs == (uint32_t)NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS * 1000u);
}

BOOST_AUTO_TEST_CASE(flow_advertises_the_idle_timeout_set_before_it_was_created)
{
    FlowFixture f;
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_idle_timeout(f.tunnels(), 7) == NABTO_EC_OK); });
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    BOOST_TEST(nlohmann::json::from_cbor(r.payload)["IdleTimeout"].get<uint64_t>() == 7u);

    // A later change applies to new flows, the open flow keeps what it
    // told the client.
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_idle_timeout(f.tunnels(), 9) == NABTO_EC_OK); });
    uint32_t flowTimeout = 0;
    f.run([&]() {
        struct nn_llist_iterator it = nn_llist_begin(&f.tunnels()->flows);
        flowTimeout = ((struct nm_udp_tunnel_flow*)nn_llist_get_item(&it))->idleTimeoutMs;
    });
    BOOST_TEST(flowTimeout == 7000u);
    FlowFixture::Response second = f.startFlow();
    BOOST_TEST(nlohmann::json::from_cbor(second.payload)["IdleTimeout"].get<uint64_t>() == 9u);
}

BOOST_AUTO_TEST_CASE(flow_without_packets_closes_at_its_idle_timeout)
{
    FlowFixture f;
    // After the fixture, whose test platform installs its own log function.
    FlowCloseLog closeLog;
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_idle_timeout(f.tunnels(), 1) == NABTO_EC_OK); });
    // The flow's idle time starts when it answers 2.01, on the event
    // thread. This thread can be late in seeing the answer, so the time
    // before the request bounds the lifetime from below and the time after
    // the answer bounds it from above.
    auto before = std::chrono::steady_clock::now();
    FlowFixture::Response r = f.startFlow();
    auto created = std::chrono::steady_clock::now();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);

    FlowCloseLog::Close close;
    BOOST_REQUIRE(closeLog.waitForClose(port, std::chrono::milliseconds(3000), close));
    auto sinceBefore = std::chrono::duration_cast<std::chrono::milliseconds>(close.at - before).count();
    auto sinceCreated = std::chrono::duration_cast<std::chrono::milliseconds>(close.at - created).count();
    BOOST_TEST(close.reason == "idle timeout");
    BOOST_TEST(sinceBefore >= 950, "closed " << sinceBefore << " ms after the flow was asked for");
    BOOST_TEST(sinceCreated <= 1250, "closed " << sinceCreated << " ms after it was created");
    BOOST_TEST(f.flowCount() == 0u);
}

BOOST_AUTO_TEST_CASE(packets_in_both_directions_postpone_the_idle_timeout)
{
    FlowFixture f;
    // After the fixture, whose test platform installs its own log function.
    FlowCloseLog closeLog;
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_idle_timeout(f.tunnels(), 1) == NABTO_EC_OK); });
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    FlowCloseLog::Close close;

    // A packet from the client 600 ms in.
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    // A packet from the service 600 ms later, after the deadline the flow
    // had without the client packet.
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    BOOST_TEST(!closeLog.waitForClose(port, std::chrono::milliseconds(0), close), "closed although the client sent a packet");
    std::vector<uint8_t> reply = { 'r', 'e', 'p', 'l', 'y' };
    auto replied = std::chrono::steady_clock::now();
    f.serviceSend(flowEndpoint, reply);
    BOOST_REQUIRE(f.waitForPayloadToClient(reply));

    // The deadline the client packet gave has passed now.
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    BOOST_TEST(!closeLog.waitForClose(port, std::chrono::milliseconds(0), close), "closed although the service sent a packet");

    BOOST_REQUIRE(closeLog.waitForClose(port, std::chrono::milliseconds(3000), close));
    auto after = std::chrono::duration_cast<std::chrono::milliseconds>(close.at - replied).count();
    BOOST_TEST(close.reason == "idle timeout");
    BOOST_TEST(after >= 950, "closed " << after << " ms after the service packet");
    BOOST_TEST(after <= 1250, "closed " << after << " ms after the service packet");
}

BOOST_AUTO_TEST_CASE(api_idle_timeout_is_validated)
{
    NabtoDevice* device = nabto_device_new();
    BOOST_REQUIRE(device != NULL);
    BOOST_TEST(nabto_device_set_udp_tunnel_idle_timeout(device, 0) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_idle_timeout(device, 86401) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_idle_timeout(device, 3) == NABTO_DEVICE_EC_OK);
    nabto_device_free(device);
}

BOOST_AUTO_TEST_CASE(max_datagram_size_setting_is_validated)
{
    struct nm_udp_tunnels tunnels;
    memset(&tunnels, 0, sizeof(tunnels));
    tunnels.maxDatagramSize = NM_UDP_TUNNEL_DEFAULT_MAX_DATAGRAM_SIZE;
    BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(&tunnels, 0) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(&tunnels, 65508) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(tunnels.maxDatagramSize == (size_t)NM_UDP_TUNNEL_DEFAULT_MAX_DATAGRAM_SIZE);
    BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(&tunnels, 1) == NABTO_EC_OK);
    BOOST_TEST(tunnels.maxDatagramSize == 1u);
    BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(&tunnels, 65507) == NABTO_EC_OK);
    BOOST_TEST(tunnels.maxDatagramSize == 65507u);
}

BOOST_AUTO_TEST_CASE(flow_uses_the_max_datagram_size_set_before_it_was_created)
{
    FlowFixture f;
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(f.tunnels(), 16384) == NABTO_EC_OK); });
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    BOOST_TEST(nlohmann::json::from_cbor(r.payload)["MaxDatagramSize"].get<uint64_t>() == 16384u);
    uint64_t port = FlowFixture::datagramPort(r);

    // A later change applies to new flows only.
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(f.tunnels(), 2048) == NABTO_EC_OK); });
    size_t flowMax = 0;
    f.run([&]() {
        struct nn_llist_iterator it = nn_llist_begin(&f.tunnels()->flows);
        flowMax = ((struct nm_udp_tunnel_flow*)nn_llist_get_item(&it))->maxDatagramSize;
    });
    BOOST_TEST(flowMax == 16384u);

    // A 3000 byte service reply fits the flow's limit and the client's.
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));
    std::vector<uint8_t> reply(3000, 0x03);
    f.serviceSend(flowEndpoint, reply);
    BOOST_TEST(f.waitForPayloadToClient(reply));
}

BOOST_AUTO_TEST_CASE(api_max_datagram_size_is_validated)
{
    NabtoDevice* device = nabto_device_new();
    BOOST_REQUIRE(device != NULL);
    BOOST_TEST(nabto_device_set_udp_tunnel_max_datagram_size(device, 0) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_max_datagram_size(device, 65508) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_max_datagram_size(device, 65507) == NABTO_DEVICE_EC_OK);
    nabto_device_free(device);
}

namespace {
/**
 * The largest fragment threshold with the communication buffers of this
 * build, which the standard buffer module of the platforms uses.
 */
const size_t buildMaxThreshold = nm_udp_tunnel_max_fragment_threshold(NABTO_COMMUNICATION_BUFFER_LENGTH);

uint16_t bufferOf1024Bytes(struct np_communication_buffer* buf)
{
    (void)buf;
    return 1024;
}

struct np_communication_buffer* noBuffer(void)
{
    return NULL;
}
}

BOOST_AUTO_TEST_CASE(max_fragment_threshold_follows_the_buffer_size)
{
    // The buffer minus the datagram overhead with an 8 byte port, never more
    // than the limit, which keeps it below what a client receives and a dtls
    // record holds.
    BOOST_TEST(NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT == 1423);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(1500) == 1423u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(1501) == 1423u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(4096) == 1423u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(1499) == 1422u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(1024) == 947u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(NC_DATAGRAM_BUFFER_OVERHEAD + 13) == 1u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(NC_DATAGRAM_BUFFER_OVERHEAD + 12) == 0u);
    BOOST_TEST(nm_udp_tunnel_max_fragment_threshold(0) == 0u);
}

BOOST_AUTO_TEST_CASE(fragment_threshold_setting_is_validated)
{
    FlowFixture f;
    BOOST_TEST(f.setFragmentThreshold(0) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(f.setFragmentThreshold(buildMaxThreshold + 1) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(f.tunnels()->fragmentThreshold == (size_t)NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD);
    BOOST_TEST(f.setFragmentThreshold(1) == NABTO_EC_OK);
    BOOST_TEST(f.tunnels()->fragmentThreshold == 1u);
    BOOST_TEST(f.setFragmentThreshold(buildMaxThreshold) == NABTO_EC_OK);
    BOOST_TEST(f.tunnels()->fragmentThreshold == buildMaxThreshold);
#if NABTO_COMMUNICATION_BUFFER_LENGTH >= 1500
    // The default platform has buffers of 1500 bytes or more.
    BOOST_TEST(f.setFragmentThreshold(1423) == NABTO_EC_OK);
    BOOST_TEST(f.setFragmentThreshold(1424) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(f.tunnels()->fragmentThreshold == 1423u);
#endif
}

BOOST_AUTO_TEST_CASE(fragment_threshold_setting_is_bound_by_the_buffers_of_the_platform)
{
    // The buffer module is a platform interface, a platform may supply
    // smaller buffers than NABTO_COMMUNICATION_BUFFER_LENGTH.
    FlowFixture f;
    uint16_t (*realBufferSize)(struct np_communication_buffer*) = f.platform()->buf.size;
    f.platform()->buf.size = &bufferOf1024Bytes;
    BOOST_TEST(f.setFragmentThreshold(947) == NABTO_EC_OK);
    BOOST_TEST(f.setFragmentThreshold(948) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(f.tunnels()->fragmentThreshold == 947u);
    f.platform()->buf.size = realBufferSize;
}

BOOST_AUTO_TEST_CASE(fragment_threshold_setting_without_a_buffer_changes_nothing)
{
    FlowFixture f;
    struct np_communication_buffer* (*realAllocate)(void) = f.platform()->buf.allocate;
    f.platform()->buf.allocate = &noBuffer;
    BOOST_TEST(f.setFragmentThreshold(500) == NABTO_EC_OUT_OF_MEMORY);
    // A value no platform accepts is an invalid argument, whether or not a
    // buffer can be allocated.
    BOOST_TEST(f.setFragmentThreshold(NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT + 1) == NABTO_EC_INVALID_ARGUMENT);
    BOOST_TEST(f.tunnels()->fragmentThreshold == (size_t)NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD);
    f.platform()->buf.allocate = realAllocate;
}

BOOST_AUTO_TEST_CASE(api_fragment_threshold_after_stop_is_invalid_state)
{
    // nabto_device_stop tears the udp tunnels down, a later call must not
    // touch the platform through them.
    NabtoDevice* device = nabto_device_new();
    BOOST_REQUIRE(device != NULL);
    nabto_device_stop(device);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, 500) == NABTO_DEVICE_EC_INVALID_STATE);
    BOOST_TEST(((struct nabto_device_context*)device)->udpTunnels.fragmentThreshold == 1024u);
    nabto_device_free(device);
}

BOOST_AUTO_TEST_CASE(flow_uses_the_fragment_threshold_set_before_it_was_created)
{
    // 1200 with the default communication buffer, the largest threshold of
    // the build if that is smaller.
    const size_t raised = std::min<size_t>(1200, buildMaxThreshold);
    FlowFixture f;
    BOOST_TEST(f.setFragmentThreshold(raised) == NABTO_EC_OK);
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);

    // A later change applies to new flows only.
    BOOST_TEST(f.setFragmentThreshold(500) == NABTO_EC_OK);

    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));
    std::vector<uint8_t> whole(raised, 0x07);
    f.serviceSend(flowEndpoint, whole);
    BOOST_REQUIRE(f.waitForPayloadToClient(whole));
    BOOST_TEST(f.datagramsToClient().size() == 1u);
    std::vector<uint8_t> split(raised + 1, 0x08);
    f.serviceSend(flowEndpoint, split);
    BOOST_REQUIRE(f.waitForPayloadToClient(split));
    auto datagrams = f.datagramsToClient();
    BOOST_TEST(datagrams.size() == 3u);
    for (auto& d : datagrams) {
        BOOST_TEST(d.size() <= raised + 1);
    }
}

BOOST_AUTO_TEST_CASE(api_fragment_threshold_is_validated)
{
    NabtoDevice* device = nabto_device_new();
    BOOST_REQUIRE(device != NULL);
    BOOST_TEST(((struct nabto_device_context*)device)->udpTunnels.fragmentThreshold == 1024u);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, 0) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, buildMaxThreshold + 1) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(((struct nabto_device_context*)device)->udpTunnels.fragmentThreshold == 1024u);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, buildMaxThreshold) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, 1) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(((struct nabto_device_context*)device)->udpTunnels.fragmentThreshold == 1u);
#if NABTO_COMMUNICATION_BUFFER_LENGTH >= 1500
    // The values of the documentation with buffers of 1500 bytes or more.
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, 1424) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_set_udp_tunnel_fragment_threshold(device, 1423) == NABTO_DEVICE_EC_OK);
#endif
    nabto_device_free(device);
}

BOOST_AUTO_TEST_CASE(flow_sends_a_service_reply_of_more_than_16_fragments)
{
    FlowFixture f;
    f.run([&]() { BOOST_TEST(nm_udp_tunnels_set_max_datagram_size(f.tunnels(), 65507) == NABTO_EC_OK); });
    FlowFixture::Response r = f.startFlow();
    BOOST_REQUIRE(r.code == NABTO_COAP_CODE(2,01));
    uint64_t port = FlowFixture::datagramPort(r);
    f.fromClient(port, std::vector<uint8_t>(3, 0x01));
    std::vector<uint8_t> received;
    boost::asio::ip::udp::endpoint flowEndpoint;
    BOOST_REQUIRE(f.serviceReceive(received, flowEndpoint));

    std::vector<uint8_t> reply(20000);
    for (size_t i = 0; i < reply.size(); i++) {
        reply[i] = (uint8_t)(i * 13 + (i >> 8));
    }
    f.serviceSend(flowEndpoint, reply);
    BOOST_TEST(f.waitForPayloadToClient(reply));
}

BOOST_AUTO_TEST_SUITE_END()
