#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>
#include <test_platform_libevent.hpp>

#include <core/nc_device.h>
#include <core/nc_stun.h>
#include <core/nc_udp_dispatch.h>
#include <platform/np_completion_event.h>
#include <platform/np_platform.h>

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include <util/test_owner.hpp>

namespace {
// Owner of the completion events and modules created by the tests.
nabto::test::TestOwner testOwner;
}

namespace {

// DNS mock which captures the resolve requests such that the test controls
// when and how they are resolved.
struct MockDns {
    struct np_ip_address* v4Ips = NULL;
    size_t* v4IpsResolved = NULL;
    struct np_completion_event* v4CompletionEvent = NULL;
    struct np_completion_event* v6CompletionEvent = NULL;
};

void mock_async_resolve_v4(struct np_dns* obj, const char* host, struct np_ip_address* ips, size_t ipsSize, size_t* ipsResolved, struct np_completion_event* completionEvent)
{
    (void)host; (void)ipsSize;
    MockDns* mock = (MockDns*)obj->data;
    mock->v4Ips = ips;
    mock->v4IpsResolved = ipsResolved;
    mock->v4CompletionEvent = completionEvent;
}

void mock_async_resolve_v6(struct np_dns* obj, const char* host, struct np_ip_address* ips, size_t ipsSize, size_t* ipsResolved, struct np_completion_event* completionEvent)
{
    (void)host; (void)ips; (void)ipsSize; (void)ipsResolved;
    MockDns* mock = (MockDns*)obj->data;
    mock->v6CompletionEvent = completionEvent;
}

struct np_dns_functions mockDnsModule = {
    &mock_async_resolve_v4,
    &mock_async_resolve_v6
};

// UDP mock which records sends and leaves them outstanding until the test
// resolves them.
struct MockUdp {
    std::mutex mutex;
    std::condition_variable cond;
    std::vector<struct np_completion_event*> sends;

    void waitForSends(size_t count)
    {
        std::unique_lock<std::mutex> lock(mutex);
        BOOST_REQUIRE(cond.wait_for(lock, std::chrono::seconds(5), [&] { return sends.size() >= count; }));
    }
    size_t sendCount()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return sends.size();
    }
};

MockUdp* mockUdp = NULL;

void mock_async_send_to(struct np_udp_socket* sock, struct np_udp_endpoint* ep, uint8_t* buffer, uint16_t bufferSize, struct np_completion_event* completionEvent)
{
    (void)sock; (void)ep; (void)buffer; (void)bufferSize;
    std::lock_guard<std::mutex> lock(mockUdp->mutex);
    mockUdp->sends.push_back(completionEvent);
    mockUdp->cond.notify_all();
}

struct np_udp_functions mockUdpModule;

np_error_code mock_random(struct np_platform* pl, void* buffer, size_t bufferSize)
{
    (void)pl;
    memset(buffer, 0x42, bufferSize);
    return NABTO_EC_OK;
}

void analyzeCallback(const np_error_code ec, const struct nabto_stun_result* res, void* data)
{
    (void)ec; (void)res; (void)data;
}

// The resolved STUN server endpoints used by the tests.
const uint8_t stunIp1[4] = { 192, 0, 2, 1 };
const uint8_t stunIp2[4] = { 192, 0, 2, 2 };
const uint16_t stunPort = 3478;

struct np_udp_endpoint makeV4Ep(const uint8_t ip[4], uint16_t port)
{
    struct np_udp_endpoint ep;
    memset(&ep, 0, sizeof(ep));
    ep.ip.type = NABTO_IPV4;
    memcpy(ep.ip.ip.v4, ip, 4);
    ep.port = port;
    return ep;
}

// A Binding Success response with an XOR-MAPPED-ADDRESS attribute. The
// transaction id of the requests is 0x42 repeated, see mock_random.
std::vector<uint8_t> makeBindingSuccess(uint8_t txIdByte, const uint8_t mappedIp[4], uint16_t mappedPort)
{
    const uint8_t cookie[4] = { 0x21, 0x12, 0xA4, 0x42 };
    std::vector<uint8_t> p = { 0x01, 0x01, 0x00, 12 };
    p.insert(p.end(), cookie, cookie + 4);
    for (int i = 0; i < 12; i++) {
        p.push_back(txIdByte);
    }
    // XOR-MAPPED-ADDRESS, length 8, family IPv4
    p.insert(p.end(), { 0x00, 0x20, 0x00, 0x08, 0x00, 0x01 });
    uint16_t xport = (uint16_t)(mappedPort ^ 0x2112);
    p.push_back((uint8_t)(xport >> 8));
    p.push_back((uint8_t)(xport & 0xff));
    for (int i = 0; i < 4; i++) {
        p.push_back((uint8_t)(mappedIp[i] ^ cookie[i]));
    }
    return p;
}

struct AnalyzeResult {
    bool called = false;
    np_error_code ec = NABTO_EC_OK;
    struct nn_endpoint extEp;
};

void recordingCallback(const np_error_code ec, const struct nabto_stun_result* res, void* data)
{
    AnalyzeResult* r = (AnalyzeResult*)data;
    r->called = true;
    r->ec = ec;
    if (ec == NABTO_EC_OK && res != NULL) {
        r->extEp = res->extEp;
    }
}

// Runs a simple STUN analysis against the two endpoints stunIp1:stunPort and
// stunIp2:stunPort, with both initial requests sent, so the test can deliver
// responses with handlePacket.
class SimpleAnalysis {
 public:
    SimpleAnalysis()
    {
        tp_ = std::make_unique<nabto::test::TestPlatformLibevent>();
        pl_ = tp_->getPlatform();
        pl_->dns.mptr = &mockDnsModule;
        pl_->dns.data = &dns_;
        mockUdp = &udp_;
        memset(&mockUdpModule, 0, sizeof(mockUdpModule));
        mockUdpModule.async_send_to = &mock_async_send_to;
        pl_->udp.mptr = &mockUdpModule;
        pl_->random.random = &mock_random;

        memset(&udpDispatch_, 0, sizeof(udpDispatch_));
        udpDispatch_.pl = pl_;

        device_ = std::make_unique<struct nc_device_context>();
        BOOST_REQUIRE(nc_stun_init(&stun_, device_.get(), pl_, &testOwner.ref) == NABTO_EC_OK);
        nc_stun_set_sockets(&stun_, &udpDispatch_, &udpDispatch_);
        nc_stun_set_host(&stun_, "stun.example.com", stunPort);

        lock();
        BOOST_TEST(nc_stun_async_analyze_simple(&stun_, &callback_, &recordingCallback, &result_) == NABTO_EC_OK);
        memset(&dns_.v4Ips[0], 0, sizeof(dns_.v4Ips[0]) * 2);
        dns_.v4Ips[0].type = NABTO_IPV4;
        memcpy(dns_.v4Ips[0].ip.v4, stunIp1, 4);
        dns_.v4Ips[1].type = NABTO_IPV4;
        memcpy(dns_.v4Ips[1].ip.v4, stunIp2, 4);
        *dns_.v4IpsResolved = 2;
        np_completion_event_resolve(dns_.v4CompletionEvent, NABTO_EC_OK);
        np_completion_event_resolve(dns_.v6CompletionEvent, NABTO_EC_UNKNOWN);
        unlock();

        // Complete both initial sends, so the analysis waits for a response.
        udp_.waitForSends(1);
        lock();
        np_completion_event_resolve(udp_.sends[0], NABTO_EC_OK);
        unlock();
        udp_.waitForSends(2);
        lock();
        np_completion_event_resolve(udp_.sends[1], NABTO_EC_OK);
        unlock();
        waitForSendIdle();
    }

    ~SimpleAnalysis()
    {
        lock();
        nc_stun_stop(&stun_);
        unlock();
        waitForSendIdle();
        lock();
        nc_stun_deinit(&stun_);
        unlock();
        mockUdp = NULL;
    }

    void handlePacket(struct np_udp_endpoint ep, std::vector<uint8_t> packet)
    {
        lock();
        nc_stun_handle_packet(&stun_, &ep, packet.data(), (uint16_t)packet.size());
        unlock();
    }

    AnalyzeResult result_;

 private:
    void lock() { nabto_device_threads_mutex_lock(tp_->getMutex()); }
    void unlock() { nabto_device_threads_mutex_unlock(tp_->getMutex()); }
    void waitForSendIdle()
    {
        for (;;) {
            lock();
            bool armed = np_completion_event_is_armed(&stun_.sendCompletionEvent);
            unlock();
            if (!armed) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    std::unique_ptr<nabto::test::TestPlatformLibevent> tp_;
    struct np_platform* pl_;
    MockDns dns_;
    MockUdp udp_;
    struct nc_udp_dispatch_context udpDispatch_;
    std::unique_ptr<struct nc_device_context> device_;
    struct nc_stun_context stun_;
    struct nc_stun_callback callback_;
};

}

BOOST_AUTO_TEST_SUITE(stun)

// A packet which arrives while a STUN request is being sent must not start
// another send. The send buffer and its completion event are still in use,
// and with lifetime checks enabled arming the event a second time aborts.
// Any UDP packet starting with 0x00 or 0x01 reaches the STUN client, so this
// can be triggered by anyone while an analysis is running.
BOOST_AUTO_TEST_CASE(packet_while_sending)
{
    auto tp = std::make_unique<nabto::test::TestPlatformLibevent>();
    struct np_platform* pl = tp->getPlatform();

    MockDns dns;
    pl->dns.mptr = &mockDnsModule;
    pl->dns.data = &dns;

    MockUdp udp;
    mockUdp = &udp;
    memset(&mockUdpModule, 0, sizeof(mockUdpModule));
    mockUdpModule.async_send_to = &mock_async_send_to;
    pl->udp.mptr = &mockUdpModule;
    pl->random.random = &mock_random;

    struct nc_udp_dispatch_context udpDispatch;
    memset(&udpDispatch, 0, sizeof(udpDispatch));
    udpDispatch.pl = pl;

    auto device = std::make_unique<struct nc_device_context>();
    struct nc_stun_context stun;
    BOOST_REQUIRE(nc_stun_init(&stun, device.get(), pl, &testOwner.ref) == NABTO_EC_OK);
    nc_stun_set_sockets(&stun, &udpDispatch, &udpDispatch);
    nc_stun_set_host(&stun, "stun.example.com", 3478);

    struct nc_stun_callback callback;
    nabto_device_threads_mutex_lock(tp->getMutex());
    BOOST_TEST(nc_stun_async_analyze_simple(&stun, &callback, &analyzeCallback, NULL) == NABTO_EC_OK);

    // Two STUN endpoints, so the initial test is sent twice, the second send
    // started when the first completes.
    for (uint8_t i = 0; i < 2; i++) {
        dns.v4Ips[i].type = NABTO_IPV4;
        uint8_t ip[4] = { 192, 0, 2, (uint8_t)(1 + i) };
        memcpy(dns.v4Ips[i].ip.v4, ip, 4);
    }
    *dns.v4IpsResolved = 2;
    np_completion_event_resolve(dns.v4CompletionEvent, NABTO_EC_OK);
    np_completion_event_resolve(dns.v6CompletionEvent, NABTO_EC_UNKNOWN);
    nabto_device_threads_mutex_unlock(tp->getMutex());

    udp.waitForSends(1);

    // A packet with an unknown transaction id while the first send is
    // outstanding.
    // It comes from a queried STUN server endpoint, so it reaches the STUN
    // client.
    uint8_t packet[20];
    memset(packet, 0, sizeof(packet));
    struct np_udp_endpoint ep = makeV4Ep(stunIp1, stunPort);
    nabto_device_threads_mutex_lock(tp->getMutex());
    nc_stun_handle_packet(&stun, &ep, packet, sizeof(packet));
    nabto_device_threads_mutex_unlock(tp->getMutex());
    BOOST_TEST(udp.sendCount() == (size_t)1);

    // The second send is started when the first completes.
    nabto_device_threads_mutex_lock(tp->getMutex());
    np_completion_event_resolve(udp.sends[0], NABTO_EC_OK);
    nabto_device_threads_mutex_unlock(tp->getMutex());
    udp.waitForSends(2);
    BOOST_TEST(udp.sendCount() == (size_t)2);

    // Clean up. The outstanding send has to complete before deinit.
    nabto_device_threads_mutex_lock(tp->getMutex());
    nc_stun_stop(&stun);
    np_completion_event_resolve(udp.sends[1], NABTO_EC_OK);
    nabto_device_threads_mutex_unlock(tp->getMutex());
    for (;;) {
        nabto_device_threads_mutex_lock(tp->getMutex());
        bool armed = np_completion_event_is_armed(&stun.sendCompletionEvent);
        nabto_device_threads_mutex_unlock(tp->getMutex());
        if (!armed) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    nabto_device_threads_mutex_lock(tp->getMutex());
    nc_stun_deinit(&stun);
    nabto_device_threads_mutex_unlock(tp->getMutex());
    mockUdp = NULL;
}

// sc-4797: a Binding Success with the right transaction id, but from an
// endpoint the device never queried, must not set the external endpoint. That
// endpoint is published to clients for rendezvous.
BOOST_AUTO_TEST_CASE(response_from_unqueried_endpoint_is_ignored)
{
    SimpleAnalysis a;
    const uint8_t attackerIp[4] = { 198, 51, 100, 7 };
    const uint8_t forgedIp[4] = { 203, 0, 113, 66 };
    a.handlePacket(makeV4Ep(attackerIp, stunPort), makeBindingSuccess(0x42, forgedIp, 4444));
    BOOST_TEST(!a.result_.called);

    // The right address with the wrong port is not the server either.
    a.handlePacket(makeV4Ep(stunIp1, stunPort + 1), makeBindingSuccess(0x42, forgedIp, 4444));
    BOOST_TEST(!a.result_.called);

    // The real response is still accepted, from either queried endpoint.
    const uint8_t realIp[4] = { 203, 0, 113, 10 };
    a.handlePacket(makeV4Ep(stunIp2, stunPort), makeBindingSuccess(0x42, realIp, 5555));
    BOOST_REQUIRE(a.result_.called);
    BOOST_TEST(a.result_.ec == NABTO_EC_OK);
    BOOST_TEST(memcmp(a.result_.extEp.ip.ip.v4, realIp, 4) == 0);
    BOOST_TEST(a.result_.extEp.port == 5555);
}

// sc-4797: a Binding Success from the queried server with a wrong transaction
// id must be ignored.
BOOST_AUTO_TEST_CASE(response_with_wrong_transaction_id_is_ignored)
{
    SimpleAnalysis a;
    const uint8_t forgedIp[4] = { 203, 0, 113, 66 };
    a.handlePacket(makeV4Ep(stunIp1, stunPort), makeBindingSuccess(0x43, forgedIp, 4444));
    BOOST_TEST(!a.result_.called);
}

// A dual stack socket reports an ipv4 sender as an ipv4 mapped ipv6 address.
// That is still the queried server.
BOOST_AUTO_TEST_CASE(response_from_v4_mapped_server_address_is_accepted)
{
    SimpleAnalysis a;
    struct np_udp_endpoint v4 = makeV4Ep(stunIp1, stunPort);
    struct np_udp_endpoint mapped;
    memset(&mapped, 0, sizeof(mapped));
    np_ip_convert_v4_to_v4_mapped(&v4.ip, &mapped.ip);
    mapped.port = stunPort;

    const uint8_t realIp[4] = { 203, 0, 113, 10 };
    a.handlePacket(mapped, makeBindingSuccess(0x42, realIp, 5555));
    BOOST_REQUIRE(a.result_.called);
    BOOST_TEST(a.result_.ec == NABTO_EC_OK);
    BOOST_TEST(a.result_.extEp.port == 5555);
}

BOOST_AUTO_TEST_SUITE_END()
