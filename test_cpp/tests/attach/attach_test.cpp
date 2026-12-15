#include <boost/test/unit_test.hpp>

#include <platform/np_event_queue_wrapper.h>

#include <core/nc_attacher.h>
#include <core/nc_device.h>
#include <core/nc_stun.h>

#include <platform/np_ref.h>
#include <platform/np_timestamp_wrapper.h>

#include <util/io_service.hpp>
#include <fixtures/dtls_server/test_certificates.hpp>

#include "attach_server.hpp"
#include <test_platform.hpp>

#include <chrono>
#include <future>
#include <thread>

#include "certificates.hpp"
#include <util/test_owner.hpp>

namespace {
// Owner of the completion events and modules created by the tests.
nabto::test::TestOwner testOwner;
}


namespace nabto {
namespace test {

/**
 * Makes create_attach_connection of the platform fail the first time it is
 * called, as it does when the device is out of memory. Later calls go to the
 * DTLS module. The function of the DTLS module is restored when the object is
 * destroyed.
 */
class FailFirstAttachConnection {
 public:
    FailFirstAttachConnection(struct np_platform* pl)
        : pl_(pl), original_(pl->dtlsC.create_attach_connection)
    {
        instance() = this;
        pl_->dtlsC.create_attach_connection = &FailFirstAttachConnection::create;
    }

    ~FailFirstAttachConnection()
    {
        pl_->dtlsC.create_attach_connection = original_;
        instance() = nullptr;
    }

    // Called from the failing call, that is on the event queue and before
    // the attacher has seen the error.
    std::function<void ()> onFailure_;

    std::atomic<uint64_t> calls_ = { 0 };

    // The time of the platform, in milliseconds, of the failed call and of
    // the call after it.
    uint32_t failureTime_ = 0;
    uint32_t retryTime_ = 0;

 private:
    static np_error_code create(struct np_platform* pl, struct np_dtls_cli_connection** conn,
                                const char* sni, bool disableCertValidation,
                                np_dtls_sender packetSender, np_dtls_data_handler dataHandler,
                                np_dtls_event_handler eventHandler, void* data)
    {
        FailFirstAttachConnection* self = instance();
        uint64_t call = self->calls_++;
        if (call == 0) {
            self->failureTime_ = np_timestamp_now_ms(&pl->timestamp);
            if (self->onFailure_) {
                self->onFailure_();
            }
            return NABTO_EC_OUT_OF_MEMORY;
        }
        if (call == 1) {
            self->retryTime_ = np_timestamp_now_ms(&pl->timestamp);
        }
        return self->original_(pl, conn, sni, disableCertValidation, packetSender, dataHandler, eventHandler, data);
    }

    static FailFirstAttachConnection*& instance()
    {
        static FailFirstAttachConnection* instance = nullptr;
        return instance;
    }

    struct np_platform* pl_;
    decltype(pl_->dtlsC.create_attach_connection) original_;
};

/**
 * Counts the events which are posted to the event queue of the platform,
 * timed events included, until stop() is called. The functions of the event
 * queue are restored when the object is destroyed.
 */
class EventQueuePostCounter {
 public:
    EventQueuePostCounter(struct np_platform* pl)
        : pl_(pl), original_(pl->eq.mptr), counting_(*pl->eq.mptr)
    {
        counting_.post = &EventQueuePostCounter::post;
        counting_.post_maybe_double = &EventQueuePostCounter::postMaybeDouble;
        counting_.post_timed = &EventQueuePostCounter::postTimed;
        instance() = this;
        pl_->eq.mptr = &counting_;
    }

    ~EventQueuePostCounter()
    {
        pl_->eq.mptr = original_;
        instance() = nullptr;
    }

    uint64_t posts() const { return posts_; }

    /**
     * Later posts are not counted.
     */
    void stop() { stopped_ = true; }

 private:
    void count()
    {
        if (!stopped_) {
            posts_++;
        }
    }

    static void post(struct np_event* event)
    {
        instance()->count();
        instance()->original_->post(event);
    }

    static bool postMaybeDouble(struct np_event* event)
    {
        instance()->count();
        return instance()->original_->post_maybe_double(event);
    }

    static void postTimed(struct np_event* event, uint32_t milliseconds)
    {
        instance()->count();
        instance()->original_->post_timed(event, milliseconds);
    }

    static EventQueuePostCounter*& instance()
    {
        static EventQueuePostCounter* instance = nullptr;
        return instance;
    }

    struct np_platform* pl_;
    const struct np_event_queue_functions* original_;
    struct np_event_queue_functions counting_;
    std::atomic<uint64_t> posts_ = { 0 };
    std::atomic<bool> stopped_ = { false };
};

class AttachTest {
 public:
    AttachTest(nabto::test::TestPlatform& tp, const std::string& hostname, uint16_t port, const std::string& rcs)
        : tp_(tp), hostname_(hostname), serverPort_(port), rootCerts_(rcs)
    {
        struct np_platform* pl = tp_.getPlatform();
        np_completion_event_init(&pl->eq, &boundCompletionEvent, &AttachTest::udpDispatchCb, this, &testOwner.ref);
        BOOST_REQUIRE(np_event_queue_create_event(&pl->eq, &AttachTest::laterCb, this, &laterEvent_) == NABTO_EC_OK);
        memset(&device_, 0, sizeof(device_));
    }

    ~AttachTest()
    {
        nc_coap_client_stop(&coapClient_);
        tp_.stop();
        np_event_queue_destroy_event(&tp_.getPlatform()->eq, laterEvent_);
        nc_attacher_deinit(&attach_);
        nc_coap_client_deinit(&coapClient_);
        nc_stun_deinit(&device_.stun);
        nc_udp_dispatch_deinit(&udpDispatch_);
        np_completion_event_deinit(&boundCompletionEvent);
    }

    void addSct(std::string sct) {
        sct_ = sct;
    }

    static void udpEvent(enum nc_device_event event, void* data)
    {
        (void)event;
        (void)data;
        // we do not test udp socket failures here, just ignore event
    }

    void start(std::function<void (AttachTest& at)> event, std::function<void (AttachTest& at)> state) {
        event_ = event;
        state_ = state;
        BOOST_TEST(nc_udp_dispatch_init(&udpDispatch_, tp_.getPlatform(), &AttachTest::udpEvent, this, &testOwner.ref) == NABTO_EC_OK);
        nc_udp_dispatch_async_bind(&udpDispatch_, tp_.getPlatform(), 0,
                                   &boundCompletionEvent);
    }

    void startAttach() {
        nc_stun_init(&device_.stun, &device_, tp_.getPlatform(), &testOwner.ref);
        nc_coap_client_init(tp_.getPlatform(), &coapClient_, &testOwner.ref);
        nc_attacher_init(&attach_, tp_.getPlatform(), &device_, &coapClient_, &AttachTest::listener, this, &testOwner.ref);
        nc_attacher_set_state_listener(&attach_, &AttachTest::stateListener, this);
        nc_attacher_set_keys(&attach_,
                             reinterpret_cast<const unsigned char*>(nabto::test::devicePublicKey.c_str()), nabto::test::devicePublicKey.size(),
                             reinterpret_cast<const unsigned char*>(nabto::test::devicePrivateKey.c_str()), nabto::test::devicePrivateKey.size());
        nc_attacher_set_root_certs(&attach_, rootCerts_.c_str());
        if (!replacementRootCerts_.empty()) {
            replacementRootCertsEc_ = nc_attacher_set_root_certs(&attach_, replacementRootCerts_.c_str());
        }
        nc_attacher_set_app_info(&attach_, appName_, appVersion_);
        nc_attacher_set_device_info(&attach_, productId_.c_str(), deviceId_.c_str());
        // set timeout to approximately one seconds for the dtls handshake
        nc_attacher_set_handshake_timeout(&attach_, 50, 500);
        attach_.retryWaitTime = retryWaitTime_;
        attach_.accessDeniedWaitTime = 1000;

        if (!sct_.empty()) {
            nc_attacher_add_server_connect_token(&attach_, sct_.c_str());
        }

        BOOST_TEST(nc_attacher_start(&attach_, hostname_.c_str(), serverPort_, &udpDispatch_) == NABTO_EC_OK);
        state_(*this);
    }

    void setDtlsPort(uint16_t port)
    {
        attach_.defaultPort = port;
    }

    void niceClose(std::function<void (AttachTest& at)> cb)
    {
        closed_ = cb;
        nc_attacher_async_close(&attach_, &AttachTest::closeCb, this);
    }

    static void closeCb(void* data)
    {
        AttachTest* at = (AttachTest*)data;
        if (!at->ended_)  {
            at->closed_(*at);
        }
    }

    static void stateListener(enum nc_attacher_attach_state state, void* data)
    {
        (void)state;
        AttachTest* at = (AttachTest*)data;
        if (!at->ended_) {
            at->state_(*at);
        }
    }

    static void listener(enum nc_device_event event, void* data)
    {
        AttachTest* at = (AttachTest*)data;
        at->lastDevEvent_ = event;
        if (event == NC_DEVICE_EVENT_ATTACHED) {
            at->attachCount_++;
        } else if (event == NC_DEVICE_EVENT_DETACHED) {
            at->detachCount_++;
        }
        if (!at->ended_) {
            at->event_(*at);
        }
    }

    static void udpDispatchCb(const np_error_code ec, void* data) {
        BOOST_TEST(ec == NABTO_EC_OK);
        AttachTest* at = (AttachTest*)data;
        nc_udp_dispatch_start_recv(&at->udpDispatch_);
        at->startAttach();
    }

    /**
     * Run cb on the event queue, after the events which are on it now. Call
     * this from the event queue. One cb can be waiting at a time.
     */
    void runOnQueue(std::function<void (AttachTest& at)> cb)
    {
        later_ = cb;
        np_event_queue_post(&tp_.getPlatform()->eq, laterEvent_);
    }

    /**
     * As runOnQueue, but cb is run after the given number of milliseconds.
     */
    void runAfter(uint32_t milliseconds, std::function<void (AttachTest& at)> cb)
    {
        later_ = cb;
        np_event_queue_post_timed_event(&tp_.getPlatform()->eq, laterEvent_, milliseconds);
    }

    static void laterCb(void* data)
    {
        AttachTest* at = (AttachTest*)data;
        std::function<void (AttachTest& at)> cb = at->later_;
        if (!at->ended_) {
            cb(*at);
        }
    }

    void end() {
        ended_ = true;
        nc_attacher_stop(&attach_);
        nc_udp_dispatch_abort(&udpDispatch_);
        testEnded_.set_value();
    }

    void waitForTestEnd() {
        std::future<void> fut = testEnded_.get_future();
        fut.get();
    }

    static void turnCb(const np_error_code ec, void* userData)
    {
        BOOST_TEST(ec == NABTO_EC_OK);
        AttachTest* at = (AttachTest*)userData;
        at->turnCb_(*at, ec, &at->turn_);
        nc_attacher_ice_servers_ctx_deinit(&at->turn_);
    }

    void getTurnServers(std::string identifier, std::function<void(nabto::test::AttachTest& at, const np_error_code ec, struct nc_attacher_request_ice_servers_context* ctx)> cb)
    {
        nc_attacher_ice_servers_ctx_init(&turn_, &attach_);
        turnCb_ = cb;
        nc_attacher_request_ice_servers(&turn_, identifier.c_str(), &AttachTest::turnCb, this);

    }

    nabto::test::TestPlatform& tp_;
    struct nc_attach_context attach_;
    struct nc_device_context device_;
    struct nc_coap_client_context coapClient_;
    struct nc_udp_dispatch_context udpDispatch_;
    struct nc_attacher_request_ice_servers_context turn_;

    struct np_completion_event boundCompletionEvent;

    std::string hostname_;
    uint16_t serverPort_;
    std::string rootCerts_;
    std::string replacementRootCerts_;
    np_error_code replacementRootCertsEc_ = NABTO_EC_OK;
    const char* appName_ = "foo";
    const char* appVersion_ = "bar";
    std::string productId_ = "test";
    std::string deviceId_ = "devTest";
    std::string sct_ = "";
    uint32_t retryWaitTime_ = 100;
    const unsigned char* devPupKey_ = reinterpret_cast<const unsigned char*>(nabto::test::devicePublicKey.c_str());
    size_t devPubKeySize_ = nabto::test::devicePublicKey.size();
    const unsigned char* devPrivKey_ = reinterpret_cast<const unsigned char*>(nabto::test::devicePrivateKey.c_str());
    size_t devPrivKeySize_ = nabto::test::devicePrivateKey.size();

    std::function<void (AttachTest& at)> event_;
    std::function<void (AttachTest& at)> state_;
    std::function<void (AttachTest& at)> closed_;
    std::function<void (AttachTest& at)> later_;
    std::function<void(nabto::test::AttachTest& at, const np_error_code ec, struct nc_attacher_request_ice_servers_context* ctx)> turnCb_;

    bool ended_ = false;
    struct np_event* endEvent_;
    struct np_event* laterEvent_;
    enum nc_device_event lastDevEvent_ = NC_DEVICE_EVENT_DETACHED;

    std::atomic<uint64_t> attachCount_ = { 0 };
    std::atomic<uint64_t> detachCount_ = { 0 };
    std::promise<void> testEnded_;

};

} }

BOOST_AUTO_TEST_SUITE(attach)

BOOST_AUTO_TEST_CASE(attach_close, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      at.end();
                                  });
                 }
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}


BOOST_AUTO_TEST_CASE(attach_sct, *boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.addSct("foobar");
    at.start([](nabto::test::AttachTest& at) {
        if (at.attachCount_ == (uint64_t)1) {
            at.niceClose([](nabto::test::AttachTest& at) {
                at.end();
                });
        }
        }, [](nabto::test::AttachTest& at) {(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(attach_close_start, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      BOOST_TEST(nc_attacher_start(&at.attach_, at.hostname_.c_str(), at.serverPort_, &at.udpDispatch_) == NABTO_EC_INVALID_STATE);
                                      at.end();
                                  });
                 }
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(attach_close_restart, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      BOOST_TEST(nc_attacher_restart(&at.attach_) == NABTO_EC_OK);
                                  });
                 } else {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      at.end();
                                  });
                 }
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)2);
}

BOOST_AUTO_TEST_CASE(restart_from_dns_state, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());

    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      at.end();
                                  });
                 }

             },
        [=](nabto::test::AttachTest& at){
            if (at.attach_.state == NC_ATTACHER_STATE_DNS) {
                nc_attacher_stop(&at.attach_);
                BOOST_TEST(nc_attacher_restart(&at.attach_) == NABTO_EC_OK);
            }
        });
    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(restart_from_dtls_req, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    bool first = true;
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      at.end();
                                  });
                 }

             },
        [=, &first](nabto::test::AttachTest& at){
            if (first && at.attach_.state == NC_ATTACHER_STATE_DTLS_ATTACH_REQUEST) {
                first = false;
                nc_attacher_stop(&at.attach_);
                BOOST_TEST(nc_attacher_restart(&at.attach_) == NABTO_EC_OK);
            }
        });
    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(wrong_root_cert, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    // nabtoRootCA1 cannot validate the test certificate the test attach server is using.
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), nabto::test::nabtoRootCA1);
    at.start([](nabto::test::AttachTest& at){(void)at;},
             [](nabto::test::AttachTest& at){
                     if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT) {
                         at.end();
                     }
                 });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(root_certs_are_replaced, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    // The root certs which validate the test attach server are replaced by
    // a root which cannot validate it.
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.replacementRootCerts_ = nabto::test::unrelatedRootCa;
    at.start([](nabto::test::AttachTest& at){(void)at;},
             [](nabto::test::AttachTest& at){
                     if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT ||
                         at.attach_.state == NC_ATTACHER_STATE_ATTACHED) {
                         at.end();
                     }
                 });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(at.replacementRootCertsEc_ == NABTO_EC_OK);
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(partially_invalid_root_certs_are_not_trusted, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    // The replacement starts with the root which validates the test attach
    // server but also contains an invalid cert. mbedtls rejects the certs,
    // and then none of them may be trusted. wolfSSL skips the invalid cert
    // and loads the rest.
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.replacementRootCerts_ = attachServer->getRootCerts() +
        "\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    at.start([](nabto::test::AttachTest& at){(void)at;},
             [](nabto::test::AttachTest& at){
                     if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT ||
                         at.attach_.state == NC_ATTACHER_STATE_ATTACHED) {
                         at.end();
                     }
                 });

    at.waitForTestEnd();
    attachServer->stop();
    uint64_t expectedAttaches = (at.replacementRootCertsEc_ == NABTO_EC_OK) ? 1 : 0;
    BOOST_TEST(attachServer->attachCount_ == expectedAttaches);
}

BOOST_AUTO_TEST_CASE(wrong_hostname, * boost::unit_test::timeout(300))
{
    // test that we cannot attach if the hostname does not match the certificate
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, "localhost.nabto.net", attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){(void)at;},[](nabto::test::AttachTest& at){
                     if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT) {
                         at.end();
                     }
                 });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(wrong_alp, * boost::unit_test::timeout(300))
{
    // test that we cannot attach if the hostname does not match the certificate
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create_alpn(ioService->getIoService(), {"foobar"});

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){(void)at;},[](nabto::test::AttachTest& at){
                     if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT) {
                         at.end();
                     }
                 });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(attach_close_before_attach, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){(void)at; },[](nabto::test::AttachTest& at){
                 if (at.attach_.state == NC_ATTACHER_STATE_DTLS_ATTACH_REQUEST) {
                     at.niceClose([](nabto::test::AttachTest& at) {
                                      at.end();
                                  });
                 }
             });

    at.waitForTestEnd();
    attachServer->stop();
}

BOOST_AUTO_TEST_CASE(attach, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.end();
                 }
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

/**
 * sc-4802: a DTLS looking packet from an endpoint the device did not send to
 * must not become the endpoint the attach handshake continues with.
 */
BOOST_AUTO_TEST_CASE(attach_ignores_packet_from_unknown_endpoint, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    bool injected = false;
    struct np_udp_endpoint activeEp;
    memset(&activeEp, 0, sizeof(activeEp));
    at.start([&activeEp](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     activeEp = at.attach_.activeEp;
                     at.end();
                 }
             },[&injected](nabto::test::AttachTest& at){
                 if (!injected && at.attach_.state == NC_ATTACHER_STATE_DTLS_ATTACH_REQUEST) {
                     injected = true;
                     struct np_udp_endpoint ep;
                     memset(&ep, 0, sizeof(ep));
                     np_ip_address_assign_v4(&ep.ip, 0xC0000201); // 192.0.2.1
                     ep.port = 4242;
                     // content type handshake, followed by junk
                     uint8_t packet[] = { 22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
                     nc_attacher_handle_dtls_packet(&at.attach_, &ep, packet, sizeof(packet));
                     BOOST_TEST(!at.attach_.hasActiveEp);
                 }
             });

    at.waitForTestEnd();
    uint16_t serverPort = attachServer->getPort();
    attachServer->stop();
    BOOST_TEST(injected);
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
    BOOST_TEST(activeEp.port == serverPort);
}

/**
 * This test sets the server timeout greater than the client timeout, and sets
 * the server to drop the 3rd packet it receives. This is here as wolfssl seems
 * to have an issue here.
 */
BOOST_AUTO_TEST_CASE(attach_packet_loss, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService(), 2000, 16000);
    attachServer->dropNthPacket(3);

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.end();
                 }
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(detach, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    // means device detaches after ~200ms
    attachServer->setKeepAliveSettings(100, 50, 2);

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([&attachServer](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1 && at.detachCount_ == 0) {
                attachServer->stop();
            }
            if (at.attachCount_ == 1 &&
                at.detachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(redirect, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());
    auto redirectServer = nabto::test::RedirectServer::create(ioService->getIoService());
    redirectServer->setRedirect("localhost-multi.nabto.net", attachServer->getPort(), attachServer->getFingerprint());
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, redirectServer->getHostname(), redirectServer->getPort(), redirectServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == 1) {
                     at.end();
                 }
        },[](nabto::test::AttachTest& at){(void)at; });
    at.waitForTestEnd();
    attachServer->stop();
    redirectServer->stop();

    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
    BOOST_TEST(redirectServer->redirectCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(reattach, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    // means device detaches after ~200ms
    attachServer->setKeepAliveSettings(100, 50, 2);

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([&ioService, &attachServer](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1 && at.detachCount_ == 0) {
                attachServer->stop();
                attachServer = nabto::test::AttachServer::create(ioService->getIoService());
                at.setDtlsPort(attachServer->getPort());
            }
            if (at.attachCount_ == 2 &&
                at.detachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });
    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(at.attachCount_ == (uint64_t)2);
}

BOOST_AUTO_TEST_CASE(reattach_after_close_from_server, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([&attachServer](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1 && at.detachCount_ == 0) {
                attachServer->niceClose();
            }
            if (at.attachCount_ == 1 &&
                at.detachCount_ == 1)
            {

            }
            if (at.attachCount_ == 2 &&
                at.detachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });
    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(at.attachCount_ == (uint64_t)2);
}

BOOST_AUTO_TEST_CASE(retry_after_server_unavailable, * boost::unit_test::timeout(300))
{
    // the device waits for dtls to timeout and retry again.
    auto ioService = nabto::IoService::create("test");
    std::shared_ptr<nabto::test::AttachServer> attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), 4242, attachServer->getRootCerts());

    std::thread t([&attachServer, &at](){
            std::this_thread::sleep_for(std::chrono::seconds(1));
            at.setDtlsPort(attachServer->getPort());
        });
    at.start([](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });

    t.join();
    at.waitForTestEnd();
    attachServer->stop();

    BOOST_TEST(at.attachCount_ == (uint64_t)1);
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

/**
 * sc-5380: when the DTLS connection of the attach cannot be created, the
 * device waits the retry time and attaches again.
 */
BOOST_AUTO_TEST_CASE(retry_after_dtls_create_failure, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::FailFirstAttachConnection failing(tp->getPlatform());
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());

    uint64_t retryWaits = 0;
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.end();
                 }
             },[&retryWaits](nabto::test::AttachTest& at){
                 if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT) {
                     retryWaits++;
                 }
             });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(retryWaits == (uint64_t)1);
    BOOST_TEST(failing.calls_ == (uint64_t)2);
    BOOST_TEST((failing.retryTime_ - failing.failureTime_) >= at.retryWaitTime_);
    BOOST_TEST(at.attachCount_ == (uint64_t)1);
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

/**
 * sc-5380: the event queue has nothing to do while the device waits to retry
 * after the DTLS connection of the attach could not be created.
 */
BOOST_AUTO_TEST_CASE(event_queue_idle_after_dtls_create_failure, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::EventQueuePostCounter counter(tp->getPlatform());
    nabto::test::FailFirstAttachConnection failing(tp->getPlatform());
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    // The posts are counted in the first 100 ms of the retry wait.
    at.retryWaitTime_ = 1000;

    std::promise<uint64_t> postsAtFailure;
    failing.onFailure_ = [&postsAtFailure, &counter]() {
        postsAtFailure.set_value(counter.posts());
    };
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.end();
                 }
             },[&failing, &counter](nabto::test::AttachTest& at){
                 if (failing.calls_ == (uint64_t)1 && at.attach_.state == NC_ATTACHER_STATE_DNS) {
                     // The retry wait is over. The posts of the retry are not
                     // counted if this thread is late to read the count.
                     counter.stop();
                 }
             });

    uint64_t before = postsAtFailure.get_future().get();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    uint64_t posts = counter.posts() - before;
    // The attacher posts an event to get from the failed call to the retry
    // wait and one to end the wait. An event which posts itself gives
    // thousands of posts.
    BOOST_TEST(posts < (uint64_t)10);

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(at.attachCount_ == (uint64_t)1);
}

/**
 * sc-5380: the attacher is closed right after the DTLS connection of the
 * attach could not be created, that is before the attacher has started the
 * retry wait. The close callback is called once and the device stays closed.
 */
BOOST_AUTO_TEST_CASE(close_after_dtls_create_failure, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::FailFirstAttachConnection failing(tp->getPlatform());
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());

    size_t violations = np_lifetime_violation_count();
    uint64_t closeCallbacks = 0;
    uint64_t closedStateChanges = 0;
    enum nc_attacher_attach_state stateAfterWait = NC_ATTACHER_STATE_DNS;
    failing.onFailure_ = [&at, &closeCallbacks, &stateAfterWait]() {
        // This is run before the event the attacher posts when the call fails.
        at.runOnQueue([&closeCallbacks, &stateAfterWait](nabto::test::AttachTest& at) {
            at.niceClose([&closeCallbacks, &stateAfterWait](nabto::test::AttachTest& at) {
                closeCallbacks++;
                // A retry would have started when the retry wait is over.
                at.runAfter(3 * at.retryWaitTime_, [&stateAfterWait](nabto::test::AttachTest& at) {
                    stateAfterWait = at.attach_.state;
                    at.end();
                });
            });
        });
    };
    at.start([](nabto::test::AttachTest& at){(void)at; },[&closedStateChanges](nabto::test::AttachTest& at){
                 if (at.attach_.state == NC_ATTACHER_STATE_CLOSED) {
                     closedStateChanges++;
                 }
             });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(closeCallbacks == (uint64_t)1);
    // The state change which was deferred when the call failed is not made
    // after the close. It would be seen as a second change to CLOSED.
    BOOST_TEST(closedStateChanges == (uint64_t)1);
    BOOST_TEST((stateAfterWait == NC_ATTACHER_STATE_CLOSED));
    BOOST_TEST(failing.calls_ == (uint64_t)1);
    BOOST_TEST(np_lifetime_violation_count() == violations);
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(reject_invalid_redirect, * boost::unit_test::timeout(300))
{
    // The redirect is invalid, go to retry
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());
    auto redirectServer = nabto::test::RedirectServer::create(ioService->getIoService());
    redirectServer->setRedirect("localhost-multi.nabto.net", attachServer->getPort(), attachServer->getFingerprint());
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, redirectServer->getHostname(), redirectServer->getPort(), redirectServer->getRootCerts());

    redirectServer->invalidRedirect_ = 0;

    at.start([](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });
    at.waitForTestEnd();
    attachServer->stop();
    redirectServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
    BOOST_TEST(redirectServer->redirectCount_ == (uint64_t)2);
}

BOOST_AUTO_TEST_CASE(reject_bad_coap_attach_response, * boost::unit_test::timeout(300))
{
    // The attach did not succeeed, go to retry
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());

    attachServer->invalidAttach_ = 0;

    at.start([](nabto::test::AttachTest& at){
            if (at.attachCount_ == 1)
            {
                at.end();
            }
        },[](nabto::test::AttachTest& at){(void)at; });
    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)2);
}

BOOST_AUTO_TEST_CASE(access_denied, * boost::unit_test::timeout(300))
{
    // The attach did not succeeed, go to retry
    auto ioService = nabto::IoService::create("test");
    auto accessDeniedServer = nabto::test::AccessDeniedServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, accessDeniedServer->getHostname(), accessDeniedServer->getPort(), accessDeniedServer->getRootCerts());

    at.start([](nabto::test::AttachTest& at){(void)at; }, [](nabto::test::AttachTest& at){
                 if (at.attach_.state == NC_ATTACHER_STATE_ACCESS_DENIED_WAIT) {
                     at.end();
                 }
             });
    at.waitForTestEnd();
    accessDeniedServer->stop();
}

BOOST_AUTO_TEST_CASE(access_denied_reattach, * boost::unit_test::timeout(300))
{
    // The attach did not succeeed, go to retry
    auto ioService = nabto::IoService::create("test");
    auto accessDeniedServer = nabto::test::AccessDeniedServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, accessDeniedServer->getHostname(), accessDeniedServer->getPort(), accessDeniedServer->getRootCerts());

    at.start([](nabto::test::AttachTest& at){(void)at; }, [&accessDeniedServer](nabto::test::AttachTest& at){
                 if (at.attach_.state == NC_ATTACHER_STATE_ACCESS_DENIED_WAIT &&
                     accessDeniedServer->coapRequestCount_ >= 2) {
                     BOOST_TEST(at.attachCount_ == (uint64_t)0);
                     at.end();
                 }
             });
    at.waitForTestEnd();
    accessDeniedServer->stop();
}

BOOST_AUTO_TEST_CASE(redirect_loop_break, * boost::unit_test::timeout(300))
{
    // The attach did not succeeed, go to retry
    auto ioService = nabto::IoService::create("test");

    auto redirectServer = nabto::test::RedirectServer::create(ioService->getIoService());
    redirectServer->setRedirect("localhost-multi.nabto.net", redirectServer->getPort(), redirectServer->getFingerprint());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, redirectServer->getHostname(), redirectServer->getPort(), redirectServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){(void)at; }, [](nabto::test::AttachTest& at){
                if (at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT) {
                    BOOST_TEST(at.attachCount_ == (uint64_t)0);
                    BOOST_TEST(at.attach_.state == NC_ATTACHER_STATE_RETRY_WAIT);
                    at.end();
                }
             });
    at.waitForTestEnd();
    redirectServer->stop();
    BOOST_TEST(redirectServer->redirectCount_ <= (uint64_t)5);
}

#ifdef __linux__
BOOST_AUTO_TEST_CASE(attach_ha, * boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService(), "127.0.0.2", 0);
    auto attachServer2 = nabto::test::AttachServer::create(ioService->getIoService(), "127.0.0.1", attachServer->getPort());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 if (at.attachCount_ == (uint64_t)1) {
                     at.end();
                 }
             },[](nabto::test::AttachTest& at){
                   BOOST_TEST(at.attach_.state != NC_ATTACHER_STATE_RETRY_WAIT);
               });

    at.waitForTestEnd();
    attachServer->stop();
    attachServer2->stop();
    BOOST_TEST(attachServer->attachCount_+attachServer2->attachCount_ == (uint64_t)1);
}
#endif

BOOST_AUTO_TEST_CASE(attach_wrong_fp, * boost::unit_test::timeout(300))
{
    std::array<uint8_t,32> fp;
    fp.fill(42);
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());
    attachServer->deviceFp_ = fp.data();

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 BOOST_TEST(at.lastDevEvent_ == NC_DEVICE_EVENT_UNKNOWN_FINGERPRINT);
                 at.niceClose([](nabto::test::AttachTest& at) {
                                  at.end();
                              });
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(attach_wrong_device_id, * boost::unit_test::timeout(300))
{
    const char* dId = "not_correct_device_id";
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());
    attachServer->deviceId_ = dId;

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 BOOST_TEST(at.lastDevEvent_ == NC_DEVICE_EVENT_WRONG_DEVICE_ID);
                 at.niceClose([](nabto::test::AttachTest& at) {
                                  at.end();
                              });
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(attach_wrong_product_id, * boost::unit_test::timeout(300))
{
    const char* pId = "not_correct_product_id";
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());
    attachServer->productId_ = pId;

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    at.start([](nabto::test::AttachTest& at){
                 BOOST_TEST(at.lastDevEvent_ == NC_DEVICE_EVENT_WRONG_PRODUCT_ID);
                 at.niceClose([](nabto::test::AttachTest& at) {
                                  at.end();
                              });
             },[](nabto::test::AttachTest& at){(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)0);
}

BOOST_AUTO_TEST_CASE(attach_correct_info, * boost::unit_test::timeout(300))
{
    // Test to validate that fp, deviceId, ProductId can be set in the attachServer and attach
    // succeeds. This tests the test code to have more confidence in the 3 previous tests.
    std::array<uint8_t, 32> fp = {221, 95, 236, 79, 39, 181, 101, 124, 183, 94, 94, 36, 127, 231, 146, 204, 9, 106, 220, 54, 112, 137, 118, 96, 148, 98, 120, 214, 125, 157, 149, 247};
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    attachServer->productId_ = at.productId_.c_str();
    attachServer->deviceId_ = at.deviceId_.c_str();
    attachServer->deviceFp_ = fp.data();

    at.start(
        [](nabto::test::AttachTest& at) {
            if (at.lastDevEvent_ == NC_DEVICE_EVENT_ATTACHED) {
                at.niceClose([](nabto::test::AttachTest& at) { at.end(); });
            }
        },
        [](nabto::test::AttachTest& at) { (void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_CASE(attach_expired_certificate, *boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService(), {nabto::test::expiredLocalhostMultiNabtoNetCert, nabto::test::testIntermediateCert });

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(),
                               attachServer->getPort(),
                               attachServer->getRootCerts());
    at.start(
        [](nabto::test::AttachTest& at) {
            BOOST_TEST(at.lastDevEvent_ ==
                       NC_DEVICE_EVENT_CERTIFICATE_VALIDATION_FAILED);
            at.niceClose([](nabto::test::AttachTest& at) { at.end(); });
        },
        [](nabto::test::AttachTest& at) { (void)at; });

    at.waitForTestEnd();
    attachServer->stop();
}

BOOST_AUTO_TEST_CASE(get_turn, *boost::unit_test::timeout(300))
{
    auto ioService = nabto::IoService::create("test");
    auto attachServer = nabto::test::AttachServer::create(ioService->getIoService());

    auto tp = nabto::test::TestPlatform::create();
    nabto::test::AttachTest at(*tp, attachServer->getHostname(), attachServer->getPort(), attachServer->getRootCerts());
    std::string identifier = "foobar";

    at.start([identifier](nabto::test::AttachTest& at) {
        at.getTurnServers(identifier, [identifier](nabto::test::AttachTest& at, const np_error_code ec, struct nc_attacher_request_ice_servers_context* ctx){
            (void)ec;
            void* elm;
            NN_VECTOR_FOREACH_REFERENCE(elm, &ctx->iceServers) {
                struct nc_attacher_ice_server* ts = (struct nc_attacher_ice_server*)elm;
                if (ts->username != NULL){
                    std::string un(ts->username);
                    BOOST_TEST(un == at.productId_ + ":" + at.deviceId_ + ":" + identifier);
                }
                bool is1 = false;
                bool is2 = false;

                if (ts->credential != NULL) {
                    std::string cred(ts->credential);
                    BOOST_TEST(((is1 = cred == "verySecretAccessKey") || (is2 = cred == "anotherVerySecretAccessKey") || (ts->credential == NULL)));
                }
                if (is1) {
                    char* url = NULL;
                    BOOST_TEST(nn_vector_size(&ts->urls) == (size_t)2);
                    nn_vector_get(&ts->urls, 0, &url);
                    BOOST_TEST((url != NULL));
                    BOOST_TEST(std::string(url) == "turn:turn.nabto.net:9991?transport=udp");

                    url = NULL;
                    nn_vector_get(&ts->urls, 1, &url);
                    BOOST_TEST((url != NULL));
                    BOOST_TEST(std::string(url) == "turn:turn.nabto.net:9991?transport=tcp");
                } else if (is2) {
                    char* url;
                    BOOST_TEST(nn_vector_size(&ts->urls) == (size_t)1);
                    nn_vector_get(&ts->urls, 0, &url);
                    BOOST_TEST(std::string(url) == "turns:turn.nabto.net:443?transport=tcp");

                } else {
                    char* url;
                    BOOST_TEST(nn_vector_size(&ts->urls) == (size_t)1);
                    nn_vector_get(&ts->urls, 0, &url);
                    BOOST_TEST(std::string(url) == "stun:stun.nabto.net:5874");

                }
            }
            at.end();
        });
        }, [](nabto::test::AttachTest& at) {(void)at; });

    at.waitForTestEnd();
    attachServer->stop();
    BOOST_TEST(attachServer->attachCount_ == (uint64_t)1);
}

BOOST_AUTO_TEST_SUITE_END()
