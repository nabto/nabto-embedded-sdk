#include <boost/test/unit_test.hpp>

#include <test_platform_select_unix.hpp>

#include <platform/np_completion_event.h>
#include <platform/np_platform.h>
#include <platform/np_udp_wrapper.h>

#include <util/test_owner.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <future>
#include <thread>

namespace {
// Owner of the completion events created by the tests.
nabto::test::TestOwner testOwner;

void signalHandler(int signal)
{
    (void)signal;
}

/**
 * Handles a signal with an empty handler, like an application which handles
 * signals does. The previous handler is restored when the object is
 * destroyed.
 */
class SignalHandlerScope {
 public:
    explicit SignalHandlerScope(int signal) : signal_(signal)
    {
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_handler = &signalHandler;
        sigemptyset(&action.sa_mask);
        // select is not restarted after a handler, with or without
        // SA_RESTART.
        action.sa_flags = SA_RESTART;
        installed_ = (sigaction(signal_, &action, &oldAction_) == 0);
    }

    ~SignalHandlerScope()
    {
        if (installed_) {
            sigaction(signal_, &oldAction_, NULL);
        }
    }

    bool installed() const { return installed_; }

 private:
    int signal_;
    bool installed_ = false;
    struct sigaction oldAction_;
};

/**
 * Binds a UDP socket of the platform and waits for it to become readable.
 */
class UdpReceiver {
 public:
    explicit UdpReceiver(struct np_platform* pl) : pl_(pl)
    {
        BOOST_REQUIRE(np_completion_event_init(&pl_->eq, &boundEvent_, &UdpReceiver::bound, this, &testOwner.ref) == NABTO_EC_OK);
        BOOST_REQUIRE(np_completion_event_init(&pl_->eq, &readableEvent_, &UdpReceiver::readable, this, &testOwner.ref) == NABTO_EC_OK);
        readableFuture_ = readable_.get_future().share();
    }

    /**
     * Call this when the event queue of the platform has been stopped.
     */
    ~UdpReceiver()
    {
        np_completion_event_deinit(&boundEvent_);
        np_completion_event_deinit(&readableEvent_);
    }

    /**
     * Bind the socket and start to wait for a datagram.
     *
     * @return the error code of the bind.
     */
    np_error_code start()
    {
        np_error_code ec = np_udp_create(&pl_->udp, &socket_);
        if (ec != NABTO_EC_OK) {
            return ec;
        }
        np_udp_async_bind_port(&pl_->udp, socket_, 0, &boundEvent_);
        ec = bound_.get_future().get();
        if (ec == NABTO_EC_OK) {
            port_ = np_udp_get_local_port(&pl_->udp, socket_);
        }
        return ec;
    }

    /**
     * End the wait for a datagram if it is outstanding and destroy the
     * socket.
     */
    void stop()
    {
        if (socket_ == NULL) {
            return;
        }
        np_udp_abort(&pl_->udp, socket_);
        if (waiting_) {
            readableFuture_.wait();
        }
        np_udp_destroy(&pl_->udp, socket_);
        socket_ = NULL;
    }

    uint16_t port() const { return port_; }

    std::shared_future<np_error_code> readableFuture() const { return readableFuture_; }

 private:
    static void bound(const np_error_code ec, void* data)
    {
        UdpReceiver* self = static_cast<UdpReceiver*>(data);
        if (ec == NABTO_EC_OK) {
            // The wait is started from the event queue, as the core does.
            self->waiting_ = true;
            np_udp_async_recv_wait(&self->pl_->udp, self->socket_, &self->readableEvent_);
        }
        self->bound_.set_value(ec);
    }

    static void readable(const np_error_code ec, void* data)
    {
        UdpReceiver* self = static_cast<UdpReceiver*>(data);
        self->readable_.set_value(ec);
    }

    struct np_platform* pl_;
    struct np_udp_socket* socket_ = NULL;
    uint16_t port_ = 0;
    bool waiting_ = false;
    struct np_completion_event boundEvent_;
    struct np_completion_event readableEvent_;
    std::promise<np_error_code> bound_;
    std::promise<np_error_code> readable_;
    std::shared_future<np_error_code> readableFuture_;
};

bool sendDatagramToLoopback(uint16_t port)
{
    int sender = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sender < 0) {
        return false;
    }
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uint8_t datagram[] = { 42 };
    ssize_t sent = sendto(sender, datagram, sizeof(datagram), 0, (struct sockaddr*)&to, sizeof(to));
    close(sender);
    return sent == (ssize_t)sizeof(datagram);
}

} // namespace

BOOST_AUTO_TEST_SUITE(select_unix)

/**
 * A signal which is handled on the network thread makes its select call
 * fail with EINTR. The thread still serves its sockets afterwards: a
 * datagram which arrives after the signal completes the wait for it.
 */
BOOST_AUTO_TEST_CASE(serves_sockets_after_a_signal_interrupts_select, *boost::unit_test::timeout(120))
{
    nabto::test::TestPlatformSelectUnix tp;
    UdpReceiver receiver(tp.getPlatform());
    SignalHandlerScope signalHandlerScope(SIGUSR1);

    bool served = false;
    np_error_code readableEc = NABTO_EC_UNKNOWN;
    bool started = signalHandlerScope.installed() && (receiver.start() == NABTO_EC_OK);
    if (started) {
        // The network thread is back in select with the socket when the
        // signal is sent. Only one signal is sent, a second one would
        // interrupt a thread which is stuck after the first.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        bool interrupted = (pthread_kill(tp.getNetworkThread(), SIGUSR1) == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        if (interrupted && sendDatagramToLoopback(receiver.port())) {
            auto readable = receiver.readableFuture();
            served = (readable.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
            if (served) {
                readableEc = readable.get();
            }
        }
    }

    receiver.stop();
    tp.stop();

    BOOST_TEST(started);
    BOOST_TEST(served);
    if (served) {
        BOOST_TEST(readableEc == NABTO_EC_OK);
    }
}

BOOST_AUTO_TEST_SUITE_END()
