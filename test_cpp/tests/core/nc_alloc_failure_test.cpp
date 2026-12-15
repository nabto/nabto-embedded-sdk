#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>
#include <util/failing_allocator.hpp>

#include <core/nc_coap_client.h>
#include <core/nc_coap_server.h>
#include <platform/np_dtls.h>
#include <platform/np_timestamp_wrapper.h>

#include <vector>
#include <util/test_owner.hpp>

namespace {
// Owner of the completion events and modules created by the tests.
nabto::test::TestOwner testOwner;
}

extern "C" {
// Not in the headers, they run when the coap client or server has posted
// its event. The tests stop the event queue and call them themselves.
void nc_coap_server_event(struct nc_coap_server_context* ctx);
void nc_coap_client_event(struct nc_coap_client_context* ctx);
}


BOOST_AUTO_TEST_SUITE(alloc_failure)

namespace {

struct HandlerState {
    size_t calls = 0;
};

void count_handler(struct nc_coap_server_request* request, void* userData)
{
    ((HandlerState*)userData)->calls++;
    nc_coap_server_request_free(request);
}

/**
 * Overrides the communication buffers of the platform: allocate fails if
 * failAllocate_ is set, and size returns size_ if it is not 0. Counts the
 * allocations. The functions are restored when the object is destroyed.
 */
class CommunicationBufferOverride {
 public:
    explicit CommunicationBufferOverride(struct np_platform* pl)
        : pl_(pl), original_(pl->buf)
    {
        instance() = this;
        pl_->buf.allocate = &CommunicationBufferOverride::allocate;
        pl_->buf.size = &CommunicationBufferOverride::size;
    }

    ~CommunicationBufferOverride()
    {
        pl_->buf = original_;
        instance() = nullptr;
    }

    bool failAllocate_ = false;
    uint16_t size_ = 0;
    size_t allocations_ = 0;

 private:
    static struct np_communication_buffer* allocate(void)
    {
        CommunicationBufferOverride* self = instance();
        self->allocations_++;
        if (self->failAllocate_) {
            return NULL;
        }
        return self->original_.allocate();
    }

    static uint16_t size(struct np_communication_buffer* buffer)
    {
        CommunicationBufferOverride* self = instance();
        if (self->size_ != 0) {
            return self->size_;
        }
        return self->original_.size(buffer);
    }

    static CommunicationBufferOverride*& instance()
    {
        static CommunicationBufferOverride* instance = nullptr;
        return instance;
    }

    struct np_platform* pl_;
    struct np_communication_buffer_module original_;
};

// Confirmable GET /test, no token.
const std::vector<uint8_t> getTest = { 0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 's', 't' };

} // namespace

BOOST_AUTO_TEST_CASE(coap_server_request_allocation_failure_refuses_the_request)
{
    auto tp = nabto::test::TestPlatform::create();
    struct nc_coap_server_context ctx;
    BOOST_REQUIRE(nc_coap_server_init(tp->getPlatform(), NULL, NULL, &ctx, &testOwner.ref) == NABTO_EC_OK);

    // The event queue is stopped such that the events posted by the coap
    // server never run. They would send the response to the fake connection
    // below.
    tp->stop();

    HandlerState state;
    const char* path[] = { "test", NULL };
    struct nc_coap_server_resource* resource = NULL;
    BOOST_REQUIRE(nc_coap_server_add_resource(&ctx, NABTO_COAP_METHOD_GET, path, &count_handler, &state, &resource) == NABTO_COAP_ERROR_OK);

    std::vector<uint8_t> packet = getTest;
    int connection = 0;

    {
        nabto::test::FailingAllocator allocator;
        allocator.failSize(sizeof(struct nc_coap_server_request));
        // The packet is handed to the coap server directly, such that the
        // response is not sent to a connection.
        nabto_coap_server_handle_packet(&ctx.requests, &connection, packet.data(), packet.size());
        BOOST_TEST(allocator.failures() == 1u);
    }

    // The request is refused with an error response, not passed on to the
    // handler, and the server did not crash.
    BOOST_TEST(state.calls == 0u);
    BOOST_TEST(nabto_coap_server_next_event(&ctx.requests) == NABTO_COAP_SERVER_NEXT_EVENT_SEND);

    // Without the failure the same request reaches the handler.
    nabto_coap_server_remove_connection(&ctx.requests, &connection);
    nabto_coap_server_handle_packet(&ctx.requests, &connection, packet.data(), packet.size());
    BOOST_TEST(state.calls == 1u);

    nabto_coap_server_remove_connection(&ctx.requests, &connection);
    nc_coap_server_remove_resource(resource);
    nc_coap_server_deinit(&ctx);
}

/**
 * The coap server cannot allocate a buffer to send its 4.04 in. The reply
 * is dropped, or it stays the next packet to send and the coap server
 * event, which runs again when a send fails, runs for as long as the
 * allocation fails and uses a full core.
 */
BOOST_AUTO_TEST_CASE(coap_server_drops_a_reply_when_no_send_buffer_can_be_allocated)
{
    auto tp = nabto::test::TestPlatform::create();
    struct nc_coap_server_context ctx;
    BOOST_REQUIRE(nc_coap_server_init(tp->getPlatform(), NULL, NULL, &ctx, &testOwner.ref) == NABTO_EC_OK);
    // The events the coap server posts are not run, the test runs the
    // coap server event itself.
    tp->stop();

    int connection = 0;
    nabto_coap_server_handle_packet(&ctx.requests, &connection, getTest.data(), getTest.size());
    BOOST_REQUIRE(nabto_coap_server_next_event(&ctx.requests) == NABTO_COAP_SERVER_NEXT_EVENT_SEND);

    {
        CommunicationBufferOverride buffers(tp->getPlatform());
        buffers.failAllocate_ = true;
        nc_coap_server_event(&ctx);
        BOOST_TEST(buffers.allocations_ == 1u);
    }
    BOOST_TEST(nabto_coap_server_next_event(&ctx.requests) != NABTO_COAP_SERVER_NEXT_EVENT_SEND);

    nabto_coap_server_remove_connection(&ctx.requests, &connection);
    nc_coap_server_deinit(&ctx);
}

/**
 * The 4.04 does not fit the buffer it is to be sent in. The buffer does
 * not grow, so the reply is dropped as when no buffer can be allocated.
 */
BOOST_AUTO_TEST_CASE(coap_server_drops_a_reply_which_does_not_fit_the_send_buffer)
{
    auto tp = nabto::test::TestPlatform::create();
    struct nc_coap_server_context ctx;
    BOOST_REQUIRE(nc_coap_server_init(tp->getPlatform(), NULL, NULL, &ctx, &testOwner.ref) == NABTO_EC_OK);
    tp->stop();

    int connection = 0;
    nabto_coap_server_handle_packet(&ctx.requests, &connection, getTest.data(), getTest.size());
    BOOST_REQUIRE(nabto_coap_server_next_event(&ctx.requests) == NABTO_COAP_SERVER_NEXT_EVENT_SEND);

    {
        CommunicationBufferOverride buffers(tp->getPlatform());
        // Room for 2 bytes after the DTLS overhead, the coap header is 4.
        buffers.size_ = NP_DTLS_MAX_SEND_OVERHEAD + 2;
        nc_coap_server_event(&ctx);
        BOOST_TEST(buffers.allocations_ == 1u);
    }
    BOOST_TEST(ctx.sendBuffer == (struct np_communication_buffer*)NULL);
    BOOST_TEST(nabto_coap_server_next_event(&ctx.requests) != NABTO_COAP_SERVER_NEXT_EVENT_SEND);

    nabto_coap_server_remove_connection(&ctx.requests, &connection);
    nc_coap_server_deinit(&ctx);
}

namespace {
void count_end(struct nabto_coap_client_request* request, void* userData)
{
    (void)request;
    (*(size_t*)userData)++;
}
} // namespace

/**
 * The coap client cannot allocate a buffer to send a request in. The
 * request is dropped as if lost, so it is retransmitted later, and not
 * ended with a decode error.
 */
BOOST_AUTO_TEST_CASE(coap_client_keeps_a_request_when_no_send_buffer_can_be_allocated)
{
    auto tp = nabto::test::TestPlatform::create();
    struct nc_coap_client_context ctx;
    BOOST_REQUIRE(nc_coap_client_init(tp->getPlatform(), &ctx, &testOwner.ref) == NABTO_EC_OK);
    tp->stop();

    int connection = 0;
    size_t ended = 0;
    const char* path[] = { "test" };
    struct nabto_coap_client_request* request = nabto_coap_client_request_new(nc_coap_client_get_client(&ctx), NABTO_COAP_METHOD_GET, 1, path, &count_end, &ended, &connection);
    BOOST_REQUIRE(request != NULL);
    nabto_coap_client_request_send(request);
    uint32_t now = np_timestamp_now_ms(&tp->getPlatform()->timestamp);
    BOOST_REQUIRE(nabto_coap_client_get_next_event(nc_coap_client_get_client(&ctx), now) == NABTO_COAP_CLIENT_NEXT_EVENT_SEND);

    {
        CommunicationBufferOverride buffers(tp->getPlatform());
        buffers.failAllocate_ = true;
        nc_coap_client_event(&ctx);
        BOOST_TEST(buffers.allocations_ == 1u);
    }
    now = np_timestamp_now_ms(&tp->getPlatform()->timestamp);
    BOOST_TEST(nabto_coap_client_get_next_event(nc_coap_client_get_client(&ctx), now) == NABTO_COAP_CLIENT_NEXT_EVENT_WAIT);
    BOOST_TEST(nabto_coap_client_request_get_status(request) == NABTO_COAP_CLIENT_STATUS_IN_PROGRESS);
    BOOST_TEST(ended == 0u);

    nabto_coap_client_request_free(request);
    nc_coap_client_deinit(&ctx);
}

BOOST_AUTO_TEST_SUITE_END()
