#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <core/nc_coap_server.h>

#include <memory>
#include <vector>
#include <util/test_owner.hpp>

namespace {
// Owner of the completion events and modules created by the tests.
nabto::test::TestOwner testOwner;

const size_t oneMegabyte = 1024 * 1024;
const size_t blockSize = 1024;

struct HandlerState {
    size_t calls = 0;
    size_t payloadLength = 0;
};

void payload_handler(struct nc_coap_server_request* request, void* userData)
{
    HandlerState* state = (HandlerState*)userData;
    state->calls++;
    void* payload = NULL;
    size_t length = 0;
    if (nc_coap_server_request_get_payload(request, &payload, &length)) {
        state->payloadLength = length;
    }
    nc_coap_server_request_free(request);
}

// A confirmable POST /test carrying one 1024 byte Block1 chunk.
std::vector<uint8_t> block1Packet(uint16_t messageId, uint32_t num, bool more)
{
    std::vector<uint8_t> p = {
        0x42, 0x02, (uint8_t)(messageId >> 8), (uint8_t)(messageId & 0xff), // CON POST, token length 2
        0xab, 0xcd, // token
        0xB4, 't', 'e', 's', 't' // Uri-Path (11) "test"
    };
    // Block1 (27), option delta 16, SZX 6 = 1024 bytes.
    uint32_t value = (num << 4) | (more ? (1 << 3) : 0) | 6;
    std::vector<uint8_t> v;
    if (value > 0xffff) {
        v.push_back((uint8_t)(value >> 16));
    }
    if (value > 0xff) {
        v.push_back((uint8_t)(value >> 8));
    }
    v.push_back((uint8_t)(value & 0xff));
    p.push_back((uint8_t)((13 << 4) | v.size()));
    p.push_back(16 - 13);
    p.insert(p.end(), v.begin(), v.end());
    p.push_back(0xff);
    p.insert(p.end(), blockSize, 0x55);
    return p;
}

class CoapServer {
 public:
    CoapServer()
    {
        tp_ = nabto::test::TestPlatform::create();
        BOOST_REQUIRE(nc_coap_server_init(tp_->getPlatform(), NULL, NULL, &ctx_, &testOwner.ref) == NABTO_EC_OK);
        // The event queue is stopped such that the events posted by the coap
        // server never run. They would send the responses to the fake
        // connection below.
        tp_->stop();
        const char* path[] = { "test", NULL };
        BOOST_REQUIRE(nc_coap_server_add_resource(&ctx_, NABTO_COAP_METHOD_POST, path, &payload_handler, &state_, &resource_) == NABTO_COAP_ERROR_OK);
    }

    ~CoapServer()
    {
        nabto_coap_server_remove_connection(&ctx_.requests, &connection_);
        nc_coap_server_remove_resource(resource_);
        nc_coap_server_deinit(&ctx_);
    }

    // Send a body of the given number of 1024 byte blocks.
    void sendBody(size_t blocks)
    {
        for (size_t i = 0; i < blocks; i++) {
            std::vector<uint8_t> packet = block1Packet((uint16_t)(0x1000 + i), (uint32_t)i, i + 1 < blocks);
            // The packet is handed to the coap server directly, such that
            // the response is not sent to a connection.
            nabto_coap_server_handle_packet(&ctx_.requests, &connection_, packet.data(), packet.size());
        }
    }

    HandlerState state_;

 private:
    std::unique_ptr<nabto::test::TestPlatform> tp_;
    struct nc_coap_server_context ctx_;
    struct nc_coap_server_resource* resource_ = NULL;
    int connection_ = 0;
};

} // namespace

BOOST_AUTO_TEST_SUITE(coap_server)

// sc-4796: the device limits a request body reassembled from Block1 chunks to
// 1 MB. One block more is refused and never reaches the handler.
BOOST_AUTO_TEST_CASE(block1_request_over_one_megabyte_is_refused)
{
    CoapServer s;
    s.sendBody(oneMegabyte / blockSize + 1);
    BOOST_TEST(s.state_.calls == 0u);
}

BOOST_AUTO_TEST_CASE(block1_request_of_one_megabyte_is_accepted)
{
    CoapServer s;
    s.sendBody(oneMegabyte / blockSize);
    BOOST_TEST(s.state_.calls == 1u);
    BOOST_TEST(s.state_.payloadLength == oneMegabyte);
}

BOOST_AUTO_TEST_SUITE_END()
