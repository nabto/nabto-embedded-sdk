#include <boost/test/unit_test.hpp>

#include <nabto/nabto_device.h>
#include <nabto/nabto_device_virtual.h>
#include <nabto/nabto_device_test.h>
#include <nabto/nabto_device_experimental.h>

#include <api/nabto_device_defines.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <util/failing_allocator.hpp>
#include "../spake2/spake2_util.hpp"
#include "../../util/helper.hpp"

#include <nlohmann/json.hpp>

#include <iostream>
#include <future>

namespace nabto {
namespace test {

const char* coapPath[] = { "hello", "{name}", NULL };

class TestDevice {
public:
    TestDevice()
    {
        reqListener_ = NULL;
        reqFut_ = NULL;
        passListener_ = NULL;
        passFut_ = NULL;
        NabtoDeviceError ec;
        device_ = nabto_device_new();
        BOOST_TEST(device_);
        char* logLevel = getenv("NABTO_LOG_LEVEL");
        if (logLevel != NULL) {
            ec = nabto_device_set_log_std_out_callback(device_);
            ec = nabto_device_set_log_level(device_, logLevel);
        }

        ec = nabto_device_set_server_url(device_, "server.foo.bar");
        BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
        char* key;
        nabto_device_create_private_key(device_, &key);
        ec = nabto_device_set_private_key(device_, key);
        BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
        nabto_device_string_free(key);
        nabto_device_set_product_id(device_, "test");
        nabto_device_set_device_id(device_, "test");
        nabto_device_set_local_port(device_, 0);
        nabto_device_set_p2p_port(device_, 0);
    }

    ~TestDevice()
    {
        if (connection_ != NULL) {
            // TODO: add close
            // nabto_device_virtual_connection_close(connection_)
            nabto_device_virtual_connection_free(connection_);
        }
        nabto_device_stop(device_);
        if (reqListener_ != NULL) {
            nabto_device_listener_free(reqListener_);
        }
        if (reqFut_ != NULL) {
            nabto_device_future_free(reqFut_);
        }
        if (passListener_ != NULL) {
            nabto_device_listener_free(passListener_);
        }
        if (passFut_ != NULL) {
            nabto_device_future_free(passFut_);
        }
        nabto_device_free(device_);

    }

    NabtoDeviceVirtualConnection* makeConnection()
    {
        connection_ = nabto_device_virtual_connection_new(device_);
        return connection_;
    }

    NabtoDeviceVirtualConnection* makeConnection(const std::string& devFp, const std::string& cliFp)
    {
        makeConnection();
        nabto_device_virtual_connection_set_device_fingerprint(connection_, devFp.c_str());
        nabto_device_virtual_connection_set_client_fingerprint(connection_, cliFp.c_str());
        return connection_;
    }

    static void get_request_callback(NabtoDeviceFuture* fut, NabtoDeviceError ec, void* data)
    {
        (void)fut;
        TestDevice* self = (TestDevice*)data;
        self->onRequest_(ec, self->request_);
        if (ec == NABTO_DEVICE_EC_OK) {
            nabto_device_listener_new_coap_request(self->reqListener_, self->reqFut_, &self->request_);
            nabto_device_future_set_callback(self->reqFut_, &get_request_callback, self);
        }
    }

    void setupCoapEndpoint(std::function<void(NabtoDeviceError ec, NabtoDeviceCoapRequest* req)> onRequest, const char** path = coapPath)
    {
        onRequest_ = onRequest;
        reqListener_ = nabto_device_listener_new(device_);
        reqFut_ = nabto_device_future_new(device_);
        BOOST_TEST(nabto_device_coap_init_listener(device_, reqListener_, NABTO_DEVICE_COAP_GET, path) == NABTO_DEVICE_EC_OK);
        nabto_device_listener_new_coap_request(reqListener_, reqFut_, &request_);
        nabto_device_future_set_callback(reqFut_, &get_request_callback, this);

    }

    static void pass_request_callback(NabtoDeviceFuture* fut, NabtoDeviceError ec, void* data)
    {
        (void)fut;
        // TODO: rearm future if multiple requests are required
        TestDevice* self = (TestDevice*)data;
        self->onPass_(ec, self->passReq_);
    }

    void setupPassAuth(std::function<void(NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req)> onRequest)
    {
        onPass_ = onRequest;
        passListener_ = nabto_device_listener_new(device_);
        passFut_ = nabto_device_future_new(device_);
        BOOST_TEST(nabto_device_password_authentication_request_init_listener(device_, passListener_) == NABTO_DEVICE_EC_OK);
        nabto_device_listener_new_password_authentication_request(passListener_, passFut_, &passReq_);
        nabto_device_future_set_callback(passFut_, &pass_request_callback, this);

    }


    NabtoDevice* device_;
    NabtoDeviceVirtualConnection* connection_ = NULL;

    NabtoDeviceListener* reqListener_;
    NabtoDeviceFuture* reqFut_;
    std::function<void(NabtoDeviceError ec, NabtoDeviceCoapRequest* req)> onRequest_;
    NabtoDeviceCoapRequest* request_;

    NabtoDeviceListener* passListener_;
    NabtoDeviceFuture* passFut_;
    std::function<void(NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req)> onPass_;
    NabtoDevicePasswordAuthenticationRequest* passReq_;

};

}
} // namespace

BOOST_AUTO_TEST_SUITE(virtual_connection)

BOOST_AUTO_TEST_CASE(new_free_connection)
{
    const char* cliFp = "1234567890123456789012345678901212345678901234567890123456789012";
    nabto::test::TestDevice td;
    NabtoDevice* dev = td.device_;
    NabtoDeviceListener* l = nabto_device_listener_new(dev);
    nabto_device_connection_events_init_listener(dev, l);
    NabtoDeviceFuture* fut = nabto_device_future_new(dev);
    NabtoDeviceConnectionRef ref;
    NabtoDeviceConnectionEvent ev;
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    NabtoDeviceVirtualConnection* conn = nabto_device_virtual_connection_new(dev);

    nabto_device_future_wait(fut);
    BOOST_TEST(ev == NABTO_DEVICE_CONNECTION_EVENT_OPENED);
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    BOOST_TEST(nabto_device_virtual_connection_set_client_fingerprint(conn, cliFp) == NABTO_DEVICE_EC_OK);

    BOOST_TEST(nabto_device_connection_is_virtual(dev, ref));
    char* cliFpGet = NULL;
    BOOST_TEST(nabto_device_connection_get_client_fingerprint(dev, ref, &cliFpGet) == NABTO_DEVICE_EC_OK);

    BOOST_TEST(memcmp(cliFp, cliFpGet, 64) == 0);
    nabto_device_string_free(cliFpGet);


    nabto_device_virtual_connection_free(conn);

    nabto_device_future_wait(fut);
    BOOST_TEST(ev == NABTO_DEVICE_CONNECTION_EVENT_CLOSED);
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    nabto_device_stop(dev);
    nabto_device_future_free(fut);
    nabto_device_listener_free(l);
}

BOOST_AUTO_TEST_CASE(device_fingerprint_is_nul_terminated)
{
    const char* devFp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    nabto::test::TestDevice td;
    NabtoDevice* dev = td.device_;
    NabtoDeviceListener* l = nabto_device_listener_new(dev);
    nabto_device_connection_events_init_listener(dev, l);
    NabtoDeviceFuture* fut = nabto_device_future_new(dev);
    NabtoDeviceConnectionRef ref;
    NabtoDeviceConnectionEvent ev;
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    NabtoDeviceVirtualConnection* conn = nabto_device_virtual_connection_new(dev);

    nabto_device_future_wait(fut);
    BOOST_TEST(ev == NABTO_DEVICE_CONNECTION_EVENT_OPENED);
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    BOOST_TEST(nabto_device_virtual_connection_set_device_fingerprint(conn, devFp) == NABTO_DEVICE_EC_OK);

    char* devFpGet = NULL;
    BOOST_TEST(nabto_device_connection_get_device_fingerprint(dev, ref, &devFpGet) == NABTO_DEVICE_EC_OK);
    BOOST_REQUIRE(devFpGet != NULL);

    // The caller owns a string, strlen reads past the allocation under ASan if
    // it is not NUL terminated.
    BOOST_TEST(strlen(devFpGet) == 64u);
    BOOST_TEST(strcmp(devFp, devFpGet) == 0);
    nabto_device_string_free(devFpGet);

    nabto_device_virtual_connection_free(conn);

    nabto_device_future_wait(fut);
    BOOST_TEST(ev == NABTO_DEVICE_CONNECTION_EVENT_CLOSED);
    nabto_device_listener_connection_event(l, fut, &ref, &ev);

    nabto_device_stop(dev);
    nabto_device_future_free(fut);
    nabto_device_listener_free(l);
}

BOOST_AUTO_TEST_CASE(virtual_connections_limit)
{
    nabto::test::TestDevice td;
    NabtoDevice* dev = td.device_;

    BOOST_TEST(nabto_device_limit_connections(dev, 1) == NABTO_DEVICE_EC_OK);

    NabtoDeviceVirtualConnection* conn = NULL;
    conn = td.makeConnection();
    NabtoDeviceVirtualConnection* conn2 = NULL;
    conn2 = nabto_device_virtual_connection_new(dev);

    BOOST_TEST((conn != NULL));
    BOOST_TEST((conn2 == NULL));

}

BOOST_AUTO_TEST_CASE(new_free_coap)
{
    const char* data = "FOOBAR";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/hello/world");

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(new_free_coap_empty_path)
{
    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    // An empty path must not be indexed at pathLen-1.
    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "");
    BOOST_TEST((req != NULL));
    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(execute_coap)
{
    const char* data = "FOOBAR";
    const char* coapPath = "/hello/world";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    bool first = true;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (first) {
            first = false;
            BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
            char* payload;
            size_t len;
            if (nabto_device_coap_request_get_payload(req, (void**)&payload, &len) != NABTO_DEVICE_EC_OK) {
                nabto_device_coap_error_response(req, 400, "Missing payload");
                return;
            }
            BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);
            uint16_t cf;
            BOOST_TEST(nabto_device_coap_request_get_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
            BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

            const char* key = nabto_device_coap_request_get_parameter(req, "name");

            BOOST_TEST(strcmp(key, "world") == 0);


            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_set_content_format(req, cf);
            nabto_device_coap_response_set_payload(req, data, dataLen);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
        else {
            BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
            return;
        }

        });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    uint16_t cf;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

    char* payload;
    size_t len;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, (void**)&payload, &len) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);


    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    nabto_device_future_free(fut);


    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(auth_request)
{
    nabto::test::TestDevice td;

    auto dev = td.device_;
    auto listener = nabto_device_listener_new(dev);
    auto authFut = nabto_device_future_new(dev);
    NabtoDeviceAuthorizationRequest* authReq = NULL;
    nabto_device_authorization_request_init_listener(dev, listener);
    nabto_device_listener_new_authorization_request(listener, authFut, &authReq);

    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/tcp-tunnels/services");

    BOOST_TEST((req != NULL));

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(authFut);

    nabto_device_authorization_request_verdict(authReq, true);
    nabto_device_authorization_request_free(authReq);

    ec = nabto_device_future_wait(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    uint16_t cf;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_COAP_CONTENT_FORMAT_APPLICATION_CBOR);

    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    nabto_device_future_free(fut);

    nabto_device_virtual_coap_request_free(req);
    nabto_device_listener_new_authorization_request(listener, authFut, &authReq);
    nabto_device_listener_stop(listener);
    ec = nabto_device_future_wait(authFut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
    nabto_device_listener_free(listener);
    nabto_device_future_free(authFut);
}

BOOST_AUTO_TEST_CASE(execute_coap_no_free)
{
    std::vector<NabtoDeviceCoapRequest*> cleanUpRequests;

    const char* data = "FOOBAR";
    const char* coapPath = "/hello/world";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    bool first = true;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (first) {
            first = false;
            BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
            char* payload;
            size_t len;
            if (nabto_device_coap_request_get_payload(
                    req, (void**)&payload, &len) != NABTO_DEVICE_EC_OK) {
                nabto_device_coap_error_response(req, 400, "Missing payload");
                return;
            }
            BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);
            uint16_t cf;
            BOOST_TEST(nabto_device_coap_request_get_content_format(req, &cf) ==
                       NABTO_DEVICE_EC_OK);
            BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

            const char* key =
                nabto_device_coap_request_get_parameter(req, "name");

            BOOST_TEST(strcmp(key, "world") == 0);

            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_set_content_format(req, cf);
            nabto_device_coap_response_set_payload(req, data, dataLen);
            nabto_device_coap_response_ready(req);

            // defer the free such that valgrind is happy
            cleanUpRequests.push_back(req);
            // nabto_device_coap_request_free(req);
        } else {
            BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
            return;
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(
        conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(
                   req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(
                   req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) ==
               NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(
                   req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    uint16_t cf;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(
                   req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

    char* payload;
    size_t len;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(
                   req, (void**)&payload, &len) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);

    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    nabto_device_future_free(fut);

    nabto_device_virtual_coap_request_free(req);

    // cleanup before the device is freed
    for (auto const& r : cleanUpRequests) {
        nabto_device_coap_request_free(r);
    }
    cleanUpRequests.clear();
}

BOOST_AUTO_TEST_CASE(coap_path_trailing_slash)
{
    const char* data = "FOOBAR";
    const char* coapPath = "/hello/world/";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    bool first = true;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (first) {
            first = false;
            BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
            char* payload;
            size_t len;
            if (nabto_device_coap_request_get_payload(req, (void**)&payload, &len) != NABTO_DEVICE_EC_OK) {
                nabto_device_coap_error_response(req, 400, "Missing payload");
                return;
            }
            BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);
            uint16_t cf;
            BOOST_TEST(nabto_device_coap_request_get_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
            BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

            const char* key = nabto_device_coap_request_get_parameter(req, "name");

            BOOST_TEST(strcmp(key, "world") == 0);


            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_set_content_format(req, cf);
            nabto_device_coap_response_set_payload(req, data, dataLen);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
        else {
            BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
            return;
        }

        });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    uint16_t cf;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

    char* payload;
    size_t len;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, (void**)&payload, &len) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);


    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    nabto_device_future_free(fut);


    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(free_conn_with_coap)
{
    const char* data = "FOOBAR";
    const char* coapPath = "/hello/world";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    bool first = true;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (first) {
            first = false;
            BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
            char* payload;
            size_t len;
            if (nabto_device_coap_request_get_payload(req, (void**)&payload, &len) != NABTO_DEVICE_EC_OK) {
                nabto_device_coap_error_response(req, 400, "Missing payload");
                return;
            }
            BOOST_TEST(memcmp(payload, data, strlen(data)) == 0);
            uint16_t cf;
            BOOST_TEST(nabto_device_coap_request_get_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
            BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8);

            const char* key = nabto_device_coap_request_get_parameter(req, "name");

            BOOST_TEST(strcmp(key, "world") == 0);


            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_set_content_format(req, cf);
            nabto_device_coap_response_set_payload(req, data, dataLen);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
        else {
            BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
            return;
        }

        });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    nabto_device_virtual_connection_free(conn);
    td.connection_ = NULL; // Do not double free

    NabtoDeviceError ec = nabto_device_future_wait(fut);

    BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);

    nabto_device_future_free(fut);
    nabto_device_virtual_coap_request_free(req);
}

// The client frees a virtual CoAP request before the device application has
// answered it. Answering it afterwards wrote into the freed client request.
BOOST_AUTO_TEST_CASE(client_frees_coap_request_before_response)
{
    const char* coapPath = "/hello/world";

    nabto::test::TestDevice td;
    std::promise<NabtoDeviceCoapRequest*> received;
    bool first = true;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (first) {
            first = false;
            BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
            received.set_value(req);
        }
        else {
            BOOST_TEST(ec == NABTO_DEVICE_EC_STOPPED);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);
    BOOST_TEST((req != NULL));

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceCoapRequest* deviceReq = received.get_future().get();

    nabto_device_virtual_coap_request_free(req);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_STOPPED);

    nabto_device_coap_response_set_code(deviceReq, 205);
    nabto_device_coap_response_ready(deviceReq);
    nabto_device_coap_request_free(deviceReq);

    nabto_device_future_free(fut);
}

// A request queued on a CoAP listener which is stopped before the application
// takes the request gets a 503 response. Before the fix the request was never
// freed by the server, which LeakSanitizer reports.
BOOST_AUTO_TEST_CASE(coap_listener_stopped_with_queued_request)
{
    const char* path = "/hello/world";

    nabto::test::TestDevice td;
    NabtoDeviceListener* listener = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, listener, NABTO_DEVICE_COAP_GET, nabto::test::coapPath) == NABTO_DEVICE_EC_OK);

    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, path);
    BOOST_TEST((req != NULL));

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    // No future is waiting on the listener, so the request is queued.
    nabto_device_virtual_coap_request_execute(req, fut);

    BOOST_TEST(nabto_device_listener_stop(listener) == NABTO_DEVICE_EC_OK);

    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    uint16_t status = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 503);

    nabto_device_future_free(fut);
    nabto_device_virtual_coap_request_free(req);
    nabto_device_listener_free(listener);
}

// Initializing a listener a second time left the first CoAP resource
// registered with a pointer to the listener, which a request for that
// resource used after the listener was freed.
BOOST_AUTO_TEST_CASE(coap_listener_init_twice)
{
    const char* pathA[] = { "a", NULL };
    const char* pathB[] = { "b", NULL };

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceListener* listener = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, listener, NABTO_DEVICE_COAP_GET, pathA) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, listener, NABTO_DEVICE_COAP_GET, pathB) == NABTO_DEVICE_EC_INVALID_STATE);
    nabto_device_listener_free(listener);

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/a");
    BOOST_REQUIRE(req != NULL);
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    uint16_t status = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 404);

    nabto_device_virtual_coap_request_free(req);
    nabto_device_future_free(fut);

    // A stopped listener is no longer registered and can be initialized again.
    listener = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, listener, NABTO_DEVICE_COAP_GET, pathA) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_listener_stop(listener) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, listener, NABTO_DEVICE_COAP_GET, pathB) == NABTO_DEVICE_EC_OK);
    nabto_device_listener_free(listener);
}

BOOST_AUTO_TEST_CASE(listener_init_twice_same_registration)
{
    // Initializing an active listener again with the same registration is
    // rejected by the listener before the module reports it as in use.
    // Password authentication is covered in password_authorization_request.
    const char* path[] = { "a", NULL };
    nabto::test::TestDevice td;

    NabtoDeviceListener* coap = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, coap, NABTO_DEVICE_COAP_GET, path) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_coap_init_listener(td.device_, coap, NABTO_DEVICE_COAP_GET, path) == NABTO_DEVICE_EC_INVALID_STATE);

    NabtoDeviceListener* stream = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_stream_init_listener(td.device_, stream, 4242) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_stream_init_listener(td.device_, stream, 4242) == NABTO_DEVICE_EC_INVALID_STATE);

    NabtoDeviceListener* authorization = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_authorization_request_init_listener(td.device_, authorization) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_authorization_request_init_listener(td.device_, authorization) == NABTO_DEVICE_EC_INVALID_STATE);

    NabtoDeviceListener* deviceEvents = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_device_events_init_listener(td.device_, deviceEvents) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_device_events_init_listener(td.device_, deviceEvents) == NABTO_DEVICE_EC_INVALID_STATE);

    NabtoDeviceListener* connectionEvents = nabto_device_listener_new(td.device_);
    BOOST_TEST(nabto_device_connection_events_init_listener(td.device_, connectionEvents) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_connection_events_init_listener(td.device_, connectionEvents) == NABTO_DEVICE_EC_INVALID_STATE);

    nabto_device_listener_free(coap);
    nabto_device_listener_free(stream);
    nabto_device_listener_free(authorization);
    nabto_device_listener_free(deviceEvents);
    nabto_device_listener_free(connectionEvents);
}

BOOST_AUTO_TEST_CASE(coap_404)
{
    const char* coapPath = "/not/found";

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    nabto_device_future_free(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 404);

    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(execute_multiple_coap)
{
    const char* data = "FOOBAR";
    const char* coapPath = "/hello/world";
    size_t dataLen = strlen(data);

    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {

            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);
    NabtoDeviceVirtualCoapRequest* req2 = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));
    BOOST_TEST((req2 != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req2, data, dataLen) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req2, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    NabtoDeviceFuture* fut2 = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);
    nabto_device_virtual_coap_request_execute(req2, fut2);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    ec = nabto_device_future_wait(fut2);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    nabto_device_future_free(fut);
    nabto_device_future_free(fut2);


    nabto_device_virtual_coap_request_free(req);
    nabto_device_virtual_coap_request_free(req2);
}


BOOST_AUTO_TEST_CASE(coap_get_tunnels)
{
    const char* coapPath = "/tcp-tunnels/services";

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    nabto_device_future_free(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 403); // Tunnels require IAM

    nabto_device_virtual_coap_request_free(req);
}

namespace {

uint16_t virtualGet(nabto::test::TestDevice& td, NabtoDeviceVirtualConnection* conn, const char* path)
{
    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, path);
    BOOST_REQUIRE((req != NULL));
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    nabto_device_future_free(fut);
    uint16_t status = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    nabto_device_virtual_coap_request_free(req);
    return status;
}

} // namespace

BOOST_AUTO_TEST_CASE(udp_tunnel_routes_do_not_shadow_application_routes)
{
    // The udp tunnel endpoints start with the literal segment "experimental"
    // and the router prefers a literal segment to a parameter without
    // looking back. A device which adds no udp tunnel service keeps all of
    // its own routes.
    const char* appPath[] = { "{group}", "status", NULL };
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
    }, appPath);
    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    BOOST_TEST(virtualGet(td, conn, "/experimental/status") == 205);
    BOOST_TEST(virtualGet(td, conn, "/other/status") == 205);
}

BOOST_AUTO_TEST_CASE(udp_tunnel_routes_exist_from_the_first_service)
{
    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    BOOST_TEST(virtualGet(td, conn, "/experimental/udp-tunnels/services") == 404);
    BOOST_TEST(nabto_device_add_udp_tunnel_service(td.device_, "echo", "udp", "127.0.0.1", 7) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(virtualGet(td, conn, "/experimental/udp-tunnels/services") == 403); // Tunnels require IAM
    // The routes stay when the last service is removed.
    BOOST_TEST(nabto_device_remove_udp_tunnel_service(td.device_, "echo") == NABTO_DEVICE_EC_OK);
    BOOST_TEST(virtualGet(td, conn, "/experimental/udp-tunnels/services") == 403);
}

BOOST_AUTO_TEST_CASE(failed_first_udp_tunnel_service_registers_no_routes)
{
    // The service cannot be allocated: The device has no udp tunnel service
    // and so none of the routes below /experimental.
    const char* appPath[] = { "{group}", "status", NULL };
    nabto::test::FailingAllocator allocator;
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
    }, appPath);
    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    allocator.failSize(sizeof(struct nm_udp_tunnel_service));
    BOOST_TEST(nabto_device_add_udp_tunnel_service(td.device_, "echo", "udp", "127.0.0.1", 7) == NABTO_DEVICE_EC_OUT_OF_MEMORY);
    allocator.disarm();
    BOOST_TEST(allocator.failures() > 0u);
    BOOST_TEST(virtualGet(td, conn, "/experimental/status") == 205);
    BOOST_TEST(virtualGet(td, conn, "/experimental/udp-tunnels/services") == 404);
    // The next attempt adds the service and the routes.
    BOOST_TEST(nabto_device_add_udp_tunnel_service(td.device_, "echo", "udp", "127.0.0.1", 7) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(virtualGet(td, conn, "/experimental/udp-tunnels/services") == 403);
}

BOOST_AUTO_TEST_CASE(udp_tunnel_service_id_of_at_most_255_bytes)
{
    nabto::test::TestDevice td;
    std::string longest(255, 'a');
    std::string tooLong(256, 'a');
    BOOST_TEST(nabto_device_add_udp_tunnel_service(td.device_, tooLong.c_str(), "udp", "127.0.0.1", 7) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_add_udp_tunnel_service(td.device_, longest.c_str(), "udp", "127.0.0.1", 7) == NABTO_DEVICE_EC_OK);
}

BOOST_AUTO_TEST_CASE(coap_pwd_auth)
{
    // CONSTANTS
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const std::string username = "john";
    const std::string password = "FFzeqrpJTVF4";
    const char* auth1Path = "/p2p/pwd-auth/1";
    const char* auth2Path = "/p2p/pwd-auth/2";

    uint8_t clientFpBin[32];
    uint8_t deviceFpBin[32];

    nabto::test::fromHex(clientFp, clientFpBin);
    nabto::test::fromHex(deviceFp, deviceFpBin);
    // SETUP
    nabto::test::Spake2Client cli(password, clientFpBin, deviceFpBin);
    std::vector<uint8_t> T;
    BOOST_TEST(cli.calculateT(T) == 0);

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            const char* uname = nabto_device_password_authentication_request_get_username(req);
            BOOST_TEST(std::string(uname) == username);
            BOOST_TEST(nabto_device_password_authentication_request_set_password(req, password.c_str()) == NABTO_DEVICE_EC_OK);
            nabto_device_password_authentication_request_free(req);
        }
        });

    // AUTH REQ 1
    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);

    BOOST_TEST((req != NULL));

    nlohmann::json root;
    root["Username"] = username;
    root["T"] = nlohmann::json::binary(T);

    auto payload = nlohmann::json::to_cbor(root);

    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload.data(), payload.size()) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    // AUTH RESP 1
    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 201);

    uint16_t cf;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_OCTET_STREAM);

    uint8_t* respPayload;
    size_t len;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, (void**)&respPayload, &len) == NABTO_DEVICE_EC_OK);


    BOOST_TEST(cli.calculateK(respPayload, len) == 0);
    BOOST_TEST(cli.calculateKey());
    std::array<uint8_t, 32> req2Key;
    BOOST_TEST(nabto::test::Spake2Client::sha256(cli.key_.data(), cli.key_.size(), req2Key.data()) == 0);

    std::array<uint8_t, 32> req2KeyHash;
    BOOST_TEST(nabto::test::Spake2Client::sha256(req2Key.data(), req2Key.size(), req2KeyHash.data()) == 0);

    nabto_device_virtual_coap_request_free(req);


    // AUTH REQ 2
    req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth2Path);

    BOOST_TEST((req != NULL));

    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_OCTET_STREAM) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, req2KeyHash.data(), req2KeyHash.size()) == NABTO_DEVICE_EC_OK);

    nabto_device_virtual_coap_request_execute(req, fut);

    ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    // AUTH RESP 2
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 201);

    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cf == NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_OCTET_STREAM);

    uint8_t* resp2Payload;
    size_t len2;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, (void**)&resp2Payload, &len2) == NABTO_DEVICE_EC_OK);

    BOOST_TEST(memcmp(resp2Payload, req2Key.data(), req2Key.size()) == 0);


    nabto_device_future_free(fut);
    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(coap_pwd_auth_username_changes_only_after_step2, *boost::unit_test::timeout(60))
{
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const std::string username = "john";
    const std::string password = "FFzeqrpJTVF4";
    const char* auth1Path = "/p2p/pwd-auth/1";
    const char* auth2Path = "/p2p/pwd-auth/2";

    uint8_t clientFpBin[32];
    uint8_t deviceFpBin[32];
    nabto::test::fromHex(clientFp, clientFpBin);
    nabto::test::fromHex(deviceFp, deviceFpBin);
    nabto::test::Spake2Client cli(password, clientFpBin, deviceFpBin);
    std::vector<uint8_t> T;
    BOOST_TEST(cli.calculateT(T) == 0);

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    size_t handled = 0;
    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            handled++;
            BOOST_TEST(nabto_device_password_authentication_request_set_password(req, password.c_str()) == NABTO_DEVICE_EC_OK);
            nabto_device_password_authentication_request_free(req);
            nabto_device_listener_new_password_authentication_request(td.passListener_, td.passFut_, &td.passReq_);
            nabto_device_future_set_callback(td.passFut_, &nabto::test::TestDevice::pass_request_callback, &td);
        }
    });

    auto step1Payload = [&](const std::string& user) {
        nlohmann::json root;
        root["Username"] = user;
        root["T"] = nlohmann::json::binary(T);
        return nlohmann::json::to_cbor(root);
    };

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    uint16_t status = 0;

    // Authenticate as john.
    auto payload = step1Payload(username);
    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload.data(), payload.size()) == NABTO_DEVICE_EC_OK);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 201);
    uint8_t* respPayload;
    size_t len;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, (void**)&respPayload, &len) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(cli.calculateK(respPayload, len) == 0);
    BOOST_TEST(cli.calculateKey());
    std::array<uint8_t, 32> req2Key;
    BOOST_TEST(nabto::test::Spake2Client::sha256(cli.key_.data(), cli.key_.size(), req2Key.data()) == 0);
    std::array<uint8_t, 32> req2KeyHash;
    BOOST_TEST(nabto::test::Spake2Client::sha256(req2Key.data(), req2Key.size(), req2KeyHash.data()) == 0);
    nabto_device_virtual_coap_request_free(req);

    // Step 1 alone neither authenticates the connection nor sets its username.
    NabtoDeviceConnectionRef ref = nabto_device_connection_get_connection_ref(conn);
    char* authUsername = NULL;
    BOOST_TEST(!nabto_device_connection_is_password_authenticated(td.device_, ref));
    BOOST_TEST(nabto_device_connection_get_password_authentication_username(td.device_, ref, &authUsername) == NABTO_DEVICE_EC_INVALID_STATE);

    req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth2Path);
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_OCTET_STREAM) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, req2KeyHash.data(), req2KeyHash.size()) == NABTO_DEVICE_EC_OK);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 201);
    nabto_device_virtual_coap_request_free(req);

    auto checkAuthenticatedAsJohn = [&]() {
        BOOST_TEST(nabto_device_connection_is_password_authenticated(td.device_, ref));
        char* u = NULL;
        BOOST_TEST(nabto_device_connection_get_password_authentication_username(td.device_, ref, &u) == NABTO_DEVICE_EC_OK);
        BOOST_REQUIRE(u != NULL);
        BOOST_TEST(std::string(u) == username);
        nabto_device_string_free(u);
    };
    checkAuthenticatedAsJohn();

    // Starting over as another user, here without knowing that user's
    // password, leaves the connection authenticated as john.
    payload = step1Payload("admin");
    req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload.data(), payload.size()) == NABTO_DEVICE_EC_OK);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 201);
    nabto_device_virtual_coap_request_free(req);
    BOOST_TEST(handled == 2u);
    checkAuthenticatedAsJohn();

    // The key of the new exchange belongs to admin, the key confirmation from
    // john's exchange is rejected.
    req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth2Path);
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_OCTET_STREAM) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, req2KeyHash.data(), req2KeyHash.size()) == NABTO_DEVICE_EC_OK);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 401);
    nabto_device_virtual_coap_request_free(req);
    checkAuthenticatedAsJohn();

    nabto_device_future_free(fut);
}

BOOST_AUTO_TEST_CASE(coap_pwd_auth_step1_is_rate_limited)
{
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const std::string username = "john";
    const std::string password = "FFzeqrpJTVF4";
    const char* auth1Path = "/p2p/pwd-auth/1";

    uint8_t clientFpBin[32];
    uint8_t deviceFpBin[32];

    nabto::test::fromHex(clientFp, clientFpBin);
    nabto::test::fromHex(deviceFp, deviceFpBin);
    nabto::test::Spake2Client cli(password, clientFpBin, deviceFpBin);
    std::vector<uint8_t> T;
    BOOST_TEST(cli.calculateT(T) == 0);

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    // The password handler is where the expensive key computation starts.
    size_t handled = 0;
    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            handled++;
            BOOST_TEST(nabto_device_password_authentication_request_set_password(req, password.c_str()) == NABTO_DEVICE_EC_OK);
            nabto_device_password_authentication_request_free(req);
            nabto_device_listener_new_password_authentication_request(td.passListener_, td.passFut_, &td.passReq_);
            nabto_device_future_set_callback(td.passFut_, &nabto::test::TestDevice::pass_request_callback, &td);
        }
    });

    nlohmann::json root;
    root["Username"] = username;
    root["T"] = nlohmann::json::binary(T);
    auto payload = nlohmann::json::to_cbor(root);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    size_t created = 0;
    size_t tooManyRequests = 0;
    const size_t requests = 30;
    for (size_t i = 0; i < requests; i++) {
        NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);
        BOOST_REQUIRE(req != NULL);
        BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);
        BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload.data(), payload.size()) == NABTO_DEVICE_EC_OK);
        nabto_device_virtual_coap_request_execute(req, fut);
        BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);

        uint16_t status = 0;
        BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
        if (status == 201) {
            created++;
        } else {
            BOOST_TEST(status == 429);
            tooManyRequests++;
        }
        nabto_device_virtual_coap_request_free(req);
    }
    nabto_device_future_free(fut);

    // One token is spent per step 1 request, and the bucket holds 10 tokens
    // which are refilled one per second. The requests take far less than that.
    BOOST_TEST(created == handled);
    BOOST_TEST(created > 0u);
    BOOST_TEST(created <= 10u);
    BOOST_TEST(tooManyRequests == requests - created);
}

BOOST_AUTO_TEST_CASE(coap_pwd_auth_step1_malformed_requests_do_not_spend_tokens)
{
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const char* auth1Path = "/p2p/pwd-auth/1";

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        (void)ec;
        (void)req;
    });

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    for (size_t i = 0; i < 30; i++) {
        // No content format, the request is rejected before the key computation.
        NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);
        BOOST_REQUIRE(req != NULL);
        nabto_device_virtual_coap_request_execute(req, fut);
        BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
        uint16_t status = 0;
        BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
        // 4.15 Unsupported Content Format, never 4.29 Too Many Requests.
        BOOST_TEST(status == 415);
        nabto_device_virtual_coap_request_free(req);
    }
    nabto_device_future_free(fut);
}

// A password authentication request whose CBOR payload is not a map is
// rejected. It used to be read as a map anyway.
BOOST_AUTO_TEST_CASE(coap_pwd_auth_step1_payload_not_a_map)
{
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const char* auth1Path = "/p2p/pwd-auth/1";

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    bool called = false;
    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            called = true;
            nabto_device_password_authentication_request_free(req);
        }
    });

    // The CBOR unsigned integer 1.
    const uint8_t payload[] = { 0x01 };

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, auth1Path);
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload, sizeof(payload)) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);

    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
    uint16_t status = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 400);
    BOOST_TEST(!called);

    nabto_device_virtual_coap_request_free(req);
    nabto_device_future_free(fut);
}

BOOST_AUTO_TEST_CASE(coap_get_endpoints)
{
    const char* coapPath = "/p2p/endpoints";

    nabto::test::TestDevice td;
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_start(td.device_, fut);
    nabto_device_future_wait(fut);

    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, coapPath);

    BOOST_TEST((req != NULL));


    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    nabto_device_future_free(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    nabto_device_virtual_coap_request_free(req);
}

BOOST_AUTO_TEST_CASE(coap_post_rendezvous)
{
    const char* coapPath = "/p2p/rendezvous";

    nabto::test::TestDevice td;
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);

    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, coapPath);

    BOOST_TEST((req != NULL));


    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_wait(fut);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);

    nabto_device_future_free(fut);

    uint16_t status;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 400); // Rendezvous not available on virtual connection

    nabto_device_virtual_coap_request_free(req);
}

// The device application frees a CoAP request without answering it. A real
// connection gets a 500 response, the virtual request was never resolved.
BOOST_AUTO_TEST_CASE(server_frees_coap_request_without_response, *boost::unit_test::timeout(60))
{
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            nabto_device_coap_request_free(req);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/hello/world");
    BOOST_REQUIRE(req != NULL);
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDeviceError ec = nabto_device_future_timed_wait(fut, 2000);
    BOOST_TEST(ec == NABTO_DEVICE_EC_OK);
    if (ec == NABTO_DEVICE_EC_OK) {
        uint16_t status = 0;
        BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
        BOOST_TEST(status == 500);
    }

    // Freeing the client request resolves the future if it is outstanding.
    nabto_device_virtual_coap_request_free(req);
    nabto_device_future_wait(fut);
    nabto_device_future_free(fut);
}

// The virtual connection is freed while the application is looking up the
// password for a password authentication request. Setting the password
// afterwards wrote the key into the freed connection.
BOOST_AUTO_TEST_CASE(coap_pwd_auth_connection_freed_before_password, *boost::unit_test::timeout(60))
{
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    const std::string deviceFp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    const std::string password = "FFzeqrpJTVF4";

    uint8_t clientFpBin[32];
    uint8_t deviceFpBin[32];
    nabto::test::fromHex(clientFp, clientFpBin);
    nabto::test::fromHex(deviceFp, deviceFpBin);
    nabto::test::Spake2Client cli(password, clientFpBin, deviceFpBin);
    std::vector<uint8_t> T;
    BOOST_TEST(cli.calculateT(T) == 0);

    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection(deviceFp, clientFp);

    std::promise<NabtoDevicePasswordAuthenticationRequest*> received;
    td.setupPassAuth([&](NabtoDeviceError ec, NabtoDevicePasswordAuthenticationRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            received.set_value(req);
        }
    });

    nlohmann::json root;
    root["Username"] = "john";
    root["T"] = nlohmann::json::binary(T);
    auto payload = nlohmann::json::to_cbor(root);

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_POST, "/p2p/pwd-auth/1");
    BOOST_REQUIRE(req != NULL);
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(req, NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_coap_request_set_payload(req, payload.data(), payload.size()) == NABTO_DEVICE_EC_OK);
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);

    NabtoDevicePasswordAuthenticationRequest* passReq = received.get_future().get();

    // The client goes away before the password is known.
    nabto_device_virtual_coap_request_free(req);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_STOPPED);
    nabto_device_virtual_connection_free(conn);
    td.connection_ = NULL;

    nabto_device_password_authentication_request_set_password(passReq, password.c_str());
    nabto_device_password_authentication_request_free(passReq);
    nabto_device_future_free(fut);
}

// Executing a request again replaced the first core request, which was
// leaked.
BOOST_AUTO_TEST_CASE(execute_coap_twice, *boost::unit_test::timeout(60))
{
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/hello/world");
    BOOST_REQUIRE(req != NULL);
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);

    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_INVALID_STATE);

    // The first response is still available.
    uint16_t status = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(status == 205);

    nabto_device_virtual_coap_request_free(req);
    nabto_device_future_free(fut);
}

// The future given to close was never resolved.
BOOST_AUTO_TEST_CASE(connection_close_resolves_future, *boost::unit_test::timeout(60))
{
    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_connection_close(conn, fut);
    BOOST_TEST(nabto_device_future_timed_wait(fut, 2000) == NABTO_DEVICE_EC_NOT_IMPLEMENTED);
    nabto_device_future_free(fut);
}

BOOST_AUTO_TEST_CASE(fingerprints_must_be_64_hex_characters)
{
    const std::string fp = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    nabto::test::TestDevice td;
    NabtoDeviceVirtualConnection* conn = td.makeConnection();
    BOOST_TEST(nabto_device_virtual_connection_set_client_fingerprint(conn, fp.c_str()) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_connection_set_device_fingerprint(conn, fp.c_str()) == NABTO_DEVICE_EC_OK);
    BOOST_TEST(nabto_device_virtual_connection_set_client_fingerprint(conn, fp.substr(1).c_str()) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_virtual_connection_set_device_fingerprint(conn, fp.substr(1).c_str()) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    std::string notHex = fp;
    notHex[0] = 'x';
    BOOST_TEST(nabto_device_virtual_connection_set_client_fingerprint(conn, notHex.c_str()) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
    BOOST_TEST(nabto_device_virtual_connection_set_device_fingerprint(conn, notHex.c_str()) == NABTO_DEVICE_EC_INVALID_ARGUMENT);
}

// A request and a response without payload or content format behave as on
// a real connection, and the getters return NO_DATA as documented.
BOOST_AUTO_TEST_CASE(coap_without_payload_or_content_format, *boost::unit_test::timeout(60))
{
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            void* payload = NULL;
            size_t payloadLength = 0;
            BOOST_TEST(nabto_device_coap_request_get_payload(req, &payload, &payloadLength) != NABTO_DEVICE_EC_OK);
            uint16_t cf = 0;
            BOOST_TEST(nabto_device_coap_request_get_content_format(req, &cf) != NABTO_DEVICE_EC_OK);
            nabto_device_coap_response_set_code(req, 205);
            nabto_device_coap_response_ready(req);
            nabto_device_coap_request_free(req);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, "/hello/world");
    BOOST_REQUIRE(req != NULL);
    NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
    nabto_device_virtual_coap_request_execute(req, fut);
    BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);

    uint16_t cf = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_content_format(req, &cf) == NABTO_DEVICE_EC_NO_DATA);
    void* payload = NULL;
    size_t payloadLength = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, &payload, &payloadLength) == NABTO_DEVICE_EC_NO_DATA);

    nabto_device_virtual_coap_request_free(req);
    nabto_device_future_free(fut);
}

// Setting the response payload again, or sending an error response after
// setting it, leaked the first payload.
BOOST_AUTO_TEST_CASE(coap_response_payload_replaced, *boost::unit_test::timeout(60))
{
    nabto::test::TestDevice td;
    td.setupCoapEndpoint([&](NabtoDeviceError ec, NabtoDeviceCoapRequest* req) {
        if (ec == NABTO_DEVICE_EC_OK) {
            const char* name = nabto_device_coap_request_get_parameter(req, "name");
            nabto_device_coap_response_set_payload(req, "first", 5);
            if (std::string(name) == "error") {
                nabto_device_coap_error_response(req, 400, "bad");
            } else {
                nabto_device_coap_response_set_payload(req, "second", 6);
                nabto_device_coap_response_set_code(req, 205);
                nabto_device_coap_response_ready(req);
            }
            nabto_device_coap_request_free(req);
        }
    });
    NabtoDeviceVirtualConnection* conn = td.makeConnection();

    auto check = [&](const char* path, uint16_t expectStatus, const std::string& expectPayload) {
        NabtoDeviceVirtualCoapRequest* req = nabto_device_virtual_coap_request_new(conn, NABTO_DEVICE_COAP_GET, path);
        BOOST_REQUIRE(req != NULL);
        NabtoDeviceFuture* fut = nabto_device_future_new(td.device_);
        nabto_device_virtual_coap_request_execute(req, fut);
        BOOST_TEST(nabto_device_future_wait(fut) == NABTO_DEVICE_EC_OK);
        uint16_t status = 0;
        BOOST_TEST(nabto_device_virtual_coap_request_get_response_status_code(req, &status) == NABTO_DEVICE_EC_OK);
        BOOST_TEST(status == expectStatus);
        void* payload = NULL;
        size_t payloadLength = 0;
        BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(req, &payload, &payloadLength) == NABTO_DEVICE_EC_OK);
        BOOST_TEST(std::string((const char*)payload, payloadLength) == expectPayload);
        nabto_device_virtual_coap_request_free(req);
        nabto_device_future_free(fut);
    };
    check("/hello/ok", 205, "second");
    check("/hello/error", 400, "bad");
}

BOOST_AUTO_TEST_SUITE_END()
