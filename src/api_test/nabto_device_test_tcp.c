#include <nabto/nabto_device_test.h>

#include <api/nabto_device_defines.h>
#include <api/nabto_device_error.h>
#include <api/nabto_device_future.h>

#include <platform/np_allocator.h>
#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_logging.h>
#include <platform/np_tcp_wrapper.h>

#define LOG NABTO_LOG_MODULE_TEST


static uint8_t sendBuffer[] = {1,2,3,4};

struct tcp_test {
    struct nabto_device_future* fut;
    struct np_tcp tcp;
    struct np_event_queue eq;
    struct np_tcp_socket* sock;
    struct np_completion_event completionEvent;
    struct np_ip_address ip;
    uint16_t port;
    struct np_event* timeoutEvent;
    uint8_t readBuffer[4];
    size_t readLength;
    size_t bytesRead;
    // Held until the test has ended, and by the outstanding operation.
    struct np_ref ref;
};

static void create_destroy_test(struct tcp_test* t);
static void echo_start_read(struct tcp_test* t);
static void tcp_echo_init(struct tcp_test* t);
static void echo_socket_connected(np_error_code ec, void* userData);


static void test_release(struct np_ref* ref)
{
    struct tcp_test* t = np_ref_container(ref, struct tcp_test, ref);
    np_completion_event_deinit(&t->completionEvent);
    if (t->timeoutEvent != NULL) {
        np_event_queue_destroy_event(&t->eq, t->timeoutEvent);
    }
    np_free(t);
}

/**
 * End the test. Destroying the socket resolves an outstanding operation, the
 * test is freed when its callback has run.
 */
static void resolve_and_free_test(struct tcp_test* t, np_error_code ec)
{
    nabto_device_future_resolve(t->fut, nabto_device_error_core_to_api(ec));
    if (t->timeoutEvent != NULL) {
        np_event_queue_cancel_event(&t->eq, t->timeoutEvent);
    }
    if (t->sock != NULL) {
        np_tcp_destroy(&t->tcp, t->sock);
        t->sock = NULL;
    }
    np_ref_put(&t->ref);
}

static void start_test(struct tcp_test* t, struct nabto_device_context* dev, const char* ip, uint16_t port);

static void timeout(void* data)
{
    struct tcp_test* t = data;
    NABTO_LOG_ERROR(LOG, "TCP test took too long, aborting test.");
    np_tcp_abort(&t->tcp, t->sock);
}


void NABTO_DEVICE_API
nabto_device_test_tcp(NabtoDevice* device, const char* ip, uint16_t port, NabtoDeviceFuture* future)
{
    struct nabto_device_future* fut = (struct nabto_device_future*)future;
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    struct tcp_test* t = np_calloc(1, sizeof(struct tcp_test));
    nabto_device_future_reset(fut);
    if (t == NULL) {
        nabto_device_future_resolve(fut, NABTO_DEVICE_EC_OUT_OF_MEMORY);
        return;
    }

    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_ref_init(&t->ref, &dev->pl.refTracker, &test_release);
    t->fut = fut;
    start_test(t, dev, ip, port);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
}

void start_test(struct tcp_test* t, struct nabto_device_context* dev, const char* ip, uint16_t port)
{
    if (!np_ip_address_read_v4(ip, &t->ip))
    {
        resolve_and_free_test(t, NABTO_EC_INVALID_ARGUMENT);
        return;
    }

    t->port = port;
    t->tcp = dev->pl.tcp;
    t->eq = dev->pl.eq;

    np_error_code ec = np_completion_event_init(&dev->pl.eq, &t->completionEvent, NULL, NULL, &t->ref);
    if (ec != NABTO_EC_OK) {
        resolve_and_free_test(t, ec);
        return;
    }

    ec = np_event_queue_create_event(&t->eq, timeout, t, &t->timeoutEvent);
    if (ec != NABTO_EC_OK) {
        resolve_and_free_test(t, ec);
        return;
    }

    // set a 5 seconds timeout on the test.
    np_event_queue_post_timed_event(&t->eq, t->timeoutEvent, 5000);

    create_destroy_test(t);
}


/**
 * TCP Create destroy test
 *
 * Create a tcp socket and destroy it.
 */

static void create_destroy_test_done(struct tcp_test* t) {
    // run the echo test
    NABTO_LOG_INFO(LOG, "TCP Create Destroy test passed");
    tcp_echo_init(t);
}

static void create_destroy_test(struct tcp_test* t)
{
    np_error_code ec = np_tcp_create(&t->tcp, &t->sock);
    if (ec != NABTO_EC_OK) {
        resolve_and_free_test(t, ec);
        return;
    }
    np_tcp_destroy(&t->tcp, t->sock);
    t->sock = NULL;
    create_destroy_test_done(t);
}

/**
 * Tcp RST test
 *
 * Create socket, connect to unknown host, match NABTO_EC_ABORTED, destroy socket.
 */

void rst_test_done(struct tcp_test* t) {
    NABTO_LOG_INFO(LOG, "TCP RST test passed");
    resolve_and_free_test(t, NABTO_EC_OK);
}

void tcp_rst_connected(np_error_code ec, void* userData)
{
    struct tcp_test* t = userData;
    if (ec == NABTO_EC_ABORTED) {
        rst_test_done(t);
        return;
    }
    NABTO_LOG_ERROR(LOG, "Expected %s got, %s", np_error_code_to_string(NABTO_EC_ABORTED), np_error_code_to_string(ec));
    resolve_and_free_test(t, NABTO_EC_FAILED);
    return;
}

void tcp_rst_test(struct tcp_test* t)
{
    np_error_code ec = np_tcp_create(&t->tcp, &t->sock);
    if (ec != NABTO_EC_OK) {
        NABTO_LOG_ERROR(LOG, "Could not create tcp socket.");
        resolve_and_free_test(t, ec);
        return;
    }
    np_completion_event_reinit(&t->completionEvent, &tcp_rst_connected, t);

    // assume the port
    uint16_t nonListeningPort = t->port + 1;

    np_tcp_async_connect(&t->tcp, t->sock, &t->ip, nonListeningPort, &t->completionEvent);
}

/**
 * Tcp connect and echo test
 */

void echo_test_done(struct tcp_test* t)
{
    // run the tcp rst test
    NABTO_LOG_INFO(LOG, "TCP Echo test done");
    // The RST test uses a socket of its own.
    np_tcp_destroy(&t->tcp, t->sock);
    t->sock = NULL;
    tcp_rst_test(t);
}

static void tcp_echo_init(struct tcp_test* t)
{
    np_error_code ec = np_tcp_create(&t->tcp, &t->sock);
    if (ec != NABTO_EC_OK) {
        resolve_and_free_test(t, ec);
        return;
    }

    np_completion_event_reinit(&t->completionEvent, &echo_socket_connected, t);
    if (ec != NABTO_EC_OK) {
        resolve_and_free_test(t, ec);
        return;
    }

    np_tcp_async_connect(&t->tcp, t->sock, &t->ip, t->port, &t->completionEvent);
}


static void echo_data_ready(np_error_code ec, void* data)
{
    struct tcp_test* t = data;
    if (ec) {
        resolve_and_free_test(t, ec);
        return;
    }
    t->bytesRead += t->readLength;
    if (t->bytesRead > sizeof(t->readBuffer)) {
        NABTO_LOG_ERROR(LOG, "The amount of data read is larger than the size of the buffer.");
        resolve_and_free_test(t, NABTO_EC_INVALID_STATE);
        return;
    }
    if (t->bytesRead < sizeof(t->readBuffer)) {
        echo_start_read(t);
        return;
    }

    // else all data is read
    if (memcmp(t->readBuffer, sendBuffer, sizeof(sendBuffer)) != 0) {
        NABTO_LOG_ERROR(LOG, "Received TCP data does not match the data sent.");
        resolve_and_free_test(t, NABTO_EC_INVALID_STATE);
        return;
    }

    echo_test_done(t);
}

static void echo_start_read(struct tcp_test* t)
{
    np_completion_event_reinit(&t->completionEvent, &echo_data_ready, t);
    size_t totalReadLength = sizeof(sendBuffer);
    size_t missingReadLength = totalReadLength - t->bytesRead;
    uint8_t* readBufferCurrent = t->readBuffer + t->bytesRead;
    np_tcp_async_read(&t->tcp, t->sock, readBufferCurrent, missingReadLength, &t->readLength, &t->completionEvent);
}

static void echo_data_sent(np_error_code ec, void* data)
{
    struct tcp_test* t = data;
    if (ec) {
        resolve_and_free_test(t, ec);
        return;
    }
    echo_start_read(t);
}

static void echo_socket_connected(np_error_code ec, void* data)
{
    struct tcp_test* t = data;
    if (ec) {
        resolve_and_free_test(t, ec);
        return;
    }
    np_completion_event_reinit(&t->completionEvent, &echo_data_sent, t);
    np_tcp_async_write(&t->tcp, t->sock, sendBuffer, sizeof(sendBuffer), &t->completionEvent);

}
