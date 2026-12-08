#include <nabto/nabto_device.h>
#include <nabto/nabto_device_experimental.h>

#include <apps/common/string_file.h>
#include <gopt/gopt.h>
#include <modules/fs/posix/nm_fs_posix.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * Simple udp tunnel device. It offers udp services on its network, given with
 * --service, to clients through udp tunnels. See README.md for a walk-through
 * with the simple udp tunnel client of the client SDK.
 *
 * Like the other examples the device attaches to the basestation, announces
 * itself with mDNS and accepts the server connect token "demosct". With
 * --offline it does neither, clients then reach it with a direct candidate on
 * its local port. When it is ready it prints the lines "LocalPort: <port>" and
 * "Fingerprint: <hex>" followed by "READY".
 *
 * Like the other examples it keeps its private key in the file device.key in
 * the current directory. The key is created the first time the device starts
 * there, so the fingerprint stays the same from then on.
 *
 * It allows every authorization request, except GetService and Connect for
 * the services given with the test option --deny, so any client which can
 * reach it can use its services. A real device decides with its IAM policies,
 * see the tcp tunnel device app.
 *
 * Udp tunnels are an experimental feature, see nabto_device_experimental.h.
 * The interop test of the client SDK uses this device, which is what the
 * test options are for.
 */

#define NEWLINE "\n"
#define MAX_LIST 16

enum {
    OPTION_HELP = 1,
    OPTION_PRODUCT_ID,
    OPTION_DEVICE_ID,
    OPTION_LOCAL_PORT,
    OPTION_OFFLINE,
    OPTION_LOG_LEVEL,
    OPTION_SERVICE,
    OPTION_DENY,
    OPTION_FLOW_LIMIT,
    OPTION_IDLE_TIMEOUT,
    OPTION_MAX_DATAGRAM_SIZE,
    OPTION_FRAGMENT_THRESHOLD
};

struct service {
    char id[64];
    char type[64];
    char host[64];
    uint16_t port;
};

struct flow_limit {
    char type[64];
    size_t limit;
};

struct args {
    const char* productId;
    const char* deviceId;
    uint16_t localPort;
    // No basestation and no mDNS, clients use a direct candidate.
    bool offline;
    const char* logLevel;
    struct service services[MAX_LIST];
    size_t servicesSize;
    const char* deny[MAX_LIST];
    size_t denySize;
    struct flow_limit flowLimits[MAX_LIST];
    size_t flowLimitsSize;
    // 0 keeps the default.
    uint32_t idleTimeout;
    // 0 keeps the default.
    size_t maxDatagramSize;
    // 0 keeps the default.
    size_t fragmentThreshold;
};

static const char* keyFile = "device.key";
static const char* sct = "demosct";

static NabtoDevice* device = NULL;
static NabtoDeviceListener* eventListener = NULL;
static NabtoDeviceFuture* eventFuture = NULL;
static NabtoDeviceEvent event = 0;
// Set by the signal handler, the main loop closes the device.
static volatile sig_atomic_t interrupted = 0;

static void signal_handler(int s);
static bool load_or_create_private_key(void);
static void wait_for_device_event(void);
static void device_event(NabtoDeviceFuture* future, NabtoDeviceError ec, void* data);
static bool parse_args(int argc, char** argv, struct args* args);
static void print_help(const char* name);
static bool parse_service(const char* s, struct service* service);
static bool parse_flow_limit(const char* s, struct flow_limit* limit);
static bool is_allowed(NabtoDeviceAuthorizationRequest* request, struct args* args);

int main(int argc, char** argv)
{
    struct args args;
    if (!parse_args(argc, argv, &args)) {
        print_help(argv[0]);
        return 1;
    }

    NabtoDeviceError ec = NABTO_DEVICE_EC_OK;
    NabtoDeviceFuture* future = NULL;
    NabtoDeviceListener* authorizationListener = NULL;
    NabtoDeviceAuthorizationRequest* authorizationRequest = NULL;
    char* fingerprint = NULL;
    int status = 1;

    device = nabto_device_new();
    if (device == NULL) {
        printf("Could not create the device" NEWLINE);
        return 1;
    }
    future = nabto_device_future_new(device);
    authorizationListener = nabto_device_listener_new(device);
    eventListener = nabto_device_listener_new(device);
    eventFuture = nabto_device_future_new(device);
    if (future == NULL || authorizationListener == NULL || eventListener == NULL || eventFuture == NULL) {
        printf("Could not allocate resources" NEWLINE);
        goto cleanup;
    }

    if (!load_or_create_private_key()) {
        goto cleanup;
    }

    if (nabto_device_set_product_id(device, args.productId) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_device_id(device, args.deviceId) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_local_port(device, args.localPort) != NABTO_DEVICE_EC_OK ||
        // A free p2p port, such that several devices can run at a time.
        nabto_device_set_p2p_port(device, 0) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_basestation_attach(device, !args.offline) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_log_level(device, args.logLevel) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_log_std_out_callback(device) != NABTO_DEVICE_EC_OK) {
        printf("Could not configure the device" NEWLINE);
        goto cleanup;
    }

    if (!args.offline) {
        ec = nabto_device_add_server_connect_token(device, sct);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not add the server connect token. %s" NEWLINE, nabto_device_error_get_message(ec));
            goto cleanup;
        }
        nabto_device_enable_mdns(device);
    }

    for (size_t i = 0; i < args.servicesSize; i++) {
        struct service* s = &args.services[i];
        ec = nabto_device_add_udp_tunnel_service(device, s->id, s->type, s->host, s->port);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not add the udp tunnel service %s. %s" NEWLINE, s->id, nabto_device_error_get_message(ec));
            goto cleanup;
        }
    }
    for (size_t i = 0; i < args.flowLimitsSize; i++) {
        ec = nabto_device_limit_udp_tunnel_flows(device, args.flowLimits[i].type, args.flowLimits[i].limit);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not limit the udp tunnel flows. %s" NEWLINE, nabto_device_error_get_message(ec));
            goto cleanup;
        }
    }

    if (args.idleTimeout != 0) {
        ec = nabto_device_set_udp_tunnel_idle_timeout(device, args.idleTimeout);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not set the udp tunnel idle timeout. %s" NEWLINE, nabto_device_error_get_message(ec));
            goto cleanup;
        }
    }

    if (args.maxDatagramSize != 0) {
        ec = nabto_device_set_udp_tunnel_max_datagram_size(device, args.maxDatagramSize);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not set the udp tunnel MaxDatagramSize. %s" NEWLINE, nabto_device_error_get_message(ec));
            goto cleanup;
        }
    }

    if (args.fragmentThreshold != 0) {
        ec = nabto_device_set_udp_tunnel_fragment_threshold(device, args.fragmentThreshold);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not set the udp tunnel fragment threshold. %s" NEWLINE, nabto_device_error_get_message(ec));
            goto cleanup;
        }
    }

    ec = nabto_device_device_events_init_listener(device, eventListener);
    if (ec != NABTO_DEVICE_EC_OK) {
        printf("Could not init the device event listener. %s" NEWLINE, nabto_device_error_get_message(ec));
        goto cleanup;
    }
    wait_for_device_event();

    nabto_device_start(device, future);
    ec = nabto_device_future_wait(future);
    if (ec != NABTO_DEVICE_EC_OK) {
        printf("Could not start the device. %s" NEWLINE, nabto_device_error_get_message(ec));
        goto cleanup;
    }

    uint16_t localPort = 0;
    if (nabto_device_get_local_port(device, &localPort) != NABTO_DEVICE_EC_OK ||
        nabto_device_get_device_fingerprint(device, &fingerprint) != NABTO_DEVICE_EC_OK) {
        printf("Could not read the local port or the fingerprint" NEWLINE);
        goto cleanup;
    }

    signal(SIGINT, &signal_handler);
    signal(SIGTERM, &signal_handler);

    ec = nabto_device_authorization_request_init_listener(device, authorizationListener);
    if (ec != NABTO_DEVICE_EC_OK) {
        printf("Could not init the authorization request listener. %s" NEWLINE, nabto_device_error_get_message(ec));
        goto cleanup;
    }

    printf("LocalPort: %u" NEWLINE, localPort);
    printf("Fingerprint: %s" NEWLINE, fingerprint);
    printf("READY" NEWLINE);
    fflush(stdout);

    // A signal ends the loop after the request at hand, also when requests
    // keep coming.
    while (!interrupted) {
        nabto_device_listener_new_authorization_request(authorizationListener, future, &authorizationRequest);
        // The timeout lets the loop see a signal.
        while ((ec = nabto_device_future_timed_wait(future, 200)) == NABTO_DEVICE_EC_FUTURE_NOT_RESOLVED && !interrupted) {
        }
        if (ec == NABTO_DEVICE_EC_FUTURE_NOT_RESOLVED) {
            // Interrupted while waiting. Stopping the listener resolves the
            // future, with a request if one came in meanwhile.
            nabto_device_listener_stop(authorizationListener);
            ec = nabto_device_future_wait(future);
        }
        if (ec != NABTO_DEVICE_EC_OK) {
            break;
        }
        nabto_device_authorization_request_verdict(authorizationRequest, !interrupted && is_allowed(authorizationRequest, &args));
        nabto_device_authorization_request_free(authorizationRequest);
        authorizationRequest = NULL;
    }
    if (interrupted) {
        NabtoDeviceFuture* closeFuture = nabto_device_future_new(device);
        if (closeFuture != NULL) {
            nabto_device_close(device, closeFuture);
            nabto_device_future_wait(closeFuture);
            nabto_device_future_free(closeFuture);
        }
    }
    status = 0;

cleanup:
    nabto_device_stop(device);
    nabto_device_string_free(fingerprint);
    nabto_device_listener_free(authorizationListener);
    nabto_device_listener_free(eventListener);
    nabto_device_future_free(eventFuture);
    nabto_device_future_free(future);
    nabto_device_free(device);
    return status;
}

bool load_or_create_private_key(void)
{
    struct nm_fs fsImpl = nm_fs_posix_get_impl();
    char* privateKey = NULL;
    if (!string_file_exists(&fsImpl, keyFile)) {
        NabtoDeviceError ec = nabto_device_create_private_key(device, &privateKey);
        if (ec != NABTO_DEVICE_EC_OK) {
            printf("Could not create a private key: %s" NEWLINE, nabto_device_error_get_message(ec));
            return false;
        }
        bool saved = string_file_save(&fsImpl, keyFile, privateKey);
        nabto_device_string_free(privateKey);
        privateKey = NULL;
        if (!saved) {
            printf("Could not save the private key to the file %s" NEWLINE, keyFile);
            return false;
        }
    }

    if (!string_file_load(&fsImpl, keyFile, &privateKey)) {
        printf("Could not load the private key from the file %s" NEWLINE, keyFile);
        return false;
    }
    NabtoDeviceError ec = nabto_device_set_private_key(device, privateKey);
    free(privateKey);
    if (ec != NABTO_DEVICE_EC_OK) {
        printf("Could not use the private key in the file %s: %s" NEWLINE, keyFile, nabto_device_error_get_message(ec));
        return false;
    }
    return true;
}

void wait_for_device_event(void)
{
    nabto_device_listener_device_event(eventListener, eventFuture, &event);
    nabto_device_future_set_callback(eventFuture, &device_event, NULL);
}

void device_event(NabtoDeviceFuture* future, NabtoDeviceError ec, void* data)
{
    (void)future; (void)data;
    if (ec != NABTO_DEVICE_EC_OK) {
        // The device is stopped.
        return;
    }
    if (event == NABTO_DEVICE_EVENT_ATTACHED) {
        printf("Attached to the basestation" NEWLINE);
    } else if (event == NABTO_DEVICE_EVENT_DETACHED) {
        printf("Detached from the basestation" NEWLINE);
    } else if (event == NABTO_DEVICE_EVENT_UNKNOWN_FINGERPRINT) {
        printf("The basestation does not know the fingerprint of the device" NEWLINE);
    } else if (event == NABTO_DEVICE_EVENT_WRONG_PRODUCT_ID) {
        printf("The product id does not match the fingerprint of the device" NEWLINE);
    } else if (event == NABTO_DEVICE_EVENT_WRONG_DEVICE_ID) {
        printf("The device id does not match the fingerprint of the device" NEWLINE);
    }
    fflush(stdout);
    wait_for_device_event();
}

void signal_handler(int s)
{
    (void)s;
    // Only async signal safe work here, the main loop closes the device.
    interrupted = 1;
}

void print_help(const char* name)
{
    printf("Usage: %s --product-id=<id> --device-id=<id> --service=<id:type:host:port> [options]" NEWLINE, name);
    printf("  --product-id <id>       Product ID, clients connect with the same." NEWLINE);
    printf("  --device-id <id>        Device ID, clients connect with the same." NEWLINE);
    printf("  --service <id:type:host:port>  Offer the udp service on host:port as a udp tunnel" NEWLINE);
    printf("                          service with the id and type, repeatable, at least one." NEWLINE);
    printf("  --local-port <port>     Local udp port for direct candidates, 0 picks a free" NEWLINE);
    printf("                          port (default 0). The port is printed when ready." NEWLINE);
    printf("  --offline               Do not attach to the basestation and do not use mDNS," NEWLINE);
    printf("                          clients connect with a direct candidate on the local port." NEWLINE);
    printf("  --log-level <level>     error, warn, info or trace (default info)." NEWLINE);
    printf("  --help                  Show this help." NEWLINE);
    printf("Tuning, experimental:" NEWLINE);
    printf("  --idle-timeout <s>      Idle timeout of new flows, 1 to 86400 seconds (default 120)." NEWLINE);
    printf("  --max-datagram-size <n> MaxDatagramSize of new flows, 1 to 65507 bytes (default 2048)." NEWLINE);
    printf("  --fragment-threshold <bytes>  Largest udp payload new flows send in one packet," NEWLINE);
    printf("                          1 to 1423 bytes (default 1024)." NEWLINE);
    printf("Test options, used by the interop test of the client SDK:" NEWLINE);
    printf("  --deny <id>             Deny GetService and Connect for a service, repeatable." NEWLINE);
    printf("  --flow-limit <type:n>   Limit the flows to services of a type, repeatable." NEWLINE);
}

bool is_allowed(NabtoDeviceAuthorizationRequest* request, struct args* args)
{
    const char* action = nabto_device_authorization_request_get_action(request);
    if (strcmp(action, "UdpTunnel:GetService") != 0 && strcmp(action, "UdpTunnel:Connect") != 0) {
        return true;
    }
    size_t attributes = nabto_device_authorization_request_get_attributes_size(request);
    for (size_t i = 0; i < attributes; i++) {
        if (strcmp(nabto_device_authorization_request_get_attribute_name(request, i), "UdpTunnel:ServiceId") != 0) {
            continue;
        }
        const char* serviceId = nabto_device_authorization_request_get_attribute_value(request, i);
        for (size_t j = 0; j < args->denySize; j++) {
            if (strcmp(serviceId, args->deny[j]) == 0) {
                return false;
            }
        }
    }
    return true;
}

/**
 * Copy the text up to the separator into out, return the text after it.
 */
static const char* next_field(const char* s, char separator, char* out, size_t outSize)
{
    const char* end = strchr(s, separator);
    size_t length = end != NULL ? (size_t)(end - s) : strlen(s);
    if (length == 0 || length >= outSize) {
        return NULL;
    }
    memcpy(out, s, length);
    out[length] = 0;
    return end != NULL ? end + 1 : s + length;
}

static bool parse_number(const char* s, unsigned long max, unsigned long* value)
{
    char* end = NULL;
    if (*s == 0) {
        return false;
    }
    unsigned long v = strtoul(s, &end, 10);
    if (*end != 0 || v > max) {
        return false;
    }
    *value = v;
    return true;
}

bool parse_service(const char* s, struct service* service)
{
    char port[16];
    unsigned long value = 0;
    s = next_field(s, ':', service->id, sizeof(service->id));
    if (s != NULL) {
        s = next_field(s, ':', service->type, sizeof(service->type));
    }
    if (s != NULL) {
        s = next_field(s, ':', service->host, sizeof(service->host));
    }
    if (s == NULL ||
        next_field(s, ':', port, sizeof(port)) == NULL ||
        !parse_number(port, 65535, &value)) {
        return false;
    }
    service->port = (uint16_t)value;
    return true;
}

bool parse_flow_limit(const char* s, struct flow_limit* limit)
{
    unsigned long value = 0;
    s = next_field(s, ':', limit->type, sizeof(limit->type));
    if (s == NULL || !parse_number(s, 1000000, &value)) {
        return false;
    }
    limit->limit = value;
    return true;
}

bool parse_args(int argc, char** argv, struct args* args)
{
    const char x1s[] = "h"; const char* x1l[] = { "help", 0 };
    const char x2s[] = "";  const char* x2l[] = { "product-id", 0 };
    const char x3s[] = "";  const char* x3l[] = { "device-id", 0 };
    const char x4s[] = "";  const char* x4l[] = { "local-port", 0 };
    const char x5s[] = "";  const char* x5l[] = { "log-level", 0 };
    const char x6s[] = "";  const char* x6l[] = { "service", 0 };
    const char x7s[] = "";  const char* x7l[] = { "deny", 0 };
    const char x8s[] = "";  const char* x8l[] = { "flow-limit", 0 };
    const char x9s[] = "";  const char* x9l[] = { "idle-timeout", 0 };
    const char x10s[] = ""; const char* x10l[] = { "max-datagram-size", 0 };
    const char x11s[] = ""; const char* x11l[] = { "offline", 0 };
    const char x12s[] = ""; const char* x12l[] = { "fragment-threshold", 0 };

    const struct { int k; int f; const char *s; const char*const* l; } opts[] = {
        { OPTION_HELP, GOPT_NOARG, x1s, x1l },
        { OPTION_PRODUCT_ID, GOPT_ARG, x2s, x2l },
        { OPTION_DEVICE_ID, GOPT_ARG, x3s, x3l },
        { OPTION_LOCAL_PORT, GOPT_ARG, x4s, x4l },
        { OPTION_LOG_LEVEL, GOPT_ARG, x5s, x5l },
        { OPTION_SERVICE, GOPT_ARG | GOPT_REPEAT, x6s, x6l },
        { OPTION_DENY, GOPT_ARG | GOPT_REPEAT, x7s, x7l },
        { OPTION_FLOW_LIMIT, GOPT_ARG | GOPT_REPEAT, x8s, x8l },
        { OPTION_IDLE_TIMEOUT, GOPT_ARG, x9s, x9l },
        { OPTION_MAX_DATAGRAM_SIZE, GOPT_ARG, x10s, x10l },
        { OPTION_OFFLINE, GOPT_NOARG, x11s, x11l },
        { OPTION_FRAGMENT_THRESHOLD, GOPT_ARG, x12s, x12l },
        {0,0,0,0}
    };

    memset(args, 0, sizeof(struct args));
    args->logLevel = "info";

    void* options = gopt_sort(&argc, (const char**)argv, opts);
    bool ok = true;
    const char* value = NULL;
    if (gopt(options, OPTION_HELP)) {
        ok = false;
    }
    if (!gopt_arg(options, OPTION_PRODUCT_ID, &args->productId) ||
        !gopt_arg(options, OPTION_DEVICE_ID, &args->deviceId)) {
        ok = false;
    }
    if (gopt_arg(options, OPTION_LOCAL_PORT, &value)) {
        char* end = NULL;
        unsigned long v = strtoul(value, &end, 10);
        if (*value == '\0' || *end != '\0' || v > 65535) {
            printf("Invalid --local-port %s" NEWLINE, value);
            ok = false;
        } else {
            args->localPort = (uint16_t)v;
        }
    }
    args->offline = gopt(options, OPTION_OFFLINE) > 0;
    gopt_arg(options, OPTION_LOG_LEVEL, &args->logLevel);
    size_t n = gopt(options, OPTION_SERVICE);
    for (size_t i = 0; i < n; i++) {
        if (i >= MAX_LIST || !parse_service(gopt_arg_i(options, OPTION_SERVICE, i), &args->services[i])) {
            printf("Invalid --service %s" NEWLINE, gopt_arg_i(options, OPTION_SERVICE, i));
            ok = false;
            break;
        }
        args->servicesSize = i + 1;
    }
    if (ok && args->servicesSize == 0) {
        printf("At least one --service is needed" NEWLINE);
        ok = false;
    }
    n = gopt(options, OPTION_DENY);
    if (n > MAX_LIST) {
        // A dropped entry would be a service which is allowed.
        printf("At most %d --deny options are supported" NEWLINE, MAX_LIST);
        ok = false;
        n = 0;
    }
    for (size_t i = 0; i < n; i++) {
        args->deny[i] = gopt_arg_i(options, OPTION_DENY, i);
        args->denySize = i + 1;
    }
    n = gopt(options, OPTION_FLOW_LIMIT);
    for (size_t i = 0; i < n; i++) {
        if (i >= MAX_LIST || !parse_flow_limit(gopt_arg_i(options, OPTION_FLOW_LIMIT, i), &args->flowLimits[i])) {
            printf("Invalid --flow-limit %s" NEWLINE, gopt_arg_i(options, OPTION_FLOW_LIMIT, i));
            ok = false;
            break;
        }
        args->flowLimitsSize = i + 1;
    }
    if (gopt_arg(options, OPTION_IDLE_TIMEOUT, &value)) {
        char* end = NULL;
        unsigned long v = strtoul(value, &end, 10);
        if (*value == '\0' || *end != '\0' || v < 1 || v > 86400) {
            printf("Invalid --idle-timeout %s" NEWLINE, value);
            ok = false;
        } else {
            args->idleTimeout = (uint32_t)v;
        }
    }
    if (gopt_arg(options, OPTION_MAX_DATAGRAM_SIZE, &value)) {
        char* end = NULL;
        unsigned long v = strtoul(value, &end, 10);
        if (*value == '\0' || *end != '\0' || v < 1 || v > 65507) {
            printf("Invalid --max-datagram-size %s" NEWLINE, value);
            ok = false;
        } else {
            args->maxDatagramSize = (size_t)v;
        }
    }
    if (gopt_arg(options, OPTION_FRAGMENT_THRESHOLD, &value)) {
        // The device checks the upper bound, it depends on the build.
        char* end = NULL;
        unsigned long v = strtoul(value, &end, 10);
        if (*value == '\0' || *end != '\0' || v < 1 || v > 65535) {
            printf("Invalid --fragment-threshold %s" NEWLINE, value);
            ok = false;
        } else {
            args->fragmentThreshold = (size_t)v;
        }
    }
    // The strings point into argv, so the options can be freed.
    gopt_free(options);
    return ok;
}
