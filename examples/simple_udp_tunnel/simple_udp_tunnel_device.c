#include <nabto/nabto_device.h>
#include <nabto/nabto_device_experimental.h>

#include <gopt/gopt.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * A device which offers udp tunnel services. It is meant for local tests: it
 * does not attach to the basestation, clients reach it with a direct
 * candidate on the local port. When the device is ready it prints the lines
 * "LocalPort: <port>" and "Fingerprint: <hex>" followed by "READY".
 */

#define NEWLINE "\n"
#define MAX_LIST 16

enum {
    OPTION_HELP = 1,
    OPTION_PRODUCT_ID,
    OPTION_DEVICE_ID,
    OPTION_LOCAL_PORT,
    OPTION_LOG_LEVEL
};

struct args {
    const char* productId;
    const char* deviceId;
    uint16_t localPort;
    const char* logLevel;
};

static NabtoDevice* device = NULL;

static void signal_handler(int s);
static bool parse_args(int argc, char** argv, struct args* args);
static void print_help(const char* name);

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
    char* privateKey = NULL;
    char* fingerprint = NULL;
    int status = 1;

    device = nabto_device_new();
    future = nabto_device_future_new(device);
    authorizationListener = nabto_device_listener_new(device);
    if (device == NULL || future == NULL || authorizationListener == NULL) {
        printf("Could not allocate resources" NEWLINE);
        goto cleanup;
    }

    if (nabto_device_create_private_key(device, &privateKey) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_private_key(device, privateKey) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_product_id(device, args.productId) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_device_id(device, args.deviceId) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_local_port(device, args.localPort) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_basestation_attach(device, false) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_log_level(device, args.logLevel) != NABTO_DEVICE_EC_OK ||
        nabto_device_set_log_std_out_callback(device) != NABTO_DEVICE_EC_OK) {
        printf("Could not configure the device" NEWLINE);
        goto cleanup;
    }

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

    while (true) {
        nabto_device_listener_new_authorization_request(authorizationListener, future, &authorizationRequest);
        ec = nabto_device_future_wait(future);
        if (ec != NABTO_DEVICE_EC_OK) {
            break;
        }
        nabto_device_authorization_request_verdict(authorizationRequest, true);
        nabto_device_authorization_request_free(authorizationRequest);
        authorizationRequest = NULL;
    }
    status = 0;

cleanup:
    nabto_device_stop(device);
    nabto_device_string_free(privateKey);
    nabto_device_string_free(fingerprint);
    nabto_device_listener_free(authorizationListener);
    nabto_device_future_free(future);
    nabto_device_free(device);
    return status;
}

void signal_handler(int s)
{
    (void)s;
    NabtoDeviceFuture* future = nabto_device_future_new(device);
    nabto_device_close(device, future);
    nabto_device_future_wait(future);
    nabto_device_future_free(future);
    // also stops the authorization listener.
    nabto_device_stop(device);
}

void print_help(const char* name)
{
    printf("Usage: %s --product-id <id> --device-id <id> [options]" NEWLINE, name);
    printf("  --local-port <port>     Local udp port, 0 picks a free port (default 0)." NEWLINE);
    printf("  --log-level <level>     error, warn, info or trace (default info)." NEWLINE);
}

bool parse_args(int argc, char** argv, struct args* args)
{
    const char x1s[] = "h"; const char* x1l[] = { "help", 0 };
    const char x2s[] = "";  const char* x2l[] = { "product-id", 0 };
    const char x3s[] = "";  const char* x3l[] = { "device-id", 0 };
    const char x4s[] = "";  const char* x4l[] = { "local-port", 0 };
    const char x5s[] = "";  const char* x5l[] = { "log-level", 0 };

    const struct { int k; int f; const char *s; const char*const* l; } opts[] = {
        { OPTION_HELP, GOPT_NOARG, x1s, x1l },
        { OPTION_PRODUCT_ID, GOPT_ARG, x2s, x2l },
        { OPTION_DEVICE_ID, GOPT_ARG, x3s, x3l },
        { OPTION_LOCAL_PORT, GOPT_ARG, x4s, x4l },
        { OPTION_LOG_LEVEL, GOPT_ARG, x5s, x5l },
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
        args->localPort = (uint16_t)atoi(value);
    }
    gopt_arg(options, OPTION_LOG_LEVEL, &args->logLevel);
    // The strings point into argv, so the options can be freed.
    gopt_free(options);
    return ok;
}
