#include "udp_tunnel.h"
#include "iam_config.h"
#include "udp_tunnel_services.h"
#include "udp_tunnel_state.h"
#include <apps/common/device_config.h>
#include <apps/common/json_config.h>
#include <apps/common/prompt_stdin.h>
#include <apps/common/random_string.h>
#include <apps/common/string_file.h>
#include <modules/iam/nm_iam_serializer.h>
#include <modules/iam/nm_iam_state.h>

#include <cjson/cJSON.h>
#include <stdio.h>

#if defined(_WIN32)
#define NEWLINE "\r\n"
#else
#define NEWLINE "\n"
#endif

#define DEFAULT_FRIENDLY_NAME "Udp Tunnel"

bool create_state_interactive(struct nm_fs* fsImpl, const char* file);
bool create_state_interactive_custom(struct nm_fs* fsImpl, const char* file);
bool create_state_default(struct nm_fs* fsImpl, const char* file);
bool create_services_interactive(struct nm_fs* fsImpl, const char* file);

static bool prompt_create_device_config(struct udp_tunnel* udpTunnel)
{
    if (string_file_exists(&udpTunnel->fsImpl, udpTunnel->deviceConfigFile)) {

        printf("Not creating a new Product ID and Device ID configuration since they have already been configured in (%s)." NEWLINE, udpTunnel->deviceConfigFile);
    } else {
        printf("No device configuration found. Creating configuration: %s." NEWLINE, udpTunnel->deviceConfigFile);
        if (!create_device_config_interactive(&udpTunnel->fsImpl, udpTunnel->deviceConfigFile)) {
            return false;
        }
    }
    printf(NEWLINE);
    return true;
}

bool udp_tunnel_config_interactive(struct udp_tunnel* udpTunnel) {
    bool createDeviceConfigSuccess = prompt_create_device_config(udpTunnel);
    if (!createDeviceConfigSuccess) {
        return false;
    }

    bool createIamConfig = false;
    if (string_file_exists(&udpTunnel->fsImpl, udpTunnel->iamConfigFile)) {
        printf("The IAM configuration already exists (%s)" NEWLINE, udpTunnel->iamConfigFile);
        createIamConfig = prompt_yes_no("Do you want to recreate it?");
    } else {
        printf("No IAM configuration found. Creating configuration: %s" NEWLINE, udpTunnel->iamConfigFile);
        createIamConfig = true;
    }

    if (createIamConfig) {
        if (!iam_config_create_default(&udpTunnel->fsImpl, udpTunnel->iamConfigFile)) {
            printf("The IAM configuration file %s could not be created." NEWLINE, udpTunnel->iamConfigFile);
            return false;
        }
    }
    printf(NEWLINE);

    bool createIamState = false;

    if (string_file_exists(&udpTunnel->fsImpl, udpTunnel->stateFile)) {
        printf("The IAM State already exists (%s)" NEWLINE, udpTunnel->stateFile);
        createIamState = prompt_yes_no("Do you want to recreate it?");
    } else {
        printf("No IAM state file found. Creating IAM state file: %s" NEWLINE, udpTunnel->stateFile);
        createIamState = true;
    }
    if (createIamState) {
        if (!create_state_interactive(&udpTunnel->fsImpl, udpTunnel->stateFile)) {
            printf("Could not create the IAM state %s" NEWLINE, udpTunnel->stateFile);
            return false;
        }
    }
    printf(NEWLINE);

    bool createServices = false;

    if (string_file_exists(&udpTunnel->fsImpl, udpTunnel->servicesFile)) {
        printf("The Tunnel Services configuration already exists (%s)" NEWLINE, udpTunnel->servicesFile);
        createServices = prompt_yes_no("Do you want to recreate it?");
    } else {
        printf("No Tunnel Services configuration found. Creating configuration file: %s" NEWLINE, udpTunnel->servicesFile);
        createServices = true;
    }
    if (createServices) {
        if (!create_services_interactive(&udpTunnel->fsImpl, udpTunnel->servicesFile)) {
            printf("Could not create the service configuration %s" NEWLINE, udpTunnel->servicesFile);
            return false;
        }
    }
    printf(NEWLINE);

    return true;
}

bool create_state_interactive(struct nm_fs* fsImpl, const char* file)
{
    printf("The IAM State enables pairing modes, and determines what role to assign new users." NEWLINE);
    bool createCustomIam = prompt_yes_no("Do you want to create a custom IAM State?");
    if (createCustomIam) {
        printf("Creating custom iam configuration" NEWLINE);
        return create_state_interactive_custom(fsImpl, file);
    }
    printf("Use default iam" NEWLINE);
    return create_state_default(fsImpl, file);
}

// NOLINTNEXTLINE(misc-no-recursion) recursion is ok since it only happens during interactive setup.
bool create_state_interactive_custom(struct nm_fs* fsImpl, const char* file) {
    const char* roles[] = {"Unpaired", "Guest", "Standard", "Administrator"};
    bool enableLocalInitialPairing = 0;
    bool enableLocalOpenPairing = 0;
    bool enablePasswordInvitePairing = 0;
    bool enablePasswordOpenPairing = 0;
    uint8_t pickedRole = 1; // Default = Guest

    enableLocalInitialPairing = prompt_yes_no("Enable Local Initial Pairing");
    enableLocalOpenPairing = prompt_yes_no("Enable Local Open Pairing");
    enablePasswordInvitePairing = prompt_yes_no("Enable Password Invite Pairing");
    enablePasswordOpenPairing = prompt_yes_no("Enable Password Open Pairing");

    printf(NEWLINE);
    if (!enableLocalInitialPairing && !enablePasswordInvitePairing) {
        printf("Both Local Initial Pairing and Password Invite Pairing modes are disabled. This means it will not be possible to create an Administrator of this device." NEWLINE);
        printf("If IAM management is not needed, this is perfectly fine." NEWLINE);
        if (!prompt_yes_no("Is it ok not to be able to create an Administrator?")) {
            return create_state_interactive_custom(fsImpl, file);
        }
        printf(NEWLINE);
    }

    if (!enableLocalOpenPairing && !enablePasswordOpenPairing) {
        printf("You have not enabled any open pairing modes, however, administrators can still enable these at runtime. If so, new users must be assigned a role." NEWLINE);
    }
    printf("Which role should new users be assigned?" NEWLINE);
    printf("[0]: Unpaired      - only allowed pairing actions" NEWLINE);
    printf("[1]: Guest         - allowed pairing and manage own user actions [Default]" NEWLINE);
    printf("[2]: Standard      - Guest actions and Tunnelling" NEWLINE);
    printf("[3]: Administrator - Standard actions and management of users and pairing modes" NEWLINE);
    pickedRole = (uint8_t)prompt_uint16(NULL, 3);

    struct nm_iam_state* state = nm_iam_state_new();

    {
        char friendlyName[64];
        int friendlyNameMax = ARRAY_SIZE(friendlyName);
        prompt("Enter a friendly name for your device (max %i characters, empty string will default to \"%s\")",
               friendlyName, friendlyNameMax, friendlyNameMax, DEFAULT_FRIENDLY_NAME);
        if (friendlyName[0] == 0) {
            nm_iam_state_set_friendly_name(state, DEFAULT_FRIENDLY_NAME);
        } else {
            nm_iam_state_set_friendly_name(state, friendlyName);
        }
    }

    if (enableLocalInitialPairing ||
        enablePasswordInvitePairing) {  // admin user must be precreated
        const char* initialUsername = "admin";

        struct nm_iam_user* admin = nm_iam_state_user_new(initialUsername);

        nm_iam_state_user_set_role(admin, "Administrator");
        nm_iam_state_user_set_password(admin, random_password(12));
        nm_iam_state_user_set_sct(admin, random_password(12));

        nm_iam_state_add_user(state, admin);
        nm_iam_state_set_initial_pairing_username(state, initialUsername);
    }

    // Open pairing settings are still set if disabled in case admin enables at runtime
    nm_iam_state_set_password_open_password(state, random_password(12));
    nm_iam_state_set_password_open_sct(state, random_password(12));
    nm_iam_state_set_open_pairing_role(state, roles[pickedRole]);

    nm_iam_state_set_password_invite_pairing(state, enablePasswordInvitePairing);
    nm_iam_state_set_password_open_pairing(state, enablePasswordOpenPairing);
    nm_iam_state_set_local_initial_pairing(state, enableLocalInitialPairing);
    nm_iam_state_set_local_open_pairing(state, enableLocalOpenPairing);

    return save_udp_tunnel_state(fsImpl, file, state);

}

bool create_state_default(struct nm_fs* fsImpl, const char* file)
{
    struct nm_iam_state* state = nm_iam_state_new();

    const char* initialUsername = "admin";

    struct nm_iam_user* admin = nm_iam_state_user_new(initialUsername);

    nm_iam_state_user_set_role(admin, "Administrator");
    nm_iam_state_user_set_password(admin, random_password(12));
    nm_iam_state_user_set_sct(admin, random_password(12));

    nm_iam_state_add_user(state, admin);

    nm_iam_state_set_password_open_password(state, random_password(12));
    nm_iam_state_set_password_open_sct(state, random_password(12));

    nm_iam_state_set_initial_pairing_username(state, initialUsername);
    nm_iam_state_set_open_pairing_role(state, "Guest");
    nm_iam_state_set_password_invite_pairing(state, true);
    nm_iam_state_set_friendly_name(state, "Udp Tunnel");

    return save_udp_tunnel_state(fsImpl, file, state);
}

bool createService(cJSON* root)
{
    char id[20] = {0};
    char host[20] = {0};
    uint16_t port = 0;

    prompt_repeating("Service ID (max 20 characters)", id, ARRAY_SIZE(id));
    prompt_repeating("Service Host (max 20 characters)", host, ARRAY_SIZE(host));
    port = prompt_uint16("Service Port", 0xffff);

    struct udp_tunnel_service* service = udp_tunnel_service_new();

    service->id = strdup(id);
    service->type = strdup(id);
    service->host = strdup(host);
    service->port = port;

    printf("Service metadata is a map of strings to strings that a client can retrieve using COAP." NEWLINE);
    bool createMetadata = prompt_yes_no("Do you want to add metadata to this service?");
    while (createMetadata)
    {
        char key[20] = {0};
        char value[20] = {0};

        prompt_repeating("Metadata entry key", key, ARRAY_SIZE(key));
        prompt_repeating("Metadata entry value", value, ARRAY_SIZE(value));

        nn_string_map_insert(&service->metadata, key, value);

        createMetadata = prompt_yes_no("Do you want to add another key-value pair?");
    }

    cJSON_AddItemToArray(root, udp_tunnel_service_as_json(service));
    udp_tunnel_service_free(service);
    return true;
}

bool create_services_interactive(struct nm_fs* fsImpl, const char* file)
{
    printf("The default service configuration enables the service unreal of type unreal at 127.0.0.1:7777" NEWLINE);
    bool createCustom = prompt_yes_no("Do you want to create a custom services configuration?");
    if (createCustom) {
        printf("Each UDP Tunnel Service requires a unique ID and the host and UDP port the service should connect to" NEWLINE);
        cJSON* root = cJSON_CreateArray();
        bool makeService = true;
        do {
            createService(root);
            makeService = prompt_yes_no("Do you want to add another service?");
        } while (makeService);
        return json_config_save(fsImpl, file, root);
    }
    printf("Use default services" NEWLINE);
    return udp_tunnel_create_default_services_file(fsImpl, file);
}

bool udp_tunnel_demo_config(struct udp_tunnel* udpTunnel)
{
    bool createDeviceConfigSuccess = prompt_create_device_config(udpTunnel);
    if (!createDeviceConfigSuccess) {
        return false;
    }

    bool createConfig = true;
    if (string_file_exists(&udpTunnel->fsImpl, udpTunnel->iamConfigFile) ||
        string_file_exists(&udpTunnel->fsImpl, udpTunnel->stateFile) ||
        string_file_exists(&udpTunnel->fsImpl, udpTunnel->servicesFile))
    {
        createConfig = prompt_yes_no_default("Overwrite Existing UDP Tunnel State and Configuration?", true);
    }
    if (!createConfig) {
        printf("Not creating a new configuration." NEWLINE);
        exit(1);
    }


    if (!iam_config_create_default(&udpTunnel->fsImpl, udpTunnel->iamConfigFile)) {
        printf("The IAM configuration file %s could not be created." NEWLINE,
               udpTunnel->iamConfigFile);
        return false;
    }
    printf(NEWLINE);

    {
        printf(
            "Demo initialization will make a simple IAM setup, be aware that this is not what you want in production." NEWLINE
            "'Local Open Pairing' and 'Password Open Pairing' are enabled. Newly paired users get the 'Administrator' role." NEWLINE NEWLINE
        );

        struct nm_iam_state* state = nm_iam_state_new();
        nm_iam_state_set_friendly_name(state, DEFAULT_FRIENDLY_NAME);

        nm_iam_state_set_password_open_password(state, random_password(12));
        nm_iam_state_set_password_open_sct(state, random_password(12));
        nm_iam_state_set_open_pairing_role(state, "Administrator");

        nm_iam_state_set_local_open_pairing(state, true);
        nm_iam_state_set_password_open_pairing(state, true);

        nm_iam_state_set_password_invite_pairing(state, false);
        nm_iam_state_set_local_initial_pairing(state, false);

        save_udp_tunnel_state(&udpTunnel->fsImpl, udpTunnel->stateFile, state);
    }

    printf("Next step is to add UDP tunnel services." NEWLINE);

    cJSON* root = cJSON_CreateArray();

    size_t numServices = 0;

    while (true) {
        printf(
            "What type of service do you want to add?" NEWLINE
            "[0]: continue (when you are done adding services)" NEWLINE
            "[1]: unreal (an Unreal Engine listen server)" NEWLINE
            "[2]: other (enter the id, type and port)" NEWLINE
        );

        const char* message = "Enter a valid number";
        uint8_t choice = 0;
        if (numServices == 0) {
            choice = (uint8_t)prompt_uint16_default(message, 2, 1);
        } else {
            choice = (uint8_t)prompt_uint16_default(message, 2, 0);
        }


        enum {
            CHOICE_EXIT   = 0,
            CHOICE_UNREAL = 1,
            CHOICE_OTHER  = 2
        };

        if (choice == CHOICE_EXIT) {
            break;
        }

        struct udp_tunnel_service* service = udp_tunnel_service_new();

        service->host = strdup("127.0.0.1");

        switch (choice) {
            case CHOICE_UNREAL: {
                service->id = strdup("unreal");
                service->type = strdup("unreal");
                service->port = prompt_uint16_default("Enter the UDP port of your Unreal Engine server", 0xffff, 7777);
                printf("Added unreal service on localhost UDP port %i" NEWLINE, service->port);
                break;
            }

            case CHOICE_OTHER: {
                char id[20] = {0};
                char type[20] = {0};
                prompt_repeating("Service ID (max 20 characters)", id, ARRAY_SIZE(id));
                prompt_repeating("Service Type (max 20 characters)", type, ARRAY_SIZE(type));
                service->id = strdup(id);
                service->type = strdup(type);
                service->port = prompt_uint16("Enter the UDP port of the service", 0xffff);
                printf("Added %s service of type %s on localhost UDP port %i" NEWLINE, service->id, service->type, service->port);
                break;
            }
            default: break;
        }

        cJSON_AddItemToArray(root, udp_tunnel_service_as_json(service));
        udp_tunnel_service_free(service);
        numServices++;
        printf(NEWLINE);
    }

    printf(NEWLINE);
    json_config_save(&udpTunnel->fsImpl, udpTunnel->servicesFile, root);

    if (numServices == 0) {
        printf("WARNING: No UDP Tunnel services was added. You will not be able to tunnel any UDP traffic." NEWLINE);
    }

    return true;
}
