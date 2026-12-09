#ifndef UDP_TUNNEL_SERVICES_H_
#define UDP_TUNNEL_SERVICES_H_

#include <nn/string_map.h>
#include <nn/vector.h>

#include <nn/log.h>

#include <cjson/cJSON.h>

#include <stdint.h>

struct nm_fs;

struct udp_tunnel_service {
    char* id;
    char* type;
    char* host;
    uint16_t port;
    struct nn_string_map metadata;
};

struct udp_tunnel_service* udp_tunnel_service_new(void);
void udp_tunnel_service_free(struct udp_tunnel_service* service);

bool load_udp_tunnel_services(struct nn_vector* services, struct nm_fs* fsImpl, const char* servicesFile, struct nn_log* logger);
bool udp_tunnel_create_default_services_file(struct nm_fs* fsImpl, const char* servicesFile);
cJSON* udp_tunnel_service_as_json(struct udp_tunnel_service* service);

struct nn_allocator* get_default_allocator(void);

#endif
