#ifndef UDP_TUNNEL_H_
#define UDP_TUNNEL_H_

#include <nabto/nabto_device.h>
#include <nn/vector.h>

#include <modules/fs/posix/nm_fs_posix.h>

struct udp_tunnel {
    NabtoDevice* device;
    NabtoDeviceFuture* startFuture;
    NabtoDeviceFuture* closeFuture;

    struct nm_fs fsImpl;

    struct nm_iam_configuration* iamConfig;
    struct nm_iam_state* udpTunnelState;

    char* deviceConfigFile;
    char* stateFile;
    char* iamConfigFile;
    char* servicesFile;
    char* privateKeyFile;

    struct nn_vector services;
};

bool udp_tunnel_config_interactive(struct udp_tunnel* udpTunnel);
bool udp_tunnel_demo_config(struct udp_tunnel* udpTunnel);
void udp_tunnel_deinit(struct udp_tunnel* udpTunnel);

#endif
