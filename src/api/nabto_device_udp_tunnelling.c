#include <nabto/nabto_device.h>
#include <nabto/nabto_device_experimental.h>

#include "nabto_device_defines.h"
#include <api/nabto_device_error.h>
#include <modules/udp_tunnel/nm_udp_tunnel.h>
#include <platform/np_error_code.h>

NabtoDeviceError NABTO_DEVICE_API
nabto_device_add_udp_tunnel_service(NabtoDevice* device, const char* serviceId, const char* serviceType, const char* host, uint16_t port)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;

    struct np_ip_address address;
    if (host == NULL || !np_ip_address_read_v4(host, &address)) {
        return NABTO_DEVICE_EC_INVALID_ARGUMENT;
    }

    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnel_service_add(&dev->udpTunnels, serviceId, serviceType, &address, port);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_remove_udp_tunnel_service(NabtoDevice* device, const char* serviceId)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnel_service_remove(&dev->udpTunnels, serviceId);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_add_udp_tunnel_service_metadata(NabtoDevice* device, const char* serviceId, const char* key, const char* value)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    if (key == NULL || value == NULL) {
        return NABTO_DEVICE_EC_INVALID_ARGUMENT;
    }
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnel_service_add_metadata(&dev->udpTunnels, serviceId, key, value);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_remove_udp_tunnel_service_metadata(NabtoDevice* device, const char* serviceId, const char* key)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    if (key == NULL) {
        return NABTO_DEVICE_EC_INVALID_ARGUMENT;
    }
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnel_service_remove_metadata(&dev->udpTunnels, serviceId, key);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_limit_udp_tunnel_flows(NabtoDevice* device, const char* serviceType, size_t limit)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    if (serviceType == NULL) {
        return NABTO_DEVICE_EC_INVALID_ARGUMENT;
    }
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnel_limit_flows_by_type(&dev->udpTunnels, serviceType, limit);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_idle_timeout(NabtoDevice* device, uint32_t seconds)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnels_set_idle_timeout(&dev->udpTunnels, seconds);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_max_datagram_size(NabtoDevice* device, size_t maxDatagramSize)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnels_set_max_datagram_size(&dev->udpTunnels, maxDatagramSize);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}

NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_fragment_threshold(NabtoDevice* device, size_t bytes)
{
    struct nabto_device_context* dev = (struct nabto_device_context*)device;
    nabto_device_threads_mutex_lock(dev->eventMutex);
    np_error_code ec = nm_udp_tunnels_set_fragment_threshold(&dev->udpTunnels, bytes);
    nabto_device_threads_mutex_unlock(dev->eventMutex);
    return nabto_device_error_core_to_api(ec);
}
