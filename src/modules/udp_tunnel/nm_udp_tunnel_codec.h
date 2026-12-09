#ifndef NM_UDP_TUNNEL_CODEC_H_
#define NM_UDP_TUNNEL_CODEC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The payload format of datagrams on a udp tunnel flow, see udp_tunnels.md
 * in the protocol documentation.
 *
 *   Unfragmented: uint8_t flags (0), uint8_t data[]
 *   Fragment:     uint8_t flags (FRAGMENTED), varint62 datagramId,
 *                 uint8_t fragmentIndex, uint8_t fragmentCount,
 *                 uint8_t data[]
 */

#define NM_UDP_TUNNEL_FLAG_FRAGMENTED 0x01
#define NM_UDP_TUNNEL_MAX_FRAGMENTS 255
#define NM_UDP_TUNNEL_MAX_DATAGRAM_ID ((((uint64_t)1) << 62) - 1)

/**
 * Reassemblies in progress for each flow, when a new one is needed the
 * oldest is dropped.
 */
#define NM_UDP_TUNNEL_MAX_REASSEMBLIES 4

/**
 * A reassembly which is not complete this long after its first fragment
 * arrived is dropped.
 */
#define NM_UDP_TUNNEL_REASSEMBLY_TIMEOUT_MS 1000

enum nm_udp_tunnel_split_result {
    NM_UDP_TUNNEL_SPLIT_UNFRAGMENTED,
    NM_UDP_TUNNEL_SPLIT_FRAGMENTED,
    NM_UDP_TUNNEL_SPLIT_DROP
};

/**
 * How a udp payload is sent. Every fragment except the last has
 * fragmentSize bytes of data, the last is not larger and not empty.
 */
struct nm_udp_tunnel_split {
    const uint8_t* payload;
    size_t length;
    uint64_t datagramId;
    uint8_t fragmentCount;
    size_t fragmentSize;
};

/**
 * Decide how a udp payload is sent in datagrams of at most
 * maxDatagramPayload bytes to a receiver with peerMaxDatagramSize. If the
 * result is NM_UDP_TUNNEL_SPLIT_FRAGMENTED the payload uses datagramId and
 * the caller increments its counter. The payload must stay valid while
 * fragments are written.
 */
enum nm_udp_tunnel_split_result nm_udp_tunnel_split(struct nm_udp_tunnel_split* split, const uint8_t* payload, size_t length, size_t maxDatagramPayload, size_t peerMaxDatagramSize, uint64_t datagramId);

/**
 * Write an unfragmented packet. Returns the length of the packet, or 0 if
 * out is too small.
 */
size_t nm_udp_tunnel_write_unfragmented(const uint8_t* payload, size_t length, uint8_t* out, size_t outSize);

/**
 * Write fragment index of a split. Returns the length of the packet, or 0 if
 * the index is invalid or out is too small.
 */
size_t nm_udp_tunnel_write_fragment(const struct nm_udp_tunnel_split* split, uint8_t index, uint8_t* out, size_t outSize);

struct nm_udp_tunnel_packet {
    bool fragmented;
    uint64_t datagramId;
    uint8_t fragmentIndex;
    uint8_t fragmentCount;
    const uint8_t* data;
    size_t dataLength;
};

/**
 * Parse a datagram payload. Returns false if it is malformed or a reserved
 * flag is set.
 */
bool nm_udp_tunnel_parse(const uint8_t* buffer, size_t length, struct nm_udp_tunnel_packet* packet);

struct nm_udp_tunnel_reassembly {
    bool active;
    uint64_t datagramId;
    uint32_t started;
    uint32_t sequence;
    uint8_t fragmentCount;
    uint8_t receivedCount;
    uint8_t received[32];
    // 0 until a non-final fragment has arrived.
    size_t fragmentSize;
    // 0 until the final fragment has arrived.
    size_t lastSize;
    // Room for the whole payload, allocated when fragmentSize is known.
    uint8_t* buffer;
    size_t bufferSize;
    // The final fragment if it arrives before fragmentSize is known.
    uint8_t* last;
};

typedef void (*nm_udp_tunnel_deliver_callback)(const uint8_t* payload, size_t length, void* userData);

/**
 * Reassembles fragmented udp payloads of one flow. The memory it holds is
 * bounded by NM_UDP_TUNNEL_MAX_REASSEMBLIES times maxDatagramSize. When the
 * final fragment of a payload arrives before the others it is kept beside
 * the buffer of the payload for the moment it takes to copy it in, at most
 * half of maxDatagramSize.
 */
struct nm_udp_tunnel_reassembler {
    struct nm_udp_tunnel_reassembly reassemblies[NM_UDP_TUNNEL_MAX_REASSEMBLIES];
    size_t maxDatagramSize;
    uint32_t sequence;
};

void nm_udp_tunnel_reassembler_init(struct nm_udp_tunnel_reassembler* r, size_t maxDatagramSize);
void nm_udp_tunnel_reassembler_deinit(struct nm_udp_tunnel_reassembler* r);

/**
 * Handle a datagram payload received on the flow. A complete udp payload is
 * given to the callback, which is called at most once and before this
 * function returns. now is a millisecond timestamp.
 */
void nm_udp_tunnel_reassembler_handle(struct nm_udp_tunnel_reassembler* r, const uint8_t* buffer, size_t length, uint32_t now, nm_udp_tunnel_deliver_callback cb, void* userData);

/**
 * Drop reassemblies which are older than the reassembly timeout.
 */
void nm_udp_tunnel_reassembler_expire(struct nm_udp_tunnel_reassembler* r, uint32_t now);

/**
 * The time when the oldest reassembly expires. Returns false if there are
 * no reassemblies.
 */
bool nm_udp_tunnel_reassembler_next_expiry(struct nm_udp_tunnel_reassembler* r, uint32_t* when);

size_t nm_udp_tunnel_reassembler_count(struct nm_udp_tunnel_reassembler* r);

#ifdef __cplusplus
} // extern c
#endif

#endif
