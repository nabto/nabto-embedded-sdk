#include "nm_udp_tunnel_codec.h"

#include <platform/np_allocator.h>

#include <string.h>

static size_t varint_write(uint8_t* out, uint64_t value);
static size_t varint_length(uint64_t value);
static bool varint_read(const uint8_t* buffer, size_t length, uint64_t* value, size_t* valueLength);

static struct nm_udp_tunnel_reassembly* find(struct nm_udp_tunnel_reassembler* r, uint64_t datagramId);
static struct nm_udp_tunnel_reassembly* take_slot(struct nm_udp_tunnel_reassembler* r);
static bool can_start(const struct nm_udp_tunnel_reassembler* r, const struct nm_udp_tunnel_packet* packet);
static bool add_fragment(struct nm_udp_tunnel_reassembler* r, struct nm_udp_tunnel_reassembly* a, const struct nm_udp_tunnel_packet* packet);
static void drop(struct nm_udp_tunnel_reassembly* a);
static bool expired(const struct nm_udp_tunnel_reassembly* a, uint32_t now);

enum nm_udp_tunnel_split_result nm_udp_tunnel_split(struct nm_udp_tunnel_split* split, const uint8_t* payload, size_t length, size_t maxDatagramPayload, size_t peerMaxDatagramSize, uint64_t datagramId)
{
    memset(split, 0, sizeof(struct nm_udp_tunnel_split));
    split->payload = payload;
    split->length = length;
    split->datagramId = datagramId;
    if (length > peerMaxDatagramSize) {
        return NM_UDP_TUNNEL_SPLIT_DROP;
    }
    if (maxDatagramPayload >= 1 && length <= maxDatagramPayload - 1) {
        return NM_UDP_TUNNEL_SPLIT_UNFRAGMENTED;
    }
    if (datagramId > NM_UDP_TUNNEL_MAX_DATAGRAM_ID) {
        return NM_UDP_TUNNEL_SPLIT_DROP;
    }
    size_t header = 1 + varint_length(datagramId) + 2;
    if (maxDatagramPayload <= header) {
        return NM_UDP_TUNNEL_SPLIT_DROP;
    }
    size_t maxFragmentData = maxDatagramPayload - header;
    size_t count = (length + maxFragmentData - 1) / maxFragmentData;
    if (count > NM_UDP_TUNNEL_MAX_FRAGMENTS) {
        return NM_UDP_TUNNEL_SPLIT_DROP;
    }
    // count is at least 2 since the payload did not fit unfragmented.
    split->fragmentCount = (uint8_t)count;
    split->fragmentSize = (length + count - 1) / count;
    return NM_UDP_TUNNEL_SPLIT_FRAGMENTED;
}

size_t nm_udp_tunnel_write_unfragmented(const uint8_t* payload, size_t length, uint8_t* out, size_t outSize)
{
    if (outSize < 1 || length > outSize - 1) {
        return 0;
    }
    out[0] = 0;
    if (length > 0) {
        memcpy(out + 1, payload, length);
    }
    return length + 1;
}

size_t nm_udp_tunnel_write_fragment(const struct nm_udp_tunnel_split* split, uint8_t index, uint8_t* out, size_t outSize)
{
    if (index >= split->fragmentCount) {
        return 0;
    }
    size_t offset = (size_t)index * split->fragmentSize;
    size_t dataLength = split->fragmentSize;
    if (index == split->fragmentCount - 1) {
        dataLength = split->length - offset;
    }
    size_t header = 1 + varint_length(split->datagramId) + 2;
    if (outSize < header || dataLength > outSize - header) {
        return 0;
    }
    uint8_t* ptr = out;
    *ptr++ = NM_UDP_TUNNEL_FLAG_FRAGMENTED;
    ptr += varint_write(ptr, split->datagramId);
    *ptr++ = index;
    *ptr++ = split->fragmentCount;
    memcpy(ptr, split->payload + offset, dataLength);
    return header + dataLength;
}

bool nm_udp_tunnel_parse(const uint8_t* buffer, size_t length, struct nm_udp_tunnel_packet* packet)
{
    memset(packet, 0, sizeof(struct nm_udp_tunnel_packet));
    if (length < 1) {
        return false;
    }
    uint8_t flags = buffer[0];
    if ((flags & ~NM_UDP_TUNNEL_FLAG_FRAGMENTED) != 0) {
        return false;
    }
    if (flags == 0) {
        packet->data = buffer + 1;
        packet->dataLength = length - 1;
        return true;
    }
    size_t idLength = 0;
    if (!varint_read(buffer + 1, length - 1, &packet->datagramId, &idLength)) {
        return false;
    }
    size_t header = 1 + idLength + 2;
    if (length < header) {
        return false;
    }
    packet->fragmented = true;
    packet->fragmentIndex = buffer[1 + idLength];
    packet->fragmentCount = buffer[1 + idLength + 1];
    packet->data = buffer + header;
    packet->dataLength = length - header;
    return true;
}

void nm_udp_tunnel_reassembler_init(struct nm_udp_tunnel_reassembler* r, size_t maxDatagramSize)
{
    memset(r, 0, sizeof(struct nm_udp_tunnel_reassembler));
    r->maxDatagramSize = maxDatagramSize;
}

void nm_udp_tunnel_reassembler_deinit(struct nm_udp_tunnel_reassembler* r)
{
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        drop(&r->reassemblies[i]);
    }
}

void nm_udp_tunnel_reassembler_handle(struct nm_udp_tunnel_reassembler* r, const uint8_t* buffer, size_t length, uint32_t now, nm_udp_tunnel_deliver_callback cb, void* userData)
{
    struct nm_udp_tunnel_packet packet;
    if (!nm_udp_tunnel_parse(buffer, length, &packet)) {
        return;
    }
    if (!packet.fragmented) {
        if (packet.dataLength <= r->maxDatagramSize) {
            cb(packet.data, packet.dataLength, userData);
        }
        return;
    }
    if (packet.fragmentCount < 2 || packet.fragmentIndex >= packet.fragmentCount) {
        // An invalid fragment takes no slot, so it cannot evict the
        // reassembly of another datagramId. It is a protocol error for its
        // own datagramId: An active reassembly of that id is dropped.
        for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
            struct nm_udp_tunnel_reassembly* a = &r->reassemblies[i];
            if (a->active && a->datagramId == packet.datagramId) {
                drop(a);
            }
        }
        return;
    }
    nm_udp_tunnel_reassembler_expire(r, now);
    struct nm_udp_tunnel_reassembly* a = find(r, packet.datagramId);
    if (a != NULL) {
        if (!add_fragment(r, a, &packet)) {
            drop(a);
            return;
        }
    } else {
        // A fragment takes a slot, and with all slots in use the slot of
        // the oldest reassembly, only if it can be the first fragment of a
        // reassembly. The slot is taken before memory is allocated for the
        // fragment, so the memory bound holds while a slot is replaced.
        if (!can_start(r, &packet)) {
            return;
        }
        a = take_slot(r);
        a->active = true;
        a->datagramId = packet.datagramId;
        a->started = now;
        a->sequence = r->sequence++;
        a->fragmentCount = packet.fragmentCount;
        if (!add_fragment(r, a, &packet)) {
            drop(a);
            return;
        }
    }
    if (a->receivedCount == a->fragmentCount) {
        size_t total = (size_t)(a->fragmentCount - 1) * a->fragmentSize + a->lastSize;
        cb(a->buffer, total, userData);
        drop(a);
    }
}

void nm_udp_tunnel_reassembler_expire(struct nm_udp_tunnel_reassembler* r, uint32_t now)
{
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        struct nm_udp_tunnel_reassembly* a = &r->reassemblies[i];
        if (a->active && expired(a, now)) {
            drop(a);
        }
    }
}

bool nm_udp_tunnel_reassembler_next_expiry(struct nm_udp_tunnel_reassembler* r, uint32_t* when)
{
    struct nm_udp_tunnel_reassembly* oldest = NULL;
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        struct nm_udp_tunnel_reassembly* a = &r->reassemblies[i];
        if (a->active && (oldest == NULL || (int32_t)(a->sequence - oldest->sequence) < 0)) {
            oldest = a;
        }
    }
    if (oldest == NULL) {
        return false;
    }
    *when = oldest->started + NM_UDP_TUNNEL_REASSEMBLY_TIMEOUT_MS;
    return true;
}

size_t nm_udp_tunnel_reassembler_count(struct nm_udp_tunnel_reassembler* r)
{
    size_t count = 0;
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        if (r->reassemblies[i].active) {
            count++;
        }
    }
    return count;
}

struct nm_udp_tunnel_reassembly* find(struct nm_udp_tunnel_reassembler* r, uint64_t datagramId)
{
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        struct nm_udp_tunnel_reassembly* a = &r->reassemblies[i];
        if (a->active && a->datagramId == datagramId) {
            return a;
        }
    }
    return NULL;
}

/**
 * Whether a fragment can be the first fragment of a reassembly: it has data
 * and a payload which is not larger than maxDatagramSize can contain it.
 */
bool can_start(const struct nm_udp_tunnel_reassembler* r, const struct nm_udp_tunnel_packet* packet)
{
    size_t length = packet->dataLength;
    size_t lastIndex = (size_t)packet->fragmentCount - 1;
    if (length == 0) {
        return false;
    }
    if (packet->fragmentIndex == lastIndex) {
        // The fragments before the final one are at least as large as it.
        return length <= r->maxDatagramSize / packet->fragmentCount;
    }
    // The final fragment has at least one byte.
    return r->maxDatagramSize >= 1 && length <= (r->maxDatagramSize - 1) / lastIndex;
}

/**
 * A free slot, or the slot of the oldest reassembly, which is dropped.
 */
struct nm_udp_tunnel_reassembly* take_slot(struct nm_udp_tunnel_reassembler* r)
{
    struct nm_udp_tunnel_reassembly* oldest = NULL;
    for (size_t i = 0; i < NM_UDP_TUNNEL_MAX_REASSEMBLIES; i++) {
        struct nm_udp_tunnel_reassembly* a = &r->reassemblies[i];
        if (!a->active) {
            return a;
        }
        if (oldest == NULL || (int32_t)(a->sequence - oldest->sequence) < 0) {
            oldest = a;
        }
    }
    drop(oldest);
    return oldest;
}

/**
 * Add a fragment to a reassembly. Returns false if the reassembly has to be
 * dropped, see the receiver rules in udp_tunnels.md.
 */
bool add_fragment(struct nm_udp_tunnel_reassembler* r, struct nm_udp_tunnel_reassembly* a, const struct nm_udp_tunnel_packet* packet)
{
    uint8_t index = packet->fragmentIndex;
    size_t length = packet->dataLength;
    if (packet->fragmentCount != a->fragmentCount || index >= a->fragmentCount) {
        return false;
    }
    if ((a->received[index / 8] & (1u << (index % 8))) != 0) {
        // Dtls never delivers a record twice and a sender never sends a
        // fragment twice, so this is a protocol error.
        return false;
    }
    size_t lastIndex = (size_t)a->fragmentCount - 1;
    if (index == lastIndex) {
        if (length == 0 || (a->fragmentSize != 0 && length > a->fragmentSize)) {
            return false;
        }
        a->lastSize = length;
        if (a->fragmentSize != 0) {
            size_t total = lastIndex * a->fragmentSize + length;
            if (total > r->maxDatagramSize) {
                return false;
            }
            memcpy(a->buffer + lastIndex * a->fragmentSize, packet->data, length);
        } else {
            if (length > r->maxDatagramSize) {
                return false;
            }
            a->last = np_calloc(1, length);
            if (a->last == NULL) {
                return false;
            }
            memcpy(a->last, packet->data, length);
        }
    } else {
        if (a->fragmentSize == 0) {
            if (length == 0 || (a->lastSize != 0 && a->lastSize > length)) {
                return false;
            }
            // The smallest payload the fragments can make: the last fragment
            // has at least one byte. Checked by division first so the
            // product cannot overflow.
            size_t lastSize = a->lastSize != 0 ? a->lastSize : 1;
            if (lastSize > r->maxDatagramSize || length > (r->maxDatagramSize - lastSize) / lastIndex) {
                return false;
            }
            size_t minimum = lastIndex * length + lastSize;
            if (minimum > r->maxDatagramSize) {
                return false;
            }
            size_t bufferSize = minimum - lastSize + length;
            if (bufferSize > r->maxDatagramSize) {
                bufferSize = r->maxDatagramSize;
            }
            a->buffer = np_calloc(1, bufferSize);
            if (a->buffer == NULL) {
                return false;
            }
            a->bufferSize = bufferSize;
            a->fragmentSize = length;
            if (a->last != NULL) {
                memcpy(a->buffer + lastIndex * length, a->last, a->lastSize);
                np_free(a->last);
                a->last = NULL;
            }
        } else if (length != a->fragmentSize) {
            return false;
        }
        memcpy(a->buffer + (size_t)index * a->fragmentSize, packet->data, length);
    }
    a->received[index / 8] |= (uint8_t)(1u << (index % 8));
    a->receivedCount++;
    return true;
}

void drop(struct nm_udp_tunnel_reassembly* a)
{
    np_free(a->buffer);
    np_free(a->last);
    memset(a, 0, sizeof(struct nm_udp_tunnel_reassembly));
}

bool expired(const struct nm_udp_tunnel_reassembly* a, uint32_t now)
{
    return (int32_t)(now - a->started) >= NM_UDP_TUNNEL_REASSEMBLY_TIMEOUT_MS;
}

size_t varint_length(uint64_t value)
{
    if (value < (1u << 6)) {
        return 1;
    } else if (value < (1u << 14)) {
        return 2;
    } else if (value < (1ul << 30)) {
        return 4;
    }
    return 8;
}

size_t varint_write(uint8_t* out, uint64_t value)
{
    size_t length = varint_length(value);
    uint8_t lengthBits = 0;
    if (length == 2) {
        lengthBits = 0x40;
    } else if (length == 4) {
        lengthBits = 0x80;
    } else if (length == 8) {
        lengthBits = 0xC0;
    }
    for (size_t i = 0; i < length; i++) {
        out[i] = (uint8_t)(value >> (8 * (length - 1 - i)));
    }
    out[0] = (uint8_t)((out[0] & 0x3F) | lengthBits);
    return length;
}

bool varint_read(const uint8_t* buffer, size_t length, uint64_t* value, size_t* valueLength)
{
    if (length < 1) {
        return false;
    }
    size_t n = (size_t)1 << (buffer[0] >> 6);
    if (length < n) {
        return false;
    }
    uint64_t v = buffer[0] & 0x3F;
    for (size_t i = 1; i < n; i++) {
        v = (v << 8) | buffer[i];
    }
    *value = v;
    *valueLength = n;
    return true;
}
