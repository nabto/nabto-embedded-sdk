#include "np_ip_address.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void normalize_ip(const struct np_ip_address* in, struct np_ip_address* out)
{
    if (np_ip_is_v4_mapped(in)) {
        np_ip_convert_v4_mapped_to_v4(in, out);
    } else {
        *out = *in;
    }
}

bool np_ip_address_equal(const struct np_ip_address* a, const struct np_ip_address* b)
{
    struct np_ip_address ipA;
    struct np_ip_address ipB;
    normalize_ip(a, &ipA);
    normalize_ip(b, &ipB);
    if (ipA.type != ipB.type) {
        return false;
    }
    if (ipA.type == NABTO_IPV4) {
        return memcmp(ipA.ip.v4, ipB.ip.v4, sizeof(ipA.ip.v4)) == 0;
    }
    return memcmp(ipA.ip.v6, ipB.ip.v6, sizeof(ipA.ip.v6)) == 0;
}
