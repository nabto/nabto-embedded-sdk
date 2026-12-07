#ifndef UDP_TUNNEL_STATE_H_
#define UDP_TUNNEL_STATE_H_

#include <modules/iam/nm_iam_state.h>

struct nn_log;
struct nm_fs;

bool load_udp_tunnel_state(struct nm_iam_state* state, struct nm_fs* fsImpl, const char* stateFile, struct nn_log* logger);

bool save_udp_tunnel_state(struct nm_fs* fsImpl, const char* stateFile, struct nm_iam_state* state);

#endif
