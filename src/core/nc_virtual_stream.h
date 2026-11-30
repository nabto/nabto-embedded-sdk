#ifndef NC_VIRTUAL_STREAM_H
#define NC_VIRTUAL_STREAM_H

#include <core/nc_stream.h>
#include <platform/np_completion_event.h>
#include <platform/np_platform.h>

// Initialize a new virtual stream. Called by virtual API.
np_error_code nc_virtual_stream_init(struct np_platform* pl, struct nc_stream_context* ctx, struct nc_connection* conn, struct nc_stream_manager_context* streamManager, uint32_t port, struct np_completion_event* openedEv);

// Server accepted the stream causing the virtual open future to resolve
// virtual has no async version as callbacks are handled in parent
void nc_virtual_stream_server_accepted(struct nc_stream_context* stream);

// The application's end of the stream is stopped, outstanding operations on
// both ends are resolved.
void nc_virtual_stream_server_stopped(struct nc_stream_context* stream);

void nc_virtual_stream_client_async_read_all(struct nc_stream_context* stream, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv);
void nc_virtual_stream_client_async_read_some(struct nc_stream_context* stream, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv);
void nc_virtual_stream_client_async_write(struct nc_stream_context* stream, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv);
void nc_virtual_stream_client_async_close(struct nc_stream_context* stream, struct np_completion_event* closeEv);

// The application's operations. The event is armed and the stream is not
// stopped.
void nc_virtual_stream_server_read(struct nc_stream_context* stream, bool readAll, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv);
void nc_virtual_stream_server_write(struct nc_stream_context* stream, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv);
void nc_virtual_stream_server_close(struct nc_stream_context* stream, struct np_completion_event* closeEv);

/**
 * Release ownership of a streaming resource. The resource is then
 * cleaned up by the stream manager module.
 */
void nc_virtual_stream_client_stop(struct nc_stream_context* stream);
void nc_virtual_stream_destroy(struct nc_stream_context* stream);


#endif // NC_VIRTUAL_STREAM_H
