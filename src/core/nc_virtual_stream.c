#include "nc_virtual_stream.h"

#include <core/nc_connection.h>
#include <core/nc_stream_manager.h>

#include <platform/np_event_queue_wrapper.h>
#include <platform/np_logging.h>

#define LOG NABTO_LOG_MODULE_STREAM

static void pipe_write(struct nc_virtual_pipe* pipe, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv);
static void pipe_read(struct nc_virtual_pipe* pipe, bool readAll, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv);
static void pipe_close(struct nc_virtual_pipe* pipe, struct np_completion_event* closeEv);
static void pipe_progress(struct nc_virtual_pipe* pipe);
static void pipe_abort(struct nc_virtual_pipe* pipe, np_error_code ec);
static void pipe_resolve_write(struct nc_virtual_pipe* pipe, np_error_code ec);
static void pipe_resolve_read(struct nc_virtual_pipe* pipe, np_error_code ec);
static bool is_stopped(struct nc_stream_context* stream);

np_error_code nc_virtual_stream_init(struct np_platform* pl, struct nc_stream_context* ctx, struct nc_connection* conn, struct nc_stream_manager_context* streamManager, uint32_t port, struct np_completion_event* openedEv)
{
    np_completion_event_arm(openedEv);
    // The stream manager's list holds this reference.
    np_ref_init(&ctx->ref, &pl->refTracker, &nc_stream_release);
    ctx->stopped = false;
    ctx->conn = conn;
    ctx->streamManager = streamManager;
    ctx->pl = pl;
    ctx->connectionRef = conn->connectionRef;
    ctx->accepted = false;
    ctx->isVirtual = true;
    ctx->virt.port = port;
    ctx->virt.openedEv = openedEv;
    ctx->virt.stopped = false;
    memset(&ctx->virt.clientToServer, 0, sizeof(struct nc_virtual_pipe));
    memset(&ctx->virt.serverToClient, 0, sizeof(struct nc_virtual_pipe));
    return NABTO_EC_OK;
}

bool is_stopped(struct nc_stream_context* stream)
{
    return stream->stopped || stream->virt.stopped;
}

void nc_virtual_stream_client_stop(struct nc_stream_context* stream)
{
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_client_stop");
    if (stream->virt.stopped) {
        return;
    }

    stream->virt.stopped = true;

    if (stream->virt.openedEv) {
        np_completion_event_resolve(stream->virt.openedEv, NABTO_EC_ABORTED);
        stream->virt.openedEv = NULL;
    }

    pipe_abort(&stream->virt.clientToServer, NABTO_EC_ABORTED);
    pipe_abort(&stream->virt.serverToClient, NABTO_EC_ABORTED);
}

void nc_virtual_stream_server_stopped(struct nc_stream_context* stream)
{
    if (stream->virt.openedEv != NULL) {
        // The stream is stopped before it was accepted, e.g. there is no
        // listener or the application freed it without accepting it.
        np_completion_event_resolve(stream->virt.openedEv, NABTO_EC_STOPPED);
        stream->virt.openedEv = NULL;
    }
    pipe_abort(&stream->virt.clientToServer, NABTO_EC_ABORTED);
    pipe_abort(&stream->virt.serverToClient, NABTO_EC_ABORTED);
}

void nc_virtual_stream_server_accepted(struct nc_stream_context* stream)
{
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_server_accepted");
    if (stream->virt.openedEv) {
        np_completion_event_resolve(stream->virt.openedEv, NABTO_EC_OK);
        stream->virt.openedEv = NULL;
    }
    if (stream->acceptEv) {
        np_completion_event_resolve(stream->acceptEv, NABTO_EC_OK);
        stream->acceptEv = NULL;
    }
}

void nc_virtual_stream_destroy(struct nc_stream_context* stream)
{
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_destroy");
    nc_stream_ref_count_dec(stream);
}

/********************
 * Virtual client end
 ********************/

void nc_virtual_stream_client_async_read_all(struct nc_stream_context* stream, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv)
{
    np_completion_event_arm(readEv);
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_client_async_read_all");
    if (is_stopped(stream)) {
        np_completion_event_resolve(readEv, NABTO_EC_ABORTED);
        return;
    }
    pipe_read(&stream->virt.serverToClient, true, buffer, bufferLength, readLength, readEv);
}

void nc_virtual_stream_client_async_read_some(struct nc_stream_context* stream, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv)
{
    np_completion_event_arm(readEv);
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_client_async_read_some");
    if (is_stopped(stream)) {
        np_completion_event_resolve(readEv, NABTO_EC_ABORTED);
        return;
    }
    pipe_read(&stream->virt.serverToClient, false, buffer, bufferLength, readLength, readEv);
}

void nc_virtual_stream_client_async_write(struct nc_stream_context* stream, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv)
{
    np_completion_event_arm(writeEv);
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_client_async_write");
    if (is_stopped(stream)) {
        np_completion_event_resolve(writeEv, NABTO_EC_STOPPED);
        return;
    }
    pipe_write(&stream->virt.clientToServer, buffer, bufferLength, writeEv);
}

void nc_virtual_stream_client_async_close(struct nc_stream_context* stream, struct np_completion_event* closeEv)
{
    np_completion_event_arm(closeEv);
    NABTO_LOG_TRACE(LOG, "nc_virtual_stream_client_async_close");
    if (is_stopped(stream)) {
        np_completion_event_resolve(closeEv, NABTO_EC_STOPPED);
        return;
    }
    pipe_close(&stream->virt.clientToServer, closeEv);
}

/***********************************************************
 * Application end, called from nc_stream with the event armed
 * and after the stream is checked for being stopped.
 ***********************************************************/

void nc_virtual_stream_server_read(struct nc_stream_context* stream, bool readAll, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv)
{
    pipe_read(&stream->virt.clientToServer, readAll, buffer, bufferLength, readLength, readEv);
}

void nc_virtual_stream_server_write(struct nc_stream_context* stream, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv)
{
    pipe_write(&stream->virt.serverToClient, buffer, bufferLength, writeEv);
}

void nc_virtual_stream_server_close(struct nc_stream_context* stream, struct np_completion_event* closeEv)
{
    pipe_close(&stream->virt.serverToClient, closeEv);
}

/*******
 * Pipes
 *******/

void pipe_write(struct nc_virtual_pipe* pipe, const void* buffer, size_t bufferLength, struct np_completion_event* writeEv)
{
    if (pipe->writeEv != NULL) {
        np_completion_event_resolve(writeEv, NABTO_EC_OPERATION_IN_PROGRESS);
        return;
    }
    if (pipe->closed) {
        np_completion_event_resolve(writeEv, NABTO_EC_CLOSED);
        return;
    }
    pipe->writeEv = writeEv;
    pipe->writeBuffer = buffer;
    pipe->writeBufferLength = bufferLength;
    pipe_progress(pipe);
}

void pipe_read(struct nc_virtual_pipe* pipe, bool readAll, void* buffer, size_t bufferLength, size_t* readLength, struct np_completion_event* readEv)
{
    if (pipe->readEv != NULL) {
        np_completion_event_resolve(readEv, NABTO_EC_OPERATION_IN_PROGRESS);
        return;
    }
    pipe->readEv = readEv;
    pipe->readAll = readAll;
    pipe->readBuffer = buffer;
    pipe->readBufferLength = bufferLength;
    pipe->readLength = readLength;
    *pipe->readLength = 0;
    pipe_progress(pipe);
}

void pipe_close(struct nc_virtual_pipe* pipe, struct np_completion_event* closeEv)
{
    if (pipe->closeEv != NULL) {
        np_completion_event_resolve(closeEv, NABTO_EC_OPERATION_IN_PROGRESS);
        return;
    }
    pipe->closed = true;
    pipe->closeEv = closeEv;
    pipe_progress(pipe);
}

/**
 * Move data from the outstanding write to the outstanding read, and resolve
 * what has completed. Once the pipe is closed and the last write has been
 * read, the close resolves and the reader gets EOF.
 */
void pipe_progress(struct nc_virtual_pipe* pipe)
{
    if (pipe->readEv != NULL && pipe->writeEv != NULL) {
        size_t n = pipe->writeBufferLength < pipe->readBufferLength ? pipe->writeBufferLength : pipe->readBufferLength;
        memcpy(pipe->readBuffer, pipe->writeBuffer, n);
        *pipe->readLength += n;
        pipe->readBuffer = ((uint8_t*)pipe->readBuffer) + n;
        pipe->readBufferLength -= n;
        pipe->writeBuffer = ((const uint8_t*)pipe->writeBuffer) + n;
        pipe->writeBufferLength -= n;
        NABTO_LOG_TRACE(LOG, "Virtually copied %u bytes", (unsigned int)n);

        if (pipe->writeBufferLength == 0) {
            pipe_resolve_write(pipe, NABTO_EC_OK);
        }
        if (pipe->readBufferLength == 0 || (!pipe->readAll && n > 0)) {
            pipe_resolve_read(pipe, NABTO_EC_OK);
        }
    } else if (pipe->readEv != NULL && pipe->readAll && pipe->readBufferLength == 0) {
        // Reading all of nothing.
        pipe_resolve_read(pipe, NABTO_EC_OK);
    }

    if (pipe->closed && pipe->writeEv == NULL) {
        if (pipe->readEv != NULL) {
            pipe_resolve_read(pipe, NABTO_EC_EOF);
        }
        if (pipe->closeEv != NULL) {
            np_completion_event_resolve(pipe->closeEv, NABTO_EC_OK);
            pipe->closeEv = NULL;
        }
    }
}

void pipe_abort(struct nc_virtual_pipe* pipe, np_error_code ec)
{
    if (pipe->writeEv != NULL) {
        pipe_resolve_write(pipe, ec);
    }
    if (pipe->readEv != NULL) {
        pipe_resolve_read(pipe, ec);
    }
    if (pipe->closeEv != NULL) {
        np_completion_event_resolve(pipe->closeEv, ec);
        pipe->closeEv = NULL;
    }
}

void pipe_resolve_write(struct nc_virtual_pipe* pipe, np_error_code ec)
{
    struct np_completion_event* ev = pipe->writeEv;
    pipe->writeEv = NULL;
    pipe->writeBuffer = NULL;
    pipe->writeBufferLength = 0;
    np_completion_event_resolve(ev, ec);
}

void pipe_resolve_read(struct nc_virtual_pipe* pipe, np_error_code ec)
{
    struct np_completion_event* ev = pipe->readEv;
    pipe->readEv = NULL;
    pipe->readBuffer = NULL;
    pipe->readBufferLength = 0;
    pipe->readLength = NULL;
    np_completion_event_resolve(ev, ec);
}
