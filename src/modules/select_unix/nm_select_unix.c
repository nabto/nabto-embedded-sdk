#include "nm_select_unix.h"
#include "nm_select_unix_tcp.h"
#include "nm_select_unix_udp.h"

#include <platform/np_logging.h>
#include <platform/np_util.h>


#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LOG NABTO_LOG_MODULE_UDP

// The time in microseconds to wait before select is called again after it has
// failed with another error than EINTR.
#define SELECT_ERROR_RETRY_WAIT_US 100000

/**
 * Helper function declarations
 */
static void build_fd_sets(struct nm_select_unix* ctx);
static void* network_thread(void* data);

static int nm_select_unix_inf_wait(struct nm_select_unix* ctx);
static void select_error_retry_wait(void);

static void nm_select_unix_read(struct nm_select_unix* ctx, int nfds);


/**
 * Api functions start
 */
np_error_code nm_select_unix_init(struct nm_select_unix* ctx)
{
    nn_llist_init(&ctx->udpSockets);
    nn_llist_init(&ctx->tcpSockets);
    ctx->stopped = false;
    ctx->thread = 0;
    pthread_mutex_init(&ctx->mutex, NULL);
    if (pipe(ctx->pipefd) == -1) {
        NABTO_LOG_ERROR(LOG, "Failed to create pipe %s", strerror(errno));
        return NABTO_EC_UNKNOWN;
    }

    return NABTO_EC_OK;
}

void nm_select_unix_deinit(struct nm_select_unix* ctx)
{
    nm_select_unix_stop(ctx);

    if (ctx->thread != 0) {
        pthread_join(ctx->thread, NULL);
    }
    close(ctx->pipefd[0]);
    close(ctx->pipefd[1]);
}

void nm_select_unix_run(struct nm_select_unix* ctx)
{
    pthread_create(&ctx->thread, NULL, &network_thread, ctx);
}

void nm_select_unix_stop(struct nm_select_unix* ctx)
{
    nm_select_unix_lock(ctx);
    ctx->stopped = true;
    nm_select_unix_unlock(ctx);
    nm_select_unix_notify(ctx);
}

int nm_select_unix_inf_wait(struct nm_select_unix* ctx)
{
    int nfds = 0;
    build_fd_sets(ctx);
    nfds = select(NP_MAX(ctx->maxReadFd, ctx->maxWriteFd)+1, &ctx->readFds, &ctx->writeFds, NULL, NULL);
    if (nfds < 0) {
        int err = errno;
        if (err == EINTR) {
            // A signal was handled on this thread, that is not an error.
            NABTO_LOG_TRACE(LOG, "select was interrupted by a signal");
        } else {
            NABTO_LOG_ERROR(LOG, "Error in select: (%i) '%s'", err, strerror(err));
            // The caller calls select again. If the error is still there, it
            // would do that in a loop which uses a full core.
            select_error_retry_wait();
        }
    } else {
        NABTO_LOG_TRACE(LOG, "select returned with %i file descriptors", nfds);
    }
    return nfds;
}

int nm_select_unix_timed_wait(struct nm_select_unix* ctx, uint32_t ms)
{
    NABTO_LOG_TRACE(LOG, "timed wait %d", ms);
    int nfds = 0;
    struct timeval timeout_val;
    timeout_val.tv_sec = (ms/1000);
    // %1000 means this cannot be bigger than 1000000
    timeout_val.tv_usec = (long)((ms)%1000)*1000;
    build_fd_sets(ctx);
    nfds = select(NP_MAX(ctx->maxReadFd, ctx->maxWriteFd)+1, &ctx->readFds, &ctx->writeFds, NULL, &timeout_val);
    if (nfds < 0) {
        NABTO_LOG_ERROR(LOG, "Error in select wait: (%i) '%s'", errno, strerror(errno));
    }
    return nfds;
}

void select_error_retry_wait(void)
{
    struct timeval wait;
    wait.tv_sec = 0;
    wait.tv_usec = SELECT_ERROR_RETRY_WAIT_US;
    select(0, NULL, NULL, NULL, &wait);
}

void nm_select_unix_read(struct nm_select_unix* ctx, int nfds)
{
    char one = 0;
    NABTO_LOG_TRACE(LOG, "read: %i", nfds);

    if (FD_ISSET(ctx->pipefd[0], &ctx->readFds)) {
        if (read(ctx->pipefd[0], &one, 1) < 0) {
            NABTO_LOG_ERROR(LOG, "Failed to read from notify pipe: (%i) '%s'", errno, strerror(errno));
        }
    }
    if (FD_ISSET(ctx->pipefd[1], &ctx->readFds)) {
        if (read(ctx->pipefd[1], &one, 1) < 0) {
            NABTO_LOG_ERROR(LOG, "Failed to read from notify pipe: (%i) '%s'", errno, strerror(errno));
        }
    }

    nm_select_unix_udp_handle_select(ctx, nfds);
    nm_select_unix_tcp_handle_select(ctx, nfds);
}

/**
 * Helper functions start
 */

void build_fd_sets(struct nm_select_unix* ctx)
{
    FD_ZERO(&ctx->readFds);
    FD_ZERO(&ctx->writeFds);
    ctx->maxReadFd = 0;
    ctx->maxWriteFd = 0;
    FD_SET(ctx->pipefd[0], &ctx->readFds);
    ctx->maxReadFd = NP_MAX(ctx->maxReadFd, ctx->pipefd[0]);
    FD_SET(ctx->pipefd[1], &ctx->readFds);
    ctx->maxReadFd = NP_MAX(ctx->maxReadFd, ctx->pipefd[1]);

    // ensure there isn't other threads manipulating the list of
    // sockets.
    nm_select_unix_udp_build_fd_sets(ctx);

    nm_select_unix_tcp_build_fd_sets(ctx);
}

void nm_select_unix_notify(struct nm_select_unix* ctx)
{
    if (write(ctx->pipefd[1], "1", 1) < 0) {
        NABTO_LOG_ERROR(LOG, "Failed to write to notify pipe: (%i) '%s'", errno, strerror(errno));
    }
}

void* network_thread(void* data)
{
    struct nm_select_unix* ctx = data;
    while(true) {
        int nfds = 0;
        nm_select_unix_lock(ctx);
        bool stopped = ctx->stopped;
        nm_select_unix_unlock(ctx);
        if (stopped) {
            return NULL;
        }
        // Wait for events.
        nfds = nm_select_unix_inf_wait(ctx);
        if (nfds < 0) {
            // select failed, e.g. it was interrupted by a signal. It has
            // left the fd sets as they were built, so they do not tell which
            // sockets are ready: the notify pipe looks readable, and reading
            // it blocks this thread until the next notify. Wait again.
            continue;
        }
        nm_select_unix_read(ctx, nfds);
    }
    return NULL;
}



void nm_select_unix_lock(struct nm_select_unix* ctx)
{
    pthread_mutex_lock(&ctx->mutex);
}

void nm_select_unix_unlock(struct nm_select_unix* ctx)
{
    pthread_mutex_unlock(&ctx->mutex);
}
