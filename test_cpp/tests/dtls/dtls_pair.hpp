#pragma once

#include <nabto/nabto_device_config.h>
#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <platform/np_completion_event.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_platform.h>

#include "../attach/certificates.hpp"

#include <algorithm>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <vector>
#include <util/test_owner.hpp>

#ifndef NABTO_DEVICE_DTLS_CLIENT_ONLY

namespace nabto {
namespace test {

/**
 * A device DTLS client connected to a device DTLS server through an in-memory
 * pipe. Every call into the DTLS modules is made from the platform event
 * thread.
 */
class DtlsPair {
 public:
    // Owner of the completion events of the pair, it outlives them.
    static TestOwner& owner()
    {
        static TestOwner o;
        return o;
    }

    DtlsPair(TestPlatform& tp) : pl_(tp.getPlatform())
    {
        np_event_queue_create_event(&pl_->eq, &DtlsPair::deliver, this, &deliverEvent_);
        np_completion_event_init(&pl_->eq, &sendCtx_.ev, &DtlsPair::sent, this, &owner().ref);
    }

    ~DtlsPair()
    {
        runOnEventThread([this]() {
            if (cli_ != NULL) {
                pl_->dtlsC.destroy_connection(cli_);
            }
            if (srvConn_ != NULL) {
                pl_->dtlsS.destroy_connection(srvConn_);
            }
            if (srv_ != NULL) {
                pl_->dtlsS.destroy(srv_);
            }
            toServer_.clear();
            toClient_.clear();
        });
        np_completion_event_deinit(&sendCtx_.ev);
        for (auto& q : queued_) {
            np_completion_event_deinit(&q->ev);
        }
        np_completion_event_deinit(&closeEv_);
        np_event_queue_destroy_event(&pl_->eq, deliverEvent_);
    }

    /**
     * Queue count sends on the server connection and close it before any of
     * them are sent. Returns true if the close completes.
     */
    bool serverCloseWithQueuedSends(size_t count)
    {
        queuedPayload_.assign(10, 0x42);
        for (size_t i = 0; i < count; i++) {
            auto q = std::make_unique<struct np_dtls_send_context>();
            np_completion_event_init(&pl_->eq, &q->ev, [](np_error_code ec, void* d) { (void)ec; (void)d; }, NULL, &owner().ref);
            q->buffer = queuedPayload_.data();
            q->bufferSize = (uint16_t)queuedPayload_.size();
            q->channelId = NP_DTLS_DEFAULT_CHANNEL_ID;
            queued_.push_back(std::move(q));
        }
        np_completion_event_init(&pl_->eq, &closeEv_, [](np_error_code ec, void* d) {
            (void)ec;
            ((std::promise<void>*)d)->set_value();
        }, &closed_, &owner().ref);
        // Results are collected on the event thread and checked here, on
        // the test thread.
        std::vector<np_error_code> sendResults;
        runOnEventThread([&]() {
            for (auto& q : queued_) {
                sendResults.push_back(pl_->dtlsS.async_send_data(pl_, srvConn_, q.get()));
            }
            pl_->dtlsS.async_close(pl_, srvConn_, &closeEv_);
        });
        BOOST_TEST(sendResults == std::vector<np_error_code>(count, NABTO_EC_OK), boost::test_tools::per_element());
        return closed_.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    }

    /**
     * @param noBuffersForCreate  No communication buffer can be allocated
     *                            while the connections are created, as when
     *                            a buffer pool is exhausted.
     */
    void connect(bool noBuffersForCreate = false)
    {
        const std::string& cert = localhostMultiNabtoNetCert;
        const std::string& key = privateKey;
        // The setup runs on the event thread. A failed step ends it and is
        // reported on the test thread: An assertion which throws on the
        // event thread would leave this thread waiting for ever.
        const char* failedStep = NULL;
        runOnEventThread([&]() {
            if (pl_->dtlsS.create(pl_, &srv_) != NABTO_EC_OK) {
                failedStep = "create the dtls server";
                return;
            }
            if (pl_->dtlsS.set_keys(srv_, (const unsigned char*)cert.c_str(), cert.size(), (const unsigned char*)key.c_str(), key.size()) != NABTO_EC_OK) {
                failedStep = "set the keys of the dtls server";
                return;
            }
            if (pl_->dtlsC.set_keys(pl_, (const unsigned char*)cert.c_str(), cert.size(), (const unsigned char*)key.c_str(), key.size()) != NABTO_EC_OK) {
                failedStep = "set the keys of the dtls client";
                return;
            }

            struct np_communication_buffer* (*allocate)(void) = pl_->buf.allocate;
            if (noBuffersForCreate) {
                pl_->buf.allocate = []() -> struct np_communication_buffer* { return NULL; };
            }
            np_error_code srvEc = pl_->dtlsS.create_connection(srv_, &srvConn_, &DtlsPair::serverSender, &DtlsPair::serverData, &DtlsPair::serverEvent, this);
            np_error_code cliEc = pl_->dtlsC.create_client_connection(pl_, &cli_, &DtlsPair::clientSender, &DtlsPair::clientData, &DtlsPair::clientEvent, this);
            pl_->buf.allocate = allocate;
            if (srvEc != NABTO_EC_OK) {
                failedStep = "create the server connection";
                return;
            }
            if (cliEc != NABTO_EC_OK) {
                failedStep = "create the client connection";
                return;
            }
            if (pl_->dtlsC.connect(cli_) != NABTO_EC_OK) {
                failedStep = "connect the client";
            }
        });
        BOOST_REQUIRE_MESSAGE(failedStep == NULL, "dtls setup failed: could not " << (failedStep != NULL ? failedStep : ""));
        BOOST_REQUIRE(handshake_.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    }

    np_error_code clientSend(size_t size) { return send(std::vector<uint8_t>(size, 0x42), true); }
    np_error_code serverSend(size_t size) { return send(std::vector<uint8_t>(size, 0x42), false); }
    np_error_code clientSendBytes(const std::vector<uint8_t>& data) { return send(data, true); }
    np_error_code serverSendBytes(const std::vector<uint8_t>& data) { return send(data, false); }

    // Size of the last application packet delivered to the client and the
    // server respectively.
    size_t clientReceived_ = 0;
    size_t serverReceived_ = 0;
    // The last application packet delivered to the client and the server
    // respectively.
    std::vector<uint8_t> clientReceivedBytes_;
    std::vector<uint8_t> serverReceivedBytes_;
    // Largest datagram either side has given to its send callback.
    size_t maxDatagram_ = 0;
    // Sequence number of the last application packet delivered to the client
    // and the server respectively.
    uint64_t clientSeq_ = 0;
    uint64_t serverSeq_ = 0;

 private:
    np_error_code send(const std::vector<uint8_t>& data, bool fromClient)
    {
        payload_ = data;
        sendCtx_.buffer = payload_.data();
        sendCtx_.bufferSize = (uint16_t)payload_.size();
        sendCtx_.channelId = NP_DTLS_DEFAULT_CHANNEL_ID;
        sentPromise_ = std::promise<np_error_code>();
        std::future<np_error_code> f = sentPromise_.get_future();
        runOnEventThread([&]() {
            np_error_code ec;
            if (fromClient) {
                ec = pl_->dtlsC.async_send_data(cli_, &sendCtx_);
            } else {
                ec = pl_->dtlsS.async_send_data(pl_, srvConn_, &sendCtx_);
            }
            if (ec != NABTO_EC_OK) {
                // The send context was not taken, so it is not armed.
                np_completion_event_arm(&sendCtx_.ev);
                np_completion_event_resolve(&sendCtx_.ev, ec);
            }
        });
        BOOST_REQUIRE(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        np_error_code ec = f.get();
        // Let the record, if any, reach the peer.
        runOnEventThread([]() {});
        return ec;
    }

    void runOnEventThread(std::function<void()> fn)
    {
        struct Ctx {
            std::function<void()> fn;
            std::promise<void> done;
        } ctx{fn, {}};
        struct np_event* ev = NULL;
        np_event_queue_create_event(&pl_->eq, [](void* d) {
            Ctx* c = (Ctx*)d;
            c->fn();
            c->done.set_value();
        }, &ctx, &ev);
        np_event_queue_post(&pl_->eq, ev);
        ctx.done.get_future().get();
        np_event_queue_destroy_event(&pl_->eq, ev);
    }

    static np_error_code clientSender(uint8_t channelId, uint8_t* buffer, uint16_t bufferSize, struct np_completion_event* cb, void* data)
    {
        (void)channelId;
        DtlsPair* self = (DtlsPair*)data;
        self->toServer_.emplace_back(buffer, buffer + bufferSize);
        self->maxDatagram_ = std::max(self->maxDatagram_, (size_t)bufferSize);
        np_event_queue_post_maybe_double(&self->pl_->eq, self->deliverEvent_);
        np_completion_event_arm(cb);
        np_completion_event_resolve(cb, NABTO_EC_OK);
        return NABTO_EC_OK;
    }

    static np_error_code serverSender(uint8_t channelId, uint8_t* buffer, uint16_t bufferSize, struct np_completion_event* cb, void* data)
    {
        (void)channelId;
        DtlsPair* self = (DtlsPair*)data;
        self->toClient_.emplace_back(buffer, buffer + bufferSize);
        self->maxDatagram_ = std::max(self->maxDatagram_, (size_t)bufferSize);
        np_event_queue_post_maybe_double(&self->pl_->eq, self->deliverEvent_);
        np_completion_event_arm(cb);
        np_completion_event_resolve(cb, NABTO_EC_OK);
        return NABTO_EC_OK;
    }

    // Packets are handed to the peer from a separate event, so a DTLS
    // module is never re-entered from inside its own send callback.
    static void deliver(void* data)
    {
        DtlsPair* self = (DtlsPair*)data;
        while (!self->toServer_.empty() || !self->toClient_.empty()) {
            if (!self->toServer_.empty()) {
                std::vector<uint8_t> p = std::move(self->toServer_.front());
                self->toServer_.pop_front();
                self->pl_->dtlsS.handle_packet(self->pl_, self->srvConn_, NP_DTLS_DEFAULT_CHANNEL_ID, p.data(), (uint16_t)p.size());
            }
            if (!self->toClient_.empty()) {
                std::vector<uint8_t> p = std::move(self->toClient_.front());
                self->toClient_.pop_front();
                self->pl_->dtlsC.handle_packet(self->cli_, NP_DTLS_DEFAULT_CHANNEL_ID, p.data(), (uint16_t)p.size());
            }
        }
    }

    static void sent(np_error_code ec, void* data)
    {
        DtlsPair* self = (DtlsPair*)data;
        self->sentPromise_.set_value(ec);
    }

    static void clientEvent(enum np_dtls_event event, void* data)
    {
        DtlsPair* self = (DtlsPair*)data;
        if (event == NP_DTLS_EVENT_HANDSHAKE_COMPLETE) {
            self->handshake_.set_value();
        }
    }

    static void serverEvent(enum np_dtls_event event, void* data)
    {
        (void)event;
        (void)data;
    }

    static void clientData(uint8_t channelId, uint64_t seq, uint8_t* buffer, uint16_t bufferSize, void* data)
    {
        (void)channelId;
        ((DtlsPair*)data)->clientReceived_ = bufferSize;
        ((DtlsPair*)data)->clientReceivedBytes_.assign(buffer, buffer + bufferSize);
        ((DtlsPair*)data)->clientSeq_ = seq;
    }

    static void serverData(uint8_t channelId, uint64_t seq, uint8_t* buffer, uint16_t bufferSize, void* data)
    {
        (void)channelId;
        ((DtlsPair*)data)->serverReceived_ = bufferSize;
        ((DtlsPair*)data)->serverReceivedBytes_.assign(buffer, buffer + bufferSize);
        ((DtlsPair*)data)->serverSeq_ = seq;
    }

    struct np_platform* pl_;
    struct np_event* deliverEvent_ = NULL;
    struct np_dtls_srv* srv_ = NULL;
    struct np_dtls_srv_connection* srvConn_ = NULL;
    struct np_dtls_cli_connection* cli_ = NULL;
    std::deque<std::vector<uint8_t> > toServer_;
    std::deque<std::vector<uint8_t> > toClient_;
    std::promise<void> handshake_;
    struct np_dtls_send_context sendCtx_;
    std::vector<uint8_t> payload_;
    std::promise<np_error_code> sentPromise_;
    std::vector<std::unique_ptr<struct np_dtls_send_context> > queued_;
    std::vector<uint8_t> queuedPayload_;
    struct np_completion_event closeEv_ = {};
    std::promise<void> closed_;
};

} } // namespace

#endif
