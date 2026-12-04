#include <nabto/nabto_device_config.h>
#include <boost/test/unit_test.hpp>

#include <test_platform.hpp>

#include <platform/np_platform.h>

#include "dtls_pair.hpp"

#ifndef NABTO_DEVICE_DTLS_CLIENT_ONLY

BOOST_AUTO_TEST_SUITE(dtls_record_size)

BOOST_AUTO_TEST_CASE(client_send_larger_than_communication_buffer)
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    // A record for this payload does not fit in a communication buffer. It
    // must not be copied past the end of the buffer, and never reaches the
    // peer.
    np_error_code ec = pair.clientSend(1500);
#if defined(NABTO_DEVICE_MBEDTLS)
    // The mtu makes mbedtls refuse the data before a record is made.
    BOOST_TEST(ec != NABTO_EC_OK);
#else
    (void)ec;
#endif
    BOOST_TEST(pair.serverReceived_ == 0u);
}

BOOST_AUTO_TEST_CASE(server_send_larger_than_communication_buffer)
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    np_error_code ec = pair.serverSend(1500);
#if defined(NABTO_DEVICE_MBEDTLS)
    BOOST_TEST(ec != NABTO_EC_OK);
#else
    (void)ec;
#endif
    BOOST_TEST(pair.clientReceived_ == 0u);
}

BOOST_AUTO_TEST_CASE(create_connection_without_free_communication_buffers)
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    // Setting the mtu must not need a communication buffer.
    pair.connect(/*noBuffersForCreate*/ true);
}

BOOST_AUTO_TEST_CASE(max_plaintext_fits_in_a_record)
{
    auto tp = nabto::test::TestPlatform::create();
    struct np_platform* pl = tp->getPlatform();
    struct np_communication_buffer* buf = pl->buf.allocate();
    size_t maxPlaintext = pl->buf.size(buf) - NP_DTLS_MAX_SEND_OVERHEAD;
    pl->buf.free(buf);

    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    BOOST_TEST(pair.clientSend(maxPlaintext) == NABTO_EC_OK);
    BOOST_TEST(pair.serverReceived_ == maxPlaintext);
    BOOST_TEST(pair.serverSend(maxPlaintext) == NABTO_EC_OK);
    BOOST_TEST(pair.clientReceived_ == maxPlaintext);
}

BOOST_AUTO_TEST_CASE(datagrams_leave_room_for_connection_id_header)
{
    auto tp = nabto::test::TestPlatform::create();
    struct np_platform* pl = tp->getPlatform();
    struct np_communication_buffer* buf = pl->buf.allocate();
    size_t bufferSize = pl->buf.size(buf);
    pl->buf.free(buf);

    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    // Client connections put a connection id header in front of each
    // datagram in the same communication buffer. Payloads up to the largest
    // which would fit a record in a whole buffer must not produce a datagram
    // without room for the header.
    // Actual record overhead with TLS_ECDHE_ECDSA_WITH_AES_128_CCM, see
    // NP_DTLS_MAX_RECORD_OVERHEAD.
    const size_t recordOverhead = 37;
    for (size_t size = bufferSize - NP_DTLS_MAX_SEND_OVERHEAD; size <= bufferSize - recordOverhead; size++) {
        pair.clientSend(size);
        pair.serverSend(size);
    }
    BOOST_TEST(pair.maxDatagram_ <= bufferSize - NP_DTLS_CONNECTION_ID_HEADER_SIZE);
}

BOOST_AUTO_TEST_CASE(data_handler_gets_the_record_sequence_number)
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    // The sequence number given to the data handler is the 2 byte epoch and
    // the 6 byte sequence number of the record, as mbedtls reports it. The
    // application data is in epoch 1 and each record has the next number.
    BOOST_TEST(pair.clientSend(10) == NABTO_EC_OK);
    uint64_t first = pair.serverSeq_;
    BOOST_TEST((first >> 48) == 1u);
    BOOST_TEST(pair.clientSend(10) == NABTO_EC_OK);
    BOOST_TEST(pair.serverSeq_ == first + 1);
    BOOST_TEST(pair.clientSend(10) == NABTO_EC_OK);
    BOOST_TEST(pair.serverSeq_ == first + 2);

    BOOST_TEST(pair.serverSend(10) == NABTO_EC_OK);
    first = pair.clientSeq_;
    BOOST_TEST((first >> 48) == 1u);
    BOOST_TEST(pair.serverSend(10) == NABTO_EC_OK);
    BOOST_TEST(pair.clientSeq_ == first + 1);
}

BOOST_AUTO_TEST_CASE(server_close_with_queued_sends_completes)
{
    auto tp = nabto::test::TestPlatform::create();
    nabto::test::DtlsPair pair(*tp);
    pair.connect();

    // The queued sends are resolved and the close completes.
    BOOST_TEST(pair.serverCloseWithQueuedSends(3));
}

BOOST_AUTO_TEST_SUITE_END()

#endif
