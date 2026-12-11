#include <boost/test/unit_test.hpp>

#include "iam_util.hpp"
#include "../spake2/spake2_util.hpp"
#include "../../util/helper.hpp"

#include <nabto/nabto_device.h>
#include <nabto/nabto_device_virtual.h>
#include <modules/iam/nm_iam.h>
#include <modules/iam/nm_iam_user.h>
#include <modules/iam/nm_iam_serializer.h>
#include <modules/iam/nm_iam_internal.h>
#include <modules/iam/nm_iam_pairing.h>
#include <nn/string_set.h>

#include <platform/np_allocator.h>

// Before nabto_device_defines.h, which includes it without C linkage.
extern "C" {
#include <modules/tcp_tunnel/nm_tcp_tunnel.h>
}
#include <api/nabto_device_defines.h>

#include <nlohmann/json.hpp>
#include <iomanip>

namespace nabto {
namespace test {


std::string s2 = R"(
{
  "OpenPairingPassword":"password",
  "OpenPairingSct":"token",
  "FriendlyName":"Friendly Name",
  "OpenPairingRole": "Admin",
  "InitialPairingUsername": "testuser",
  "LocalOpenPairing": true,
  "PasswordOpenPairing": true,
  "PasswordInvitePairing": true,
  "LocalInitialPairing": true,
  "Users": [
    {
      "DisplayName":"Display Name",
      "Fingerprints": [
        {
          "Fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "Name": "myphone"
        },
        {
          "Fingerprint":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "Name": "yourphone"
        }
      ],
      "Role":"Admin",
      "Password":"password2",
      "Username":"testuser",
      "OauthSubject":"oauth_subject"
    },
    {
      "DisplayName":"Second Name",
      "Fingerprints": [],
      "Role":"Admin",
      "Password":"password3",
      "Username":"otheruser",
      "OauthSubject":"other_subject"
    }
  ],
  "Version":2
}
)";

std::string c2 = R"(
{
  "Config": {
    "UnpairedRole":"TestRole"
  },
  "Policies": [
    {
      "Id":"TestPolicy",
      "Statements": [
        {
          "Actions":[
            "IAM:PairingPasswordOpen",
            "IAM:PairingPasswordInvite",
            "Test:bar"
          ],
          "Effect":"Allow"
        }
      ]
    },
    {
      "Id":"AdminPolicy",
      "Statements": [
        {
          "Actions":[
            "Admin:foo",
            "Admin:bar"
          ],
          "Effect":"Allow"
        }
      ]
    },
    {
      "Id":"IamUsers",
      "Statements": [
        {
          "Actions":[
            "IAM:ListUsers",
            "IAM:GetUser",
            "IAM:DeleteUser",
            "IAM:SetUserRole",
            "IAM:ListRoles",
            "IAM:CreateUser",
            "IAM:SetUserPassword",
            "IAM:SetUserFingerprint",
            "IAM:SetUserDisplayName",
            "IAM:SetUserOauthSubject",
            "IAM:SetSettings",
            "IAM:GetSettings"
          ],
          "Effect":"Allow"
        }
      ]
    }
  ],
  "Roles":[
    {
      "Id":"TestRole",
      "Policies":[
        "TestPolicy"
      ]
    },
    {
      "Id":"Admin",
      "Policies":[
        "TestPolicy",
        "AdminPolicy",
        "IamUsers"
      ]
    }

  ],
  "Version":1
}
)";

const std::string aFp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const std::string bFp = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const std::string cFp = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

}
} // namespaces

BOOST_AUTO_TEST_SUITE(iam)

BOOST_AUTO_TEST_CASE(set_notification_categories, *boost::unit_test::timeout(180))
{
    NabtoDevice* d = nabto_device_new();
    const char* logLevel = getenv("NABTO_LOG_LEVEL");
    if (logLevel != NULL) {
        nabto_device_set_log_level(d, logLevel);
        nabto_device_set_log_std_out_callback(d);
    }
    struct nm_iam iam;
    nm_iam_init(&iam, d, NULL);
    struct nn_string_set cats;
    nn_string_set_init(&cats, np_allocator_get());
    nn_string_set_insert(&cats, "cat1");
    nn_string_set_insert(&cats, "cat2");
    BOOST_TEST(nm_iam_set_notification_categories(&iam, &cats) == NM_IAM_ERROR_OK);
    nn_string_set_deinit(&cats);

    BOOST_TEST(nn_string_set_contains(&iam.notificationCategories, "cat1"));
    BOOST_TEST(nn_string_set_contains(&iam.notificationCategories, "cat2"));

    nabto_device_stop(d);
    nm_iam_deinit(&iam);
    nabto_device_free(d);
}

// A platform integration can leave out mDNS. Loading a state with a friendly
// name must still work there, the friendly name is just not advertised.
BOOST_AUTO_TEST_CASE(load_state_friendly_name_without_mdns, *boost::unit_test::timeout(180))
{
    NabtoDevice* d = nabto_device_new();
    // Simulate a platform without an mDNS module. The device is never started,
    // so the mDNS module is not used by anything else.
    struct nabto_device_context* dev = (struct nabto_device_context*)d;
    dev->core.pl->mdns.mptr = NULL;
    BOOST_TEST(nabto_device_mdns_add_txt_item(d, "fn", "x") == NABTO_DEVICE_EC_NOT_IMPLEMENTED);

    struct nn_log iamLogger;
    iamLogger.logPrint = &nabto::test::iam_logger;
    struct nm_iam iam;
    nm_iam_init(&iam, d, &iamLogger);

    struct nm_iam_configuration* conf = nm_iam_configuration_new();
    BOOST_TEST(nm_iam_serializer_configuration_load_json(conf, nabto::test::c2.c_str(), NULL) == true);
    BOOST_TEST(nm_iam_load_configuration(&iam, conf));

    struct nm_iam_state* state = nm_iam_state_new();
    BOOST_TEST(nm_iam_serializer_state_load_json(state, nabto::test::s2.c_str(), NULL) == true);
    BOOST_TEST((state->friendlyName != NULL));
    BOOST_TEST(nm_iam_load_state(&iam, state));

    nabto_device_stop(d);
    nm_iam_deinit(&iam);
    nabto_device_free(d);
}

BOOST_AUTO_TEST_CASE(expire_auth_on_close, *boost::unit_test::timeout(180))
{
    NabtoDevice* d = nabto_device_new();
    struct nn_log iamLogger;
    iamLogger.logPrint = &nabto::test::iam_logger;

    const char* logLevel = getenv("NABTO_LOG_LEVEL");
    if (logLevel != NULL) {
        nabto_device_set_log_level(d, logLevel);
        nabto_device_set_log_std_out_callback(d);
    }
    struct nm_iam iam;
    nm_iam_init(&iam, d, &iamLogger);

    struct nm_iam_configuration* conf = nm_iam_configuration_new();
    BOOST_TEST(nm_iam_serializer_configuration_load_json(conf, nabto::test::c2.c_str(), NULL) == true);

    struct nm_iam_state* state = nm_iam_state_new();
    BOOST_TEST(nm_iam_serializer_state_load_json(state, nabto::test::s2.c_str(), NULL) == true);

    BOOST_TEST(nm_iam_load_configuration(&iam, conf));
    BOOST_TEST(nm_iam_load_state(&iam, state));

    NabtoDeviceVirtualConnection* connection = nabto_device_virtual_connection_new(d);

    NabtoDeviceConnectionRef ref = nabto_device_connection_get_connection_ref(connection);

    nm_iam_lock(&iam);
    BOOST_TEST((nn_vector_size(&iam.authorizedConnections) == 0));
    nm_iam_unlock(&iam);

    BOOST_TEST(!nm_iam_check_access(&iam, ref, "Admin:foo", NULL));

    BOOST_TEST(nm_iam_authorize_connection(&iam, ref, "testuser") == NM_IAM_ERROR_OK);

    nm_iam_lock(&iam);
    BOOST_TEST((nn_vector_size(&iam.authorizedConnections) == 1));
    nm_iam_unlock(&iam);

    BOOST_TEST(nm_iam_check_access(&iam, ref, "Admin:foo", NULL));


    nabto_device_virtual_connection_free(connection);

    // This IAM check fails because the reference is invalid, not because it was cleaned up
    BOOST_TEST(!nm_iam_check_access(&iam, ref, "Admin:foo", NULL));


    // This test fails most of the time because we do not have a good way of making the test wait for the connection event to reach the IAM module, and for the module to handle the event.
    // nm_iam_lock(&iam);
    // BOOST_TEST((nn_vector_size(&iam.authorizedConnections) == 0));
    // nm_iam_unlock(&iam);

    nabto_device_stop(d);
    nm_iam_deinit(&iam);
    nabto_device_free(d);
}

// A connection authorized with nm_iam_authorize_connection() must not keep
// referring to the user after the user is deleted, or the user it referred to
// is freed by loading a new state. Before the fix this was a use after free,
// which AddressSanitizer reports.
BOOST_AUTO_TEST_CASE(authorized_connection_user_deleted, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    BOOST_TEST(nm_iam_delete_user(&ctx.iam_, "testuser") == NM_IAM_ERROR_OK);

    BOOST_TEST(!nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    ctx.createCoapRequest(NABTO_DEVICE_COAP_GET, "/iam/me");
    ctx.executeCoap(404);
}

BOOST_AUTO_TEST_CASE(authorized_connection_load_state, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "otheruser") == NM_IAM_ERROR_OK);
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    // The same users in a new state, the authorization follows the username.
    {
        struct nm_iam_state* state = nm_iam_state_new();
        BOOST_TEST(nm_iam_serializer_state_load_json(state, nabto::test::s2.c_str(), NULL) == true);
        BOOST_TEST(nm_iam_load_state(&ctx.iam_, state));
    }
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    ctx.createCoapRequest(NABTO_DEVICE_COAP_GET, "/iam/me");
    ctx.executeCoap(205);

    // A state without the user removes the authorization.
    {
        struct nm_iam_state* state = nm_iam_state_new();
        BOOST_TEST(nm_iam_serializer_state_load_json(state, nabto::test::s2.c_str(), NULL) == true);
        struct nm_iam_user* user = NULL;
        void* u;
        NN_LLIST_FOREACH(u, &state->users) {
            if (strcmp(((struct nm_iam_user*)u)->username, "otheruser") == 0) {
                user = (struct nm_iam_user*)u;
            }
        }
        BOOST_REQUIRE(user != NULL);
        nn_llist_erase_node(&user->listNode);
        nm_iam_user_free(user);
        BOOST_TEST(nm_iam_load_state(&ctx.iam_, state));
    }
    BOOST_TEST(!nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));
}

BOOST_AUTO_TEST_CASE(user_multi_fingerprint, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    BOOST_TEST(!nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());

    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::bFp.c_str());

    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));
}

BOOST_AUTO_TEST_CASE(get_user_wellformed, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_GET, "/iam/users/testuser");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(205);

    uint16_t ct;
    nabto_device_virtual_coap_request_get_response_content_format(ctx.req_, &ct);
    BOOST_TEST(ct == NABTO_DEVICE_COAP_CONTENT_FORMAT_APPLICATION_CBOR);

    uint8_t* pl = NULL;
    size_t plLen;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(ctx.req_, (void**)&pl, &plLen) == NABTO_DEVICE_EC_OK);

    BOOST_REQUIRE(pl != NULL);
    BOOST_REQUIRE(plLen > 0);

    std::vector<uint8_t> plVec(pl, pl+plLen);
    auto resp = nlohmann::json::from_cbor(plVec);

    BOOST_TEST(resp["DisplayName"].get<std::string>() == "Display Name");
    BOOST_TEST(resp["Fingerprint"].get<std::string>() == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    BOOST_TEST(resp["OauthSubject"].get<std::string>() == "oauth_subject");
    BOOST_TEST(resp["Role"].get<std::string>() == "Admin");
    BOOST_TEST(resp["Username"].get<std::string>() == "testuser");
    BOOST_TEST((resp["Fingerprints"].size() == 2));
    BOOST_TEST(resp["Fingerprints"][0]["Fingerprint"].get<std::string>() == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    BOOST_TEST(resp["Fingerprints"][0]["Name"].get<std::string>() == "myphone");
    BOOST_TEST(resp["Fingerprints"][1]["Fingerprint"].get<std::string>() == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    BOOST_TEST(resp["Fingerprints"][1]["Name"].get<std::string>() == "yourphone");
}

BOOST_AUTO_TEST_CASE(can_remove_displayname, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST(strcmp(usr->displayName, "Display Name") == 0);
        nm_iam_user_free(usr);
    }

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/display-name");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_CHECK(usr->displayName == NULL);
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(can_remove_fingerprint, *boost::unit_test::timeout(180))
{

    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->name, "myphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, nabto::test::aFp.c_str()) == 0);
            }
            else {
                BOOST_CHECK(strcmp(fp->fingerprint, nabto::test::bFp.c_str()) == 0);
                BOOST_CHECK(strcmp(fp->name, "yourphone") == 0);
            }
        }
        nm_iam_user_free(usr);
    }
    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/fingerprint");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->name, "myphone") == 0 || strcmp(fp->fingerprint, nabto::test::aFp.c_str()) == 0) {
                BOOST_TEST(false);
            }
            else {
                BOOST_CHECK(strcmp(fp->fingerprint, nabto::test::bFp.c_str()) == 0);
                BOOST_CHECK(strcmp(fp->name, "yourphone") == 0);
            }
        }
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(coap_add_fingerprint, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());

    std::string path = "/iam/users/testuser/fingerprints/" + nabto::test::cFp;
    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, path);
    nlohmann::json root;
    root["FingerprintName"] = "mynewphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            if (strcmp(fp->name, "mynewphone") == 0) {
                found = true;
                BOOST_CHECK(strcmp(fp->fingerprint, nabto::test::cFp.c_str()) == 0);
            }
        }
        BOOST_CHECK(found);
        nm_iam_user_free(usr);
    }

    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::cFp.c_str());
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));
}

BOOST_AUTO_TEST_CASE(coap_add_fingerprint_invalid, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());

    auto fingerprintCount = [&]() {
        auto usr = ctx.findStateUser("testuser");
        BOOST_REQUIRE(usr != NULL);
        size_t n = nn_llist_size(&usr->fingerprints);
        nm_iam_user_free(usr);
        return n;
    };
    size_t before = fingerprintCount();

    // A fingerprint which is not 64 characters.
    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/fingerprints/abcd");
    nlohmann::json root;
    root["FingerprintName"] = "mynewphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(400);

    // A fingerprint name longer than the display name limit.
    std::string path = "/iam/users/testuser/fingerprints/" + nabto::test::cFp;
    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, path);
    root["FingerprintName"] = std::string(ctx.iam_.displayNameMaxLength + 1, 'a');
    ctx.setCborPayload(root);
    ctx.executeCoap(400);

    BOOST_TEST(fingerprintCount() == before);
}

BOOST_AUTO_TEST_CASE(coap_add_fingerprint_noname, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());

    std::string path = "/iam/users/testuser/fingerprints/" + nabto::test::cFp;
    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, path);
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->fingerprint, nabto::test::cFp.c_str()) == 0) {
                found = true;
                BOOST_CHECK(fp->name == NULL);
            }
        }
        BOOST_CHECK(found);
        nm_iam_user_free(usr);
    }

    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::cFp.c_str());
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));
}

BOOST_AUTO_TEST_CASE(coap_delete_fingerprint, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());
    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    std::string path = "/iam/users/testuser/fingerprints/" + nabto::test::aFp;
    ctx.createCoapRequest(NABTO_DEVICE_COAP_DELETE, path);
    ctx.executeCoap(202);

    BOOST_TEST(!nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            BOOST_TEST(strcmp(fp->fingerprint, nabto::test::aFp.c_str()) != 0);
        }
        nm_iam_user_free(usr);
    }

}

BOOST_AUTO_TEST_CASE(can_remove_oauth_sub, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST(strcmp(usr->oauthSubject, "oauth_subject") == 0);
        nm_iam_user_free(usr);
    }

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/oauth-subject");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST((usr->oauthSubject == NULL));
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(can_remove_password, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST(strcmp(usr->password, "password2") == 0);
        nm_iam_user_free(usr);
    }

    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/password");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(204);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_CHECK(usr->password == NULL);
        nm_iam_user_free(usr);
    }
}

static std::string response_payload(nabto::test::IamVirtualConnTester& ctx)
{
    void* payload = NULL;
    size_t payloadLength = 0;
    BOOST_TEST(nabto_device_virtual_coap_request_get_response_payload(ctx.req_, &payload, &payloadLength) == NABTO_DEVICE_EC_OK);
    return std::string((const char*)payload, payloadLength);
}

// The error responder must send exactly one response. A second response
// replaces the payload of the first, so the payload tells which one was sent.
// The replaced payloads leaked, which LeakSanitizer reports.
BOOST_AUTO_TEST_CASE(invalid_content_format_error_response, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/password");
    BOOST_TEST(nabto_device_virtual_coap_request_set_content_format(ctx.req_, NABTO_DEVICE_COAP_CONTENT_FORMAT_TEXT_PLAIN_UTF8) == NABTO_DEVICE_EC_OK);
    ctx.executeCoap(400);
    BOOST_TEST(response_payload(ctx) == "Invalid Content Format");
}

BOOST_AUTO_TEST_CASE(enforce_min_password_len, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST(strcmp(usr->password, "password2") == 0);
        nm_iam_user_free(usr);
    }
    BOOST_TEST(nm_iam_authorize_connection(&ctx.iam_, ctx.ref_, "testuser") == NM_IAM_ERROR_OK);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_PUT, "/iam/users/testuser/password");
    nlohmann::json root = "123";
    ctx.setCborPayload(root);
    ctx.executeCoap(400);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST(strcmp(usr->password, "password2") == 0);
        nm_iam_user_free(usr);
    }
}


BOOST_AUTO_TEST_CASE(pair_new_user, *boost::unit_test::timeout(180))
{
    struct nm_iam iam;
    NabtoDevice* d = nabto::test::buildIamTestDevice(nabto::test::c2, nabto::test::s2, &iam);
    iam.usernameMaxLength = 10;

    enum nm_iam_error e = nm_iam_internal_pair_new_client(&iam, "_((;;.::)", nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_INVALID_ARGUMENT);

    e = nm_iam_internal_pair_new_client(&iam, "abcdefghijkl", nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_INVALID_ARGUMENT);

    e = nm_iam_internal_pair_new_client(&iam, NULL, nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_INVALID_ARGUMENT);

    e = nm_iam_internal_pair_new_client(&iam, "myname", NULL, "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_INVALID_ARGUMENT);

    e = nm_iam_internal_pair_new_client(&iam, "testuser3", nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_USER_EXISTS);

    e = nm_iam_internal_pair_new_client(&iam, "testuser", nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_OK);

    e = nm_iam_internal_pair_new_client(&iam, "newuser", nabto::test::aFp.c_str(), "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_USER_EXISTS);

    nm_iam_state_set_open_pairing_role(iam.state, NULL);
    e = nm_iam_internal_pair_new_client(&iam, "newname", "1111111111111111111111111111111111111111111111111111111111111111", "myphone");
    BOOST_TEST(e == NM_IAM_ERROR_INTERNAL);

    nabto_device_stop(d);
    nm_iam_deinit(&iam);
    nabto_device_free(d);
}


BOOST_AUTO_TEST_CASE(pwd_open_pairing, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd(ctx.iam_.state->passwordOpenPassword);

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-open");
    nlohmann::json root;
    root["Username"] = "newuser";
    root["FingerprintName"] = "newphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    {
        auto usr = ctx.findStateUser("newuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_TEST(strcmp(fp->name, "newphone") == 0);
            BOOST_CHECK(fp->fingerprint != NULL);
            BOOST_CHECK(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
            found = true;
        }
        BOOST_CHECK(found);
        nm_iam_user_free(usr);
    }
}

// A 5.1 client sends the password in the request. The request is rejected,
// before the fix the client fingerprint leaked, which LeakSanitizer reports.
BOOST_AUTO_TEST_CASE(pwd_open_pairing_password_in_request, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd(ctx.iam_.state->passwordOpenPassword);

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-open");
    nlohmann::json root;
    root["Username"] = "newuser";
    root["Password"] = pwd;
    ctx.setCborPayload(root);
    ctx.executeCoap(400);

    auto usr = ctx.findStateUser("newuser");
    BOOST_TEST((usr == NULL));
}

BOOST_AUTO_TEST_CASE(pwd_open_pairing_max_users, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd(ctx.iam_.state->passwordOpenPassword);

    size_t users = nn_llist_size(&ctx.iam_.state->users);
    nm_iam_set_max_users(&ctx.iam_, users);

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-open");
    nlohmann::json root;
    root["Username"] = "newuser";
    ctx.setCborPayload(root);
    ctx.executeCoap(500);

    BOOST_TEST(nn_llist_size(&ctx.iam_.state->users) == users);
    auto usr = ctx.findStateUser("newuser");
    BOOST_TEST((usr == NULL));
}

BOOST_AUTO_TEST_CASE(pwd_open_pairing_no_fpname, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd(ctx.iam_.state->passwordOpenPassword);

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-open");
    nlohmann::json root;
    root["Username"] = "newuser";
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    {
        auto usr = ctx.findStateUser("newuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name == NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            BOOST_CHECK(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
            found = true;
        }
        BOOST_CHECK(found);
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(pwd_open_pairing_known_fp, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "";
    std::string pwd(ctx.iam_.state->passwordOpenPassword);

    ctx.doPwdAuth(username, nabto::test::bFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-open");
    nlohmann::json root;
    root["Username"] = "newuser";
    root["FingerprintName"] = "newphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(409);

    {
        auto usr = ctx.findStateUser("newuser");
        BOOST_TEST((usr == NULL));
    }
}



BOOST_AUTO_TEST_CASE(pwd_session_auth, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);

    const std::string username = "testuser";
    std::string pwd = "password2";

    ctx.iam_.state->passwordInvitePairing = false;

    ctx.doPwdAuth(username, nabto::test::aFp, pwd);

    BOOST_TEST(nm_iam_check_access(&ctx.iam_, ctx.ref_, "Admin:foo", NULL));
}

BOOST_AUTO_TEST_CASE(pwd_invite_pairing, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "testuser";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd = "password2";

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-invite");
    nlohmann::json root;
    root["FingerprintName"] = "newphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->name, "myphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
            }
            else if (strcmp(fp->name, "yourphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0);
            }
            else {
                BOOST_TEST(strcmp(fp->name, "newphone") == 0);
                BOOST_TEST(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
                found = true;
            }
        }
        BOOST_CHECK(found);
        BOOST_CHECK(usr->password == NULL);
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(pwd_invite_pairing_no_fpname, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "testuser";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd = "password2";

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-invite");
    nlohmann::json root;
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->fingerprint, nabto::test::aFp.c_str()) == 0) {
                BOOST_CHECK(fp->name != NULL);
                BOOST_CHECK(strcmp(fp->name, "myphone") == 0);
            }
            else if (strcmp(fp->fingerprint, nabto::test::bFp.c_str()) == 0) {
                BOOST_CHECK(fp->name != NULL);
                BOOST_CHECK(strcmp(fp->name, "yourphone") == 0);
            }
            else {
                BOOST_CHECK(fp->name == NULL);
                BOOST_TEST(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
                found = true;
            }
        }
        BOOST_CHECK(found);
        BOOST_CHECK(usr->password == NULL);
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(pwd_invite_pairing_conflict, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "testuser";
    const std::string username2 = "otheruser";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd = "password2";
    std::string pwd2 = "password3";

    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-invite");
    nlohmann::json root;
    root["FingerprintName"] = "newphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    ctx.doPwdAuth(username2, clientFp, pwd2);
    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-invite");
    ctx.setCborPayload(root);
    ctx.executeCoap(409);

    {
        auto usr = ctx.findStateUser("testuser");
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->name, "myphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
            }
            else if (strcmp(fp->name, "yourphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0);
            }
            else {
                BOOST_TEST(strcmp(fp->name, "newphone") == 0);
                BOOST_TEST(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
                found = true;
            }
        }
        BOOST_CHECK(found);
        BOOST_CHECK(usr->password == NULL);
        nm_iam_user_free(usr);
    }
    {
        auto usr = ctx.findStateUser("otheruser");
        BOOST_TEST((usr != NULL));
        BOOST_TEST((nn_llist_empty(&usr->fingerprints) == true));
        nm_iam_user_free(usr);
    }
}

BOOST_AUTO_TEST_CASE(pwd_invite_pairing_long_username, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    const std::string username = "testingusr-testingusr-testingusr-";
    const std::string clientFp = "1234567890123456789012345678901212345678901234567890123456789012";
    std::string pwd = "password2";

    BOOST_CHECK(nm_iam_create_user(&ctx.iam_, username.c_str()) == NM_IAM_ERROR_OK);
    BOOST_CHECK(nm_iam_set_user_password(&ctx.iam_, username.c_str(), pwd.c_str()) == NM_IAM_ERROR_OK);
    BOOST_CHECK(nm_iam_set_user_role(&ctx.iam_, username.c_str(), "Admin") == NM_IAM_ERROR_OK);
    BOOST_CHECK(nm_iam_set_user_display_name(&ctx.iam_, username.c_str(), "New Display Name") == NM_IAM_ERROR_OK);


    ctx.doPwdAuth(username, clientFp, pwd);

    ctx.createCoapRequest(NABTO_DEVICE_COAP_POST, "/iam/pairing/password-invite");
    nlohmann::json root;
    root["FingerprintName"] = "newphone";
    ctx.setCborPayload(root);
    ctx.executeCoap(201);

    {
        auto usr = ctx.findStateUser(username);
        BOOST_TEST((usr != NULL));
        bool found = false;
        void* f;
        NN_LLIST_FOREACH(f, &usr->fingerprints) {
            struct nm_iam_user_fingerprint* fp = (struct nm_iam_user_fingerprint*)f;
            BOOST_CHECK(fp->name != NULL);
            BOOST_CHECK(fp->fingerprint != NULL);
            if (strcmp(fp->name, "myphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
            }
            else if (strcmp(fp->name, "yourphone") == 0) {
                BOOST_CHECK(strcmp(fp->fingerprint, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0);
            }
            else {
                BOOST_TEST(strcmp(fp->name, "newphone") == 0);
                BOOST_TEST(strcmp(fp->fingerprint, clientFp.c_str()) == 0);
                found = true;
            }
        }
        BOOST_CHECK(found);
        BOOST_CHECK(usr->password == NULL);
        nm_iam_user_free(usr);
    }
}


BOOST_AUTO_TEST_CASE(pair_user_rejects_fingerprint_in_use, *boost::unit_test::timeout(180))
{
    nabto::test::IamVirtualConnTester ctx(nabto::test::c2, nabto::test::s2);
    struct nm_iam_user* otheruser = nm_iam_internal_find_user(&ctx.iam_, "otheruser");
    BOOST_REQUIRE(otheruser != NULL);

    // aFp belongs to testuser.
    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::aFp.c_str());
    BOOST_TEST(nm_iam_pairing_is_fingerprint_in_use(&ctx.iam_, ctx.ref_));
    BOOST_TEST(nm_iam_pairing_pair_user(&ctx.iam_, otheruser, ctx.ref_, "phone") == NM_IAM_ERROR_USER_EXISTS);
    BOOST_TEST(nn_llist_empty(&otheruser->fingerprints));

    nabto_device_virtual_connection_set_client_fingerprint(ctx.connection_, nabto::test::cFp.c_str());
    BOOST_TEST(!nm_iam_pairing_is_fingerprint_in_use(&ctx.iam_, ctx.ref_));
    BOOST_TEST(nm_iam_pairing_pair_user(&ctx.iam_, otheruser, ctx.ref_, "phone") == NM_IAM_ERROR_OK);
    BOOST_TEST(nm_iam_internal_find_user_by_fingerprint(&ctx.iam_, nabto::test::cFp.c_str()) == otheruser);
}

BOOST_AUTO_TEST_SUITE_END()
