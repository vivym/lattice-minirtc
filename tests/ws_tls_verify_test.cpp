// Signaling TLS verification checks (MiniRTC WSS client).
//
// Exercises the OpenSSL-only helpers in src/ws/ws_tls_verify.cpp, then runs
// real TLS handshakes over a socketpair to prove the verification policy:
// custom CA injection, default/overridden hostname, IP SANs, wildcard SANs,
// hostname mismatch rejection and the lab-only insecure switch.
//
// No certificate material is committed: the CA, server key and server
// certificate are generated at run time in a temporary directory.
//
// Build and run on a host with OpenSSL 3.x (no xmake needed):
//   g++ -std=c++17 -I src/ws tests/ws_tls_verify_test.cpp src/ws/ws_tls_verify.cpp -lssl -lcrypto -o /tmp/ws_tls_verify_test
//   /tmp/ws_tls_verify_test
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <system_error>
#include <thread>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "ws_tls_verify.h"

namespace {

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void ClearOpenSslErrors() {
  while (ERR_get_error() != 0) {
  }
}

bool HasErrorText(const std::string& error, const std::string& needle) {
  return error.find(needle) != std::string::npos;
}

// ---------------------------------------------------------------------------
// Runtime PKI: a throwaway CA and one server certificate.
// ---------------------------------------------------------------------------

struct TestPki {
  std::filesystem::path directory;
  std::filesystem::path ca_file;
  std::filesystem::path server_cert_file;
  std::filesystem::path server_key_file;
  EVP_PKEY* ca_key = nullptr;
  EVP_PKEY* server_key = nullptr;
  X509* ca_cert = nullptr;
  X509* server_cert = nullptr;

  ~TestPki() {
    X509_free(server_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(server_key);
    EVP_PKEY_free(ca_key);
    std::error_code error;
    std::filesystem::remove_all(directory, error);
  }
};

bool AddExtension(X509* certificate, X509* issuer, int nid,
                  const char* value) {
  X509V3_CTX context;
  X509V3_set_ctx_nodb(&context);
  X509V3_set_ctx(&context, issuer, certificate, nullptr, nullptr, 0);
  X509_EXTENSION* extension =
      X509V3_EXT_conf_nid(nullptr, &context, nid, value);
  if (extension == nullptr) return false;
  const bool added = X509_add_ext(certificate, extension, -1) == 1;
  X509_EXTENSION_free(extension);
  return added;
}

bool FillSubject(X509* certificate, const char* common_name) {
  X509_NAME* name = X509_get_subject_name(certificate);
  return name != nullptr &&
         X509_NAME_add_entry_by_txt(
             name, "CN", MBSTRING_ASC,
             reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0) == 1;
}

X509* MakeCertificate(EVP_PKEY* key, const char* common_name, long serial,
                      X509* issuer_cert, EVP_PKEY* issuer_key, bool is_ca) {
  X509* certificate = X509_new();
  if (certificate == nullptr) return nullptr;
  X509_set_version(certificate, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(certificate), serial);
  X509_gmtime_adj(X509_getm_notBefore(certificate), -60);
  X509_gmtime_adj(X509_getm_notAfter(certificate), 60 * 60);
  if (X509_set_pubkey(certificate, key) != 1 ||
      !FillSubject(certificate, common_name)) {
    X509_free(certificate);
    return nullptr;
  }
  X509* issuer = issuer_cert != nullptr ? issuer_cert : certificate;
  EVP_PKEY* signing_key = issuer_key != nullptr ? issuer_key : key;
  if (X509_set_issuer_name(certificate, X509_get_subject_name(issuer)) != 1) {
    X509_free(certificate);
    return nullptr;
  }
  const bool extensions_ok =
      is_ca ? AddExtension(certificate, issuer, NID_basic_constraints,
                           "critical,CA:TRUE") &&
                  AddExtension(certificate, issuer, NID_key_usage,
                               "critical,keyCertSign,cRLSign")
            : AddExtension(certificate, issuer, NID_basic_constraints,
                           "critical,CA:FALSE") &&
                  AddExtension(certificate, issuer, NID_key_usage,
                               "critical,digitalSignature,keyEncipherment") &&
                  AddExtension(certificate, issuer, NID_ext_key_usage,
                               "serverAuth") &&
                  AddExtension(certificate, issuer, NID_subject_alt_name,
                               "DNS:signal.test,DNS:*.wild.test,IP:127.0.0.1");
  if (!extensions_ok ||
      X509_sign(certificate, signing_key, EVP_sha256()) <= 0) {
    X509_free(certificate);
    return nullptr;
  }
  return certificate;
}

bool WritePem(const std::filesystem::path& path, X509* certificate) {
  FILE* file = std::fopen(path.string().c_str(), "wb");
  if (file == nullptr) return false;
  const bool written = PEM_write_X509(file, certificate) == 1;
  std::fclose(file);
  return written;
}

bool WriteKey(const std::filesystem::path& path, EVP_PKEY* key) {
  FILE* file = std::fopen(path.string().c_str(), "wb");
  if (file == nullptr) return false;
  const bool written =
      PEM_write_PrivateKey(file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
  std::fclose(file);
  return written;
}

bool CreateTestPki(TestPki* pki) {
  char directory_template[] = "/tmp/minirtc-ws-tls-test-XXXXXX";
  if (mkdtemp(directory_template) == nullptr) return false;
  pki->directory = directory_template;
  pki->ca_file = pki->directory / "ca.pem";
  pki->server_cert_file = pki->directory / "server.pem";
  pki->server_key_file = pki->directory / "server-key.pem";

  pki->ca_key = EVP_RSA_gen(2048);
  pki->server_key = EVP_RSA_gen(2048);
  if (pki->ca_key == nullptr || pki->server_key == nullptr) return false;
  pki->ca_cert = MakeCertificate(pki->ca_key, "MiniRTC Test CA", 1, nullptr,
                                 nullptr, /*is_ca=*/true);
  if (pki->ca_cert == nullptr) return false;
  pki->server_cert =
      MakeCertificate(pki->server_key, "signal.test", 2, pki->ca_cert,
                      pki->ca_key, /*is_ca=*/false);
  if (pki->server_cert == nullptr) return false;
  return WritePem(pki->ca_file, pki->ca_cert) &&
         WritePem(pki->server_cert_file, pki->server_cert) &&
         WriteKey(pki->server_key_file, pki->server_key);
}

// ---------------------------------------------------------------------------
// Real TLS handshake over a socketpair.
// ---------------------------------------------------------------------------

struct VerifyPolicy {
  std::string expected_host;
  bool insecure_skip_verify = false;
  long last_error = X509_V_OK;
};

// OpenSSL has no user-data slot for a verify callback; the checks run one at a
// time, so one process-global policy mirrors WsClient::OnTlsVerify.
VerifyPolicy g_policy;

int VerifyCallback(int preverified, X509_STORE_CTX* store) {
  if (g_policy.insecure_skip_verify) {
    g_policy.last_error = X509_V_OK;
    return 1;
  }
  if (preverified != 1) {
    g_policy.last_error = X509_STORE_CTX_get_error(store);
    return 0;
  }
  // Mirrors WsClient::OnTlsVerify: only the end-entity certificate carries the
  // identity, so a mismatch at depth 0 fails the handshake.
  if (X509_STORE_CTX_get_error_depth(store) == 0) {
    X509* certificate = X509_STORE_CTX_get_current_cert(store);
    if (!g_policy.expected_host.empty() &&
        !minirtc::ws_tls::HostnameMatches(certificate, g_policy.expected_host)) {
      X509_STORE_CTX_set_error(store, X509_V_ERR_HOSTNAME_MISMATCH);
      g_policy.last_error = X509_V_ERR_HOSTNAME_MISMATCH;
      return 0;
    }
  }
  g_policy.last_error = X509_V_OK;
  return 1;
}

SSL_CTX* MakeServerContext(const TestPki& pki) {
  SSL_CTX* context = SSL_CTX_new(TLS_server_method());
  if (context == nullptr) return nullptr;
  if (SSL_CTX_use_certificate_file(context, pki.server_cert_file.string().c_str(),
                                   SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_use_PrivateKey_file(context, pki.server_key_file.string().c_str(),
                                  SSL_FILETYPE_PEM) != 1) {
    SSL_CTX_free(context);
    return nullptr;
  }
  return context;
}

struct ClientContextOptions {
  std::string ca_file;        // empty = platform trust store only
  std::string expected_host;  // empty = no hostname check
  bool insecure_skip_verify = false;
};

SSL_CTX* MakeClientContext(const ClientContextOptions& options,
                           std::string* error) {
  SSL_CTX* context = SSL_CTX_new(TLS_client_method());
  if (context == nullptr) return nullptr;
  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  g_policy.expected_host = options.expected_host;
  g_policy.insecure_skip_verify = options.insecure_skip_verify;
  g_policy.last_error = X509_V_OK;
  if (options.insecure_skip_verify) {
    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
  } else {
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, VerifyCallback);
    if (!options.ca_file.empty()) {
      std::string load_error;
      if (!minirtc::ws_tls::LoadCustomCaBundle(context, options.ca_file,
                                               &load_error)) {
        *error = load_error;
        SSL_CTX_free(context);
        return nullptr;
      }
    } else {
      SSL_CTX_set_default_verify_paths(context);
    }
  }
  return context;
}

struct HandshakeResult {
  bool connected = false;
  long verify_error = X509_V_OK;
  std::string error;
};

HandshakeResult RunHandshake(const TestPki& pki,
                             const ClientContextOptions& options,
                             const std::string& sni_hostname) {
  HandshakeResult result;
  SSL_CTX* server_context = MakeServerContext(pki);
  if (server_context == nullptr) {
    result.error = "cannot create server context";
    return result;
  }
  SSL_CTX* client_context = MakeClientContext(options, &result.error);
  if (client_context == nullptr) {
    SSL_CTX_free(server_context);
    return result;
  }

  int sockets[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
    result.error = std::string("socketpair failed: ") + std::strerror(errno);
    SSL_CTX_free(client_context);
    SSL_CTX_free(server_context);
    return result;
  }

  std::thread server([&]() {
    SSL* ssl = SSL_new(server_context);
    if (ssl != nullptr) {
      SSL_set_fd(ssl, sockets[1]);
      SSL_accept(ssl);
      SSL_free(ssl);
    }
  });

  SSL* ssl = SSL_new(client_context);
  if (ssl == nullptr) {
    result.error = "cannot create client SSL";
  } else {
    SSL_set_fd(ssl, sockets[0]);
    if (!sni_hostname.empty()) {
      SSL_set_tlsext_host_name(ssl, sni_hostname.c_str());
    }
    ClearOpenSslErrors();
    const int connected = SSL_connect(ssl);
    result.connected = connected == 1;
    result.verify_error = SSL_get_verify_result(ssl);
    if (!result.connected) {
      const long error = ERR_peek_last_error();
      char text[256] = {0};
      if (error != 0) ERR_error_string_n(error, text, sizeof(text));
      result.error = text;
      ClearOpenSslErrors();
    }
    SSL_free(ssl);
  }
  shutdown(sockets[0], SHUT_RDWR);
  close(sockets[0]);
  server.join();
  close(sockets[1]);

  SSL_CTX_free(client_context);
  SSL_CTX_free(server_context);
  return result;
}

// ---------------------------------------------------------------------------
// Test groups.
// ---------------------------------------------------------------------------

void TestPureHelpers(const TestPki& pki) {
  using minirtc::ws_tls::IsIpLiteral;
  using minirtc::ws_tls::NormalizeHost;

  Check(NormalizeHost("[::1]") == "::1", "IPv6 URI brackets are stripped");
  Check(NormalizeHost("signal.test.") == "signal.test",
        "absolute DNS name trailing dot is stripped");
  Check(IsIpLiteral("127.0.0.1"), "IPv4 literal detected");
  Check(IsIpLiteral("::1"), "IPv6 literal detected");
  Check(IsIpLiteral("[::1]"), "bracketed IPv6 literal detected");
  Check(!IsIpLiteral("signal.test"), "DNS name is not an IP literal");

  minirtc::ws_tls::VerifyOptions options;
  Check(minirtc::ws_tls::ResolveExpectedHost(options, "signal.test") ==
            "signal.test",
        "default expected host follows the dialed host");
  options.server_name = "signal.lattice.internal";
  Check(minirtc::ws_tls::ResolveExpectedHost(options, "127.0.0.1") ==
            "signal.lattice.internal",
        "explicit server name overrides the dialed host");
  options.insecure_skip_verify = true;
  Check(minirtc::ws_tls::ResolveExpectedHost(options, "127.0.0.1").empty(),
        "insecure switch resolves no expected host");

  std::string error;
  Check(minirtc::ws_tls::LoadCustomCaBundle(nullptr, pki.ca_file.string(),
                                            &error) == false &&
            !error.empty(),
        "CA load without context fails with an error");
  error.clear();
  Check(minirtc::ws_tls::LoadCustomCaBundle(
            SSL_CTX_new(TLS_client_method()), pki.ca_file.string(), &error),
        "valid PEM CA bundle loads");
  error.clear();
  Check(!minirtc::ws_tls::LoadCustomCaBundle(
            SSL_CTX_new(TLS_client_method()),
            (pki.directory / "missing.pem").string(), &error) &&
            HasErrorText(error, "missing.pem"),
        "missing CA bundle fails with the path in the error");
  error.clear();
  const auto garbage = pki.directory / "garbage.pem";
  {
    std::ofstream file(garbage);
    file << "this is not a certificate\n";
  }
  Check(!minirtc::ws_tls::LoadCustomCaBundle(
            SSL_CTX_new(TLS_client_method()), garbage.string(), &error) &&
            !error.empty(),
        "garbage CA bundle fails with an actionable error");

  X509* leaf = pki.server_cert;
  Check(minirtc::ws_tls::HostnameMatches(leaf, "signal.test"),
        "DNS SAN matches");
  Check(minirtc::ws_tls::HostnameMatches(leaf, "SIGNAL.TEST"),
        "DNS SAN matching is case-insensitive");
  Check(minirtc::ws_tls::HostnameMatches(leaf, "signal.test."),
        "DNS SAN matches an absolute name");
  Check(!minirtc::ws_tls::HostnameMatches(leaf, "wrong.test"),
        "different DNS name does not match");
  Check(minirtc::ws_tls::HostnameMatches(leaf, "127.0.0.1"),
        "IP SAN matches");
  Check(!minirtc::ws_tls::HostnameMatches(leaf, "127.0.0.2"),
        "different IP address does not match");
  Check(minirtc::ws_tls::HostnameMatches(leaf, "a.wild.test"),
        "wildcard SAN matches one label");
  Check(!minirtc::ws_tls::HostnameMatches(leaf, "a.b.wild.test"),
        "wildcard SAN does not match multiple labels");
  Check(!minirtc::ws_tls::HostnameMatches(leaf, "*.other.test"),
        "wildcard query for another name does not match");
  Check(!minirtc::ws_tls::HostnameMatches(nullptr, "signal.test"),
        "missing certificate does not match");

  const std::string names = minirtc::ws_tls::CertificateNames(leaf);
  Check(HasErrorText(names, "signal.test") && HasErrorText(names, "127.0.0.1"),
        "certificate names list DNS and IP SANs: " + names);
}

void TestHandshakes(const TestPki& pki) {
  {
    ClientContextOptions options;
    options.ca_file = pki.ca_file.string();
    options.expected_host = "signal.test";
    const HandshakeResult result =
        RunHandshake(pki, options, "signal.test");
    Check(result.connected,
          "custom CA + matching hostname: handshake succeeds (" +
              result.error + ")");
  }
  {
    ClientContextOptions options;
    options.ca_file = pki.ca_file.string();
    options.expected_host = "wrong.test";
    const HandshakeResult result = RunHandshake(pki, options, "signal.test");
    Check(!result.connected,
          "custom CA + wrong hostname: handshake is rejected");
    Check(result.verify_error == X509_V_ERR_HOSTNAME_MISMATCH,
          "wrong hostname reports X509_V_ERR_HOSTNAME_MISMATCH");
  }
  {
    ClientContextOptions options;
    options.expected_host = "signal.test";  // platform store only
    const HandshakeResult result = RunHandshake(pki, options, "signal.test");
    Check(!result.connected,
          "untrusted self-signed chain without custom CA: handshake is rejected");
    Check(result.verify_error != X509_V_OK,
          "missing CA reports a verify error");
  }
  {
    ClientContextOptions options;
    options.insecure_skip_verify = true;
    const HandshakeResult result = RunHandshake(pki, options, "signal.test");
    Check(result.connected,
          "insecure skip verify: handshake succeeds without a CA");
  }
}

}  // namespace

int main() {
  std::cout << "=== MiniRTC signaling TLS verification checks ===\n";
  TestPki pki;
  if (!CreateTestPki(&pki)) {
    std::cerr << "FAIL: cannot create the temporary PKI\n";
    ClearOpenSslErrors();
    return 1;
  }
  TestPureHelpers(pki);
  TestHandshakes(pki);
  std::cout << (g_failures == 0 ? "PASS" : "FAIL") << ": " << g_failures
            << " failure(s)\n";
  return g_failures == 0 ? 0 : 1;
}
