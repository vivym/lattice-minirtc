/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-03
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _WS_TLS_VERIFY_H_
#define _WS_TLS_VERIFY_H_

// OpenSSL-only helpers for the signaling WebSocket TLS client.
//
// This translation unit deliberately has no websocketpp/asio/minirtc
// dependency so the verification policy can be unit-tested against a real
// OpenSSL handshake (tests/ws_tls_verify_test.cpp) without building the full
// library.

#include <cstddef>
#include <string>

#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace minirtc {
namespace ws_tls {

// Limits shared with MiniRtcSetTlsOptions. Kept short so the values fit the
// fixed-size arrays used elsewhere in the public API.
constexpr size_t kMaxTlsPathLength = 255;
constexpr size_t kMaxHostnameLength = 255;

// Verification policy for the signaling WebSocket TLS client.
struct VerifyOptions {
  // Optional PEM CA bundle appended to the platform trust store. An empty
  // value keeps the platform trust store only.
  std::string ca_file;
  // Hostname or IP address required in the server certificate. Empty keeps the
  // host parsed from the dialed signaling URL.
  std::string server_name;
  // LAB ONLY: disables chain and hostname verification.
  bool insecure_skip_verify = false;
};

// Normalizes a certificate identity: strips surrounding IPv6 brackets and one
// trailing dot. DNS comparison in OpenSSL is case-insensitive.
std::string NormalizeHost(const std::string& host);

// True when |host| is an IPv4/IPv6 literal (after NormalizeHost).
bool IsIpLiteral(const std::string& host);

// Identity required in the server certificate. An explicit server_name wins
// over |dialed_host|; the result is empty when verification is disabled.
std::string ResolveExpectedHost(const VerifyOptions& options,
                                const std::string& dialed_host);

// Appends every certificate from the PEM |ca_file| to the verify store of
// |ctx| and keeps the platform trust store already configured on it. Returns
// false with an actionable |error| when the file is missing, unreadable, or
// contains no usable certificate.
bool LoadCustomCaBundle(SSL_CTX* ctx, const std::string& ca_file,
                        std::string* error);

// RFC 6125 DNS SAN / IP SAN check for the peer certificate. |host| must be
// normalized and may be a DNS name or an IP literal. Wildcards only match a
// whole left-most label. Subject CN is consulted only when the certificate
// carries no subjectAltName DNS entries (OpenSSL's standard fallback).
bool HostnameMatches(X509* certificate, const std::string& host);

// Comma-separated DNS/IP subject alternative names (falls back to the subject
// CN) for actionable verification-failure logs.
std::string CertificateNames(X509* certificate);

}  // namespace ws_tls
}  // namespace minirtc

#endif  // _WS_TLS_VERIFY_H_
