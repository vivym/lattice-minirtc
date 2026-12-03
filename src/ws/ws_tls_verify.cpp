/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-03
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include "ws_tls_verify.h"

#include <algorithm>
#include <utility>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

namespace minirtc {
namespace ws_tls {
namespace {

std::string OpensslErrorText() {
  const unsigned long code = ERR_peek_last_error();
  if (code == 0) return {};
  char buffer[256];
  ERR_error_string_n(code, buffer, sizeof(buffer));
  return buffer;
}

// True when |host| is a well-formed certificate identity: printable ASCII only,
// no whitespace/control characters, bounded length.
bool IsPlausibleHost(const std::string& host) {
  if (host.empty() || host.size() > kMaxHostnameLength) return false;
  return std::all_of(host.begin(), host.end(), [](unsigned char c) {
    return c > 0x20 && c < 0x7f;
  });
}

// True when |path| contains no control characters and fits the API limit.
bool IsPlausiblePath(const std::string& path) {
  if (path.empty() || path.size() > kMaxTlsPathLength) return false;
  return std::none_of(path.begin(), path.end(), [](unsigned char c) {
    return c < 0x20 || c == 0x7f;
  });
}

void AppendName(std::string* names, const std::string& name) {
  if (!names->empty()) *names += ", ";
  *names += name;
}

}  // namespace

std::string NormalizeHost(const std::string& host) {
  std::string normalized = host;
  // WebSocket URIs render IPv6 literals as "[::1]"; certificate checks expect
  // the bare address.
  if (normalized.size() >= 2 && normalized.front() == '[' &&
      normalized.back() == ']') {
    normalized = normalized.substr(1, normalized.size() - 2);
  }
  // An absolute DNS name ("signal.example.com.") and its relative spelling
  // describe the same endpoint.
  if (normalized.size() > 1 && normalized.back() == '.') {
    normalized.pop_back();
  }
  return normalized;
}

bool IsIpLiteral(const std::string& host) {
  const std::string normalized = NormalizeHost(host);
  if (normalized.empty()) return false;
  ASN1_OCTET_STRING* address = a2i_IPADDRESS(normalized.c_str());
  if (address == nullptr) {
    ERR_clear_error();
    return false;
  }
  ASN1_OCTET_STRING_free(address);
  return true;
}

std::string ResolveExpectedHost(const VerifyOptions& options,
                                const std::string& dialed_host) {
  if (options.insecure_skip_verify) return {};
  const std::string& source =
      options.server_name.empty() ? dialed_host : options.server_name;
  return NormalizeHost(source);
}

bool LoadCustomCaBundle(SSL_CTX* ctx, const std::string& ca_file,
                        std::string* error) {
  const auto fail = [error](std::string message) {
    if (error != nullptr) *error = std::move(message);
    return false;
  };
  if (ctx == nullptr) return fail("no SSL context");
  if (!IsPlausiblePath(ca_file)) {
    return fail("CA bundle path is empty, longer than " +
                std::to_string(kMaxTlsPathLength) +
                " bytes, or contains control characters");
  }

  // Appends to the store already configured on |ctx|, so the platform trust
  // store loaded by the caller keeps working and the custom roots are added.
  ERR_clear_error();
  if (SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
    std::string reason = OpensslErrorText();
    if (reason.empty()) reason = "no usable PEM certificate found";
    ERR_clear_error();
    return fail("cannot load CA bundle [" + ca_file + "]: " + reason +
                " (expected a PEM file containing the CA certificates)");
  }
  ERR_clear_error();
  return true;
}

bool HostnameMatches(X509* certificate, const std::string& host) {
  if (certificate == nullptr) return false;
  const std::string normalized = NormalizeHost(host);
  if (!IsPlausibleHost(normalized)) return false;

  ERR_clear_error();
  if (IsIpLiteral(normalized)) {
    const int matched = X509_check_ip_asc(certificate, normalized.c_str(), 0);
    ERR_clear_error();
    return matched == 1;
  }
  const int matched = X509_check_host(
      certificate, normalized.c_str(), normalized.size(),
      X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr);
  ERR_clear_error();
  return matched == 1;
}

std::string CertificateNames(X509* certificate) {
  if (certificate == nullptr) return {};
  std::string names;
  GENERAL_NAMES* alternatives = static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(certificate, NID_subject_alt_name, nullptr, nullptr));
  if (alternatives != nullptr) {
    for (int i = 0; i < sk_GENERAL_NAME_num(alternatives); ++i) {
      GENERAL_NAME* name = sk_GENERAL_NAME_value(alternatives, i);
      if (name == nullptr ||
          (name->type != GEN_DNS && name->type != GEN_IPADD)) {
        continue;
      }
      BIO* text = BIO_new(BIO_s_mem());
      if (text == nullptr) continue;
      GENERAL_NAME_print(text, name);
      BUF_MEM* memory = nullptr;
      BIO_get_mem_ptr(text, &memory);
      if (memory != nullptr && memory->length > 0) {
        AppendName(&names, std::string(memory->data, memory->length));
      }
      BIO_free(text);
    }
    GENERAL_NAMES_free(alternatives);
  }
  if (names.empty()) {
    X509_NAME* subject = X509_get_subject_name(certificate);
    if (subject != nullptr) {
      char common_name[256];
      const int length = X509_NAME_get_text_by_NID(
          subject, NID_commonName, common_name, sizeof(common_name));
      if (length > 0) {
        AppendName(&names,
                   "CN=" + std::string(common_name, static_cast<size_t>(length)));
      }
    }
  }
  if (names.empty()) names = "none";
  return names;
}

}  // namespace ws_tls
}  // namespace minirtc
