/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-03
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _JOIN_EXTRA_FIELDS_H_
#define _JOIN_EXTRA_FIELDS_H_

#include <cstddef>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace minirtc {
namespace join_extra {

/// Public contract of MiniRtcSetJoinExtraFields: the JSON object is at most 8 KiB.
inline constexpr size_t kMaxJsonBytes = 8 * 1024;

/// Return codes shared with the public C API.
inline constexpr int kOk = 0;
inline constexpr int kInvalidArgument = -1;
inline constexpr int kInvalidJson = -2;
inline constexpr int kReservedKey = -3;

/// SendJoinRequestLocked owns the join_transmission envelope. Extension rows
/// must add fields, not rewrite the request, so these keys are rejected.
inline bool IsReservedKey(std::string_view key) {
  static constexpr std::string_view kReservedKeys[] = {
      "type", "user_id", "transmission_id", "request_id"};
  for (const std::string_view reserved : kReservedKeys) {
    if (key == reserved) return true;
  }
  return false;
}

/// Parses `text` as a JSON object and writes its compact form to `normalized`.
/// `normalized` is only modified when kOk is returned, so a rejected payload
/// never pollutes a previously stored value.
inline int Normalize(std::string_view text, std::string* normalized) {
  if (normalized == nullptr) return kInvalidArgument;
  if (text.empty() || text.size() > kMaxJsonBytes) return kInvalidJson;
  const nlohmann::json parsed =
      nlohmann::json::parse(text.data(), text.data() + text.size(), nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) return kInvalidJson;
  for (auto it = parsed.cbegin(); it != parsed.cend(); ++it) {
    if (IsReservedKey(it.key())) return kReservedKey;
  }
  std::string compact;
  try {
    compact = parsed.dump();
  } catch (const nlohmann::json::exception&) {
    // dump() rejects strings with invalid UTF-8; the API contract requires a
    // UTF-8 payload, so treat it as invalid instead of letting it escape.
    return kInvalidJson;
  }
  if (compact.size() > kMaxJsonBytes) return kInvalidJson;
  normalized->swap(compact);
  return kOk;
}

/// NUL-terminated variant for the public C API. The buffer is scanned for at
/// most kMaxJsonBytes + 1 bytes, so an unterminated payload is rejected without
/// reading past that bound.
inline int NormalizeCString(const char* text, std::string* normalized) {
  if (text == nullptr) return kInvalidArgument;
  size_t size = 0;
  while (size <= kMaxJsonBytes && text[size] != '\0') ++size;
  if (size > kMaxJsonBytes) return kInvalidJson;
  return Normalize(std::string_view(text, size), normalized);
}

/// Merges the rows of the stored extension object into the top level of
/// `message`; same-name application-level rows are overwritten. The message is
/// left untouched and *error describes the problem when false is returned.
inline bool MergeInto(nlohmann::json* message, std::string_view extra,
                      std::string* error) {
  if (message == nullptr || !message->is_object()) {
    if (error) *error = "join request is not a JSON object";
    return false;
  }
  if (extra.empty()) return true;
  const nlohmann::json fields =
      nlohmann::json::parse(extra.data(), extra.data() + extra.size(), nullptr,
                            false);
  if (fields.is_discarded() || !fields.is_object()) {
    if (error) *error = "stored join extra fields are not a JSON object";
    return false;
  }
  // Validate every row before touching the message so reserved keys can never
  // produce a partially patched join request.
  for (auto it = fields.cbegin(); it != fields.cend(); ++it) {
    if (IsReservedKey(it.key())) {
      if (error) *error = "reserved protocol key [" + it.key() + "]";
      return false;
    }
  }
  for (auto it = fields.cbegin(); it != fields.cend(); ++it) {
    (*message)[it.key()] = it.value();
  }
  return true;
}

}  // namespace join_extra
}  // namespace minirtc

#endif
