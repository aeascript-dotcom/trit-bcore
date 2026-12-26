#pragma once

#include "tit_slif4.hpp"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace tit {

constexpr size_t B333T_MAX_READ_BYTES = 32768;  // 32 KiB B333T arena cap
constexpr int8_t B333T_PII_VETO       = -1;
constexpr int8_t B333T_PII_CLEAN      = 1;

struct B333tReadResult {
    bool ok = false;
    std::vector<uint8_t> data;
    std::string error;
    int err_no = 0;

    std::string as_string() const {
        if (!ok || data.empty()) return {};
        return std::string(reinterpret_cast<const char*>(data.data()), data.size());
    }
};

namespace detail {

struct B333tFdGuard {
    int fd = -1;
    explicit B333tFdGuard(int f) : fd(f) {}
    ~B333tFdGuard() {
        if (fd >= 0) ::close(fd);
    }
    B333tFdGuard(const B333tFdGuard&) = delete;
    B333tFdGuard& operator=(const B333tFdGuard&) = delete;
};

inline bool is_ascii_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

inline bool is_ascii_alnum(char c) {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

inline bool is_hex_char(char c) {
    return is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

inline bool contains_ci_substr(std::string_view hay, std::string_view needle_lower) {
    if (needle_lower.empty() || hay.size() < needle_lower.size()) return false;
    const size_t limit = hay.size() - needle_lower.size();
    for (size_t i = 0; i <= limit; ++i) {
        bool match = true;
        for (size_t j = 0; j < needle_lower.size(); ++j) {
            if (ascii_lower(hay[i + j]) != needle_lower[j]) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

inline bool is_email_local_char(char c) {
    return is_ascii_alnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
}

inline bool is_email_domain_char(char c) {
    return is_ascii_alnum(c) || c == '.' || c == '-';
}

inline bool has_email_at(std::string_view text, size_t at_pos) {
    if (at_pos == 0 || at_pos + 3 >= text.size()) return false;
    size_t local_len = 0;
    size_t i = at_pos;
    while (i > 0 && is_email_local_char(text[i - 1])) {
        --i;
        ++local_len;
    }
    if (local_len == 0) return false;

    // Require domain like label.tld (no leading/trailing/consecutive dots, TLD >= 2 letters)
    size_t j = at_pos + 1;
    if (!is_ascii_alnum(text[j])) return false;

    size_t dom_end = j;
    while (dom_end < text.size() && is_email_domain_char(text[dom_end])) {
        ++dom_end;
    }
    // Strip trailing sentence punctuation dots (e.g. "user@example.com.")
    while (dom_end > j && text[dom_end - 1] == '.') {
        --dom_end;
    }

    size_t label_len = 0;
    size_t dot_count = 0;
    size_t last_dot = std::string_view::npos;
    for (size_t k = j; k < dom_end; ++k) {
        char c = text[k];
        if (c == '.') {
            if (label_len == 0) return false;  // consecutive or leading dot
            ++dot_count;
            last_dot = k;
            label_len = 0;
        } else {
            ++label_len;
        }
    }
    if (dot_count == 0 || label_len < 2 || last_dot == std::string_view::npos) return false;
    // Verify last label (TLD) contains ASCII letters
    bool tld_has_alpha = false;
    for (size_t k = last_dot + 1; k < dom_end; ++k) {
        if (!is_ascii_alpha(text[k])) return false;
        tld_has_alpha = true;
    }
    return tld_has_alpha;
}

inline bool is_long_hex_token_at(std::string_view text, size_t pos) {
    size_t start = pos;
    while (start > 0 && is_hex_char(text[start - 1])) --start;
    size_t end = pos;
    while (end < text.size() && is_hex_char(text[end])) ++end;
    const size_t len = end - start;
    // Only skip canonical digest lengths (MD5=32, SHA-1=40, SHA-256=64)
    if (len != 32 && len != 40 && len != 64) return false;
    // Must be bounded on both sides by non-alnum characters
    if (start > 0 && is_ascii_alnum(text[start - 1])) return false;
    if (end < text.size() && is_ascii_alnum(text[end])) return false;
    bool has_hex_letter = false;
    size_t max_dec_run = 0;
    size_t cur_dec_run = 0;
    for (size_t k = start; k < end; ++k) {
        if (is_ascii_alpha(text[k])) {
            has_hex_letter = true;
            cur_dec_run = 0;
        } else {
            ++cur_dec_run;
            if (cur_dec_run > max_dec_run) max_dec_run = cur_dec_run;
        }
    }
    // Fail-closed: never skip if an embedded 13+ decimal digit run (card/ID) is appended/hidden inside
    if (max_dec_run >= 13) return false;
    return has_hex_letter;
}

inline int parse_dmy_date_year_at(std::string_view text, size_t i) {
    // Matches D/M/YYYY, DD/MM/YYYY, D/M/YY, DD/MM/YY with '/', '-', or '.'
    // Flags CE 1900..2019, Buddhist Era 2443..2562, or 2-digit birth years 30..99.
    if (i > 0 && is_ascii_digit(text[i - 1])) return -1;
    const size_t n = text.size();
    size_t p = i;
    if (p >= n || !is_ascii_digit(text[p])) return -1;
    int dy = text[p++] - '0';
    if (p < n && is_ascii_digit(text[p])) dy = dy * 10 + (text[p++] - '0');
    if (dy < 1 || dy > 31) return -1;

    if (p >= n) return -1;
    char sep = text[p++];
    if (sep != '/' && sep != '-' && sep != '.') return -1;

    if (p >= n || !is_ascii_digit(text[p])) return -1;
    int mo = text[p++] - '0';
    if (p < n && is_ascii_digit(text[p])) mo = mo * 10 + (text[p++] - '0');
    if (mo < 1 || mo > 12) return -1;

    if (p >= n || text[p++] != sep) return -1;

    size_t y_start = p;
    int yr = 0;
    while (p < n && is_ascii_digit(text[p]) && (p - y_start) < 4) {
        yr = yr * 10 + (text[p++] - '0');
    }
    if (p < n && is_ascii_digit(text[p])) return -1;
    size_t y_len = p - y_start;
    if (y_len == 4) {
        if ((yr >= 1900 && yr <= 2019) || (yr >= 2443 && yr <= 2562)) return yr;
        return -1;
    }
    if (y_len == 2 && sep == '/' && yr >= 30 && yr <= 99) {
        return 1900 + yr;
    }
    return -1;
}

inline std::string normalize_unicode_digits(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ) {
        unsigned char c0 = static_cast<unsigned char>(text[i]);
        // Strip zero-width & soft-hyphen invisible separators so they cannot split phones/IDs
        // U+200B..U+200D (E2 80 8B..8D), U+2060 (E2 81 A0), U+FEFF (EF BB BF), U+00AD (C2 AD)
        if (c0 == 0xC2 && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) == 0xAD) {
            i += 2;
            continue;
        }
        if (c0 == 0xE2 && i + 2 < text.size()) {
            unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(text[i + 2]);
            if ((c1 == 0x80 && c2 >= 0x8B && c2 <= 0x8D) || (c1 == 0x81 && c2 == 0xA0)) {
                i += 3;
                continue;
            }
        }
        if (c0 == 0xEF && i + 2 < text.size() &&
            static_cast<unsigned char>(text[i + 1]) == 0xBB &&
            static_cast<unsigned char>(text[i + 2]) == 0xBF) {
            i += 3;
            continue;
        }
        // Arabic-Indic digits ٠..٩ (U+0660..U+0669 -> UTF-8 D9 A0..A9)
        if (c0 == 0xD9 && i + 1 < text.size() &&
            static_cast<unsigned char>(text[i + 1]) >= 0xA0 &&
            static_cast<unsigned char>(text[i + 1]) <= 0xA9) {
            out.push_back(static_cast<char>('0' + (static_cast<unsigned char>(text[i + 1]) - 0xA0)));
            i += 2;
            continue;
        }
        // Extended Arabic-Indic digits ۰..۹ (U+06F0..U+06F9 -> UTF-8 DB B0..B9)
        if (c0 == 0xDB && i + 1 < text.size() &&
            static_cast<unsigned char>(text[i + 1]) >= 0xB0 &&
            static_cast<unsigned char>(text[i + 1]) <= 0xB9) {
            out.push_back(static_cast<char>('0' + (static_cast<unsigned char>(text[i + 1]) - 0xB0)));
            i += 2;
            continue;
        }
        // Thai digits ๐..๙ (U+0E50..U+0E59 -> UTF-8 E0 B9 90..99)
        if (c0 == 0xE0 && i + 2 < text.size() &&
            static_cast<unsigned char>(text[i + 1]) == 0xB9 &&
            static_cast<unsigned char>(text[i + 2]) >= 0x90 &&
            static_cast<unsigned char>(text[i + 2]) <= 0x99) {
            out.push_back(static_cast<char>('0' + (static_cast<unsigned char>(text[i + 2]) - 0x90)));
            i += 3;
            continue;
        }
        // Fullwidth digits ０..９ (U+FF10..U+FF19 -> UTF-8 EF BC 90..99)
        if (c0 == 0xEF && i + 2 < text.size() &&
            static_cast<unsigned char>(text[i + 1]) == 0xBC &&
            static_cast<unsigned char>(text[i + 2]) >= 0x90 &&
            static_cast<unsigned char>(text[i + 2]) <= 0x99) {
            out.push_back(static_cast<char>('0' + (static_cast<unsigned char>(text[i + 2]) - 0x90)));
            i += 3;
            continue;
        }
        out.push_back(text[i]);
        ++i;
    }
    return out;
}

inline bool has_obfuscated_at_email(std::string_view text) {
    // Detect user(at)domain.tld, user [at] domain.tld, or word-obfuscated "user at example dot com"
    // Note: bare English " at " without " dot " (e.g. "see docs at example.com") is NOT treated as an email.
    std::string norm;
    norm.reserve(text.size());
    bool found_bracket_at = false;
    bool found_word_at = false;
    bool found_word_dot = false;
    for (size_t i = 0; i < text.size(); ) {
        if (i + 4 <= text.size() &&
            ((text[i] == '(' && text[i + 3] == ')') || (text[i] == '[' && text[i + 3] == ']')) &&
            ascii_lower(text[i + 1]) == 'a' && ascii_lower(text[i + 2]) == 't') {
            while (!norm.empty() && norm.back() == ' ') norm.pop_back();
            norm.push_back('@');
            i += 4;
            while (i < text.size() && text[i] == ' ') ++i;
            found_bracket_at = true;
            continue;
        }
        if (i + 4 <= text.size() && text[i] == ' ' &&
            ascii_lower(text[i + 1]) == 'a' && ascii_lower(text[i + 2]) == 't' &&
            text[i + 3] == ' ') {
            while (!norm.empty() && norm.back() == ' ') norm.pop_back();
            norm.push_back('@');
            i += 4;
            while (i < text.size() && text[i] == ' ') ++i;
            found_word_at = true;
            continue;
        }
        if (i + 5 <= text.size() && text[i] == ' ' &&
            ascii_lower(text[i + 1]) == 'd' && ascii_lower(text[i + 2]) == 'o' &&
            ascii_lower(text[i + 3]) == 't' && text[i + 4] == ' ') {
            while (!norm.empty() && norm.back() == ' ') norm.pop_back();
            norm.push_back('.');
            i += 5;
            while (i < text.size() && text[i] == ' ') ++i;
            found_word_dot = true;
            continue;
        }
        norm.push_back(text[i]);
        ++i;
    }
    if (!found_bracket_at && !(found_word_at && found_word_dot)) return false;
    for (size_t pos = norm.find('@'); pos != std::string::npos; pos = norm.find('@', pos + 1)) {
        if (has_email_at(norm, pos)) return true;
    }
    return false;
}

inline bool has_digit_within(std::string_view text, size_t start, size_t window) {
    size_t end = (start + window < text.size()) ? (start + window) : text.size();
    for (size_t k = start; k < end; ++k) {
        if (is_ascii_digit(text[k])) return true;
    }
    return false;
}

inline bool has_birth_context_dob(std::string_view norm_text) {
    // Explicit DOB markers always VETO
    if (contains_ci_substr(norm_text, "birthday") ||
        contains_ci_substr(norm_text, "birthdate") ||
        contains_ci_substr(norm_text, "birth_date") ||
        norm_text.find("\xE0\xB8\xA7\xE0\xB8\xB1\xE0\xB8\x99\xE0\xB9\x80\xE0\xB8\x81\xE0\xB8\xB4\xE0\xB8\x94") != std::string_view::npos ||  // วันเกิด
        norm_text.find("\xE0\xB9\x80\xE0\xB8\x81\xE0\xB8\xB4\xE0\xB8\x94\xE0\xB8\xA7\xE0\xB8\xB1\xE0\xB8\x99\xE0\xB8\x97\xE0\xB8\xB5\xE0\xB9\x88") != std::string_view::npos) {  // เกิดวันที่
        return true;
    }
    // Token-bounded "birth" or "born" followed by a digit within 32 bytes (avoids "rebirth")
    const char* en_words[2] = {"birth", "born"};
    const size_t en_lens[2] = {5, 4};
    for (int w = 0; w < 2; ++w) {
        const size_t wl = en_lens[w];
        for (size_t i = 0; i + wl <= norm_text.size(); ++i) {
            bool match = true;
            for (size_t k = 0; k < wl; ++k) {
                if (ascii_lower(norm_text[i + k]) != en_words[w][k]) { match = false; break; }
            }
            if (!match) continue;
            bool left_ok = (i == 0) || !is_ascii_alpha(norm_text[i - 1]);
            bool right_ok = (i + wl == norm_text.size()) || !is_ascii_alpha(norm_text[i + wl]);
            if (left_ok && right_ok && has_digit_within(norm_text, i + wl, 32)) {
                return true;
            }
        }
    }
    // Thai "เกิด" followed by space/colon/digit (NOT "เกิดขึ้น", "เกิดข้อผิดพลาด", "เกิดจาก") + digit within 32 bytes
    const std::string_view thai_born = "\xE0\xB9\x80\xE0\xB8\x81\xE0\xB8\xB4\xE0\xB8\x94";  // เกิด (12 bytes)
    for (size_t pos = norm_text.find(thai_born); pos != std::string_view::npos;
         pos = norm_text.find(thai_born, pos + thai_born.size())) {
        size_t after = pos + thai_born.size();
        if (after < norm_text.size()) {
            char c = norm_text[after];
            if ((c == ' ' || c == ':' || c == '=' || is_ascii_digit(c)) &&
                has_digit_within(norm_text, after, 32)) {
                return true;
            }
        }
    }
    return false;
}

inline int parse_iso_date_year_at(std::string_view text, size_t i) {
    if (i + 10 > text.size()) return -1;
    if (i > 0 && is_ascii_digit(text[i - 1])) return -1;
    if (i + 10 < text.size() && is_ascii_digit(text[i + 10])) return -1;
    char sep = text[i + 4];
    if (sep != '-' && sep != '/') return -1;
    if (!is_ascii_digit(text[i]) || !is_ascii_digit(text[i + 1]) ||
        !is_ascii_digit(text[i + 2]) || !is_ascii_digit(text[i + 3]) ||
        !is_ascii_digit(text[i + 5]) || !is_ascii_digit(text[i + 6]) ||
        text[i + 7] != sep ||
        !is_ascii_digit(text[i + 8]) || !is_ascii_digit(text[i + 9])) {
        return -1;
    }
    int yr = (text[i] - '0') * 1000 + (text[i + 1] - '0') * 100 +
             (text[i + 2] - '0') * 10 + (text[i + 3] - '0');
    int mo = (text[i + 5] - '0') * 10 + (text[i + 6] - '0');
    int dy = (text[i + 8] - '0') * 10 + (text[i + 9] - '0');
    if (yr < 1900 || yr > 2199 || mo < 1 || mo > 12 || dy < 1 || dy > 31) return -1;
    return yr;
}

inline bool is_sensitive_digit_candidate(
    size_t digits,
    char first_d,
    char second_d,
    bool has_plus,
    bool has_sep,
    size_t span_len,
    std::string_view text,
    size_t span_end) {
    // 13..19 digits: Thai National ID (13) or Payment Card (13..19)
    if (digits >= 13 && digits <= 19) {
        // Avoid false positive on 13-digit Unix epoch-ms timestamps ending in 000 (e.g. 1735084800000)
        bool is_epoch_ms = (digits == 13 && !has_sep && span_len == 13 &&
                            first_d == '1' && second_d >= '5' && second_d <= '9' &&
                            span_end >= 3 &&
                            text[span_end - 3] == '0' && text[span_end - 2] == '0' && text[span_end - 1] == '0');
        if (!is_epoch_ms) return true;
    }
    // International / Thai +66 phone: + followed by 10..15 digits
    if (has_plus && digits >= 10 && digits <= 15) return true;
    // Thai 10-digit mobile/landline starting with 0 (e.g. 0812345678, 081-234-5678, 081.234.5678)
    if (first_d == '0' && digits == 10) return true;
    // Thai 9-digit landline starting with 02..07 (e.g. 02-123-4567, 053-123456)
    if (first_d == '0' && digits == 9 &&
        (second_d == '2' || second_d == '3' || second_d == '4' ||
         second_d == '5' || second_d == '7')) {
        return true;
    }
    // Formatted 10-digit phone with separators (e.g. 555-123-4567, (555) 123-4567)
    if (has_sep && digits == 10) return true;
    return false;
}

inline bool has_sensitive_digit_run(std::string_view text) {
    const size_t n = text.size();
    size_t i = 0;
    while (i < n) {
        if (!is_ascii_digit(text[i])) {
            ++i;
            continue;
        }
        // Skip canonical SHA-256/SHA-1/MD5 hex digests containing a-f without >=13 contiguous decimal digits
        if (is_long_hex_token_at(text, i)) {
            while (i < n && is_hex_char(text[i])) ++i;
            continue;
        }
        // DMY date check (DD/MM/YYYY, DD-MM-YYYY, DD.MM.YYYY for CE 1900..2019 or BE 2443..2562)
        if (parse_dmy_date_year_at(text, i) >= 1900) {
            return true;
        }
        // ISO date check: years 1900..2019 are treated as potential DOB (VETO);
        // modern system/doc dates 2020..2199 (e.g. 2026-12-25 12:34:56) are skipped.
        int iso_yr = parse_iso_date_year_at(text, i);
        if (iso_yr >= 1900) {
            if (iso_yr <= 2019) return true;  // Fail-Closed DOB protection (Zero-PII)
            i += 10;
            if (i < n && (text[i] == ' ' || text[i] == 'T')) {
                size_t t = i + 1;
                if (t + 5 <= n && is_ascii_digit(text[t]) && is_ascii_digit(text[t + 1]) &&
                    text[t + 2] == ':' && is_ascii_digit(text[t + 3]) && is_ascii_digit(text[t + 4])) {
                    i = t + 5;
                    if (i + 3 <= n && text[i] == ':' && is_ascii_digit(text[i + 1]) && is_ascii_digit(text[i + 2])) {
                        i += 3;
                    }
                }
            }
            continue;
        }

        const bool has_plus = (i > 0 && text[i - 1] == '+') ||
                              (i > 1 && text[i - 1] == '(' && text[i - 2] == '+');

        // Pass 1: evaluate the single non-space token (allows '-', '.', '/', ')')
        // so back-to-back phone/ID numbers separated by spaces are each checked independently!
        {
            size_t digits = 0;
            char first_d = text[i];
            char second_d = '\0';
            bool has_sep = false;
            size_t j = i;
            while (j < n) {
                if (is_ascii_digit(text[j])) {
                    if (digits == 1) second_d = text[j];
                    ++digits;
                    ++j;
                } else if ((text[j] == '-' || text[j] == '.' || text[j] == '/' || text[j] == '_') &&
                           j + 1 < n && is_ascii_digit(text[j + 1])) {
                    has_sep = true;
                    ++j;
                } else if (text[j] == ')' && j + 1 < n &&
                           (is_ascii_digit(text[j + 1]) ||
                            (text[j + 1] == '-' && j + 2 < n && is_ascii_digit(text[j + 2])))) {
                    has_sep = true;
                    ++j;
                    if (text[j] == '-') ++j;
                } else {
                    break;
                }
            }
            bool left_alpha = (i > 0) && is_ascii_alpha(text[i - 1]);
            bool right_alpha = (j < n) && is_ascii_alpha(text[j]);
            bool bounded_right = !right_alpha;
            // Catch letter-adjacent Thai mobiles (e.g. tel0812345678, 0812345678abc)
            // without false-positiving on alphanumeric serials sandwiched on both sides (e.g. A0612345678Z9)
            bool is_thai_phone_exact = !(left_alpha && right_alpha) &&
                                       ((first_d == '0' && digits == 10 &&
                                         (second_d == '6' || second_d == '8' || second_d == '9')) ||
                                        (first_d == '0' && digits == 9 && second_d == '2'));
            if ((bounded_right || is_thai_phone_exact) &&
                is_sensitive_digit_candidate(digits, first_d, second_d, has_plus, has_sep, j - i, text, j)) {
                return true;
            }

            // Pass 2: if separated by single spaces (e.g. "081 234 5678", "(555) 123-4567", "4111 1111 1111 1111"),
            // check space-joined span up to 19 digits, advancing i only past token 1 so token 2 is still checked!
            if (j < n && (text[j] == ' ' || (text[j] == ')' && j + 2 < n && text[j + 1] == ' '))) {
                size_t sp_digits = digits;
                char sp_second = second_d;
                bool sp_sep = true;
                size_t k = j;
                while (k < n && sp_digits <= 19) {
                    if (is_ascii_digit(text[k])) {
                        if (sp_digits == 1) sp_second = text[k];
                        ++sp_digits;
                        ++k;
                    } else if ((text[k] == '-' || text[k] == '.' || text[k] == '/' || text[k] == ' ') &&
                               k + 1 < n && is_ascii_digit(text[k + 1])) {
                        ++k;
                    } else if (text[k] == ')' && k + 1 < n &&
                               (is_ascii_digit(text[k + 1]) ||
                                ((text[k + 1] == ' ' || text[k + 1] == '-') && k + 2 < n && is_ascii_digit(text[k + 2])))) {
                        ++k;
                        if (text[k] == ' ' || text[k] == '-') ++k;
                    } else {
                        break;
                    }
                    bool sp_bound = (k == n) || !is_ascii_alpha(text[k]);
                    bool at_group_end = (k == n) || !is_ascii_digit(text[k]);
                    if (sp_bound && at_group_end &&
                        is_sensitive_digit_candidate(sp_digits, first_d, sp_second, has_plus, sp_sep, k - i, text, k)) {
                        return true;
                    }
                }
            }
            i = j;
        }
    }
    return false;
}

inline bool has_aws_akia_token(std::string_view text) {
    for (size_t pos = text.find("AKIA"); pos != std::string_view::npos; pos = text.find("AKIA", pos + 4)) {
        if (pos > 0 && is_ascii_alnum(text[pos - 1])) continue;
        if (pos + 20 > text.size()) continue;
        bool ok = true;
        for (size_t k = pos + 4; k < pos + 20; ++k) {
            unsigned char c = static_cast<unsigned char>(text[k]);
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
                ok = false;
                break;
            }
        }
        if (ok && (pos + 20 == text.size() || !is_ascii_alnum(text[pos + 20]))) {
            return true;
        }
    }
    return false;
}

inline bool has_jwt_token(std::string_view text) {
    for (size_t pos = text.find("eyJ"); pos != std::string_view::npos; pos = text.find("eyJ", pos + 3)) {
        if (pos > 0 && is_ascii_alnum(text[pos - 1])) continue;
        size_t dot1 = text.find(".eyJ", pos + 3);
        if (dot1 != std::string_view::npos && dot1 - pos <= 512) {
            size_t dot2 = text.find('.', dot1 + 4);
            if (dot2 != std::string_view::npos && dot2 + 1 < text.size() && dot2 - dot1 <= 2048) {
                return true;
            }
        }
    }
    return false;
}

inline bool check_parent_symlinks(const std::string& raw_path, std::string& err_out, int& errno_out) {
    // Normalize macOS canonical system symlinks (/tmp -> /private/tmp, /var -> /private/var)
    std::string path = raw_path;
#ifdef __APPLE__
    if (path.rfind("/tmp/", 0) == 0 || path.rfind("/var/", 0) == 0) {
        path = "/private" + path;
    }
#endif

    const bool is_abs = !path.empty() && path[0] == '/';
    std::vector<std::string> comps;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && path[i] == '/') ++i;
        if (i >= path.size()) break;
        size_t j = i;
        while (j < path.size() && path[j] != '/') ++j;
        std::string comp = path.substr(i, j - i);
        if (comp == "..") {
            err_out = "PATH_TRAVERSAL_FORBIDDEN";
            errno_out = EACCES;
            return false;
        }
        if (comp != ".") comps.push_back(std::move(comp));
        i = j;
    }
    if (comps.empty()) {
        err_out = "NOT_REGULAR_FILE";
        errno_out = EINVAL;
        return false;
    }

    // Check every parent directory component with lstat() to reject parent-dir symlinks
    std::string prefix = is_abs ? "/" : "";
    for (size_t k = 0; k + 1 < comps.size(); ++k) {
        if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
        prefix += comps[k];
        struct stat pst {};
        if (::lstat(prefix.c_str(), &pst) == 0) {
            if (S_ISLNK(pst.st_mode)) {
                err_out = "SYMLINK_FORBIDDEN";
                errno_out = ELOOP;
                return false;
            }
            if (!S_ISDIR(pst.st_mode)) {
                err_out = "NOT_REGULAR_FILE";
                errno_out = ENOTDIR;
                return false;
            }
        }
    }
    return true;
}

}  // namespace detail

// Fail-Closed OS file reader for 0° Guard B333T boundary:
// 1) Check every parent directory component with lstat() to block parent symlinks & '..'
// 2) lstat() must exist, NOT be a symlink, and be S_ISREG with st_nlink == 1
// 3) open() final component with O_RDONLY | O_NOFOLLOW | O_NONBLOCK
// 4) fstat() matches lstat() dev/ino, is S_ISREG, st_nlink == 1, and 0 < st_size <= max_bytes
// 5) exact read verified against size cap
inline B333tReadResult b333t_read_regular_nofollow(const std::string& path,
                                                   size_t max_bytes = B333T_MAX_READ_BYTES) {
    if (path.empty() || path.find('\0') != std::string::npos) {
        return {false, {}, "INVALID_PATH", EINVAL};
    }
    if (max_bytes == 0) {
        return {false, {}, "INVALID_MAX_BYTES", EINVAL};
    }

    std::string walk_err;
    int walk_errno = 0;
    if (!detail::check_parent_symlinks(path, walk_err, walk_errno)) {
        return {false, {}, walk_err, walk_errno};
    }

    struct stat lst {};
    if (::lstat(path.c_str(), &lst) != 0) {
        return {false, {}, "LSTAT_FAILED", errno};
    }
    if (S_ISLNK(lst.st_mode)) {
        return {false, {}, "SYMLINK_FORBIDDEN", ELOOP};
    }
    if (!S_ISREG(lst.st_mode)) {
        return {false, {}, "NOT_REGULAR_FILE", EINVAL};
    }
    if (lst.st_nlink != 1) {
        return {false, {}, "HARDLINK_FORBIDDEN", EMLINK};
    }

    int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        const int err = errno;
        return {false, {}, (err == ELOOP ? "SYMLINK_FORBIDDEN" : "OPEN_FAILED"), err};
    }
    detail::B333tFdGuard guard(fd);

    struct stat fst {};
    if (::fstat(fd, &fst) != 0) {
        return {false, {}, "FSTAT_FAILED", errno};
    }
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino) {
        return {false, {}, "TOCTOU_INODE_MISMATCH", EACCES};
    }
    if (!S_ISREG(fst.st_mode)) {
        return {false, {}, "NOT_REGULAR_FILE", EINVAL};
    }
    if (fst.st_nlink != 1) {
        return {false, {}, "HARDLINK_FORBIDDEN", EMLINK};
    }
    if (fst.st_size <= 0) {
        return {false, {}, "EMPTY_OR_INVALID_SIZE", EINVAL};
    }
    if (static_cast<uint64_t>(fst.st_size) > static_cast<uint64_t>(max_bytes)) {
        return {false, {}, "FILE_EXCEEDS_MAX_BYTES", EFBIG};
    }

    const size_t expected_size = static_cast<size_t>(fst.st_size);
    std::vector<uint8_t> out;
    out.reserve(expected_size);

    uint8_t chunk[4096];
    while (true) {
        const ssize_t n = ::read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            return {false, {}, "READ_FAILED", errno};
        }
        if (n == 0) break;
        const size_t got = static_cast<size_t>(n);
        if (out.size() + got > max_bytes) {
            return {false, {}, "FILE_EXCEEDS_MAX_BYTES", EFBIG};
        }
        out.insert(out.end(), chunk, chunk + got);
    }

    if (out.empty() || out.size() != expected_size) {
        return {false, {}, "SHORT_OR_MUTATED_READ", EIO};
    }
    return {true, std::move(out), {}, 0};
}

inline uint64_t b333t_monotonic_ns() {
    struct timespec ts {};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0) {
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
               static_cast<uint64_t>(ts.tv_nsec);
    }
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

// Constant-time SHA-256 verification using tit::sha256_bytes + tit::bytes_to_hex
inline bool b333t_sha256_verify(const uint8_t* data, size_t len, const std::string& expected_hex) {
    if (expected_hex.size() != 64) return false;
    if (data == nullptr && len > 0) return false;

    const auto digest = sha256_bytes(data, len);
    const std::string actual_hex = bytes_to_hex(digest.data(), digest.size());
    if (actual_hex.size() != 64) return false;

    uint8_t diff = 0;
    for (size_t i = 0; i < 64; ++i) {
        unsigned char ec = static_cast<unsigned char>(expected_hex[i]);
        unsigned char fold = (ec >= 'A' && ec <= 'F')
                                 ? static_cast<unsigned char>(ec - 'A' + 'a')
                                 : ec;
        unsigned char is_hex = ((fold >= '0' && fold <= '9') || (fold >= 'a' && fold <= 'f')) ? 1u : 0u;
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(is_hex ^ 1u));
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(fold ^ static_cast<unsigned char>(actual_hex[i])));
    }
    volatile uint8_t final_diff = diff;
    return final_diff == 0;
}

inline bool b333t_sha256_verify(const std::vector<uint8_t>& data, const std::string& expected_hex) {
    return b333t_sha256_verify(data.data(), data.size(), expected_hex);
}

inline bool b333t_sha256_verify(std::string_view data, const std::string& expected_hex) {
    return b333t_sha256_verify(reinterpret_cast<const uint8_t*>(data.data()), data.size(), expected_hex);
}

// Deterministic Zero-PII & Secret Scanner (no heavy regex):
// Detects: sk-, ghp_/gho_/ghu_/ghs_/ghr_, AIza, BEGIN PRIVATE KEY, -----BEGIN,
// email addresses, national ID / payment card / phone numbers, and date-of-birth markers.
// Returns -1 (B333T_PII_VETO) or +1 (B333T_PII_CLEAN).
inline int8_t b333t_pii_scan(std::string_view text) {
    if (text.empty()) return B333T_PII_CLEAN;

    // 1. Exact/prefix secret markers (GitHub, Google, AWS, Slack, Stripe, PEM, JWT)
    if (text.find("ghp_") != std::string_view::npos ||
        text.find("gho_") != std::string_view::npos ||
        text.find("ghu_") != std::string_view::npos ||
        text.find("ghs_") != std::string_view::npos ||
        text.find("ghr_") != std::string_view::npos ||
        text.find("xoxb-") != std::string_view::npos ||
        text.find("xoxp-") != std::string_view::npos ||
        text.find("xoxa-") != std::string_view::npos ||
        text.find("xoxr-") != std::string_view::npos ||
        text.find("AIza") != std::string_view::npos ||
        text.find("BEGIN PRIVATE KEY") != std::string_view::npos ||
        text.find("-----BEGIN") != std::string_view::npos ||
        text.find("sk_live_") != std::string_view::npos ||
        text.find("sk_test_") != std::string_view::npos ||
        detail::has_aws_akia_token(text) ||
        detail::has_jwt_token(text)) {
        return B333T_PII_VETO;
    }

    // 2. "sk-" token prefix (avoids false positives on "task-1", "disk-0", "mask-on")
    for (size_t pos = text.find("sk-"); pos != std::string_view::npos; pos = text.find("sk-", pos + 3)) {
        if (pos == 0 || !detail::is_ascii_alnum(text[pos - 1])) {
            return B333T_PII_VETO;
        }
    }

    // 3. Sensitive PII keywords: date-of-birth marker ("dob", token-bounded)
    for (size_t i = 0; i + 3 <= text.size(); ++i) {
        if (detail::ascii_lower(text[i]) == 'd' &&
            detail::ascii_lower(text[i + 1]) == 'o' &&
            detail::ascii_lower(text[i + 2]) == 'b') {
            bool before_ok = (i == 0) || !detail::is_ascii_alpha(text[i - 1]);
            bool after_ok = (i + 3 == text.size()) || !detail::is_ascii_alpha(text[i + 3]);
            if (before_ok && after_ok) {
                return B333T_PII_VETO;
            }
        }
    }

    // 4. Email addresses around '@' or obfuscated '(at)' / '[at]' / 'at ... dot'
    for (size_t pos = text.find('@'); pos != std::string_view::npos; pos = text.find('@', pos + 1)) {
        if (detail::has_email_at(text, pos)) {
            return B333T_PII_VETO;
        }
    }
    if (detail::has_obfuscated_at_email(text)) {
        return B333T_PII_VETO;
    }

    // 5. National ID / Credit card (13..19 digits), Phone numbers, and DOB dates/context
    // Normalize Thai (๐-๙), Arabic-Indic, and Fullwidth (０-９) digits to ASCII before scanning
    const std::string norm_digits = detail::normalize_unicode_digits(text);
    if (detail::has_birth_context_dob(norm_digits) ||
        detail::has_sensitive_digit_run(norm_digits)) {
        return B333T_PII_VETO;
    }

    return B333T_PII_CLEAN;
}

}  // namespace tit
