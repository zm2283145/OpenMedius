#include "online_sfco_svo.hpp"

#include "game_modules_registry.hpp"
#include "online_files.hpp"
#include "online_hash.hpp"
#include "online_protocol.hpp"
#include "online_web_admin.hpp"
#include "online_web_uya.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>

namespace omega::online {

namespace {

constexpr std::uint8_t kSslChangeCipherSpec = 20;
constexpr std::uint8_t kSslAlert = 21;
constexpr std::uint8_t kSslHandshake = 22;
constexpr std::uint8_t kSslAppData = 23;

constexpr std::uint8_t kHsClientHello = 1;
constexpr std::uint8_t kHsServerHello = 2;
constexpr std::uint8_t kHsCertificate = 11;
constexpr std::uint8_t kHsServerHelloDone = 14;
constexpr std::uint8_t kHsClientKeyExchange = 16;
constexpr std::uint8_t kHsFinished = 20;

std::uint16_t get_u16_be(std::span<const std::uint8_t> b, std::size_t off) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(b[off]) << 8) | b[off + 1]);
}

std::uint32_t get_u24_be(std::span<const std::uint8_t> b, std::size_t off) {
    return (static_cast<std::uint32_t>(b[off]) << 16) |
           (static_cast<std::uint32_t>(b[off + 1]) << 8) |
           static_cast<std::uint32_t>(b[off + 2]);
}

void push_u16_be(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
}

void push_u24_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
}

std::vector<std::uint8_t> make_hs_msg(std::uint8_t type, std::span<const std::uint8_t> body) {
    std::vector<std::uint8_t> msg;
    msg.reserve(4 + body.size());
    msg.push_back(type);
    push_u24_be(msg, static_cast<std::uint32_t>(body.size()));
    msg.insert(msg.end(), body.begin(), body.end());
    return msg;
}

void append_plain_record(std::vector<std::uint8_t>& out, std::uint8_t content_type,
                         std::span<const std::uint8_t> body) {
    out.push_back(content_type);
    out.push_back(3);
    out.push_back(0);
    push_u16_be(out, static_cast<std::uint16_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
}

std::string xml_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (unsigned char ch : text) {
        if (ch == '&') out += "&amp;";
        else if (ch == '<') out += "&lt;";
        else if (ch == '>') out += "&gt;";
        else if (ch == '"') out += "&quot;";
        else if (ch == '\'') out += "&apos;";
        else if (ch >= 0x20 && ch != 0x7f) out.push_back(static_cast<char>(ch));
    }
    return out;
}

std::string decode_percent_spaces(std::string_view text, bool form_plus_space = false) {
    std::string out;
    out.reserve(text.size());
    auto hex = [](unsigned char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (form_plus_space && text[i] == '+') {
            out.push_back(' ');
        } else if (text[i] == '%' && i + 2 < text.size()) {
            const int hi = hex(static_cast<unsigned char>(text[i + 1]));
            const int lo = hex(static_cast<unsigned char>(text[i + 2]));
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(text[i]);
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

std::map<std::string, std::string> split_simple_params(std::string_view query, bool form_plus_space = false) {
    std::map<std::string, std::string> out;
    std::size_t pos = 0;
    while (pos < query.size()) {
        const std::size_t amp = query.find('&', pos);
        const std::string_view item = query.substr(pos, amp == std::string_view::npos ? std::string_view::npos : amp - pos);
        const std::size_t eq = item.find('=');
        if (eq != std::string_view::npos) {
            out[std::string(item.substr(0, eq))] = decode_percent_spaces(item.substr(eq + 1), form_plus_space);
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return out;
}

// MissionSubmit and MissionInitMetadata only escape spaces (%20), so MissionName or Author may contain literal '&'.
// Extract values by locating the known ordered parameter delimiters.
std::map<std::string, std::string> parse_ordered_mission_query(std::string_view query,
                                                               std::span<const std::string_view> ordered_keys) {
    std::map<std::string, std::string> out;
    std::vector<std::pair<std::string_view, std::pair<std::size_t, std::size_t>>> spans;
    std::size_t search_from = 0;
    for (std::size_t i = 0; i < ordered_keys.size(); ++i) {
        const std::string needle = (i == 0 ? std::string{} : "&") + std::string(ordered_keys[i]) + "=";
        const std::size_t hit = (i == 0 && query.rfind(std::string(ordered_keys[i]) + "=", 0) == 0)
                                    ? 0
                                    : query.find(needle, search_from);
        if (hit == std::string_view::npos) return split_simple_params(query, false);
        const std::size_t val_start = hit + needle.size();
        spans.push_back({ordered_keys[i], {hit, val_start}});
        search_from = val_start;
    }
    for (std::size_t i = 0; i < spans.size(); ++i) {
        const std::size_t start = spans[i].second.second;
        const std::size_t end = (i + 1 < spans.size()) ? spans[i + 1].second.first : query.size();
        out[std::string(spans[i].first)] = decode_percent_spaces(query.substr(start, end - start), false);
    }
    return out;
}

std::int32_t to_i32_or(const std::map<std::string, std::string>& m, const char* key, std::int32_t fallback = 0) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.empty()) return fallback;
    std::int32_t v = fallback;
    const auto* begin = it->second.data();
    const auto* end = begin + it->second.size();
    auto [ptr, ec] = std::from_chars(begin, end, v);
    return (ec == std::errc{} && ptr == end) ? v : fallback;
}

std::optional<std::vector<std::uint8_t>> decode_base64(std::string_view text) {
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    int acc = 0, bits = 0;
    for (unsigned char c : text) {
        if (c == '=') break;
        if (c == ' ' || c == '\r' || c == '\n') continue;
        const int v = val(c);
        if (v < 0) return std::nullopt;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xff));
        }
    }
    return out;
}

std::string format_mission_xml(const SfcoMissionStore::Mission& m) {
    int star_votes = 0;
    int star_sum = 0;
    int inapp_votes = 0;
    for (const auto& [acct, rating] : m.votes) {
        (void)acct;
        if (rating >= 1 && rating <= 5) {
            ++star_votes;
            star_sum += rating;
        } else if (rating == -2) {
            ++inapp_votes;
        }
    }
    char avg_buf[32];
    const double avg = star_votes > 0 ? static_cast<double>(star_sum) / static_cast<double>(star_votes) : 0.0;
    std::snprintf(avg_buf, sizeof avg_buf, "%.2f", avg);
    const std::int32_t avg_time = m.plays > 0 ? (m.total_play_minutes / m.plays) : 0;
    const std::string author = (m.owner_account == 10 && m.author.empty()) ? "SCE" : m.author;

    std::ostringstream out;
    out << "<Mission>"
        << "<MissionID>" << m.id << "</MissionID>"
        << "<MissionName>" << xml_escape(m.name.substr(0, 31)) << "</MissionName>"
        << "<Author>" << xml_escape(author.substr(0, 15)) << "</Author>"
        << "<MissionHash>" << xml_escape(m.hash.substr(0, 32)) << "</MissionHash>"
        << "<Theme>" << m.theme << "</Theme>"
        << "<CombatType>" << std::clamp<std::int32_t>(m.combat_type, 0, 15) << "</CombatType>"
        << "<Terrain>" << m.terrain << "</Terrain>"
        << "<TimeOfDay>" << m.time_of_day << "</TimeOfDay>"
        << "<Weather>" << m.weather << "</Weather>"
        << "<fileRatingNumberVotes>" << star_votes << "</fileRatingNumberVotes>"
        << "<fileRatingAverageRating>" << avg_buf << "</fileRatingAverageRating>"
        << "<Inappropriate>" << inapp_votes << "</Inappropriate>"
        << "<IsInappropriate>" << m.is_inappropriate << "</IsInappropriate>"
        << "<fileDownloadCount>" << m.downloads << "</fileDownloadCount>"
        << "<Plays>" << m.plays << "</Plays>"
        << "<AvgPlayTime>" << avg_time << "</AvgPlayTime>"
        << "<TeamAWins>" << m.team_a_wins << "</TeamAWins>"
        << "<TeamBWins>" << m.team_b_wins << "</TeamBWins>"
        << "</Mission>";
    return out.str();
}

}  // namespace

// ---- SfcoSsl3Session --------------------------------------------------------------------------------------------

SfcoSsl3Session::SfcoSsl3Session(std::vector<std::uint8_t> cert_der, rtcrypto::RsaKey rsa_key)
    : cert_der_(std::move(cert_der)), rsa_key_(rsa_key) {}

void SfcoSsl3Session::Rc4Stream::init(std::span<const std::uint8_t> key) {
    for (std::size_t idx = 0; idx < 256; ++idx) s[idx] = static_cast<std::uint8_t>(idx);
    std::uint8_t jj = 0;
    for (std::size_t idx = 0; idx < 256; ++idx) {
        jj = static_cast<std::uint8_t>(jj + s[idx] + key[idx % key.size()]);
        std::swap(s[idx], s[jj]);
    }
    i = 0;
    j = 0;
}

void SfcoSsl3Session::Rc4Stream::process(std::span<std::uint8_t> data) {
    for (auto& byte : data) {
        i = static_cast<std::uint8_t>(i + 1);
        j = static_cast<std::uint8_t>(j + s[i]);
        std::swap(s[i], s[j]);
        byte ^= s[static_cast<std::uint8_t>(s[i] + s[j])];
    }
}

std::vector<std::uint8_t> SfcoSsl3Session::build_test_client_hello(const std::array<std::uint8_t, 32>& client_random,
                                                                   std::uint16_t cipher_suite) {
    std::vector<std::uint8_t> body;
    body.push_back(3);
    body.push_back(0);
    body.insert(body.end(), client_random.begin(), client_random.end());
    body.push_back(0);  // session_id length
    push_u16_be(body, 2);
    push_u16_be(body, cipher_suite);
    body.push_back(1);
    body.push_back(0);  // null compression
    const auto hs = make_hs_msg(kHsClientHello, body);
    std::vector<std::uint8_t> rec;
    append_plain_record(rec, kSslHandshake, hs);
    return rec;
}

std::vector<std::uint8_t> SfcoSsl3Session::build_test_ssl2_client_hello(std::span<const std::uint8_t> challenge,
                                                                        std::uint32_t cipher_spec) {
    std::vector<std::uint8_t> msg;
    msg.push_back(kHsClientHello);  // 0x01
    push_u16_be(msg, 0x0300);       // SSL 3.0
    push_u16_be(msg, 3);            // cipher_specs_length
    push_u16_be(msg, 0);            // session_id_length
    push_u16_be(msg, static_cast<std::uint16_t>(challenge.size()));
    msg.push_back(static_cast<std::uint8_t>((cipher_spec >> 16) & 0xff));
    msg.push_back(static_cast<std::uint8_t>((cipher_spec >> 8) & 0xff));
    msg.push_back(static_cast<std::uint8_t>(cipher_spec & 0xff));
    msg.insert(msg.end(), challenge.begin(), challenge.end());

    std::vector<std::uint8_t> rec;
    rec.reserve(2 + msg.size());
    rec.push_back(static_cast<std::uint8_t>(0x80u | ((msg.size() >> 8) & 0x7fu)));
    rec.push_back(static_cast<std::uint8_t>(msg.size() & 0xffu));
    rec.insert(rec.end(), msg.begin(), msg.end());
    return rec;
}

rtcrypto::Md5Digest SfcoSsl3Session::compute_record_mac(const std::array<std::uint8_t, 16>& mac_secret,
                                                        std::uint64_t seq, std::uint8_t content_type,
                                                        std::span<const std::uint8_t> content) const {
    std::vector<std::uint8_t> inner;
    inner.reserve(16 + 48 + 8 + 1 + 2 + content.size());
    inner.insert(inner.end(), mac_secret.begin(), mac_secret.end());
    inner.insert(inner.end(), 48, 0x36);
    for (int k = 7; k >= 0; --k) inner.push_back(static_cast<std::uint8_t>((seq >> (8 * k)) & 0xff));
    inner.push_back(content_type);
    push_u16_be(inner, static_cast<std::uint16_t>(content.size()));
    inner.insert(inner.end(), content.begin(), content.end());
    const auto inner_md5 = rtcrypto::md5(inner);

    std::vector<std::uint8_t> outer;
    outer.reserve(16 + 48 + 16);
    outer.insert(outer.end(), mac_secret.begin(), mac_secret.end());
    outer.insert(outer.end(), 48, 0x5c);
    outer.insert(outer.end(), inner_md5.begin(), inner_md5.end());
    return rtcrypto::md5(outer);
}

std::array<std::uint8_t, 36> SfcoSsl3Session::compute_finished(bool from_server) const {
    const std::uint8_t sender[4] = {
        static_cast<std::uint8_t>(from_server ? 'S' : 'C'),
        static_cast<std::uint8_t>(from_server ? 'R' : 'L'),
        static_cast<std::uint8_t>(from_server ? 'V' : 'N'),
        static_cast<std::uint8_t>(from_server ? 'R' : 'T'),
    };

    std::vector<std::uint8_t> md5_in1(transcript_.begin(), transcript_.end());
    md5_in1.insert(md5_in1.end(), std::begin(sender), std::end(sender));
    md5_in1.insert(md5_in1.end(), master_secret_.begin(), master_secret_.end());
    md5_in1.insert(md5_in1.end(), 48, 0x36);
    const auto md5_mid = rtcrypto::md5(md5_in1);

    std::vector<std::uint8_t> md5_in2;
    md5_in2.reserve(48 + 48 + 16);
    md5_in2.insert(md5_in2.end(), master_secret_.begin(), master_secret_.end());
    md5_in2.insert(md5_in2.end(), 48, 0x5c);
    md5_in2.insert(md5_in2.end(), md5_mid.begin(), md5_mid.end());
    const auto md5_final = rtcrypto::md5(md5_in2);

    std::vector<std::uint8_t> sha_in1(transcript_.begin(), transcript_.end());
    sha_in1.insert(sha_in1.end(), std::begin(sender), std::end(sender));
    sha_in1.insert(sha_in1.end(), master_secret_.begin(), master_secret_.end());
    sha_in1.insert(sha_in1.end(), 40, 0x36);
    const auto sha_mid = rtcrypto::sha1(sha_in1);

    std::vector<std::uint8_t> sha_in2;
    sha_in2.reserve(48 + 40 + 20);
    sha_in2.insert(sha_in2.end(), master_secret_.begin(), master_secret_.end());
    sha_in2.insert(sha_in2.end(), 40, 0x5c);
    sha_in2.insert(sha_in2.end(), sha_mid.begin(), sha_mid.end());
    const auto sha_final = rtcrypto::sha1(sha_in2);

    std::array<std::uint8_t, 36> out{};
    std::copy(md5_final.begin(), md5_final.end(), out.begin());
    std::copy(sha_final.begin(), sha_final.end(), out.begin() + 16);
    return out;
}

bool SfcoSsl3Session::derive_keys(std::span<const std::uint8_t, 48> pre_master) {
    for (int block = 0; block < 3; ++block) {
        std::vector<std::uint8_t> sha_in(static_cast<std::size_t>(block + 1), static_cast<std::uint8_t>('A' + block));
        sha_in.insert(sha_in.end(), pre_master.begin(), pre_master.end());
        sha_in.insert(sha_in.end(), client_random_.begin(), client_random_.end());
        sha_in.insert(sha_in.end(), server_random_.begin(), server_random_.end());
        const auto sha_out = rtcrypto::sha1(sha_in);

        std::vector<std::uint8_t> md5_in(pre_master.begin(), pre_master.end());
        md5_in.insert(md5_in.end(), sha_out.begin(), sha_out.end());
        const auto md5_out = rtcrypto::md5(md5_in);
        std::copy(md5_out.begin(), md5_out.end(), master_secret_.begin() + 16 * block);
    }

    std::array<std::uint8_t, 64> key_block{};
    for (int block = 0; block < 4; ++block) {
        std::vector<std::uint8_t> sha_in(static_cast<std::size_t>(block + 1), static_cast<std::uint8_t>('A' + block));
        sha_in.insert(sha_in.end(), master_secret_.begin(), master_secret_.end());
        sha_in.insert(sha_in.end(), server_random_.begin(), server_random_.end());
        sha_in.insert(sha_in.end(), client_random_.begin(), client_random_.end());
        const auto sha_out = rtcrypto::sha1(sha_in);

        std::vector<std::uint8_t> md5_in(master_secret_.begin(), master_secret_.end());
        md5_in.insert(md5_in.end(), sha_out.begin(), sha_out.end());
        const auto md5_out = rtcrypto::md5(md5_in);
        std::copy(md5_out.begin(), md5_out.end(), key_block.begin() + 16 * block);
    }

    std::copy_n(key_block.begin(), 16, client_mac_secret_.begin());
    std::copy_n(key_block.begin() + 16, 16, server_mac_secret_.begin());
    if (cipher_suite_ == 0x0004) {
        recv_rc4_.init(std::span<const std::uint8_t>(key_block.data() + 32, 16));
        send_rc4_.init(std::span<const std::uint8_t>(key_block.data() + 48, 16));
        return true;
    }
    if (cipher_suite_ == 0x0003) {
        std::vector<std::uint8_t> c_in(key_block.begin() + 32, key_block.begin() + 37);
        c_in.insert(c_in.end(), client_random_.begin(), client_random_.end());
        c_in.insert(c_in.end(), server_random_.begin(), server_random_.end());
        const auto c_key = rtcrypto::md5(c_in);

        std::vector<std::uint8_t> s_in(key_block.begin() + 37, key_block.begin() + 42);
        s_in.insert(s_in.end(), server_random_.begin(), server_random_.end());
        s_in.insert(s_in.end(), client_random_.begin(), client_random_.end());
        const auto s_key = rtcrypto::md5(s_in);

        recv_rc4_.init(c_key);
        send_rc4_.init(s_key);
        return true;
    }
    return false;
}

void SfcoSsl3Session::append_encrypted_record(std::vector<std::uint8_t>& out, std::uint8_t content_type,
                                              std::span<const std::uint8_t> content) {
    const auto mac = compute_record_mac(server_mac_secret_, send_seq_++, content_type, content);
    std::vector<std::uint8_t> cipher;
    cipher.reserve(content.size() + mac.size());
    cipher.insert(cipher.end(), content.begin(), content.end());
    cipher.insert(cipher.end(), mac.begin(), mac.end());
    send_rc4_.process(cipher);
    append_plain_record(out, content_type, cipher);
}

void SfcoSsl3Session::emit_server_hello_flight(Output& out) {
    const auto rnd = random_bytes(32);
    std::copy(rnd.begin(), rnd.end(), server_random_.begin());
    const auto now_s = static_cast<std::uint32_t>(std::time(nullptr));
    server_random_[0] = static_cast<std::uint8_t>((now_s >> 24) & 0xff);
    server_random_[1] = static_cast<std::uint8_t>((now_s >> 16) & 0xff);
    server_random_[2] = static_cast<std::uint8_t>((now_s >> 8) & 0xff);
    server_random_[3] = static_cast<std::uint8_t>(now_s & 0xff);

    std::vector<std::uint8_t> sh_body;
    sh_body.reserve(38);
    sh_body.push_back(3);
    sh_body.push_back(0);
    sh_body.insert(sh_body.end(), server_random_.begin(), server_random_.end());
    sh_body.push_back(0);  // session_id length
    push_u16_be(sh_body, cipher_suite_);
    sh_body.push_back(0);  // compression null
    const auto sh_msg = make_hs_msg(kHsServerHello, sh_body);

    std::vector<std::uint8_t> cert_body;
    cert_body.reserve(6 + cert_der_.size());
    push_u24_be(cert_body, static_cast<std::uint32_t>(3 + cert_der_.size()));
    push_u24_be(cert_body, static_cast<std::uint32_t>(cert_der_.size()));
    cert_body.insert(cert_body.end(), cert_der_.begin(), cert_der_.end());
    const auto cert_msg = make_hs_msg(kHsCertificate, cert_body);

    const auto shd_msg = make_hs_msg(kHsServerHelloDone, {});

    transcript_.insert(transcript_.end(), sh_msg.begin(), sh_msg.end());
    transcript_.insert(transcript_.end(), cert_msg.begin(), cert_msg.end());
    transcript_.insert(transcript_.end(), shd_msg.begin(), shd_msg.end());

    std::vector<std::uint8_t> flight;
    flight.reserve(sh_msg.size() + cert_msg.size() + shd_msg.size());
    flight.insert(flight.end(), sh_msg.begin(), sh_msg.end());
    flight.insert(flight.end(), cert_msg.begin(), cert_msg.end());
    flight.insert(flight.end(), shd_msg.begin(), shd_msg.end());
    append_plain_record(out.to_client, kSslHandshake, flight);
}

bool SfcoSsl3Session::handle_handshake_message(std::uint8_t msg_type, std::span<const std::uint8_t> body,
                                               std::span<const std::uint8_t> raw_msg, Output& out) {
    if (msg_type == kHsClientHello) {
        if (got_client_hello_ || client_cipher_active_ || body.size() < 38 || cert_der_.empty() || !rsa_key_.has_private()) {
            out.log = "ssl3: invalid ClientHello";
            return false;
        }
        if (body[0] != 3) {
            out.log = "ssl3: unsupported ClientHello version";
            return false;
        }
        std::copy_n(body.begin() + 2, 32, client_random_.begin());
        const std::size_t sid_len = body[34];
        if (35 + sid_len + 2 > body.size()) return false;
        const std::size_t cs_len = get_u16_be(body, 35 + sid_len);
        if (cs_len < 2 || (cs_len & 1) != 0 || 37 + sid_len + cs_len + 1 > body.size()) return false;
        std::uint16_t chosen = 0;
        for (std::size_t off = 0; off < cs_len; off += 2) {
            const std::uint16_t cs = get_u16_be(body, 37 + sid_len + off);
            if (cs == 0x0004) {
                chosen = 0x0004;
                break;
            }
            if (cs == 0x0003 && chosen == 0) chosen = 0x0003;
        }
        if (chosen == 0) {
            out.log = "ssl3: client did not offer RC4-MD5 (0x0004/0x0003)";
            return false;
        }
        cipher_suite_ = chosen;
        got_client_hello_ = true;
        transcript_.insert(transcript_.end(), raw_msg.begin(), raw_msg.end());
        emit_server_hello_flight(out);
        return true;
    }

    if (msg_type == kHsClientKeyExchange) {
        if (!got_client_hello_ || got_client_kex_ || client_cipher_active_) return false;
        std::span<const std::uint8_t> enc = body;
        if (enc.size() == 66 && get_u16_be(enc, 0) == 64) enc = enc.subspan(2);
        if (enc.size() != rtcrypto::kBlock) {
            out.log = "ssl3: unexpected ClientKeyExchange size";
            return false;
        }
        rtcrypto::Block c_le{};
        for (std::size_t i = 0; i < rtcrypto::kBlock; ++i) c_le[i] = enc[rtcrypto::kBlock - 1 - i];
        const rtcrypto::Block m_le = rtcrypto::modexp(c_le, rsa_key_.d, rsa_key_.n);
        std::array<std::uint8_t, 64> m_be{};
        for (std::size_t i = 0; i < rtcrypto::kBlock; ++i) m_be[i] = m_le[rtcrypto::kBlock - 1 - i];

        if (m_be[0] != 0x00 || m_be[1] != 0x02 || m_be[15] != 0x00) {
            out.log = "ssl3: PKCS#1 v1.5 decryption failed";
            return false;
        }
        for (std::size_t i = 2; i < 15; ++i) {
            if (m_be[i] == 0) {
                out.log = "ssl3: invalid PKCS#1 v1.5 padding";
                return false;
            }
        }
        std::span<const std::uint8_t, 48> pre_master(m_be.data() + 16, 48);
        if (pre_master[0] != 3) {
            out.log = "ssl3: invalid PremasterSecret version";
            return false;
        }
        if (!derive_keys(pre_master)) return false;
        got_client_kex_ = true;
        transcript_.insert(transcript_.end(), raw_msg.begin(), raw_msg.end());
        return true;
    }

    if (msg_type == kHsFinished) {
        if (!got_client_kex_ || !client_cipher_active_ || handshake_done_ || body.size() != 36) {
            out.log = "ssl3: unexpected Finished";
            return false;
        }
        const auto expected = compute_finished(false);
        if (!equal_digest(body, expected)) {
            out.log = "ssl3: client Finished digest mismatch";
            return false;
        }
        transcript_.insert(transcript_.end(), raw_msg.begin(), raw_msg.end());

        const std::uint8_t ccs[1] = {1};
        append_plain_record(out.to_client, kSslChangeCipherSpec, ccs);
        server_cipher_active_ = true;
        send_seq_ = 0;

        const auto srv_fin = compute_finished(true);
        const auto srv_fin_msg = make_hs_msg(kHsFinished, srv_fin);
        transcript_.insert(transcript_.end(), srv_fin_msg.begin(), srv_fin_msg.end());
        append_encrypted_record(out.to_client, kSslHandshake, srv_fin_msg);
        handshake_done_ = true;
        out.handshake_done = true;
        return true;
    }

    out.log = "ssl3: unsupported handshake message " + std::to_string(msg_type);
    return false;
}

SfcoSsl3Session::Output SfcoSsl3Session::feed(std::span<const std::uint8_t> wire) {
    Output out;
    if (failed_) {
        out.error = out.closed = true;
        return out;
    }
    recv_buf_.insert(recv_buf_.end(), wire.begin(), wire.end());
    if (recv_buf_.size() > 131072) {
        failed_ = out.error = out.closed = true;
        out.log = "ssl3: receive buffer exceeded";
        return out;
    }
    std::size_t off = 0;
    while (recv_buf_.size() > off) {
        // RFC 6101 Appendix E: Sony's rt_ssl 3.02 opens with a 2-byte-header SSLv2-compatible ClientHello
        // (`0x80 | len_hi, len_lo`, followed by `[0x01][version_be16][cs_len][sid_len][ch_len][cs][sid][challenge]`).
        if (!got_client_hello_ && hs_buf_.empty() && !client_cipher_active_ && (recv_buf_[off] & 0x80) != 0) {
            if (recv_buf_.size() - off < 2) break;
            const std::size_t v2_len =
                (static_cast<std::size_t>(recv_buf_[off] & 0x7f) << 8) | recv_buf_[off + 1];
            if (v2_len < 9 || v2_len > 4096) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: invalid SSLv2 ClientHello length";
                break;
            }
            if (recv_buf_.size() - off < 2 + v2_len) break;
            std::span<const std::uint8_t> msg(recv_buf_.data() + off + 2, v2_len);
            off += 2 + v2_len;
            const std::uint16_t ver = get_u16_be(msg, 1);
            const std::uint16_t cs_len = get_u16_be(msg, 3);
            const std::uint16_t sid_len = get_u16_be(msg, 5);
            const std::uint16_t ch_len = get_u16_be(msg, 7);
            if (cert_der_.empty() || !rsa_key_.has_private() || msg[0] != kHsClientHello || ver < 0x0300 ||
                cs_len < 3 || (cs_len % 3) != 0 || ch_len < 16 || ch_len > 32 ||
                9u + static_cast<std::size_t>(cs_len) + sid_len + ch_len > msg.size()) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: malformed SSLv2 ClientHello";
                break;
            }
            std::uint16_t chosen = 0;
            for (std::size_t i = 0; i < cs_len; i += 3) {
                const std::uint32_t spec = (static_cast<std::uint32_t>(msg[9 + i]) << 16) |
                                           (static_cast<std::uint32_t>(msg[9 + i + 1]) << 8) |
                                           msg[9 + i + 2];
                if (spec == 0x000004u) {
                    chosen = 0x0004;
                    break;
                }
                if (spec == 0x000003u && chosen == 0) chosen = 0x0003;
            }
            if (chosen == 0) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: SSLv2 ClientHello did not offer RC4-MD5 (0x000004/0x000003)";
                break;
            }
            cipher_suite_ = chosen;
            got_client_hello_ = true;
            transcript_.insert(transcript_.end(), msg.begin(), msg.end());
            client_random_.fill(0);
            const auto ch_span = msg.subspan(9u + cs_len + sid_len, ch_len);
            std::copy(ch_span.begin(), ch_span.end(), client_random_.end() - static_cast<std::ptrdiff_t>(ch_len));
            emit_server_hello_flight(out);
            continue;
        }
        if (recv_buf_.size() - off < 5) break;
        const std::uint8_t ctype = recv_buf_[off];
        const std::uint8_t maj = recv_buf_[off + 1];
        const std::uint16_t rlen = get_u16_be(recv_buf_, off + 3);
        if (maj != 3 || rlen > 18432) {
            failed_ = out.error = out.closed = true;
            out.log = "ssl3: invalid record header";
            break;
        }
        if (recv_buf_.size() - off - 5 < rlen) break;
        std::vector<std::uint8_t> frag(recv_buf_.begin() + static_cast<std::ptrdiff_t>(off + 5),
                                       recv_buf_.begin() + static_cast<std::ptrdiff_t>(off + 5 + rlen));
        off += 5 + rlen;

        if (client_cipher_active_) {
            recv_rc4_.process(frag);
            if (frag.size() < 16) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: encrypted record shorter than MAC";
                break;
            }
            const std::size_t content_len = frag.size() - 16;
            const auto expected_mac = compute_record_mac(
                client_mac_secret_, recv_seq_++, ctype, std::span<const std::uint8_t>(frag.data(), content_len));
            if (!equal_digest(std::span<const std::uint8_t>(frag.data() + content_len, 16), expected_mac)) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: record MAC mismatch";
                break;
            }
            frag.resize(content_len);
        }

        if (ctype == kSslChangeCipherSpec) {
            if (!got_client_kex_ || client_cipher_active_ || !hs_buf_.empty() || frag.size() != 1 || frag[0] != 1) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: invalid ChangeCipherSpec";
                break;
            }
            client_cipher_active_ = true;
            recv_seq_ = 0;
        } else if (ctype == kSslHandshake) {
            hs_buf_.insert(hs_buf_.end(), frag.begin(), frag.end());
            while (hs_buf_.size() >= 4) {
                const std::uint8_t htype = hs_buf_[0];
                const std::uint32_t hlen = get_u24_be(hs_buf_, 1);
                if (hlen > 32768) {
                    failed_ = out.error = out.closed = true;
                    break;
                }
                if (hs_buf_.size() < 4 + hlen) break;
                std::vector<std::uint8_t> raw_msg(hs_buf_.begin(),
                                                  hs_buf_.begin() + static_cast<std::ptrdiff_t>(4 + hlen));
                hs_buf_.erase(hs_buf_.begin(), hs_buf_.begin() + static_cast<std::ptrdiff_t>(4 + hlen));
                if (!handle_handshake_message(
                        htype, std::span<const std::uint8_t>(raw_msg.data() + 4, hlen), raw_msg, out)) {
                    failed_ = out.error = out.closed = true;
                    break;
                }
            }
            if (failed_) break;
        } else if (ctype == kSslAppData) {
            if (!handshake_done_ || !client_cipher_active_) {
                failed_ = out.error = out.closed = true;
                out.log = "ssl3: application data before Finished";
                break;
            }
            out.app_plain.insert(out.app_plain.end(), frag.begin(), frag.end());
        } else if (ctype == kSslAlert) {
            out.closed = true;
            if (frag.size() != 2 || frag[1] != 0) {
                failed_ = out.error = true;
                if (frag.size() >= 2) {
                    out.log = "ssl3: client alert level=" + std::to_string(frag[0]) +
                              " desc=" + std::to_string(frag[1]);
                } else {
                    out.log = "ssl3: truncated client alert (" + std::to_string(frag.size()) + " bytes)";
                }
            }
            break;
        } else {
            failed_ = out.error = out.closed = true;
            out.log = "ssl3: unknown content type";
            break;
        }
    }
    recv_buf_.erase(recv_buf_.begin(), recv_buf_.begin() + static_cast<std::ptrdiff_t>(off));
    return out;
}

std::vector<std::uint8_t> SfcoSsl3Session::send_app_and_close(std::span<const std::uint8_t> plain) {
    std::vector<std::uint8_t> out;
    if (!handshake_done_ || !server_cipher_active_) return out;
    std::size_t off = 0;
    while (off < plain.size()) {
        const std::size_t chunk = std::min<std::size_t>(14336, plain.size() - off);
        append_encrypted_record(out, kSslAppData, plain.subspan(off, chunk));
        off += chunk;
    }
    const std::uint8_t close_notify[2] = {1, 0};
    append_encrypted_record(out, kSslAlert, close_notify);
    return out;
}

// ---- SfcoHttpReader & SfcoHttpReply -----------------------------------------------------------------------------

bool SfcoHttpReader::parse_header(std::string_view header_text) {
    const std::size_t line_end = header_text.find("\r\n");
    if (line_end == std::string_view::npos) return false;
    const std::string_view req_line = header_text.substr(0, line_end);
    const std::size_t first_sp = req_line.find(' ');
    const std::size_t last_sp = req_line.rfind(' ');
    if (first_sp == std::string_view::npos || last_sp == std::string_view::npos || last_sp <= first_sp + 1) {
        return false;
    }
    const std::string_view ver = req_line.substr(last_sp + 1);
    if (ver != "HTTP/1.0" && ver != "HTTP/1.1") {
        error_status_ = 505;
        return false;
    }
    req_.method = std::string(req_line.substr(0, first_sp));
    if (req_.method != "GET" && req_.method != "POST") {
        error_status_ = 405;
        return false;
    }
    const std::string_view target = req_line.substr(first_sp + 1, last_sp - first_sp - 1);
    if (target.empty() || target[0] != '/') return false;
    const std::size_t qpos = target.find('?');
    req_.path = std::string(target.substr(0, qpos));
    req_.query = (qpos == std::string_view::npos) ? std::string{} : std::string(target.substr(qpos + 1));

    std::size_t pos = line_end + 2;
    bool seen_cl = false;
    while (pos < header_text.size()) {
        const std::size_t next = header_text.find("\r\n", pos);
        const std::string_view line =
            header_text.substr(pos, next == std::string_view::npos ? std::string_view::npos : next - pos);
        if (!line.empty()) {
            const std::size_t colon = line.find(':');
            if (colon == std::string_view::npos) return false;
            std::string name(line.substr(0, colon));
            for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            std::string_view val = line.substr(colon + 1);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.remove_suffix(1);
            if (name == "content-length") {
                if (seen_cl) return false;
                seen_cl = true;
                std::size_t cl = 0;
                auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), cl);
                if (ec != std::errc{} || ptr != val.data() + val.size()) return false;
                if (cl > kMaxBodyBytes) {
                    error_status_ = 413;
                    return false;
                }
                content_length_ = cl;
            } else if (name == "cookie") {
                req_.cookie = std::string(val);
            } else if (name == "host") {
                std::string_view h = val;
                if (const std::size_t cpos = h.find(':'); cpos != std::string_view::npos) {
                    const std::string_view pstr = h.substr(cpos + 1);
                    std::uint32_t hp = 0;
                    auto [pptr, pec] = std::from_chars(pstr.data(), pstr.data() + pstr.size(), hp);
                    if (pec == std::errc{} && pptr == pstr.data() + pstr.size() && hp >= 1 && hp <= 65535) {
                        req_.host_port = static_cast<std::uint16_t>(hp);
                    }
                    h = h.substr(0, cpos);
                }
                if (!h.empty() && h.size() <= 128 && h != "0.0.0.0" &&
                    std::all_of(h.begin(), h.end(), [](char ch) {
                        const auto uc = static_cast<unsigned char>(ch);
                        return std::isalnum(uc) || ch == '.' || ch == '-';
                    })) {
                    req_.host = std::string(h);
                }
            } else if (name == "x-svotitleid") {
                std::int32_t tid = 0;
                auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), tid);
                if (ec == std::errc{} && ptr == val.data() + val.size()) req_.svo_title_id = tid;
            } else if (name == "transfer-encoding") {
                error_status_ = 501;
                return false;
            }
        }
        if (next == std::string_view::npos) break;
        pos = next + 2;
    }
    return true;
}

SfcoHttpReader::State SfcoHttpReader::feed(std::span<const std::uint8_t> bytes) {
    if (state_ != State::Incomplete) return state_;
    buf_.insert(buf_.end(), bytes.begin(), bytes.end());
    if (!header_parsed_) {
        const std::string_view view(reinterpret_cast<const char*>(buf_.data()), buf_.size());
        const std::size_t sep = view.find("\r\n\r\n");
        if (sep == std::string_view::npos) {
            if (buf_.size() > kMaxHeaderBytes) {
                error_status_ = 431;
                return state_ = State::Error;
            }
            return State::Incomplete;
        }
        if (sep > kMaxHeaderBytes || !parse_header(view.substr(0, sep))) {
            return state_ = State::Error;
        }
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(sep + 4));
        header_parsed_ = true;
    }
    if (buf_.size() > content_length_ && buf_.size() > kMaxBodyBytes) {
        error_status_ = 413;
        return state_ = State::Error;
    }
    if (buf_.size() < content_length_) return State::Incomplete;
    req_.body.assign(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(content_length_));
    return state_ = State::Complete;
}

std::vector<std::uint8_t> SfcoHttpReply::serialize() const {
    const char* reason = "OK";
    if (status == 400) reason = "Bad Request";
    else if (status == 404) reason = "Not Found";
    else if (status == 405) reason = "Method Not Allowed";
    else if (status == 413) reason = "Payload Too Large";
    else if (status == 431) reason = "Request Header Fields Too Large";
    else if (status == 501) reason = "Not Implemented";
    else if (status == 505) reason = "HTTP Version Not Supported";

    std::ostringstream head;
    head << "HTTP/1.1 " << status << ' ' << reason << "\r\n"
         << "Content-Type: " << content_type << "\r\n"
         << "Content-Length: " << body.size() << "\r\n"
         << "Cache-Control: no-cache\r\n"
         << "Connection: close\r\n";
    if (!set_cookie.empty()) head << "Set-Cookie: " << set_cookie << "\r\n";
    head << "\r\n";
    const std::string hstr = head.str();
    std::vector<std::uint8_t> out;
    out.reserve(hstr.size() + body.size());
    out.insert(out.end(), hstr.begin(), hstr.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

SfcoHttpReply SfcoHttpReply::text(int status, std::string content_type, std::string_view body_text,
                                  std::string set_cookie) {
    SfcoHttpReply r;
    r.status = status;
    r.content_type = std::move(content_type);
    r.set_cookie = std::move(set_cookie);
    r.body.assign(body_text.begin(), body_text.end());
    return r;
}

// ---- SfcoMissionStore -------------------------------------------------------------------------------------------

int SfcoMissionStore::Mission::star_vote_count() const {
    int n = 0;
    for (const auto& [acct, r] : votes) {
        (void)acct;
        if (r >= 1 && r <= 5) ++n;
    }
    return n;
}

double SfcoMissionStore::Mission::average_rating() const {
    int n = 0, sum = 0;
    for (const auto& [acct, r] : votes) {
        (void)acct;
        if (r >= 1 && r <= 5) {
            ++n;
            sum += r;
        }
    }
    return n > 0 ? static_cast<double>(sum) / static_cast<double>(n) : 0.0;
}

int SfcoMissionStore::Mission::inappropriate_report_count() const {
    int n = 0;
    for (const auto& [acct, r] : votes) {
        (void)acct;
        if (r == -2) ++n;
    }
    return n;
}

std::string SfcoMissionStore::encode_base64(std::span<const std::uint8_t> bytes) {
    static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const std::uint32_t b0 = bytes[i];
        const std::uint32_t b1 = (i + 1 < bytes.size()) ? bytes[i + 1] : 0;
        const std::uint32_t b2 = (i + 2 < bytes.size()) ? bytes[i + 2] : 0;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTab[(triple >> 18) & 0x3f]);
        out.push_back(kTab[(triple >> 12) & 0x3f]);
        out.push_back((i + 1 < bytes.size()) ? kTab[(triple >> 6) & 0x3f] : '=');
        out.push_back((i + 2 < bytes.size()) ? kTab[triple & 0x3f] : '=');
    }
    return out;
}

std::optional<std::vector<std::uint8_t>> SfcoMissionStore::decode_base64(std::string_view text) {
    return omega::online::decode_base64(text);
}

SfcoMissionStore::~SfcoMissionStore() noexcept {
    try {
        flush();
    } catch (...) {
    }
}

SfcoMissionStore::SfcoMissionStore(SfcoMissionStore&& other) noexcept
    : file_(std::move(other.file_)),
      next_id_(other.next_id_),
      missions_(std::move(other.missions_)),
      lists_(std::move(other.lists_)),
      dirty_(other.dirty_) {
    other.dirty_ = false;
}

SfcoMissionStore& SfcoMissionStore::operator=(SfcoMissionStore&& other) noexcept {
    if (this != &other) {
        try {
            flush();
        } catch (...) {
        }
        file_ = std::move(other.file_);
        next_id_ = other.next_id_;
        missions_ = std::move(other.missions_);
        lists_ = std::move(other.lists_);
        dirty_ = other.dirty_;
        other.dirty_ = false;
    }
    return *this;
}

void SfcoMissionStore::flush() const {
    if (dirty_) save();
}

void SfcoMissionStore::load() {
    dirty_ = false;
    if (file_.empty() || !std::filesystem::exists(file_)) return;
    std::ifstream in(file_, std::ios::binary);
    if (!in) return;
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.size() < 16 || std::memcmp(data.data(), "SFCM", 4) != 0) return;
    ExtReader r(std::span<const std::uint8_t>(data).subspan(4));
    const std::uint32_t ver = r.u32();
    if (ver != 1 && ver != 2) return;
    next_id_ = static_cast<std::int32_t>(r.u32());
    const std::uint32_t mcount = r.u32();
    missions_.clear();
    for (std::uint32_t i = 0; i < mcount && r.ok(); ++i) {
        Mission m;
        m.id = static_cast<std::int32_t>(r.u32());
        m.owner_account = r.u32();
        m.hash = r.str();
        m.name = r.str();
        m.author = r.str();
        m.theme = static_cast<std::int32_t>(r.u32());
        m.combat_type = static_cast<std::int32_t>(r.u32());
        m.terrain = static_cast<std::int32_t>(r.u32());
        m.time_of_day = static_cast<std::int32_t>(r.u32());
        m.weather = static_cast<std::int32_t>(r.u32());
        m.is_inappropriate = static_cast<std::int32_t>(r.u32());
        if (ver >= 2) m.hidden = (r.u8() != 0);
        m.downloads = static_cast<std::int32_t>(r.u32());
        m.plays = static_cast<std::int32_t>(r.u32());
        m.total_play_minutes = static_cast<std::int32_t>(r.u32());
        m.team_a_wins = static_cast<std::int32_t>(r.u32());
        m.team_b_wins = static_cast<std::int32_t>(r.u32());
        const std::uint32_t vcount = r.u32();
        for (std::uint32_t k = 0; k < vcount && r.ok(); ++k) {
            const std::uint32_t acct = r.u32();
            const auto rating = static_cast<std::int32_t>(r.u32());
            m.votes[acct] = rating;
        }
        const std::uint32_t raw_len = r.u32();
        if (raw_len > kMaxMissionBytes) return;
        m.raw_data.resize(raw_len);
        for (std::uint32_t b = 0; b < raw_len && r.ok(); ++b) m.raw_data[b] = r.u8();
        if (r.ok() && m.id > 0) {
            next_id_ = std::max(next_id_, m.id + 1);
            missions_[m.id] = std::move(m);
        }
    }
    const std::uint32_t lcount = r.u32();
    lists_.clear();
    for (std::uint32_t i = 0; i < lcount && r.ok(); ++i) {
        const std::uint32_t acct = r.u32();
        const auto ltype = static_cast<std::int32_t>(r.u32());
        const std::uint32_t icount = r.u32();
        std::vector<std::int32_t> items;
        for (std::uint32_t k = 0; k < icount && r.ok(); ++k) {
            items.push_back(static_cast<std::int32_t>(r.u32()));
        }
        if (r.ok()) lists_[{acct, ltype}] = std::move(items);
    }
    // Ensure all visible official (owner_account == 10) missions appear in Official (10, 0),
    // Featured (10, 3), and Newest (12, 2), recovering any missions missing from or truncated by
    // an earlier list cap (Logan's Shadow Host Game / Missions / IsEntitledToMission query (10, 0)).
    auto& official = lists_[{10, 0}];
    auto& featured = lists_[{10, 3}];
    auto& newest = lists_[{12, 2}];
    for (const auto& [mid, m] : missions_) {
        if (m.owner_account != 10 || m.hidden || m.raw_data.empty()) continue;
        if (official.size() < 100 && std::find(official.begin(), official.end(), mid) == official.end()) {
            official.push_back(mid);
        }
        if (featured.size() < 100 && std::find(featured.begin(), featured.end(), mid) == featured.end()) {
            featured.push_back(mid);
        }
        if (newest.size() < 100 && std::find(newest.begin(), newest.end(), mid) == newest.end()) {
            newest.push_back(mid);
        }
    }
}

void SfcoMissionStore::save() const {
    dirty_ = false;
    if (file_.empty()) return;
    ExtWriter w;
    w.u32(2);
    w.u32(static_cast<std::uint32_t>(next_id_));
    w.u32(static_cast<std::uint32_t>(missions_.size()));
    for (const auto& [id, m] : missions_) {
        (void)id;
        w.u32(static_cast<std::uint32_t>(m.id));
        w.u32(m.owner_account);
        w.str(m.hash);
        w.str(m.name);
        w.str(m.author);
        w.u32(static_cast<std::uint32_t>(m.theme));
        w.u32(static_cast<std::uint32_t>(m.combat_type));
        w.u32(static_cast<std::uint32_t>(m.terrain));
        w.u32(static_cast<std::uint32_t>(m.time_of_day));
        w.u32(static_cast<std::uint32_t>(m.weather));
        w.u32(static_cast<std::uint32_t>(m.is_inappropriate));
        w.u8(m.hidden ? 1 : 0);
        w.u32(static_cast<std::uint32_t>(m.downloads));
        w.u32(static_cast<std::uint32_t>(m.plays));
        w.u32(static_cast<std::uint32_t>(m.total_play_minutes));
        w.u32(static_cast<std::uint32_t>(m.team_a_wins));
        w.u32(static_cast<std::uint32_t>(m.team_b_wins));
        w.u32(static_cast<std::uint32_t>(m.votes.size()));
        for (const auto& [acct, rating] : m.votes) {
            w.u32(acct);
            w.u32(static_cast<std::uint32_t>(rating));
        }
        w.u32(static_cast<std::uint32_t>(m.raw_data.size()));
        for (std::uint8_t b : m.raw_data) w.u8(b);
    }
    w.u32(static_cast<std::uint32_t>(lists_.size()));
    for (const auto& [key, items] : lists_) {
        w.u32(key.first);
        w.u32(static_cast<std::uint32_t>(key.second));
        w.u32(static_cast<std::uint32_t>(items.size()));
        for (std::int32_t mid : items) w.u32(static_cast<std::uint32_t>(mid));
    }
    std::string blob = "SFCM";
    blob.append(reinterpret_cast<const char*>(w.bytes().data()), w.bytes().size());
    write_file_atomic(file_, blob);
}

const SfcoMissionStore::Mission* SfcoMissionStore::find_by_id(std::int32_t id) const {
    const auto it = missions_.find(id);
    return it == missions_.end() ? nullptr : &it->second;
}

const SfcoMissionStore::Mission* SfcoMissionStore::find_visible_by_id(std::int32_t id) const {
    const Mission* m = find_by_id(id);
    return (m && !m->hidden) ? m : nullptr;
}

const SfcoMissionStore::Mission* SfcoMissionStore::find_by_hash(std::string_view hash) const {
    if (hash.empty()) return nullptr;
    for (const auto& [id, m] : missions_) {
        (void)id;
        if (m.hash == hash) return &m;
    }
    return nullptr;
}

std::int32_t SfcoMissionStore::reserve_or_update_submit(std::uint32_t account_id, std::string name,
                                                        std::int32_t theme, std::int32_t combat_type,
                                                        std::string author, std::int32_t terrain, std::string hash) {
    if (const auto* existing = find_by_hash(hash)) return existing->id;
    Mission m;
    m.id = next_id_++;
    m.owner_account = account_id;
    m.name = std::move(name);
    m.theme = theme;
    m.combat_type = combat_type;
    m.author = std::move(author);
    m.terrain = terrain;
    m.hash = std::move(hash);
    missions_[m.id] = std::move(m);
    save();
    return next_id_ - 1;
}

bool SfcoMissionStore::store_upload_bytes(std::int32_t id, std::span<const std::uint8_t> bytes) {
    const auto it = missions_.find(id);
    if (it == missions_.end() || bytes.size() < 12 || bytes.size() > kMaxMissionBytes) return false;
    it->second.raw_data.assign(bytes.begin(), bytes.end());
    if (it->second.owner_account == 10) {
        list_add(10, 0, id);
        list_add(10, 3, id);
    } else {
        save();
    }
    return true;
}

bool SfcoMissionStore::init_metadata(std::int32_t id, std::uint32_t account_id, std::string name, std::int32_t theme,
                                     std::int32_t combat_type, std::string author, std::int32_t terrain,
                                     std::string hash, std::int32_t time_of_day, std::int32_t weather) {
    const auto it = missions_.find(id);
    if (it == missions_.end()) return false;
    Mission& m = it->second;
    if (account_id != 0 && m.owner_account == 0) m.owner_account = account_id;
    if (!name.empty()) m.name = std::move(name);
    m.theme = theme;
    m.combat_type = combat_type;
    if (!author.empty()) m.author = std::move(author);
    m.terrain = terrain;
    if (!hash.empty()) m.hash = std::move(hash);
    m.time_of_day = time_of_day;
    m.weather = weather;
    save();
    return true;
}

const SfcoMissionStore::Mission* SfcoMissionStore::increment_download(std::int32_t id) {
    const auto it = missions_.find(id);
    if (it == missions_.end() || it->second.hidden || it->second.raw_data.empty()) return nullptr;
    ++it->second.downloads;
    dirty_ = true;
    return &it->second;
}

void SfcoMissionStore::list_add(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id) {
    if (!missions_.contains(mission_id)) return;
    auto& vec = lists_[{account_id, list_type}];
    std::erase(vec, mission_id);
    vec.insert(vec.begin(), mission_id);
    const std::size_t cap = (list_type == 0 && account_id != 10) ? 50 : 100;
    if (vec.size() > cap) vec.resize(cap);
    save();
}

void SfcoMissionStore::list_remove(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id) {
    const auto it = lists_.find({account_id, list_type});
    if (it == lists_.end()) return;
    std::erase(it->second, mission_id);
    if (it->second.empty()) lists_.erase(it);
    save();
}

std::vector<const SfcoMissionStore::Mission*> SfcoMissionStore::get_list(std::uint32_t account_id,
                                                                         std::int32_t list_type) const {
    std::vector<const Mission*> out;
    const auto it = lists_.find({account_id, list_type});
    if (it == lists_.end()) return out;
    for (std::int32_t mid : it->second) {
        if (const Mission* m = find_visible_by_id(mid)) out.push_back(m);
    }
    return out;
}

std::vector<const SfcoMissionStore::Mission*> SfcoMissionStore::all_official() const {
    std::vector<const Mission*> out;
    for (const auto& [id, m] : missions_) {
        (void)id;
        if (m.owner_account == 10 && !m.hidden && !m.raw_data.empty()) out.push_back(&m);
    }
    return out;
}

std::vector<const SfcoMissionStore::Mission*> SfcoMissionStore::get_popular(std::size_t max_count) const {
    std::vector<const Mission*> all;
    all.reserve(missions_.size());
    for (const auto& [id, m] : missions_) {
        (void)id;
        if (!m.hidden && !m.raw_data.empty()) all.push_back(&m);
    }
    std::sort(all.begin(), all.end(), [](const Mission* a, const Mission* b) {
        if (a->downloads != b->downloads) return a->downloads > b->downloads;
        if (a->plays != b->plays) return a->plays > b->plays;
        return a->id > b->id;
    });
    if (all.size() > max_count) all.resize(max_count);
    return all;
}

std::int32_t SfcoMissionStore::get_vote(std::uint32_t account_id, std::int32_t mission_id) const {
    const Mission* m = find_by_id(mission_id);
    if (!m) return -9999;
    const auto it = m->votes.find(account_id);
    return it == m->votes.end() ? -9999 : it->second;
}

void SfcoMissionStore::cast_vote(std::uint32_t account_id, std::int32_t mission_id, std::int32_t rating) {
    const auto it = missions_.find(mission_id);
    if (it == missions_.end() || account_id == 0) return;
    if (rating == -1 || rating == -3) it->second.votes.erase(account_id);
    else if (rating == -2 || (rating >= 1 && rating <= 5)) it->second.votes[account_id] = rating;
    save();
}

void SfcoMissionStore::record_match_stats(std::int32_t mission_id, std::int32_t play_minutes,
                                          std::int32_t winning_team) {
    const auto it = missions_.find(mission_id);
    if (it == missions_.end()) return;
    ++it->second.plays;
    it->second.total_play_minutes += std::max<std::int32_t>(0, play_minutes);
    if (winning_team == 1) ++it->second.team_a_wins;
    else if (winning_team == 2) ++it->second.team_b_wins;
    save();
}

std::vector<const SfcoMissionStore::Mission*> SfcoMissionStore::all_missions() const {
    std::vector<const Mission*> out;
    out.reserve(missions_.size());
    for (const auto& [id, m] : missions_) {
        (void)id;
        out.push_back(&m);
    }
    return out;
}

bool SfcoMissionStore::in_list(std::uint32_t account_id, std::int32_t list_type, std::int32_t mission_id) const {
    const auto it = lists_.find({account_id, list_type});
    if (it == lists_.end()) return false;
    return std::find(it->second.begin(), it->second.end(), mission_id) != it->second.end();
}

bool SfcoMissionStore::set_hidden(std::int32_t id, bool hidden) {
    const auto it = missions_.find(id);
    if (it == missions_.end()) return false;
    it->second.hidden = hidden;
    save();
    return true;
}

bool SfcoMissionStore::set_inappropriate(std::int32_t id, bool inappropriate) {
    const auto it = missions_.find(id);
    if (it == missions_.end()) return false;
    it->second.is_inappropriate = inappropriate ? 1 : 0;
    save();
    return true;
}

bool SfcoMissionStore::set_featured(std::int32_t id, bool featured) {
    if (!missions_.contains(id)) return false;
    if (featured) list_add(10, 3, id);
    else list_remove(10, 3, id);
    return true;
}

bool SfcoMissionStore::erase_mission(std::int32_t id) {
    if (missions_.erase(id) == 0) return false;
    for (auto it = lists_.begin(); it != lists_.end();) {
        std::erase(it->second, id);
        if (it->second.empty()) it = lists_.erase(it);
        else ++it;
    }
    save();
    return true;
}

namespace {

void write_mission_export_object(JsonWriter& w, const SfcoMissionStore& store, const SfcoMissionStore::Mission& m) {
    w.begin_object()
        .key("id").num(m.id)
        .key("name").str(m.name)
        .key("author").str((m.owner_account == 10 && m.author.empty()) ? "SCE" : m.author)
        .key("owner_account").num(m.owner_account)
        .key("hash").str(m.hash)
        .key("theme").num(m.theme)
        .key("combat_type").num(m.combat_type)
        .key("terrain").num(m.terrain)
        .key("time_of_day").num(m.time_of_day)
        .key("weather").num(m.weather)
        .key("is_inappropriate").num(m.is_inappropriate)
        .key("hidden").boolean(m.hidden)
        .key("featured").boolean(store.is_featured(m.id))
        .key("newest").boolean(store.is_newest(m.id))
        .key("downloads").num(m.downloads)
        .key("plays").num(m.plays)
        .key("total_play_minutes").num(m.total_play_minutes)
        .key("team_a_wins").num(m.team_a_wins)
        .key("team_b_wins").num(m.team_b_wins)
        .key("star_votes").num(m.star_vote_count())
        .key("average_rating").real(m.average_rating())
        .key("inappropriate_reports").num(m.inappropriate_report_count())
        .key("raw_size").num(m.raw_data.size())
        .key("raw_base64").str(SfcoMissionStore::encode_base64(m.raw_data))
        .end_object();
}

}  // namespace

std::optional<std::string> SfcoMissionStore::export_json(std::optional<std::int32_t> id) const {
    JsonWriter w;
    if (id) {
        const Mission* m = find_by_id(*id);
        if (!m) return std::nullopt;
        w.begin_object().key("format").str("openmedius.sfco.mission.v1").key("mission");
        write_mission_export_object(w, *this, *m);
        w.end_object();
        return w.text();
    }
    w.begin_object().key("format").str("openmedius.sfco.missions.v1").key("missions").begin_array();
    for (const auto& [mid, m] : missions_) {
        (void)mid;
        write_mission_export_object(w, *this, m);
    }
    w.end_array().end_object();
    return w.text();
}

std::int32_t SfcoMissionStore::import_mission(ImportSpec spec, std::string* error) {
    if (spec.raw_data.size() < 12 || spec.raw_data.size() > kMaxMissionBytes) {
        if (error) *error = "mission binary must be between 12 and 98304 bytes";
        return -1;
    }
    if (spec.name.empty()) spec.name = "Mission";
    if (spec.name.size() > 31) spec.name.resize(31);
    if (spec.owner_account == 10 && spec.author.empty()) spec.author = "SCE";
    if (spec.author.size() > 15) spec.author.resize(15);
    if (spec.hash.empty()) {
        spec.hash = to_hex(rtcrypto::md5(spec.raw_data));
    } else if (spec.hash.size() > 32) {
        spec.hash.resize(32);
    }

    std::int32_t id = 0;
    if (const Mission* existing = find_by_hash(spec.hash)) {
        id = existing->id;
    } else {
        id = next_id_++;
    }
    Mission& m = missions_[id];
    m.id = id;
    m.owner_account = spec.owner_account;
    m.name = std::move(spec.name);
    m.author = std::move(spec.author);
    m.hash = std::move(spec.hash);
    m.theme = spec.theme;
    m.combat_type = std::clamp<std::int32_t>(spec.combat_type, 0, 15);
    m.terrain = spec.terrain;
    m.time_of_day = spec.time_of_day;
    m.weather = spec.weather;
    m.is_inappropriate = spec.is_inappropriate ? 1 : 0;
    m.hidden = spec.hidden;
    m.raw_data = std::move(spec.raw_data);

    if (m.owner_account != 0) list_add(m.owner_account, 2, id);
    if (m.owner_account == 10) list_add(10, 0, id);
    if (spec.newest) list_add(12, 2, id);
    if (spec.featured || m.owner_account == 10) list_add(10, 3, id);
    save();
    return id;
}

std::vector<std::int32_t> SfcoMissionStore::import_json(std::string_view json_text,
                                                        std::optional<std::uint32_t> override_owner,
                                                        std::optional<bool> override_featured,
                                                        std::string* error) {
    std::vector<std::int32_t> imported;
    web_uya::JsonReader::Value root;
    try {
        root = web_uya::JsonReader(json_text).parse();
    } catch (const std::exception&) {
        if (error) *error = "invalid JSON mission bundle";
        return imported;
    }
    auto parse_i32 = [](const std::map<std::string, web_uya::JsonReader::Value>& obj, const char* k,
                        std::int32_t def = 0) -> std::int32_t {
        const auto it = obj.find(k);
        if (it == obj.end()) return def;
        const std::string_view src = it->second.text.empty() ? it->second.raw : std::string_view(it->second.text);
        if (src.empty()) return def;
        std::int32_t v = def;
        auto [ptr, ec] = std::from_chars(src.data(), src.data() + src.size(), v);
        return (ec == std::errc{} && ptr == src.data() + src.size()) ? v : def;
    };
    auto parse_bool = [](const std::map<std::string, web_uya::JsonReader::Value>& obj, const char* k,
                         bool def = false) -> bool {
        const auto it = obj.find(k);
        if (it == obj.end()) return def;
        const std::string_view src = it->second.text.empty() ? it->second.raw : std::string_view(it->second.text);
        if (src == "true" || src == "1") return true;
        if (src == "false" || src == "0") return false;
        return def;
    };
    auto parse_one = [&](const std::map<std::string, web_uya::JsonReader::Value>& obj) -> bool {
        const auto raw_it = obj.find("raw_base64");
        if (raw_it == obj.end() || raw_it->second.text.empty()) {
            if (error) *error = "mission JSON is missing raw_base64";
            return false;
        }
        const auto decoded = decode_base64(raw_it->second.text);
        if (!decoded) {
            if (error) *error = "mission raw_base64 is not valid base64";
            return false;
        }
        ImportSpec spec;
        spec.raw_data = std::move(*decoded);
        spec.owner_account = override_owner.value_or(
            static_cast<std::uint32_t>(std::max<std::int32_t>(0, parse_i32(obj, "owner_account", 10))));
        if (const auto it = obj.find("name"); it != obj.end()) spec.name = it->second.text;
        if (const auto it = obj.find("author"); it != obj.end()) spec.author = it->second.text;
        if (const auto it = obj.find("hash"); it != obj.end()) spec.hash = it->second.text;
        spec.theme = parse_i32(obj, "theme", 0);
        spec.combat_type = parse_i32(obj, "combat_type", 0);
        spec.terrain = parse_i32(obj, "terrain", 0);
        spec.time_of_day = parse_i32(obj, "time_of_day", 0);
        spec.weather = parse_i32(obj, "weather", 0);
        spec.is_inappropriate = parse_i32(obj, "is_inappropriate", 0);
        spec.hidden = parse_bool(obj, "hidden", false);
        spec.featured = override_featured.value_or(parse_bool(obj, "featured", spec.owner_account == 10));
        spec.newest = parse_bool(obj, "newest", true);
        const std::int32_t mid = import_mission(std::move(spec), error);
        if (mid <= 0) return false;
        imported.push_back(mid);
        return true;
    };

    if (const auto arr_it = root.object.find("missions"); arr_it != root.object.end()) {
        if (arr_it->second.array.empty()) {
            if (error) *error = "missions array is empty";
            return {};
        }
        for (const auto& item : arr_it->second.array) {
            if (!parse_one(item.object)) return {};
        }
        return imported;
    }
    if (const auto one_it = root.object.find("mission"); one_it != root.object.end()) {
        if (!parse_one(one_it->second.object)) return {};
        return imported;
    }
    if (!root.object.empty()) {
        if (!parse_one(root.object)) return {};
        return imported;
    }
    if (error) *error = "unrecognized mission JSON structure";
    return {};
}

// ---- SfcoSvoServer ----------------------------------------------------------------------------------------------

SfcoSvoServer::SfcoSvoServer(std::string public_ip, std::uint32_t bind_ip, std::uint16_t http_port,
                             std::uint16_t https_port, std::optional<rtcrypto::SfcoCertKey> tls_identity,
                             std::filesystem::path missions_file, LogFn log)
    : public_ip_(std::move(public_ip)),
      bind_ip_(bind_ip),
      http_port_(http_port),
      https_port_(https_port),
      tls_identity_(std::move(tls_identity)),
      local_missions_(std::move(missions_file)),
      log_(std::move(log)) {
    local_missions_.load();
}

bool SfcoSvoServer::start(std::string* error) {
    http_tcp_.expect_proxy_line(expect_proxy_line_);
    sfdm_http_tcp_.expect_proxy_line(expect_proxy_line_);
    if (!http_tcp_.listen(bind_ip_, http_port_, error)) return false;
    http_port_ = http_tcp_.port();

    if (sfdm_http_port_ > 0 && sfdm_http_port_ != http_port_) {
        std::string sfdm_err;
        if (sfdm_http_tcp_.listen(bind_ip_, sfdm_http_port_, &sfdm_err)) {
            sfdm_http_port_ = sfdm_http_tcp_.port();
            sfdm_http_open_ = true;
        } else {
            log("Dark Mirror SVO HTTP listener on port " + std::to_string(sfdm_http_port_) + " failed (" + sfdm_err +
                "); /SFO2PSP_SVML/ remains available on :" + std::to_string(http_port_));
            sfdm_http_port_ = 0;
        }
    } else if (sfdm_http_port_ == http_port_ && http_port_ > 0) {
        sfdm_http_open_ = true;
    }

    if (https_port_ > 0 && tls_identity_ && !tls_identity_->cert.empty() && tls_identity_->key.has_private()) {
        std::string tls_err;
        if (https_tcp_.listen(bind_ip_, https_port_, &tls_err)) {
            https_port_ = https_tcp_.port();
            https_open_ = true;
        } else if (https_tcp_.listen(bind_ip_, 0, &tls_err)) {
            https_port_ = https_tcp_.port();
            https_open_ = true;
        } else {
            https_port_ = 0;
            log("Combat Ops SVO SSL 3.0 listener failed (" + tls_err + "); falling back to SVO_STATE lobby bypass");
        }
    }

    auto make_plain_events = [this](TcpServer& srv, std::map<std::uint32_t, HttpConn>& conns,
                                    const std::uint16_t* bound_port, const char* label) {
        TcpServer::Events ev;
        ev.connected = [&srv, &conns](std::uint32_t id, std::uint32_t ip) {
            if (conns.size() >= 64) return srv.close(id);
            conns.emplace(id, HttpConn{ip, {}, Clock::now()});
        };
        ev.raw = [this, &srv, &conns, bound_port, label](std::uint32_t id, std::span<const std::uint8_t> bytes) {
            const auto it = conns.find(id);
            if (it == conns.end()) return;
            const auto st = it->second.reader.feed(bytes);
            if (st == SfcoHttpReader::State::Incomplete) return;
            SfcoHttpReply reply;
            if (st == SfcoHttpReader::State::Error) {
                const int err = it->second.reader.error_status();
                log(std::string(label) + ": HTTP request error status=" + std::to_string(err) + " peer=" +
                    ipv4_text(it->second.peer_ip) + " path=" + it->second.reader.request().path);
                reply = SfcoHttpReply::text(err, "text/xml", "<XML/>");
            } else {
                reply = handle_request(it->second.reader.request(), it->second.peer_ip, false,
                                       expect_proxy_line_ ? 0 : (bound_port ? *bound_port : 0));
            }
            srv.send(id, reply.serialize());
            conns.erase(it);
            srv.close(id);
        };
        ev.disconnected = [&conns](std::uint32_t id) { conns.erase(id); };
        return ev;
    };

    http_events_ = make_plain_events(http_tcp_, http_conns_, &http_port_, "Combat Ops SVO");
    sfdm_http_events_ = make_plain_events(sfdm_http_tcp_, sfdm_http_conns_, &sfdm_http_port_, "Dark Mirror SVO");

    https_events_.connected = [this](std::uint32_t id, std::uint32_t ip) {
        if (!https_open_ || !tls_identity_ || https_conns_.size() >= 64) return https_tcp_.close(id);
        https_conns_.emplace(
            id, HttpsConn{ip, SfcoSsl3Session(tls_identity_->cert, tls_identity_->key), {}, Clock::now()});
    };
    https_events_.raw = [this](std::uint32_t id, std::span<const std::uint8_t> bytes) {
        const auto it = https_conns_.find(id);
        if (it == https_conns_.end()) return;
        auto ssl_out = it->second.ssl.feed(bytes);
        if (!ssl_out.log.empty()) log("Combat Ops SVO: " + ssl_out.log);
        if (!ssl_out.to_client.empty()) https_tcp_.send(id, std::move(ssl_out.to_client));
        if (ssl_out.error) {
            https_conns_.erase(it);
            https_tcp_.close(id);
            return;
        }
        if (!ssl_out.app_plain.empty()) {
            const auto st = it->second.reader.feed(ssl_out.app_plain);
            if (st != SfcoHttpReader::State::Incomplete) {
                SfcoHttpReply reply;
                if (st == SfcoHttpReader::State::Error) {
                    const int err = it->second.reader.error_status();
                    log("Combat Ops SVO: HTTPS request error status=" + std::to_string(err) + " peer=" +
                        ipv4_text(it->second.peer_ip) + " path=" + it->second.reader.request().path);
                    reply = SfcoHttpReply::text(err, "text/xml", "<XML/>");
                } else {
                    reply = handle_request(it->second.reader.request(), it->second.peer_ip, true);
                }
                auto enc = it->second.ssl.send_app_and_close(reply.serialize());
                if (!enc.empty()) https_tcp_.send(id, std::move(enc));
                https_conns_.erase(it);
                https_tcp_.close(id);
                return;
            }
        }
        if (ssl_out.closed) {
            https_conns_.erase(it);
            https_tcp_.close(id);
        }
    };
    https_events_.disconnected = [this](std::uint32_t id) { https_conns_.erase(id); };
    return true;
}

void SfcoSvoServer::poll(int timeout_ms) {
    http_tcp_.poll(timeout_ms, http_events_);
    if (sfdm_http_open_ && sfdm_http_port_ != http_port_) sfdm_http_tcp_.poll(0, sfdm_http_events_);
    if (https_open_) https_tcp_.poll(0, https_events_);
    const auto now = Clock::now();
    auto sweep_http = [&](TcpServer& srv, std::map<std::uint32_t, HttpConn>& conns, const char* label) {
        for (auto it = conns.begin(); it != conns.end();) {
            if (now - it->second.started > std::chrono::seconds(15)) {
                const std::uint32_t id = it->first;
                const std::uint32_t peer = it->second.peer_ip;
                const std::string path = it->second.reader.request().path;
                log(std::string(label) + ": HTTP timeout status=408 peer=" + ipv4_text(peer) +
                    " path=" + (path.empty() ? std::string("<incomplete>") : path));
                srv.send(id, SfcoHttpReply::text(408, "text/xml", "<XML/>").serialize());
                it = conns.erase(it);
                srv.close(id);
            } else {
                ++it;
            }
        }
    };
    sweep_http(http_tcp_, http_conns_, "Combat Ops SVO");
    if (sfdm_http_open_ && sfdm_http_port_ != http_port_) {
        sweep_http(sfdm_http_tcp_, sfdm_http_conns_, "Dark Mirror SVO");
    }
    for (auto it = https_conns_.begin(); it != https_conns_.end();) {
        if (now - it->second.started > std::chrono::seconds(15)) {
            const std::uint32_t id = it->first;
            const std::uint32_t peer = it->second.peer_ip;
            const std::string path = it->second.reader.request().path;
            log("Combat Ops SVO: HTTPS timeout status=408 peer=" + ipv4_text(peer) +
                " path=" + (path.empty() ? std::string("<incomplete>") : path));
            it = https_conns_.erase(it);
            https_tcp_.close(id);
        } else {
            ++it;
        }
    }
    if (http_conns_.empty() && sfdm_http_conns_.empty() && https_conns_.empty() &&
        now - last_mission_flush_ >= std::chrono::seconds(5)) {
        missions().flush();
        sfls_missions().flush();
        last_mission_flush_ = now;
    }
}

std::string SfcoSvoServer::effective_host(const SfcoHttpRequest& req) const {
    if (!req.host.empty()) return req.host;
    return public_ip_.empty() ? std::string("127.0.0.1") : public_ip_;
}

std::uint16_t SfcoSvoServer::effective_sfdm_port(const SfcoHttpRequest& req, std::uint16_t local_port) const {
    if (local_port != 0) return local_port;
    if (req.host_port != 0) return req.host_port;
    if (advertised_sfdm_port_ != 0) return advertised_sfdm_port_;
    if (advertised_http_port_ != 0) return advertised_http_port_;
    if (sfdm_http_open_ && sfdm_http_port_ != 0) return sfdm_http_port_;
    return http_port_ ? http_port_ : 10070;
}

std::uint32_t SfcoSvoServer::cookie_account_id(std::string_view cookie_hdr, std::string* game_out) const {
    if (game_out) game_out->clear();
    std::size_t pos = 0;
    while (pos < cookie_hdr.size()) {
        const std::size_t semi = cookie_hdr.find(';', pos);
        std::string_view part =
            cookie_hdr.substr(pos, semi == std::string_view::npos ? std::string_view::npos : semi - pos);
        while (!part.empty() && part.front() == ' ') part.remove_prefix(1);
        while (!part.empty() && part.back() == ' ') part.remove_suffix(1);
        if (part.rfind("sfco_sid=", 0) == 0) {
            const std::string token(part.substr(9));
            if (game_out) {
                if (const auto git = web_session_game_.find(token); git != web_session_game_.end()) {
                    *game_out = git->second;
                }
            }
            if (const auto it = web_sessions_.find(token); it != web_sessions_.end()) return it->second;
        }
        if (semi == std::string_view::npos) break;
        pos = semi + 1;
    }
    return 0;
}

std::string SfcoSvoServer::resolve_game_id(const SfcoHttpRequest& req, std::uint32_t peer_ip,
                                           std::uint32_t cookie_account, std::string_view explicit_game_id,
                                           std::string_view cookie_game_id) const {
    if (req.path.rfind("/SFO2PSP_SVML", 0) == 0 || req.path.rfind("/SFO2PSP_XML", 0) == 0) return "sfdm";
    if (!explicit_game_id.empty()) return std::string(explicit_game_id);
    if (games::is_sfdm(req.svo_title_id)) return "sfdm";
    if (games::is_sfls(req.svo_title_id)) return "sfls";
    if (games::is_sfco(req.svo_title_id)) return "sfco";
    if (!cookie_game_id.empty()) return std::string(cookie_game_id);

    std::uint32_t query_account = 0;
    if (!req.query.empty()) {
        const auto q = split_simple_params(req.query, false);
        query_account = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0)));
    }
    if (query_account == 0 && !req.body.empty() && req.body.size() <= 4096) {
        const bool printable = std::all_of(req.body.begin(), req.body.end(),
                                           [](std::uint8_t ch) { return ch >= 0x20 && ch < 0x7f; });
        if (printable) {
            const std::string_view bv(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            const auto form = split_simple_params(bv, true);
            query_account = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(form, "AccountID", 0)));
        }
    }
    if (query_account == 10 || query_account == 12) query_account = 0;
    for (const std::uint32_t aid : {query_account, cookie_account}) {
        if (aid == 0 || !server_) continue;
        if (const std::string active_gid = server_->active_psp_game_for_account(aid); !active_gid.empty()) {
            return active_gid;
        }
        if (const Account* acc = server_->accounts_view().find(aid);
            acc && games::is_psp_syphon_game(acc->effective_game())) {
            return std::string(acc->effective_game());
        }
    }
    if (peer_ip != 0 && server_) {
        if (const std::string ip_gid = server_->active_psp_game_for_ip(peer_ip); !ip_gid.empty()) {
            return ip_gid;
        }
    }
    if (!req.host.empty()) {
        std::string h = req.host;
        for (char& ch : h) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (h.find("syphonfilterdm") != std::string::npos || h.find("darkmirror") != std::string::npos) return "sfdm";
        if (h.find("loganshadow") != std::string::npos) return "sfls";
    }
    return "sfco";
}

std::string SfcoSvoServer::build_sfdm_start_svml(std::string_view host, std::uint16_t port) const {
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(port) + "/SFO2PSP_SVML/";
    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<BROWSER_INIT name=\"init\"/>"
        << "<LOBBY_PLUGIN name=\"notify\" type=\"NOTIFY\" message=\"SVO_STATE\" disconnect_fatal=\"false\"/>"
        << "<DATA dataType=\"URI\" name=\"homeURI\" value=\"" << base << "home\"/>"
        << "<DATA dataType=\"URI\" name=\"loginEncryptedURI\" value=\"" << base << "login\"/>"
        << "<DATA dataType=\"URI\" name=\"createGameURI\" value=\"" << base << "createGame\"/>"
        << "<DATA dataType=\"URI\" name=\"finishGameURI\" value=\"" << base << "finishGame\"/>"
        << "</SVML>";
    return out.str();
}

std::string SfcoSvoServer::build_sfdm_home_svml(std::string_view host, std::uint16_t port, bool arenas_tab) const {
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(port) + "/SFO2PSP_SVML/";
    const OmegaServer::SfcoLiveSummary live =
        server_ ? server_->sfco_live_summary("sfdm") : OmegaServer::SfcoLiveSummary{};

    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<RECTANGLE name=\"panel\" x=\"14\" y=\"46\" width=\"452\" height=\"184\" fillColor=\"#cc0c1622\" "
           "lineColor=\"#ff3b6e8c\" lineThickness=\"1\"/>"
        << "<LINE name=\"hdr_sep\" x=\"24\" y=\"70\" endX=\"456\" endY=\"70\" lineColor=\"#ff3b6e8c\" thickness=\"1\"/>"
        << "<TEXT name=\"hdr_title\" x=\"26\" y=\"52\" fontSize=\"13\" align=\"left\" textColor=\"#ff7fd4ff\">"
        << (arenas_tab ? "DARK MIRROR // MULTIPLAYER ARENAS" : "DARK MIRROR // COMMUNITY PORTAL") << "</TEXT>"
        << "<TEXT name=\"hdr_stats\" x=\"454\" y=\"52\" fontSize=\"11\" align=\"right\" textColor=\"#ffb8e986\">"
        << "Online: " << live.players_online << "  In Game: " << live.players_in_game
        << "  Matches: " << live.active_games << "</TEXT>";

    if (!arenas_tab) {
        out << "<TEXT name=\"sec_live\" x=\"26\" y=\"76\" fontSize=\"12\" align=\"left\" textColor=\"#ffffffff\">"
            << "Welcome to Syphon Filter: Dark Mirror Online on OpenMedius.</TEXT>"
            << "<TEXT name=\"sec_sub\" x=\"26\" y=\"96\" fontSize=\"12\" align=\"left\" textColor=\"#ff7fd4ff\">"
            << "ACTIVE INFRASTRUCTURE SERVICES</TEXT>"
            << "<TEXT name=\"dm_r0\" x=\"30\" y=\"115\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
            << "- Dedicated Dark Mirror accounts, profiles, and Career Ratings</TEXT>"
            << "<TEXT name=\"dm_r1\" x=\"30\" y=\"132\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
            << "- 8-player DME TCP/UDP match relay across PSP, Vita, and PPSSPP</TEXT>"
            << "<TEXT name=\"dm_r2\" x=\"30\" y=\"149\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
            << "- Agency Cells, Buddy &amp; Ignore Lists, Lobby Chat, and Cloud Saves</TEXT>"
            << "<TEXT name=\"dm_r3\" x=\"30\" y=\"166\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
            << "- Live Post-Match ScorePost &amp; Top Agent / Top Cell Leaderboards</TEXT>"
            << "<LINE name=\"tip_sep\" x=\"24\" y=\"184\" endX=\"456\" endY=\"184\" lineColor=\"#ff27485d\" thickness=\"1\"/>"
            << "<TEXT name=\"ms_tip\" x=\"26\" y=\"190\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">"
            << "Select Top Agents or Top Cells below to inspect Dark Mirror rankings.</TEXT>"
            << "<BUTTON name=\"btn_arenas\" x=\"24\" y=\"209\" width=\"114\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
               "highlightTextColor=\"#ff0c1622\" fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/maps\">Arenas &amp; Modes</BUTTON>"
            << "<BUTTON name=\"btn_leaders\" x=\"144\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/leaderboard\">Top Agents</BUTTON>"
            << "<BUTTON name=\"btn_cells\" x=\"254\" y=\"209\" width=\"100\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/cells\">Top Cells</BUTTON>"
            << "<BUTTON name=\"btn_refresh\" x=\"360\" y=\"209\" width=\"96\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home\">Refresh</BUTTON>";
    } else {
        static constexpr std::pair<const char*, const char*> kArenas[5] = {
            {"1. Shanty Town", "DM / TDM / Rogue Agent / Objective"},
            {"2. Chemical Plant", "DM / TDM / Rogue Agent / Objective"},
            {"3. Canyon", "DM / TDM / Rogue Agent / Objective"},
            {"4. Oil Refinery", "DM / TDM / Rogue Agent / Objective"},
            {"5. Pitfall", "DM / TDM / Rogue Agent / Objective"},
        };
        for (std::size_t i = 0; i < 5; ++i) {
            const int y = 80 + static_cast<int>(i) * 20;
            out << "<TEXT name=\"ar_nm_" << i << "\" x=\"26\" y=\"" << y
                << "\" fontSize=\"12\" align=\"left\" textColor=\"#ffe6f1f8\">" << kArenas[i].first << "</TEXT>"
                << "<TEXT name=\"ar_md_" << i << "\" x=\"452\" y=\"" << y
                << "\" fontSize=\"11\" align=\"right\" textColor=\"#ff9ec5db\">" << kArenas[i].second << "</TEXT>";
        }
        out << "<TEXT name=\"ms_tip2\" x=\"26\" y=\"190\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">"
            << "4 Game Modes: Deathmatch, Team Deathmatch, Rogue Agent, and Objective.</TEXT>"
            << "<BUTTON name=\"btn_overview\" x=\"24\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
               "highlightTextColor=\"#ff0c1622\" fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home\">Overview</BUTTON>"
            << "<BUTTON name=\"btn_leaders2\" x=\"134\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/leaderboard\">Top Agents</BUTTON>"
            << "<BUTTON name=\"btn_cells2\" x=\"244\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/cells\">Top Cells</BUTTON>"
            << "<BUTTON name=\"btn_refresh2\" x=\"354\" y=\"209\" width=\"102\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"#ff0c1622\" "
               "fillColor=\"#ff1c3b52\" highlightFillColor=\"#ff7fd4ff\" href=\""
            << base << "home/maps\">Refresh</BUTTON>";
    }
    out << "</SVML>";
    return out.str();
}

std::string SfcoSvoServer::build_start_svml(std::string_view host, std::string_view game_id) const {
    const bool is_sfls = (game_id == "sfls");
    const char* prefix = is_sfls ? "/SFLS_SVML/" : "/SPYWARSGPS_SVML/";
    const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
    const std::uint16_t pub_https = advertised_https_port_ ? advertised_https_port_ : https_port_;
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(pub_http) + prefix;
    const bool advertise_https =
        pub_https > 0 && (advertised_https_port_ > 0 || https_open_ ||
                          (tls_identity_ && !tls_identity_->cert.empty() && tls_identity_->key.has_private()));
    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<BROWSER_INIT name=\"init\"/>"
        << "<LOBBY_PLUGIN name=\"notify\" type=\"NOTIFY\" message=\"SVO_STATE\" disconnect_fatal=\"true\"/>"
        << "<DATA dataType=\"URI\" name=\"homeURI\" value=\"" << base << "home\"/>";
    if (advertise_https) {
        const std::string https_login =
            "https://" + std::string(host) + ":" + std::to_string(pub_https) + prefix + "login";
        out << "<DATA dataType=\"URI\" name=\"TicketLoginURI\" value=\"" << https_login << "\"/>"
            << "<DATA dataType=\"URI\" name=\"loginEncryptedURI\" value=\"" << https_login << "\"/>"
            << "<DATA dataType=\"URI\" name=\"loginEncryptedURL\" value=\"" << https_login << "\"/>";
    }
    static constexpr std::pair<const char*, const char*> kUris[] = {
        {"MissionListGetURI", "MissionListGet"},
        {"MissionListGetPopularURI", "MissionListGetPopular"},
        {"MissionListAddURI", "MissionListAdd"},
        {"MissionListRemoveURI", "MissionListRemove"},
        {"MissionGetIDURI", "MissionGetID"},
        {"MissionGetMetadataURI", "MissionGetMetadata"},
        {"MissionInitMetadataURI", "MissionInitMetadata"},
        {"MissionSubmitURI", "MissionSubmit"},
        {"MissionGetRawURI", "MissionGetRaw"},
        {"MissionVoteGetURI", "MissionVoteGet"},
        {"CellGetStatsURI", "CellGetStats"},
        {"MissionPostStatsURI", "MissionPostStats"},
        {"MissionVoteCastURI", "MissionVoteCast"},
        {"finishGameURI", "finishGame"},
        {"gameFinishURL", "finishGame"},
    };
    for (const auto& [name, suffix] : kUris) {
        out << "<DATA dataType=\"URI\" name=\"" << name << "\" value=\"" << base << suffix << "\"/>";
    }
    out << "</SVML>";
    return out.str();
}

std::string SfcoSvoServer::build_home_svml(std::string_view host, std::string_view game_id, bool missions_tab) const {
    const bool is_sfls = (game_id == "sfls");
    const char* prefix = is_sfls ? "/SFLS_SVML/" : "/SPYWARSGPS_SVML/";
    const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(pub_http) + prefix;
    const OmegaServer::SfcoLiveSummary live =
        server_ ? server_->sfco_live_summary(game_id) : OmegaServer::SfcoLiveSummary{};
    const auto& mstore = missions_for(game_id);
    auto top = mstore.get_list(10, 3);
    for (const auto* m : mstore.get_popular(8)) {
        if (std::find(top.begin(), top.end(), m) == top.end()) top.push_back(m);
    }
    auto clip = [](std::string_view s, std::size_t max_len) {
        if (s.size() <= max_len) return std::string(s);
        return std::string(s.substr(0, max_len - 2)) + "..";
    };
    const char* title_text =
        is_sfls ? (missions_tab ? "LOGAN'S SHADOW // OFFICIAL MAPS"
                                : "SYPHON FILTER: LOGAN'S SHADOW - ONLINE COMMUNITY")
                : (missions_tab ? "OPENMEDIUS // MISSION ARCHIVE" : "OPENMEDIUS // COMBAT OPS PORTAL");
    const char* panel_fill = is_sfls ? "#cc1a1208" : "#cc0c1622";
    const char* panel_line = is_sfls ? "#ff9e6b24" : "#ff3b6e8c";
    const char* tip_line = is_sfls ? "#ff5c3e14" : "#ff27485d";
    const char* accent_text = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* sub_text = is_sfls ? "#ffe2b872" : "#ff9ec5db";
    const char* btn_fill = is_sfls ? "#ff3d2910" : "#ff1c3b52";
    const char* btn_hl_fill = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* btn_hl_text = is_sfls ? "#ff1a1208" : "#ff0c1622";

    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<RECTANGLE name=\"panel\" x=\"14\" y=\"46\" width=\"452\" height=\"184\" fillColor=\"" << panel_fill
        << "\" lineColor=\"" << panel_line << "\" lineThickness=\"1\"/>"
        << "<LINE name=\"hdr_sep\" x=\"24\" y=\"70\" endX=\"456\" endY=\"70\" lineColor=\"" << panel_line
        << "\" thickness=\"1\"/>"
        << "<TEXT name=\"hdr_title\" x=\"26\" y=\"52\" fontSize=\"" << (is_sfls && !missions_tab ? 11 : 13)
        << "\" align=\"left\" textColor=\"" << accent_text << "\">" << title_text << "</TEXT>"
        << "<TEXT name=\"hdr_stats\" x=\"454\" y=\"52\" fontSize=\"11\" align=\"right\" textColor=\"#ffb8e986\">"
        << "Online: " << live.players_online << "  In Game: " << live.players_in_game
        << "  Matches: " << live.active_games << "</TEXT>";

    if (!missions_tab) {
        out << "<TEXT name=\"sec_live\" x=\"26\" y=\"76\" fontSize=\"12\" align=\"left\" textColor=\"#ffffffff\">"
            << (is_sfls ? "Welcome to Logan's Shadow Online. Matchmaking, Cells, and Rankings are active."
                        : "Welcome back, Agent. Custom mission sharing, DME matchmaking, and Cells are active.")
            << "</TEXT>"
            << "<TEXT name=\"sec_mhdr\" x=\"26\" y=\"96\" fontSize=\"12\" align=\"left\" textColor=\"" << accent_text
            << "\">"
            << (is_sfls ? "OFFICIAL PVP MISSIONS (" : "FEATURED &amp; POPULAR MISSIONS (") << top.size()
            << " AVAILABLE)</TEXT>";
        if (top.empty()) {
            out << "<TEXT name=\"m_empty\" x=\"32\" y=\"116\" fontSize=\"12\" align=\"left\" textColor=\"#ffa8bac8\">"
                << (is_sfls ? "Official Logan's Shadow missions ready for matchmaking."
                            : "No custom missions uploaded yet. Submit one from Mission Editor -&gt; Online!")
                << "</TEXT>";
        } else {
            const std::size_t count = std::min<std::size_t>(top.size(), 4);
            for (std::size_t i = 0; i < count; ++i) {
                const auto* m = top[i];
                const int y = 114 + static_cast<int>(i) * 17;
                const std::string author = m->author.empty() ? (is_sfls ? "Bend Studio" : "Agent") : m->author;
                out << "<TEXT name=\"m_row_" << i << "\" x=\"30\" y=\"" << y
                    << "\" fontSize=\"12\" align=\"left\" textColor=\"#ffe6f1f8\">"
                    << '#' << m->id << ' ' << xml_escape(clip(m->name, 24)) << " - "
                    << xml_escape(clip(author, 14)) << "</TEXT>"
                    << "<TEXT name=\"m_cnt_" << i << "\" x=\"452\" y=\"" << y
                    << "\" fontSize=\"11\" align=\"right\" textColor=\"" << sub_text << "\">"
                    << "DL " << m->downloads << " | Plays " << m->plays << "</TEXT>";
            }
        }
        out << "<LINE name=\"tip_sep\" x=\"24\" y=\"184\" endX=\"456\" endY=\"184\" lineColor=\"" << tip_line
            << "\" thickness=\"1\"/>"
            << "<TEXT name=\"ms_tip\" x=\"26\" y=\"190\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">"
            << (is_sfls ? "Select Top Agents or Top Cells below to view live Logan's Shadow leaderboards."
                        : "Tip: Save a Combat Ops profile to Memory Stick first before saving downloaded missions.")
            << "</TEXT>"
            << "<BUTTON name=\"btn_missions\" x=\"24\" y=\"209\" width=\"114\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
               "highlightTextColor=\"" << btn_hl_text << "\" fillColor=\"" << btn_fill
            << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/missions\">" << (is_sfls ? "Official Maps" : "Missions") << "</BUTTON>"
            << "<BUTTON name=\"btn_leaders\" x=\"144\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/leaderboard\">Top Agents</BUTTON>"
            << "<BUTTON name=\"btn_cells\" x=\"254\" y=\"209\" width=\"100\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/cells\">Top Cells</BUTTON>"
            << "<BUTTON name=\"btn_refresh\" x=\"360\" y=\"209\" width=\"96\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home\">Refresh</BUTTON>";
    } else {
        if (top.empty()) {
            out << "<TEXT name=\"m_none\" x=\"26\" y=\"84\" fontSize=\"12\" align=\"left\" textColor=\"#ffa8bac8\">"
                << (is_sfls ? "No Logan's Shadow missions have been published yet."
                            : "No custom missions have been published yet.")
                << "</TEXT>";
        } else {
            const std::size_t count = std::min<std::size_t>(top.size(), 6);
            for (std::size_t i = 0; i < count; ++i) {
                const auto* m = top[i];
                const int y = 78 + static_cast<int>(i) * 18;
                const std::string author = m->author.empty() ? (is_sfls ? "Bend Studio" : "Agent") : m->author;
                out << "<TEXT name=\"ml_row_" << i << "\" x=\"26\" y=\"" << y
                    << "\" fontSize=\"12\" align=\"left\" textColor=\"#ffe6f1f8\">"
                    << '#' << m->id << ' ' << xml_escape(clip(m->name, 24)) << " ("
                    << xml_escape(clip(author, 14)) << ")</TEXT>"
                    << "<TEXT name=\"ml_cnt_" << i << "\" x=\"452\" y=\"" << y
                    << "\" fontSize=\"11\" align=\"right\" textColor=\"" << sub_text << "\">"
                    << "DL " << m->downloads << " | Plays " << m->plays << "</TEXT>";
            }
        }
        out << "<TEXT name=\"ms_tip2\" x=\"26\" y=\"190\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">"
            << (is_sfls ? "7 maps x 5 modes: DM, TDM, Rogue Agent, Sabotage, and Retrieval."
                        : "Tip: Existing Combat Ops profile save on Memory Stick is required to save downloads.")
            << "</TEXT>"
            << "<BUTTON name=\"btn_overview\" x=\"24\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
               "highlightTextColor=\"" << btn_hl_text << "\" fillColor=\"" << btn_fill
            << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home\">Overview</BUTTON>"
            << "<BUTTON name=\"btn_leaders2\" x=\"134\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/leaderboard\">Top Agents</BUTTON>"
            << "<BUTTON name=\"btn_cells2\" x=\"244\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/cells\">Top Cells</BUTTON>"
            << "<BUTTON name=\"btn_refresh2\" x=\"354\" y=\"209\" width=\"102\" height=\"16\" fontSize=\"11\" "
               "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
            << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
            << base << "home/missions\">Refresh</BUTTON>";
    }
    out << "</SVML>";
    return out.str();
}

std::string SfcoSvoServer::build_leaderboard_svml(std::string_view host, std::string_view game_id,
                                                  std::uint16_t port) const {
    const bool is_sfdm = (game_id == "sfdm");
    const bool is_sfls = (game_id == "sfls");
    const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
    const std::uint16_t use_port = port ? port : pub_http;
    const char* prefix = is_sfdm ? "/SFO2PSP_SVML/" : (is_sfls ? "/SFLS_SVML/" : "/SPYWARSGPS_SVML/");
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(use_port) + prefix;
    const OmegaServer::SfcoLiveSummary live =
        server_ ? server_->sfco_live_summary(game_id) : OmegaServer::SfcoLiveSummary{};
    const auto rows = server_ ? server_->psp_player_leaderboard(game_id, 6)
                              : std::vector<OmegaServer::PspPlayerStatsView>{};
    auto clip = [](std::string_view s, std::size_t max_len) {
        if (s.size() <= max_len) return std::string(s);
        return std::string(s.substr(0, max_len - 2)) + "..";
    };
    const char* panel_fill = is_sfls ? "#cc1a1208" : "#cc0c1622";
    const char* panel_line = is_sfls ? "#ff9e6b24" : "#ff3b6e8c";
    const char* accent_text = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* sub_text = is_sfls ? "#ffe2b872" : "#ff9ec5db";
    const char* btn_fill = is_sfls ? "#ff3d2910" : "#ff1c3b52";
    const char* btn_hl_fill = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* btn_hl_text = is_sfls ? "#ff1a1208" : "#ff0c1622";

    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<RECTANGLE name=\"panel\" x=\"14\" y=\"46\" width=\"452\" height=\"184\" fillColor=\"" << panel_fill
        << "\" lineColor=\"" << panel_line << "\" lineThickness=\"1\"/>"
        << "<LINE name=\"hdr_sep\" x=\"24\" y=\"70\" endX=\"456\" endY=\"70\" lineColor=\"" << panel_line
        << "\" thickness=\"1\"/>"
        << "<TEXT name=\"hdr_title\" x=\"26\" y=\"52\" fontSize=\"13\" align=\"left\" textColor=\"" << accent_text
        << "\">"
        << (is_sfdm ? "DARK MIRROR // TOP AGENTS"
                    : (is_sfls ? "LOGAN'S SHADOW // TOP AGENTS" : "COMBAT OPS // TOP AGENTS"))
        << "</TEXT>"
        << "<TEXT name=\"hdr_stats\" x=\"454\" y=\"52\" fontSize=\"11\" align=\"right\" textColor=\"#ffb8e986\">"
        << "Online: " << live.players_online << "  Matches: " << live.active_games << "</TEXT>"
        << "<TEXT name=\"col_rk\" x=\"26\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">#  AGENT</TEXT>"
        << "<TEXT name=\"col_lv\" x=\"210\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">RNK</TEXT>"
        << "<TEXT name=\"col_wl\" x=\"252\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">W-L</TEXT>"
        << "<TEXT name=\"col_kd\" x=\"320\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">K / D (K/D)</TEXT>"
        << "<TEXT name=\"col_hs\" x=\"452\" y=\"74\" fontSize=\"11\" align=\"right\" textColor=\"" << accent_text
        << "\">HS</TEXT>";

    if (rows.empty()) {
        out << "<TEXT name=\"lb_empty\" x=\"26\" y=\"110\" fontSize=\"12\" align=\"left\" textColor=\"#ffa8bac8\">"
            << "No ranked agents recorded yet. Complete a match to claim #1!</TEXT>";
    } else {
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto& r = rows[i];
            const int y = 92 + static_cast<int>(i) * 18;
            const std::string label =
                r.cell_tag.empty() ? r.name : ("[" + r.cell_tag + "] " + r.name);
            const double kd = r.deaths > 0 ? static_cast<double>(r.kills) / static_cast<double>(r.deaths)
                                           : static_cast<double>(r.kills);
            char kd_buf[32];
            std::snprintf(kd_buf, sizeof kd_buf, "%llu/%llu (%.2f)",
                          static_cast<unsigned long long>(r.kills),
                          static_cast<unsigned long long>(r.deaths), kd);
            out << "<TEXT name=\"lb_ag_" << i << "\" x=\"26\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
                << (i + 1) << ". " << xml_escape(clip(label, 21)) << "</TEXT>"
                << "<TEXT name=\"lb_lv_" << i << "\" x=\"210\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">" << r.level << "</TEXT>"
                << "<TEXT name=\"lb_wl_" << i << "\" x=\"252\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"#ffb8e986\">" << r.wins << '-' << r.losses << "</TEXT>"
                << "<TEXT name=\"lb_kd_" << i << "\" x=\"320\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"" << sub_text << "\">" << kd_buf << "</TEXT>"
                << "<TEXT name=\"lb_hs_" << i << "\" x=\"452\" y=\"" << y
                << "\" fontSize=\"11\" align=\"right\" textColor=\"#ffe6f1f8\">" << r.headshots << "</TEXT>";
        }
    }
    out << "<BUTTON name=\"btn_home\" x=\"24\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
           "highlightTextColor=\"" << btn_hl_text << "\" fillColor=\"" << btn_fill
        << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home\">Overview</BUTTON>"
        << "<BUTTON name=\"btn_cells\" x=\"134\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home/cells\">Top Cells</BUTTON>"
        << "<BUTTON name=\"btn_missions\" x=\"244\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << (is_sfdm ? "home/maps" : "home/missions") << "\">"
        << (is_sfdm ? "Arenas" : (is_sfls ? "Official Maps" : "Missions")) << "</BUTTON>"
        << "<BUTTON name=\"btn_refresh\" x=\"354\" y=\"209\" width=\"102\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home/leaderboard\">Refresh</BUTTON>"
        << "</SVML>";
    return out.str();
}

std::string SfcoSvoServer::build_cells_svml(std::string_view host, std::string_view game_id,
                                            std::uint16_t port) const {
    const bool is_sfdm = (game_id == "sfdm");
    const bool is_sfls = (game_id == "sfls");
    const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
    const std::uint16_t use_port = port ? port : pub_http;
    const char* prefix = is_sfdm ? "/SFO2PSP_SVML/" : (is_sfls ? "/SFLS_SVML/" : "/SPYWARSGPS_SVML/");
    const std::string base = "http://" + std::string(host) + ":" + std::to_string(use_port) + prefix;
    const OmegaServer::SfcoLiveSummary live =
        server_ ? server_->sfco_live_summary(game_id) : OmegaServer::SfcoLiveSummary{};
    const auto rows = server_ ? server_->psp_cell_leaderboard(game_id, 6)
                              : std::vector<OmegaServer::PspCellStatsView>{};
    auto clip = [](std::string_view s, std::size_t max_len) {
        if (s.size() <= max_len) return std::string(s);
        return std::string(s.substr(0, max_len - 2)) + "..";
    };
    const char* panel_fill = is_sfls ? "#cc1a1208" : "#cc0c1622";
    const char* panel_line = is_sfls ? "#ff9e6b24" : "#ff3b6e8c";
    const char* accent_text = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* sub_text = is_sfls ? "#ffe2b872" : "#ff9ec5db";
    const char* btn_fill = is_sfls ? "#ff3d2910" : "#ff1c3b52";
    const char* btn_hl_fill = is_sfls ? "#ffffc857" : "#ff7fd4ff";
    const char* btn_hl_text = is_sfls ? "#ff1a1208" : "#ff0c1622";

    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<SVML>"
        << "<RECTANGLE name=\"panel\" x=\"14\" y=\"46\" width=\"452\" height=\"184\" fillColor=\"" << panel_fill
        << "\" lineColor=\"" << panel_line << "\" lineThickness=\"1\"/>"
        << "<LINE name=\"hdr_sep\" x=\"24\" y=\"70\" endX=\"456\" endY=\"70\" lineColor=\"" << panel_line
        << "\" thickness=\"1\"/>"
        << "<TEXT name=\"hdr_title\" x=\"26\" y=\"52\" fontSize=\"13\" align=\"left\" textColor=\"" << accent_text
        << "\">"
        << (is_sfdm ? "DARK MIRROR // TOP CELLS"
                    : (is_sfls ? "LOGAN'S SHADOW // TOP CELLS" : "COMBAT OPS // TOP CELLS"))
        << "</TEXT>"
        << "<TEXT name=\"hdr_stats\" x=\"454\" y=\"52\" fontSize=\"11\" align=\"right\" textColor=\"#ffb8e986\">"
        << "Online: " << live.players_online << "  Matches: " << live.active_games << "</TEXT>"
        << "<TEXT name=\"col_nm\" x=\"26\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">#  CELL</TEXT>"
        << "<TEXT name=\"col_ld\" x=\"228\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">LEADER</TEXT>"
        << "<TEXT name=\"col_mb\" x=\"352\" y=\"74\" fontSize=\"11\" align=\"left\" textColor=\"" << accent_text
        << "\">MBR</TEXT>"
        << "<TEXT name=\"col_wl\" x=\"452\" y=\"74\" fontSize=\"11\" align=\"right\" textColor=\"" << accent_text
        << "\">W-L</TEXT>";

    if (rows.empty()) {
        out << "<TEXT name=\"cl_empty\" x=\"26\" y=\"110\" fontSize=\"12\" align=\"left\" textColor=\"#ffa8bac8\">"
            << "No Cells formed yet. Create a Cell in the Online Lobby!</TEXT>";
    } else {
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto& r = rows[i];
            const int y = 92 + static_cast<int>(i) * 18;
            const std::string label = r.tag.empty() ? r.name : ("[" + r.tag + "] " + r.name);
            out << "<TEXT name=\"cl_nm_" << i << "\" x=\"26\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"#ffe6f1f8\">"
                << (i + 1) << ". " << xml_escape(clip(label, 22)) << "</TEXT>"
                << "<TEXT name=\"cl_ld_" << i << "\" x=\"228\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"" << sub_text << "\">"
                << xml_escape(clip(r.leader_name.empty() ? "-" : r.leader_name, 14)) << "</TEXT>"
                << "<TEXT name=\"cl_mb_" << i << "\" x=\"352\" y=\"" << y
                << "\" fontSize=\"11\" align=\"left\" textColor=\"#ffffd27f\">" << r.member_count << "</TEXT>"
                << "<TEXT name=\"cl_wl_" << i << "\" x=\"452\" y=\"" << y
                << "\" fontSize=\"11\" align=\"right\" textColor=\"#ffb8e986\">" << r.wins << '-' << r.losses << "</TEXT>";
        }
    }
    out << "<BUTTON name=\"btn_home\" x=\"24\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" default=\"true\" textColor=\"#ffffffff\" "
           "highlightTextColor=\"" << btn_hl_text << "\" fillColor=\"" << btn_fill
        << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home\">Overview</BUTTON>"
        << "<BUTTON name=\"btn_leaders\" x=\"134\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home/leaderboard\">Top Agents</BUTTON>"
        << "<BUTTON name=\"btn_missions\" x=\"244\" y=\"209\" width=\"104\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << (is_sfdm ? "home/maps" : "home/missions") << "\">"
        << (is_sfdm ? "Arenas" : (is_sfls ? "Official Maps" : "Missions")) << "</BUTTON>"
        << "<BUTTON name=\"btn_refresh\" x=\"354\" y=\"209\" width=\"102\" height=\"16\" fontSize=\"11\" "
           "align=\"center\" selectable=\"true\" textColor=\"#ffffffff\" highlightTextColor=\"" << btn_hl_text
        << "\" fillColor=\"" << btn_fill << "\" highlightFillColor=\"" << btn_hl_fill << "\" href=\""
        << base << "home/cells\">Refresh</BUTTON>"
        << "</SVML>";
    return out.str();
}

SfcoHttpReply SfcoSvoServer::handle_request(const SfcoHttpRequest& req, std::uint32_t peer_ip, bool over_tls,
                                            std::uint16_t local_port) {
    (void)over_tls;
    std::string route = req.path;
    std::string explicit_gid;
    if (route == "/SFLS_SVML" || route.rfind("/SFLS_SVML/", 0) == 0) {
        explicit_gid = "sfls";
        route = (route.size() > 10) ? ("/SPYWARSGPS_SVML/" + route.substr(11)) : std::string("/SPYWARSGPS_SVML/");
    } else if (route == "/SFCO_SVML" || route.rfind("/SFCO_SVML/", 0) == 0) {
        explicit_gid = "sfco";
        route = (route.size() > 10) ? ("/SPYWARSGPS_SVML/" + route.substr(11)) : std::string("/SPYWARSGPS_SVML/");
    } else if (route.rfind("/SPYWARSGPS_XML/", 0) == 0) {
        route = "/SPYWARSGPS_SVML/" + route.substr(16);
    } else if (route.rfind("/SFO2PSP_XML/", 0) == 0) {
        route = "/SFO2PSP_SVML/" + route.substr(13);
    }
    const std::string host = effective_host(req);
    std::string cookie_gid;
    const std::uint32_t cookie_acct = cookie_account_id(req.cookie, &cookie_gid);
    const std::string gid = resolve_game_id(req, peer_ip, cookie_acct, explicit_gid, cookie_gid);
    const char* game_label = (gid == "sfdm")   ? "Dark Mirror SVO"
                           : (gid == "sfls")   ? "Logan's Shadow SVO"
                                               : "Combat Ops SVO";

    if (route.rfind("/SFO2PSP_SVML", 0) == 0) {
        if (route.size() > 18 && route.ends_with(".jsp")) {
            route.resize(route.size() - 4);
        } else if (route.size() > 19 && route.ends_with(".svml")) {
            route.resize(route.size() - 5);
        }
        const std::uint16_t dm_port = effective_sfdm_port(req, local_port);
        if (route == "/SFO2PSP_SVML/" || route == "/SFO2PSP_SVML") {
            if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            log("Dark Mirror SVO: start page served (host=" + host + ":" + std::to_string(dm_port) + ")");
            return SfcoHttpReply::text(200, "text/svml", build_sfdm_start_svml(host, dm_port));
        }
        if (route == "/SFO2PSP_SVML/home" || route == "/SFO2PSP_SVML/home/maps" ||
            route == "/SFO2PSP_SVML/home/missions" || route == "/SFO2PSP_SVML/NONE") {
            if (req.method != "GET" && req.method != "POST") return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            const bool arenas_tab = (route == "/SFO2PSP_SVML/home/maps" || route == "/SFO2PSP_SVML/home/missions");
            log("Dark Mirror SVO: community portal served (" + route + ")");
            return SfcoHttpReply::text(200, "text/svml", build_sfdm_home_svml(host, dm_port, arenas_tab));
        }
        if (route == "/SFO2PSP_SVML/home/leaderboard") {
            if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            log("Dark Mirror SVO: leaderboard served");
            return SfcoHttpReply::text(200, "text/svml", build_leaderboard_svml(host, "sfdm", dm_port));
        }
        if (route == "/SFO2PSP_SVML/home/cells") {
            if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            log("Dark Mirror SVO: cells leaderboard served");
            return SfcoHttpReply::text(200, "text/svml", build_cells_svml(host, "sfdm", dm_port));
        }
        if (route == "/SFO2PSP_SVML/login" || route == "/SFO2PSP_SVML/loginEncrypted") {
            if (req.method != "POST" && req.method != "GET") {
                return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            }
            const auto q = split_simple_params(req.query, true);
            const std::string_view body_view(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            const bool printable =
                !req.body.empty() &&
                std::all_of(req.body.begin(), req.body.end(), [](std::uint8_t ch) { return ch >= 0x20 && ch < 0x7f; });
            const auto form = printable ? split_simple_params(body_view, true) : std::map<std::string, std::string>{};
            auto pick_param = [&](std::initializer_list<const char*> keys) -> std::string {
                for (const char* k : keys) {
                    if (const auto it = form.find(k); it != form.end() && !it->second.empty()) return it->second;
                    if (const auto it = q.find(k); it != q.end() && !it->second.empty()) return it->second;
                }
                return {};
            };
            const std::string user_name = pick_param({"userName", "username", "AccountName"});
            const std::string pass_word = pick_param({"passWord", "password", "Password"});
            std::uint32_t account_id = 0;
            std::string account_name;
            std::int32_t st = status::RequestDenied;
            if (server_) {
                auto auth_fn = [&] {
                    st = server_->authenticate_psp_credentials("sfdm", user_name, pass_word, peer_ip, &account_id,
                                                               &account_name);
                };
                if (data_guard_) data_guard_(auth_fn);
                else auth_fn();
            }
            // Verified in sfdm.elf LoginTagModule.cpp (0x004c9df4..0x004ca168):
            // An `action` attribute on <Login> invokes the login-form submission path (0x004c9e44)!
            // Login results MUST omit `action` so 0x004ca088 parses <Login><status><message>ACCT_LOGIN_*</message></status></Login>.
            if (st != status::Success || account_id == 0) {
                log("Dark Mirror SVO: login denied for '" + user_name + "'");
                return SfcoHttpReply::text(
                    200, "text/svml",
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<SVML><Login name=\"login\" accountID=\"0\" userName=\"\">"
                    "<status><id>20601</id><message>ACCT_LOGIN_FAILED</message></status>"
                    "</Login></SVML>");
            }
            const std::string token = to_hex(random_bytes(16));
            if (web_sessions_.size() >= 1024) {
                web_sessions_.clear();
                web_session_game_.clear();
            }
            web_sessions_[token] = account_id;
            web_session_game_[token] = "sfdm";
            log("Dark Mirror SVO: login authenticated '" + account_name + "' (id " + std::to_string(account_id) + ")");
            return SfcoHttpReply::text(
                200, "text/svml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<SVML><Login name=\"login\" accountID=\"" +
                    std::to_string(account_id) + "\" userName=\"" + xml_escape(account_name) + "\" IPAddress=\"" +
                    ipv4_text(peer_ip) + "\"><status><id>20600</id><message>ACCT_LOGIN_SUCCESS</message></status>"
                    "<accountID>" + std::to_string(account_id) + "</accountID></Login></SVML>",
                "sfco_sid=" + token + "; path=/");
        }
        if (route == "/SFO2PSP_SVML/createGame" || route == "/SFO2PSP_SVML/createGameSubmit") {
            if (req.method != "GET" && req.method != "POST") return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
            const auto q = split_simple_params(req.query, true);
            const std::string_view body_view(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            const bool printable =
                !req.body.empty() &&
                std::all_of(req.body.begin(), req.body.end(), [](std::uint8_t ch) { return ch >= 0x20 && ch < 0x7f; });
            const auto form = printable ? split_simple_params(body_view, true) : std::map<std::string, std::string>{};
            auto pick_str = [&](const char* k, std::string_view def = {}) -> std::string {
                if (const auto it = form.find(k); it != form.end() && !it->second.empty()) return it->second;
                if (const auto it = q.find(k); it != q.end() && !it->second.empty()) return it->second;
                return std::string(def);
            };
            // Verified in sfdm.elf SVBrowser::createGame (0x004be230..0x004be4c0) & CreateGameTagModule (0x004c7f60..0x004c8450):
            // Step 1 (GET /SFO2PSP_SVML/createGame with no params): returns <Create_Game action="..."> param list template (no <status>).
            // Step 2 (GET /SFO2PSP_SVML/createGameSubmit?... or createGame with params): returns <Create_Game> with nested
            // <status><message>GAME_CREATE_SUCCESS</message></status>, <gameID>, and <GamePlayer><status>...<id>...</GamePlayer> (no `action`).
            const bool has_game_params = !pick_str("scertGameID").empty() || !pick_str("hostPlayerList").empty() ||
                                         !pick_str("remotePlayerList").empty() || !pick_str("gameName").empty();
            if (route == "/SFO2PSP_SVML/createGame" && !has_game_params) {
                const std::string submit_url = "http://" + host + ":" + std::to_string(dm_port) +
                                               "/SFO2PSP_SVML/createGameSubmit";
                log("Dark Mirror SVO: createGame form template served");
                return SfcoHttpReply::text(
                    200, "text/svml",
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<SVML><Create_Game name=\"createGame\" action=\"" + submit_url + "\">"
                    "<param name=\"scertGameID\"/><param name=\"gameName\"/><param name=\"gameMode\"/>"
                    "<param name=\"hostPlayerList\"/><param name=\"remotePlayerList\"/>"
                    "</Create_Game></SVML>");
            }
            std::int32_t game_id_num = 1;
            const std::string raw_gid = pick_str("scertGameID", "1");
            (void)std::from_chars(raw_gid.data(), raw_gid.data() + raw_gid.size(), game_id_num);
            if (game_id_num <= 0) game_id_num = 1;

            std::vector<std::uint32_t> player_ids;
            auto parse_player_list = [&](std::string_view list_str) {
                std::size_t pos = 0;
                while (pos < list_str.size()) {
                    while (pos < list_str.size() && !std::isdigit(static_cast<unsigned char>(list_str[pos]))) ++pos;
                    if (pos >= list_str.size()) break;
                    std::size_t end = pos;
                    while (end < list_str.size() && std::isdigit(static_cast<unsigned char>(list_str[end]))) ++end;
                    std::uint32_t pid = 0;
                    auto [ptr, ec] = std::from_chars(list_str.data() + pos, list_str.data() + end, pid);
                    if (ec == std::errc{} && ptr == list_str.data() + end && pid > 0 &&
                        std::find(player_ids.begin(), player_ids.end(), pid) == player_ids.end()) {
                        player_ids.push_back(pid);
                    }
                    pos = end;
                }
            };
            parse_player_list(pick_str("hostPlayerList"));
            parse_player_list(pick_str("remotePlayerList"));
            if (player_ids.empty() && cookie_acct != 0) player_ids.push_back(cookie_acct);
            if (player_ids.empty()) player_ids.push_back(1);

            std::ostringstream out;
            out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                << "<SVML><Create_Game name=\"createGame\">"
                << "<status><message>GAME_CREATE_SUCCESS</message></status>"
                << "<gameID>" << game_id_num << "</gameID>";
            for (const std::uint32_t pid : player_ids) {
                out << "<GamePlayer><status><message>GAME_CREATE_SUCCESS</message></status><id>" << pid
                    << "</id></GamePlayer>";
            }
            out << "</Create_Game></SVML>";
            log("Dark Mirror SVO: createGame scertGameID=" + std::to_string(game_id_num) + " players=" +
                std::to_string(player_ids.size()));
            return SfcoHttpReply::text(200, "text/svml", out.str());
        }
        if (route == "/SFO2PSP_SVML/finishGame") {
            if (req.method != "POST") return SfcoHttpReply::text(405, "text/xml", "<XML/>");
            const std::string_view body_view(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            auto form = split_simple_params(body_view, true);
            for (const auto& [k, v] : split_simple_params(req.query, true)) {
                if (!form.contains(k)) form.emplace(k, v);
            }
            if (server_) {
                auto rec_fn = [&] { server_->record_psp_finish_game("sfdm", cookie_acct, form); };
                if (data_guard_) data_guard_(rec_fn);
                else rec_fn();
            }
            log("Dark Mirror SVO: finishGame recorded (acct=" + std::to_string(cookie_acct) + ")");
            return SfcoHttpReply::text(
                200, "text/xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XML><status><id>20600</id></status></XML>");
        }
        log("Dark Mirror SVO: unknown route status=404 peer=" + ipv4_text(peer_ip) + " path=" + req.path);
        return SfcoHttpReply::text(404, "text/svml", "<SVML/>");
    }

    if (route == "/SPYWARSGPS_SVML/" || route == "/SPYWARSGPS_SVML") {
        if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
        log(std::string(game_label) + ": start page served (host=" + host + ", game=" + gid + ")");
        return SfcoHttpReply::text(200, "text/svml", build_start_svml(host, gid));
    }

    if (route == "/SPYWARSGPS_SVML/home" || route == "/SPYWARSGPS_SVML/home/missions") {
        if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
        const bool missions_tab = (route == "/SPYWARSGPS_SVML/home/missions");
        log(std::string(game_label) + ": community portal served (" + route + ", game=" + gid + ")");
        return SfcoHttpReply::text(200, "text/svml", build_home_svml(host, gid, missions_tab));
    }

    if (route == "/SPYWARSGPS_SVML/home/leaderboard") {
        if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
        log(std::string(game_label) + ": leaderboard served (game=" + gid + ")");
        return SfcoHttpReply::text(200, "text/svml", build_leaderboard_svml(host, gid));
    }

    if (route == "/SPYWARSGPS_SVML/home/cells") {
        if (req.method != "GET" || !req.body.empty()) return SfcoHttpReply::text(405, "text/svml", "<SVML/>");
        log(std::string(game_label) + ": cells leaderboard served (game=" + gid + ")");
        return SfcoHttpReply::text(200, "text/svml", build_cells_svml(host, gid));
    }

    if (route == "/SPYWARSGPS_SVML/login" || route == "/SPYWARSGPS_SVML/loginEncrypted") {
        if (req.method != "POST") {
            log(std::string(game_label) + ": bad method status=405 peer=" + ipv4_text(peer_ip) + " route=" + route);
            return SfcoHttpReply::text(405, "text/xml", "<XML/>");
        }
        const auto q = split_simple_params(req.query, false);
        const std::string_view body_view(reinterpret_cast<const char*>(req.body.data()), req.body.size());
        const bool looks_printable_form =
            !req.body.empty() &&
            std::all_of(req.body.begin(), req.body.end(), [](std::uint8_t ch) {
                return ch >= 0x20 && ch < 0x7f;
            });
        const auto form = looks_printable_form ? split_simple_params(body_view, true)
                                               : std::map<std::string, std::string>{};
        const bool is_encrypted_form_login =
            (route == "/SPYWARSGPS_SVML/loginEncrypted") ||
            (!q.contains("sig") && (form.contains("userName") || form.contains("passWord") || q.contains("userName")));

        if (is_encrypted_form_login) {
            const std::string user_name = form.contains("userName")
                                              ? form.at("userName")
                                              : (q.contains("userName") ? q.at("userName") : std::string{});
            const std::string pass_word = form.contains("passWord")
                                              ? form.at("passWord")
                                              : (q.contains("passWord") ? q.at("passWord") : std::string{});
            const std::string user_ctx = form.contains("userContext")
                                             ? form.at("userContext")
                                             : (q.contains("userContext") ? q.at("userContext") : "0");
            std::uint32_t account_id = 0;
            std::string account_name;
            std::int32_t st = status::RequestDenied;
            if (server_) {
                auto auth_fn = [&] {
                    st = server_->authenticate_sfls_credentials(user_name, pass_word, peer_ip, &account_id,
                                                                &account_name);
                };
                if (data_guard_) data_guard_(auth_fn);
                else auth_fn();
            }
            if (st != status::Success || account_id == 0) {
                const int svo_err = (st == status::InvalidPassword) ? -20147
                                  : (st == status::AccountBanned)   ? -21002
                                  : (st == status::AccountNotFound) ? -20145
                                                                    : -20601;
                log("Logan's Shadow SVO: loginEncryptedURI denied");
                return SfcoHttpReply::text(
                    200, "text/xml",
                    "<XML><SP_Login><status><id>" + std::to_string(svo_err) +
                        "</id></status><accountID>0</accountID><userContext>" + xml_escape(user_ctx) +
                        "</userContext></SP_Login></XML>");
            }
            const std::string token = to_hex(random_bytes(16));
            if (web_sessions_.size() >= 1024) {
                web_sessions_.clear();
                web_session_game_.clear();
            }
            web_sessions_[token] = account_id;
            web_session_game_[token] = "sfls";
            log("Logan's Shadow SVO: loginEncryptedURI authenticated '" + account_name + "' (id " +
                std::to_string(account_id) + ")");
            return SfcoHttpReply::text(
                200, "text/xml",
                "<XML><SP_Login><status><id>20600</id></status><accountID>" + std::to_string(account_id) +
                    "</accountID><userContext>" + xml_escape(user_ctx) + "</userContext></SP_Login></XML>",
                "sfco_sid=" + token + "; path=/");
        }

        const std::string user_ctx = q.contains("userContext") ? q.at("userContext") : "0";
        std::optional<std::array<std::uint8_t, 16>> open_psid;
        if (const auto sig_it = q.find("sig"); sig_it != q.end()) {
            if (const auto raw_sig = decode_base64(sig_it->second); raw_sig && raw_sig->size() >= 16) {
                std::array<std::uint8_t, 16> psid{};
                std::copy_n(raw_sig->begin(), 16, psid.begin());
                if (std::any_of(psid.begin(), psid.end(), [](std::uint8_t v) { return v != 0; })) {
                    open_psid = psid;
                }
            }
        }
        std::uint32_t account_id = 0;
        std::string account_name;
        std::int32_t st = status::RequestDenied;
        if (server_) {
            auto auth_fn = [&] {
                st = server_->authenticate_sfco_ticket(req.body, open_psid, peer_ip, &account_id, &account_name);
            };
            if (data_guard_) data_guard_(auth_fn);
            else auth_fn();
        }
        if (st != status::Success || account_id == 0) {
            log("Combat Ops SVO: TicketLoginURI denied");
            return SfcoHttpReply::text(
                200, "text/xml",
                "<XML><SP_Login><status><id>-20601</id></status><accountID>0</accountID><userContext>" +
                    xml_escape(user_ctx) + "</userContext></SP_Login></XML>");
        }
        const std::string token = to_hex(random_bytes(16));
        if (web_sessions_.size() >= 1024) {
            web_sessions_.clear();
            web_session_game_.clear();
        }
        web_sessions_[token] = account_id;
        web_session_game_[token] = "sfco";
        log("Combat Ops SVO: TicketLoginURI authenticated '" + account_name + "' (id " +
            std::to_string(account_id) + ")");
        return SfcoHttpReply::text(
            200, "text/xml",
            "<XML><SP_Login><status><id>20600</id></status><accountID>" + std::to_string(account_id) +
                "</accountID><userContext>" + xml_escape(user_ctx) + "</userContext></SP_Login></XML>",
            "sfco_sid=" + token + "; path=/");
    }

    auto& mstore = missions_for(gid);
    const char* route_prefix = (gid == "sfls") ? "/SFLS_SVML/" : "/SPYWARSGPS_SVML/";

    if (route == "/SPYWARSGPS_SVML/MissionListGet") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const auto acct = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0)));
        const std::int32_t ltype = to_i32_or(q, "MissionListType", 0);
        const std::uint32_t list_acct = (ltype == 3 || acct == 10) ? 10u : acct;
        auto list = mstore.get_list(list_acct, ltype);
        if (acct == 10 && (ltype == 0 || ltype == 3)) {
            for (const auto* m : mstore.all_official()) {
                if (std::find(list.begin(), list.end(), m) == list.end()) list.push_back(m);
            }
        }
        if ((acct == 10 || ltype == 3) && list.empty()) {
            if (ltype != 3) list = mstore.get_list(10, 3);
            if (list.empty()) list = mstore.all_official();
            if (list.empty()) list = mstore.get_popular(100);
        }
        log(std::string(game_label) + ": MissionListGet ok type=" + std::to_string(ltype) +
            " acct=" + std::to_string(acct) + " count=" + std::to_string(list.size()) +
            " peer=" + ipv4_text(peer_ip));
        std::ostringstream xml;
        xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            << "<XML><SpyWars type=\"MissionListGet\"><TransactionID>" << tx << "</TransactionID>";
        for (const auto* m : list) xml << format_mission_xml(*m);
        xml << "</SpyWars></XML>";
        return SfcoHttpReply::text(200, "text/xml", xml.str());
    }

    if (route == "/SPYWARSGPS_SVML/MissionListGetPopular") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const std::int32_t def_sz = (gid == "sfls") ? 50 : 25;
        std::size_t sz =
            static_cast<std::size_t>(std::clamp<std::int32_t>(to_i32_or(q, "Size", def_sz), 1, 100));
        if (gid == "sfls") sz = std::max<std::size_t>(sz, 50);
        const auto pop = mstore.get_popular(sz);
        log(std::string(game_label) + ": MissionListGetPopular ok count=" + std::to_string(pop.size()) +
            " peer=" + ipv4_text(peer_ip));
        std::ostringstream xml;
        xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            << "<XML><SpyWars type=\"MissionVoteGetTopList\"><TransactionID>" << tx << "</TransactionID>";
        for (const auto* m : pop) xml << format_mission_xml(*m);
        xml << "</SpyWars></XML>";
        return SfcoHttpReply::text(200, "text/xml", xml.str());
    }

    if (route == "/SPYWARSGPS_SVML/MissionListAdd" || route == "/SPYWARSGPS_SVML/MissionListRemove") {
        const bool add = (route.ends_with("Add"));
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const auto acct = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0)));
        const std::int32_t mid = to_i32_or(q, "MissionID", -1);
        const std::int32_t ltype = to_i32_or(q, "MissionListType", 0);
        if (mid > 0) {
            if (add) mstore.list_add(acct, ltype, mid);
            else mstore.list_remove(acct, ltype, mid);
        }
        const char* tag = add ? "MissionListAdd" : "MissionListRemove";
        return SfcoHttpReply::text(200, "text/xml",
                                   std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XML><SpyWars type=\"") +
                                       tag + "\"><TransactionID>" + std::to_string(tx) +
                                       "</TransactionID></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/MissionGetID") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const std::string hash = q.contains("MissionHash") ? q.at("MissionHash") : "";
        const auto* m = mstore.find_by_hash(hash);
        const std::int32_t mid = (m && !m->hidden) ? m->id : -1;
        return SfcoHttpReply::text(200, "text/xml",
                                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                                   "<XML><SpyWars type=\"MissionGetID\"><TransactionID>" +
                                       std::to_string(tx) + "</TransactionID><Mission><MissionID>" +
                                       std::to_string(mid) + "</MissionID></Mission></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/MissionGetMetadata") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const std::int32_t mid = to_i32_or(q, "MissionID", -1);
        const auto* m = mstore.find_visible_by_id(mid);
        std::ostringstream xml;
        xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            << "<XML><SpyWars type=\"MissionGetMetadata\"><TransactionID>" << tx << "</TransactionID>";
        if (m) xml << format_mission_xml(*m);
        else xml << "<Mission><MissionID>-1</MissionID></Mission>";
        xml << "</SpyWars></XML>";
        return SfcoHttpReply::text(200, "text/xml", xml.str());
    }

    auto parse_mid_from_fname = [](std::string_view fn) -> std::int32_t {
        if (fn.size() >= 2 && (fn[0] == 'm' || fn[0] == 'M')) {
            std::int32_t v = -1;
            auto [ptr, ec] = std::from_chars(fn.data() + 1, fn.data() + fn.size(), v);
            if (ec == std::errc{} && ptr == fn.data() + fn.size()) return v;
        }
        return -1;
    };

    if (route == "/SPYWARSGPS_SVML/MissionSubmit") {
        static constexpr std::string_view kKeys[] = {
            "TransactionID", "AccountID", "MissionName", "Theme", "CombatType", "Author", "Terrain", "MissionHash"};
        const auto q = parse_ordered_mission_query(req.query, kKeys);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const auto acct = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0)));
        const std::int32_t mid = mstore.reserve_or_update_submit(
            acct, q.contains("MissionName") ? q.at("MissionName") : "Mission", to_i32_or(q, "Theme", 0),
            to_i32_or(q, "CombatType", 0), q.contains("Author") ? q.at("Author") : "", to_i32_or(q, "Terrain", 0),
            q.contains("MissionHash") ? q.at("MissionHash") : "");
        char fname[24];
        std::snprintf(fname, sizeof fname, "m%06d", static_cast<int>(mid));
        const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
        const std::string upload_url =
            (gid == "sfls")
                ? ("http://" + host + ":" + std::to_string(pub_http) + std::string(route_prefix) + "upload_sfls")
                : ("http://" + host + ":" + std::to_string(pub_http) + "/SPYWARSGPS_SVML/upload?id=" +
                   std::to_string(mid));
        log(std::string(game_label) + ": MissionSubmit id=" + std::to_string(mid) + " acct=" + std::to_string(acct) +
            " host=" + host);
        return SfcoHttpReply::text(
            200, "text/xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<XML><SpyWars type=\"MissionUpload\" UploadServlet=\"" +
                upload_url + "\"><TransactionID>" + std::to_string(tx) +
                "</TransactionID><GeneratedUniqueFileName>" + fname + "</GeneratedUniqueFileName></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/upload" || route == "/SPYWARSGPS_SVML/upload_sfls") {
        if (req.method != "POST") return SfcoHttpReply::text(405, "text/xml", "<XML/>");
        auto& up_store = (route == "/SPYWARSGPS_SVML/upload_sfls") ? sfls_missions() : mstore;
        const auto q = split_simple_params(req.query, false);
        std::int32_t mid = to_i32_or(q, "id", -1);
        if (mid <= 0 && q.contains("fileName")) mid = parse_mid_from_fname(q.at("fileName"));
        if (mid <= 0 && q.contains("fileNameBeginsWith")) mid = parse_mid_from_fname(q.at("fileNameBeginsWith"));
        if (!up_store.store_upload_bytes(mid, req.body)) {
            log(std::string(game_label) + ": upload failed id=" + std::to_string(mid) + " status=400 bytes=" +
                std::to_string(req.body.size()) + " peer=" + ipv4_text(peer_ip) + " route=" + route);
            return SfcoHttpReply::text(
                400, "text/xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XML><status><id>-1</id></status></XML>");
        }
        log(std::string(game_label) + ": upload ok id=" + std::to_string(mid) + " status=200 bytes=" +
            std::to_string(req.body.size()));
        return SfcoHttpReply::text(
            200, "text/xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XML><status><id>20600</id></status></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/MissionInitMetadata") {
        static constexpr std::string_view kKeys[] = {
            "TransactionID", "MissionID",   "AccountID",   "MissionName", "Theme",
            "CombatType",    "Author",      "Terrain",     "MissionHash", "TimeOfDay",
            "Weather"};
        const auto q = parse_ordered_mission_query(req.query, kKeys);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const std::int32_t mid = to_i32_or(q, "MissionID", -1);
        mstore.init_metadata(
            mid, static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0))),
            q.contains("MissionName") ? q.at("MissionName") : "", to_i32_or(q, "Theme", 0),
            to_i32_or(q, "CombatType", 0), q.contains("Author") ? q.at("Author") : "", to_i32_or(q, "Terrain", 0),
            q.contains("MissionHash") ? q.at("MissionHash") : "", to_i32_or(q, "TimeOfDay", 0),
            to_i32_or(q, "Weather", 0));
        return SfcoHttpReply::text(200, "text/xml",
                                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                                   "<XML><SpyWars type=\"MissionInitMetadata\"><TransactionID>" +
                                       std::to_string(tx) + "</TransactionID></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/MissionGetRaw") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const std::int32_t mid = to_i32_or(q, "MissionID", -1);
        const auto* m = mstore.increment_download(mid);
        if (!m) {
            log(std::string(game_label) + ": MissionGetRaw miss id=" + std::to_string(mid) +
                " status=404 bytes=0 peer=" + ipv4_text(peer_ip) + " route=" + route);
            return SfcoHttpReply::text(200, "text/xml",
                                       "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                                       "<XML><SpyWars type=\"MissionGetRaw\"><TransactionID>" +
                                           std::to_string(tx) + "</TransactionID></SpyWars></XML>");
        }
        char fname[24];
        std::snprintf(fname, sizeof fname, "m%06d", static_cast<int>(m->id));
        const std::uint16_t pub_http = advertised_http_port_ ? advertised_http_port_ : http_port_;
        const char* dl_route = (gid == "sfls") ? "download_sfls" : "download";
        const std::string dl_url =
            "http://" + host + ":" + std::to_string(pub_http) + std::string(route_prefix) + dl_route;
        log(std::string(game_label) + ": MissionGetRaw ok id=" + std::to_string(m->id) + " status=200 bytes=" +
            std::to_string(m->raw_data.size()) + " host=" + host);
        return SfcoHttpReply::text(
            200, "text/xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<XML><SpyWars type=\"MissionGetRaw\" DownloadServlet=\"" +
                dl_url + "\" fileID=\"" + std::to_string(m->id) + "\" fileNameBeginsWith=\"" + fname +
                "\"><TransactionID>" + std::to_string(tx) + "</TransactionID><GeneratedUniqueFileName>" + fname +
                "</GeneratedUniqueFileName></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/download" || route == "/SPYWARSGPS_SVML/download_sfls") {
        auto& dl_store = (route == "/SPYWARSGPS_SVML/download_sfls") ? sfls_missions() : mstore;
        const auto q = split_simple_params(req.query, false);
        std::int32_t mid = to_i32_or(q, "fileID", -1);
        if (mid <= 0 && q.contains("fileNameBeginsWith")) mid = parse_mid_from_fname(q.at("fileNameBeginsWith"));
        const auto* m = dl_store.find_visible_by_id(mid);
        if (!m || m->raw_data.empty()) {
            log(std::string(game_label) + ": download miss fileID=" + std::to_string(mid) +
                " status=404 bytes=0 peer=" + ipv4_text(peer_ip) + " route=" + route);
            return SfcoHttpReply::text(404, "text/xml", "<XML/>");
        }
        SfcoHttpReply r;
        r.status = 200;
        r.content_type = "application/octet-stream";
        r.body = m->raw_data;
        log(std::string(game_label) + ": download ok fileID=" + std::to_string(mid) + " status=200 bytes=" +
            std::to_string(r.body.size()));
        return r;
    }

    if (route == "/SPYWARSGPS_SVML/MissionVoteGet") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        const auto acct = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(q, "AccountID", 0)));
        const std::int32_t mid = to_i32_or(q, "MissionID", -1);
        const std::int32_t rating = mstore.get_vote(acct, mid);
        return SfcoHttpReply::text(200, "text/xml",
                                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                                   "<XML><SpyWars type=\"MissionVoteGet\"><TransactionID>" +
                                       std::to_string(tx) + "</TransactionID><Rating>" + std::to_string(rating) +
                                       "</Rating></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/CellGetStats") {
        const auto q = split_simple_params(req.query, false);
        const std::int32_t tx = to_i32_or(q, "TransactionID", 0);
        std::int32_t raw_cell = to_i32_or(q, "CellD", 0);
        if (raw_cell <= 0) raw_cell = to_i32_or(q, "CellID", to_i32_or(q, "clanid", 0));
        const auto cell_id = static_cast<std::uint32_t>(std::max<std::int32_t>(0, raw_cell));
        OmegaServer::PspCellStatsView cs;
        cs.name = "Cell";
        if (server_ && cell_id != 0) cs = server_->psp_cell_stats(cell_id, gid);
        return SfcoHttpReply::text(
            200, "text/xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<XML><SpyWars type=\"CellGetStats\"><TransactionID>" +
                std::to_string(tx) + "</TransactionID><ClanName>" + xml_escape(cs.name.substr(0, 31)) +
                "</ClanName><Sabotage><PlayCount>" + std::to_string(cs.sabotage_plays) + "</PlayCount><WinCount>" +
                std::to_string(cs.sabotage_wins) + "</WinCount></Sabotage><Retrieval><PlayCount>" +
                std::to_string(cs.retrieval_plays) + "</PlayCount><WinCount>" + std::to_string(cs.retrieval_wins) +
                "</WinCount></Retrieval><TeamDeathmatch><PlayCount>" + std::to_string(cs.tdm_plays) +
                "</PlayCount><WinCount>" + std::to_string(cs.tdm_wins) + "</WinCount></TeamDeathmatch></SpyWars></XML>");
    }

    if (route == "/SPYWARSGPS_SVML/MissionVoteCast" || route == "/SPYWARSGPS_SVML/MissionPostStats" ||
        route == "/SPYWARSGPS_SVML/finishGame") {
        if (req.method != "POST") return SfcoHttpReply::text(405, "text/xml", "<XML/>");
        const std::string_view body_view(reinterpret_cast<const char*>(req.body.data()), req.body.size());
        const auto form = split_simple_params(body_view, true);
        if (route.ends_with("MissionVoteCast")) {
            const auto acct = static_cast<std::uint32_t>(std::max<std::int32_t>(0, to_i32_or(form, "AccountID", 0)));
            const std::int32_t mid = to_i32_or(form, "MissionID", -1);
            const std::int32_t rating = to_i32_or(form, "Rating", -1);
            if (mid > 0) mstore.cast_vote(acct, mid, rating);
        } else if (route.ends_with("MissionPostStats")) {
            const std::int32_t mid = to_i32_or(form, "MissionID", -1);
            if (mid > 0) {
                mstore.record_match_stats(mid, to_i32_or(form, "PlayTime", 0), to_i32_or(form, "WinningTeam", 0));
            }
        } else if (route.ends_with("finishGame")) {
            const std::int32_t mid = to_i32_or(form, "MissionID", -1);
            if (mid > 0) {
                mstore.record_match_stats(mid, to_i32_or(form, "PlayTime", 0), to_i32_or(form, "WinningTeam", 0));
            }
            if (server_) {
                auto rec_fn = [&] { server_->record_psp_finish_game(gid, cookie_acct, form); };
                if (data_guard_) data_guard_(rec_fn);
                else rec_fn();
            }
        }
        return SfcoHttpReply::text(
            200, "text/xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XML><status><id>20600</id></status></XML>");
    }

    log(std::string(game_label) + ": unknown route status=404 peer=" + ipv4_text(peer_ip) + " path=" + req.path);
    return SfcoHttpReply::text(404, "text/xml", "<XML/>");
}

}  // namespace omega::online
