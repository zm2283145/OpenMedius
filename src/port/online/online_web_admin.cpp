// PORT-ONLY (checkpoint 134web1): see online_web_admin.hpp (research/ONLINE_DEPLOY.md §14).
#include "online_web_admin.hpp"

#include "online_hash.hpp"
#include "online_stats.hpp"
#include "online_web_uya.hpp"
#include "online_web_uya_auth.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>

namespace omega::online {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& ch : out) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

bool is_tchar(unsigned char c) {
    return std::isalnum(c) || std::string_view("!#$%&'*+-.^_`|~").find(static_cast<char>(c)) != std::string_view::npos;
}

bool all_digits(std::string_view s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::string random_token(std::size_t bytes) { return to_hex(random_bytes(bytes)); }

bool same_text(std::string_view a, std::string_view b) {  // constant time in the content (lengths may differ)
    const Sha256Digest x = sha256(a), y = sha256(b);
    return equal_digest(x, y);
}

HttpResponse json_response(int status, std::string body) {
    HttpResponse r;
    r.status = status;
    r.body = std::move(body);
    return r;
}

HttpResponse error_json(int status, std::string_view error) {
    return json_response(status, JsonWriter().begin_object().key("ok").boolean(false).key("error").str(error).end_object().text());
}

// One line of admin_command text: control characters (a CR / LF would start another command nowhere, but the audit
// log is one line per command) become spaces, then trimmed and capped.
std::string one_line(std::string_view s, std::size_t max) {
    std::string out;
    for (const unsigned char c : s) out += (c < 0x20 || c == 0x7f) ? ' ' : static_cast<char>(c);
    const std::string_view t = trim(out);
    return std::string(t.substr(0, max));
}

// The policy file uses section lines as delimiters and trims trailing space.
// Accept only text that its existing parser can reload without changing it.
bool valid_policy_text(std::string_view s, std::size_t max, bool empty_ok) {
    if (s.size() > max || (!empty_ok && s.empty())) return false;
    if (!s.empty() && (std::isspace(static_cast<unsigned char>(s.front())) ||
                       std::isspace(static_cast<unsigned char>(s.back())))) return false;
    for (unsigned char c : s)
        if ((c < 0x20 && c != '\n') || c == 0x7f) return false;
    for (std::size_t pos = 0; pos <= s.size();) {
        const auto end = s.find('\n', pos);
        const auto line = trim(s.substr(pos, end == std::string_view::npos ? end : end - pos));
        if (line == "[usage]" || line == "[privacy]" || line == "[announcement]" ||
            line == "[discord_webhook]" || line == "[discord_card]")
            return false;
        if (end == std::string_view::npos) break;
        pos = end + 1;
    }
    return true;
}

std::string admin_text(std::string_view s) {
    std::string out;
    for (char c : s) {
        if (c == '\n') out += "\\n";
        else if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

bool valid_player_name(std::string_view s) {
    if (s.empty() || s.size() > kMaxAccountName) return false;
    return std::none_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; });
}

bool valid_account_target(std::string_view s) {
    if (s.empty() || s.size() > kMaxAccountName + 25) return false;
    return std::none_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; });
}

bool same_account_name(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

bool is_loopback_ip(std::uint32_t ip) { return (ip >> 24) == 127; }

std::optional<std::uint32_t> parse_ipv4_header(std::string_view text) {
    std::uint32_t out = 0;
    std::size_t pos = 0;
    for (int part = 0; part < 4; ++part) {
        const auto dot = text.find('.', pos);
        if ((part < 3 && dot == std::string_view::npos) || (part == 3 && dot != std::string_view::npos))
            return std::nullopt;
        const auto piece = text.substr(pos, dot == std::string_view::npos ? text.size() - pos : dot - pos);
        if (!all_digits(piece) || piece.size() > 3) return std::nullopt;
        const unsigned long octet = std::strtoul(std::string(piece).c_str(), nullptr, 10);
        if (octet > 255) return std::nullopt;
        out = (out << 8) | static_cast<std::uint32_t>(octet);
        pos = dot + 1;
    }
    return out;
}

std::string kind_name(ClientKind k) { return k == ClientKind::Original ? "original" : "port"; }

}  // namespace

// ---- HTTP -----------------------------------------------------------------------------------------------------------

const std::string* HttpRequest::header(std::string_view lower_name) const {
    for (const auto& [k, v] : headers)
        if (k == lower_name) return &v;
    return nullptr;
}

HttpParser::State HttpParser::feed(std::span<const std::uint8_t> bytes) {
    if (state_ != State::Incomplete) return state_;
    buf_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!head_done_) {
        // RFC 9112 2.2: empty lines before the request line are skipped.
        std::size_t lead = 0;
        while (buf_.compare(lead, 2, "\r\n") == 0) lead += 2;
        if (lead) buf_.erase(0, lead);
        const std::size_t end = buf_.find("\r\n\r\n");
        if (end == std::string::npos) {
            if (buf_.size() > kHttpMaxHeader) return fail(431);
            return state_;
        }
        if (end + 4 > kHttpMaxHeader) return fail(431);
        if (!parse_head(std::string_view(buf_).substr(0, end))) return state_;
        buf_.erase(0, end + 4);
        head_done_ = true;
    }
    if (buf_.size() < content_length_) return state_;
    req_.body = buf_.substr(0, content_length_);  // bytes after it (a pipelined request) are not read: one per connection
    buf_.clear();
    return state_ = State::Done;
}

bool HttpParser::parse_head(std::string_view head) {
    std::vector<std::string_view> lines;
    for (std::size_t pos = 0;;) {
        const std::size_t e = head.find("\r\n", pos);
        lines.push_back(head.substr(pos, e == std::string_view::npos ? std::string_view::npos : e - pos));
        if (e == std::string_view::npos) break;
        pos = e + 2;
    }
    for (const auto line : lines)
        for (const unsigned char c : line)
            if (c == '\r' || c == '\n' || c == 0) return fail(400), false;  // a bare CR / LF or a NUL
    // The request line: method SP target SP version.
    const std::string_view rl = lines[0];
    const std::size_t s1 = rl.find(' '), s2 = s1 == std::string_view::npos ? s1 : rl.find(' ', s1 + 1);
    if (s1 == std::string_view::npos || s2 == std::string_view::npos || rl.find(' ', s2 + 1) != std::string_view::npos)
        return fail(400), false;
    const std::string_view method = rl.substr(0, s1), target = rl.substr(s1 + 1, s2 - s1 - 1), version = rl.substr(s2 + 1);
    if (method.empty() || method.size() > 16 || !std::all_of(method.begin(), method.end(), [](char c) { return c >= 'A' && c <= 'Z'; }))
        return fail(400), false;
    if (target.empty() || target.size() > kHttpMaxTarget || target[0] != '/') return fail(target.size() > kHttpMaxTarget ? 431 : 400), false;
    for (const unsigned char c : target)
        if (c <= 0x20 || c >= 0x7f) return fail(400), false;
    if (version != "HTTP/1.1" && version != "HTTP/1.0") return fail(version.substr(0, 5) == "HTTP/" ? 505 : 400), false;
    req_.method.assign(method);
    req_.target.assign(target);
    req_.version.assign(version);
    const std::size_t q = target.find('?');
    req_.path.assign(target.substr(0, q));
    if (q != std::string_view::npos) req_.query.assign(target.substr(q + 1));
    if (lines.size() - 1 > kHttpMaxHeaders) return fail(431), false;
    bool have_length = false;
    for (std::size_t i = 1; i < lines.size(); ++i) {
        const std::string_view line = lines[i];
        if (line.empty() || line[0] == ' ' || line[0] == '\t') return fail(400), false;  // obs-fold
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return fail(400), false;
        const std::string_view name = line.substr(0, colon);
        if (!std::all_of(name.begin(), name.end(), [](char c) { return is_tchar(static_cast<unsigned char>(c)); }))
            return fail(400), false;  // includes whitespace before the colon (RFC 9112 5.1)
        const std::string key = lower(name);
        const std::string value(trim(line.substr(colon + 1)));
        if (key == "transfer-encoding") return fail(501), false;
        if (key == "content-length") {
            if (!all_digits(value) || value.size() > 9) return fail(400), false;
            const std::size_t n = static_cast<std::size_t>(std::strtoul(value.c_str(), nullptr, 10));
            if (have_length && n != content_length_) return fail(400), false;
            have_length = true;
            content_length_ = n;
            if (n > max_body_) return fail(413), false;
        }
        req_.headers.emplace_back(key, value);
    }
    if (req_.version == "HTTP/1.1" && !req_.header("host")) return fail(400), false;
    return true;
}

std::string_view http_reason(int status) {
    switch (status) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Content Too Large";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default: return "Unknown";
    }
}

std::vector<std::uint8_t> HttpResponse::bytes(bool head_only) const {
    std::string out = "HTTP/1.1 " + std::to_string(status) + " " + std::string(http_reason(status)) + "\r\n";
    out += "Content-Type: " + content_type + "\r\n";
    out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    out += "Connection: close\r\n"
           "Cache-Control: no-store\r\n"
           "X-Content-Type-Options: nosniff\r\n"
           "X-Frame-Options: DENY\r\n"
           "Referrer-Policy: no-referrer\r\n";
    for (const auto& [k, v] : headers) out += k + ": " + v + "\r\n";
    out += "\r\n";
    if (!head_only) out += body;
    return {out.begin(), out.end()};
}

std::string url_decode(std::string_view text, bool plus_is_space, bool* ok) {
    std::string out;
    bool good = true;
    auto hexval = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '+' && plus_is_space) {
            out += ' ';
        } else if (c == '%') {
            const int h = i + 2 < text.size() ? hexval(text[i + 1]) : -1;
            const int l = i + 2 < text.size() ? hexval(text[i + 2]) : -1;
            if (h < 0 || l < 0) {
                good = false;
                break;
            }
            out += static_cast<char>(h * 16 + l);
            i += 2;
        } else {
            out += c;
        }
    }
    if (ok) *ok = good;
    return good ? out : std::string();
}

std::map<std::string, std::string> parse_form(std::string_view text, bool* ok) {
    std::map<std::string, std::string> out;
    bool good = true;
    std::size_t pos = 0;
    while (pos <= text.size() && !text.empty()) {
        const std::size_t amp = text.find('&', pos);
        const std::string_view pair = text.substr(pos, amp == std::string_view::npos ? std::string_view::npos : amp - pos);
        if (!pair.empty()) {
            const std::size_t eq = pair.find('=');
            bool k_ok = false, v_ok = true;
            const std::string k = url_decode(pair.substr(0, eq), true, &k_ok);
            std::string v;
            if (eq != std::string_view::npos) v = url_decode(pair.substr(eq + 1), true, &v_ok);
            if (!k_ok || !v_ok) good = false;
            else out[k] = std::move(v);
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    if (ok) *ok = good;
    return out;
}

std::string cookie_value(std::string_view header, std::string_view name) {
    std::size_t pos = 0;
    while (pos < header.size()) {
        const std::size_t semi = header.find(';', pos);
        const std::string_view item = trim(header.substr(pos, semi == std::string_view::npos ? std::string_view::npos : semi - pos));
        const std::size_t eq = item.find('=');
        if (eq != std::string_view::npos && item.substr(0, eq) == name) return std::string(item.substr(eq + 1));
        if (semi == std::string_view::npos) break;
        pos = semi + 1;
    }
    return {};
}

std::string json_escape(std::string_view text) {
    std::string out = "\"";
    for (const unsigned char c : text) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == 0x7f) {
            char b[8];
            std::snprintf(b, sizeof b, "\\u%04x", c);
            out += b;
        } else {
            out += static_cast<char>(c);
        }
    }
    return out + "\"";
}

void JsonWriter::comma() {
    if (after_key_) {
        after_key_ = false;
        return;
    }
    if (!first_.empty()) {
        if (!first_.back()) out_ += ',';
        first_.back() = false;
    }
}
JsonWriter& JsonWriter::begin_object() {
    comma();
    out_ += '{';
    first_.push_back(true);
    return *this;
}
JsonWriter& JsonWriter::end_object() {
    first_.pop_back();
    out_ += '}';
    return *this;
}
JsonWriter& JsonWriter::begin_array() {
    comma();
    out_ += '[';
    first_.push_back(true);
    return *this;
}
JsonWriter& JsonWriter::end_array() {
    first_.pop_back();
    out_ += ']';
    return *this;
}
JsonWriter& JsonWriter::key(std::string_view k) {
    comma();
    out_ += json_escape(k);
    out_ += ':';
    after_key_ = true;
    return *this;
}
JsonWriter& JsonWriter::str(std::string_view v) {
    comma();
    out_ += json_escape(v);
    return *this;
}
JsonWriter& JsonWriter::boolean(bool v) {
    comma();
    out_ += v ? "true" : "false";
    return *this;
}
JsonWriter& JsonWriter::null() {
    comma();
    out_ += "null";
    return *this;
}
JsonWriter& JsonWriter::real(double v) {
    comma();
    char b[32];
    std::snprintf(b, sizeof b, "%.3f", v);
    out_ += b;
    return *this;
}

// ---- Configuration --------------------------------------------------------------------------------------------------

bool is_loopback_bind(std::string_view bind) {
    if (bind == "localhost") return true;  // omega_server's sockets are IPv4: no ::1
    // 127.0.0.0/8 as exactly four dotted decimal parts
    std::vector<std::string_view> parts;
    for (std::size_t pos = 0;;) {
        const std::size_t dot = bind.find('.', pos);
        parts.push_back(bind.substr(pos, dot == std::string_view::npos ? std::string_view::npos : dot - pos));
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    if (parts.size() != 4) return false;
    for (const auto p : parts)
        if (!all_digits(p) || p.size() > 3 || std::strtoul(std::string(p).c_str(), nullptr, 10) > 255) return false;
    return parts[0] == "127";
}

void apply_web_admin_config(const std::map<std::string, std::string>& extra, WebAdminConfig& cfg) {
    if (auto it = extra.find("web_admin"); it != extra.end()) {
        const std::string v = lower(it->second);
        if (v == "1" || v == "on" || v == "true" || v == "yes") cfg.enabled = true;
        else if (v == "0" || v == "off" || v == "false" || v == "no") cfg.enabled = false;
        else throw std::runtime_error("bad web_admin '" + it->second + "' (0 or 1)");
    }
    if (auto it = extra.find("web_port"); it != extra.end()) {
        if (!all_digits(it->second) || std::strtoul(it->second.c_str(), nullptr, 10) > 65535)
            throw std::runtime_error("bad web_port '" + it->second + "'");
        cfg.port = static_cast<std::uint16_t>(std::strtoul(it->second.c_str(), nullptr, 10));
    }
    if (auto it = extra.find("web_bind"); it != extra.end()) cfg.bind = it->second;
    if (auto it = extra.find("web_session_idle"); it != extra.end()) {
        const auto d = parse_ban_duration(it->second);
        if (!d || *d == kBanForever || *d < 60) throw std::runtime_error("bad web_session_idle '" + it->second + "' (60 s or more)");
        cfg.session_idle = *d;
    }
    if (auto it = extra.find("web_api_only"); it != extra.end()) {
        if (it->second != "0" && it->second != "1") throw std::runtime_error("bad web_api_only (0 or 1)");
        cfg.api_only = it->second == "1";
    }
    if (!is_loopback_bind(cfg.bind))
        throw std::runtime_error("web_bind " + cfg.bind +
                                 " is not a loopback address: this version of the web admin serves plain HTTP on "
                                 "loopback only (reach it over an SSH tunnel; ONLINE_DEPLOY.md 14)");
}

// ---- The web admin --------------------------------------------------------------------------------------------------

WebAdmin::WebAdmin(WebAdminConfig cfg, SendFn send, CloseFn close, LogFn log, ClockFn clock)
    : cfg_(std::move(cfg)), send_(std::move(send)), close_(std::move(close)), log_(std::move(log)), clock_(std::move(clock)) {}

void WebAdmin::attach(OmegaServer* server) {
    if (server == server_) return;
    server_ = server;
    ++attach_serial_;
    sessions_.clear();  // a restart signs everybody out (the sessions name admins of the old server's stores)
    std::vector<std::uint32_t> waiting;
    for (auto& [id, c] : conns_)
        if (c.waiting) waiting.push_back(id);
    for (const auto id : waiting) {
        Conn& c = conns_.at(id);
        finish(id, c.serial, error_json(503, "the server restarted; sign in again"));
    }
}

void WebAdmin::note_log(const std::string& line) {
    std::lock_guard<std::mutex> lock(log_mutex_);
    log_lines_.emplace_back(++log_seq_, line);
    while (log_lines_.size() > cfg_.log_lines) log_lines_.pop_front();
}

void WebAdmin::on_connect(std::uint32_t conn, std::uint32_t peer_ip) {
    if (conns_.size() >= cfg_.max_connections) {
        if (log_) log_("web admin: connection from " + ipv4_text(peer_ip) + " closed (max " + std::to_string(cfg_.max_connections) + " open)");
        if (close_) close_(conn);
        return;
    }
    Conn c;
    c.ip = peer_ip;
    c.opened = clock_ ? clock_() : 0;
    c.serial = next_serial_++;
    conns_.emplace(conn, std::move(c));
}

void WebAdmin::on_disconnect(std::uint32_t conn) { conns_.erase(conn); }

void WebAdmin::finish(std::uint32_t conn, std::uint64_t serial, const HttpResponse& r) {
    auto it = conns_.find(conn);
    if (it == conns_.end() || it->second.serial != serial) return;  // gone meanwhile
    const bool head = it->second.head;
    conns_.erase(it);
    if (send_) send_(conn, r.bytes(head));
    if (close_) close_(conn);
}

void WebAdmin::on_bytes(std::uint32_t conn, std::span<const std::uint8_t> bytes) {
    auto it = conns_.find(conn);
    if (it == conns_.end() || it->second.waiting) return;
    Conn& c = it->second;
    const auto state = c.parser.feed(bytes);
    if (state == HttpParser::State::Incomplete) return;
    const std::uint64_t serial = c.serial;
    if (state == HttpParser::State::Error) {
        finish(conn, serial, error_json(c.parser.error_status(), http_reason(c.parser.error_status())));
        return;
    }
    c.waiting = true;
    c.head = c.parser.request().method == "HEAD";
    const HttpRequest req = c.parser.request();
    handle(req, c.ip, [this, conn, serial](HttpResponse r) { finish(conn, serial, r); });
}

void WebAdmin::tick() {
    const std::uint64_t now = clock_ ? clock_() : 0;
    std::vector<std::pair<std::uint32_t, std::uint64_t>> late;
    for (const auto& [id, c] : conns_)
        if (now >= c.opened + (c.waiting ? 3 * cfg_.request_timeout : cfg_.request_timeout)) late.emplace_back(id, c.serial);
    for (const auto& [id, serial] : late) finish(id, serial, error_json(408, "request timeout"));
    for (auto it = sessions_.begin(); it != sessions_.end();)
        if (now >= it->second.last + cfg_.session_idle || now >= it->second.created + cfg_.session_max) {
            if (log_) log_("web admin: session of " + it->second.who + " expired");
            it = sessions_.erase(it);
        } else {
            ++it;
        }
}

bool WebAdmin::host_allowed(const HttpRequest& req) const {
    // DNS rebinding: a page of another site whose name resolves to 127.0.0.1 sends its own Host; only the loopback
    // names with this port are answered.
    const std::string* host = req.header("host");
    if (!host) return false;  // HTTP/1.0 without Host too
    const std::string port = ":" + std::to_string(cfg_.port);
    const std::string h = lower(*host);
    for (const char* name : {"127.0.0.1", "localhost"})
        if (h == std::string(name) + port) return true;
    return h == lower(cfg_.bind) + port;  // another loopback address the operator bound
}

WebAdmin::Session* WebAdmin::session_of(const HttpRequest& req) {
    const std::string* cookie = req.header("cookie");
    if (!cookie) return nullptr;
    const std::string token = cookie_value(*cookie, kCookie);
    if (token.size() != 64) return nullptr;
    auto it = sessions_.find(token);
    if (it == sessions_.end()) return nullptr;
    const std::uint64_t now = clock_ ? clock_() : 0;
    if (now >= it->second.last + cfg_.session_idle || now >= it->second.created + cfg_.session_max) {
        sessions_.erase(it);
        return nullptr;
    }
    if (it->second.account_id) {
        const auto* a = server_ ? server_->accounts_view().find(it->second.account_id) : nullptr;
        if (!a || (!a->admin && !a->moderator && a->mod_games.empty()) || a->banned_at(now)) {
            sessions_.erase(it);
            return nullptr;
        }
        it->second.role = a->admin ? "admin" : (a->moderator ? "moderator" : "game_moderator");
        it->second.mod_games = it->second.role == "game_moderator" ? a->mod_games : std::set<std::string>{};
    }
    it->second.last = now;
    return &it->second;
}

void WebAdmin::handle(const HttpRequest& req, std::uint32_t peer_ip, std::function<void(HttpResponse)> respond) {
    if (!host_allowed(req)) return respond(error_json(403, "bad Host header (use http://127.0.0.1:" + std::to_string(cfg_.port) + "/)"));
    std::uint32_t client_ip = peer_ip;
    if (const std::string* real = req.header("x-real-ip")) {
        if (!is_loopback_ip(peer_ip)) return respond(error_json(403, "untrusted forwarded address"));
        const auto parsed = parse_ipv4_header(trim(*real));
        if (!parsed) return respond(error_json(400, "bad forwarded address"));
        client_ip = *parsed;
    }
    const bool get = req.method == "GET" || req.method == "HEAD";
    const bool post = req.method == "POST";
    if (!get && !post) {
        HttpResponse r = error_json(405, "method not allowed");
        r.headers.emplace_back("Allow", "GET, HEAD, POST");
        return respond(r);
    }
    if (cfg_.api_only && !req.path.starts_with("/api/")) return respond(error_json(404, "not found"));
    if (req.path == "/" || req.path == "/index.html") {
        if (!get) return respond(error_json(405, "method not allowed"));
        const std::string nonce = random_token(16);
        HttpResponse r;
        r.content_type = "text/html; charset=utf-8";
        r.body = page(nonce);
        r.headers.emplace_back("Content-Security-Policy",
                               "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce +
                                   "'; connect-src 'self'; img-src 'self' data: https: http:; form-action 'self'; "
                                   "frame-ancestors 'none'; base-uri 'none'");
        return respond(r);
    }
    if (!server_) return respond(error_json(503, "the server is not running"));
    if (post) {
        // A cross-site form cannot set this header, and a cross-site script that sets it needs a CORS preflight this
        // server never grants; with the Origin check and the SameSite=Strict cookie, the CSRF token below is the
        // third and main defence.
        const std::string* marker = req.header("x-omega-admin");
        if (!marker || *marker != "1") return respond(error_json(403, "missing X-Omega-Admin header"));
        if (const std::string* origin = req.header("origin"); origin && lower(*origin) != "http://" + lower(*req.header("host")))
            return respond(error_json(403, "cross-origin request refused"));
        const std::string* type = req.header("content-type");
        if (!type || lower(*type).rfind("application/x-www-form-urlencoded", 0) != 0)
            return respond(error_json(400, "form body expected (application/x-www-form-urlencoded)"));
    }
    bool form_ok = true;
    const auto form = post ? parse_form(req.body, &form_ok) : std::map<std::string, std::string>{};
    if (!form_ok) return respond(error_json(400, "bad form body"));
    const std::uint64_t now = clock_ ? clock_() : 0;

    if (req.path == "/api/login") {
        if (!post) return respond(error_json(405, "POST expected"));
        auto it_name = form.find("name"), it_pw = form.find("password"), it_totp = form.find("totp");
        const std::string name = it_name == form.end() ? "" : std::string(trim(it_name->second));
        const std::string password = it_pw == form.end() ? "" : it_pw->second;
        const std::string totp = it_totp == form.end() ? "" : std::string(trim(it_totp->second));
        if (password.empty() || password.size() > 256 || name.size() > kMaxAccountName || totp.size() > 16)
            return respond(error_json(400, "name (empty: the admin token) and password expected"));
        const std::uint64_t serial = attach_serial_;
        server_->admin_sign_in(client_ip, name, password, [this, serial, client_ip, respond, name](OmegaServer::AdminSignIn r) {
            if (serial != attach_serial_) return;  // a restart meanwhile (attach answered it)
            if (!r.ok) {
                JsonWriter w;
                w.begin_object().key("ok").boolean(false).key("mfa_required").boolean(r.mfa_required)
                    .key("error").str(r.error.empty() ? "denied" : r.error).end_object();
                return respond(json_response(403, w.text()));
            }
            const std::uint64_t at = clock_ ? clock_() : 0;
            while (sessions_.size() >= cfg_.max_sessions) {
                auto oldest = std::min_element(sessions_.begin(), sessions_.end(),
                                               [](const auto& a, const auto& b) { return a.second.last < b.second.last; });
                sessions_.erase(oldest);
            }
            Session s;
            s.who = r.who;
            s.role = r.role.empty() ? "admin" : r.role;
            if (s.role == "game_moderator") s.mod_games = std::move(r.mod_games);
            bool mfa_enabled = false;
            if (!name.empty()) {
                if (const auto* a = server_->accounts_view().find(r.who)) {
                    s.account_id = a->id;
                    mfa_enabled = !a->totp_secret.empty();
                } else return respond(error_json(403, "account deleted"));
            }
            s.csrf = random_token(32);
            s.ip = client_ip;
            s.created = s.last = at;
            const std::string token = random_token(32);
            HttpResponse out = json_response(
                200, JsonWriter().begin_object().key("ok").boolean(true).key("who").str(s.who).key("role").str(s.role)
                         .key("account_id").num(s.account_id).key("mfa_enabled").boolean(mfa_enabled)
                         .key("csrf").str(s.csrf).end_object().text());
            out.headers.emplace_back("Set-Cookie", std::string(kCookie) + "=" + token + "; Path=/; HttpOnly; SameSite=Strict");
            if (log_) log_("web admin: " + s.who + " (" + s.role + ") signed in from " + ipv4_text(client_ip));
            sessions_.emplace(token, std::move(s));
            respond(out);
        }, totp);
        return;
    }
    Session* s = session_of(req);
    if (req.path == "/api/session") {
        if (!get) return respond(error_json(405, "GET expected"));
        JsonWriter w;
        w.begin_object().key("signed_in").boolean(s != nullptr);
        if (s) {
            bool mfa_enabled = false;
            if (s->account_id) {
                if (const auto* a = server_->accounts_view().find(s->account_id)) mfa_enabled = !a->totp_secret.empty();
            }
            w.key("who").str(s->who).key("role").str(s->role).key("account_id").num(s->account_id)
                .key("mfa_enabled").boolean(mfa_enabled).key("csrf").str(s->csrf);
        }
        w.key("server").str(server_->config().server_name).end_object();
        return respond(json_response(200, w.text()));
    }
    if (req.path != "/api/status" && req.path != "/api/accounts" && req.path != "/api/log" &&
        req.path != "/api/sfco/missions" && req.path != "/api/sfco/missions/export" &&
        req.path != "/api/logout" && req.path != "/api/action")
        return respond(error_json(404, "not found"));
    if (!s) return respond(error_json(401, "sign in first"));
    if (post) {
        const auto it = form.find("csrf");
        const std::string* header = req.header("x-csrf-token");
        const std::string token = header ? *header : it != form.end() ? it->second : std::string();
        if (token.empty() || !same_text(token, s->csrf)) return respond(error_json(403, "bad CSRF token"));
    }
    if (req.path == "/api/status") {
        if (!get) return respond(error_json(405, "GET expected"));
        return respond(json_response(200, status_json(s->role == "admin", s->mod_games)));
    }
    if (req.path == "/api/sfco/missions") {
        if (!get) return respond(error_json(405, "GET expected"));
        bool ok = true;
        const auto q = parse_form(req.query, &ok);
        if (!ok) return respond(error_json(400, "bad mission query"));
        const std::string mgame = (q.contains("game") && lower(trim(q.at("game"))) == "sfls") ? "sfls" : "sfco";
        if (!s->mod_games.empty() && !s->mod_games.contains(mgame))
            return respond(error_json(403, "game is outside your moderator scope"));
        const std::string search = q.contains("q") ? std::string(trim(q.at("q"))) : std::string{};
        const std::string filter = q.contains("filter") ? lower(trim(q.at("filter"))) : std::string{};
        if (search.size() > 64 || filter.size() > 24) return respond(error_json(400, "bad mission query"));
        return respond(json_response(200, sfco_missions_json(search, filter, mgame)));
    }
    if (req.path == "/api/sfco/missions/export") {
        if (!get) return respond(error_json(405, "GET expected"));
        bool ok = true;
        const auto q = parse_form(req.query, &ok);
        if (!ok) return respond(error_json(400, "bad export query"));
        const std::string mgame = (q.contains("game") && lower(trim(q.at("game"))) == "sfls") ? "sfls" : "sfco";
        if (!s->mod_games.empty() && !s->mod_games.contains(mgame))
            return respond(error_json(403, "game is outside your moderator scope"));
        const auto& mstore = (mgame == "sfls") ? server_->sfls_missions_view() : server_->sfco_missions_view();
        std::optional<std::int32_t> target_id;
        if (const auto it = q.find("id"); it != q.end() && !it->second.empty()) {
            if (!all_digits(it->second) || it->second.size() > 9) return respond(error_json(400, "bad mission id"));
            const long v = std::strtol(it->second.c_str(), nullptr, 10);
            if (v <= 0) return respond(error_json(400, "bad mission id"));
            target_id = static_cast<std::int32_t>(v);
        }
        const bool want_raw = q.contains("raw") && q.at("raw") == "1";
        if (want_raw) {
            if (!target_id) return respond(error_json(400, "raw export requires an id"));
            const auto* m = mstore.find_by_id(*target_id);
            if (!m || m->raw_data.empty()) return respond(error_json(404, "mission not found"));
            HttpResponse r;
            r.status = 200;
            r.content_type = "application/octet-stream";
            r.headers.emplace_back("Content-Disposition",
                                   "attachment; filename=\"" + mgame + "_mission_" + std::to_string(*target_id) + ".encb\"");
            r.body.assign(reinterpret_cast<const char*>(m->raw_data.data()), m->raw_data.size());
            return respond(r);
        }
        const auto exported = mstore.export_json(target_id);
        if (!exported) return respond(error_json(404, "mission not found"));
        HttpResponse r = json_response(200, *exported);
        const std::string filename =
            target_id ? (mgame + "_mission_" + std::to_string(*target_id) + ".json") : (mgame + "_missions_export.json");
        r.headers.emplace_back("Content-Disposition", "attachment; filename=\"" + filename + "\"");
        return respond(r);
    }
    if (req.path == "/api/accounts") {
        if (!get) return respond(error_json(405, "GET expected"));
        bool ok = true;
        const auto q = parse_form(req.query, &ok);
        if (!ok) return respond(error_json(400, "bad account query"));
        const auto value = [&](const char* key) {
            const auto it = q.find(key);
            return it == q.end() ? std::string() : it->second;
        };
        const std::string search = std::string(trim(value("q"))), game = value("game");
        if (!s->mod_games.empty() && !game.empty() && !s->mod_games.contains(game))
            return respond(error_json(403, "game is outside your moderator scope"));
        const std::string page_text = value("page"), limit_text = value("limit");
        if (search.size() > 64 || game.size() > 24 || (!page_text.empty() && (!all_digits(page_text) || page_text.size() > 7)) ||
            (!limit_text.empty() && (!all_digits(limit_text) || limit_text.size() > 2)))
            return respond(error_json(400, "bad account query"));
        const std::size_t page = page_text.empty() ? 0 : static_cast<std::size_t>(std::strtoul(page_text.c_str(), nullptr, 10));
        const std::size_t limit = limit_text.empty() ? 25 : static_cast<std::size_t>(std::strtoul(limit_text.c_str(), nullptr, 10));
        if (page > 1000000 || limit < 1 || limit > 50) return respond(error_json(400, "bad account page or limit"));
        return respond(json_response(200, accounts_json(search, game, page, limit, s->mod_games)));
    }
    if (req.path == "/api/log") {
        if (!get) return respond(error_json(405, "GET expected"));
        if (!s->mod_games.empty()) return respond(error_json(403, "server logs require a global staff role"));
        bool ok = true;
        const auto q = parse_form(req.query, &ok);
        std::uint64_t after = 0;
        if (auto it = q.find("after"); it != q.end() && all_digits(it->second) && it->second.size() < 19)
            after = std::strtoull(it->second.c_str(), nullptr, 10);
        return respond(json_response(200, log_json(after)));
    }
    if (!post) return respond(error_json(405, "POST expected"));
    if (req.path == "/api/logout") {
        const std::string who = s->who;
        for (auto it = sessions_.begin(); it != sessions_.end(); ++it)
            if (&it->second == s) {
                sessions_.erase(it);
                break;
            }
        if (log_) log_("web admin: " + who + " signed out");
        HttpResponse r = json_response(200, "{\"ok\":true}");
        r.headers.emplace_back("Set-Cookie", std::string(kCookie) + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
        return respond(r);
    }
    // /api/action
    bool ok = false;
    int status = 200;
    const std::string out = action(form, *s, &ok, &status);
    (void)now;
    JsonWriter w;
    w.begin_object().key("ok").boolean(ok).key("output").str(out);
    if (ok && form.count("action") && form.at("action") == "mfa_setup") {
        const std::string uri = "otpauth://totp/OmegaStrain:" + s->who + "?secret=" + out + "&issuer=OmegaStrain";
        w.key("uri").str(uri).key("qr_path").str(totp_qr_path(uri));
    }
    w.end_object();
    return respond(json_response(status, w.text()));
}

// The action's admin command line, run through OmegaServer::admin_command (the console's and `omega_server admin`'s
// code path) as "web:<who>": the audit lines name the admin.
std::string WebAdmin::action(const std::map<std::string, std::string>& form, const Session& s, bool* ok, int* status) {
    const std::string& who = s.who;
    const bool is_admin = (s.role == "admin");
    auto field = [&](const char* k) {
        const auto it = form.find(k);
        return it == form.end() ? std::string() : it->second;
    };
    const std::string act = field("action");
    std::string line;
    const std::string name = std::string(trim(field("name")));
    const std::string text = one_line(field("text"), 200);
    const std::string reason = one_line(field("reason"), 120);
    auto bad = [&](const std::string& why) {
        *ok = false;
        *status = 400;
        return why;
    };
    auto forbidden = [&](const std::string& why) {
        *ok = false;
        *status = 403;
        return why;
    };
    const auto native_game = [&](std::string_view game) {
        return !game.empty() && server_->find_game_module(game);
    };
    if (!s.mod_games.empty()) {
        if (act == "close" || act == "game_chat") {
            const auto world = field("world");
            if (world.empty() || world.size() > 9 || !all_digits(world)) return bad("valid world ID required");
            const auto room = server_->games().find(static_cast<std::uint32_t>(std::strtoul(world.c_str(), nullptr, 10)));
            if (room == server_->games().end() ||
                !s.mod_games.contains(server_->game_id_for_app(room->second.app_id)))
                return forbidden("room is outside your moderator scope");
        } else if (act == "kick" || act == "message") {
            const auto* target = server_->accounts_view().find(name);
            if (!target || target->admin || target->moderator) return forbidden("target is outside your moderator scope");
            bool found = false;
            for (const auto& player : server_->admin_sessions()) {
                if (player.account_id != target->id) continue;
                if (!s.mod_games.contains(player.game_id)) return forbidden("target is outside your moderator scope");
                found = true;
            }
            if (!found) return forbidden("target is outside your moderator scope");
        } else if (act == "sfco_mission") {
            const std::string mgame = (lower(trim(field("game"))) == "sfls") ? "sfls" : "sfco";
            if (!s.mod_games.contains(mgame))
                return forbidden("mission moderation requires " + mgame + " moderator scope");
        } else if (act != "mfa_setup" && act != "mfa_enable" && act != "mfa_disable") {
            return forbidden("action requires a global staff role");
        }
    }
    if (!is_admin && (act == "delete_account" || act == "shutdown" || act == "restart" || act == "cancel" ||
                      act == "dnas" || act == "policy_text" || act == "policy_announcement" ||
                      act == "outbreak_motd" ||
                      act == "discord" || act == "set_role" || act == "clear_mfa" ||
                      act == "game_module" || act == "user_game" || act == "mod_game" ||
                      act == "uya_menu" || act == "uya_reset_stale" || act == "uya_kick" ||
                      act == "uya_message" || act == "uya_close_game")) {
        return forbidden(act + ": admin role required");
    }
    if (act == "uya_menu" || act == "uya_reset_stale" || act == "uya_kick" ||
        act == "uya_message" || act == "uya_close_game") {
        namespace uya = web_uya;
        const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
        const bool legacy_uya = (env_dir && *env_dir);
        if (!legacy_uya) {
            if (act == "uya_menu") {
                const auto part = field("part"), title = field("title"), body = field("body");
                if ((part != "eula" && part != "announcement") || !form.count("title") || !form.count("body"))
                    return bad("Expected a UYA menu part, title and body.");
                const bool eula = part == "eula";
                if (!uya::valid_pair(title, body, eula))
                    return bad("Use printable ASCII, with line breaks only in the body. The title, separator and body must fit " +
                               std::string(eula ? "255" : "998") + " bytes.");
                std::string cur_eula = server_->config().uya_usage_policy;
                if (cur_eula.empty()) {
                    cur_eula = std::string(uya::menu_defaults[0]) + "\n" + std::string(uya::menu_defaults[1]);
                }
                std::string cur_ann = server_->config().uya_announcements.empty()
                                          ? (std::string(uya::menu_defaults[2]) + "\n\n" + std::string(uya::menu_defaults[3]))
                                          : server_->config().uya_announcements.front();
                if (eula) {
                    cur_eula = title.empty() ? body : (title + "\n" + body);
                } else {
                    cur_ann = title.empty() ? body : (title + "\n\n" + body);
                }
                server_->set_uya_policy(cur_eula, std::vector<std::string>{cur_ann}, "web:" + who);
                *ok = true;
                *status = 200;
                return "Saved UYA " + part + " to native OmegaServer policy.";
            }
            if (act == "uya_close_game") {
                const auto wid = uya::account_id(field("world_id"));
                if (!wid) return bad("Expected a positive decimal UYA world ID.");
                const auto git = server_->games().find(*wid);
                if (git == server_->games().end() || server_->game_id_for_app(git->second.app_id) != "rcuya")
                    return bad("No open UYA match with that world ID.");
                const std::string out = server_->admin_command("close " + std::to_string(*wid), "web:" + who);
                *ok = out.rfind("close:", 0) != 0;
                *status = *ok ? 200 : 400;
                return out;
            }
            const auto account = uya::account_id(field("account_id"));
            if (!account) return bad("Expected a positive decimal UYA account ID.");
            const Account* target = server_->accounts_view().find(*account);
            if (!target) return bad("No UYA account with that ID.");
            if (act == "uya_kick" || act == "uya_reset_stale") {
                const std::string r = reason.empty() ? (act == "uya_reset_stale" ? "session reset" : "") : reason;
                const std::string out = server_->admin_command("kick " + target->name + (r.empty() ? "" : (" " + r)), "web:" + who);
                *ok = out.rfind("kick:", 0) != 0;
                *status = *ok ? 200 : 400;
                return out;
            }
            if (act == "uya_message") {
                const std::string msg_text = one_line(field("text"), 200);
                if (msg_text.empty()) return bad("Enter a printable ASCII message up to 200 characters.");
                const std::string out = server_->admin_command("msg " + target->name + " " + msg_text, "web:" + who);
                *ok = out.rfind("msg:", 0) != 0;
                *status = *ok ? 200 : 400;
                return out;
            }
        }
        const auto dir = uya::directory();
        auto unavailable = [&](const char* why) {
            *status = 503;
            return why;
        };
        if (!uya::local_directory(dir)) return unavailable("UYA control storage is unavailable.");
        if (act == "uya_menu") {
            const auto part = field("part"), title = field("title"), body = field("body");
            if ((part != "eula" && part != "announcement") || !form.count("title") || !form.count("body"))
                return bad("Expected a UYA menu part, title and body.");
            const bool eula = part == "eula";
            if (!uya::valid_pair(title, body, eula))
                return bad("Use printable ASCII, with line breaks only in the body. The title, separator and body must fit " +
                           std::string(eula ? "255" : "998") + " bytes.");
            auto menu = uya::load_menu(dir);
            if (!menu) return unavailable("UYA menu file cannot be read. No changes were made.");
            try {
                uya::write_menu(dir, *menu, eula ? 0 : 2, title, body);
            } catch (const std::runtime_error&) {
                return unavailable("UYA menu could not be saved.");
            }
            if (log_) log_("web:" + who + " saved UYA " + part);
            *ok = true;
            return "Saved UYA " + part + ". Horizon reads it on the next menu request.";
        }
        const auto snapshot = uya::load_snapshot(dir);
        if (!snapshot) return unavailable("UYA connection snapshot is unavailable or too old.");
        if (act == "uya_close_game") {
            const auto wid = uya::account_id(field("world_id"));
            if (!wid) return bad("Expected a positive decimal Horizon world ID.");
            const auto git = std::find_if(snapshot->games.begin(), snapshot->games.end(),
                                          [&](const auto& g) { return g.world_id == *wid; });
            if (git == snapshot->games.end()) return bad("No open UYA match with that world ID in the current snapshot.");
            if (!uya::write_control_request(dir, *wid, ".close")) return unavailable("Could not queue the UYA match close request.");
            if (log_) log_("web:" + who + " queued UYA match close for world " + std::to_string(*wid));
            *ok = true;
            *status = 202;
            return "Match close queued for UYA world " + std::to_string(*wid) + ".";
        }
        const auto account = uya::account_id(field("account_id"));
        if (!account) return bad("Expected a positive decimal Horizon account ID.");
        const auto player = std::find_if(snapshot->players.begin(), snapshot->players.end(),
                                         [&](const auto& p) { return p.id == *account; });
        if (player == snapshot->players.end())
            return bad("Only a player in the current Horizon snapshot can be targeted.");
        if (act == "uya_kick") {
            const std::string reason = std::string(trim(field("reason")));
            if (!uya::write_control_request(dir, *account, ".kick", reason))
                return unavailable("Could not queue the UYA kick request.");
            if (log_) log_("web:" + who + " queued UYA kick for account " + std::to_string(*account));
            *ok = true;
            *status = 202;
            return "Disconnect queued for UYA player " + player->name + ".";
        }
        if (act == "uya_message") {
            const std::string text = std::string(trim(field("text")));
            if (text.empty() || text.size() > 200) return bad("Enter a printable ASCII message up to 200 characters.");
            if (player->stale) return bad("Cannot send an in-game message to a stale session.");
            if (!uya::write_control_request(dir, *account, ".msg", text))
                return unavailable("Could not queue the UYA message.");
            if (log_) log_("web:" + who + " queued UYA message for account " + std::to_string(*account));
            *ok = true;
            *status = 202;
            return "Message queued for UYA player " + player->name + ".";
        }
        if (!player->stale)
            return bad("Only a stale connection in the current Horizon snapshot can be reset.");
        const auto reset = uya::queue_reset(dir, *account);
        if (reset == uya::Reset::failed) return unavailable("Could not queue the UYA reset request.");
        if (reset == uya::Reset::queued && log_) log_("web:" + who + " queued UYA stale reset for account " + std::to_string(*account));
        *ok = true;
        *status = 202;
        return reset == uya::Reset::pending ? "A reset request is already queued. Horizon still needs to verify it."
                                          : "Reset request queued. Horizon will check the connection again before acting.";
    }
    auto resolve_target_account = [&]() -> std::pair<const Account*, std::string> {
        const std::string aid_s = std::string(trim(field("account_id")));
        if (!aid_s.empty() && all_digits(aid_s) && aid_s.size() <= 10) {
            const auto aid = std::strtoull(aid_s.c_str(), nullptr, 10);
            if (aid > 0 && aid < UINT32_MAX) {
                const Account* t = server_->accounts_view().find(static_cast<std::uint32_t>(aid));
                return {t, "#" + std::to_string(aid)};
            }
        }
        const std::string tgame = lower(trim(field("target_game")));
        if (!tgame.empty()) {
            const Account* t = server_->accounts_view().find(name, tgame);
            return {t, t ? ("#" + std::to_string(t->id)) : (name + "@" + tgame)};
        }
        if (name.front() == '#' && name.size() > 1 && all_digits(name.substr(1)) && name.size() <= 11) {
            const auto aid = std::strtoull(name.substr(1).c_str(), nullptr, 10);
            if (aid > 0 && aid < UINT32_MAX) return {server_->accounts_view().find(static_cast<std::uint32_t>(aid)), name};
        }
        if (const std::size_t at = name.rfind('@'); at != std::string::npos && at > 0 && at + 1 < name.size()) {
            const std::string gpart = name.substr(at + 1);
            if (gpart == "all" || native_game(gpart)) {
                const Account* t = server_->accounts_view().find_exact_game(name.substr(0, at), gpart);
                return {t, name};
            }
        }
        const Account* t = server_->accounts_view().find(name);
        return {t, name};
    };
    if (act == "create_account") {
        const std::string password = field("password");
        std::string role = lower(trim(field("role")));
        const std::string game_id = lower(trim(field("game_id")));
        if (role.empty()) role = "player";
        const bool is_game_mod = role.rfind("mod:", 0) == 0 && role.size() > 4;
        if (!valid_player_name(name) || !AccountStore::valid_password(password))
            return bad("create_account: valid name (1..31 chars) and password (1..64 chars, no spaces) expected");
        if (role != "player" && role != "moderator" && role != "admin" && !is_game_mod)
            return bad("create_account: role must be player, moderator, admin, or mod:<game_id>");
        if ((!game_id.empty() && game_id != "all" && !native_game(game_id)) ||
            (is_game_mod && !native_game(role.substr(4))))
            return bad("select a current native game module");
        if (!is_admin && role != "player")
            return forbidden("create_account: moderators can only create player accounts");
        const std::string create_cmd =
            "create " + name + " " + password + (game_id.empty() ? std::string{} : (" " + game_id));
        const std::string out = server_->admin_command(create_cmd, "web:" + who);
        if (out.rfind("created ", 0) != 0) {
            *ok = false;
            *status = 400;
            return out;
        }
        const std::string target_spec = [&]() -> std::string {
            const std::string eff = game_id.empty() ? "sfos" : game_id;
            if (const Account* created = server_->accounts_view().find_exact_game(name, eff))
                return "#" + std::to_string(created->id);
            return name;
        }();
        if (is_game_mod) {
            const std::string mod_gid = role.substr(4);
            const std::string r_out = server_->admin_command("modgame " + target_spec + " " + mod_gid, "web:" + who);
            *ok = true;
            *status = 200;
            return out + " (" + r_out + ")";
        } else if (role != "player") {
            const std::string r_out = server_->admin_command(
                std::string(role == "admin" ? "admin " : "moderator ") + target_spec + " on", "web:" + who);
            *ok = true;
            *status = 200;
            return out + " (" + r_out + ")";
        }
        *ok = true;
        *status = 200;
        return out;
    } else if (act == "set_password") {
        const std::string password = field("password");
        const auto [target, target_spec] = resolve_target_account();
        if ((!target && !valid_account_target(name)) || !AccountStore::valid_password(password))
            return bad("set_password: valid name and password (1..64 chars, no spaces) expected");
        if (!target) return bad("set_password: no account '" + name + "'");
        if (!is_admin && (target->admin || target->moderator) && !same_account_name(target->name, who))
            return forbidden("set_password: moderators can only reset player passwords (or their own)");
        line = "password " + target_spec + " " + password;
    } else if (act == "set_role" || act == "mod_game") {
        std::string role = act == "mod_game" ? "game_moderator" : lower(trim(field("role")));
        std::string game = lower(trim(field("game_id")));
        if (role.starts_with("mod:")) { game = role.substr(4); role = "game_moderator"; }
        if (act == "mod_game" && (game == "none" || game == "clear")) role = "player";
        const auto [target, target_spec] = resolve_target_account();
        (void)target_spec;
        if (!target && !valid_account_target(name)) return bad("set_role: valid name expected");
        if (!target) return bad("No such account.");
        std::string failure;
        if (!server_->set_account_staff_role(target->id, role, game, "web:" + who, failure)) return bad(failure);
        *ok = true;
        return "Saved role for " + target->name + (role == "game_moderator" ? " (" + game + " only)." : ".");
    } else if (act == "user_game") {
        const std::string gid = lower(trim(field("game_id")));
        const auto [target, target_spec] = resolve_target_account();
        if ((!target && !valid_account_target(name)) || (gid != "all" && !native_game(gid)))
            return bad("select a valid account and native game module");
        line = "usergame " + target_spec + " " + gid;
    } else if (act == "game_module") {
        const std::string op = lower(trim(field("operation")));
        const std::string gid = lower(trim(field("game_id")));
        if (gid.empty() || gid.size() > 24) return bad("game_module: valid game_id expected");
        if (op == "set_status") {
            const std::string st = lower(trim(field("status")));
            if (st != "online" && st != "maintenance" && st != "disabled")
                return bad("game_module: status must be online, maintenance, or disabled");
            line = "gamemodule status " + gid + " " + st;
        } else if (op == "start" || op == "stop" || op == "shutdown" || op == "restart") {
            line = "gamemodule " + std::string(op == "shutdown" ? "stop" : op) + " " + gid;
        } else if (op == "drain") {
            line = "gamemodule drain " + gid;
        } else if (op == "set_pool") {
            const std::string pmode = lower(trim(field("pool_mode")));
            const std::string pend = std::string(trim(field("pool_endpoint")));
            if (pmode != "local" && pmode != "remote") return bad("game_module: pool_mode must be local or remote");
            line = "gamemodule pool " + gid + " " + pmode + (pend.empty() ? "" : (" " + pend));
        } else if (op == "set_separate_users") {
            const std::string sep = std::string(trim(field("separate_users")));
            line = "gamemodule separate_users " + gid + " " + (sep == "0" || sep == "false" || sep == "off" ? "0" : "1");
        } else if (op == "set_webhook") {
            if (gid != "sfos") return bad("Only the Omega Strain module supports a match webhook.");
            const std::string url = std::string(trim(field("url")));
            line = "gamemodule webhook " + gid + " " + (url.empty() ? "clear" : url);
        } else if (op == "add") {
            const std::string apps = std::string(trim(field("app_ids")));
            const std::string gname = one_line(field("title"), 80);
            if (apps.empty() || gname.empty()) return bad("game_module: app_ids and title expected");
            line = "gamemodule add " + gid + " " + apps + " " + gname;
        } else {
            return bad("game_module: unknown operation '" + op + "'");
        }
    } else if (act == "clear_mfa") {
        const auto [target, target_spec] = resolve_target_account();
        if (!target && !valid_account_target(name)) return bad("clear_mfa: valid name expected");
        line = "mfa " + target_spec + " off";
    } else if (act == "mfa_setup") {
        if (s.account_id == 0)
            return bad("mfa_setup: sign in with a named account first (MFA cannot be attached to the shared admin token)");
        const std::string secret = to_base32(random_bytes(20));
        *ok = true;
        *status = 200;
        return secret;
    } else if (act == "mfa_enable") {
        if (s.account_id == 0) return bad("mfa_enable: sign in with a named account first");
        const std::string secret = std::string(trim(field("secret")));
        const std::string code = std::string(trim(field("code")));
        std::string err;
        if (!server_->account_enable_mfa(s.account_id, secret, code, &err))
            return bad("mfa_enable: " + err);
        *ok = true;
        *status = 200;
        return "MFA enabled for " + who;
    } else if (act == "mfa_disable") {
        if (s.account_id == 0) return bad("mfa_disable: sign in with a named account first");
        const std::string code = std::string(trim(field("code")));
        std::string err;
        if (!server_->account_disable_mfa(s.account_id, code, &err))
            return bad("mfa_disable: " + err);
        *ok = true;
        *status = 200;
        return "MFA disabled for " + who;
    } else if (act == "delete_account") {
        const auto id_text = field("account_id");
        if (!valid_player_name(name) || field("confirm_name") != name || !all_digits(id_text) || id_text.size() > 10)
            return bad("delete_account: exact name and account id confirmation required");
        const auto id = std::strtoull(id_text.c_str(), nullptr, 10);
        if (!id || id >= UINT32_MAX) return bad("delete_account: invalid account id");
        const auto result = server_->delete_account(static_cast<std::uint32_t>(id), name, who);
        *ok = result.rfind("delete_account:", 0) != 0;
        *status = *ok ? 200 : 400;
        return result;
    } else if (act == "announce") {
        if (text.empty()) return bad("announce: text expected");
        line = "broadcast " + text;
    } else if (act == "message") {
        const auto [target, target_spec] = resolve_target_account();
        if ((!target && !valid_account_target(name)) || text.empty()) return bad("message: name and text expected");
        line = "msg " + (target ? target_spec : name) + " " + text;
    } else if (act == "kick") {
        const auto [target, target_spec] = resolve_target_account();
        if (!target && !valid_account_target(name)) return bad("kick: name expected");
        if (!is_admin) {
            if (target && (target->admin || target->moderator))
                return forbidden("kick: moderators cannot kick admin or moderator accounts");
        }
        line = "kick " + (target ? target_spec : name) + (reason.empty() ? "" : " " + reason);
    } else if (act == "ban") {
        const auto [target, target_spec] = resolve_target_account();
        if (!is_admin) {
            if (target && (target->admin || target->moderator))
                return forbidden("ban: moderators cannot ban admin or moderator accounts");
        }
        std::string duration = std::string(trim(field("duration")));
        if (duration.empty()) {
            const std::string until_str = std::string(trim(field("until")));
            const std::string hours_str = std::string(trim(field("hours")));
            const std::string mins_str = std::string(trim(field("minutes")));
            const std::string secs_str = std::string(trim(field("seconds")));
            const std::string unit = std::string(trim(field("unit")));
            const std::string amount = std::string(trim(field("amount")));
            if (!until_str.empty() && all_digits(until_str) && until_str.size() <= 12) {
                const std::uint64_t until_ts = std::strtoull(until_str.c_str(), nullptr, 10);
                const std::uint64_t now_ts = clock_ ? clock_() : 0;
                if (until_ts > now_ts) duration = std::to_string(until_ts - now_ts) + "s";
            } else if (!hours_str.empty() || !mins_str.empty() || !secs_str.empty()) {
                auto parse_u64 = [](const std::string& s, bool* valid) -> std::uint64_t {
                    if (s.empty()) return 0;
                    if (!all_digits(s) || s.size() > 8) { *valid = false; return 0; }
                    return std::strtoull(s.c_str(), nullptr, 10);
                };
                bool valid = true;
                const std::uint64_t h = parse_u64(hours_str, &valid);
                const std::uint64_t m = parse_u64(mins_str, &valid);
                const std::uint64_t sc = parse_u64(secs_str, &valid);
                const std::uint64_t total = h * 3600ull + m * 60ull + sc;
                if (valid && total > 0) duration = std::to_string(total) + "s";
            } else if (!unit.empty() || !amount.empty()) {
                duration = (unit == "indefinite" || unit == "perm" || unit == "permanent" || unit == "forever")
                               ? "indefinite"
                               : (amount + unit);
            }
        }
        if (!target && !valid_account_target(name)) return bad("ban: name expected");
        if (!parse_ban_duration(duration))
            return bad("ban: duration expected (hours/minutes/seconds, return date, or indefinite)");
        line = "ban " + target_spec + " " + duration + (reason.empty() ? "" : " " + reason);
    } else if (act == "unban") {
        const auto [target, target_spec] = resolve_target_account();
        if (!target && !valid_account_target(name)) return bad("unban: name expected");
        line = "unban " + target_spec;
    } else if (act == "close") {
        const std::string world = std::string(trim(field("world")));
        if (!all_digits(world) || world.size() > 9) return bad("close: world id expected");
        line = "close " + world;
    } else if (act == "game_chat") {
        const std::string world = std::string(trim(field("world")));
        const std::string text = one_line(field("text"), 100);
        if (!all_digits(world) || world.size() > 9 || text.empty())
            return bad("game_chat: world id and message text expected");
        const std::string sender_opt = one_line(field("sender"), 24);
        const std::string name_col = std::string(trim(field("name_color")));
        const std::string text_col = std::string(trim(field("text_color")));
        if (!sender_opt.empty() || !name_col.empty() || !text_col.empty()) {
            const auto w_id = static_cast<std::uint32_t>(std::strtoul(world.c_str(), nullptr, 10));
            const std::string snd = sender_opt.empty() ? "Admin" : sender_opt;
            std::string err;
            if (!server_->send_match_chat(w_id, snd, text, &err, name_col, text_col)) {
                *ok = false;
                *status = 200;
                return "gamechat: " + err;
            }
            *ok = true;
            *status = 200;
            return "sent HUD message to world " + world;
        }
        line = "gamechat " + world + " " + text;
    } else if (act == "shutdown" || act == "restart") {
        const std::string when = std::string(trim(field("seconds")));
        const auto d = when == "now" ? std::optional<std::uint64_t>(0) : parse_ban_duration(when);
        if (!d || *d == kBanForever || *d > 86400) return bad(act + ": seconds expected (now, 0 .. 86400, 30s, 5m)");
        line = act + " " + (when == "now" ? std::string("now") : std::to_string(*d)) + (reason.empty() ? "" : " " + reason);
    } else if (act == "cancel") {
        line = "shutdown cancel";
    } else if (act == "dnas") {
        const std::string op = field("operation");
        if (op != "status" && op != "start" && op != "stop" && op != "restart")
            return bad("dnas: status, start, stop or restart expected");
        line = "dnas " + op;
    } else if (act == "policy_text") {
        const std::string part = field("part");
        const std::string value = field("value");
        if (part != "usage" && part != "privacy") return bad("policy: usage or privacy expected");
        if (!valid_policy_text(value, 8192, part == "privacy"))
            return bad("policy: text is empty, too long, contains controls or a section delimiter, or has boundary whitespace");
        line = part == "privacy" && value.empty() ? "policy privacy clear" :
               "policy " + part + " -- " + admin_text(value);
    } else if (act == "policy_announcement") {
        const std::string op = field("operation");
        const std::string index = field("index");
        if (op == "add" || op == "set") {
            const std::string value = field("value");
            if (!valid_policy_text(value, 2048, false))
                return bad("announcement: text is empty, too long, contains controls or a section delimiter, or has boundary whitespace");
            if (op == "set" && (!all_digits(index) || index.empty() || index.size() > 9 || index == "0"))
                return bad("announcement: index expected");
            line = "announce " + op + (op == "set" ? " " + index : "") + " " + admin_text(value);
        } else if (op == "del") {
            if (!all_digits(index) || index.empty() || index.size() > 9 || index == "0")
                return bad("announcement: index expected");
            line = "announce del " + index;
        } else if (op == "clear") {
            line = "announce clear";
        } else {
            return bad("announcement: add, set, del or clear expected");
        }
    } else if (act == "outbreak_motd") {
        const std::string gid = lower(trim(field("game_id")));
        const std::string value = field("value");
        if (gid != "reobf1" && gid != "reobf2") return bad("outbreak_motd: reobf1 or reobf2 expected");
        if (value.empty() || value.size() > 2048) return bad("outbreak_motd: text must be 1..2048 bytes");
        if (!server_->set_outbreak_motd(gid, value)) return bad("outbreak_motd: failed");
        if (log_) log_("web admin: outbreak_motd " + gid);
        JsonWriter ok;
        ok.begin_object().key("ok").boolean(true).key("message").str("Outbreak MOTD updated for " + gid).end_object();
        return ok.text();
    } else if (act == "discord") {
        const std::string gid = field("game_id").empty() ? std::string("sfos") : std::string(trim(field("game_id")));
        if (!server_->find_game_module(gid))
            return bad("discord: unknown game module '" + one_line(gid, 32) + "'");
        const std::string mod_pfx = (gid == "sfos") ? std::string("discord ") : ("discord mod " + gid + " ");
        const std::string op = std::string(trim(field("operation")));
        if (op == "set" || op == "add") {
            const std::string url = std::string(trim(field("url")));
            const auto parsed_urls = parse_discord_webhook_list(url);
            if (parsed_urls.empty())
                return bad("discord: valid https://discord.com/api/webhooks/<id>/<token> URL expected");
            line = mod_pfx + op + " " + join_discord_webhook_list(parsed_urls);
        } else if (op == "remove") {
            const std::string target = std::string(trim(field("url").empty() ? field("index") : field("url")));
            if (target.empty())
                return bad("discord: webhook URL or index expected");
            line = mod_pfx + "remove " + target;
        } else if (op == "clear") {
            line = mod_pfx + "clear";
        } else if (op == "test") {
            const std::string spec = std::string(trim(field("spec")));
            if (!spec.empty()) {
                ServerConfig::DiscordCardConfig parsed;
                if (!parse_module_discord_card_config(gid, spec, parsed))
                    return bad("discord: valid card layout specification expected");
                server_->admin_command(mod_pfx + "card " + format_discord_card_config(parsed), "web:" + who);
            }
            const std::string pst = std::string(trim(field("preview_state")));
            const std::string preg = std::string(trim(field("preview_region")));
            const std::string pmis = std::string(trim(field("preview_mission")));
            const std::string pflt = std::string(trim(field("preview_filter")));
            if (!pst.empty() && (pst == "open" || pst == "full" || pst == "progress" || pst == "in_progress" || pst == "ended") &&
                (preg == "us" || preg == "pal" || preg == "jp") && all_digits(pmis)) {
                line = mod_pfx + "test " + pst + " " + preg + " " + pmis + (all_digits(pflt) ? (" " + pflt) : " 0");
            } else {
                line = mod_pfx + "test";
            }
        } else if (op == "set_card") {
            const std::string spec = std::string(trim(field("spec")));
            ServerConfig::DiscordCardConfig parsed;
            if (spec.empty() || !parse_module_discord_card_config(gid, spec, parsed))
                return bad("discord: valid card layout specification expected");
            line = mod_pfx + "card " + format_discord_card_config(parsed);
        } else if (op == "reset_card") {
            line = mod_pfx + "card reset";
        } else {
            return bad("discord: set, add, remove, clear, test, set_card, or reset_card expected");
        }
    } else if (act == "sfos_region") {
        if (!is_admin) return forbidden("sfos_region: administrator required");
        const std::string rid_str = std::string(trim(field("region_id")));
        const std::string op = std::string(trim(field("operation")));
        if (!all_digits(rid_str) || rid_str.empty())
            return bad("sfos_region: region_id (1..8) expected");
        const int rid = std::atoi(rid_str.c_str());
        if (rid < kLocationUsa || rid > kLocationFuntuna)
            return bad("sfos_region: region_id must be 1..8");
        if (op != "enable" && op != "disable" && op != "shutdown" && op != "restart")
            return bad("sfos_region: operation must be enable, disable, shutdown, or restart");
        line = "region " + std::to_string(rid) + " " + op;
    } else if (act == "sfos_region_fix") {
        if (!is_admin) return forbidden("sfos_region_fix: administrator required");
        const std::string rid_str = std::string(trim(field("region_id")));
        const std::string fix_id = std::string(trim(field("fix_id")));
        const std::string en_str = std::string(trim(field("enabled")));
        if (!all_digits(rid_str) || rid_str.empty())
            return bad("sfos_region_fix: region_id (1..8) expected");
        const int rid = std::atoi(rid_str.c_str());
        if (rid < kLocationUsa || rid > kLocationFuntuna)
            return bad("sfos_region_fix: region_id must be 1..8");
        if (fix_id != "tokyo_hazmat" && fix_id != "carthage3_swat" && fix_id != "ukraine_ivankov" &&
            fix_id != "audio_dialogue")
            return bad("sfos_region_fix: unknown fix_id");
        const bool on = (en_str == "1" || en_str == "true" || en_str == "on");
        line = "region " + std::to_string(rid) + " fix " + fix_id + " " + (on ? "1" : "0");
    } else if (act == "sfco_mission") {
        const std::string op = lower(trim(field("operation")));
        const std::string mgame = (lower(trim(field("game"))) == "sfls") ? "sfls" : "sfco";
        const std::string mcmd = (mgame == "sfls") ? "sfls_missions" : "sfco_missions";
        auto& mstore = (mgame == "sfls") ? server_->sfls_missions() : server_->sfco_missions();
        const char* mlabel = (mgame == "sfls") ? "Logan's Shadow" : "Combat Ops";
        if (op == "hide" || op == "unhide" || op == "delete" || op == "inappropriate" || op == "feature") {
            const std::string mid_str = std::string(trim(field("mission_id")));
            if (mid_str.empty() || mid_str.size() > 9 || !all_digits(mid_str))
                return bad("sfco_mission: positive mission_id expected");
            if (op == "inappropriate" || op == "feature") {
                const std::string en = lower(trim(field("enabled")));
                const bool on = (en == "1" || en == "true" || en == "on");
                line = mcmd + " " + op + " " + mid_str + " " + (on ? "on" : "off");
            } else {
                line = mcmd + " " + op + " " + mid_str;
            }
        } else if (op == "import_json") {
            const std::string bundle = field("bundle");
            if (bundle.empty()) return bad("sfco_mission: JSON bundle expected");
            std::optional<std::uint32_t> override_owner;
            const std::string owner_str = std::string(trim(field("owner_account")));
            if (!owner_str.empty()) {
                if (!all_digits(owner_str) || owner_str.size() > 9) return bad("sfco_mission: invalid owner_account");
                override_owner = static_cast<std::uint32_t>(std::strtoul(owner_str.c_str(), nullptr, 10));
            }
            std::optional<bool> override_featured;
            const std::string feat_str = lower(trim(field("featured")));
            if (!feat_str.empty()) override_featured = (feat_str == "1" || feat_str == "true" || feat_str == "on");
            std::string err;
            const auto ids = mstore.import_json(bundle, override_owner, override_featured, &err);
            if (ids.empty()) return bad("sfco_mission: " + (err.empty() ? std::string("import failed") : err));
            if (log_) log_("admin web:" + who + ": imported " + std::to_string(ids.size()) + " " + mlabel + " mission(s)");
            *ok = true;
            *status = 200;
            std::string msg = "Imported " + std::to_string(ids.size()) + " mission(s):";
            for (std::int32_t mid : ids) msg += " #" + std::to_string(mid);
            return msg;
        } else if (op == "import_raw") {
            const std::string raw_b64 = field("raw_base64");
            const auto decoded = SfcoMissionStore::decode_base64(raw_b64);
            if (!decoded || decoded->empty()) return bad("sfco_mission: valid base64 mission binary expected");
            auto int_field = [&](const char* k, std::int32_t def_val) -> std::int32_t {
                const std::string s = std::string(trim(field(k)));
                if (s.empty()) return def_val;
                char* end = nullptr;
                const long v = std::strtol(s.c_str(), &end, 10);
                return (end && *end == '\0') ? static_cast<std::int32_t>(v) : def_val;
            };
            SfcoMissionStore::ImportSpec spec;
            spec.raw_data = std::move(*decoded);
            spec.owner_account = static_cast<std::uint32_t>(std::max<std::int32_t>(0, int_field("owner_account", 10)));
            spec.name = one_line(field("mission_name"), 31);
            spec.author = one_line(field("author"), 15);
            spec.hash = std::string(trim(field("hash")));
            spec.theme = int_field("theme", 0);
            spec.combat_type = int_field("combat_type", 0);
            spec.terrain = int_field("terrain", 0);
            spec.time_of_day = int_field("time_of_day", 0);
            spec.weather = int_field("weather", 0);
            const std::string feat_s = lower(trim(field("featured")));
            const std::string new_s = lower(trim(field("newest")));
            const std::string hid_s = lower(trim(field("hidden")));
            spec.featured = feat_s.empty() ? (spec.owner_account == 10) : (feat_s == "1" || feat_s == "true" || feat_s == "on");
            spec.newest = new_s.empty() ? true : (new_s == "1" || new_s == "true" || new_s == "on");
            spec.hidden = (hid_s == "1" || hid_s == "true" || hid_s == "on");
            std::string err;
            const std::int32_t mid = mstore.import_mission(std::move(spec), &err);
            if (mid <= 0) return bad("sfco_mission: " + (err.empty() ? std::string("import failed") : err));
            if (log_) log_("admin web:" + who + ": imported " + mlabel + " mission #" + std::to_string(mid));
            *ok = true;
            *status = 200;
            return "Imported mission #" + std::to_string(mid);
        } else {
            return bad("sfco_mission: unknown operation '" + op + "'");
        }
    } else {
        return bad("unknown action '" + one_line(act, 32) + "'");
    }
    const std::string cmd = line.substr(0, line.find(' '));
    const std::string out = server_->admin_command(line, "web:" + who);
    // admin_command's refusals start with the command's name and a colon ("kick: 'x' is not online"), or are these.
    *ok = !(out.rfind(cmd + ":", 0) == 0 || out.rfind("msg:", 0) == 0 || out.rfind("unknown or incomplete", 0) == 0 ||
            out == "nothing to cancel");
    *status = 200;
    return out;
}

std::string WebAdmin::log_json(std::uint64_t after) const {
    JsonWriter w;
    w.begin_object();
    std::lock_guard<std::mutex> lock(log_mutex_);
    w.key("next").num(log_seq_).key("lines").begin_array();
    std::size_t n = 0;
    for (const auto& [seq, line] : log_lines_) {
        if (seq <= after) continue;
        if (++n > 300) break;
        w.begin_object().key("seq").num(seq).key("text").str(line).end_object();
    }
    w.end_array().end_object();
    return w.text();
}

std::string WebAdmin::accounts_json(std::string_view search, std::string_view game, std::size_t page, std::size_t limit,
                                   const std::set<std::string>& scope) const {
    const std::string needle = lower(search);
    std::vector<const Account*> matches;
    for (const auto& a : server_->accounts_view().accounts()) {
        const std::string_view eff_game = a.effective_game();
        if ((scope.empty() || scope.contains(std::string(eff_game))) &&
            (game.empty() || (game == "all" ? a.game_id == "all" : game == eff_game)) &&
            (needle.empty() || lower(a.name).find(needle) != std::string::npos)) {
            matches.push_back(&a);
        }
    }
    std::sort(matches.begin(), matches.end(), [](const Account* a, const Account* b) {
        return a->id < b->id || (a->id == b->id && a->name < b->name);
    });
    const std::size_t first = std::min(page * limit, matches.size());
    const std::size_t end = first + std::min(limit, matches.size() - first);
    const std::uint64_t now = clock_ ? clock_() : 0;
    JsonWriter w;
    w.begin_object().key("query").str(search).key("game_id").str(game).key("page").num(page).key("limit").num(limit)
        .key("total").num(matches.size()).key("accounts").begin_array();
    for (std::size_t i = first; i < end; ++i) {
        const Account& a = *matches[i];
        std::string role = a.admin ? "admin" : (a.moderator ? "moderator" : "player");
        if (role == "player" && !a.mod_games.empty()) role = "mod:" + *a.mod_games.begin();
        w.begin_object().key("id").num(a.id).key("name").str(a.name).key("created").num(a.created)
            .key("game_id").str(a.game_id.empty() ? "sfos" : a.game_id)
            .key("admin").boolean(a.admin).key("moderator").boolean(a.moderator).key("role").str(role)
            .key("mod_games").begin_array();
        for (const auto& mg : a.mod_games) w.str(mg);
        w.end_array()
            .key("mfa").boolean(!a.totp_secret.empty()).key("banned").boolean(a.banned_at(now));
        if (a.ban_until == kBanForever) w.key("ban_until").null();
        else w.key("ban_until").num(a.ban_until);
        w.key("ban_reason").str(a.ban_reason.substr(0, 256));
        if (const auto pst = server_->psp_player_stats(a.id)) {
            w.key("psp_stats").begin_object()
                .key("level").num(pst->level).key("games").num(pst->games)
                .key("wins").num(pst->wins).key("losses").num(pst->losses)
                .key("kills").num(pst->kills).key("deaths").num(pst->deaths)
                .key("headshots").num(pst->headshots).end_object();
        }
        w.end_object();
    }
    w.end_array().end_object();
    return w.text();
}

std::string WebAdmin::sfco_missions_json(std::string_view search, std::string_view filter,
                                         std::string_view game) const {
    const std::string mgame = (game == "sfls") ? "sfls" : "sfco";
    const auto& store = (mgame == "sfls") ? server_->sfls_missions_view() : server_->sfco_missions_view();
    const std::string needle = lower(search);
    std::vector<const SfcoMissionStore::Mission*> items;
    for (const auto* m : store.all_missions()) {
        const bool feat = store.is_featured(m->id);
        const int reports = m->inappropriate_report_count();
        if (filter == "visible" && m->hidden) continue;
        if (filter == "hidden" && !m->hidden) continue;
        if (filter == "flagged" && m->is_inappropriate == 0 && reports == 0) continue;
        if (filter == "featured" && !feat) continue;
        if (!needle.empty()) {
            const std::string id_str = std::to_string(m->id);
            if (lower(m->name).find(needle) == std::string::npos &&
                lower(m->author).find(needle) == std::string::npos &&
                lower(m->hash).find(needle) == std::string::npos &&
                id_str.find(needle) == std::string::npos) {
                continue;
            }
        }
        items.push_back(m);
    }
    JsonWriter w;
    w.begin_object().key("game_id").str(mgame).key("total").num(items.size()).key("missions").begin_array();
    for (const auto* m : items) {
        const std::string author = (m->owner_account == 10 && m->author.empty()) ? "SCE" : m->author;
        w.begin_object()
            .key("id").num(m->id)
            .key("name").str(m->name)
            .key("author").str(author)
            .key("owner_account").num(m->owner_account)
            .key("hash").str(m->hash)
            .key("theme").num(m->theme)
            .key("combat_type").num(m->combat_type)
            .key("terrain").num(m->terrain)
            .key("time_of_day").num(m->time_of_day)
            .key("weather").num(m->weather)
            .key("is_inappropriate").num(m->is_inappropriate)
            .key("hidden").boolean(m->hidden)
            .key("featured").boolean(store.is_featured(m->id))
            .key("newest").boolean(store.is_newest(m->id))
            .key("star_votes").num(m->star_vote_count())
            .key("average_rating").real(m->average_rating())
            .key("inappropriate_reports").num(m->inappropriate_report_count())
            .key("downloads").num(m->downloads)
            .key("plays").num(m->plays)
            .key("total_play_minutes").num(m->total_play_minutes)
            .key("team_a_wins").num(m->team_a_wins)
            .key("team_b_wins").num(m->team_b_wins)
            .key("raw_size").num(m->raw_data.size())
            .end_object();
    }
    w.end_array().end_object();
    return w.text();
}

namespace {

web_uya::Menu native_uya_menu(const OmegaServer& srv) {
    web_uya::Menu menu;
    for (std::size_t i = 0; i < web_uya::menu_keys.size(); ++i) menu.text[i] = std::string(web_uya::menu_defaults[i]);
    const std::string& eula = srv.config().uya_usage_policy;
    if (!eula.empty()) {
        const auto nl = eula.find('\n');
        if (nl == std::string::npos) {
            menu.text[0].clear();
            menu.text[1] = eula;
        } else {
            menu.text[0] = eula.substr(0, nl);
            menu.text[1] = eula.substr(nl + 1);
        }
    }
    if (!srv.config().uya_announcements.empty() && !srv.config().uya_announcements.front().empty()) {
        const std::string& ann = srv.config().uya_announcements.front();
        const auto dbl = ann.find("\n\n");
        if (dbl != std::string::npos) {
            menu.text[2] = ann.substr(0, dbl);
            menu.text[3] = ann.substr(dbl + 2);
        } else {
            const auto nl = ann.find('\n');
            if (nl == std::string::npos) {
                menu.text[2].clear();
                menu.text[3] = ann;
            } else {
                menu.text[2] = ann.substr(0, nl);
                menu.text[3] = ann.substr(nl + 1);
            }
        }
    }
    return menu;
}

std::string uya_channel_display_name(const OmegaServer::ServerChannel& ch) {
    if (ch.name.size() >= 12 && ch.name.starts_with("CY") && ch.name[10] == '-') {
        const int idx = (ch.name[11] >= '0' && ch.name[11] <= '9') ? (ch.name[11] - '0') : 0;
        switch (idx) {
        case 0: return "Aquatos";
        case 1: return "Metropolis";
        case 2: return "Marcadia";
        case 3: return "Tyhrranosis";
        case 4: return "Veldin";
        default: break;
        }
    }
    return ch.name;
}

}  // namespace

HttpResponse uya_public_menu(const OmegaServer* server) {
    const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
    if (env_dir && *env_dir) {
        const auto dir = web_uya::directory();
        if (dir.empty()) return error_json(404, "UYA menu integration is not configured");
        const auto menu = web_uya::load_menu(dir);
        if (!menu) return error_json(503, "UYA menu is unavailable");
        JsonWriter w;
        w.begin_object();
        web_uya::menu_fields(w, *menu);
#ifdef __linux__
        w.key("auth_available").boolean(web_uya::file_type(dir / web_uya::auth_socket_path) == std::filesystem::file_type::socket);
#else
        w.key("auth_available").boolean(false);
#endif
        w.key("uya_policy").str(menu->eula_revision()).end_object();
        return json_response(200, w.text());
    }
    if (!server) return error_json(503, "UYA menu is unavailable");
    const auto menu = native_uya_menu(*server);
    JsonWriter w;
    w.begin_object();
    web_uya::menu_fields(w, menu);
    w.key("auth_available").boolean(true).key("native").boolean(true).key("uya_policy").str(menu.eula_revision()).end_object();
    return json_response(200, w.text());
}

std::string WebAdmin::status_json(bool include_admin, const std::set<std::string>& games) const {
    const OmegaServer& srv = *server_;
    const std::uint64_t now = clock_ ? clock_() : 0;
    const auto sessions = srv.admin_sessions();
    const auto& ob_snap = srv.outbreak_snapshot();
    const std::size_t ob_players = ob_snap.running ? (ob_snap.reobf1.online_players + ob_snap.reobf2.online_players) : 0;
    const bool global_scope = games.empty();
    std::map<std::uint32_t, const OmegaServer::AdminSessionView*> by_account;
    std::size_t port = 0, original = ob_players, logged_in = ob_players;
    for (const auto& v : sessions) {
        if (!global_scope && (!v.account_id || !games.contains(v.game_id))) continue;
        (v.kind == ClientKind::Original ? original : port)++;
        if (v.account_id) {
            ++logged_in;
            by_account[v.account_id] = &v;
        }
    }
    auto account_name = [&](std::uint32_t id) {
        if (const Account* a = srv.accounts_view().find(id)) return a->name;
        if (const auto p = by_account.find(id); p != by_account.end() && !p->second->name.empty())
            return p->second->name;
        return "#" + std::to_string(id);
    };
    JsonWriter w;
    w.begin_object();
    // -- server
    w.key("server").begin_object();
    w.key("name").str(srv.config().server_name).key("version").str(version_).key("public_ip").str(srv.config().public_ip);
    if (global_scope) {
        w.key("now").num(now).key("started_at").num(srv.started_at()).key("uptime_s").num(now > srv.started_at() ? now - srv.started_at() : 0);
        w.key("connections").begin_object().key("total").num(sessions.size() + ob_players).key("port").num(port).key("original").num(original).end_object();
        w.key("logged_in").num(logged_in).key("games").num(srv.games().size()).key("channels").num(srv.channel_count());
        std::size_t banned = 0;
        for (const auto& a : srv.accounts_view().accounts())
            if (a.banned_at(now)) ++banned;
        w.key("accounts").num(srv.accounts_view().accounts().size()).key("banned").num(banned);
        w.key("memory").str(process_info_ ? process_info_() : std::string());
        w.key("dnas").str(srv.dnas_status());
        const auto t = srv.tick_summary();
        w.key("tick").begin_object().key("iterations").num(t.ticks).key("p50_ms").real(t.p50_ms).key("p99_ms").real(t.p99_ms).key("max_ms").real(t.max_ms).end_object();
        w.key("password_jobs_pending").num(srv.password_jobs_pending());
        if (srv.lifecycle_pending() == OmegaServer::Lifecycle::None) {
            w.key("pending").null();
        } else {
            w.key("pending").begin_object()
                .key("kind").str(srv.lifecycle_pending() == OmegaServer::Lifecycle::Restart ? "restart" : "shutdown")
                .key("seconds_left").num(srv.stop_due() > now ? srv.stop_due() - now : 0)
                .key("reason").str(srv.stop_reason())
                .end_object();
        }
        w.key("allow_cheats").boolean(srv.config().allow_cheats).key("mod_policy").str(mod_policy_name(srv.config().mod_policy));
        w.key("web_sessions").num(sessions_.size());
    }
    w.end_object();
    // Authenticated /api/status only: exact current texts, so an editor can
    // load them without parsing the console's human-readable `policy` output.
    w.key("policy").begin_object();
    if (global_scope) {
        w.key("version").num(srv.config().policy_version)
            .key("usage").str(srv.config().usage_policy)
            .key("privacy").str(srv.config().privacy_policy);
    }
    const auto write_discord = [&](std::string_view gid) {
    const auto& dc = srv.discord_card_for_module(gid);
    const auto hooks = srv.discord_webhooks_for_module(gid);
    w.key("discord").begin_object()
        .key("webhook").str(srv.module_discord_webhook_text(gid))
        .key("webhooks").begin_array();
    for (const auto& h : hooks) w.str(h);
    w.end_array();
    w.key("card").begin_object()
        .key("spec").str(format_discord_card_config(dc))
        .key("bot_username").str(dc.bot_username)
        .key("title_us").str(dc.title_us)
        .key("title_pal").str(dc.title_pal)
        .key("title_jp").str(dc.title_jp)
        .key("image_us").str(dc.image_us)
        .key("image_pal").str(dc.image_pal)
        .key("image_jp").str(dc.image_jp)
        .key("logo_url").str(dc.logo_url)
        .key("show_title_region").boolean(dc.show_title_region)
        .key("show_title_status_prefix").boolean(dc.show_title_status_prefix)
        .key("always_green_border").boolean(dc.always_green_border)
        .key("show_mission_subtitle").boolean(dc.show_mission_subtitle)
        .key("show_top_logo").boolean(gid != "sfos" && dc.show_top_logo)
        .key("mission_subtitle_prefix").str(dc.mission_subtitle_prefix)
        .key("thumbnail_mode").str(dc.thumbnail_mode)
        .key("show_timestamp").boolean(dc.show_timestamp)
        .key("show_runtime_on_end").boolean(dc.show_runtime_on_end)
        .key("grid_lock").boolean(dc.grid_lock)
        .key("render_card_image").boolean(dc.render_card_image)
        .key("cover_w").num(static_cast<std::uint64_t>(dc.cover_w))
        .key("cover_h").num(static_cast<std::uint64_t>(dc.cover_h))
        .key("logo_w").num(static_cast<std::uint64_t>(dc.logo_w))
        .key("logo_h").num(static_cast<std::uint64_t>(dc.logo_h))
        .key("free_layout").str(dc.free_layout)
        .key("section_order").str(dc.section_order)
        .key("status_open").str(dc.status_open)
        .key("status_full").str(dc.status_full)
        .key("status_in_progress").str(dc.status_in_progress)
        .key("status_ended").str(dc.status_ended)
        .key("rank_separator").str(dc.rank_separator)
        .key("host_prefix").str(dc.host_prefix)
        .key("player_show_codename").boolean(dc.player_show_codename)
        .key("player_show_host_prefix").boolean(dc.player_show_host_prefix)
        .key("player_show_cell").boolean(dc.player_show_cell)
        .key("player_show_rank").boolean(dc.player_show_rank)
        .key("player_show_full_rank").boolean(dc.player_show_full_rank)
        .key("player_show_platform").boolean(dc.player_show_platform)
        .key("player_show_kd").boolean(dc.player_show_kd)
        .key("player_show_accuracy").boolean(dc.player_show_accuracy)
        .key("player_show_deltas").boolean(dc.player_show_deltas)
        .key("icon_ps2").str(dc.icon_ps2)
        .key("icon_pcsx2").str(dc.icon_pcsx2)
        .key("icon_ps3").str(dc.icon_ps3)
        .key("icon_pc").str(dc.icon_pc)
        .key("icon_linux").str(dc.icon_linux)
        .key("icon_macos").str(dc.icon_macos)
        .key("icon_xbox").str(dc.icon_xbox)
        .key("icon_ps5").str(dc.icon_ps5)
        .key("icon_ps4").str(dc.icon_ps4)
        .key("icon_vita").str(dc.icon_vita)
        .key("icon_switch").str(dc.icon_switch)
        .key("icon_switch2").str(dc.icon_switch2)
        .key("icon_img_ps2").str(dc.icon_img_ps2)
        .key("icon_img_pcsx2").str(dc.icon_img_pcsx2)
        .key("icon_img_ps3").str(dc.icon_img_ps3)
        .key("icon_img_pc").str(dc.icon_img_pc)
        .key("icon_img_linux").str(dc.icon_img_linux)
        .key("icon_img_macos").str(dc.icon_img_macos)
        .key("icon_img_xbox").str(dc.icon_img_xbox)
        .key("icon_img_ps5").str(dc.icon_img_ps5)
        .key("icon_img_ps4").str(dc.icon_img_ps4)
        .key("icon_img_vita").str(dc.icon_img_vita)
        .key("icon_img_switch").str(dc.icon_img_switch)
        .key("icon_img_switch2").str(dc.icon_img_switch2)
        .key("extra_platforms").begin_array();
    for (const auto& ep : dc.extra_platforms) {
        w.begin_object()
            .key("id").str(ep.id)
            .key("label").str(ep.label)
            .key("icon").str(ep.icon)
            .key("icon_img").str(ep.icon_img)
            .end_object();
    }
    w.end_array().key("fields").begin_array();
    for (const auto& f : dc.fields) {
        w.begin_object()
            .key("id").str(f.id)
            .key("label").str(f.label)
            .key("default_label").str(default_module_discord_field_label(gid, f.id))
            .key("enabled").boolean(f.enabled)
            .key("inline").boolean(f.is_inline)
            .end_object();
    }
    w.end_array().end_object().end_object();
    };
    w.key("game_modules").begin_array();
    std::map<std::string, std::size_t> mod_players;
    std::map<std::string, std::vector<std::uint32_t>> mod_worlds;
    for (const auto& v : sessions) {
        if (v.account_id) mod_players[v.game_id.empty() ? "sfos" : v.game_id]++;
    }
    for (const auto& [wid, g] : srv.games()) {
        mod_worlds[srv.game_id_for_app(g.app_id)].push_back(wid);
    }
    if (ob_snap.running) {
        mod_players["reobf1"] += ob_snap.reobf1.online_players;
        mod_players["reobf2"] += ob_snap.reobf2.online_players;
    }
    const auto& winfos = srv.worker_infos();
    for (const auto& gm : srv.config().game_modules) {
        if (!games.empty() && !games.contains(gm.id)) continue;
        std::size_t active_m = mod_worlds[gm.id].size();
        if (ob_snap.running) {
            if (gm.id == "reobf1") active_m += ob_snap.reobf1.open_rooms + ob_snap.reobf1.active_matches;
            else if (gm.id == "reobf2") active_m += ob_snap.reobf2.open_rooms + ob_snap.reobf2.active_matches;
        }
        const auto wit = winfos.find(gm.id);
        const bool w_sup = (wit != winfos.end() && wit->second.supervised);
        w.begin_object()
            .key("id").str(gm.id)
            .key("name").str(gm.name)
            .key("platform_family").str(gm.platform_family)
            .key("status").str(gm.status)
            .key("pool_mode").str(gm.pool_mode)
            .key("pool_endpoint").str(gm.pool_endpoint)
            .key("separate_users").boolean(gm.separate_users)
            .key("regions_label").str(gm.regions_label)
            .key("cover_url").str(gm.cover_url)
            .key("supported_fields").str(gm.supported_fields)
            .key("worker_supervised").boolean(w_sup)
            .key("worker_state").str(w_sup ? wit->second.state : std::string("in_process"))
            .key("worker_pid").num(w_sup ? wit->second.pid : 0)
            .key("worker_started_at").num(w_sup ? wit->second.started_at : 0)
            .key("worker_restarts").num(w_sup ? wit->second.restarts : 0)
            .key("worker_binary").str(w_sup ? wit->second.binary_path : std::string{})
            .key("worker_memory").str(w_sup ? wit->second.memory : std::string{})
            .key("online_players").num(mod_players[gm.id])
            .key("authenticated_connections").num(mod_players[gm.id])
            .key("active_matches").num(active_m)
            .key("world_ids").begin_array();
        for (const auto wid : mod_worlds[gm.id]) w.num(wid);
        w.end_array().key("app_ids").begin_array();
        for (std::int32_t aid : gm.app_ids) w.num(static_cast<std::uint64_t>(aid));
        w.end_array();
        if (include_admin) write_discord(gm.id);
        w.end_object();
    }
    w.end_array();
    if (global_scope) {
        auto write_ob_slots_admin = [&](const std::vector<OmegaServer::OutbreakInventorySlotView>& items) {
            w.begin_array();
            for (const auto& it : items) {
                w.begin_object()
                    .key("slot_index").num(it.slot_index)
                    .key("item_id").num(it.item_id)
                    .key("item_name").str(it.item_name)
                    .key("item_category").str(it.item_category)
                    .key("count").num(it.count)
                    .key("uses_observed").num(it.uses_observed)
                    .key("equipped").boolean(it.equipped)
                    .key("is_pack_slot").boolean(it.is_pack_slot)
                    .end_object();
            }
            w.end_array();
        };
        auto write_ob_telemetry_admin = [&](const OmegaServer::OutbreakTelemetryView& t) {
            w.begin_object()
                .key("active").boolean(t.active)
                .key("slot_index").num(t.slot_index)
                .key("character_id").num(t.character_id)
                .key("costume").num(t.costume)
                .key("npc_model").num(t.npc_model)
                .key("character_name").str(t.character_name)
                .key("room_id").num(t.room_id)
                .key("room_name").str(t.room_name)
                .key("hp").num(t.hp)
                .key("max_hp").num(t.max_hp)
                .key("condition").str(t.condition)
                .key("bleeding").boolean(t.bleeding)
                .key("poisoned").boolean(t.poisoned)
                .key("dying").boolean(t.dying)
                .key("down").boolean(t.down)
                .key("dead").boolean(t.dead)
                .key("zombified").boolean(t.zombified)
                .key("virus_stage").num(t.virus_stage)
                .key("virus_min_pct").num(t.virus_min_pct)
                .key("virus_max_pct").num(t.virus_max_pct)
                .key("equipped_item_id").num(t.equipped_item_id)
                .key("equipped_weapon").str(t.equipped_weapon)
                .key("equipped_ammo").num(t.equipped_ammo)
                .key("personal_item_id").num(t.personal_item_id)
                .key("personal_item_name").str(t.personal_item_name)
                .key("personal_item_icon").str(t.personal_item_icon)
                .key("personal_item_note").str(t.personal_item_note)
                .key("has_backpack").boolean(t.has_backpack)
                .key("items");
            write_ob_slots_admin(t.items);
            w.key("pack_items");
            write_ob_slots_admin(t.pack_items);
            w.end_object();
        };
        auto write_ob_mod_admin = [&](const OmegaServer::OutbreakModuleView& mv) {
            w.begin_object()
                .key("module_id").str(mv.module_id)
                .key("enabled").boolean(mv.enabled)
                .key("online_players").num(mv.online_players)
                .key("open_rooms").num(mv.open_rooms)
                .key("active_matches").num(mv.active_matches)
                .key("rooms").begin_array();
            for (const auto& rm : mv.rooms) {
                auto write_m = [&](const OmegaServer::OutbreakRoomMemberView& m) {
                    w.begin_object()
                        .key("user_id").num(m.user_id)
                        .key("slot_index").num(m.slot_index)
                        .key("username").str(m.username)
                        .key("nickname").str(m.nickname)
                        .key("region").str(m.region)
                        .key("transport").str(m.transport)
                        .key("character_id").num(m.character_id)
                        .key("character_kind").num(m.character_kind)
                        .key("is_host").boolean(m.is_host)
                        .key("in_game_connected").boolean(m.in_game_connected)
                        .key("disconnected").boolean(m.disconnected)
                        .key("depart_reason").str(m.depart_reason)
                        .key("departed_elapsed_s").num(m.departed_elapsed_s)
                        .key("died_elapsed_s").num(m.died_elapsed_s)
                        .key("telemetry");
                    write_ob_telemetry_admin(m.telemetry);
                    w.end_object();
                };
                w.begin_object()
                    .key("room_oid").num(rm.room_oid)
                    .key("name").str(rm.name)
                    .key("town_name").str(rm.town_name)
                    .key("area_name").str(rm.area_name)
                    .key("scenario_name").str(rm.scenario_name)
                    .key("host_region").str(rm.host_region)
                    .key("host_name").str(rm.host_name)
                    .key("cur_players").num(rm.cur_players)
                    .key("launched_players").num(rm.launched_players)
                    .key("max_players").num(rm.max_players)
                    .key("scenario_id").num(rm.scenario_id)
                    .key("difficulty").num(rm.difficulty)
                    .key("has_password").boolean(rm.has_password)
                    .key("friendly_fire").boolean(rm.friendly_fire)
                    .key("nightmare").boolean(rm.nightmare)
                    .key("infinity").boolean(rm.infinity)
                    .key("in_game").boolean(rm.in_game)
                    .key("age_s").num(rm.age_s)
                    .key("wait_limit_s").num(rm.wait_limit_s)
                    .key("match_elapsed_s").num(rm.match_elapsed_s)
                    .key("members").begin_array();
                for (const auto& m : rm.members) write_m(m);
                w.end_array().key("departed_members").begin_array();
                for (const auto& dm : rm.departed_members) write_m(dm);
                w.end_array().end_object();
            }
            w.end_array().end_object();
        };
        w.key("outbreak").begin_object()
            .key("running").boolean(ob_snap.running)
            .key("registered_accounts").num(ob_snap.registered_accounts)
            .key("http_port").num(srv.config().umbrellanet_http_port)
            .key("https_port").num(srv.config().umbrellanet_https_port)
            .key("app01_port").num(srv.config().umbrellanet_app01_port)
            .key("snap_port").num(srv.config().umbrellanet_snap_port)
            .key("f1_lbs_port").num(srv.config().umbrellanet_f1_lbs_port)
            .key("f1_gs_port").num(srv.config().umbrellanet_f1_gs_port)
            .key("f2_lbs_port").num(srv.config().umbrellanet_f2_lbs_port)
            .key("f2_gs_port").num(srv.config().umbrellanet_f2_gs_port)
            .key("f1_motd").str(srv.config().outbreak_f1_motd)
            .key("f2_motd").str(srv.config().outbreak_f2_motd)
            .key("reobf1");
        write_ob_mod_admin(ob_snap.reobf1);
        w.key("reobf2");
        write_ob_mod_admin(ob_snap.reobf2);
        w.end_object();
        w.key("announcements").begin_array();
        for (const auto& a : srv.config().announcements) w.str(a);
        w.end_array();
    }
    w.end_object();
    if (include_admin) {
        namespace uya = web_uya;
        const char* env_dir = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
        const bool legacy_uya = (env_dir && *env_dir);
        if (!legacy_uya) {
            const auto menu = native_uya_menu(srv);
            const auto uya_matches = srv.uya_live_matches();
            std::vector<const OmegaServer::AdminSessionView*> uya_sessions;
            for (const auto& v : sessions) {
                if (v.account_id && v.game_id == "rcuya") uya_sessions.push_back(&v);
            }
            std::size_t custom_rooms = 0;
            for (const auto& [cid, ch] : srv.channels_view()) {
                (void)cid;
                if (srv.game_id_for_app(ch.app_id) == "rcuya" && ch.generic_field_1 != 0 && ch.generic_field_1 != 1 && ch.generic_field_1 != 6)
                    ++custom_rooms;
            }
            w.key("uya").begin_object().key("configured").boolean(true).key("native").boolean(true).key("menu");
            uya::menu_json(w, menu);
            w.key("can_queue_reset").boolean(false).key("snapshot").begin_object()
                .key("connections").num(uya_sessions.size())
                .key("active_matches").num(uya_matches.size())
                .key("custom_rooms").num(custom_rooms);
            w.key("players").begin_array();
            for (const auto* vp : uya_sessions) {
                const auto& v = *vp;
                std::string where = "Lobby";
                std::string game;
                if (v.world_id) {
                    if (const auto git = srv.games().find(v.world_id); git != srv.games().end()) {
                        const auto um = srv.uya_match_from_game(git->second);
                        game = um.name;
                        where = "In match: " + um.name;
                    } else {
                        where = "In match #" + std::to_string(v.world_id);
                    }
                } else if (v.channel_id) {
                    if (const auto cit = srv.channels_view().find(v.channel_id); cit != srv.channels_view().end()) {
                        where = "City: " + uya_channel_display_name(cit->second);
                    } else {
                        where = "Channel #" + std::to_string(v.channel_id);
                    }
                }
                w.begin_object().key("account_id").num(v.account_id).key("name").str(v.name)
                    .key("state").str("active").key("reset_queued").boolean(false)
                    .key("platform").str(v.platform_label)
                    .key("os").str(v.os)
                    .key("romver").str("")
                    .key("kind").str(kind_name(v.kind))
                    .key("region").str(v.region.empty() ? "NTSC-U/C" : v.region)
                    .key("address").str(ipv4_text(v.peer_ip))
                    .key("where").str(where)
                    .key("game").str(game)
                    .key("world_id").num(v.world_id)
                    .key("channel_id").num(v.channel_id)
                    .key("connected_s").num(now > v.connected_at ? now - v.connected_at : 0)
                    .end_object();
            }
            w.end_array();
            w.key("channels").begin_array();
            for (const auto& [cid, ch] : srv.channels_view()) {
                if (srv.game_id_for_app(ch.app_id) != "rcuya" || ch.generic_field_1 == 0) continue;
                std::size_t ch_games = 0;
                for (const auto& [wid, g] : srv.games()) {
                    (void)wid;
                    if (static_cast<std::uint32_t>(g.game_level) == cid && g.world_status != kWorldClosed) ++ch_games;
                }
                w.begin_object()
                    .key("id").num(cid)
                    .key("name").str(ch.name)
                    .key("display_name").str(uya_channel_display_name(ch))
                    .key("kind").str(ch.generic_field_1 == 1 ? "city" : (ch.generic_field_1 == 6 ? "lobby" : "custom"))
                    .key("player_count").num(srv.channel_member_count(cid))
                    .key("max_players").num(ch.max_players > 0 ? static_cast<std::uint64_t>(ch.max_players) : 64u)
                    .key("game_count").num(ch_games)
                    .key("password").boolean(!ch.password.empty())
                    .end_object();
            }
            w.end_array();
            w.key("games").begin_array();
            for (const auto& g : uya_matches) {
                w.begin_object()
                    .key("world_id").num(g.world_id)
                    .key("name").str(g.name)
                    .key("region").str(g.region)
                    .key("city").str(g.city)
                    .key("map").str(g.map)
                    .key("mode").str(g.mode)
                    .key("rules").str(g.rules)
                    .key("time_limit").str(g.time_limit)
                    .key("score_limit").str(g.score_limit)
                    .key("vehicles").str(g.vehicles)
                    .key("friendly_fire").str(g.friendly_fire)
                    .key("nodes").str(g.nodes)
                    .key("base_defenses").str(g.base_defenses)
                    .key("unlimited_ammo").str(g.unlimited_ammo)
                    .key("spawn_weapons").str(g.spawn_weapons)
                    .key("weapons").str(g.weapons)
                    .key("status").str(g.status)
                    .key("host").str(g.host)
                    .key("host_address").str("")
                    .key("player_count").num(g.player_count)
                    .key("max_players").num(g.max_players)
                    .key("password").boolean(g.password)
                    .key("age_s").num(g.age_s)
                    .key("players").begin_array();
                for (const auto& slot : g.players) {
                    w.begin_object().key("name").str(slot.name).key("platform").str(slot.platform).end_object();
                }
                w.end_array().end_object();
            }
            w.end_array().end_object().end_object();
        } else {
            const auto dir = uya::directory();
            const auto snapshot = uya::load_snapshot(dir);
            const bool can_queue = snapshot.has_value() && uya::local_directory(dir / "reset");
            w.key("uya").begin_object().key("configured").boolean(!dir.empty()).key("menu");
            uya::menu_json(w, uya::load_menu(dir));
            w.key("can_queue_reset").boolean(can_queue).key("snapshot");
            if (snapshot) {
                w.begin_object()
                    .key("connections").num(snapshot->connections)
                    .key("active_matches").num(snapshot->matches)
                    .key("custom_rooms").num(snapshot->custom_rooms);
                w.key("players").begin_array();
                for (const auto& p : snapshot->players) {
                    w.begin_object().key("account_id").num(p.id).key("name").str(p.name)
                        .key("state").str(p.stale ? "stale" : "active").key("reset_queued")
                        .boolean(can_queue && p.stale && uya::reset_pending(uya::reset_path(dir, p.id)))
                        .key("platform").str(p.platform)
                        .key("os").str(p.os)
                        .key("romver").str(p.romver)
                        .key("kind").str(p.kind)
                        .key("region").str(p.region)
                        .key("address").str(p.address)
                        .key("where").str(p.where)
                        .key("game").str(p.game)
                        .key("world_id").num(p.world_id)
                        .key("channel_id").num(p.channel_id)
                        .key("connected_s").num(p.connected_s)
                        .end_object();
                }
                w.end_array();
                w.key("channels").begin_array();
                for (const auto& ch : snapshot->channels) {
                    w.begin_object()
                        .key("id").num(ch.id)
                        .key("name").str(ch.name)
                        .key("display_name").str(ch.display_name)
                        .key("kind").str(ch.kind)
                        .key("player_count").num(ch.player_count)
                        .key("max_players").num(ch.max_players)
                        .key("game_count").num(ch.game_count)
                        .key("password").boolean(ch.password)
                        .end_object();
                }
                w.end_array();
                w.key("games").begin_array();
                for (const auto& g : snapshot->games) {
                    w.begin_object()
                        .key("world_id").num(g.world_id)
                        .key("name").str(g.name)
                        .key("region").str(g.region)
                        .key("city").str(g.city)
                        .key("map").str(g.map)
                        .key("mode").str(g.mode)
                        .key("rules").str(g.rules)
                        .key("time_limit").str(g.time_limit)
                        .key("score_limit").str(g.score_limit)
                        .key("vehicles").str(g.vehicles)
                        .key("friendly_fire").str(g.friendly_fire)
                        .key("nodes").str(g.nodes)
                        .key("base_defenses").str(g.base_defenses)
                        .key("unlimited_ammo").str(g.unlimited_ammo)
                        .key("spawn_weapons").str(g.spawn_weapons)
                        .key("weapons").str(g.weapons)
                        .key("status").str(g.status)
                        .key("host").str(g.host)
                        .key("host_address").str(g.host_address)
                        .key("player_count").num(g.player_count)
                        .key("max_players").num(g.max_players)
                        .key("password").boolean(g.password)
                        .key("age_s").num(g.age_s)
                        .key("players").begin_array();
                    for (const auto& slot : g.players) {
                        w.begin_object().key("name").str(slot.name).key("platform").str(slot.platform).end_object();
                    }
                    w.end_array().end_object();
                }
                w.end_array().end_object();
            } else w.null();
            w.end_object();
        }
    }
    // -- players (every connection; logged_in false for one that has not logged in yet)
    w.key("players").begin_array();
    for (const auto& v : sessions) {
        if (!games.empty() && (!v.account_id || !games.contains(v.game_id))) continue;
        w.begin_object();
        w.key("conn").num(v.conn).key("logged_in").boolean(v.account_id != 0).key("name").str(v.name).key("account_id").num(v.account_id);
        w.key("platform").str(v.platform_label).key("platform_reported").str(platform_name(v.platform)).key("os").str(v.os);
        w.key("build").num(v.build).key("kind").str(kind_name(v.kind)).key("address").str(ipv4_text(v.peer_ip));
        std::string where = "-";
        if (v.world_id) where = "in game";
        else if (v.channel_id) where = "channel " + (v.channel_name.empty() ? std::to_string(v.channel_id) : v.channel_name);
        else if (v.in_lobby) where = "lobby";
        w.key("region").str(v.region.empty() ? "USA" : v.region);
        w.key("lobby").str(where).key("world_id").num(v.world_id);
        std::string game, game_display;
        if (const auto g = srv.games().find(v.world_id); v.world_id && g != srv.games().end()) {
            game = g->second.game_name;
            game_display = format_game_display(g->second.game_name);
        }
        w.key("game").str(game).key("game_display").str(game_display).key("game_id").str(v.game_id.empty() ? "sfos" : v.game_id)
         .key("connected_since").num(v.connected_at).key("connected_s").num(now > v.connected_at ? now - v.connected_at : 0);
        w.key("admin").boolean(v.admin).key("moderator").boolean(v.moderator).key("note").str(v.note);
        w.end_object();
    }
    if (ob_snap.running) {
        auto emit_ob_players = [&](std::string_view gid, const OmegaServer::OutbreakModuleView& mv) {
            if (!games.empty() && !games.contains(std::string(gid))) return;
            for (const auto& p : mv.players) {
                std::string where = !p.channel_name.empty() ? p.channel_name
                                  : (gid == "reobf2" ? "Outbreak File #2 Lobby" : "Outbreak Lobby");
                if (p.room_oid != 0) {
                    where += " / ";
                    where += !p.room_name.empty() ? p.room_name : ("Room " + std::to_string(p.room_oid));
                }
                std::string ob_game;
                if (p.in_game && !p.scenario_name.empty()) {
                    ob_game = "In Game: " + p.scenario_name;
                } else if (p.in_game) {
                    ob_game = "In Game";
                } else if (!p.scenario_name.empty()) {
                    ob_game = "Staging: " + p.scenario_name;
                } else if (p.room_oid != 0) {
                    ob_game = "In Room";
                } else {
                    ob_game = (gid == "reobf2") ? "Outbreak File #2" : "Outbreak";
                }
                const std::uint64_t since = now > p.connected_s ? now - p.connected_s : now;
                std::string note_str = p.nickname;
                if (!p.telemetry.character_name.empty()) {
                    if (!note_str.empty()) note_str += " · ";
                    note_str += p.telemetry.character_name;
                }
                if (p.telemetry.active) {
                    if (!p.telemetry.room_name.empty()) note_str += " @ " + p.telemetry.room_name;
                    note_str += p.telemetry.dead
                        ? " (DEAD)"
                        : (" (" + std::to_string(p.telemetry.hp) + "/" + std::to_string(p.telemetry.max_hp) + " HP)");
                }
                w.begin_object();
                w.key("conn").num(0).key("logged_in").boolean(true).key("name").str(p.username).key("account_id").num(p.user_id);
                w.key("platform").str("PS2").key("platform_reported").str("PS2").key("os").str("PS2");
                w.key("build").num(0).key("kind").str(p.transport).key("address").str(p.peer_ip ? ipv4_text(p.peer_ip) : "-");
                w.key("region").str(p.region);
                w.key("lobby").str(where).key("world_id").num(p.room_oid);
                w.key("game").str(ob_game).key("game_display").str(ob_game).key("game_id").str(gid)
                 .key("connected_since").num(since).key("connected_s").num(p.connected_s);
                w.key("admin").boolean(false).key("moderator").boolean(false).key("note").str(note_str);
                w.end_object();
            }
        };
        emit_ob_players("reobf1", ob_snap.reobf1);
        emit_ob_players("reobf2", ob_snap.reobf2);
    }
    w.end_array();
    // -- games
    w.key("games").begin_array();
    for (const auto& [id, g] : srv.games()) {
        if (!games.empty() && !games.contains(srv.game_id_for_app(g.app_id))) continue;
        w.begin_object().key("world_id").num(id);
        const auto fields = parse_game_name(g.game_name);
        w.key("name").str(fields ? fields->name : g.game_name).key("game_name_raw").str(g.game_name);
        if (fields) w.key("name_fields").begin_array().num(fields->a).num(fields->b).num(fields->c).num(fields->d).end_array();
        else w.key("name_fields").null();
        // The host's own statistics record at the game's entry carries the game's mission (+f9) and filter (+f8)
        // (ONLINE.md 3.6: the create 0044e960 writes them); null until that record arrived.
        int mission_idx = fields ? fields->b : -1;
        int filter_idx = fields ? fields->c : -1;
        const auto host_result = g.results.find(g.host_account);
        if (host_result != g.results.end() && valid_stats(host_result->second.entry)) {
            const StatsFields f = decode_stats(host_result->second.entry);
            if (f.filter != kStatsFilterNone || mission_idx < 0) mission_idx = static_cast<int>(f.mission);
            if (f.filter != kStatsFilterNone || filter_idx < 0) filter_idx = static_cast<int>(f.filter);
            w.key("mission").num(static_cast<unsigned>(mission_idx)).key("filter").num(static_cast<unsigned>(filter_idx));
        } else if (mission_idx >= 0 && filter_idx >= 0) {
            w.key("mission").num(static_cast<unsigned>(mission_idx)).key("filter").num(static_cast<unsigned>(filter_idx));
        } else {
            w.key("mission").null().key("filter").null();
        }
        w.key("mission_name").str(online_mission_name(mission_idx)).key("filter_name").str(online_filter_name(filter_idx))
            .key("region").str(OmegaServer::location_name(g.location_id));
        w.key("host").str(account_name(g.host_account)).key("host_address").str(ipv4_text(g.host_ip) + ":" + std::to_string(g.host_port));
        w.key("original_host").boolean(g.mgcl_conn != 0);
        w.key("players").begin_array();
        for (const auto a : g.players) {
            const auto p = by_account.find(a);
            w.begin_object().key("name").str(account_name(a)).key("platform").str(p != by_account.end() ? p->second->platform_label : "offline").end_object();
        }
        w.end_array();
        w.key("max_players").num(g.max_players).key("status").num(g.world_status).key("password").boolean(!g.password.empty());
        w.key("created").num(g.created).key("age_s").num(now > g.created ? now - g.created : 0);
        w.end_object();
    }
    w.end_array();
    // -- sfos_regions
    w.key("sfos_regions").begin_array();
    if (games.empty() || games.contains("sfos")) {
        for (std::int32_t rid = kLocationUsa; rid <= kLocationFuntuna; ++rid) {
            std::size_t r_players = 0, r_games = 0;
            for (const auto& v : sessions) {
                const std::string gid = v.game_id.empty() ? "sfos" : v.game_id;
                if (gid == "sfos" && v.account_id != 0 && v.location_id == rid) ++r_players;
            }
            for (const auto& [wid, g] : srv.games()) {
                (void)wid;
                if (srv.game_id_for_app(g.app_id) == "sfos" && g.location_id == rid) ++r_games;
            }
            const auto [w_players, w_games] = srv.sfos_region_worker_counts(rid);
            r_players += w_players;
            r_games += w_games;
            const auto w_it = srv.config().sfos_region_ports.find(rid);
            const std::uint16_t w_port = (w_it != srv.config().sfos_region_ports.end()) ? w_it->second : 0;
            w.begin_object()
                .key("id").num(rid)
                .key("name").str(OmegaServer::location_name(rid))
                .key("enabled").boolean(srv.sfos_region_enabled(rid))
                .key("experimental").boolean(rid == kLocationExperimental)
                .key("funtuna").boolean(rid == kLocationFuntuna)
                .key("worker_port").num(w_port)
                .key("players").num(r_players)
                .key("games").num(r_games)
                .key("fixes").begin_object()
                    .key("tokyo_hazmat").boolean(srv.sfos_region_fix_enabled(rid, "tokyo_hazmat"))
                    .key("carthage3_swat").boolean(srv.sfos_region_fix_enabled(rid, "carthage3_swat"))
                    .key("ukraine_ivankov").boolean(srv.sfos_region_fix_enabled(rid, "ukraine_ivankov"))
                    .key("audio_dialogue").boolean(srv.sfos_region_fix_enabled(rid, "audio_dialogue"))
                .end_object()
                .end_object();
        }
    }
    w.end_array();
    // -- recent results (newest first) and the statistics store
    w.key("results").begin_array();
    const auto& results = srv.stats_view().results();
    std::size_t shown = 0;
    for (auto it = results.rbegin(); games.empty() && it != results.rend() && shown < 20; ++it, ++shown) {
        w.begin_object().key("ended").num(it->ended).key("world").num(it->world).key("seconds").num(it->seconds);
        w.key("host").str(account_name(it->host)).key("game_name").str(it->game_name)
            .key("game_display").str(format_game_display(it->game_name)).key("why").str(it->why);
        w.key("players").begin_array();
        for (const auto& p : it->players)
            w.begin_object().key("name").str(p.name).key("result").str(describe_stats(p.final)).key("change").str(describe_stats_change(p.entry, p.final)).end_object();
        w.end_array().end_object();
    }
    w.end_array();
    if (global_scope)
        w.key("stats").begin_object().key("records").num(srv.stats_view().records().size()).key("results").num(results.size()).end_object();
    // -- bans
    w.key("bans").begin_array();
    for (const auto& a : srv.accounts_view().accounts()) {
        if (!games.empty() || !a.banned_at(now)) continue;
        std::size_t same_name_count = 0;
        for (const auto& other : srv.accounts_view().accounts()) {
            if (same_account_name(other.name, a.name)) ++same_name_count;
        }
        const std::string bname = same_name_count > 1 ? (a.name + "@" + std::string(a.effective_game())) : a.name;
        w.begin_object().key("name").str(bname);
        if (a.ban_until == kBanForever) w.key("until").null();
        else w.key("until").num(a.ban_until);
        w.key("reason").str(a.ban_reason).end_object();
    }
    w.end_array();
    w.key("psp_leaderboards").begin_object();
    for (std::string_view pgid : {std::string_view("sfdm"), std::string_view("sfco"), std::string_view("sfls")}) {
        if (!games.empty() && !games.contains(std::string(pgid))) continue;
        w.key(pgid).begin_object().key("players").begin_array();
        for (const auto& p : srv.psp_player_leaderboard(pgid, 10)) {
            w.begin_object()
                .key("id").num(p.account_id).key("name").str(p.name)
                .key("level").num(p.level).key("wins").num(p.wins).key("losses").num(p.losses)
                .key("kills").num(p.kills).key("deaths").num(p.deaths)
                .key("headshots").num(p.headshots).key("cell_tag").str(p.cell_tag)
                .end_object();
        }
        w.end_array().key("cells").begin_array();
        for (const auto& c : srv.psp_cell_leaderboard(pgid, 10)) {
            w.begin_object()
                .key("id").num(c.cell_id).key("name").str(c.name).key("tag").str(c.tag)
                .key("leader").str(c.leader_name).key("members").num(c.member_count)
                .key("wins").num(c.wins).key("losses").num(c.losses)
                .end_object();
        }
        w.end_array().end_object();
    }
    w.end_object();
    w.end_object();
    return w.text();
}

}  // namespace omega::online
