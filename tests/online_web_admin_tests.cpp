// PORT-ONLY (not in the original; checkpoint 134web1, research/ONLINE_DEPLOY.md §14, ONLINE.md §7.1): the web admin
// page's tests: the HTTP parser and response bytes, the sign-in throttle, sessions and CSRF, the JSON shape, the
// actions (through admin_command), the hello's platform field both ways, and a loopback end-to-end run.
#include "online_accounts.hpp"
#include "online_client.hpp"
#include "online_hash.hpp"
#include "online_protocol.hpp"
#include "online_server.hpp"
#include "online_sfco_svo.hpp"
#include "online_stats.hpp"
#include "online_tcp.hpp"
#include "online_web_admin.hpp"
#include "online_web_players.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

using namespace omega::online;

void require(bool value, const std::string& what) {
    if (!value) throw std::runtime_error("web admin: " + what);
}

bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

// ---- HTTP -----------------------------------------------------------------------------------------------------------

void test_http_parser() {
    {
        HttpParser p;
        require(p.feed("GET /api/log?after=12 HTTP/1.1\r\nHost: 127.0.0.1:10081\r\nX-Thing:  a b \r\n\r\n") == HttpParser::State::Done,
                "a GET parses");
        const auto& r = p.request();
        require(r.method == "GET" && r.path == "/api/log" && r.query == "after=12" && r.version == "HTTP/1.1", "request line");
        require(r.header("host") && *r.header("host") == "127.0.0.1:10081" && r.header("x-thing") && *r.header("x-thing") == "a b",
                "headers lower-cased and trimmed");
        require(r.body.empty(), "no body");
    }
    {
        HttpParser p;
        const std::string req = "POST /api/action HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\naction=kick";
        HttpParser::State st = HttpParser::State::Incomplete;
        for (char c : req) st = p.feed(std::string_view(&c, 1));
        require(st == HttpParser::State::Done && p.request().body == "action=kick", "fed one byte at a time");
    }
    {
        HttpParser p;
        require(p.feed("\r\nGET / HTTP/1.0\r\n\r\n") == HttpParser::State::Done, "a leading empty line is skipped; 1.0 needs no Host");
    }
    auto status_of = [](const std::string& text) {
        HttpParser p;
        p.feed(text);
        return p.state() == HttpParser::State::Error ? p.error_status() : (p.state() == HttpParser::State::Done ? 200 : 0);
    };
    require(status_of("GET / HTTP/1.1\r\n\r\n") == 400, "HTTP/1.1 without Host");
    require(status_of("GET / HTTP/2.0\r\nHost: h\r\n\r\n") == 505, "an unknown version");
    require(status_of("GET / FOO\r\nHost: h\r\n\r\n") == 400, "no version");
    require(status_of("GET  / HTTP/1.1\r\nHost: h\r\n\r\n") == 400, "two spaces");
    require(status_of("get / HTTP/1.1\r\nHost: h\r\n\r\n") == 400, "a lower-case method");
    require(status_of("GET x HTTP/1.1\r\nHost: h\r\n\r\n") == 400, "a target without /");
    require(status_of("GET / HTTP/1.1\r\nHost: h\r\n folded\r\n\r\n") == 400, "obs-fold");
    require(status_of("GET / HTTP/1.1\r\nHost : h\r\n\r\n") == 400, "whitespace before the colon");
    require(status_of("GET / HTTP/1.1\nHost: h\r\n\r\n") == 400, "a bare LF");
    require(status_of("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n") == 501, "chunked bodies");
    require(status_of("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 20000\r\n\r\n") == 413, "a body over the limit");
    require(status_of("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab") == 400, "two lengths");
    require(status_of("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: -1\r\n\r\n") == 400, "a negative length");
    require(status_of("GET / HTTP/1.1\r\nHost: h\r\nX: " + std::string(9000, 'a') + "\r\n\r\n") == 431, "headers over 8 KiB");
    require(status_of("GET / HTTP/1.1\r\nHost: h\r\nX: " + std::string(9000, 'a')) == 431, "an endless header without its end");
    std::string many = "GET / HTTP/1.1\r\nHost: h\r\n";
    for (int i = 0; i < 70; ++i) many += "X" + std::to_string(i) + ": 1\r\n";
    require(status_of(many + "\r\n") == 431, "too many headers");
    require(status_of("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab") == 0, "a body still arriving");
}

void test_http_response_and_helpers() {
    HttpResponse r;
    r.body = "{}";
    r.headers.emplace_back("Set-Cookie", "a=b");
    const std::string expect =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\nConnection: close\r\n"
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\nSet-Cookie: a=b\r\n\r\n{}";
    const auto b = r.bytes();
    require(std::string(b.begin(), b.end()) == expect, "the response bytes");
    const auto h = r.bytes(true);
    require(std::string(h.begin(), h.end()) == expect.substr(0, expect.size() - 2), "HEAD: no body, the same length header");
    HttpResponse e;
    e.status = 431;
    const auto eb = e.bytes();
    require(std::string(eb.begin(), eb.end()).rfind("HTTP/1.1 431 Request Header Fields Too Large\r\n", 0) == 0, "a reason phrase");

    bool ok = false;
    require(url_decode("a%20b+c%2B", true, &ok) == "a b c+" && ok, "url_decode");
    require(url_decode("a+b", false, &ok) == "a+b" && ok, "url_decode without plus");
    url_decode("%zz", true, &ok);
    require(!ok, "a bad escape");
    url_decode("abc%4", true, &ok);
    require(!ok, "a cut escape");
    const auto f = parse_form("action=ban&name=Bad%20Guy&reason=&x=1&x=2&flag", &ok);
    require(ok && f.at("action") == "ban" && f.at("name") == "Bad Guy" && f.at("reason").empty() && f.at("x") == "2" &&
                f.at("flag").empty(),
            "parse_form");
    parse_form("a=%G1", &ok);
    require(!ok, "parse_form refuses a bad escape");
    require(cookie_value("x=1; omega_admin_session=abc; y=2", "omega_admin_session") == "abc", "cookie_value");
    require(cookie_value("omega_admin_sessionx=1", "omega_admin_session").empty(), "cookie_value matches whole names");
    require(json_escape("a\"b\\c\n<\x01>") == "\"a\\\"b\\\\c\\n\\u003c\\u0001\\u003e\"", "json_escape");
    JsonWriter w;
    w.begin_object().key("a").num(1).key("b").begin_array().str("x").boolean(true).null().end_array().key("c").begin_object().end_object().end_object();
    require(w.text() == "{\"a\":1,\"b\":[\"x\",true,null],\"c\":{}}", "JsonWriter commas");

    require(is_loopback_bind("127.0.0.1") && is_loopback_bind("127.0.0.138") && is_loopback_bind("localhost"), "loopback binds");
    require(!is_loopback_bind("0.0.0.0") && !is_loopback_bind("10.0.0.4") && !is_loopback_bind("127.0.0") &&
                !is_loopback_bind("127.0.0.1.5") && !is_loopback_bind("::1"),
            "other binds");
    WebAdminConfig c;
    apply_web_admin_config({{"web_admin", "1"}, {"web_port", "10090"}, {"web_bind", "127.0.0.138"}, {"web_session_idle", "10m"}}, c);
    require(c.enabled && c.port == 10090 && c.bind == "127.0.0.138" && c.session_idle == 600, "the config keys");
    bool threw = false;
    try {
        WebAdminConfig d;
        apply_web_admin_config({{"web_bind", "0.0.0.0"}}, d);
    } catch (const std::runtime_error& e) {
        threw = has(e.what(), "not a loopback address");
    }
    require(threw, "a public bind is refused");
    threw = false;
    try {
        WebAdminConfig d;
        apply_web_admin_config({{"web_admin", "maybe"}}, d);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    require(threw, "a bad web_admin value");
    ServerConfig sc;
    const auto extra = parse_server_config(
        "web_admin=1\nweb_port=10081\nweb_bind=127.0.0.1\nweb_api_only=1\nplayer_web_api_only=1\ndnas_control=1\n", sc);
    require(extra.count("web_admin") && extra.count("web_port") && extra.count("web_bind"), "parse_server_config passes the web keys");
    apply_web_admin_config(extra, c);
    require(c.api_only && extra.at("player_web_api_only") == "1", "split-host API settings are loaded");
    require(extra.at("dnas_control") == "1", "parse_server_config forwards the DNAS helper opt-in to the app");
}

// ---- The platform field (ONLINE.md 7.1) -----------------------------------------------------------------------------

void test_hello_platform_field() {
    HelloInfo old;
    old.platform = Platform::Pc;
    old.build = 7;
    old.caps = cap::All;
    const auto old_bytes = encode_hello(old);
    require(old_bytes.size() == 15, "a hello without os is the older 15-byte body");
    const auto back = decode_hello(old_bytes);
    require(back && back->platform == Platform::Pc && back->build == 7 && back->os.empty(), "an older client's hello decodes, os empty");
    HelloInfo neu = old;
    neu.platform = Platform::Vita;
    neu.os = "vita";
    const auto new_bytes = encode_hello(neu);
    require(new_bytes.size() == 15 + 2 + 4, "the os text follows caps");
    HelloInfo same_prefix = neu;
    same_prefix.os.clear();
    const auto prefix = encode_hello(same_prefix);
    require(std::equal(prefix.begin(), prefix.end(), new_bytes.begin()), "an older server reads the same first 15 bytes");
    const auto nb = decode_hello(new_bytes);
    require(nb && nb->platform == Platform::Vita && nb->os == "vita" && nb->caps == cap::All, "the new hello round trip");
    auto broken = prefix;
    broken.push_back(200);  // a string length past the end
    broken.push_back(0);
    const auto bb = decode_hello(broken);
    require(bb && bb->os.empty(), "a malformed os is dropped, the hello still counts");
    HelloInfo odd = old;
    odd.os = "win dows";
    require(encode_hello(odd).size() == 15, "an invalid os is not sent");
    auto evil = prefix;
    for (auto byte : ExtWriter().str("a<b").bytes()) evil.push_back(byte);
    require(decode_hello(evil)->os.empty(), "an os with other characters is dropped");

    require(platform_label(ClientKind::Original, false, Platform::Ps2, "") == "Original disc (platform unknown)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "pcsx2") == "PCSX2" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "ps2") == "PS2 (hardware)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "ps3") == "PS3 (BC)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "psp") == "PSP (hardware)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "vita_livearea") == "PS Vita (LiveArea)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "vita_adrenaline") == "PS Vita (Adrenaline)" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "ppsspp") == "PPSSPP" &&
                platform_label(ClientKind::Original, false, Platform::Ps2, "pspc") == "PSPC",
            "connected player platform uses hardware detection, not a PS2 guess");
    require(platform_label(ClientKind::Port, true, Platform::Pc, "") == "port (unknown)", "an older port client");
    require(platform_label(ClientKind::Port, false, Platform::Unknown, "") == "port (unknown)", "no hello");
    require(platform_label(ClientKind::Port, true, Platform::Pc, "windows") == "PC (Windows)", "PC Windows");
    require(platform_label(ClientKind::Port, true, Platform::Pc, "linux") == "PC (Linux)", "PC Linux");
    require(platform_label(ClientKind::Port, true, Platform::Vita, "vita") == "PS Vita", "Vita");
    require(platform_label(ClientKind::Port, true, Platform::Ps5, "ps5") == "PS5", "PS5");
#if defined(_WIN32)
    require(this_platform_os() == "windows" && this_platform() == Platform::Pc, "this build: PC, Windows");
#elif defined(__linux__) && !defined(__vita__) && !defined(OMEGA_PS5)
    require(this_platform_os() == "linux" && this_platform() == Platform::Pc, "this build: PC, Linux");
#elif defined(__vita__)
    require(this_platform_os() == "vita" && this_platform() == Platform::Vita, "this build: Vita");
#endif
}

// ---- In memory: the server and the web admin ------------------------------------------------------------------------

struct WebHarness {
    AccountStore accounts{std::filesystem::path{}, 1000};
    std::uint64_t now = 1'700'000'000;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    std::set<std::uint32_t> closed;
    std::vector<std::string> logs;
    OmegaServer server;
    std::map<std::uint32_t, std::string> http_out;
    std::set<std::uint32_t> http_closed;
    WebAdmin web;
    std::uint32_t next_http = 5000;
    std::string cookie, csrf;

    static ServerConfig config() {
        ServerConfig c;
        c.admin_token = "tok-secret";
        return c;
    }
    explicit WebHarness(WebAdminConfig cfg = WebAdminConfig{true})
        : server(
              accounts, config(),
              [this](std::uint32_t c, std::vector<std::uint8_t> f) {
                  FrameReader r;
                  r.feed(f);
                  while (auto x = r.next()) inbox[c].push_back(std::move(*x));
              },
              [this](std::uint32_t c) { closed.insert(c); }, [this](const std::string& l) { logs.push_back(l); },
              [this] { return now; }),
          web(
              std::move(cfg), [this](std::uint32_t c, std::vector<std::uint8_t> b) { http_out[c].append(b.begin(), b.end()); },
              [this](std::uint32_t c) {
                  http_closed.insert(c);
                  web.on_disconnect(c);
              },
              [this](const std::string& l) { logs.push_back(l); }, [this] { return now; }) {
        web.attach(&server);
        web.set_version("test");
    }

    struct Reply {
        int status = 0;
        std::string head, body;
    };
    Reply http(const std::string& method, const std::string& path, const std::string& body = {}, std::string extra = {},
               bool with_marker = true, const std::string& host = "127.0.0.1:10081") {
        std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n";
        if (!cookie.empty()) req += "Cookie: " + std::string(WebAdmin::kCookie) + "=" + cookie + "\r\n";
        if (method == "POST") {
            if (with_marker) req += "X-Omega-Admin: 1\r\n";
            req += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
        }
        req += extra + "\r\n" + body;
        const std::uint32_t conn = next_http++;
        web.on_connect(conn, 0x7f000001);
        web.on_bytes(conn, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(req.data()), req.size()));
        Reply r;
        const std::string& out = http_out[conn];
        require(http_closed.count(conn) == 1, "the connection closes after its response: " + path);
        const auto split = out.find("\r\n\r\n");
        require(split != std::string::npos && out.rfind("HTTP/1.1 ", 0) == 0, "a response for " + path);
        r.status = std::stoi(out.substr(9, 3));
        r.head = out.substr(0, split);
        r.body = out.substr(split + 4);
        return r;
    }
    Reply sign_in_web(const std::string& name, const std::string& password) {
        Reply r = http("POST", "/api/login", "name=" + name + "&password=" + password);
        if (r.status == 200) {
            const auto at = r.head.find("Set-Cookie: omega_admin_session=");
            require(at != std::string::npos, "the session cookie is set");
            const auto start = at + std::string("Set-Cookie: omega_admin_session=").size();
            cookie = r.head.substr(start, r.head.find(';', start) - start);
            const auto c = r.body.find("\"csrf\":\"");
            csrf = r.body.substr(c + 8, 64);
        }
        return r;
    }
    Reply act(const std::string& form) { return http("POST", "/api/action", form, "X-CSRF-Token: " + csrf + "\r\n"); }

    void connect(std::uint32_t c, Platform p, const std::string& os) {
        server.on_connect(c, 0x0a000000u + c, ClientKind::Port);
        HelloInfo h;
        h.platform = p;
        h.build = 3;
        h.caps = cap::All;
        h.os = os;
        server.on_frame(c, Frame{ext::Hello, encode_hello(h)});
    }
    std::vector<Frame> take(std::uint32_t c, std::uint16_t id) {
        std::vector<Frame> out;
        auto& in = inbox[c];
        for (auto it = in.begin(); it != in.end();)
            if (it->type == id) {
                out.push_back(std::move(*it));
                it = in.erase(it);
            } else {
                ++it;
            }
        return out;
    }
    void sign_in_player(std::uint32_t c, const std::string& name) {
        server.on_frame(c, Frame{mid::SessionBegin, request::session_begin("sb")});
        const auto sb = take(c, mid::SessionBeginResponse);
        require(!sb.empty(), "session begin");
        const std::string key = get_str(sb.back().body, kSessionKeyOffset, kSessionKeyLength);
        server.on_frame(c, Frame{mid::AccountRegistration, request::registration(key, name, "pw-" + name)});
        server.on_frame(c, Frame{mid::GetPolicy, request::policy(key, false)});
        server.on_frame(c, Frame{mid::GetPolicy, request::policy(key, true)});
        server.on_frame(c, Frame{mid::GetAnnouncements, request::announcements(key)});
        server.on_frame(c, Frame{mid::AccountLogin, request::login(key, name, "pw-" + name)});
        const auto lr = take(c, mid::AccountLoginResponse);
        require(!lr.empty() && get_i32(lr.back().body, kStatusOffset) == 0, "login of " + name);
    }
    bool logged(const std::string& part) const {
        for (const auto& l : logs)
            if (has(l, part)) return true;
        return false;
    }
};

void test_web_admin_auth() {
    {
        WebHarness api(WebAdminConfig{.enabled = true, .api_only = true});
        require(api.http("GET", "/").status == 404 && api.http("HEAD", "/index.html").status == 404,
                "API-only admin listener does not serve the embedded dashboard");
        require(api.http("GET", "/api/status").status == 401 && api.sign_in_web("", "tok-secret").status == 200 &&
                    api.http("GET", "/api/status").status == 200,
                "API-only admin listener retains authentication");
    }
    WebHarness h;
    // The page: self-contained, a nonce shared by the CSP and the tags.
    const auto page = h.http("GET", "/");
    require(page.status == 200 && has(page.head, "Content-Type: text/html"), "the page");
    const auto n = page.head.find("'nonce-");
    require(n != std::string::npos, "the CSP names a nonce");
    const std::string nonce = page.head.substr(n + 7, 32);
    require(has(page.body, "<script nonce=\"" + nonce + "\">") && has(page.body, "<style nonce=\"" + nonce + "\">"), "the tags carry it");
    require(!has(page.body, "http://") && !has(page.body, "https://") && !has(page.body, "{{NONCE}}"), "no external resource");
    require(has(page.head, "X-Frame-Options: DENY") && has(page.head, "frame-ancestors 'none'"), "no framing");
    require(h.http("GET", "/", {}, {}, true, "evil.example:10081").status == 403, "DNS rebinding: another Host");
    require(h.http("GET", "/", {}, {}, true, "127.0.0.1:9999").status == 403, "another port in Host");
    require(h.http("PUT", "/").status == 405, "PUT");
    require(h.http("GET", "/nope").status == 404, "unknown path");
    require(h.http("GET", "/api/status").status == 401, "status needs a session");
    require(h.http("POST", "/api/action", "action=announce&text=x").status == 401, "actions need a session");
    require(h.http("POST", "/api/action", "action=dnas&operation=start").status == 401,
            "DNAS actions need a session too");
    const auto session = h.http("GET", "/api/session");
    require(session.status == 200 && has(session.body, "\"signed_in\":false"), "no session yet");

    // Sign-in: the marker header, the origin, then the token through the failed-login throttle.
    require(h.http("POST", "/api/login", "name=&password=tok-secret", {}, false).status == 403, "no X-Omega-Admin");
    require(h.http("POST", "/api/login", "name=&password=tok-secret", "Origin: http://evil.example\r\n").status == 403, "cross origin");
    require(h.http("POST", "/api/login", "name=&password=").status == 400, "an empty password");
    for (int i = 0; i < 5; ++i) require(h.sign_in_web("", "wrong").status == 403, "a wrong token");
    const auto locked = h.sign_in_web("", "tok-secret");
    require(locked.status == 403 && has(locked.body, "too many failed sign-ins"), "the token throttle (5 failures) locks the address: " + locked.body);
    h.now += 3600;  // past login_lockout and login_window
    const auto good = h.sign_in_web("", "tok-secret");
    require(good.status == 200 && has(good.body, "\"who\":\"token\""), "the token signs in: " + good.body);
    require(has(good.head, "HttpOnly; SameSite=Strict") && h.cookie.size() == 64 && h.csrf.size() == 64, "the cookie and the CSRF token");
    require(h.logged("admin web sign-in: token from 127.0.0.1"), "the sign-in is logged");
    require(!h.logged("tok-secret"), "the token is never logged");

    // CSRF on every POST.
    require(h.http("POST", "/api/action", "action=announce&text=x").status == 403, "no CSRF token");
    require(h.http("POST", "/api/action", "action=dnas&operation=stop").status == 403,
            "DNAS control shares the CSRF gate");
    require(h.http("POST", "/api/action", "action=announce&text=x", "X-CSRF-Token: " + std::string(64, 'a') + "\r\n").status == 403, "a wrong CSRF token");
    require(h.http("POST", "/api/action", "action=announce&text=x&csrf=" + h.csrf).status == 200, "the CSRF token as a form field");
    const auto via_header = h.act("action=announce&text=hello+all");
    require(via_header.status == 200 && has(via_header.body, "\"ok\":true") && has(via_header.body, "broadcast sent"), "an action");
    require(h.logged("admin web:token: broadcast hello all"), "the audit line names the web admin");
    require(has(h.act("action=dnas&operation=status").body, "unavailable") &&
                has(h.http("GET", "/api/status").body, "\"dnas\":\"unavailable\""),
            "DNAS control is unavailable without the optional Linux hook");


    // Accounts: a player who is not an admin, then an admin; the account throttle keys name@address.
    require(h.accounts.create("Boss", "pw-boss", h.now) == CreateResult::Created && h.accounts.create("Pleb", "pw-pleb", h.now) == CreateResult::Created,
            "accounts");
    h.accounts.set_admin("Boss", true);
    const std::string token_cookie = h.cookie;
    h.cookie.clear();
    require(h.sign_in_web("Pleb", "pw-pleb").status == 403, "not an admin");
    require(h.sign_in_web("Boss", "nope").status == 403, "a wrong password");
    require(h.logged("admin web sign-in refused for 'Boss' from 127.0.0.1: wrong name or password"), "refusal logged");
    const auto boss = h.sign_in_web("Boss", "pw-boss");
    require(boss.status == 200 && has(boss.body, "\"who\":\"Boss\""), "an admin account signs in");
    require(h.web.session_count() == 2, "two sessions");
    const auto status = h.http("GET", "/api/status");
    require(status.status == 200 && has(status.body, "\"web_sessions\":2"), "status with a session");
    // Sign out; the session is gone.
    require(h.http("POST", "/api/logout", "", "X-CSRF-Token: " + h.csrf + "\r\n").status == 200, "sign out");
    require(h.http("GET", "/api/status").status == 401, "the session is gone");
    // Idle expiry.
    h.cookie = token_cookie;
    require(h.http("GET", "/api/status").status == 200, "the token session still works");
    h.now += 1801;
    h.web.tick();
    require(h.http("GET", "/api/status").status == 401 && h.web.session_count() == 0, "an idle session expires");
    // A restart (a new server attached) signs everybody out.
    h.now += 4000;
    h.cookie.clear();
    require(h.sign_in_web("", "tok-secret").status == 200, "again");
    h.web.attach(nullptr);
    require(h.web.session_count() == 0 && h.http("GET", "/api/status").status == 503, "detached: 503");
    h.web.attach(&h.server);
    require(h.http("GET", "/api/status").status == 401, "a restart signs out");
    // Request timeout: a request that never completes is answered 408 and closed.
    const std::uint32_t slow = 99999;
    h.web.on_connect(slow, 0x7f000001);
    h.web.on_bytes(slow, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>("GET / HT"), 8));
    h.now += 11;
    h.web.tick();
    require(h.http_closed.count(slow) && has(h.http_out[slow], "408"), "a slow request times out");
}

void test_web_admin_json_and_actions() {
    WebHarness h;
    h.connect(1, Platform::Pc, "windows");
    h.sign_in_player(1, "Winnie");
    h.connect(2, Platform::Pc, "");  // a client older than 134web1 (no os)
    h.sign_in_player(2, "Oldie");
    h.connect(3, Platform::Vita, "vita");
    h.sign_in_player(3, "Vito");
    h.server.on_connect(4, 0x0a000004, ClientKind::Original);  // an original session, not logged in yet
    require(h.server.accept_original_client(4, 10411, "RT client 1.8.132, target 1, software id 10411"),
            "The Omega Strain is accepted on the original-client listener");
    h.server.on_frame(1, Frame{mid::CreateGame, request::create_game("", "Room\t4\t0\t1\t0")});
    const auto cg = h.take(1, mid::CreateGameResponse);
    require(!cg.empty() && get_i32(cg.back().body, kStatusOffset) == 0, "create game");
    const auto world = static_cast<std::uint32_t>(get_i32(cg.back().body, 0x1c));
    h.server.on_frame(3, Frame{mid::JoinGame, request::join_game("", world)});
    require(h.sign_in_web("", "tok-secret").status == 200, "sign in");
    std::vector<std::string> dnas_calls;
    h.server.set_dnas_control([&](std::string_view action) {
        if (action.empty()) return std::string("running");
        dnas_calls.emplace_back(action);
        return std::string(action) + " queued";
    });
    require(has(h.http("GET", "/api/status").body, "\"dnas\":\"running\""),
            "the page sees the cached DNAS state");
    for (const char* op : {"status", "start", "stop", "restart"}) {
        const auto result = h.act(std::string("action=dnas&operation=") + op);
        require(result.status == 200 && has(result.body, "\"ok\":true") &&
                    has(result.body, std::string(op) + " queued"),
                std::string("authenticated DNAS ") + op);
    }
    require(dnas_calls == std::vector<std::string>({"status", "start", "stop", "restart"}) &&
                h.logged("admin web:token: dnas restart"),
            "only the four fixed DNAS operations reach the hook and are audited");
    require(h.act("action=dnas&operation=destroy").status == 400 &&
                h.act("action=dnas&operation=start%20restart").status == 400 &&
                h.server.admin_command("dnas start extra", "console").rfind("dnas:", 0) == 0 &&
                dnas_calls.size() == 4,
            "unlisted and multiword DNAS commands never reach the helper hook");

    const auto s = h.http("GET", "/api/status").body;
    for (const char* key : {"\"server\":{", "\"name\":\"omega_server\"", "\"version\":\"test\"", "\"uptime_s\":", "\"connections\":{\"total\":4,\"port\":3,\"original\":1}",
                            "\"logged_in\":3", "\"pending\":null", "\"players\":[", "\"games\":[", "\"results\":[", "\"bans\":[", "\"stats\":{",
                            "\"tick\":{", "\"memory\":"})
        require(has(s, key), std::string("status has ") + key + ": " + s.substr(0, 400));
    require(has(s, "\"name\":\"Winnie\",\"account_id\":") && has(s, "\"platform\":\"PC (Windows)\",\"platform_reported\":\"pc\",\"os\":\"windows\""),
            "the Windows player");
    require(has(s, "\"platform\":\"port (unknown)\",\"platform_reported\":\"pc\",\"os\":\"\""), "the older client");
    require(has(s, "\"platform\":\"PS Vita\",\"platform_reported\":\"vita\""), "the Vita player");
    require(has(s, "\"platform\":\"Original disc (platform unknown)\",\"platform_reported\":\"ps2\"") && has(s, "\"kind\":\"original\"") &&
                has(s, "\"note\":\"RT client 1.8.132, target 1, software id 10411\""),
            "the original session");
    require(has(s, "\"address\":\"10.0.0.1\"") && has(s, "\"lobby\":\"in game\"") && has(s, "\"game\":\"Room\\t4\\t0\\t1\\t0\""), "address, where, game");
    require(has(s, "\"world_id\":" + std::to_string(world) + ",\"name\":\"Room\"") && has(s, "\"name_fields\":[4,0,1,0]") &&
                has(s, "\"host\":\"Winnie\"") && has(s, "{\"name\":\"Vito\",\"platform\":\"PS Vita\"}"),
            "the game with its players' platforms: " + s);
    require(has(s, "\"world_ids\":[" + std::to_string(world) + "]"), "the module exposes its native match IDs");

    // Actions, each through admin_command with the web admin's name.
    require(has(h.act("action=message&name=Oldie&text=hello+there").body, "message sent to Oldie"), "message");
    bool got = false;
    for (const auto& f : h.take(2, ext::Notice)) {
        ExtReader r(f.body);
        const auto code = r.u32();
        got = got || (code == notice::Info && r.str() == "Admin: hello there");
    }
    require(got, "the player gets the private line");
    require(h.logged("admin web:token: msg Oldie hello there"), "message audited");
    const auto offline = h.act("action=message&name=Nobody&text=x");
    require(has(offline.body, "\"ok\":false") && has(offline.body, "not online"), "message to nobody");
    require(h.act("action=message&name=a+b&text=x").status == 400, "a name with a space is refused");
    require(h.act("action=frobnicate").status == 400, "unknown action");
    require(h.act("action=announce&text=line1%0Abroadcast+evil").status == 200 && h.logged("admin web:token: broadcast line1 broadcast evil"),
            "a newline in a text becomes a space (one command line)");
    require(has(h.act("action=close&world=" + std::to_string(world)).body, "closed world"), "close game");
    require(h.server.games().empty(), "the game is closed");
    require(h.act("action=close&world=12abc").status == 400, "a bad world id");
    require(has(h.act("action=kick&name=Oldie&reason=testing").body, "kicked Oldie") && h.closed.count(2), "kick");
    require(h.act("action=ban&name=Vito&duration=soon").status == 400, "a bad duration");
    require(has(h.act("action=ban&name=Vito&duration=2h&reason=spam").body, "banned Vito"), "ban");
    require(has(h.act("action=ban&name=Vito&hours=1&minutes=30&seconds=15&reason=hms").body, "banned Vito for 5415s"), "ban via hours+minutes+seconds");
    require(has(h.act("action=ban&name=Vito&until=" + std::to_string(h.now + 3661) + "&reason=datepicker").body, "banned Vito for 3661s"), "ban via date picker until timestamp");
    require(has(h.act("action=ban&name=Vito&amount=2&unit=w&reason=two+weeks").body, "banned Vito for 2w"), "ban weeks via amount+unit");
    require(has(h.act("action=ban&name=Vito&unit=indefinite&reason=forever").body, "banned Vito permanently"), "ban indefinite via unit");
    require(has(h.act("action=ban&name=Vito&duration=2h&reason=spam").body, "banned Vito"), "ban reset to 2h");
    const auto banned = h.http("GET", "/api/status").body;
    require(has(banned, "\"bans\":[{\"name\":\"Vito\",\"until\":" + std::to_string(h.now + 7200) + ",\"reason\":\"spam\"}]"), "the ban list");
    require(has(h.act("action=unban&name=Vito").body, "unbanned Vito") && h.logged("admin web:token: unban Vito"), "unban");
    require(has(h.act("action=shutdown&seconds=120&reason=update").body, "shutdown in 120 s"), "shutdown");
    const auto pending = h.http("GET", "/api/status").body;
    require(has(pending, "\"pending\":{\"kind\":\"shutdown\",\"seconds_left\":120,\"reason\":\"update\"}"), "the pending shutdown");
    require(has(h.act("action=cancel").body, "cancelled") && has(h.http("GET", "/api/status").body, "\"pending\":null"), "cancel");
    require(has(h.act("action=cancel").body, "\"ok\":false"), "nothing to cancel");
    require(has(h.act("action=restart&seconds=now").body, "restart in 0 s"), "restart now");
    require(h.act("action=restart&seconds=100000").status == 400, "too far ahead");
    h.act("action=cancel");
    // The log tail.
    const auto log = h.http("GET", "/api/log?after=0");
    require(log.status == 200 && has(log.body, "\"next\":") && has(log.body, "\"lines\":["), "the log tail");
    h.web.note_log("2026-11-01 one");
    h.web.note_log("2026-11-01 two <b>");
    const auto tail = h.http("GET", "/api/log?after=1").body;
    require(has(tail, "{\"seq\":2,\"text\":\"2026-11-01 two \\u003cb\\u003e\"}") && !has(tail, "\"seq\":1,"), "after= and escaping");
    // The console's help names the new command.
    require(has(h.server.admin_command("help", "console"), "msg <name> <text>"), "help");
}

void test_web_admin_accounts() {
    WebHarness h;
    for (int i = 0; i < 53; ++i) {
        const std::string name = std::string("Player") + (i < 10 ? "0" : "") + std::to_string(i);
        require(h.accounts.create(name, "private-password-" + std::to_string(i), h.now + i) == CreateResult::Created,
                "create offline account for account pages");
    }
    h.accounts.set_admin("Player00", true);
    require(h.http("GET", "/api/accounts").status == 401, "account list needs an admin session");
    require(h.sign_in_web("", "tok-secret").status == 200, "account list admin sign-in");
    require(h.http("POST", "/api/accounts", "").status == 403, "account endpoint still enforces POST CSRF");
    require(h.http("GET", "/api/accounts?limit=51").status == 400 &&
                h.http("GET", "/api/accounts?page=1000001").status == 400 &&
                h.http("GET", "/api/accounts?q=%XX").status == 400,
            "account query and page bounds");
    const auto first = h.http("GET", "/api/accounts?page=0&limit=25");
    const auto second = h.http("GET", "/api/accounts?page=1&limit=25");
    const auto last = h.http("GET", "/api/accounts?page=2&limit=25");
    require(first.status == 200 && has(first.body, "\"total\":53,\"accounts\":[") &&
                has(first.body, "\"name\":\"Player00\"") && has(first.body, "\"admin\":true") &&
                !has(first.body, "\"name\":\"Player25\""), "first account page and safe admin metadata");
    require(second.status == 200 && has(second.body, "\"name\":\"Player25\"") &&
                !has(second.body, "\"name\":\"Player00\""), "second account page");
    require(last.status == 200 && has(last.body, "\"name\":\"Player52\"") &&
                !has(last.body, "\"name\":\"Player25\""), "last account page");
    const Account* a = h.accounts.find("Player00");
    require(a && !has(first.body, a->salt_hex) && !has(first.body, a->digest_hex) &&
                !has(first.body, "salt_hex") && !has(first.body, "digest_hex") &&
                !has(first.body, "private-password") && !has(h.http("GET", "/api/status").body, "\"accounts\":["),
            "account endpoint excludes credentials and status polling excludes the account list");
    const auto found = h.http("GET", "/api/accounts?q=pLaYeR4&limit=25");
    require(found.status == 200 && has(found.body, "\"total\":10") &&
                has(found.body, "\"name\":\"Player40\"") && !has(found.body, "\"name\":\"Player39\""),
            "case-insensitive substring search");
    require(h.act("action=user_game&name=Player40&game_id=sfdm").status == 200, "assign native game scope");
    const auto scoped = h.http("GET", "/api/accounts?game=sfdm&q=player4&limit=1");
    require(scoped.status == 200 && has(scoped.body, "\"total\":1") && has(scoped.body, "\"name\":\"Player40\""),
            "native account game scope is applied before pagination");
    require(h.http("GET", "/api/accounts?q=missing").status == 200 &&
                has(h.http("GET", "/api/accounts?q=missing").body, "\"total\":0,\"accounts\":[]"),
            "empty search result");
    require(h.act("action=ban&name=Player50&duration=2h&reason=offline+abuse").status == 200,
            "ban offline account through existing authenticated action");
    const auto banned = h.http("GET", "/api/accounts?q=Player50").body;
    require(has(banned, "\"banned\":true,\"ban_until\":" + std::to_string(h.now + 7200) +
                            ",\"ban_reason\":\"offline abuse\"") && h.accounts.find("Player50")->banned_at(h.now),
            "duration and reason appear in account listing");
    h.now += 7201;
    require(h.sign_in_web("", "tok-secret").status == 200,
            "admin signs in again after the two-hour jump expires the web session");
    require(has(h.http("GET", "/api/accounts?q=Player50").body, "\"banned\":false"),
            "expired ban is no longer active");
    require(h.act("action=unban&name=Player50").status == 200 &&
                has(h.http("GET", "/api/accounts?q=Player50").body, "\"ban_until\":0,\"ban_reason\":\"\""),
            "unban offline account through existing authenticated action");
    require(has(WebAdmin::page("nonce"), "id=\"accountTable\"") && has(WebAdmin::page("nonce"), "/api/accounts"),
            "account editor is present in the authenticated page");
}

void test_account_deletion() {
    WebHarness h;
    require(h.sign_in_web("", "tok-secret").status == 200, "delete admin sign in");
    std::uint32_t id = 0, other = 0;
    h.accounts.create("DeleteMe", "pw-DeleteMe", h.now, &id);
    h.accounts.create("KeepMe", "pw", h.now, &other);
    StatsBlob blob{}; blob[0] = kStatsBlobVersion;
    h.server.stats().update(id, blob, h.now);
    h.server.stats().update(other, blob, h.now);
    GameResult result; result.host = id;
    result.players.push_back({id,"DeleteMe",blob,blob});
    result.players.push_back({other,"KeepMe",blob,blob});
    h.server.stats().add_result(result);
    h.server.social().add_contacts(id, other);
    const auto cell = h.server.social().create_clan(id, "DeleteCell");
    h.connect(1, Platform::Pc, "windows");
    h.sign_in_player(1, "DeleteMe");
    h.server.on_frame(1, Frame{mid::CreateGame, request::create_game("", "DeletionRoom\t4\t0\t1\t0")});
    require(!h.server.games().empty(), "active game before deletion");
    const auto form = "action=delete_account&name=DeleteMe&account_id=" + std::to_string(id);
    require(h.act(form + "&confirm_name=wrong").status == 400, "typed confirmation required");
    require(h.http("POST", "/api/action", form + "&confirm_name=DeleteMe").status == 403, "delete requires CSRF");
    require(h.act(form + "&confirm_name=DeleteMe").status == 200, "delete succeeds");
    require(h.server.players().empty() && h.server.games().empty(), "deletion closes active host session and game");
    require(!h.accounts.find(id) && h.accounts.find(other), "only target account deleted");
    require(!h.server.stats().find(id) && h.server.stats().find(other), "only target stats deleted");
    require(h.server.stats().results().front().host == 0 && h.server.stats().results().front().players.size() == 1,
            "history stripped without deleting other players");
    require(!h.server.social().is_contact(other,id) && !h.server.social().clan_for(id), "social cleanup");
    h.accounts.create("DeleteMe", "pw", h.now);
    require(h.act(form + "&confirm_name=DeleteMe").status == 400, "stale id cannot delete replacement");
    using Job = std::pair<OmegaServer::PasswordWork, OmegaServer::PasswordDone>;
    std::vector<Job> jobs;
    h.server.set_hash_runner([&](auto work, auto done) { jobs.emplace_back(std::move(work),std::move(done)); });
    OmegaServer::PlayerSignIn pending;
    const auto replacement_id = h.accounts.find("DeleteMe")->id;
    h.server.player_sign_in(1,"DeleteMe","pw",[&](auto r) { pending = std::move(r); });
    require(jobs.size() == 1,"queued login before retirement");
    h.server.delete_account(replacement_id,"DeleteMe","token");
    h.accounts.create("DeleteMe","pw",h.now);
    jobs.front().second(jobs.front().first());
    require(!pending.ok,"old password work cannot authenticate replacement account");
    const auto path = std::filesystem::temp_directory_path() / ("omega_delete_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".txt");
    AccountStore store(path, 1000); std::uint32_t old_id=0,new_id=0;
    store.create("Old", "pw", h.now, &old_id); store.erase(old_id); store.save();
    AccountStore reloaded(path,1000); reloaded.load(); reloaded.create("New","pw",h.now,&new_id);
    require(new_id > old_id && reloaded.deleted_ids().contains(old_id), "deleted ids survive restart and are never reused");
    WebHarness failed;
    const auto account_path = path.string() + ".accounts";
    failed.accounts = AccountStore(account_path, 1000);
    std::uint32_t failed_id = 0;
    failed.accounts.create("Pending", "pw", failed.now, &failed_id);
    failed.accounts.save();
    // An ordinary file used as a parent forces a portable secondary-store error.
    failed.server.stats() = StatsStore(std::filesystem::path(account_path) / "stats");
    failed.server.stats().update(failed_id, blob, failed.now);
    require(has(failed.server.delete_account(failed_id,"Pending","token"),"cleanup pending"), "secondary failure is not reported as full success");
    AccountStore retired(account_path,1000); retired.load();
    require(!retired.find(failed_id) && retired.deleted_ids().contains(failed_id), "retirement persists despite secondary failure");
    std::filesystem::rename(account_path, account_path + ".retained");
    failed.now += 6;
    failed.server.recover_deleted_accounts();
    StatsStore cleaned(std::filesystem::path(account_path) / "stats"); cleaned.load();
    require(!cleaned.find(failed_id), "failed secondary cleanup retries and persists successfully");

}

void test_web_policy_editor() {
    WebHarness h;
    const auto dir = std::filesystem::temp_directory_path() /
        ("omega_web_policy_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    const auto file = dir / "policy.txt";
    h.server.set_policy_file(file.string(), 2);
    require(h.http("GET", "/api/status").status == 401 &&
                h.http("POST", "/api/action", "action=policy_text&part=usage&value=bad").status == 401,
            "policy text and edits require an admin session");
    require(h.sign_in_web("", "tok-secret").status == 200, "policy editor sign-in");
    require(h.http("POST", "/api/action", "action=policy_text&part=usage&value=bad").status == 403,
            "policy save requires CSRF");
    const auto initial = h.http("GET", "/api/status").body;
    require(has(initial, "\"policy\":{\"version\":1,\"usage\":") &&
                h.server.config().policy_version == 1 && !std::filesystem::exists(file),
            "loading the editor exposes current text without mutating policy or writing a file");

    const auto usage = h.act("action=policy_text&part=usage&value=First%0ASecond%5Cpath");
    require(usage.status == 200 && has(usage.body, "\"ok\":true") &&
                h.server.config().usage_policy == "First\nSecond\\path" && h.server.config().policy_version == 2,
            "Terms of Use multiline and backslash round-trip through the admin command");
    require(has(h.http("GET", "/api/status").body, "\"usage\":\"First\\nSecond\\\\path\""),
            "the authenticated status returns the saved text");
    require(has(h.act("action=policy_text&part=privacy&value=clear").body, "\"ok\":true") &&
                h.server.config().privacy_policy == "clear" && h.server.config().policy_version == 3,
            "the literal privacy text clear is distinct from the old clear command");
    require(has(h.act("action=policy_text&part=privacy&value=").body, "\"ok\":true") &&
                h.server.config().privacy_policy.empty() && h.server.config().policy_version == 4,
            "empty privacy skips its original policy page and bumps the existing version");

    require(has(h.act("action=policy_announcement&operation=add&value=Opening%0ASoon").body, "\"ok\":true") &&
                h.server.config().announcements.size() == 2 && h.server.config().announcements[1] == "Opening\nSoon",
            "multiline announcement added");
    require(has(h.act("action=policy_announcement&operation=set&index=1&value=Community%0AEvent").body, "\"ok\":true") &&
                h.server.config().announcements[0] == "Community\nEvent",
            "an existing announcement edited in place");
    require(has(h.act("action=policy_announcement&operation=del&index=2").body, "\"ok\":true") &&
                h.server.config().announcements.size() == 1 && h.server.config().policy_version == 4,
            "announcement removal retains the established policy-version rule");

    const auto before = h.server.config().usage_policy;
    for (const auto& form : {
             std::string("action=policy_text&part=usage&value=x%0A%5Bprivacy%5D"),
             std::string("action=policy_text&part=usage&value=bad%00byte"),
             std::string("action=policy_text&part=usage&value=bad+"),
             "action=policy_text&part=usage&value=" + std::string(8193, 'x'),
             std::string("action=policy_text&part=unknown&value=x"),
             std::string("action=policy_announcement&operation=set&index=0&value=x")})
        require(h.act(form).status == 400, "malformed or oversized policy fields are refused");
    require(h.server.config().usage_policy == before && h.server.config().policy_version == 4,
            "rejected edits do not alter policy");

    // Discord card layout editor: custom image URLs per game version, platform icons, field checkboxes & ordering.
    ServerConfig::DiscordCardConfig custom_card = ServerConfig::default_discord_card_config();
    custom_card.bot_username = "Agency Dispatch";
    custom_card.always_green_border = true;
    custom_card.image_us = "https://cdn.discordapp.com/attachments/1/2/ntsc_custom.png";
    custom_card.image_pal = "https://cdn.discordapp.com/attachments/1/2/pal_custom.png";
    custom_card.image_jp = "https://cdn.discordapp.com/attachments/1/2/jp_custom.png";
    custom_card.player_show_platform = true;
    custom_card.icon_ps2 = "<:ps2:999>";
    custom_card.icon_xbox = "<:xbox:888>";
    custom_card.icon_img_ps2 = "data:image/png;base64,iVBORw0KGgo=";
    for (auto& f : custom_card.fields) {
        if (f.id == "world_id") f.enabled = true;
        if (f.id == "status") f.label = "Match State";
    }
    std::swap(custom_card.fields[0], custom_card.fields[1]);
    const std::string spec = format_discord_card_config(custom_card);
    auto encode_form = [](std::string_view s) {
        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string out;
        for (unsigned char c : s) {
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.') out.push_back(static_cast<char>(c));
            else { out.push_back('%'); out.push_back(kHex[c >> 4]); out.push_back(kHex[c & 0x0f]); }
        }
        return out;
    };
    require(has(h.act("action=discord&operation=set_card&spec=" + encode_form(spec)).body, "\"ok\":true"),
            "web admin saves custom Discord card layout");
    require(h.server.config().discord_card == custom_card, "custom Discord card config applied in memory");
    const auto status_after_card = h.http("GET", "/api/status").body;
    require(has(status_after_card, "\"discord\":{\"webhook\":\"\",\"webhooks\":[],\"card\":{") &&
                !has(status_after_card, "\"discord_card\":") &&
                has(status_after_card, "\"bot_username\":\"Agency Dispatch\"") &&
                has(status_after_card, "\"always_green_border\":true") &&
                has(status_after_card, "\"image_pal\":\"https://cdn.discordapp.com/attachments/1/2/pal_custom.png\"") &&
                has(status_after_card, "\"icon_xbox\":\"\\u003c:xbox:888\\u003e\"") &&
                has(status_after_card, "\"player_show_platform\":true"),
            "status JSON exposes custom Discord card settings");
    const std::string sfos_h1 = "https://discord.com/api/webhooks/111111111111111111/sfostoken1";
    const std::string sfos_h2 = "https://discord.com/api/webhooks/222222222222222222/sfostoken2";
    const std::string uya_h1 = "https://discord.com/api/webhooks/333333333333333333/uyatoken1";
    const std::string uya_h2 = "https://discord.com/api/webhooks/444444444444444444/uyatoken2";
    require(h.act("action=discord&game_id=sfos&operation=add&url=" + encode_form(sfos_h1)).status == 200 &&
                h.act("action=discord&game_id=sfos&operation=add&url=" + encode_form(sfos_h2)).status == 200 &&
                h.act("action=discord&game_id=rcuya&operation=add&url=" + encode_form(uya_h1)).status == 200 &&
                h.act("action=discord&game_id=rcuya&operation=add&url=" + encode_form(uya_h2)).status == 200,
            "each game module can add multiple independent Discord webhooks");
    require(h.server.discord_webhooks_for_module("sfos") == std::vector<std::string>{sfos_h1, sfos_h2} &&
                h.server.discord_webhooks_for_module("rcuya") == std::vector<std::string>{uya_h1, uya_h2},
            "sfos and rcuya maintain separate multi-webhook lists");
    ServerConfig::DiscordCardConfig custom_uya_card = ServerConfig::default_uya_discord_card_config();
    custom_uya_card.bot_username = "Phoenix Dispatch";
    require(has(h.act("action=discord&game_id=rcuya&operation=set_card&spec=" +
                      encode_form(format_discord_card_config(custom_uya_card))).body, "\"ok\":true") &&
                h.server.config().uya_discord_card.bot_username == "Phoenix Dispatch" &&
                h.server.config().discord_card.bot_username == "Agency Dispatch",
            "UYA card layout saves independently of SFOS card layout");
    std::vector<std::pair<std::string, std::string>> uya_notifies;
    h.server.set_discord_notify([&](std::uint32_t wid, OmegaServer::DiscordAction act_kind,
                                    const std::string& url, const std::string& payload) -> std::string {
        (void)wid;
        (void)act_kind;
        uya_notifies.emplace_back(url, payload);
        return "queued";
    });
    UyaMatchState uya_g;
    uya_g.world_id = 7;
    uya_g.name = "Bakisi Room";
    uya_g.region = "NTSC-U/C";
    uya_g.city = "Aquatos";
    uya_g.map = "Bakisi Isles";
    uya_g.mode = "Siege";
    uya_g.rules = "15 min, Base Destroyed, Vehicles";
    uya_g.weapons = "All 8 Enabled";
    uya_g.status = "open";
    uya_g.host = "Ratchet";
    uya_g.player_count = 1;
    uya_g.max_players = 2;
    uya_g.players = {{"Ratchet", "PS2"}};
    h.server.sync_uya_discord_games({uya_g});
    require(uya_notifies.size() == 2 && uya_notifies[0].first == uya_h1 && uya_notifies[1].first == uya_h2 &&
                has(uya_notifies[0].second, "Open to join") && has(uya_notifies[0].second, "Map: Bakisi Isles"),
            "UYA match creation broadcasts Open to join to all configured UYA webhooks");
    uya_notifies.clear();
    uya_g.status = "full";
    uya_g.player_count = 2;
    uya_g.players = {{"Ratchet", "PS2"}, {"Clank", "PCSX2"}};
    h.server.sync_uya_discord_games({uya_g});
    require(uya_notifies.size() == 2 && has(uya_notifies[0].second, "Full") &&
                !has(uya_notifies[0].second, "Playing") && has(uya_notifies[0].second, "[PCSX2] **Clank**"),
            "UYA staging lobby filling up broadcasts Full (not Playing) with platform badges");
    uya_notifies.clear();
    uya_g.status = "in_progress";
    h.server.sync_uya_discord_games({uya_g});
    require(uya_notifies.size() == 2 && has(uya_notifies[0].second, "Playing"),
            "UYA match launch broadcasts Playing to all UYA webhooks");
    uya_notifies.clear();
    h.server.sync_uya_discord_games({});
    require(uya_notifies.size() == 2 && has(uya_notifies[0].second, "Ended"),
            "UYA match closing broadcasts Ended to all UYA webhooks");
    require(h.act("action=discord&game_id=rcuya&operation=remove&url=" + encode_form(uya_h1)).status == 200 &&
                h.server.discord_webhooks_for_module("rcuya") == std::vector<std::string>{uya_h2} &&
                h.act("action=discord&game_id=rcuya&operation=clear").status == 200 &&
                h.server.discord_webhooks_for_module("rcuya").empty() &&
                h.server.discord_webhooks_for_module("sfos").size() == 2,
            "clearing UYA webhooks does not affect SFOS webhooks");
    require(h.act("action=discord&game_id=sfos&operation=clear").status == 200 &&
                h.server.discord_webhooks_for_module("sfos").empty(),
            "Omega Strain can clear its match webhooks");

    std::ifstream input(file, std::ios::binary);
    const bool input_opened = input.is_open();
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const bool input_good = input.good() || input.eof();
    input.close();
    const auto saved = buffer.str();
    ServerConfig reloaded;
    parse_policy_file(saved, reloaded);
    require(input_opened && input_good && reloaded.policy_version == 4 &&
                reloaded.usage_policy == h.server.config().usage_policy &&
                reloaded.privacy_policy == h.server.config().privacy_policy &&
                reloaded.announcements == h.server.config().announcements &&
                reloaded.discord_card == custom_card &&
                reloaded.uya_discord_card == custom_uya_card &&
                std::filesystem::exists(file.string() + ".bak.1"),
            "the web edits use the existing atomic policy file and rotating backups; reload reproduces them");
    require(has(h.act("action=discord&operation=reset_card").body, "\"ok\":true") &&
                h.server.config().discord_card == ServerConfig::default_discord_card_config(),
            "reset_card restores default Discord card config");
    {
        OmegaServer::OutbreakSnapshot ob;
        ob.running = true;
        ob.reobf1.module_id = "reobf1";
        ob.reobf1.enabled = true;
        ob.reobf1.online_players = 1;
        ob.reobf1.active_matches = 1;
        OmegaServer::OutbreakRoomView rm;
        rm.room_oid = 12;
        rm.game_id = "reobf1";
        rm.name = "RPD Patrol";
        rm.scenario_name = "Outbreak";
        rm.in_game = true;
        rm.match_elapsed_s = 125;
        rm.cur_players = 1;
        rm.launched_players = 2;
        OmegaServer::OutbreakRoomMemberView m;
        m.user_id = 501;
        m.username = "alyssa";
        m.nickname = "Alyssa";
        m.character_id = 5;
        m.is_host = true;
        m.telemetry.active = true;
        m.telemetry.character_id = 5;
        m.telemetry.character_name = "Alyssa Ashcroft";
        m.telemetry.room_name = "Staff Room";
        m.telemetry.hp = 1600;
        m.telemetry.max_hp = 2000;
        m.telemetry.personal_item_icon = "personal_alyssa";
        rm.members.push_back(m);
        ob.reobf1.rooms.push_back(rm);
        h.server.set_outbreak_snapshot(ob);
        const auto st_ob = h.http("GET", "/api/status").body;
        require(has(st_ob, "\"outbreak\":{\"running\":true") &&
                    has(st_ob, "\"RPD Patrol\"") &&
                    has(st_ob, "\"Staff Room\"") &&
                    has(st_ob, "\"personal_alyssa\""),
                "web admin status exposes Outbreak room and Stage-1 survivor telemetry");
    }
    const std::string legacy = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz";
    parse_server_config("discord_webhook=" + legacy, reloaded);
    require(reloaded.discord_webhook_url == legacy, "legacy startup webhook is loaded before policy");
    parse_policy_file(saved, reloaded);
    require(reloaded.discord_webhook_url.empty(), "an empty saved webhook does not restore a legacy config webhook");
    std::error_code rm_ec;
    std::filesystem::remove_all(dir, rm_ec);
}

void test_uya_web_control() {
    namespace fs = std::filesystem;
    struct ControlDirectory {
        const char* key = "OPENMEDIUS_UYA_CONTROL_DIR";
        const fs::path path = fs::absolute("web-uya-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::string original;
        ControlDirectory() {
            if (const char* value = std::getenv(key)) original = value;
            fs::create_directories(path / "reset");
        }
        ~ControlDirectory() {
            set(original);
            std::error_code ec;
            fs::remove_all(path, ec);
        }
        void set(const std::string& value) const {
#ifdef _WIN32
            _putenv_s(key, value.c_str());
#else
            if (value.empty()) unsetenv(key);
            else setenv(key, value.c_str(), 1);
#endif
        }
    } dir;
    const auto menu = dir.path / "menu.json", status = dir.path / "status.json";
    auto write = [](const fs::path& path, std::string_view text) {
        std::ofstream out(path, std::ios::binary);
        out << text;
        require(out.good(), "write UYA fixture");
    };
    auto read = [](const fs::path& path) {
        std::ifstream in(path, std::ios::binary);
        std::ostringstream s;
        s << in.rdbuf();
        return s.str();
    };
    WebHarness h;
    WebPlayers portal({}, {}, {}, {}, [&] { return h.now; });
    portal.attach(&h.server);
    auto public_request = [&](std::string path) {
        HttpRequest req;
        req.method = "GET";
        req.path = std::move(path);
        req.headers.emplace_back("host", "127.0.0.1:10082");
        std::optional<HttpResponse> response;
        portal.handle(req, 0x7f000001, [&](HttpResponse r) { response = std::move(r); });
        require(response.has_value(), "anonymous UYA response completes");
        return *response;
    };
    const std::string edit = "action=uya_menu&part=eula&title=New+EULA&body=One%0ATwo%3C%26%3E";
    const std::string reset = "action=uya_reset_stale&account_id=";
    dir.set(dir.path.filename().string());
    require(public_request("/api/uya/menu").status == 404, "relative control path does not opt in");
    dir.set(dir.path.string());
    require(h.http("GET", "/api/status").status == 401 && h.http("POST", "/api/action", edit).status == 401,
            "anonymous admin requests cannot see Horizon snapshot or edit menu");
    const auto defaults = public_request("/api/uya/menu");
    require(defaults.status == 200 && has(defaults.body, "\"UyaEulaTitle\":\"OpenMedius UYA Test Terms\"") &&
                has(defaults.body, "\"UyaAnnouncementTitle\":\"Welcome to OpenMedius UYA\"") && !fs::exists(menu),
            "public UYA policy loads defaults without changing storage");
    const auto public_page = public_request("/");
    require(has(public_page.body, "Each game has its own separate account") &&
                has(public_page.body, "id=\"registerForm\"") && has(public_page.body, "/api/uya/menu"),
            "the public page offers unified per-game registration and menu information");
    require(h.sign_in_web("", "tok-secret").status == 200, "sign in to UYA admin");
    require(h.http("POST", "/api/action", edit).status == 403 &&
                h.http("POST", "/api/action", reset + "42").status == 403,
            "UYA mutations require existing CSRF protection");
    require(has(h.http("GET", "/api/status").body, "\"can_queue_reset\":false,\"snapshot\":null"),
            "no snapshot is unavailable, not zero stats");

    write(menu, R"({"UyaAnnouncementTitle":"Current \u004Eotice","UyaAnnouncementBody":null,"OtherSetting":{"keep":[1,true]}})");
#ifndef _WIN32
    const auto previous_mask = umask(0077);
#endif
    const auto save = h.act(edit);
#ifndef _WIN32
    umask(previous_mask);
    const auto probe = dir.path / "permission-probe";
    write(probe, "");
    const auto owner_rw = fs::perms::owner_read | fs::perms::owner_write;
    std::error_code permissions_error;
    fs::permissions(probe, owner_rw, permissions_error);
    if (!permissions_error && (fs::status(probe).permissions() & fs::perms::mask) == owner_rw) {
        require((fs::status(menu).permissions() & fs::perms::mask) == (owner_rw | fs::perms::group_read),
                "replacement menu grants group read even with umask 0077");
    }
#endif
    require(save.status == 200 && has(read(menu), R"("OtherSetting": {"keep":[1,true]})") &&
                has(read(menu), R"("UyaEulaTitle": "New EULA")"), "save updates only the selected UYA menu pair");
    const auto current = public_request("/api/uya/menu");
    require(current.status == 200 && has(current.body, R"("UyaEulaBody":"One\nTwo\u003c\u0026\u003e")") &&
                has(current.body, R"("UyaAnnouncementTitle":"Current Notice")") &&
                has(current.body, "Two-player online matches are working in staging.") &&
                !has(current.body, "OtherSetting") && h.server.config().policy_version == 1,
            "public menu reloads, escapes content and leaves native policy unchanged");
    require(h.act("action=uya_menu&part=eula&title=T&body=" + std::string(253, 'x')).status == 200 &&
                h.act("action=uya_menu&part=announcement&title=A&body=" + std::string(995, 'x')).status == 200,
            "exact byte limits include the EULA's one-byte or notice's two-byte separator");
    const auto saved = read(menu);
    for (const auto& bad : {
             "action=uya_menu&part=eula&title=T&body=" + std::string(254, 'x'),
             "action=uya_menu&part=announcement&title=A&body=" + std::string(996, 'x'),
             std::string("action=uya_menu&part=eula&title=break%0Atitle&body="),
             std::string("action=uya_menu&part=eula&title=Title&body=%C3%A9"),
             std::string("action=uya_menu&part=eula&title=Title&body=%09")}) {
        require(h.act(bad).status == 400 && read(menu) == saved, "invalid UYA edits preserve the existing menu");
    }
    write(menu, R"({"UyaEulaTitle":1})");
    require(public_request("/api/uya/menu").status == 503 && h.act(edit).status == 503 &&
                read(menu) == R"({"UyaEulaTitle":1})", "invalid stored menu is not silently replaced");
    write(menu, saved);

    constexpr std::string_view snapshot = R"({"players":[{"account_id":42,"name":"Stuck \u003C","state":"stale"},{"account_id":1,"name":"Playing","state":"active"}],"active_matches":1,"connections":3})";
    write(status, snapshot);
    const auto dashboard = h.http("GET", "/api/status");
    require(has(dashboard.body, R"(]},"uya":{"configured":true)") &&
                has(dashboard.body, R"("snapshot":{"connections":3,"active_matches":1)") &&
                has(dashboard.body, R"("account_id":42,"name":"Stuck \u003c","state":"stale")") &&
                !has(public_request("/api/uya/menu").body, "Stuck"), "Horizon names and counts are admin-only");

    WebHarness moderator;
    require(moderator.accounts.create("LocalMod", "pw-test", moderator.now) == CreateResult::Created &&
                moderator.accounts.set_moderator("LocalMod", true) &&
                moderator.sign_in_web("LocalMod", "pw-test").status == 200 &&
                moderator.act(edit).status == 403 && moderator.act(reset + "42").status == 403 &&
                !has(moderator.http("GET", "/api/status").body, "\"uya\":"), "moderators cannot operate Horizon control");

    for (const auto id : {"1", "99", "0", "042", "%2B42", "..%2F42", "2147483648"})
        require(h.act(reset + id).status == 400, "reject active, unknown or invalid reset IDs");
    require(fs::is_empty(dir.path / "reset"), "bad requests never write a queue file");
    const auto queued = h.act(reset + "42");
    const auto request = dir.path / "reset" / "42.request";
    require(queued.status == 202 && has(queued.body, "Reset request queued") && fs::file_size(request) == 0 &&
                has(h.http("GET", "/api/session").body, "\"signed_in\":true"),
            "queue an empty canonical request without signing out the web admin");
    require(has(h.act(reset + "42").body, "already queued") &&
                has(h.http("GET", "/api/status").body, "\"reset_queued\":true"), "do not duplicate or claim completion");
    fs::remove(request);
    fs::last_write_time(status, fs::file_time_type::clock::now() - std::chrono::seconds(11));
    require(has(h.http("GET", "/api/status").body, "\"snapshot\":null") && h.act(reset + "42").status == 503 &&
                !fs::exists(request), "expired Horizon snapshot cannot authorize reset");
    write(status, R"({"players":[{"account_id":42,"name":"Now active","state":"active"}],"active_matches":1,"connections":1})");
    require(h.act(reset + "42").status == 400 && !fs::exists(request), "reset rechecks the latest snapshot on submit");
}

void test_native_uya_protocol_and_web() {
    WebHarness h;
    WebPlayers portal({}, {}, {}, {}, [&] { return h.now; });
    portal.attach(&h.server);
    std::string p_cookie, p_csrf;
    auto player_http = [&](std::string method, std::string path, std::string body = "") {
        HttpRequest req;
        req.method = std::move(method);
        req.path = std::move(path);
        req.headers.emplace_back("host", "127.0.0.1:10082");
        if (!p_cookie.empty()) req.headers.emplace_back("cookie", std::string(WebPlayers::kCookie) + "=" + p_cookie);
        if (req.method == "POST") {
            req.headers.emplace_back("origin", "http://127.0.0.1:10082");
            req.headers.emplace_back("x-omega-player", "1");
            req.headers.emplace_back("content-type", "application/x-www-form-urlencoded");
            req.headers.emplace_back("x-csrf-token", p_csrf);
        }
        req.body = std::move(body);
        std::optional<HttpResponse> response;
        portal.handle(req, 0x7f000001, [&](HttpResponse r) { response = std::move(r); });
        require(response.has_value(), "native UYA player portal response completes");
        return *response;
    };
    const auto menu = player_http("GET", "/api/uya/menu");
    require(menu.status == 200 && has(menu.body, "\"native\":true") && has(menu.body, "\"auth_available\":true") &&
                has(menu.body, "OpenMedius UYA"),
            "native UYA public menu works without Horizon");
    const auto sess = player_http("GET", "/api/session");
    for (const auto& [k, v] : sess.headers) {
        if (k == "Set-Cookie") p_cookie = v.substr(std::string(WebPlayers::kCookie).size() + 1, 64);
    }
    const auto csrf_pos = sess.body.find("\"csrf\":\"");
    require(csrf_pos != std::string::npos, "player session csrf");
    p_csrf = sess.body.substr(csrf_pos + 8, 64);

    require(player_http("POST", "/api/register", "name=RatchetUya&password=uya-pass-1&accept=yes&game_id=rcuya").status == 200,
            "register native UYA account on player portal");
    const Account* uya_acc = h.accounts.find("RatchetUya");
    require(uya_acc && uya_acc->game_id == "rcuya", "native UYA account stored with game_id=rcuya");

    // Connect a retail UYA client (10684) and run the full City + Match flow natively.
    h.server.on_connect(50, 0x0a000032, ClientKind::Original);
    require(h.server.accept_original_client(50, 10684, "RT client 1.8.132, target 1, software id 10684", "N0428"),
            "UYA NTSC-U/C accepted natively on original listener");
    h.server.on_frame(50, Frame{mid::MediusSessionBegin, std::vector<std::uint8_t>(0x1c, 0)});
    const auto sb = h.take(50, mid::MediusSessionBeginResponse);
    require(!sb.empty() && get_i32(sb.back().body, kStatusOffset) == 0, "UYA SessionBegin");
    h.server.on_frame(50, Frame{mid::AccountLogin, request::login("sb", "RatchetUya", "uya-pass-1")});
    const auto al = h.take(50, mid::AccountLoginResponse);
    require(!al.empty() && get_i32(al.back().body, kStatusOffset) == 0 && get_i32(al.back().body, 0x20) == 1,
            "UYA AccountLogin returns COMMON LOBBY WorldID=1");

    // GetLocations returns all 5 UYA cities (40..44).
    h.server.on_frame(50, Frame{mid::GetLocations, std::vector<std::uint8_t>(0x28, 0)});
    const auto locs = h.take(50, mid::GetLocationsResponse);
    require(locs.size() == 5 && get_i32(locs[0].body, 0x18) == 40 && get_str(locs[0].body, 0x1c, 64) == "Aquatos" &&
                get_i32(locs[2].body, 0x18) == 42 && get_str(locs[2].body, 0x1c, 64) == "Marcadia",
            "UYA GetLocations returns 40..44 cities");

    // Even if an old broken city ID (75) was saved in wide stats[0], GetLadderStatsWide normalizes it to 40 (Aquatos).
    StatsStore::UyaWideStats broken_wide{};
    broken_wide[0] = 75;
    broken_wide[5] = 42;
    h.server.stats().update_uya_wide(uya_acc->id, broken_wide);
    std::vector<std::uint8_t> get_wide(0x20, 0);
    put_i32(get_wide, 0x18, static_cast<std::int32_t>(uya_acc->id));
    h.server.on_frame(50, Frame{mid::GetLadderStatsWide, get_wide});
    const auto gw = h.take(50, mid::GetLadderStatsWideResponse);
    require(!gw.empty() && get_i32(gw.back().body, 0x20) == 40 && get_i32(gw.back().body, 0x20 + 5 * 4) == 42,
            "UYA GetLadderStatsWide normalizes out-of-range city ID 75 to 40");

    // SetLobbyWorldFilter for Marcadia (city 42 -> mask2 = 1 << 2 = 4) + ChannelList_ExtraInfo1.
    std::vector<std::uint8_t> slwf(0x30, 0);
    put_i32(slwf, 0x18, 1);  // FilterMask1 = 1
    put_i32(slwf, 0x1c, 4);  // FilterMask2 = 4 (Marcadia)
    put_i32(slwf, 0x28, 1);  // LobbyFilterType = Equals
    put_i32(slwf, 0x2c, 3);  // FilterMaskLevel
    h.server.on_frame(50, Frame{mid::SetLobbyWorldFilter, slwf});
    const auto slwf_r = h.take(50, mid::SetLobbyWorldFilterResponse);
    require(!slwf_r.empty() && get_i32(slwf_r.back().body, 0x18) == 0 && get_i32(slwf_r.back().body, 0x20) == 4,
            "UYA SetLobbyWorldFilter echoes filter masks");

    std::vector<std::uint8_t> cle(0x20, 0);
    cle[0x15] = 1;
    cle[0x17] = 16;
    h.server.on_frame(50, Frame{mid::ChannelListExtraInfo1, cle});
    const auto ch_list = h.take(50, mid::ChannelListExtraInfoResponse);
    require(ch_list.size() == 1 && get_str(ch_list[0].body, 0x3c, 64) == "CY00000000-02",
            "UYA ChannelListExtraInfo1 filters to Marcadia CY00000000-02");
    const auto marcadia_id = static_cast<std::uint32_t>(get_i32(ch_list[0].body, 0x1c));

    std::vector<std::uint8_t> jc(0x60, 0);
    put_i32(jc, 0x28, static_cast<std::int32_t>(marcadia_id));
    h.server.on_frame(50, Frame{mid::JoinChannel, jc});
    const auto jcr = h.take(50, mid::JoinChannelResponse);
    require(!jcr.empty() && get_i32(jcr.back().body, kStatusOffset) == 0, "UYA JoinChannel Marcadia");

    // Host a UYA match via CreateGame1 (0x0407).
    std::vector<std::uint8_t> cg1(0xd4, 0);
    std::string packed_name(64, '\0');
    const std::string visible = "MarcadiaCTF";
    std::copy(visible.begin(), visible.end(), packed_name.begin());
    packed_name[0x11] = 0;  // vehicles on
    packed_name[0x16] = 2;  // Hoven Gorge
    packed_name[0x17] = 1;  // Capture the Flag
    packed_name[0x19] = 15; // 15 min
    put_i32(cg1, 0x2c, 2);  // min players
    put_i32(cg1, 0x30, 8);  // max players
    put_i32(cg1, 0x34, static_cast<std::int32_t>(marcadia_id));
    std::copy(packed_name.begin(), packed_name.end(), cg1.begin() + 0x38);
    put_i32(cg1, 0xb8, 0xFF); // PlayerSkillLevel (all 8 weapons)
    put_i32(cg1, 0xbc, 5);    // RulesSet (5 caps)
    put_i32(cg1, 0xc0, 4);    // GenericField1 (Marcadia bit)
    h.server.on_frame(50, Frame{mid::CreateGame1, cg1});
    const auto cgr = h.take(50, mid::CreateGameResponse0);
    require(!cgr.empty() && get_i32(cgr.back().body, kStatusOffset) == 0, "UYA CreateGame1 returns CreateGameResponse0 (30)");
    const auto uya_world = static_cast<std::uint32_t>(get_i32(cgr.back().body, 0x1c));

    std::vector<std::uint8_t> jg(0x100, 0);
    put_i32(jg, 0x28, static_cast<std::int32_t>(uya_world));
    h.server.on_frame(50, Frame{mid::JoinGame, jg});
    const auto jgr = h.take(50, mid::JoinGameResponse);
    require(!jgr.empty() && get_i32(jgr.back().body, kStatusOffset) == 0 &&
                get_i32(jgr.back().body, 0x38) == 10073,
            "UYA JoinGameResponse directs client to native UYA DME port 10073");

    // Verify Admin Portal status and actions in native mode.
    require(h.sign_in_web("", "tok-secret").status == 200, "sign in to admin portal");
    const auto st = h.http("GET", "/api/status").body;
    require(has(st, "\"uya\":{\"configured\":true,\"native\":true") &&
                has(st, "\"name\":\"MarcadiaCTF\"") && has(st, "\"city\":\"Marcadia\"") &&
                has(st, "\"map\":\"Hoven Gorge\"") && has(st, "\"mode\":\"Capture the Flag\""),
            "Admin status JSON reports native UYA match and city state");
    require(h.act("action=uya_menu&part=eula&title=Native+UYA+EULA&body=Welcome+to+native+OpenMedius+UYA").status == 200 &&
                has(player_http("GET", "/api/uya/menu").body, "Native UYA EULA"),
            "Admin uya_menu updates native UYA policy immediately");
    require(h.act("action=uya_close_game&world_id=" + std::to_string(uya_world)).status == 200 &&
                h.server.games().empty(),
            "Admin uya_close_game closes native UYA match");
}

// ---- Loopback end to end: omega_server's two listeners and a port client --------------------------------------------

std::string header_value(const std::string& response, const std::string& name) {
    const auto at = response.find("\r\n" + name + ": ");
    if (at == std::string::npos) return {};
    const auto start = at + name.size() + 4;
    return response.substr(start, response.find("\r\n", start) - start);
}

void test_web_admin_loopback() {
    AccountStore accounts({}, 1000);
    TcpServer game, http;
    std::string error;
    if (!game.listen(0x7f000001u, 0, &error) || !http.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (web admin loopback skipped: " << error << ")\n";
        return;
    }
    ServerConfig cfg;
    cfg.admin_token = "loop-token";
    auto clock = [] {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    };
    OmegaServer server(
        accounts, cfg, [&](std::uint32_t c, std::vector<std::uint8_t> f) { game.send(c, std::move(f)); },
        [&](std::uint32_t c) { game.close(c); }, nullptr, clock);
    WebAdminConfig wcfg;
    wcfg.enabled = true;
    WebAdmin web(
        wcfg, [&](std::uint32_t c, std::vector<std::uint8_t> b) { http.send(c, std::move(b)); }, [&](std::uint32_t c) { http.close(c); },
        nullptr, clock);
    web.set_port(http.port());
    web.attach(&server);
    std::atomic<bool> stop{false};
    std::thread thread([&] {
        TcpServer::Events ev;
        ev.connected = [&](std::uint32_t c, std::uint32_t ip) { server.on_connect(c, ip); };
        ev.frame = [&](std::uint32_t c, const Frame& f) { server.on_frame(c, f); };
        ev.disconnected = [&](std::uint32_t c) { server.on_disconnect(c); };
        TcpServer::Events wev;
        wev.connected = [&](std::uint32_t c, std::uint32_t ip) { web.on_connect(c, ip); };
        wev.raw = [&](std::uint32_t c, std::span<const std::uint8_t> b) { web.on_bytes(c, b); };
        wev.frame = [](std::uint32_t, const Frame&) {};
        wev.disconnected = [&](std::uint32_t c) { web.on_disconnect(c); };
        while (!stop) {
            game.poll(5, ev);
            http.poll(5, wev);
            server.tick();
            web.tick();
        }
    });
    std::string failure;
    try {
        OnlineClient a;
        require(a.connect("127.0.0.1:" + std::to_string(game.port()), &error), "connect: " + error);
        a.hello(this_platform(), 1);  // the client fills os from its own build (PORT-ONLY, 134web1)
        a.send_medius(mid::SessionBegin, request::session_begin("sb"));
        const auto sb = a.wait_for(mid::SessionBeginResponse, 3000);
        require(sb.has_value(), "session begin");
        const std::string key = get_str(sb->body, kSessionKeyOffset, kSessionKeyLength);
        a.send_medius(mid::AccountRegistration, request::registration(key, "LoopPlayer", "pw"));
        require(a.wait_for(mid::AccountRegistrationResponse, 3000).has_value(), "registration");
        a.send_medius(mid::GetPolicy, request::policy(key, false));
        require(!a.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000).empty(), "policy");
        a.send_medius(mid::AccountLogin, request::login(key, "LoopPlayer", "pw"));
        const auto lr = a.wait_for(mid::AccountLoginResponse, 3000);
        require(lr && get_i32(lr->body, kStatusOffset) == 0, "login");

        const std::string host = "127.0.0.1:" + std::to_string(http.port());
        auto exchange = [&](const std::string& req) {
            const auto r = tcp_exchange(0x7f000001u, http.port(), req, 3000);
            require(r.has_value() && r->rfind("HTTP/1.1 ", 0) == 0, "an HTTP answer");
            return *r;
        };
        const std::string page = exchange("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
        require(has(page, "HTTP/1.1 200 OK") && has(page, "OpenMedius | Control Room") &&
                has(page, "Module workspace"), "the control room and module navigation over TCP");
        const std::string body = "name=&password=loop-token";
        const std::string login = exchange("POST /api/login HTTP/1.1\r\nHost: " + host +
                                           "\r\nX-Omega-Admin: 1\r\nOrigin: http://" + host +
                                           "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                                           std::to_string(body.size()) + "\r\n\r\n" + body);
        require(has(login, "HTTP/1.1 200 OK"), "sign in over TCP: " + login);
        const std::string set_cookie = header_value(login, "Set-Cookie");
        const std::string cookie = set_cookie.substr(0, set_cookie.find(';'));
        const auto c = login.find("\"csrf\":\"");
        const std::string csrf = login.substr(c + 8, 64);
        const std::string status = exchange("GET /api/status HTTP/1.1\r\nHost: " + host + "\r\nCookie: " + cookie + "\r\n\r\n");
        const std::string label = platform_label(ClientKind::Port, true, this_platform(), this_platform_os());
        require(has(status, "\"name\":\"LoopPlayer\"") && has(status, "\"platform\":\"" + label + "\""),
                "the player and its platform over TCP: " + status.substr(0, 600));
        const std::string form = "action=message&name=LoopPlayer&text=hi+from+the+web";
        const std::string act = exchange("POST /api/action HTTP/1.1\r\nHost: " + host + "\r\nCookie: " + cookie +
                                         "\r\nX-Omega-Admin: 1\r\nX-CSRF-Token: " + csrf +
                                         "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                                         std::to_string(form.size()) + "\r\n\r\n" + form);
        require(has(act, "\"ok\":true") && has(act, "message sent to LoopPlayer"), "an action over TCP: " + act);
        bool heard = false;
        for (int i = 0; i < 40 && !heard; ++i) {
            a.pump(25);
            for (const auto& n : a.take_notices()) heard = heard || (n.code == notice::Info && n.text == "Admin: hi from the web");
        }
        require(heard, "the client receives the admin's line");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    stop = true;
    thread.join();
    if (!failure.empty()) throw std::runtime_error(failure);
}

void test_moderator_and_mfa() {
    auto dir = std::filesystem::temp_directory_path() / "omega_web_admin_mod_mfa_test";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto acct_path = dir / "omega_accounts.txt";

    // RFC 4648 Base32 and RFC 6238 TOTP (SHA-1, 6 digits, 30s step) + replay guard.
    const std::vector<std::uint8_t> raw_secret = {
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30
    };
    const std::string b32 = to_base32(raw_secret);
    std::vector<std::uint8_t> decoded;
    require(from_base32(b32, &decoded) && decoded == raw_secret, "Base32 round-trip");
    // RFC 6238 test vector for SHA-1 seed "12345678901234567890" at T=59s (step 1) -> "287082"
    require(totp_code_at_step(raw_secret, 1) == "287082", "RFC 6238 SHA-1 vector at step 1");
    std::uint64_t matched = 0;
    require(verify_totp(b32, "287082", 59, 0, &matched) && matched == 1, "verify_totp accepts valid step");
    require(!verify_totp(b32, "287082", 59, matched, &matched), "verify_totp rejects replayed step");

    WebHarness h;
    // Admin creates a moderator account and a second admin account via WebAdmin actions.
    require(h.sign_in_web("", "tok-secret").status == 200, "token sign in");
    const std::string admin_cookie = h.cookie;
    const std::string admin_csrf = h.csrf;
    auto r = h.act("action=create_account&name=ModUser&password=mod-pass-1&role=moderator");
    require(r.status == 200 && has(r.body, "\"ok\":true") && h.accounts.find("ModUser") &&
                h.accounts.find("ModUser")->moderator && !h.accounts.find("ModUser")->admin,
            "admin creates moderator account: " + r.body);
    r = h.act("action=create_account&name=AdminTwo&password=adm-pass-2&role=admin");
    require(r.status == 200 && has(r.body, "\"ok\":true") && h.accounts.find("AdminTwo") &&
                h.accounts.find("AdminTwo")->admin,
            "admin creates admin account: " + r.body);

    // Persistence of moderator and totp fields in AccountStore.
    {
        AccountStore saved(acct_path, 1000);
        require(saved.create("ModPersist", "pw", 100) == CreateResult::Created, "create ModPersist");
        require(saved.set_moderator("ModPersist", true), "set_moderator");
        require(saved.set_totp("ModPersist", b32), "set_totp");
        require(saved.verify_and_consume_totp("ModPersist", "287082", 59), "verify_and_consume_totp");
        saved.save();
        AccountStore loaded(acct_path, 1000);
        loaded.load();
        const Account* a = loaded.find("ModPersist");
        require(a && a->moderator && !a->admin && a->totp_secret == b32 && a->totp_last_step == 1,
                "moderator + totp persisted across save/load");
    }

    // Moderator signs in to WebAdmin.
    const auto mod_login = h.sign_in_web("ModUser", "mod-pass-1");
    require(mod_login.status == 200 && has(mod_login.body, "\"role\":\"moderator\""),
            "moderator login succeeds: " + mod_login.body);

    // Moderator can create a player account and reset a player password, and ban/unban players.
    r = h.act("action=create_account&name=RegPlayer&password=player-pw-1&role=player");
    require(r.status == 200 && has(r.body, "\"ok\":true") && h.accounts.find("RegPlayer") &&
                !h.accounts.find("RegPlayer")->admin && !h.accounts.find("RegPlayer")->moderator,
            "moderator creates player account: " + r.body);
    r = h.act("action=set_password&name=RegPlayer&password=player-pw-2");
    require(r.status == 200 && has(r.body, "\"ok\":true") &&
                h.accounts.check("RegPlayer", "player-pw-2", h.now) == CheckResult::Ok,
            "moderator resets player password: " + r.body);

    // Moderator cannot create admin/moderator accounts, change roles, reset admin passwords, or run server lifecycle commands.
    r = h.act("action=create_account&name=BadAdmin&password=pw&role=admin");
    require(r.status == 403 && !h.accounts.find("BadAdmin"), "moderator cannot create admin account");
    r = h.act("action=set_role&name=RegPlayer&role=admin");
    require(r.status == 403 && !h.accounts.find("RegPlayer")->admin, "moderator cannot change roles");
    r = h.act("action=set_password&name=AdminTwo&password=hacked");
    require(r.status == 403 && h.accounts.check("AdminTwo", "adm-pass-2", h.now) == CheckResult::Ok,
            "moderator cannot reset admin password");
    r = h.act("action=ban&name=AdminTwo&duration=1h");
    require(r.status == 403 && !h.accounts.find("AdminTwo")->banned_at(h.now), "moderator cannot ban admin");
    r = h.act("action=restart&seconds=60");
    require(r.status == 403, "moderator cannot schedule server restart");

    // Moderator enables TOTP MFA on their own account.
    r = h.act("action=mfa_setup");
    require(r.status == 200 && has(r.body, "\"ok\":true"), "mfa_setup returns Base32 secret: " + r.body);
    const auto out_pos = r.body.find("\"output\":\"");
    require(out_pos != std::string::npos, "mfa_setup output field");
    const std::string secret = r.body.substr(out_pos + 10, r.body.find('"', out_pos + 10) - (out_pos + 10));
    require(secret.size() >= 16, "mfa_setup secret length");
    const std::string code_now = totp_code(secret, h.now);
    r = h.act("action=mfa_enable&secret=" + secret + "&code=" + code_now);
    require(r.status == 200 && has(r.body, "\"ok\":true") && !h.accounts.find("ModUser")->totp_secret.empty(),
            "mfa_enable activates TOTP on ModUser: " + r.body);

    // Next login for ModUser without TOTP fails with mfa_required=true; with next step's TOTP succeeds.
    const auto no_mfa = h.http("POST", "/api/login", "name=ModUser&password=mod-pass-1");
    require(no_mfa.status == 403 && has(no_mfa.body, "\"mfa_required\":true"), "MFA required on login: " + no_mfa.body);
    h.now += 30;
    const std::string next_code = totp_code(secret, h.now);
    const auto with_mfa = h.http("POST", "/api/login", "name=ModUser&password=mod-pass-1&totp=" + next_code);
    require(with_mfa.status == 200 && has(with_mfa.body, "\"mfa_enabled\":true"), "MFA login succeeds: " + with_mfa.body);

    // Admin can clear MFA for an account that lost their authenticator device.
    h.cookie = admin_cookie;
    h.csrf = admin_csrf;
    r = h.act("action=clear_mfa&name=ModUser");
    require(r.status == 200 && has(r.body, "\"ok\":true") && h.accounts.find("ModUser")->totp_secret.empty(),
            "admin clear_mfa removes TOTP secret: " + r.body);

    require(h.act("action=set_role&name=ModUser&role=mod:unknown").status == 400 &&
                h.accounts.find("ModUser")->moderator,
            "invalid module does not remove the existing global role");
    require(h.act("action=set_role&name=ModUser&role=mod:sfos").status == 200 &&
                !h.accounts.find("ModUser")->moderator && !h.accounts.find("ModUser")->admin &&
                h.accounts.find("ModUser")->mod_games == std::set<std::string>{"sfos"},
            "selecting a game replaces the global role with only that scope");
    require(h.act("action=create_account&name=OtherGame&password=pass-123&game_id=socom2").status == 200,
            "create account outside moderator scope");
    h.connect(31, Platform::Pc, "linux");
    h.sign_in_player(31, "ScopedTarget");
    const auto scoped = h.sign_in_web("ModUser", "mod-pass-1");
    require(scoped.status == 200 && has(scoped.body, "\"role\":\"game_moderator\""),
            "game moderators can sign in without gaining a global role");
    const auto status = h.http("GET", "/api/status");
    require(status.status == 200 && has(status.body, "\"id\":\"sfos\"") && !has(status.body, "\"id\":\"socom2\"") &&
                !has(status.body, "\"discord\"") && !has(status.body, "\"uya\"") &&
                !has(status.body, "\"connections\"") && !has(status.body, "\"usage\"") &&
                !has(status.body, "\"stats\""),
            "scoped moderator receives only their module, without global or private configuration");
    const auto directory = h.http("GET", "/api/accounts");
    require(directory.status == 200 && has(directory.body, "RegPlayer") && !has(directory.body, "OtherGame") &&
                h.http("GET", "/api/accounts?game=socom2").status == 403,
            "game account directory enforces moderator scope");
    require(h.http("GET", "/api/log").status == 403 && h.act("action=announce&text=Global").status == 403 &&
                h.act("action=ban&name=OtherGame&duration=1h").status == 403,
            "scoped moderator cannot see logs or apply cross-game moderation");
    require(h.act("action=kick&name=ScopedTarget&reason=scope-test").status == 200 &&
                h.closed.contains(31),
            "scoped moderator can kick a connected player in their own module");

    const auto scoped_cookie = h.cookie;
    h.cookie = admin_cookie;
    h.csrf = admin_csrf;
    require(h.act("action=set_role&name=ModUser&role=player").status == 200 &&
                h.accounts.find("ModUser")->mod_games.empty(),
            "player selection removes scoped access");
    h.cookie = scoped_cookie;
    require(h.http("GET", "/api/status").status == 401, "demotion revokes an existing scoped session");
    std::filesystem::remove_all(dir);
}

void test_sfco_mission_moderation() {
    auto dir = std::filesystem::temp_directory_path() / "omega_sfco_mission_admin_test";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto mission_file = dir / "sfco_missions.bin";

    WebHarness h;
    h.server.sfco_missions().set_file(mission_file);
    SfcoSvoServer svo("127.0.0.1", 0x7f000001u, 10070, 0, std::nullopt);
    svo.attach(&h.server);

    // 1. Seed a player-submitted mission with votes + an inappropriate report.
    std::vector<std::uint8_t> encb = {'E', 'N', 'C', 'B', 3, 0, 0, 0, 32, 0, 0, 0};
    for (int i = 0; i < 40; ++i) encb.push_back(static_cast<std::uint8_t>(0x30 + (i % 10)));
    const std::int32_t m1 = h.server.sfco_missions().reserve_or_update_submit(
        13, "Harbor Raid", 2, 1, "VitaAgent", 3, "0123456789abcdef0123456789abcdef");
    require(m1 == 1 && h.server.sfco_missions().store_upload_bytes(m1, encb), "seed mission 1 uploaded");
    h.server.sfco_missions().init_metadata(m1, 13, "Harbor Raid", 2, 1, "VitaAgent", 3,
                                           "0123456789abcdef0123456789abcdef", 1, 2);
    h.server.sfco_missions().list_add(13, 2, m1);
    h.server.sfco_missions().list_add(12, 2, m1);
    h.server.sfco_missions().cast_vote(14, m1, 5);
    h.server.sfco_missions().cast_vote(15, m1, -2);  // inappropriate report

    // Anonymous denied; sign in as admin.
    require(h.http("GET", "/api/sfco/missions").status == 401, "mission list requires auth");
    require(h.sign_in_web("", "tok-secret").status == 200, "admin sign in");
    const std::string admin_cookie = h.cookie, admin_csrf = h.csrf;

    // 2. LIST: Admin sees full metadata, ratings, inappropriate reports, size, and visibility.
    auto list_res = h.http("GET", "/api/sfco/missions");
    require(list_res.status == 200 && has(list_res.body, "\"total\":1") &&
                has(list_res.body, "\"name\":\"Harbor Raid\"") &&
                has(list_res.body, "\"author\":\"VitaAgent\"") &&
                has(list_res.body, "\"inappropriate_reports\":1") &&
                has(list_res.body, "\"hidden\":false") &&
                has(list_res.body, "\"raw_size\":" + std::to_string(encb.size())),
            "admin mission list returns full moderation metadata");

    // 3. HIDE / UNHIDE + INAPPROPRIATE + FEATURE: hidden missions disappear from player SVO endpoints, remain in admin list!
    auto svo_body = [&](const SfcoHttpRequest& req) {
        const auto rep = svo.handle_request(req, 0x7f000001u, false);
        return std::string(rep.body.begin(), rep.body.end());
    };
    require(has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGetPopular", "TransactionID=1&AccountID=13&Size=25", "", {}}),
                "Harbor Raid"),
            "visible mission appears in player popular list");

    require(h.http("POST", "/api/action", "action=sfco_mission&operation=hide&mission_id=1").status == 403,
            "mission hide requires CSRF");
    auto hide_res = h.act("action=sfco_mission&operation=hide&mission_id=1");
    require(hide_res.status == 200 && has(hide_res.body, "\"ok\":true"), "admin hides mission 1");
    require(!has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGetPopular", "TransactionID=2&AccountID=13&Size=25", "", {}}),
                 "Harbor Raid") &&
                !has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGet", "TransactionID=3&AccountID=12&MissionListType=2", "", {}}),
                     "Harbor Raid") &&
                has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionGetMetadata", "TransactionID=4&MissionID=1&AccountID=13", "", {}}),
                    "<MissionID>-1</MissionID>") &&
                svo.handle_request({"GET", "/SPYWARSGPS_SVML/download", "fileID=1", "", {}}, 0x7f000001u, false).status == 404,
            "hidden mission is suppressed from player discovery, metadata, and raw download");
    require(has(h.http("GET", "/api/sfco/missions?filter=hidden").body, "\"name\":\"Harbor Raid\"") &&
                has(h.http("GET", "/api/sfco/missions?filter=visible").body, "\"total\":0"),
            "admin hidden/visible filters reflect hidden status");

    require(h.act("action=sfco_mission&operation=inappropriate&mission_id=1&enabled=1").status == 200 &&
                h.act("action=sfco_mission&operation=feature&mission_id=1&enabled=1").status == 200 &&
                h.act("action=sfco_mission&operation=unhide&mission_id=1").status == 200,
            "admin flags, features, and unhides mission 1");
    require(has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGet", "TransactionID=5&AccountID=10&MissionListType=3", "", {}}),
                "<IsInappropriate>1</IsInappropriate>"),
            "unhidden featured mission is restored to Account 10 featured list with IsInappropriate=1");

    // 4. EXPORT (single JSON, bulk JSON, and raw ENCB).
    const auto exp_one = h.http("GET", "/api/sfco/missions/export?id=1");
    require(exp_one.status == 200 && has(exp_one.body, "\"format\":\"openmedius.sfco.mission.v1\"") &&
                has(exp_one.body, "\"name\":\"Harbor Raid\"") && has(exp_one.body, "\"raw_base64\":\""),
            "single mission JSON export");
    const auto exp_raw = h.http("GET", "/api/sfco/missions/export?id=1&raw=1");
    require(exp_raw.status == 200 && has(exp_raw.head, "Content-Type: application/octet-stream") &&
                exp_raw.body.size() == encb.size() &&
                std::memcmp(exp_raw.body.data(), encb.data(), encb.size()) == 0,
            "raw ENCB mission export matches uploaded binary byte-for-byte");
    const auto exp_all = h.http("GET", "/api/sfco/missions/export");
    require(exp_all.status == 200 && has(exp_all.body, "\"format\":\"openmedius.sfco.missions.v1\""),
            "bulk mission JSON export");

    // 5. DELETE: permanently removes mission and cleans up list references, persisted to disk.
    require(h.act("action=sfco_mission&operation=delete&mission_id=1").status == 200 &&
                has(h.http("GET", "/api/sfco/missions").body, "\"total\":0") &&
                h.http("GET", "/api/sfco/missions/export?id=1").status == 404 &&
                !has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGet", "TransactionID=6&AccountID=10&MissionListType=3", "", {}}),
                     "Harbor Raid"),
            "delete removes mission from backend, exports, and player lists");

    // 6. IMPORT (both JSON bundle re-import and raw ENCB import assigned to Featured Account 10 / SCE) + RBAC!
    auto pct_enc = [](std::string_view s) {
        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string out;
        for (unsigned char c : s) {
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.') out.push_back(static_cast<char>(c));
            else {
                out.push_back('%');
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0xf]);
            }
        }
        return out;
    };
    const auto imp_json = h.act("action=sfco_mission&operation=import_json&bundle=" + pct_enc(exp_one.body));
    require(imp_json.status == 200 && has(imp_json.body, "\"ok\":true") &&
                has(h.http("GET", "/api/sfco/missions").body, "\"name\":\"Harbor Raid\""),
            "re-importing exported JSON bundle restores mission");

    std::vector<std::uint8_t> encb2 = {'E', 'N', 'C', 'B', 3, 0, 0, 0, 16, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
    const auto imp_raw = h.act("action=sfco_mission&operation=import_raw&raw_base64=" +
                               pct_enc(SfcoMissionStore::encode_base64(encb2)) +
                               "&mission_name=Agency+HQ&author=&owner_account=10&theme=4&combat_type=2&terrain=1&featured=1&hidden=0");
    require(imp_raw.status == 200 && has(imp_raw.body, "\"ok\":true") &&
                has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGet", "TransactionID=7&AccountID=10&MissionListType=3", "", {}}),
                    "<MissionName>Agency HQ</MissionName><Author>SCE</Author>") &&
                has(svo_body({"GET", "/SPYWARSGPS_SVML/MissionListGet", "TransactionID=8&AccountID=80&MissionListType=3", "", {}}),
                    "<MissionName>Agency HQ</MissionName><Author>SCE</Author>"),
            "raw ENCB import to Account 10 curates featured SCE mission and serves MissionListType=3 regardless of caller AccountID");

    // Verify disk persistence across reload + scoped moderator RBAC (mod:sfco allowed, mod:sfos forbidden).
    SfcoMissionStore reloaded(mission_file);
    reloaded.load();
    require(reloaded.all_missions().size() == 2, "imported missions persisted to disk");

    require(h.act("action=create_account&name=SfcoMod&password=mod-pw-1&game_id=sfco&role=mod:sfco").status == 200 &&
                h.act("action=create_account&name=SfosMod&password=mod-pw-2&game_id=sfos&role=mod:sfos").status == 200,
            "create scoped moderators");
    require(h.sign_in_web("SfosMod", "mod-pw-2").status == 200 &&
                h.http("GET", "/api/sfco/missions").status == 403 &&
                h.http("GET", "/api/sfco/missions/export").status == 403 &&
                h.act("action=sfco_mission&operation=hide&mission_id=2").status == 403,
            "non-SFCO game moderator cannot list, export, or modify Combat Ops missions");
    require(h.sign_in_web("SfcoMod", "mod-pw-1").status == 200 &&
                h.http("GET", "/api/sfco/missions").status == 200 &&
                h.http("GET", "/api/sfco/missions/export?id=2").status == 200 &&
                h.act("action=sfco_mission&operation=hide&mission_id=2").status == 200 &&
                h.act("action=sfco_mission&operation=unhide&mission_id=2").status == 200,
            "SFCO game moderator can list, export, hide, and unhide Combat Ops missions");

    h.cookie = admin_cookie;
    h.csrf = admin_csrf;
    require(has(h.server.admin_command("sfco_missions list", "console"), "Agency HQ"),
            "CLI sfco_missions list shows moderated missions");
    std::filesystem::remove_all(dir);
}

void test_module_worker_admin_and_snapshots() {
    // Build a simulated `sfdm` worker OmegaServer with an active session, channel, and match.
    AccountStore worker_accounts({}, 1000);
    std::uint32_t dm_uid = 0;
    require(worker_accounts.create("WorkerDmAgent", "dm-pw-1", 1000, &dm_uid, "sfdm") == CreateResult::Created,
            "create sfdm worker account");
    ServerConfig wcfg;
    wcfg.world_id_base = 16001;
    wcfg.world_id_max = 19999;
    wcfg.channel_id_base = 500;
    OmegaServer worker_srv(
        worker_accounts, wcfg, [](std::uint32_t, std::vector<std::uint8_t>) {}, [](std::uint32_t) {}, nullptr,
        []() -> std::uint64_t { return 1700000500; });

    worker_srv.on_connect(0x40000001u, 0x6279e897u, ClientKind::Original);
    require(worker_srv.accept_original_client(0x40000001u, 20214, "RT 1.11, software id 20214"),
            "sfdm worker accepts Dark Mirror client");
    std::vector<std::uint8_t> sb_req(0x28, 0);
    put_str(sb_req, 0, 21, "sb");
    worker_srv.on_frame(0x40000001u, Frame{mid::sfco::SessionBegin, sb_req});
    // Sign in directly with matching SessionKey from admin_sessions or standard login:
    // Use a second harness-backed worker so we can capture frames cleanly.
    std::map<std::uint32_t, std::vector<Frame>> winbox;
    OmegaServer wsrv2(
        worker_accounts, wcfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) winbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, []() -> std::uint64_t { return 1700000500; });
    wsrv2.on_connect(10, 0x6279e897u, ClientKind::Original);
    require(wsrv2.accept_original_client(10, 20214, "RT 1.11, software id 20214"), "wsrv2 accept sfdm");
    wsrv2.on_frame(10, Frame{mid::sfco::SessionBegin, sb_req});
    const std::string skey = get_str(winbox[10].back().body, 0x1c, 17);
    wsrv2.on_frame(10, Frame{mid::GetPolicy, request::policy(skey, false)});
    wsrv2.on_frame(10, Frame{mid::AccountLogin, request::login(skey, "WorkerDmAgent", "dm-pw-1")});
    require(get_i32(winbox[10].back().body, 0x18) == 0, "wsrv2 sfdm login ok");

    std::vector<std::uint8_t> ch_req(0x1a, 0);
    put_str(ch_req, 0, 21, "ch");
    put_i32(ch_req, 0x16, 0x000a0001);
    wsrv2.on_frame(10, Frame{mid::ChannelListExtraInfo, ch_req});
    const std::int32_t dm_ch_id = get_i32(winbox[10].back().body, 0x1c);
    std::vector<std::uint8_t> jch(0x4c, 0);
    put_str(jch, 0, 21, "jch");
    put_str(jch, 0x15, 17, skey);
    put_i32(jch, 0x28, dm_ch_id);
    wsrv2.on_frame(10, Frame{mid::JoinChannel, jch});
    require(get_i32(winbox[10].back().body, 0x18) == 0, "wsrv2 sfdm joined channel");

    std::vector<std::uint8_t> cg(0xe8, 0);
    put_str(cg, 0, 21, "cg");
    put_str(cg, 0x15, 17, skey);
    put_i32(cg, 0x28, 20214);
    put_i32(cg, 0x2c, 1);
    put_i32(cg, 0x30, 8);
    put_str(cg, 0x38, 64, "Kaliningrad Refinery");
    put_i32(cg, 0xe0, 4);
    wsrv2.on_frame(10, Frame{mid::sfco::CreateGame, cg});
    const auto created_wid = static_cast<std::uint32_t>(get_i32(winbox[10].back().body, 0x1c));
    require(created_wid >= 16001 && created_wid <= 19999,
            "worker world_id_base allocates disjoint 16-bit DME-safe world_id");

    OmegaServer::ModuleWorkerInfo winfo;
    winfo.supervised = true;
    winfo.state = "running";
    winfo.pid = 42424;
    winfo.started_at = 1700000100;
    winfo.restarts = 2;
    winfo.binary_path = "/opt/omega_server/modules/sfdm/omega_server";
    winfo.memory = "RSS 14 MiB";
    const auto raw_snap = wsrv2.export_worker_snapshot("sfdm", winfo);
    const auto decoded = OmegaServer::import_worker_snapshot(raw_snap);
    require(decoded.has_value() && decoded->module_id == "sfdm" && decoded->info.pid == 42424 &&
                decoded->sessions.size() == 1 && decoded->sessions[0].name == "WorkerDmAgent" &&
                decoded->games.size() == 1 && decoded->games[0].world_id == created_wid,
            "export_worker_snapshot / import_worker_snapshot round-trips worker state");

    // Aggregate into supervisor WebHarness and verify Web Admin /api/status + module worker controls!
    WebHarness sup;
    std::map<std::string, OmegaServer::WorkerSnapshotData> snaps;
    snaps["sfdm"] = *decoded;
    std::map<std::string, OmegaServer::ModuleWorkerInfo> infos;
    infos["sfdm"] = winfo;
    OmegaServer::ModuleWorkerInfo stopped_info;
    stopped_info.supervised = true;
    stopped_info.state = "stopped";
    infos["sfls"] = stopped_info;
    sup.server.set_worker_snapshots(snaps, infos);

    std::vector<std::tuple<std::string, std::string, std::string>> hook_calls;
    sup.server.set_module_control_hook(
        [&](std::string_view op, std::string_view gid, std::string_view arg) -> std::optional<std::string> {
            hook_calls.emplace_back(std::string(op), std::string(gid), std::string(arg));
            if (op == "command" || op == "drain") return "forwarded:" + std::string(gid) + ":" + std::string(arg);
            if (op == "reload_policy" || op == "status" || op == "sync_module" || op == "add" ||
                op == "broadcast_command") {
                return std::string{};
            }
            return std::string(op) + "-ok:" + std::string(gid);
        });

    require(sup.sign_in_web("", "tok-secret").status == 200, "admin sign in to supervisor");
    const auto st = sup.http("GET", "/api/status").body;
    require(has(st, "\"worker_supervised\":true") &&
                has(st, "\"worker_state\":\"running\"") &&
                has(st, "\"worker_pid\":42424") &&
                has(st, "\"worker_restarts\":2") &&
                has(st, "/opt/omega_server/modules/sfdm/omega_server") &&
                has(st, "WorkerDmAgent") &&
                has(st, "Kaliningrad Refinery"),
            "Web Admin /api/status exposes worker telemetry and aggregated sessions/games");

    require(has(sup.act("action=game_module&operation=restart&game_id=sfdm").body, "restart-ok:sfdm") &&
                has(sup.act("action=game_module&operation=stop&game_id=sfdm").body, "stop-ok:sfdm") &&
                has(sup.act("action=game_module&operation=shutdown&game_id=sfls").body, "stop-ok:sfls") &&
                has(sup.act("action=game_module&operation=start&game_id=sfls").body, "start-ok:sfls"),
            "Web Admin game_module action dispatches gamemodule start/restart/stop/shutdown hooks");
    require(has(sup.server.admin_command("close " + std::to_string(created_wid), "console"),
                "forwarded:sfdm:close " + std::to_string(created_wid)) &&
                has(sup.server.admin_command("kick WorkerDmAgent testing", "console"),
                    "forwarded:sfdm:kick WorkerDmAgent testing"),
            "Supervisor forwards close and kick commands to the owning module worker");
}

}  // namespace

void test_online_web_admin() {
    test_http_parser();
    test_http_response_and_helpers();
    test_hello_platform_field();
    test_web_admin_auth();
    test_web_admin_json_and_actions();
    test_web_admin_accounts();
    test_account_deletion();
    test_web_policy_editor();
    test_uya_web_control();
    test_native_uya_protocol_and_web();
    test_moderator_and_mfa();
    test_sfco_mission_moderation();
    test_module_worker_admin_and_snapshots();
    test_web_admin_loopback();
}
