#include "online_web_players.hpp"
#include "online_hash.hpp"
#include "online_stats.hpp"

#include <filesystem>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace omega::online {
namespace {
void require(bool yes, const char* what) { if (!yes) throw std::runtime_error(what); }
bool has(const std::string& s, std::string_view part) { return s.find(part) != std::string::npos; }
std::string header(const HttpResponse& r, std::string_view key) {
    for (const auto& [name, value] : r.headers) if (name == key) return value;
    return {};
}
std::string json_string(const std::string& text, std::string_view key) {
    const std::string prefix = "\"" + std::string(key) + "\":\"";
    const auto at = text.find(prefix);
    if (at == std::string::npos) return {};
    const auto first = at + prefix.size();
    return text.substr(first, text.find('"', first) - first);
}
struct Fixture {
    AccountStore accounts{{}, 1000};
    std::uint64_t now = 1'700'000'000;
    OmegaServer server;
    WebPlayers web;
    std::string cookie, csrf;
    explicit Fixture(WebPlayersConfig cfg = {}) : server(accounts, ServerConfig{}, {}, {}, {}, [this] { return now; }),
        web(std::move(cfg), {}, {}, {}, [this] { return now; }) { web.attach(&server); }
    HttpResponse ask(std::string method, std::string target, std::string body = {}, bool csrf_header = true,
                     std::string origin = "http://127.0.0.1:10082", std::uint32_t peer = 0x7f000001) {
        HttpRequest req;
        req.method = std::move(method);
        const auto q = target.find('?');
        req.path = target.substr(0, q);
        if (q != std::string::npos) req.query = target.substr(q + 1);
        req.headers.emplace_back("host", "127.0.0.1:10082");
        if (!cookie.empty()) req.headers.emplace_back("cookie", std::string(WebPlayers::kCookie) + "=" + cookie);
        if (req.method == "POST") {
            if (!origin.empty()) req.headers.emplace_back("origin", origin);
            req.headers.emplace_back("x-omega-player", "1");
            req.headers.emplace_back("content-type", "application/x-www-form-urlencoded");
            if (csrf_header) req.headers.emplace_back("x-csrf-token", csrf);
        }
        req.body = std::move(body);
        std::optional<HttpResponse> result;
        web.handle(req, peer, [&](HttpResponse response) { result = std::move(response); });
        require(result.has_value(), "player portal response completed");
        return *result;
    }
    void session() {
        const auto r = ask("GET", "/api/session");
        require(r.status == 200, "anonymous session");
        const auto set = header(r, "Set-Cookie");
        if (!set.empty()) cookie = set.substr(std::string(WebPlayers::kCookie).size() + 1, 64);
        csrf = json_string(r.body, "csrf");
        require(cookie.size() == 64 && csrf.size() == 64, "session cookie and csrf");
    }
};
}

void test_online_web_players() {
    {
        Fixture api(WebPlayersConfig{.enabled = true, .api_only = true});
        require(api.ask("GET", "/").status == 404 && api.ask("HEAD", "/index.html").status == 404,
                "API-only player listener does not serve the embedded portal");
        api.session();
        require(api.ask("GET", "/api/policy").status == 200 && api.ask("GET", "/api/me").status == 401,
                "API-only player listener preserves public and authenticated routes");
    }
    Fixture f;
    require(f.ask("GET", "/").status == 200, "player portal is embedded by default");
    require(f.ask("GET", "/api/players").status == 401, "player directory requires sign-in");
    require(f.ask("GET", "/api/session", {}, true, {}, 0x0a000001).status == 403,
            "player listener refuses non-loopback connections");
    require(f.ask("GET", "/api/action").status == 404 && f.ask("GET", "/api/status").status == 404,
            "admin endpoints are not routed by player portal");
    require(f.ask("GET", "/api/policy").status == 200, "current policy is public");
    f.session();
    {
        HttpRequest forged;
        forged.method = "GET";
        forged.path = "/api/session";
        forged.headers = {{"host", "127.0.0.1:10082"}, {"x-real-ip", "not-an-ip"}};
        std::optional<HttpResponse> response;
        f.web.handle(forged, 0x7f000001, [&](HttpResponse r) { response = std::move(r); });
        require(response && response->status == 400, "malformed forwarded IP refused");
    }
    require(has(f.ask("GET", "/api/session").body, "\"authenticated\":false"), "anonymous session remains anonymous");
    require(f.ask("POST", "/api/register", "name=Alice&password=pass-123&policy_version=1&accept=yes", false).status == 403,
            "anonymous registration needs csrf");
    require(f.ask("POST", "/api/register", "name=Alice&password=pass-123&policy_version=1&accept=yes", true,
                  "http://hostile.example").status == 403, "hostile Origin refused");
    require(f.ask("POST", "/api/register", "name=Alice&password=pass-123&policy_version=0&accept=yes").status == 400 &&
                f.ask("POST", "/api/register", "name=Alice&password=pass-123&policy_version=1&accept=no").status == 400,
            "registration requires current policy version and explicit acceptance");
    const auto registered = f.ask("POST", "/api/register", "name=Alice&password=pass-123&policy_version=1&accept=yes");
    require(registered.status == 200 && f.accounts.find("Alice") &&
                has(f.ask("GET", "/api/session").body, "\"authenticated\":false"),
            "registration persists account but does not sign in");
    require(f.ask("POST", "/api/login", "name=Alice&password=wrong").status == 403,
            "wrong password refused");
    const std::string old_cookie = f.cookie;
    const auto signed_in = f.ask("POST", "/api/login", "name=Alice&password=pass-123");
    require(signed_in.status == 200 && has(header(signed_in, "Set-Cookie"), "HttpOnly; SameSite=Strict"),
            "player login rotates cookie");
    f.cookie = header(signed_in, "Set-Cookie").substr(std::string(WebPlayers::kCookie).size() + 1, 64);
    f.session();
    require(f.cookie != old_cookie && has(f.ask("GET", "/api/session").body, "\"authenticated\":true"),
            "authenticated session is separate from anonymous session");
    require(has(f.ask("GET", "/api/me").body, "\"name\":\"Alice\",\"status\":\"offline\",\"cell\":null,\"stats\":null"),
            "new player is offline with missing stats, not zero statistics");
    StatsBlob stats{};
    stats[0] = kStatsBlobVersion;
    stats[1] = 3;  // rank
    stats[0x1c] = 7;  // kills
    require(f.server.stats().update(f.accounts.find("Alice")->id, stats, f.now), "player stats fixture");
    require(has(f.ask("GET", "/api/me").body, "\"stats\":{\"rank\":3,\"kills\":7") &&
                !has(f.ask("GET", "/api/me").body, "salt_hex"), "decoded safe stats replace missing null");
    for (int i = 0; i < 52; ++i)
        require(f.accounts.create("Player" + std::to_string(i), "secret-123", f.now) == CreateResult::Created,
                "directory fixture accounts");
    const auto page = f.ask("GET", "/api/players?offset=25&limit=25&q=Player");
    require(page.status == 200 && has(page.body, "\"total\":52,\"offset\":25,\"limit\":25") &&
                !has(page.body, "\"name\":\"Player0\"") && !has(page.body, "salt") && !has(page.body, "digest") &&
                !has(page.body, "secret-123"), "bounded searchable player directory without credential fields");
    require(f.ask("GET", "/api/players?limit=51").status == 400 &&
                f.ask("GET", "/api/players?offset=10000001").status == 400,
            "directory page limits");
    const auto* a = f.accounts.find("Alice");
    const auto [code, cell] = f.server.social().create_clan(a->id, "Test Cell");
    require(code == 0 && cell != 0, "Cell fixture");
    const auto cells = f.ask("GET", "/api/cells?q=test&limit=25");
    require(cells.status == 200 && has(cells.body, "\"name\":\"Test Cell\"") &&
                has(cells.body, "\"members\":[{\"id\":"), "Cells are shown as membership data");
    const auto activity = f.ask("GET", "/api/activity");
    require(activity.status == 200 && has(activity.body, "\"games\":[") && has(activity.body, "\"results\":[") &&
                has(activity.body, "\"online_players\":"),
            "activity endpoint returns live games, results, and server counts");
    const auto by_id = f.ask("GET", "/api/player?id=" + std::to_string(a->id));
    require(by_id.status == 200 && has(by_id.body, "\"cell\":{\"id\":"), "player Cell visible by id");
    require(f.ask("GET", "/api/player?id=0").status == 404, "unknown player id");
    require(f.accounts.ban("Alice", kBanForever, "moderated"), "ban fixture account");
    require(f.ask("GET", "/api/me").status == 401, "ban revokes active player session immediately");
    require(f.accounts.unban("Alice"), "unban fixture account");
    f.session();
    const auto again = f.ask("POST", "/api/login", "name=Alice&password=pass-123");
    require(again.status == 200, "login after unban");
    f.cookie = header(again, "Set-Cookie").substr(std::string(WebPlayers::kCookie).size() + 1, 64);
    f.session();
    // MFA setup, MFA login enforcement, and self-service password reset via MFA
    const auto setup = f.ask("POST", "/api/mfa", "operation=setup");
    require(setup.status == 200 && has(setup.body, "\"secret\":\"") && has(setup.body, "\"qr_path\":\"M4 4h1v1h-1z"),
            "player mfa setup returns secret and QR code SVG path");
    const std::string secret = json_string(setup.body, "secret");
    require(!secret.empty(), "player mfa secret");
    require(f.ask("POST", "/api/mfa", "operation=enable&secret=" + secret + "&code=000000").status == 400,
            "wrong mfa verification code refused");
    const std::string code1 = totp_code(secret, f.now);
    require(f.ask("POST", "/api/mfa", "operation=enable&secret=" + secret + "&code=" + code1).status == 200,
            "enable player mfa");
    require(has(f.ask("GET", "/api/session").body, "\"mfa_enabled\":true"), "session reports mfa_enabled");
    require(f.ask("POST", "/api/logout", {}, false).status == 403, "logout needs csrf");
    require(f.ask("POST", "/api/logout").status == 200 && f.ask("GET", "/api/me").status == 401,
            "logout clears player authorization");
    f.session();
    const auto missing_mfa = f.ask("POST", "/api/login", "name=Alice&password=pass-123");
    require(missing_mfa.status == 403 && has(missing_mfa.body, "\"mfa_required\":true"),
            "login without MFA code is refused when MFA is enabled");
    // Forgot password -> reset password using valid MFA code from next 30s window
    f.now += 60;
    const std::string code2 = totp_code(secret, f.now);
    require(f.ask("POST", "/api/reset-password-mfa", "name=Alice&password=new-pass-456&totp=000000").status == 403,
            "wrong MFA code cannot reset password");
    require(f.ask("POST", "/api/reset-password-mfa", "name=Alice&password=new-pass-456&totp=" + code2).status == 200,
            "valid MFA code resets forgotten password");
    require(f.ask("POST", "/api/reset-password-mfa", "name=Alice&password=replay-pass&totp=" + code2).status == 403,
            "replayed MFA code is refused");
    f.now += 60;
    const std::string code3 = totp_code(secret, f.now);
    const auto final_login = f.ask("POST", "/api/login", "name=Alice&password=new-pass-456&totp=" + code3);
    require(final_login.status == 200, "sign in with new password and MFA before restart");
    f.cookie = header(final_login, "Set-Cookie").substr(std::string(WebPlayers::kCookie).size() + 1, 64);
    f.session();
    f.now += 30;
    const std::string code4 = totp_code(secret, f.now);
    require(f.ask("POST", "/api/mfa", "operation=disable&code=" + code4).status == 200 &&
                !f.accounts.find("Alice")->totp_secret.empty() == false,
            "disable player MFA with current TOTP code");
    f.web.attach(nullptr);
    require(f.ask("GET", "/api/me").status == 503, "server detach invalidates portal sessions");
}

}  // namespace omega::online

void test_online_web_players() { omega::online::test_online_web_players(); }
