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

    // UmbrellaNet (reobf1 / reobf2) module + live snapshot + Stage-1 survivor telemetry exposure
    {
        const auto portal_html = f.ask("GET", "/");
        require(portal_html.status == 200 && has(portal_html.body, "outbreakMonitorSection") &&
                    has(portal_html.body, "crt-scan-hdr") && has(portal_html.body, "obPortraitSvg") &&
                    has(portal_html.body, "obItemSvg") && has(portal_html.body, "tickOutbreakLiveClocks"),
                "player portal page embeds Outbreak CRT status monitor, vector icons, and live clock ticker");

        OmegaServer::OutbreakSnapshot ob;
        ob.running = true;
        ob.reobf1.enabled = true;
        ob.reobf1.online_players = 1;
        ob.reobf1.open_rooms = 1;
        OmegaServer::OutbreakPlayerView p1;
        p1.user_id = 101;
        p1.username = "kevin";
        p1.nickname = "Kevin";
        p1.region = "NTSC-U/C";
        p1.transport = "SNAP";
        p1.room_oid = 7;
        p1.in_game = false;
        p1.telemetry.character_id = 0;
        p1.telemetry.character_name = "Kevin Ryman";
        p1.telemetry.max_hp = 2300;
        ob.reobf1.players.push_back(p1);

        OmegaServer::OutbreakRoomView r1;
        r1.room_oid = 7;
        r1.game_id = "reobf1";
        r1.plaza_id = 1;
        r1.area_id = 1;
        r1.slot_id = 2;
        r1.name = "J's Bar";
        r1.town_name = "Down Town";
        r1.area_name = "Area 1";
        r1.scenario_name = "Outbreak";
        r1.cur_players = 1;
        r1.max_players = 4;
        r1.scenario_id = 1;
        r1.difficulty = 1;
        r1.wait_limit_s = 1800;
        r1.age_s = 45;
        OmegaServer::OutbreakRoomMemberView m1;
        m1.user_id = 101;
        m1.slot_index = 0;
        m1.username = "kevin";
        m1.nickname = "Kevin";
        m1.region = "NTSC-U/C";
        m1.transport = "SNAP";
        m1.character_id = 0;
        m1.is_host = true;
        m1.telemetry = p1.telemetry;
        r1.members.push_back(m1);
        ob.reobf1.rooms.push_back(r1);

        ob.reobf2.enabled = true;
        ob.reobf2.online_players = 1;
        ob.reobf2.active_matches = 1;
        OmegaServer::OutbreakPlayerView p2;
        p2.user_id = 202;
        p2.username = "yoko";
        p2.nickname = "Yoko";
        p2.region = "PAL";
        p2.transport = "SNAP";
        p2.room_oid = 9;
        p2.in_game = true;
        p2.telemetry.active = true;
        p2.telemetry.character_id = 6;
        p2.telemetry.character_name = "Yoko Suzuki";
        p2.telemetry.room_id = 12;
        p2.telemetry.room_name = "Elephant Stage";
        p2.telemetry.hp = 1300;
        p2.telemetry.max_hp = 1300;
        p2.telemetry.condition = "Fine";
        p2.telemetry.has_backpack = true;
        p2.telemetry.personal_item_icon = "personal_yoko";
        p2.telemetry.personal_item_name = "Knapsack";
        p2.telemetry.items.push_back({1, 0x38, "Green Herb", "herb_green", 1, 0, false, false});
        p2.telemetry.pack_items.push_back({2, 0x42, "Anti-Virus", "antivirus", 1, 0, false, true});
        ob.reobf2.players.push_back(p2);

        OmegaServer::OutbreakRoomView r2;
        r2.room_oid = 9;
        r2.game_id = "reobf2";
        r2.plaza_id = 2;
        r2.area_id = 1;
        r2.name = "Wild Things";
        r2.scenario_name = "Wild Things";
        r2.cur_players = 1;
        r2.launched_players = 2;
        r2.max_players = 4;
        r2.scenario_id = 1;
        r2.difficulty = 2;
        r2.has_password = true;
        r2.in_game = true;
        r2.match_elapsed_s = 310;
        OmegaServer::OutbreakRoomMemberView m2;
        m2.user_id = 202;
        m2.slot_index = 0;
        m2.username = "yoko";
        m2.nickname = "Yoko";
        m2.region = "PAL";
        m2.transport = "SNAP";
        m2.character_id = 6;
        m2.is_host = true;
        m2.in_game_connected = true;
        m2.telemetry = p2.telemetry;
        r2.members.push_back(m2);
        OmegaServer::OutbreakRoomMemberView dm;
        dm.user_id = 303;
        dm.slot_index = 1;
        dm.username = "jim";
        dm.nickname = "Jim";
        dm.character_id = 2;
        dm.disconnected = true;
        dm.depart_reason = "died";
        dm.died_elapsed_s = 185;
        r2.departed_members.push_back(dm);
        ob.reobf2.rooms.push_back(r2);

        f.server.set_outbreak_snapshot(ob);
        const auto sess_ob = f.ask("GET", "/api/session");
        require(sess_ob.status == 200 && has(sess_ob.body, "\"id\":\"reobf1\"") &&
                    has(sess_ob.body, "\"id\":\"reobf2\"") && has(sess_ob.body, "\"online_players\":2"),
                "player portal session exposes reobf1 & reobf2 modules and live counts");
        const auto act_ob = f.ask("GET", "/api/activity");
        require(act_ob.status == 200 && has(act_ob.body, "\"name\":\"J's Bar\"") &&
                    has(act_ob.body, "\"name\":\"Wild Things\"") && has(act_ob.body, "\"outbreak_rooms\"") &&
                    has(act_ob.body, "\"outbreak_players\"") && has(act_ob.body, "\"Elephant Stage\"") &&
                    has(act_ob.body, "\"has_backpack\":true") && has(act_ob.body, "\"depart_reason\":\"died\"") &&
                    has(act_ob.body, "\"name\":\"Kevin\"") && has(act_ob.body, "\"name\":\"Yoko\""),
                "player portal activity exposes live Outbreak rooms, Stage-1 telemetry, backpack items, and departed members");
    }

    // PSP Syphon Filter (sfco, sfls & sfdm) Web Player Portal per-game same-username accounts + /api/leaderboard JSON:
    {
        Fixture pf;
        pf.session();
        const auto home_html = pf.ask("GET", "/");
        require(home_html.status == 200 && has(home_html.body, "id=\"hubLbSfdm\"") &&
                    has(home_html.body, "Dark Mirror"),
                "player portal HTML includes Dark Mirror leaderboard tab");
        require(pf.accounts.create("Player0", "sfos-pw-0", pf.now, nullptr, "sfos") == CreateResult::Created,
                "seed Player0 in sfos");
        auto reg_ls = pf.ask("POST", "/api/register",
                             "name=Player0&password=ls-portal-pw&policy_version=1&accept=yes&game_id=sfls");
        require(reg_ls.status == 200 && has(reg_ls.body, "\"ok\":true"),
                "portal allows registering same username in sfls when sfos already has Player0");
        auto reg_dm = pf.ask("POST", "/api/register",
                             "name=Player0&password=dm-portal-pw&policy_version=1&accept=yes&game_id=sfdm");
        require(reg_dm.status == 200 && has(reg_dm.body, "\"ok\":true"),
                "portal allows registering same username in sfdm alongside sfos and sfls");

        std::uint32_t sfco_pid = 0;
        require(pf.accounts.create("Player0", "co-portal-pw", pf.now, &sfco_pid, "sfco") == CreateResult::Created,
                "create same username in sfco");
        const Account* ls_acc = pf.accounts.find("Player0", "sfls");
        const Account* dm_acc = pf.accounts.find("Player0", "sfdm");
        require(ls_acc != nullptr && dm_acc != nullptr && ls_acc->id != sfco_pid && dm_acc->id != ls_acc->id &&
                    dm_acc->id != sfco_pid,
                "distinct sfdm, sfls, and sfco account IDs");

        pf.server.record_psp_finish_game(
            "sfls", ls_acc->id,
            {{"AccountID", std::to_string(ls_acc->id)}, {"scertGameID", "501"}, {"level", "9"},
             {"wins", "4"}, {"losses", "1"}, {"totalKills", "33"}, {"deaths", "11"}, {"headshots", "8"}});
        pf.server.record_psp_finish_game(
            "sfco", sfco_pid,
            {{"AccountID", std::to_string(sfco_pid)}, {"scertGameID", "502"}, {"level", "6"},
             {"wins", "2"}, {"losses", "0"}, {"totalKills", "19"}, {"deaths", "5"}, {"headshots", "4"}});
        pf.server.record_psp_finish_game(
            "sfdm", dm_acc->id,
            {{"AccountID", std::to_string(dm_acc->id)}, {"scertGameID", "503"}, {"level", "12"},
             {"wins", "7"}, {"losses", "2"}, {"totalKills", "48"}, {"deaths", "14"}, {"headshots", "15"},
             {"heals", "3"}});

        const auto lb_ls = pf.ask("GET", "/api/leaderboard?game=sfls");
        const auto lb_co = pf.ask("GET", "/api/leaderboard?game=sfco");
        const auto lb_dm = pf.ask("GET", "/api/leaderboard?game=sfdm");
        require(lb_ls.status == 200 && has(lb_ls.body, "\"game_id\":\"sfls\"") &&
                    has(lb_ls.body, "\"kills\":33") && !has(lb_ls.body, "\"kills\":19") &&
                    !has(lb_ls.body, "\"kills\":48") &&
                    lb_co.status == 200 && has(lb_co.body, "\"game_id\":\"sfco\"") &&
                    has(lb_co.body, "\"kills\":19") && !has(lb_co.body, "\"kills\":33") &&
                    !has(lb_co.body, "\"kills\":48") &&
                    lb_dm.status == 200 && has(lb_dm.body, "\"game_id\":\"sfdm\"") &&
                    has(lb_dm.body, "\"kills\":48") && has(lb_dm.body, "\"heals\":3") &&
                    !has(lb_dm.body, "\"kills\":33") && !has(lb_dm.body, "\"kills\":19"),
                "public /api/leaderboard isolates sfdm, sfls, and sfco rankings");

        const auto ls_login = pf.ask("POST", "/api/login", "name=Player0&password=ls-portal-pw&game_id=sfls");
        require(ls_login.status == 200, "portal login authenticates sfls Player0 with sfls password");
        pf.cookie = header(ls_login, "Set-Cookie").substr(std::string(WebPlayers::kCookie).size() + 1, 64);
        pf.session();
        const auto me_ls = pf.ask("GET", "/api/me");
        require(me_ls.status == 200 && has(me_ls.body, "\"game_id\":\"sfls\"") &&
                    has(me_ls.body, "\"psp_stats\":{\"level\":9") && has(me_ls.body, "\"kills\":33"),
                "/api/me exposes psp_stats for signed-in Logan's Shadow player");

        const auto dm_login = pf.ask("POST", "/api/login", "name=Player0&password=dm-portal-pw&game_id=sfdm");
        require(dm_login.status == 200, "portal login authenticates sfdm Player0 with sfdm password");
        pf.cookie = header(dm_login, "Set-Cookie").substr(std::string(WebPlayers::kCookie).size() + 1, 64);
        pf.session();
        const auto me_dm = pf.ask("GET", "/api/me");
        require(me_dm.status == 200 && has(me_dm.body, "\"game_id\":\"sfdm\"") &&
                    has(me_dm.body, "\"psp_stats\":{\"level\":12") && has(me_dm.body, "\"kills\":48"),
                "/api/me exposes psp_stats for signed-in Dark Mirror player");
    }

    f.web.attach(nullptr);
    require(f.ask("GET", "/api/me").status == 503, "server detach invalidates portal sessions");
}

}  // namespace omega::online

void test_online_web_players() { omega::online::test_online_web_players(); }
