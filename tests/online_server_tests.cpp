// PORT-ONLY (not in the original; checkpoint 132on1, research/ONLINE.md §5 / §7 / §8): omega_server's unit tests.
// The server core runs in process with a manual clock and captured frames (each request built in the decoded
// layout, each response read at the offsets the client's callbacks read); the last section is a real-socket smoke
// test on 127.0.0.1.
#include "online_accounts.hpp"
#include "online_client.hpp"
#include "online_dns.hpp"
#include "online_files.hpp"
#include "online_hash.hpp"
#ifndef OMEGA_SERVER_STANDALONE
#include "online_lobby_host.hpp"
#include "lan_loopback.hpp"
#include "online_relay_socket.hpp"
#include "port_settings.hpp"
#endif
#include "online_portmap.hpp"
#include "online_protocol.hpp"
#include "online_relay.hpp"
#include "online_rt.hpp"
#include "online_rt_crypto.hpp"
#include "online_server.hpp"
#include "online_sfco_dme.hpp"
#include "online_sfco_svo.hpp"
#include "online_tcp.hpp"
#include "online_upnp.hpp"
#include "online_web_uya.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace omega::online;

void require(bool value, const std::string& what) {
    if (!value) throw std::runtime_error("online server: " + what);
}

std::string hex(const Sha256Digest& d) { return to_hex(d); }
std::vector<std::uint8_t> bytes(std::string_view s) { return {s.begin(), s.end()}; }

// A statistics record in 002cbd40's layout (ONLINE.md §3.6).
std::vector<std::uint8_t> test_record(std::uint8_t rank, std::uint32_t shots, std::uint32_t hits, std::uint32_t kills,
                                      std::uint32_t deaths) {
    std::vector<std::uint8_t> r(kStatsBlobSize, 0);
    r[0] = kStatsBlobVersion;
    r[1] = rank;
    r[3] = static_cast<std::uint8_t>(shots ? 100 * hits / shots : 0);
    put_i32(r, 0x10, static_cast<std::int32_t>(shots));
    put_i32(r, 0x14, static_cast<std::int32_t>(hits));
    put_i32(r, 0x1c, static_cast<std::int32_t>(kills));
    put_i32(r, 0x20, static_cast<std::int32_t>(deaths));
    return r;
}

struct Harness {
    AccountStore accounts{std::filesystem::path{}, 1000};
    std::uint64_t now = 1'700'000'000;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    std::set<std::uint32_t> closed;
    std::vector<std::string> logs;
    OmegaServer server;

    explicit Harness(ServerConfig cfg = {})
        : server(
              accounts, std::move(cfg),
              [this](std::uint32_t c, std::vector<std::uint8_t> f) {
                  FrameReader r;
                  r.feed(f);
                  while (auto x = r.next()) inbox[c].push_back(std::move(*x));
              },
              [this](std::uint32_t c) { closed.insert(c); }, [this](const std::string& l) { logs.push_back(l); },
              [this] { return now; }) {}

    void connect(std::uint32_t c, Platform p, std::uint32_t caps = cap::All, std::uint32_t ip = 0x7f000001) {
        server.on_connect(c, ip, ClientKind::Port);
        HelloInfo h;
        h.platform = p;
        h.build = 1;
        h.caps = caps;
        server.on_frame(c, Frame{ext::Hello, encode_hello(h)});
    }
    void connect_original(std::uint32_t c, std::uint32_t ip = 0x7f000001) { server.on_connect(c, ip, ClientKind::Original); }
    void send(std::uint32_t c, std::uint16_t id, std::vector<std::uint8_t> body) { server.on_frame(c, Frame{id, std::move(body)}); }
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
    Frame take_one(std::uint32_t c, std::uint16_t id) {
        auto v = take(c, id);
        require(v.size() == 1, "expected one frame " + std::to_string(id) + " on conn " + std::to_string(c) + ", got " +
                                   std::to_string(v.size()));
        return v[0];
    }
    std::string begin(std::uint32_t c) {
        send(c, mid::SessionBegin, request::session_begin("sb"));
        const Frame f = take_one(c, mid::SessionBeginResponse);
        require(get_i32(f.body, 0x2c) == 0, "session begin status");
        return get_str(f.body, kSessionKeyOffset, kSessionKeyLength);
    }
    std::int32_t create(std::uint32_t c, const std::string& key, const std::string& name, const std::string& pw) {
        send(c, mid::AccountRegistration, request::registration(key, name, pw));
        return get_i32(take_one(c, mid::AccountRegistrationResponse).body, kStatusOffset);
    }
    // The order 0x0029d390 runs: usage policy, privacy policy, announcements; then ACNTLOGN's login.
    std::int32_t sign_in(std::uint32_t c, const std::string& name, const std::string& pw, std::uint32_t* id = nullptr) {
        const std::string key = begin(c);
        send(c, mid::GetPolicy, request::policy(key, false));
        take(c, mid::GetPolicyResponse);
        send(c, mid::GetPolicy, request::policy(key, true));
        take(c, mid::GetPolicyResponse);
        send(c, mid::GetAnnouncements, request::announcements(key));
        take(c, mid::GetAnnouncementsResponse);
        send(c, mid::AccountLogin, request::login(key, name, pw));
        const Frame f = take_one(c, mid::AccountLoginResponse);
        if (id) *id = static_cast<std::uint32_t>(get_i32(f.body, 0x1c));
        return get_i32(f.body, kStatusOffset);
    }
    std::uint32_t host(std::uint32_t c, const std::string& name = "Room\t4\t0\t1\t0") {
        send(c, mid::CreateGame, request::create_game("", name));
        const Frame f = take_one(c, mid::CreateGameResponse);
        require(get_i32(f.body, kStatusOffset) == 0, "create game status");
        return static_cast<std::uint32_t>(get_i32(f.body, 0x1c));
    }
    Frame join(std::uint32_t c, std::uint32_t world) {
        send(c, mid::JoinGame, request::join_game("", world));
        return take_one(c, mid::JoinGameResponse);
    }
    std::vector<RosterEntry> last_roster(std::uint32_t c) {
        server.tick();  // the roster is coalesced per loop iteration (132on2h)
        auto v = take(c, ext::Roster);
        require(!v.empty(), "no roster on conn " + std::to_string(c));
        const auto r = decode_roster(v.back().body);
        require(r.has_value(), "roster decodes");
        return *r;
    }
    std::vector<std::pair<std::uint32_t, std::string>> notices(std::uint32_t c) {
        std::vector<std::pair<std::uint32_t, std::string>> out;
        for (const auto& f : take(c, ext::Notice)) {
            ExtReader r(f.body);
            const auto code = r.u32();
            out.emplace_back(code, r.str());
        }
        return out;
    }
    std::vector<int> cheat_pushes(std::uint32_t c) {
        std::vector<int> out;
        for (const auto& f : take(c, ext::CheatPolicy)) out.push_back(f.body.at(0));
        return out;
    }
    std::string admin(std::uint32_t c, const std::string& line) {
        send(c, ext::AdminCommand, ExtWriter().str(line).bytes());
        auto v = take(c, ext::AdminReply);
        if (v.empty()) return "<no reply>";
        ExtReader r(v.back().body);
        return r.str();
    }
};

void test_hashes() {
    require(hex(sha256("")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256 empty");
    require(hex(sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 abc");
    require(hex(sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "sha256 two blocks");
    const auto key = bytes("Jefe");
    const auto data = bytes("what do ya want for nothing?");
    require(hex(hmac_sha256(key, data)) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "hmac RFC 4231 case 2");
    const auto salt = bytes("salt");
    require(to_hex(pbkdf2_sha256("password", salt, 1, 32)) ==
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            "pbkdf2 c=1");
    require(to_hex(pbkdf2_sha256("password", salt, 4096, 32)) ==
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            "pbkdf2 c=4096");
    require(from_hex("00ff7f") == std::vector<std::uint8_t>({0x00, 0xff, 0x7f}), "from_hex");
    const auto a = bytes("abcd"), b = bytes("abce");
    require(equal_digest(a, a) && !equal_digest(a, b), "equal_digest");
}

void test_codecs() {
    const auto body = bytes("hello world");
    const auto frame = encode_frame(mid::ChatMessage, body);
    require(frame.size() == 8 + body.size() && frame[0] == body.size() + 4 && frame[4] == 59, "frame header");
    FrameReader r;
    for (std::uint8_t byte : frame) r.feed(std::span<const std::uint8_t>(&byte, 1));  // one byte at a time
    const auto f = r.next();
    require(f && f->type == mid::ChatMessage && f->body == body && !r.next(), "frame split read");
    FrameReader bad;
    const std::uint8_t huge[8] = {0xff, 0xff, 0xff, 0x7f, 1, 0, 0, 0};
    bad.feed(huge);
    require(!bad.next() && bad.bad(), "oversized frame is rejected");

    GameNameFields g{"Gabe's room", 4, 1, 2, 0};
    const std::string text = format_game_name(g);
    const auto back = parse_game_name(text);
    require(back && back->name == "Gabe's room" && back->a == 4 && back->b == 1 && back->c == 2 && back->d == 0,
            "game name round trip: " + text);

    HelloInfo h;
    h.platform = Platform::Switch;
    h.build = 77;
    h.caps = cap::Roster | cap::Admin;
    const auto hb = decode_hello(encode_hello(h));
    require(hb && hb->platform == Platform::Switch && hb->build == 77 && hb->caps == (cap::Roster | cap::Admin), "hello round trip");

    require(platform_badge(Platform::Pc) == "PC" && platform_badge(Platform::Vita) == "VITA" &&
                platform_badge(Platform::Ps4) == "PS4" && platform_badge(Platform::Ps5) == "PS5" &&
                platform_badge(Platform::Switch) == "NSW" && platform_badge(Platform::Ps2) == "PS2",
            "badges");
    require(platform_from_byte(200) == Platform::Unknown && parse_platform("vita") == Platform::Vita, "platform parse");
    require(badged_name("Gabe", Platform::Pc, true) == "[PC] Gabe" && badged_name("Gabe", Platform::Ps2, true) == "[PS2] Gabe" &&
                badged_name("Gabe", Platform::Pc, false) == "Gabe",
            "badged names (online_platform_badges)");
    require(parse_ban_duration("30m") == 1800u && parse_ban_duration("2h") == 7200u && parse_ban_duration("7d") == 604800u &&
                parse_ban_duration("perm") == kBanForever && !parse_ban_duration("x") && !parse_ban_duration("0"),
            "ban durations");
}

void test_accounts() {
    AccountStore s({}, 1000);
    std::uint32_t id = 0;
    require(s.create("Gabe", "secret-1", 10, &id) == CreateResult::Created && id == 1, "create");
    require(s.create("gabe", "x", 10) == CreateResult::NameTaken, "names are case-insensitive");
    require(s.create("", "x", 10) == CreateResult::BadName, "empty name");
    require(s.check("GABE", "secret-1", 10) == CheckResult::Ok, "login ok");
    require(s.check("Gabe", "secret-2", 10) == CheckResult::WrongPassword, "wrong password");
    require(s.check("Nobody", "x", 10) == CheckResult::NotFound, "not found");
    require(s.ban("Gabe", 100, "spam") && s.check("Gabe", "secret-1", 50) == CheckResult::Banned, "ban");
    require(s.check("Gabe", "secret-1", 100) == CheckResult::Ok, "ban expired");
    require(s.set_accepted_policy(1, 3) && s.find(1u)->accepted_policy == 3, "accepted policy");

    const std::filesystem::path file = std::filesystem::current_path() / "online_test_accounts.txt";
    {
        AccountStore w(file, 1000);
        w.create("Lian", "pa55-word!", 10);
        w.ban("Lian", kBanForever, "cheating in ranked");
        w.set_accepted_policy(1, 2);
        w.save();
    }
    std::ifstream in(file);
    std::stringstream text;
    text << in.rdbuf();
    in.close();
    require(text.str().find("pa55-word!") == std::string::npos, "the password text is never stored");
    AccountStore r(file, 1000);
    r.load();
    const Account* a = r.find("lian");
    require(a && a->ban_until == kBanForever && a->ban_reason == "cheating in ranked" && a->accepted_policy == 2,
            "file round trip");
    require(r.check("Lian", "pa55-word!", 0) == CheckResult::Banned && r.unban("Lian") &&
                r.check("Lian", "pa55-word!", 0) == CheckResult::Ok,
            "loaded digest verifies");
    std::filesystem::remove(file);
}

void test_login_and_moderation() {
    ServerConfig cfg;
    cfg.admin_token = "tok";
    Harness h(cfg);
    h.connect(1, Platform::Pc);
    const auto welcome = h.take_one(1, ext::Welcome);
    {
        ExtReader r(welcome.body);
        require(r.u16() == kProtocolVersion && r.u32() == cap::All && r.u8() == 1 && r.str() == "omega_server", "welcome");
    }
    const std::string key = h.begin(1);
    require(key.size() == 16, "session key length");
    require(h.create(1, key, "Gabe", "pw-gabe") == status::Success, "registration ok");
    require(h.create(1, key, "GABE", "pw") == status::AccountAlreadyExists, "registration exists -999");
    // Login without having fetched the policy (the original always fetches it first): refused.
    h.send(1, mid::AccountLogin, request::login(key, "Gabe", "pw-gabe"));
    require(get_i32(h.take_one(1, mid::AccountLoginResponse).body, kStatusOffset) == status::PlayerNotPrivileged,
            "login before the policy is refused");
    require(h.sign_in(1, "Gabe", "bad") == status::InvalidPassword, "wrong password -978");
    require(h.sign_in(1, "Nobody", "x") == status::AccountNotFound, "unknown -998");
    std::uint32_t gabe = 0;
    require(h.sign_in(1, "Gabe", "pw-gabe", &gabe) == status::Success && gabe == 1, "login ok");
    require(h.accounts.find(gabe)->accepted_policy == 1, "accepted policy recorded");

    // A second session of the same account: -997, the first is dropped (0x00445a40 then logs in again).
    h.connect(2, Platform::Pc);
    require(h.sign_in(2, "Gabe", "pw-gabe") == status::AccountLoggedIn && h.closed.count(1), "ghost session -997");
    h.server.on_disconnect(1);
    require(h.sign_in(2, "Gabe", "pw-gabe") == status::Success, "login again after -997");

    // Bans: by account, reason, expiry, refused with -989 and the reason (PORT-ONLY notice) first.
    h.connect(3, Platform::Pc);
    h.create(3, h.begin(3), "Lian", "pw-lian");
    require(h.sign_in(3, "Lian", "pw-lian") == status::Success, "Lian logs in");
    h.inbox[3].clear();
    const std::string out = h.server.admin_command("ban Lian 30m griefing the lobby", "console");
    require(out.find("banned Lian") == 0 && h.closed.count(3), "ban kicks the online player: " + out);
    auto n = h.notices(3);
    require(!n.empty() && n[0].first == notice::Kicked && n[0].second.find("griefing") != std::string::npos, "kick notice");
    h.server.on_disconnect(3);
    h.connect(4, Platform::Pc);
    require(h.sign_in(4, "Lian", "pw-lian") == status::PlayerNotPrivileged, "banned login -989");
    n = h.notices(4);
    require(n.size() == 1 && n[0].first == notice::Banned && n[0].second.find("griefing the lobby") != std::string::npos &&
                n[0].second.find("30 more minute") != std::string::npos,
            "ban notice: " + (n.empty() ? std::string() : n[0].second));
    h.now += 31 * 60;
    require(h.sign_in(4, "Lian", "pw-lian") == status::Success, "ban expired");
    h.server.admin_command("ban Lian perm", "console");
    h.server.on_disconnect(4);
    h.connect(5, Platform::Pc);
    h.now += 365ull * 86400;
    require(h.sign_in(5, "Lian", "pw-lian") == status::PlayerNotPrivileged, "permanent ban");
    require(h.server.admin_command("unban Lian", "console") == "unbanned Lian", "unban");
    require(h.sign_in(5, "Lian", "pw-lian") == status::Success, "login after unban");

    // Lists, kick, admin rights.
    const std::string players = h.server.admin_command("players", "console");
    require(players.find("players online: 2") == 0 && players.find("Lian") != std::string::npos, players);
    require(h.admin(5, "players") == "denied: not an admin", "a player cannot run admin commands");
    require(h.admin(5, "token tox players") == "denied: not an admin", "a wrong admin token");
    require(std::none_of(h.logs.begin(), h.logs.end(), [](const std::string& l) { return l.find("tox") != std::string::npos; }) &&
                std::any_of(h.logs.begin(), h.logs.end(),
                            [](const std::string& l) { return l.find("token <hidden> players") != std::string::npos; }),
            "a refused token is not logged (132on2d)");
    for (int i = 0; i < 4; ++i) h.admin(5, "token tox players");
    require(h.admin(5, "token tok players") == "denied: not an admin", "five wrong tokens lock the token, even the right one");
    h.server.admin_command("limits clear", "console");
    require(h.admin(5, "token tok players").find("players online") == 0, "the admin token");
    h.server.admin_command("admin Lian on", "console");
    require(h.admin(5, "accounts").find("Gabe") != std::string::npos, "admin account");
    require(h.admin(5, "kick Gabe enough").find("kicked Gabe") == 0 && h.closed.count(2), "kick");
    h.connect(6, Platform::Pc, cap::Roster);  // no Admin cap announced: the extension is ignored
    require(h.admin(6, "token tok players") == "<no reply>", "admin needs the negotiated capability");
    require(std::any_of(h.logs.begin(), h.logs.end(), [](const std::string& l) { return l.find("admin console: ban Lian") == 0; }),
            "admin actions are logged");
}

void test_games_chat_platforms() {
    Harness h;
    const Platform platforms[] = {Platform::Pc, Platform::Vita, Platform::Ps4, Platform::Ps5, Platform::Switch};
    std::uint32_t ids[6] = {};
    for (std::uint32_t c = 1; c <= 5; ++c) {
        h.connect(c, platforms[c - 1], cap::All, 0x0a000000u + c);
        h.create(c, h.begin(c), "P" + std::to_string(c), "pw");
        require(h.sign_in(c, "P" + std::to_string(c), "pw", &ids[c - 1]) == status::Success, "login P" + std::to_string(c));
    }
    h.connect_original(6);  // an original PS2 / PCSX2 session: no hello
    h.create(6, h.begin(6), "Ps2Player", "pw");
    require(h.sign_in(6, "Ps2Player", "pw", &ids[5]) == status::Success, "original session login");
    const auto roster = h.last_roster(1);
    require(roster.size() == 6, "roster has every player");
    const char* expect[] = {"PC", "VITA", "PS4", "PS5", "NSW", "PS2"};
    for (int i = 0; i < 6; ++i) {
        const auto it = std::find_if(roster.begin(), roster.end(), [&](const RosterEntry& e) { return e.account_id == ids[i]; });
        require(it != roster.end() && platform_badge(it->platform) == expect[i], std::string("badge ") + expect[i]);
    }

    // Host / list / join and the host-address hand-off.
    const std::uint32_t world = h.host(1, "Gabe's room\t2\t0\t1\t0");
    h.send(1, ext::HostEndpoint, ExtWriter().u32(world).u16(50123).bytes());
    h.send(2, mid::GameList, request::game_list(""));
    const auto rows = h.take(2, mid::GameListResponse);
    require(rows.size() == 1 && get_i32(rows[0].body, 0x1c) == static_cast<std::int32_t>(world) && rows[0].body[0x6c] == 1 &&
                parse_game_name(get_str(rows[0].body, 0x20, 64))->name == "Gabe's room" && get_i32(rows[0].body, 0x60) == kWorldStaging && get_i32(rows[0].body, 0x68) == 1,
            "game list row");
    const Frame j = h.join(2, world);
    const ConnectInfo ci = read_connect_info(j.body, 0x20);
    require(get_i32(j.body, kStatusOffset) == 0 && get_i32(j.body, 0x1c) == kGameHostPeerToPeer && ci.ip == "10.0.0.1" &&
                ci.port == 50123 && ci.world == world,
            "join hand-off " + ci.ip + ":" + std::to_string(ci.port));
    require(get_i32(h.join(3, world).body, kStatusOffset) == status::RequestDenied, "a full game refuses -985");
    require(get_i32(h.join(3, 999).body, kStatusOffset) == status::GameNotFound, "unknown world -977");
    h.send(3, mid::GameInfo, request::game_info("", world));
    const Frame gi = h.take_one(3, mid::GameInfoResponse);
    require(get_i32(gi.body, 0x30) == 2 && get_i32(gi.body, 0x24) == 2 && get_i32(gi.body, 0x3c) == static_cast<std::int32_t>(world) &&
                get_i32(gi.body, 0x34) == 0 && get_i32(gi.body, 0x38) == 0 && get_str(gi.body, 0x134, 64) == "Gabe's room\t2\t0\t1\t0",
            "game info");
    // 132on2i: GameStats +c the filter (the name's 4th field) for 0044edc0's cache, and 0044ebd0's MessageID "1" echoed
    require(get_i32(gi.body, 0x40) == 1, "game info filter");
    {
        auto fetch = request::game_info("", world);
        put_str(fetch, kMessageIdOffset, kMessageIdLength, "1");
        h.send(3, mid::GameInfo, fetch);
        const Frame gf = h.take_one(3, mid::GameInfoResponse);
        require(get_str(gf.body, kMessageIdOffset, kMessageIdLength) == "1" && get_i32(gf.body, kStatusOffset) == 0,
                "the contacts' GameInfo fetch is answered with its MessageID");
    }

    // Chat: lobby to everyone in the channel, whisper to one.
    for (std::uint32_t c = 1; c <= 6; ++c) {
        h.send(c, mid::AccountUpdateStats, request::account_update_stats("", test_record(1, 10, 5, 1, 0)));
        require(get_i32(h.take_one(c, mid::AccountUpdateStatsResponse).body, kStatusOffset) == 0, "stats update");
        h.take(c, mid::ChatFwdMessage);
    }
    h.send(4, mid::ChatMessage, request::chat("", "hello all"));
    for (std::uint32_t c = 1; c <= 6; ++c) {
        const auto v = h.take(c, mid::ChatFwdMessage);
        if (c == 4) {  // the sender's echo is its TextFilter response, not a ChatFwd
            require(v.empty(), "no ChatFwd back to the sender");
            continue;
        }
        require(v.size() == 1 && get_str(v[0].body, 0x40, 64) == "hello all" && get_str(v[0].body, 0x1c, 32) == "P4" &&
                    get_i32(v[0].body, 0x18) == static_cast<std::int32_t>(ids[3]) && get_i32(v[0].body, 0x3c) == 0,
                "lobby chat to " + std::to_string(c));
    }
    h.send(4, mid::ChatMessage, request::chat("", "psst", static_cast<std::int32_t>(ids[4])));
    {
        const auto v = h.take(5, mid::ChatFwdMessage);
        require(v.size() == 1 && get_i32(v[0].body, 0x3c) == 1 && h.take(1, mid::ChatFwdMessage).empty() &&
                    h.take(4, mid::ChatFwdMessage).empty(),
                "whisper");
    }
    // 00451050's TextFilter: the text echoed (+15) with status +58 0 and the MessageID (the target) kept.
    h.send(4, mid::TextFilter, request::text_filter("", "hello all", 0));
    {
        const Frame tf = h.take_one(4, mid::TextFilterResponse);
        require(tf.body.size() == msize::TextFilterResponse && get_str(tf.body, 0x15, 64) == "hello all" &&
                    get_i32(tf.body, 0x58) == 0 && get_str(tf.body, 0, kMessageIdLength) == "0",
                "text filter echo");
    }
    // 004516e0's PlayerList: one response per logged-in player (+1c id, +20 name, +40 2, 3 in a game), EndOfList
    // (+cc) on the last.
    h.send(4, mid::PlayerList, request::player_list(0));
    {
        const auto v = h.take(4, mid::PlayerListResponse);
        require(v.size() == 6, "player list rows " + std::to_string(v.size()));
        int in_game = 0;
        for (std::size_t i = 0; i < v.size(); ++i) {
            require(v[i].body.size() == msize::PlayerListResponse && get_i32(v[i].body, kStatusOffset) == 0 &&
                        (v[i].body[0xcc] != 0) == (i + 1 == v.size()),
                    "player list row " + std::to_string(i));
            const std::int32_t st = get_i32(v[i].body, 0x40);
            require(st == 2 || st == 3, "player status");
            if (st == 3) {
                ++in_game;
                const std::string nm = get_str(v[i].body, 0x20, 32);
                require(nm == "P1" || nm == "P2", "in-game player " + nm);
            }
        }
        require(in_game == 2, "two players in the game");
    }

    // The host leaves: the world closes and the joiner is told (PORT-ONLY notice).
    h.server.on_disconnect(1);
    require(h.server.games().empty(), "host disconnect closes the world");
    const auto n = h.notices(2);
    require(!n.empty() && n.back().first == notice::GameClosed, "game closed notice");
}

void test_original_kind_gets_no_extensions() {
    ServerConfig cfg;
    cfg.admin_token = "tok";
    Harness h(cfg);
    h.connect(1, Platform::Pc);
    h.create(1, h.begin(1), "PortHost", "pw");
    h.sign_in(1, "PortHost", "pw");
    h.connect_original(2);
    h.create(2, h.begin(2), "Ps2Guy", "pw");
    require(h.sign_in(2, "Ps2Guy", "pw") == status::Success, "ps2 login");
    // An original session sending an extension is ignored (it never would; the extensions are port-only).
    h.send(2, ext::AdminCommand, ExtWriter().str("token tok players").bytes());
    const std::uint32_t world = h.host(1);
    require(get_i32(h.join(2, world).body, kStatusOffset) == 0, "ps2 joins the port host");
    h.send(1, mid::ChatMessage, request::chat("", "hi"));
    h.server.admin_command("broadcast server restart soon", "console");
    h.server.admin_command("cheats off", "console");
    h.server.admin_command("policy usage A new usage policy", "console");
    h.server.admin_command("close " + std::to_string(world), "console");
    h.server.admin_command("ban Ps2Guy 1h", "console");
    h.server.tick();  // the coalesced roster (132on2h) is sent too
    for (const Frame& f : h.inbox[2]) require(f.type < 0xF000, "an original session got extension " + std::to_string(f.type));
    require(!h.inbox[2].empty() && h.take(2, mid::ChatFwdMessage).size() == 1 &&
                !h.take(2, rt::SystemMessage).empty(),
            "it still gets the original messages (the chat; the broadcast as an RT system message, 133on1)");
    require(!h.take(1, ext::Roster).empty() && !h.notices(1).empty(), "the port session gets the extensions");

    // A port client that announced no capability gets none either.
    h.connect(3, Platform::Pc, 0);
    h.create(3, h.begin(3), "Plain", "pw");
    h.sign_in(3, "Plain", "pw");
    h.server.admin_command("broadcast again", "console");
    for (const Frame& f : h.inbox[3])
        require(f.type < 0xF000 || f.type == ext::Welcome, "a capability-less port session got extension " + std::to_string(f.type));
}

// PORT-ONLY (132on2c, research/ONLINE.md §7 / §8 client kinds): the port-only extras (platform badges: the Roster;
// the account / admin features: AdminReply, Notice, CheatPolicy; the game password) reach port clients that
// announced them, and an original (PS2-kind) session that plays the whole lobby (chat, TextFilter, player list,
// game list, game info, join) gets only the original messages, each exactly its original size, with plain names.
void test_ps2_kind_gets_only_original_messages() {
    ServerConfig cfg;
    cfg.admin_token = "tok";
    Harness h(cfg);
    h.connect(1, Platform::Pc);
    h.create(1, h.begin(1), "PortHost", "pw");
    require(h.sign_in(1, "PortHost", "pw") == status::Success, "port login");
    h.connect_original(2);
    h.create(2, h.begin(2), "Ps2Guy", "pw");
    std::uint32_t ps2_id = 0;
    require(h.sign_in(2, "Ps2Guy", "pw", &ps2_id) == status::Success, "ps2 login");
    h.connect(3, Platform::Vita);
    h.create(3, h.begin(3), "VitaGal", "pw");
    require(h.sign_in(3, "VitaGal", "pw") == status::Success, "vita login");
    for (std::uint32_t c = 1; c <= 3; ++c) {
        h.send(c, mid::AccountUpdateStats, request::account_update_stats("", test_record(1, 10, 5, 1, 0)));
        require(get_i32(h.take_one(c, mid::AccountUpdateStatsResponse).body, kStatusOffset) == 0, "stats update");
    }
    // The port host: a password-protected game (ext::GamePassword) and an admin command (ext::AdminCommand).
    const std::uint32_t world = h.host(1, "PortHost\t4\t0\t1\t0");
    h.send(1, ext::HostEndpoint, ExtWriter().u32(world).u16(50123).bytes());
    h.send(1, ext::GamePassword, ExtWriter().u32(world).str("omega").bytes());
    require(h.admin(1, "token tok players").find("Ps2Guy") != std::string::npos, "the port admin gets its reply");
    // The PS2 session tries every port-only request (it never would): each is ignored.
    h.send(2, ext::Hello, encode_hello(HelloInfo{}));
    h.send(2, ext::AdminCommand, ExtWriter().str("token tok kick PortHost").bytes());
    h.send(2, ext::GamePassword, ExtWriter().u32(world).str("x").bytes());
    h.send(2, ext::HostEndpoint, ExtWriter().u32(world).u16(1).bytes());
    h.send(2, ext::RecentPlayers, {});                       // 132on2g: port-only, ignored
    h.send(2, ext::ChatFilter, ExtWriter().u8(0).bytes());  // 132on2g: a PS2 session keeps the server's filter
    require(h.server.games().at(world).password == "omega", "a PS2 session cannot set a game password");
    // Chat both ways, the player list, the game list and info, the joins (the password refuses it like any other).
    h.send(1, mid::ChatMessage, request::chat("", "hello ps2"));
    h.send(3, mid::ChatMessage, request::chat("", "hi from vita"));
    h.send(2, mid::TextFilter, request::text_filter("", "hi port", 0));
    h.send(2, mid::ChatMessage, request::chat("", "hi port"));
    h.send(1, mid::ChatMessage, request::chat("", "psst", static_cast<std::int32_t>(ps2_id)));
    h.send(2, mid::PlayerList, request::player_list(0));
    h.send(2, mid::GameList, request::game_list(""));
    h.send(2, mid::GameInfo, request::game_info("", world));
    h.send(2, mid::JoinGame, request::join_game("", world));
    // 132on2g: the original contact messages (a PS2 session gets their original responses, and only those).
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", static_cast<std::int32_t>(ps2_id)));
    h.send(2, mid::GetBuddyInvitations, request::buddy_invitations());
    h.send(2, mid::AddToBuddyListFwdConfirmationResponse, request::buddy_answer("", 1, true));
    h.send(2, mid::GetBuddyListExtraInfo, request::buddy_list());
    h.send(2, mid::RemoveFromBuddyList, request::buddy_remove("", 1));
    h.send(2, mid::AccountGetID, request::account_get_id("", "PortHost"));  // 132on2h: CONTACTS' invitation by name
    h.server.admin_command("broadcast server restart soon", "console");
    h.server.admin_command("cheats off", "console");  // allow_cheats defaults on: off is the change pushed
    h.server.admin_command("policy usage A new usage policy", "console");

    const std::map<std::uint16_t, std::size_t> sizes = {
        {mid::SessionBeginResponse, msize::SessionBeginResponse},
        {mid::AccountLoginResponse, msize::AccountLoginResponse},
        {mid::AccountRegistrationResponse, msize::AccountRegistrationResponse},
        {mid::AccountLogoutResponse, msize::AccountLogoutResponse},
        {mid::AccountUpdateStatsResponse, msize::AccountUpdateStatsResponse},
        {mid::GetAccountStatsResponse, msize::GetAccountStatsResponse},
        {mid::JoinGameResponse, msize::JoinGameResponse},
        {mid::GameListResponse, msize::GameListResponse},
        {mid::GameInfoResponse, msize::GameInfoResponse},
        {mid::ChatFwdMessage, msize::ChatFwdMessage},
        {mid::GetPolicyResponse, msize::GetPolicyResponse},
        {mid::GetAnnouncementsResponse, msize::GetAnnouncementsResponse},
        {mid::TextFilterResponse, msize::TextFilterResponse},
        {mid::PlayerListResponse, msize::PlayerListResponse},
        {mid::AddToBuddyListFwdConfirmation, msize::AddToBuddyListFwdConfirmation},
        {mid::GetBuddyInvitationsResponse, msize::GetBuddyInvitationsResponse},
        {mid::GetBuddyListExtraInfoResponse, msize::GetBuddyListExtraInfoResponse},
        {mid::RemoveFromBuddyListResponse, msize::RemoveFromBuddyListResponse},
        {mid::AccountGetIDResponse, msize::AccountGetIDResponse}};
    std::map<std::uint16_t, int> seen;
    for (const Frame& f : h.inbox[2]) {
        require(f.type < 0xF000, "a PS2 session got extension " + std::to_string(f.type));
        if (f.type == rt::SystemMessage) {  // 133on1: the RT layer's message, variable length (0x00300450)
            const auto m = decode_system_message(f.body);
            require(m && m->text.size() < 0x80 && m->text.rfind("<SFO_ServerMessage>", 0) == 0,
                    "the broadcast as an RT system message");
            ++seen[f.type];
            continue;
        }
        const auto it = sizes.find(f.type);
        require(it != sizes.end(), "a PS2 session got a message the original never registered: " + std::to_string(f.type));
        require(f.body.size() == it->second, "message " + std::to_string(f.type) + " body " + std::to_string(f.body.size()) +
                                                 " bytes, not its original " + std::to_string(it->second));
        const std::string body(f.body.begin(), f.body.end());
        for (const char* badge : {"[PC]", "[PS2]", "[VITA]", "[PS4]", "[PS5]", "[NSW]"})
            require(body.find(badge) == std::string::npos, std::string("a PS2 session got a platform badge ") + badge);
        ++seen[f.type];
    }
    // 133on1: three ChatFwd (the chats) and the broadcast as an RT system message (NETMESS type 10).
    require(seen[mid::ChatFwdMessage] == 3 && seen[rt::SystemMessage] == 1 &&
                seen[mid::AddToBuddyListFwdConfirmation] == 1 &&
                seen[mid::GetBuddyInvitationsResponse] == 1 && seen[mid::GetBuddyListExtraInfoResponse] == 1 &&
                seen[mid::RemoveFromBuddyListResponse] == 1 && seen[mid::AccountGetIDResponse] == 1 &&
                seen[mid::TextFilterResponse] == 1 && seen[mid::PlayerListResponse] == 3 &&
                seen[mid::GameListResponse] == 1 && seen[mid::GameInfoResponse] == 1 && seen[mid::JoinGameResponse] == 1,
            "the PS2 session plays the whole lobby");
    for (const Frame& f : h.take(2, mid::PlayerListResponse)) {
        const std::string nm = get_str(f.body, 0x20, 32);
        require(nm == "PortHost" || nm == "Ps2Guy" || nm == "VitaGal", "a plain player name: " + nm);
    }
    for (const Frame& f : h.take(2, mid::ChatFwdMessage)) {
        const std::string nm = get_str(f.body, 0x1c, 32);
        require(nm == "PortHost" || nm == "VitaGal" || nm == "omega_server", "a plain chat name: " + nm);
    }
    require(get_i32(h.take_one(2, mid::JoinGameResponse).body, kStatusOffset) == status::InvalidPassword,
            "the PS2 session's join is refused for the game password like any other");
    require(h.server.games().count(world) == 1, "the PS2 session's AdminCommand did nothing (no kick)");
    // The port clients get the badge data (the Roster names each platform) and the account / admin extras.
    const auto roster = h.last_roster(3);
    const auto ps2 = std::find_if(roster.begin(), roster.end(), [&](const RosterEntry& e) { return e.account_id == ps2_id; });
    require(ps2 != roster.end() && platform_badge(ps2->platform) == "PS2", "a port client sees the PS2 badge");
    require(!h.notices(3).empty(), "the port clients get the notices");
    require(h.cheat_pushes(1) == std::vector<int>{0}, "the port host gets the cheat policy");
}

// PORT-ONLY (132on2c, cap::GamePassword): a host's ext::GamePassword protects its world; JoinGame's GamePassword
// (+0x30) must match (else -978, InvalidPassword); only the host (with the capability) sets it.
void test_game_password() {
    Harness h;
    h.connect(1, Platform::Pc);
    h.connect(2, Platform::Pc);
    h.connect(3, Platform::Pc, cap::All & ~cap::GamePassword);
    h.connect_original(4);
    const char* names[] = {"", "Host", "Guest", "NoCap", "Ps2"};
    for (std::uint32_t c = 1; c <= 4; ++c) {
        h.create(c, h.begin(c), names[c], "pw");
        require(h.sign_in(c, names[c], "pw") == status::Success, std::string("login ") + names[c]);
    }
    const std::uint32_t world = h.host(1, "Host\t4\t0\t1\t0");
    h.send(2, ext::GamePassword, ExtWriter().u32(world).str("hijack").bytes());  // not the host: ignored
    h.send(1, ext::GamePassword, ExtWriter().u32(world).str("omega").bytes());
    require(h.server.games().at(world).password == "omega", "the host's password set");
    auto join_pw = [&](std::uint32_t c, const std::string& pw) {
        h.send(c, mid::JoinGame, request::join_game("", world, pw));
        return get_i32(h.take_one(c, mid::JoinGameResponse).body, kStatusOffset);
    };
    require(join_pw(2, "") == status::InvalidPassword, "no password refused -978");
    require(join_pw(2, "wrong") == status::InvalidPassword, "a wrong password refused -978");
    require(std::any_of(h.logs.begin(), h.logs.end(),
                        [](const std::string& l) { return l.find("(wrong game password)") != std::string::npos; }),
            "the refusal is logged");
    require(join_pw(4, "") == status::InvalidPassword, "an original session's zero GamePassword refused too");
    require(join_pw(2, "omega") == status::Success, "the right password joins");
    const std::uint32_t world3 = h.host(3, "NoCap\t4\t0\t1\t0");
    h.send(3, ext::GamePassword, ExtWriter().u32(world3).str("x").bytes());  // capability not announced: ignored
    require(h.server.games().at(world3).password.empty(), "GamePassword needs the negotiated capability");
    require(join_pw(4, "") == status::InvalidPassword, "world 1 still protected");
    h.send(4, mid::JoinGame, request::join_game("", world3));
    require(get_i32(h.take_one(4, mid::JoinGameResponse).body, kStatusOffset) == status::Success, "an open game joins");
}

void test_cheat_policy_mixed_games() {
    Harness h;
    h.connect(1, Platform::Pc);
    h.connect(2, Platform::Pc);
    h.connect_original(3);
    const char* names[] = {"", "A", "B", "C"};
    for (std::uint32_t c = 1; c <= 3; ++c) {
        h.create(c, h.begin(c), names[c], "pw");
        h.sign_in(c, names[c], "pw");
    }
    for (std::uint32_t c = 1; c <= 3; ++c) h.inbox[c].clear();
    const std::uint32_t world = h.host(1);
    h.join(2, world);
    require(h.server.cheats_allowed_for(1) && h.server.cheats_allowed_for(2), "port-only game: cheats allowed");
    require(h.cheat_pushes(1).empty() && h.cheat_pushes(2).empty(), "no change, no push");
    h.join(3, world);
    require(!h.server.cheats_allowed_for(1) && !h.server.cheats_allowed_for(2) && !h.server.cheats_allowed_for(3),
            "a PS2 player in the world disables cheats for everyone in it");
    require(h.cheat_pushes(1) == std::vector<int>{0} && h.cheat_pushes(2) == std::vector<int>{0}, "pushed off");
    h.server.on_disconnect(3);
    require(h.cheat_pushes(1) == std::vector<int>{1} && h.cheat_pushes(2) == std::vector<int>{1}, "pushed back on");
    h.server.admin_command("cheats off", "console");
    require(h.cheat_pushes(1) == std::vector<int>{0} && !h.server.cheats_allowed_for(1), "server setting off");
    ServerConfig off;
    off.allow_cheats = false;
    Harness h2(off);
    h2.connect(1, Platform::Pc);
    ExtReader r(h2.take_one(1, ext::Welcome).body);
    r.u16();
    r.u32();
    require(r.u8() == 0, "allow_cheats=0 reaches the welcome");
}

void test_policy_and_announcements() {
    ServerConfig cfg;
    cfg.usage_policy = std::string(300, 'u') + std::string(300, 'v');
    cfg.privacy_policy = "";
    cfg.announcements = {"First news", std::string(1500, 'n')};
    Harness h(cfg);
    h.connect(1, Platform::Pc);
    const std::string key = h.begin(1);
    h.send(1, mid::GetPolicy, request::policy(key, false));
    auto rows = h.take(1, mid::GetPolicyResponse);
    require(rows.size() == 3, "600 characters: three 255-character pages of text");
    std::string text;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        require(get_str(rows[i].body, 0, 21) == "USAGE", "MessageID echoed (0x004473c0 strcmp)");
        require(rows[i].body[0x11c] == (i + 1 == rows.size() ? 1 : 0), "EndOfText on the last only");
        text += get_str(rows[i].body, 0x1c, 256);
    }
    require(text == cfg.usage_policy, "policy text reassembles");
    h.send(1, mid::GetPolicy, request::policy(key, true));
    rows = h.take(1, mid::GetPolicyResponse);
    require(rows.size() == 1 && get_str(rows[0].body, 0, 21) == "PRIVACY" && get_i32(rows[0].body, kStatusOffset) == status::NoResult &&
                rows[0].body[0x11c] == 1,
            "an empty privacy policy: NoResult, the page is skipped");
    h.send(1, mid::GetAnnouncements, request::announcements(key));
    rows = h.take(1, mid::GetAnnouncementsResponse);
    require(rows.size() == 3 && get_i32(rows[0].body, 0x1c) == 1 && get_str(rows[0].body, 0x20, 1000) == "First news" &&
                get_i32(rows[1].body, 0x1c) == 2 && get_i32(rows[2].body, 0x1c) == 2 && rows[2].body[0x408] == 1 &&
                rows[1].body[0x408] == 0,
            "announcement rows: one id per announcement, long text chunked under its id");

    // The admin edits the policy: version 2; a session that read version 1 must reconnect and accept again.
    h.create(1, key, "Gabe", "pw");
    require(h.sign_in(1, "Gabe", "pw") == status::Success, "login v1");
    require(h.accounts.find("Gabe")->accepted_policy == 1, "v1 recorded");
    h.connect(2, Platform::Pc);
    const std::string key2 = h.begin(2);
    h.send(2, mid::GetPolicy, request::policy(key2, false));
    h.take(2, mid::GetPolicyResponse);
    const std::string out = h.server.admin_command("policy usage New terms.\\nLine two.", "console");
    require(h.server.config().policy_version == 2 && h.server.config().usage_policy == "New terms.\nLine two.", "policy edit: " + out);
    h.server.on_disconnect(1);
    h.send(2, mid::AccountLogin, request::login(key2, "Gabe", "pw"));
    require(get_i32(h.take_one(2, mid::AccountLoginResponse).body, kStatusOffset) == status::PlayerNotPrivileged,
            "a login after a policy change without reading it is refused");
    require(!h.notices(2).empty(), "with the reason");
    require(h.sign_in(2, "Gabe", "pw") == status::Success && h.accounts.find("Gabe")->accepted_policy == 2,
            "reading the new policy, accepting, logging in records version 2");

    h.server.admin_command("announce clear", "console");
    h.server.admin_command("motd Server maintenance at 22:00", "console");
    h.server.admin_command("announce add Second line", "console");
    require(h.server.config().announcements == std::vector<std::string>({"Server maintenance at 22:00", "Second line"}), "announce / motd");
    h.server.admin_command("announce del 2", "console");
    require(h.server.config().announcements.size() == 1, "announce del");
    h.server.admin_command("announce clear", "console");
    h.send(2, mid::GetAnnouncements, request::announcements(""));
    rows = h.take(2, mid::GetAnnouncementsResponse);
    require(rows.size() == 1 && get_i32(rows[0].body, kStatusOffset) == status::NoResult && rows[0].body[0x408] == 1, "no announcements");

    ServerConfig c2;
    parse_policy_file(format_policy_file(h.server.config()), c2);
    require(c2.policy_version == 2 && c2.usage_policy == "New terms.\nLine two." && c2.privacy_policy.empty() && c2.announcements.empty(),
            "policy file round trip");
    ServerConfig c3;
    parse_policy_file("version=7\n[usage]\nU1\nU2\n[privacy]\nP\n[announcement]\nA one\n[announcement]\nA two\n", c3);
    require(c3.policy_version == 7 && c3.usage_policy == "U1\nU2" && c3.privacy_policy == "P" &&
                c3.announcements == std::vector<std::string>({"A one", "A two"}),
            "policy file parse");
    bool threw = false;
    try {
        ServerConfig c4;
        parse_server_config("allow_cheats=1\nmotd=x\n", c4);
    } catch (const std::exception&) {
        threw = true;
    }
    require(threw, "unknown config keys throw");
    ServerConfig c5;
    const auto extra = parse_server_config("# c\nallow_cheats=0\nserver_name=Test\nport=12000\naccounts=a.txt\n", c5);
    require(!c5.allow_cheats && c5.server_name == "Test" && c5.port == 12000 && extra.at("accounts") == "a.txt", "server config");

    ServerConfig::GameModuleConfig legacy_uya;
    legacy_uya.id = "rcuya";
    legacy_uya.name = "Ratchet & Clank: Up Your Arsenal";
    legacy_uya.status = "disabled";
    legacy_uya.app_ids = {10684};
    legacy_uya.regions_label = "NTSC/PAL (10684)";
    legacy_uya.pool_mode = "remote";
    legacy_uya.pool_endpoint = "uya.example.lan";
    auto expected_uya = legacy_uya;
    expected_uya.app_ids.push_back(10683);
    expected_uya.regions_label = "NTSC-U (10684), PAL (10683)";
    std::vector<ServerConfig::GameModuleConfig> modules;
    require(parse_game_modules_config(format_game_modules_config({legacy_uya}), modules) && modules.front() == expected_uya,
            "saved Up Your Arsenal defaults gain the PAL ID without losing admin settings");
    auto custom_pal = legacy_uya;
    custom_pal.id = "custom-pal";
    custom_pal.app_ids = {10683};
    require(parse_game_modules_config(format_game_modules_config({legacy_uya, custom_pal}), modules) &&
                modules[0] == legacy_uya && modules[1] == custom_pal,
            "the legacy upgrade preserves existing custom assignments of the PAL ID");
}

void test_tcp_loopback() {
    AccountStore accounts({}, 1000);
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (online TCP loopback skipped: " << error << ")\n";
        return;
    }
    OmegaServer server(
        accounts, ServerConfig{}, [&](std::uint32_t c, std::vector<std::uint8_t> f) { tcp.send(c, std::move(f)); },
        [&](std::uint32_t c) { tcp.close(c); }, nullptr, [] { return std::uint64_t{0}; });
    std::atomic<bool> stop{false};
    std::thread thread([&] {
        TcpServer::Events ev;
        ev.connected = [&](std::uint32_t c, std::uint32_t ip) { server.on_connect(c, ip); };
        ev.frame = [&](std::uint32_t c, const Frame& f) { server.on_frame(c, f); };
        ev.disconnected = [&](std::uint32_t c) { server.on_disconnect(c); };
        while (!stop) {
            tcp.poll(10, ev);
            server.tick();  // as omega_server's loop (the coalesced roster, 132on2h)
        }
    });
    std::string failure;
    try {
        const std::string addr = "127.0.0.1:" + std::to_string(tcp.port());
        OnlineClient a, b;
        require(a.connect(addr, &error) && b.connect(addr, &error), "connect: " + error);
        a.hello(Platform::Pc, 1);
        b.hello(Platform::Pc, 1);
        auto sign = [&](OnlineClient& c, const std::string& name) {
            c.send_medius(mid::SessionBegin, request::session_begin("sb"));
            const auto sb = c.wait_for(mid::SessionBeginResponse, 3000);
            require(sb.has_value(), "session begin over TCP");
            const std::string key = get_str(sb->body, kSessionKeyOffset, kSessionKeyLength);
            c.send_medius(mid::AccountRegistration, request::registration(key, name, "pw"));
            require(c.wait_for(mid::AccountRegistrationResponse, 3000).has_value(), "registration over TCP");
            c.send_medius(mid::GetPolicy, request::policy(key, false));
            require(!c.wait_for_list(mid::GetPolicyResponse, 0x11c, 3000).empty(), "policy over TCP");
            c.send_medius(mid::AccountLogin, request::login(key, name, "pw"));
            const auto lr = c.wait_for(mid::AccountLoginResponse, 3000);
            require(lr && get_i32(lr->body, kStatusOffset) == 0, "login over TCP");
            return static_cast<std::uint32_t>(get_i32(lr->body, 0x1c));
        };
        const std::uint32_t ida = sign(a, "TcpHost");
        sign(b, "TcpJoin");
        a.send_medius(mid::CreateGame, request::create_game("", "Tcp\t4\t0\t1\t0"));
        const auto cg = a.wait_for(mid::CreateGameResponse, 3000);
        require(cg.has_value(), "create over TCP");
        const auto world = static_cast<std::uint32_t>(get_i32(cg->body, 0x1c));
        b.send_medius(mid::JoinGame, request::join_game("", world));
        const auto jg = b.wait_for(mid::JoinGameResponse, 3000);
        require(jg && read_connect_info(jg->body, 0x20).ip == "127.0.0.1", "join over TCP");
        for (int i = 0; i < 20 && b.platform_of(ida) != Platform::Pc; ++i) b.pump(20);
        require(a.welcomed() && b.platform_of(ida) == Platform::Pc, "roster over TCP");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    stop = true;
    thread.join();
    if (!failure.empty()) throw std::runtime_error(failure);
}

// 134p5n1 (the PS5's online start hung after the server's first answer): a client whose socket stays blocking (as
// the PS5 runtime may leave it) still gets its answers and returns from wait_for / pump, because every recv after
// the first waits for select(). Without the guards the second recv would wait for bytes the server never sends; the
// server closes the connection after 4 s so such a failure ends instead of hanging the tests. The step trace names
// the socket's state, the connect and the first reads.
std::vector<std::string>* g_trace_lines = nullptr;

void test_tcp_blocking_client_guard() {
    AccountStore accounts({}, 1000);
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (online TCP blocking-socket guard skipped: " << error << ")\n";
        return;
    }
    std::vector<std::uint32_t> conns;
    std::mutex conns_lock;
    OmegaServer server(
        accounts, ServerConfig{}, [&](std::uint32_t c, std::vector<std::uint8_t> f) { tcp.send(c, std::move(f)); },
        [&](std::uint32_t c) { tcp.close(c); }, nullptr, [] { return std::uint64_t{0}; });
    std::atomic<bool> stop{false}, done{false};
    std::thread thread([&] {
        TcpServer::Events ev;
        ev.connected = [&](std::uint32_t c, std::uint32_t ip) {
            server.on_connect(c, ip);
            std::lock_guard<std::mutex> g(conns_lock);
            conns.push_back(c);
        };
        ev.frame = [&](std::uint32_t c, const Frame& f) { server.on_frame(c, f); };
        ev.disconnected = [&](std::uint32_t c) { server.on_disconnect(c); };
        const auto start = std::chrono::steady_clock::now();
        bool closed = false;
        while (!stop) {
            tcp.poll(10, ev);
            server.tick();
            if (!closed && !done && std::chrono::steady_clock::now() - start > std::chrono::seconds(4)) {
                closed = true;  // the watchdog: a client stuck in recv gets its connection closed
                std::lock_guard<std::mutex> g(conns_lock);
                for (auto c : conns) tcp.close(c);
            }
        }
    });
    std::vector<std::string> lines;
    g_trace_lines = &lines;
    set_net_trace([](const std::string& line) {
        if (g_trace_lines) g_trace_lines->push_back(line);
    });
    set_blocking_sockets_for_test(true);
    std::string failure;
    try {
        const std::string addr = "127.0.0.1:" + std::to_string(tcp.port());
        OnlineClient c;
        require(c.connect(addr, &error), "blocking connect: " + error);
        c.hello(Platform::Ps5, 1);
        c.send_medius(mid::SessionBegin, request::session_begin("sb"));
        const auto t0 = std::chrono::steady_clock::now();
        const auto sb = c.wait_for(mid::SessionBeginResponse, 3000);
        require(sb.has_value() && c.connected(), "SessionBegin over a blocking socket");
        const std::string key = get_str(sb->body, kSessionKeyOffset, kSessionKeyLength);
        c.send_medius(mid::SetLocalizationParams, request::set_localization(key));
        require(c.wait_for(mid::SetLocalizationParamsResponse, 3000).has_value(), "SetLocalizationParams over a blocking socket");
        c.pump(20);  // nothing waiting: returns after its 20 ms
        c.pump(0);
        const auto took = std::chrono::steady_clock::now() - t0;
        require(c.connected() && took < std::chrono::seconds(2), "the blocking client never waits in recv");
        done = true;
        bool socket_line = false, poll_line = false;
        for (const auto& l : lines) {
            socket_line = socket_line || (l.find("left blocking (test)") != std::string::npos &&
                                          l.find("reads and writes wait for select()") != std::string::npos);
            poll_line = poll_line || l.rfind("poll 1: select ", 0) == 0;
        }
        require(socket_line && poll_line, "the step trace names the blocking socket and the first poll");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    set_blocking_sockets_for_test(false);
    set_net_trace(nullptr);
    g_trace_lines = nullptr;
    stop = true;
    thread.join();
    if (!failure.empty()) throw std::runtime_error(failure);
}

#ifndef OMEGA_SERVER_STANDALONE
// Checkpoint 132on2 (research/ONLINE.md section 9): the front end's lobby host (OnlineLobbyHost, the FrontendLobby
// GuiOnlineConnect drives) against omega_server on 127.0.0.1: start, the one configuration row and MUIS server, the
// DNAS bypass, the policy pages and the announcement rows, the leave.
void test_online_lobby_host() {
    AccountStore accounts({}, 1000);
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (online lobby host skipped: " << error << ")\n";
        return;
    }
    ServerConfig cfg;
    cfg.server_name = "Lobby Test";
    cfg.usage_policy = std::string(300, 'u');
    cfg.privacy_policy = "Private.";
    cfg.announcements = {"Welcome", "Second"};
    OmegaServer server(
        accounts, cfg, [&](std::uint32_t c, std::vector<std::uint8_t> f) { tcp.send(c, std::move(f)); },
        [&](std::uint32_t c) { tcp.close(c); }, nullptr, [] { return std::uint64_t{0}; });
    RelayCore relay(server.relay_limits(), [](std::uint32_t, std::uint16_t, std::vector<std::uint8_t>) {},
                    [&](std::uint32_t c) { return server.world_of(c); });
    server.set_relay(&relay, 10076);
    std::atomic<bool> stop{false};
    std::atomic<int> connected{0};
    std::atomic<int> disconnected{0};
    std::thread thread([&] {
        TcpServer::Events ev;
        ev.connected = [&](std::uint32_t c, std::uint32_t ip) {
            server.on_connect(c, ip);
            ++connected;
        };
        ev.frame = [&](std::uint32_t c, const Frame& f) { server.on_frame(c, f); };
        ev.disconnected = [&](std::uint32_t c) {
            server.on_disconnect(c);
            ++disconnected;
        };
        while (!stop) {
            tcp.poll(10, ev);
            server.tick();
        }
    });
    std::string failure;
    try {
        OnlineLobby::Options o;
        o.server = "127.0.0.1:" + std::to_string(tcp.port());
        omega::OnlineLobbyHost host(o);
        require(!host.session(), "no session before start");
        require(host.connect(0) == 0, "no connect before start");
        require(host.start() == 1 && host.session() && !host.lobby().session_key().empty(), "start: " + host.lobby().last_error());
        std::vector<omega::gui::LobbyConfig> configs;
        std::vector<omega::gui::LobbyServer> servers;
        require(host.configs(configs, servers) == 1 && configs.size() == 1 && configs[0].selected == 1 &&
                    configs[0].name == "omega_server " + o.server,
                "one configuration row naming the server");
        require(servers.size() == 1 && servers[0].name == "SYPHONFILTER ONLINE QA" && servers[0].universe == "Lobby Test",
                "one MUIS server with the original's default name (0048c138)");
        host.disconnect();
        require(host.session(), "0044c3c0's disconnect keeps the lobby session");
        require(host.connect(0) == 1 && host.error() == 0 && host.dnas_result() == 0, "the DNAS bypass");
        std::vector<omega::gui::LobbyUniverse> universes;
        require(host.muis_connect(0, universes) == 1 && universes.size() == 1 && universes[0].id == 1 &&
                    universes[0].name == "Lobby Test",
                "one universe");
        std::vector<std::string> usage, privacy;
        require(host.policy(false, usage) == 1 && usage.size() == 2 && usage[0] + usage[1] == cfg.usage_policy,
                "the usage policy in 255-character pages");
        require(host.policy(true, privacy) == 1 && privacy.size() == 1 && privacy[0] == "Private.", "the privacy policy");
        std::vector<omega::gui::LobbyAnnouncement> rows;
        require(host.announcements(rows) == 1 && rows.size() == 2 && rows[0].id == 1 && rows[0].text == "Welcome" &&
                    rows[1].id == 2 && rows[1].text == "Second",
                "the announcement rows");
        require(!host.notice().has_value(), "no lobby notice");
        // 132on2e: the login's relay ticket reaches the RelayLink; the agent edit (0033fc80) uploads the record.
        auto link = std::make_shared<omega::RelayLink>();
        host.set_relay(omega::OnlineLobbyHost::RelayMode::Auto, link);
        host.set_game_port(3658);
        require(host.register_account("EditAgent", "pw") == 1, "register: " + host.lobby().last_error());
        require(host.login("EditAgent", "pw") == 1, "login: " + host.lobby().last_error());
        require(link->active && link->server.ip == 0x7f000001u && link->server.port == 10076 &&
                    is_relay_virtual_ip(link->vip),
                "the relay ticket reaches the link");
        const auto log = host.take_log();
        require(std::any_of(log.begin(), log.end(), [](const std::string& l) { return l.find("DNAS bypassed") != std::string::npos; }),
                "the bypass is logged");
        require(std::any_of(log.begin(), log.end(), [](const std::string& l) { return l.find("relay ticket") != std::string::npos; }),
                "the relay ticket is logged");
        host.agent_edited();
        const auto edit_log = host.take_log();
        require(std::any_of(edit_log.begin(), edit_log.end(),
                            [](const std::string& l) { return l.find("stats uploaded (agent edit, status 0)") != std::string::npos; }),
                "the agent edit uploads the record");
        // AGNTINFO's record/cache, the contact test, and the live agency-cell host surface.
        {
            const auto me = static_cast<std::int32_t>(host.lobby().account_id());
            std::array<std::uint8_t, 0xfc> rec{};
            require(host.agent_stats(me, rec) && rec[0] == 0x0b, "AGNTINFO: the own record");
            require(!host.is_contact(me), "AGNTINFO: not a contact (no contact list)");
            std::array<std::uint8_t, 0xfc> none{};
            require(!host.agent_stats(me + 1000, none) && host.error() == 1, "AGNTINFO: an unknown account's record");
            require(!host.cell_member(), "the account begins outside a cell");
            require(host.cell_create("omega") == 1 && host.cell_member() && host.cell_leader() &&
                       host.cell_name() == "omega",
                    "CreateClan creates and refreshes the player's cell");
            require(host.cell_open() == 1 && host.cell_members().size() == 1 &&
                       host.cell_members()[0].id == me,
                    "AGENTCEL opens with the leader in its member list");
            std::array<std::uint8_t, 0xfc> cell_record{};
            require(host.agent_stats(me, cell_record), "the cell leader's updated statistics");
            std::int32_t cell_id = -1;
            std::memcpy(&cell_id, cell_record.data() + 0xe8, sizeof(cell_id));
            require(cell_id > 0, "the statistics record carries the agency-cell ID");
            require(host.cell_set_message("ready") == 1 && host.cell_message() == "ready",
                    "AGENTCEL updates the cell message");
            require(host.cell_invite(me) == 0 && host.error() == 0x1f,
                    "the leader cannot invite an existing member");
            require(host.cell_create(std::string(0x21, 'n')) == 0 && host.error() == 0x1b,
                    "CreateClan: a name over 0x20 characters (error 0x1b)");
            require(host.cell_resign() == 1 && !host.cell_member(), "the leader destroys the cell");
            require(host.agent_stats(me, cell_record), "the former leader's updated statistics");
            std::memcpy(&cell_id, cell_record.data() + 0xe8, sizeof(cell_id));
            require(cell_id == -1, "leaving the cell clears statistics membership");
            require(!host.game_cached(0) && !host.game_cached(12345) && host.game_cache_take().empty(),
                    "no game cached outside a game or CONTACTS");
            const auto cell_log = host.take_log();
            require(std::any_of(cell_log.begin(), cell_log.end(),
                               [](const std::string& l) { return l.find("agency cell 'omega' created") != std::string::npos; }),
                    "the CreateClan success is logged");
        }
        // Split the game's reporting phase from connection ownership release.
        // A native core still borrows this transport while World_Teardown runs.
        auto network = omega::lan::LanLoopbackNetwork::make(omega::lan::lan_steady_clock(), 0x34110);
        omega::lan::LanSessionConfig lc;
        lc.game_port = 0;
        lc.socket_factory = network->factory(omega::lan::lan_ipv4(10, 0, 0, 1));
        lc.discovery.socket_factory = lc.socket_factory;
        lc.discovery.send_beacons = lc.discovery.listen_for_beacons = false;
        omega::lan::LanSession lan(lc);
        host.set_lan(&lan);
        host.set_game_port(0);
        unsigned builds = 0;
        host.set_stats_builder([&](std::span<std::uint8_t, kStatsBlobSize> out) {
            ++builds;
            const auto bytes = test_record(3, 100 + builds, 40, 10, 2);
            std::copy(bytes.begin(), bytes.end(), out.begin());
        });
        for (unsigned room = 0; room < 2; ++room) {
            require(host.create(1, 2, 0) == 1, "split exit: create game");
            for (int i = 0; i < 200 && !host.in_game(); ++i) {
                host.update();
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            require(host.in_game() && lan.transport(), "split exit: game created");
            auto* transport = lan.transport();
            const auto before = builds;
            (void)host.take_log();
            host.level_exit(true);
            host.level_exit(false);
            host.level_frame();
            require(host.in_game() && lan.transport() == transport && lan.hosting() && !lan.discovery(),
                    "split exit: borrowed transport survives final reporting");
            require(builds == before + 1, "split exit: repeated exit builds final record once");
            const auto exit_log = host.take_log();
            require(std::count_if(exit_log.begin(), exit_log.end(), [](const std::string& line) {
                        return line.find("stats uploaded (game end, status 0)") != std::string::npos;
                    }) == 1, "split exit: final record uploaded once");
            require(std::none_of(exit_log.begin(), exit_log.end(), [](const std::string& line) {
                        return line.find("online: PlayerReport") == 0 || line.find("online: WorldReport") == 0;
                    }), "split exit: no periodic reports after final record");
            host.level_end(false);  // legacy composed API must not re-upload
            require(!host.in_game() && !lan.transport() && builds == before + 1,
                    "split exit: later cleanup releases transport without another upload");
        }
        host.set_lan(nullptr);
        host.leave(0);
        require(!link->active, "the leave drops the relay ticket");
        require(!host.session(), "leave ends the session");
        for (int i = 0; i < 100 && disconnected == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        require(connected == 1 && disconnected == 1, "one connection, closed by the leave");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    stop = true;
    thread.join();
    if (!failure.empty()) throw std::runtime_error(failure);
}

void test_online_settings() {
    const auto def = omega::online_server_setting(omega::parse_port_settings(""));
    require(def.host == "127.0.0.1" && def.port == 10075, "online_server default 127.0.0.1:10075");
    const auto set = omega::online_server_setting(omega::parse_port_settings("online_server=omega.example.lan:12000\n"));
    require(set.host == "omega.example.lan" && set.port == 12000, "online_server host:port");
    const auto host_only = omega::online_server_setting(omega::parse_port_settings("online_server=192.168.1.5\n"));
    require(host_only.host == "192.168.1.5" && host_only.port == 10075, "online_server host only");
    const auto rejects = [](const char* text) {
        try {
            omega::online_server_setting(omega::parse_port_settings(text));
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    require(rejects("online_server=:10075\n") && rejects("online_server=h:0\n") && rejects("online_server=h:70000\n") &&
                rejects("online_server=h:x\n"),
            "online_server rejects a bad value");
    // 132on2e: online_relay, online_game_port (default 3658, the original's DME peer port), online_upnp.
    require(omega::online_relay_setting(omega::parse_port_settings("")) == "auto" &&
                omega::online_relay_setting(omega::parse_port_settings("online_relay=force\n")) == "force" &&
                omega::online_relay_setting(omega::parse_port_settings("online_relay=off\n")) == "off",
            "online_relay auto|off|force, default auto");
    require(omega::online_game_port_setting(omega::parse_port_settings("")) == 3658 &&
                omega::online_game_port_setting(omega::parse_port_settings("online_game_port=0\n")) == 0 &&
                omega::online_game_port_setting(omega::parse_port_settings("online_game_port=40000\n")) == 40000,
            "online_game_port default 3658, 0 = system-picked");
    require(omega::online_upnp_setting(omega::parse_port_settings("")) &&
                !omega::online_upnp_setting(omega::parse_port_settings("online_upnp=0\n")),
            "online_upnp default 1");
    const auto rejects2 = [](auto fn, const char* text) {
        try {
            fn(omega::parse_port_settings(text));
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    require(rejects2(omega::online_relay_setting, "online_relay=yes\n") &&
                rejects2(omega::online_game_port_setting, "online_game_port=70000\n") &&
                rejects2(omega::online_game_port_setting, "online_game_port=x\n") &&
                rejects2(omega::online_upnp_setting, "online_upnp=maybe\n"),
            "the 132on2e settings reject a bad value");
    require(!omega::online_platform_badges_setting(omega::parse_port_settings("")) &&
                omega::online_platform_badges_setting(omega::parse_port_settings("online_platform_badges=1\n")) &&
                !omega::online_platform_badges_setting(omega::parse_port_settings("online_platform_badges=0\n")),
            "online_platform_badges default 0 since 134ui1, 1 shows");
}
#else
void test_online_lobby_host() {}
void test_online_settings() {}
#endif

// Checkpoint 132on2d (ONLINE.md §3.6): the statistics messages and the store; the finished game's result.
void test_stats_and_results() {
    const std::filesystem::path file = std::filesystem::current_path() / "online_test_stats.txt";
    std::filesystem::remove(file);
    for (int i = 1; i <= 3; ++i) std::filesystem::remove(backup_path(file, i));
    Harness h;
    h.server.stats() = StatsStore(file, 2, 5);
    std::uint32_t ids[3] = {};
    for (std::uint32_t c = 1; c <= 2; ++c) {
        h.connect(c, Platform::Pc);
        h.create(c, h.begin(c), c == 1 ? "Gabe" : "Lian", "pw");
        require(h.sign_in(c, c == 1 ? "Gabe" : "Lian", "pw", &ids[c]) == status::Success, "login");
    }
    // GetAccountStats before a record: status 0, the name, zero bytes (002cbd40 starts a new record).
    h.send(2, mid::GetAccountStats, request::get_account_stats("", static_cast<std::int32_t>(ids[1])));
    Frame f = h.take_one(2, mid::GetAccountStatsResponse);
    require(f.body.size() == msize::GetAccountStatsResponse && get_i32(f.body, kStatusOffset) == 0 &&
                get_str(f.body, 0x1c, 32) == "Gabe" && f.body[0x48] == 0,
            "GetAccountStats with no record");
    h.send(2, mid::GetAccountStats, request::get_account_stats("", 99));
    require(get_i32(h.take_one(2, mid::GetAccountStatsResponse).body, kStatusOffset) == status::AccountNotFound,
            "GetAccountStats of an unknown account");
    // AccountUpdateStats (17 -> 18) keeps a version-0xb record; others are ignored (still status 0, as Medius').
    h.send(1, mid::AccountUpdateStats, request::account_update_stats("", test_record(3, 100, 40, 10, 2)));
    f = h.take_one(1, mid::AccountUpdateStatsResponse);
    require(f.body.size() == msize::AccountUpdateStatsResponse && get_i32(f.body, kStatusOffset) == 0, "update 18");
    std::vector<std::uint8_t> bad = test_record(9, 1, 1, 1, 1);
    bad[0] = 0x0a;
    h.send(2, mid::AccountUpdateStats, request::account_update_stats("", bad));
    require(get_i32(h.take_one(2, mid::AccountUpdateStatsResponse).body, kStatusOffset) == 0 && !h.server.stats().find(ids[2]),
            "a record of another version is not kept");
    h.send(2, mid::GetAccountStats, request::get_account_stats("", static_cast<std::int32_t>(ids[1])));
    f = h.take_one(2, mid::GetAccountStatsResponse);
    const auto got = decode_stats(std::span<const std::uint8_t>(f.body).subspan(0x48, kStatsBlobSize));
    require(got.version == kStatsBlobVersion && got.rank == 3 && got.shots == 100 && got.hits == 40 && got.kills == 10 &&
                got.deaths == 2 && got.accuracy == 40,
            "GetAccountStats returns the record");
    // A game: entry records, PlayerReports (1) in the level, the host's WorldReport (0) closing it, the host leaving.
    h.send(2, mid::AccountUpdateStats, request::account_update_stats("", test_record(1, 20, 5, 1, 4)));
    h.take(2, mid::AccountUpdateStatsResponse);
    const std::uint32_t world = h.host(1, "Gabe\t4\t0\t1\t0");
    require(get_i32(h.join(2, world).body, kStatusOffset) == 0, "join");
    h.now += 90;
    h.send(2, mid::PlayerReport, request::player_report("", static_cast<std::int32_t>(world), test_record(1, 35, 11, 3, 5)));
    h.send(1, mid::PlayerReport, request::player_report("", static_cast<std::int32_t>(world), test_record(3, 130, 55, 12, 3)));
    WorldReportFields wr;
    wr.world = static_cast<std::int32_t>(world);
    wr.player_count = 2;
    wr.game_name = "Gabe\t4\t0\t1\t0";
    wr.world_status = kWorldClosed;
    h.send(2, mid::WorldReport, request::world_report("", wr));  // not the host: ignored
    require(h.server.games().at(world).world_status != kWorldClosed, "a joiner's WorldReport is ignored");
    h.send(1, mid::WorldReport, request::world_report("", wr));
    require(h.server.games().at(world).world_status == kWorldClosed, "the host's WorldReport sets the world status");
    h.connect(3, Platform::Pc);
    h.create(3, h.begin(3), "Late", "pw");
    require(h.sign_in(3, "Late", "pw") == status::Success, "late login");
    require(get_i32(h.join(3, world).body, kStatusOffset) != 0, "a world reported closed refuses joins");
    h.send(1, ext::LeaveGame, {});
    require(h.server.games().count(world) == 0, "the host's leave closes the game");
    const auto& results = h.server.stats().results();
    require(results.size() == 1 && results[0].world == world && results[0].seconds == 90 && results[0].players.size() == 2,
            "the finished game's result");
    for (const auto& p : results[0].players) {
        const auto e = decode_stats(p.entry), fin = decode_stats(p.final);
        if (p.name == "Gabe") require(e.shots == 100 && fin.shots == 130 && fin.kills == 12, "the host's entry -> final");
        else require(p.name == "Lian" && e.shots == 20 && fin.shots == 35 && fin.deaths == 5, "the joiner's entry -> final");
    }
    require(std::any_of(h.logs.begin(), h.logs.end(),
                        [](const std::string& l) { return l.find("result:   Lian: +15 shots, +6 hits, +2 kills, +1 deaths") == 0; }),
            "the result's log line");
    require(h.server.stats().find(ids[1])->games == 1 && h.server.stats().find(ids[2])->games == 1, "games counted");
    // A game nobody reported in (no PlayerReport / WorldReport): no result.
    const std::uint32_t idle = h.host(1, "Idle\t4\t0\t1\t0");
    h.send(1, ext::LeaveGame, {});
    require(h.server.games().count(idle) == 0 && h.server.stats().results().size() == 1, "an unplayed game keeps no result");
    // The admin console.
    const std::string st = h.server.admin_command("stats Gabe", "console");
    require(st.find("Gabe (id 1): rank 3, accuracy 42% (130 shots, 55 hits)") == 0 && st.find("1 finished game") != std::string::npos,
            "stats NAME: " + st);
    const std::string rs = h.server.admin_command("results 5", "console");
    require(rs.find("finished games: 1") == 0 && rs.find("Lian: +15 shots") != std::string::npos, "results: " + rs);
    // Persistence: the store is on disk (flushed at the game's end), with a backup after the next write.
    StatsStore loaded(file);
    loaded.load();
    require(loaded.records().size() == 2 && loaded.results().size() == 1 && loaded.find(ids[2])->blob[0x10] == 35 &&
                loaded.results()[0].players.size() == 2 && loaded.results()[0].game_name == h.server.stats().results()[0].game_name,
            "the statistics file round trip");
    h.server.stats().update(ids[1], test_record(4, 1, 1, 1, 1), h.now);
    h.server.stats().save();
    require(std::filesystem::exists(backup_path(file, 1)), "a backup is kept");
    std::filesystem::remove(file);
    for (int i = 1; i <= 3; ++i) std::filesystem::remove(backup_path(file, i));
    // The PlayerReport of a PS2-kind session is the original message set: kept, answered with nothing.
    h.connect_original(4);
    h.create(4, h.begin(4), "Ps2Guy", "pw");
    std::uint32_t ps2 = 0;
    require(h.sign_in(4, "Ps2Guy", "pw", &ps2) == status::Success, "ps2 login");
    h.send(4, mid::AccountUpdateStats, request::account_update_stats("", test_record(2, 8, 4, 1, 0)));
    require(get_i32(h.take_one(4, mid::AccountUpdateStatsResponse).body, kStatusOffset) == 0 && h.server.stats().find(ps2),
            "a PS2 session's record is kept");
    for (const auto& fr : h.inbox[4]) require(fr.type < 0xF000, "a PS2 session receives no extension frame");
}

// Checkpoint 132on2d (ONLINE.md §6.10): the failed-login throttle, the frame rate limit, the connections per
// address, the account creations per hour, the digest upgrade, the atomic writes with backups.
void test_operations_limits() {
    {
        ServerConfig cfg;
        cfg.login_failures = 3;
        cfg.login_window = 600;
        cfg.login_lockout = 300;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        h.create(1, h.begin(1), "Gabe", "right");
        for (int i = 0; i < 3; ++i) require(h.sign_in(1, "Gabe", "wrong") == status::InvalidPassword, "wrong password");
        require(h.sign_in(1, "Gabe", "right") == status::PlayerNotPrivileged, "locked after 3 failures");
        const auto n = h.notices(1);
        require(!n.empty() && n.back().second.find("Too many failed logins") != std::string::npos, "the lock's notice");
        h.connect(2, Platform::Pc, cap::All, 0x0a000002);
        require(h.sign_in(2, "Gabe", "right") == status::Success, "another address is not locked by the name's failures");
        h.server.on_disconnect(2);
        require(h.server.admin_command("limits", "console").find("locked: gabe@127.0.0.1") != std::string::npos, "limits lists it");
        h.now += 301;
        require(h.sign_in(1, "Gabe", "right") == status::Success, "unlocked after the lockout");
        require(h.sign_in(1, "Nobody", "x") == status::AccountNotFound, "unknown names count too");
        h.server.on_disconnect(1);
    }
    {
        ServerConfig cfg;
        cfg.registrations_per_hour = 2;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        const std::string key = h.begin(1);
        require(h.create(1, key, "A1", "pw") == status::Success && h.create(1, key, "A2", "pw") == status::Success, "two");
        require(h.create(1, key, "A3", "pw") != status::Success && !h.accounts.find("A3"), "the third in the hour is refused");
        h.now += 3601;
        require(h.create(1, key, "A3", "pw") == status::Success, "the next hour");
    }
    {
        ServerConfig cfg;
        cfg.max_conns_per_ip = 2;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        h.connect(2, Platform::Pc);
        h.connect(3, Platform::Pc);
        require(!h.closed.count(1) && !h.closed.count(2) && h.closed.count(3), "the third connection from one address closes");
        h.connect(4, Platform::Pc, cap::All, 0x0a000009);
        require(!h.closed.count(4), "another address connects");
    }
    {
        ServerConfig cfg;
        cfg.message_rate = 10;
        cfg.message_burst = 20;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        for (int i = 0; i < 18; ++i) h.send(1, mid::SessionBegin, request::session_begin("sb"));
        require(!h.closed.count(1), "within the burst");
        h.now += 1;  // ten more frames' worth
        for (int i = 0; i < 10; ++i) h.send(1, mid::SessionBegin, request::session_begin("sb"));
        require(!h.closed.count(1), "the rate refills");
        for (int i = 0; i < 5; ++i) h.send(1, mid::SessionBegin, request::session_begin("sb"));
        require(h.closed.count(1), "a flood closes the connection");
        require(std::any_of(h.logs.begin(), h.logs.end(), [](const std::string& l) { return l.find("limit: conn 1") == 0; }),
                "the limit is logged");
    }
    {
        const std::filesystem::path file = std::filesystem::current_path() / "online_test_rehash.txt";
        std::filesystem::remove(file);
        std::filesystem::remove(backup_path(file, 1));
        {
            AccountStore w(file, 1000);
            w.set_backups(2, 0);
            w.create("Old", "pw-old", 1);
            w.save();
            w.create("Second", "pw", 2);
            w.save();
        }
        require(std::filesystem::exists(backup_path(file, 1)), "the accounts' backup");
        AccountStore r(file, 2000);
        r.load();
        const std::uint32_t id = r.find("Old")->id;
        require(r.find(id)->iterations == 1000 && r.upgrade_hash(id, "pw-old") && r.find(id)->iterations == 2000 &&
                    !r.upgrade_hash(id, "pw-old") && r.check("Old", "pw-old", 0) == CheckResult::Ok,
                "an older digest is upgraded at the login");
        std::filesystem::remove(file);
        std::filesystem::remove(backup_path(file, 1));
        std::filesystem::remove(backup_path(file, 2));
    }
    {
        const std::filesystem::path file = std::filesystem::current_path() / "online_test_atomic.txt";
        for (int i = 0; i <= 3; ++i) std::filesystem::remove(i ? backup_path(file, i) : file);
        write_file_atomic(file, "one", 2, 0);
        write_file_atomic(file, "two", 2, 0);
        write_file_atomic(file, "three", 2, 0);
        write_file_atomic(file, "four", 2, 0);
        auto read = [](const std::filesystem::path& p) {
            std::ifstream in(p, std::ios::binary);
            std::stringstream s;
            s << in.rdbuf();
            return s.str();
        };
        require(read(file) == "four" && read(backup_path(file, 1)) == "three" && read(backup_path(file, 2)) == "two" &&
                    !std::filesystem::exists(backup_path(file, 3)) && !std::filesystem::exists(file.string() + ".tmp"),
                "atomic writes rotate the backups");
        write_file_atomic(file, "five", 2, 3600);  // the newest backup is younger than the interval: none made
        require(read(file) == "five" && read(backup_path(file, 1)) == "three", "one backup per interval");
        for (int i = 0; i <= 3; ++i) std::filesystem::remove(i ? backup_path(file, i) : file);
    }
}

}  // namespace

// PORT-ONLY (132on2e, online_relay.hpp): the relay wire and the ticket / peer bodies.
void test_relay_codec() {
    RelayPacket d;
    d.kind = relay::Kind::Data;
    for (std::size_t i = 0; i < d.token.size(); ++i) d.token[i] = static_cast<std::uint8_t>(i * 7 + 1);
    d.vip = 0xC6120002u;
    d.payload = bytes("in-level datagram");
    const auto enc = encode_relay(d);
    require(enc.size() == relay::kHeaderSize + 16 + 4 + d.payload.size(), "Data size");
    require(enc[0] == 'O' && enc[1] == 'R' && enc[2] == 'L' && enc[3] == '1', "the magic ORL1");
    const auto back = decode_relay(enc);
    require(back && back->kind == relay::Kind::Data && back->token == d.token && back->vip == d.vip && back->payload == d.payload,
            "Data round trip");
    for (const auto kind : {relay::Kind::Register, relay::Kind::Registered, relay::Kind::DataFrom, relay::Kind::Refused}) {
        RelayPacket p;
        p.kind = kind;
        p.token = d.token;
        p.vip = 0xC6120005u;
        if (kind == relay::Kind::DataFrom) p.payload = bytes("x");
        if (kind == relay::Kind::Refused) p.code = relay::UnknownToken;
        const auto q = decode_relay(encode_relay(p));
        require(q && q->kind == kind, "round trip of kind " + std::to_string(static_cast<int>(kind)));
        if (kind == relay::Kind::Register) require(q->token == p.token, "Register token");
        if (kind == relay::Kind::Registered || kind == relay::Kind::DataFrom) require(q->vip == p.vip, "vip");
        if (kind == relay::Kind::Refused) require(q->code == relay::UnknownToken, "Refused code");
    }
    auto bad = enc;
    bad[0] ^= 1;
    require(!decode_relay(bad), "wrong magic refused");
    require(!decode_relay(std::span<const std::uint8_t>(enc.data(), 10)), "short refused");
    RelayPacket big = d;
    big.payload.assign(relay::kMaxPayload + 1, 0);
    require(!decode_relay(encode_relay(big)), "a payload above kMaxPayload refused");
    require(!decode_relay(bytes("not a relay datagram at all, just in-level bytes")), "foreign bytes are not relay");

    RelayTicket t{10076, 0xC6120001u, d.token};
    const auto tb = decode_relay_ticket(encode_relay_ticket(t));
    require(tb && tb->port == 10076 && tb->vip == t.vip && tb->token == t.token, "ticket round trip");
    require(!decode_relay_ticket(encode_relay_ticket(RelayTicket{10076, 0x0A000001u, d.token})), "a ticket's vip is virtual");
    const auto pb = decode_relay_peer(encode_relay_peer(RelayPeer{9, 0xC6120003u, relay::kVirtualPort}));
    require(pb && pb->world == 9 && pb->vip == 0xC6120003u && pb->port == relay::kVirtualPort, "peer round trip");
    require(!decode_relay_peer(encode_relay_peer(RelayPeer{0, 0xC6120003u, 1})), "a peer needs a world");
    require(is_relay_virtual_ip(0xC6120001u) && is_relay_virtual_ip(0xC613FFFEu) && !is_relay_virtual_ip(0xC6140001u) &&
                !is_relay_virtual_ip(0x7f000001u),
            "the virtual range 198.18.0.0/15");
    require(relay_vip_text(0xC6120001u) == "198.18.0.1", "vip text");
}

// PORT-ONLY (132on2e): RelayCore's forwarding (same world only, registered, not idle), its limits and refusals.
void test_relay_core() {
    struct Sent {
        std::uint32_t ip;
        std::uint16_t port;
        RelayPacket p;
    };
    std::vector<Sent> sent;
    std::map<std::uint32_t, std::uint32_t> worlds = {{1, 7}, {2, 7}, {3, 9}};
    std::uint8_t next = 1;
    RelayLimits limits;
    limits.packet_rate = 5;
    limits.byte_rate = 100000;
    limits.idle_ms = 10000;
    limits.max_endpoints = 3;
    RelayCore core(
        limits,
        [&](std::uint32_t ip, std::uint16_t port, std::vector<std::uint8_t> b) {
            const auto p = decode_relay(b);
            require(p.has_value(), "the relay sends relay datagrams");
            sent.push_back({ip, port, *p});
        },
        [&](std::uint32_t c) { return worlds.count(c) ? worlds[c] : 0u; },
        [&] {
            RelayToken t{};
            t.fill(next++);
            return t;
        });
    const auto ta = core.open(1, 10076, "A");
    const auto tb = core.open(2, 10076, "B");
    const auto tc = core.open(3, 10076, "C");
    require(ta && tb && tc && ta->vip != tb->vip && ta->port == 10076, "three endpoints, distinct addresses");
    require(!core.open(4, 10076, "D"), "relay_max_endpoints refuses a fourth");
    auto reg = [&](const RelayTicket& t, std::uint32_t ip, std::uint16_t port, std::uint64_t now) {
        RelayPacket p;
        p.kind = relay::Kind::Register;
        p.token = t.token;
        core.on_datagram(ip, port, encode_relay(p), now);
    };
    auto data = [&](const RelayToken& tok, std::uint32_t ip, std::uint16_t port, std::uint32_t to, std::string text,
                    std::uint64_t now) {
        RelayPacket p;
        p.kind = relay::Kind::Data;
        p.token = tok;
        p.vip = to;
        p.payload = bytes(text);
        core.on_datagram(ip, port, encode_relay(p), now);
    };
    reg(*ta, 0x0A000001u, 5001, 1000);
    reg(*tb, 0x0A000002u, 5002, 1000);
    reg(*tc, 0x0A000003u, 5003, 1000);
    require(sent.size() == 3 && sent[0].p.kind == relay::Kind::Registered && sent[0].p.vip == ta->vip &&
                sent[0].ip == 0x0A000001u && sent[0].port == 5001,
            "Register answers Registered to the observed address");
    sent.clear();
    data(ta->token, 0x0A000001u, 5001, tb->vip, "hello B", 1100);
    require(sent.size() == 1 && sent[0].p.kind == relay::Kind::DataFrom && sent[0].p.vip == ta->vip &&
                sent[0].ip == 0x0A000002u && sent[0].port == 5002 && sent[0].p.payload == bytes("hello B"),
            "A -> B forwarded as DataFrom A to B's address");
    data(ta->token, 0x0A000001u, 5001, tc->vip, "to another world", 1100);
    data(ta->token, 0x0A000001u, 5001, ta->vip, "to itself", 1100);
    require(sent.size() == 1 && core.stats().dropped_world == 2, "another world (or itself) is never reached");
    RelayToken forged{};
    forged.fill(0xEE);
    data(forged, 0x0A000009u, 6000, tb->vip, "forged", 1100);
    require(sent.size() == 1 && core.stats().dropped_token == 1, "an unknown token's Data is dropped silently");
    RelayTicket fake{10076, 0xC6120050u, forged};
    reg(fake, 0x0A000009u, 6000, 1100);
    require(sent.size() == 2 && sent[1].p.kind == relay::Kind::Refused && sent[1].p.code == relay::UnknownToken &&
                sent[1].ip == 0x0A000009u,
            "an unknown token's Register is Refused");
    sent.clear();
    // The rate: 5 datagrams per second with a one-second burst (three already spent above: the sender pays for its
    // refused datagrams too).
    for (int i = 0; i < 10; ++i) data(ta->token, 0x0A000001u, 5001, tb->vip, "burst", 1100);
    require(sent.size() == 2 && core.stats().dropped_rate == 8, "relay_packet_rate limits the burst");
    sent.clear();
    data(ta->token, 0x0A000001u, 5001, tb->vip, "later", 2200);
    require(sent.size() == 1, "the bucket refills");
    // A moved endpoint (its router changed the mapping) is followed.
    data(ta->token, 0x0A000001u, 5999, tb->vip, "moved", 2300);
    data(tb->token, 0x0A000002u, 5002, ta->vip, "reply", 2300);
    require(sent.back().port == 5999 && sent.back().p.vip == tb->vip, "the reply goes to A's new port");
    // Idle: B silent past relay_idle no longer receives until it registers again.
    sent.clear();
    data(ta->token, 0x0A000001u, 5999, tb->vip, "after idle", 2300 + 10001);
    require(sent.empty() && core.stats().dropped_unregistered == 1, "an idle destination receives nothing");
    reg(*tb, 0x0A000002u, 5002, 12400);
    sent.clear();
    data(ta->token, 0x0A000001u, 5999, tb->vip, "back", 12400);
    require(sent.size() == 1, "registered again");
    // A closed endpoint (logout) is unreachable and its token dead.
    core.close(2);
    sent.clear();
    data(ta->token, 0x0A000001u, 5999, tb->vip, "after close", 12500);
    data(tb->token, 0x0A000002u, 5002, ta->vip, "dead token", 12500);
    require(sent.empty() && !core.virtual_ip(2), "after close nothing is forwarded");
    const std::string st = core.status(12500);
    require(st.find("2 endpoint(s)") != std::string::npos && st.find("relay_packet_rate=5") != std::string::npos &&
                st.find(relay_vip_text(ta->vip)) != std::string::npos,
            "the console status: " + st);
}

// PORT-ONLY (132on2e): omega_server hands out relay tickets and peers only to port sessions with cap::Relay; a PS2
// session never gets any; the endpoint closes with the login. And the HostEndpoint's UPnP external port.
void test_relay_server() {
    Harness h;
    std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> udp;
    RelayCore core(
        h.server.relay_limits(), [&](std::uint32_t ip, std::uint16_t, std::vector<std::uint8_t> b) { udp.emplace_back(ip, b); },
        [&](std::uint32_t c) { return h.server.world_of(c); });
    h.server.set_relay(&core, 10076);
    h.connect(1, Platform::Pc);
    h.create(1, h.begin(1), "RelayHost", "pw");
    require(h.sign_in(1, "RelayHost", "pw") == status::Success, "host login");
    h.connect_original(2);
    h.create(2, h.begin(2), "Ps2Guy", "pw");
    require(h.sign_in(2, "Ps2Guy", "pw") == status::Success, "ps2 login");
    h.connect(3, Platform::Pc, cap::All & ~cap::Relay);
    h.create(3, h.begin(3), "NoRelay", "pw");
    require(h.sign_in(3, "NoRelay", "pw") == status::Success, "no-relay login");
    h.connect(4, Platform::Vita);
    h.create(4, h.begin(4), "RelayJoin", "pw");
    require(h.sign_in(4, "RelayJoin", "pw") == status::Success, "joiner login");
    const auto t1 = decode_relay_ticket(h.take_one(1, ext::RelayTicket).body);
    const auto t4 = decode_relay_ticket(h.take_one(4, ext::RelayTicket).body);
    require(t1 && t4 && t1->port == 10076 && t1->vip != t4->vip, "the relay-capable port sessions get tickets");
    require(h.take(3, ext::RelayTicket).empty(), "no ticket without cap::Relay");
    require(core.endpoint_count() == 2 && !core.virtual_ip(2) && !core.virtual_ip(3), "endpoints only for 1 and 4");
    const std::uint32_t world = h.host(1);
    h.inbox[4].clear();
    h.send(4, mid::JoinGame, request::join_game("", world));
    std::size_t peer_at = 99, resp_at = 99;
    for (std::size_t i = 0; i < h.inbox[4].size(); ++i) {
        if (h.inbox[4][i].type == ext::RelayPeer && peer_at == 99) peer_at = i;
        if (h.inbox[4][i].type == mid::JoinGameResponse && resp_at == 99) resp_at = i;
    }
    require(peer_at < resp_at && resp_at != 99, "the RelayPeer comes before the JoinGameResponse");
    const auto peer = decode_relay_peer(h.inbox[4][peer_at].body);
    require(peer && peer->world == world && peer->vip == t1->vip && peer->port == relay::kVirtualPort, "the host's virtual address");
    require(h.server.world_of(4) == world && h.server.world_of(1) == world, "world_of");
    require(get_i32(h.join(2, world).body, kStatusOffset) == 0 && get_i32(h.join(3, world).body, kStatusOffset) == 0,
            "the others join directly");
    require(h.take(3, ext::RelayPeer).empty(), "no peer without cap::Relay");
    h.server.admin_command("broadcast hi", "console");
    for (const Frame& f : h.inbox[2]) require(f.type < 0xF000, "a PS2 session got extension " + std::to_string(f.type));
    const std::string status_text = h.server.admin_command("relay", "console");
    require(status_text.find("2 endpoint(s)") != std::string::npos && status_text.find("UDP port 10076") != std::string::npos,
            "the console's relay command: " + status_text);
    h.server.on_disconnect(4);
    require(!core.virtual_ip(4) && core.endpoint_count() == 1, "the endpoint closes with the login");

    // HostEndpoint: the UPnP external port reaches joiners when the server sees the host at a public address.
    Harness p;
    p.server.on_connect(1, 0xCB007105u, ClientKind::Port);  // 203.0.113.5
    {
        HelloInfo hi;
        hi.platform = Platform::Pc;
        hi.build = 1;
        hi.caps = cap::All;
        p.server.on_frame(1, Frame{ext::Hello, encode_hello(hi)});
    }
    p.create(1, p.begin(1), "PubHost", "pw");
    p.sign_in(1, "PubHost", "pw");
    p.connect(2, Platform::Pc, cap::All, 0xC6336402u);  // 198.51.100.2
    p.create(2, p.begin(2), "Joiner", "pw");
    p.sign_in(2, "Joiner", "pw");
    const std::uint32_t pw = p.host(1);
    p.send(1, ext::HostEndpoint, ExtWriter().u32(pw).u16(3658).u16(3660).str("203.0.113.5").bytes());
    require(read_connect_info(p.join(2, pw).body, 0x20).port == 3660, "a public host's joiners get the UPnP external port");
    p.send(1, ext::HostEndpoint, ExtWriter().u32(pw).u16(3658).bytes());
    require(p.server.games().at(pw).host_port == 3658, "the short HostEndpoint (no UPnP) is still accepted");
    p.send(1, ext::HostEndpoint, ExtWriter().u32(pw).u16(3658).u16(3660).str("100.64.0.9").bytes());
    require(std::any_of(p.logs.begin(), p.logs.end(),
                        [](const std::string& l) { return l.find("a second NAT") != std::string::npos; }),
            "a router address unlike the one the server sees is warned about");
    Harness q;
    q.connect(1, Platform::Pc, cap::All, 0xC0A80102u);  // 192.168.1.2: the server's own network
    q.create(1, q.begin(1), "LanHost", "pw");
    q.sign_in(1, "LanHost", "pw");
    q.connect(2, Platform::Pc, cap::All, 0xC0A80103u);
    q.create(2, q.begin(2), "LanJoin", "pw");
    q.sign_in(2, "LanJoin", "pw");
    const std::uint32_t qw = q.host(1);
    q.send(1, ext::HostEndpoint, ExtWriter().u32(qw).u16(3658).u16(3660).str("203.0.113.5").bytes());
    require(read_connect_info(q.join(2, qw).body, 0x20).port == 3658, "a private host's joiners get its local port");
    require(is_private_ipv4(0x0A000001u) && is_private_ipv4(0xAC100001u) && is_private_ipv4(0xC0A80001u) &&
                is_private_ipv4(0x7F000001u) && is_private_ipv4(0x64400001u) && is_private_ipv4(0xA9FE0001u) &&
                !is_private_ipv4(0xCB007105u) && !is_private_ipv4(0x08080808u),
            "is_private_ipv4");
}

#ifndef OMEGA_SERVER_STANDALONE
// PORT-ONLY (132on2e, online_relay_socket.hpp): two game sockets talk through RelayCore over the loopback network: a
// virtual address goes through the relay and comes back from the sender's virtual address; a real one goes direct.
void test_relay_socket() {
    std::uint64_t now = 1000;
    const omega::lan::LanClock clock = [&] { return now; };
    auto net = omega::lan::LanLoopbackNetwork::make(clock, 7);
    const std::uint32_t server_ip = omega::lan::lan_ipv4(10, 0, 0, 100), ip_a = omega::lan::lan_ipv4(10, 0, 0, 1),
                        ip_b = omega::lan::lan_ipv4(10, 0, 0, 2);
    auto server_sock = net->socket(server_ip);
    require(server_sock->open(10076, {}), "relay socket open");
    std::map<std::uint32_t, std::uint32_t> worlds = {{1, 5}, {2, 5}};
    RelayCore core(
        RelayLimits{},
        [&](std::uint32_t ip, std::uint16_t port, std::vector<std::uint8_t> b) { server_sock->send_to({ip, port}, b); },
        [&](std::uint32_t c) { return worlds.count(c) ? worlds[c] : 0u; });
    auto link_a = std::make_shared<omega::RelayLink>();
    auto link_b = std::make_shared<omega::RelayLink>();
    link_a->clock = clock;
    link_b->clock = clock;
    std::vector<std::string> log_a;
    link_a->log = [&](const std::string& l) { log_a.push_back(l); };
    link_a->set_ticket(server_ip, *core.open(1, 10076, "A"));
    link_b->set_ticket(server_ip, *core.open(2, 10076, "B"));
    auto a = omega::relay_socket_factory(net->factory(ip_a), link_a)();
    auto b = omega::relay_socket_factory(net->factory(ip_b), link_b)();
    require(a->open(0, {}) && b->open(47525, {}), "game sockets open");
    std::array<std::uint8_t, 2048> buf{};
    auto pump = [&] {
        for (int round = 0; round < 3; ++round) {
            now += 5;
            omega::lan::LanAddress from;
            while (auto n = server_sock->receive_from(from, buf))
                core.on_datagram(from.ip, from.port, std::span<const std::uint8_t>(buf.data(), *n), now);
        }
        now += 5;
    };
    pump();
    omega::lan::LanAddress from;
    require(!a->receive_from(from, buf) && !b->receive_from(from, buf), "Registered is consumed");
    require(link_a->registered && link_b->registered && core.stats().registers == 2, "both registered at open");
    require(std::any_of(log_a.begin(), log_a.end(), [](const std::string& l) { return l.find("relay: registered as") != std::string::npos; }),
            "the registration is logged");
    const std::vector<std::uint8_t> hello = bytes("JOIN_REQ through the relay");
    require(a->send_to({link_b->vip, relay::kVirtualPort}, hello), "send to a virtual address");
    pump();
    auto n = b->receive_from(from, buf);
    require(n && std::vector<std::uint8_t>(buf.begin(), buf.begin() + *n) == hello && from.ip == link_a->vip &&
                from.port == relay::kVirtualPort,
            "B gets it from A's virtual address");
    require(b->send_to(from, bytes("JOIN_ACK")), "reply to the virtual address");
    pump();
    n = a->receive_from(from, buf);
    require(n && std::string(buf.begin(), buf.begin() + *n) == "JOIN_ACK" && from.ip == link_b->vip, "A gets the reply");
    require(link_a->sent == 1 && link_a->received == 1 && core.stats().forwarded == 2, "the counters");
    // A real address is not touched.
    require(a->send_to({ip_b, 47525}, bytes("direct")), "direct send");
    pump();
    n = b->receive_from(from, buf);
    require(n && std::string(buf.begin(), buf.begin() + *n) == "direct" && from.ip == ip_a, "direct datagrams pass through");
    // The registration is kept alive and re-sent for a new ticket; a dead ticket is Refused.
    const auto regs = core.stats().registers;
    now += omega::RelayLink::kRegisterMs + 1;
    a->receive_from(from, buf);
    pump();
    require(core.stats().registers == regs + 1, "Register every kRegisterMs");
    core.close(1);
    link_a->set_ticket(server_ip, RelayTicket{10076, link_a->vip, link_a->token});
    a->receive_from(from, buf);
    pump();
    a->receive_from(from, buf);
    require(link_a->refused == 1 && !link_a->registered, "a closed endpoint's Register is Refused");
    link_b->clear();
    require(!b->send_to({link_a->vip, relay::kVirtualPort}, hello), "without a ticket a virtual address is unreachable");
}
#else
void test_relay_socket() {}
#endif

// PORT-ONLY (132on2e, online_upnp.hpp): the UPnP IGD client against a fake router (SSDP on 127.0.0.1, HTTP injected).
void test_upnp() {
    // The parsers.
    const std::string ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nst: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                             "Location: http://127.0.0.1:5000/rootDesc.xml\r\n\r\n";
    require(upnp_header(ssdp, "LOCATION") == std::optional<std::string>("http://127.0.0.1:5000/rootDesc.xml") &&
                upnp_header(ssdp, "ST").value_or("").find("InternetGatewayDevice") != std::string::npos &&
                !upnp_header(ssdp, "SERVER"),
            "upnp_header is case-insensitive");
    const auto u = upnp_parse_url("http://192.168.1.1:49152/ctl/IPConn");
    require(u && u->ip == 0xC0A80101u && u->port == 49152 && u->path == "/ctl/IPConn", "upnp_parse_url");
    const auto u2 = upnp_parse_url("http://10.0.0.1");
    require(u2 && u2->port == 80 && u2->path == "/", "upnp_parse_url defaults");
    require(!upnp_parse_url("https://10.0.0.1/") && !upnp_parse_url("ftp://x"), "upnp_parse_url: http only");
    const std::string desc =
        "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><serviceList>"
        "<service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service>"
        "</serviceList><deviceList><device><deviceList><device><serviceList>"
        "<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>"
        "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>/ctl/IPConn</controlURL></service>"
        "</serviceList></device></deviceList></device></deviceList></device></root>";
    const auto wan = upnp_find_wan_service(desc);
    require(wan && wan->first == "urn:schemas-upnp-org:service:WANIPConnection:1" && wan->second == "/ctl/IPConn",
            "WANIPConnection preferred over WANPPPConnection");
    require(!upnp_find_wan_service("<root><serviceType>urn:x:service:Other:1</serviceType></root>"), "no WAN service");
    require(upnp_http_body("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n") ==
                "hello world",
            "chunked body");
    require(upnp_http_body("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") == "ok", "plain body");

    // A fake router: SSDP answered on 127.0.0.1, the HTTP exchanges answered by the injected function.
    UdpSocket router;
    std::string error;
    if (!router.open(0x7f000001u, 0, &error)) {
        std::cout << "  (UPnP fake router skipped: " << error << ")\n";
        return;
    }
    std::atomic<bool> stop{false};
    std::atomic<int> searches{0};
    std::thread responder([&] {
        while (!stop) {
            if (auto d = router.receive()) {
                const std::string text(d->bytes.begin(), d->bytes.end());
                if (text.rfind("M-SEARCH", 0) != 0) continue;
                ++searches;
                const std::string reply = "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                                          "LOCATION: http://127.0.0.1:5000/rootDesc.xml\r\n\r\n";
                router.send_to(d->ip, d->port, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(reply.data()), reply.size()));
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    });
    std::vector<std::string> requests;
    int conflicts = 1;
    UpnpOptions o;
    o.ssdp_ip = 0x7f000001u;
    o.ssdp_port = router.port();
    o.discover_ms = 1500;
    o.http = [&](std::uint32_t ip, std::uint16_t port, const std::string& req, int) -> std::optional<std::string> {
        requests.push_back(req);
        if (ip != 0x7f000001u || port != 5000) return std::nullopt;
        auto ok = [](const std::string& body) {
            return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
        };
        if (req.rfind("GET /rootDesc.xml", 0) == 0) return ok(desc);
        if (req.rfind("POST /ctl/IPConn", 0) != 0) return "HTTP/1.1 404 Not Found\r\n\r\n";
        if (req.find("#AddPortMapping\"") != std::string::npos) {
            if (conflicts-- > 0)
                return std::string("HTTP/1.1 500 Internal Server Error\r\n\r\n<s:Envelope><s:Body><s:Fault><detail><UPnPError>"
                                   "<errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription>"
                                   "</UPnPError></detail></s:Fault></s:Body></s:Envelope>");
            return ok("<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>");
        }
        if (req.find("#GetExternalIPAddress\"") != std::string::npos)
            return ok("<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.7"
                      "</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>");
        if (req.find("#DeletePortMapping\"") != std::string::npos) return ok("<ok/>");
        return "HTTP/1.1 500 Internal Server Error\r\n\r\n";
    };
    std::vector<std::string> log;
    std::string failure;
    try {
        const UpnpMapping m = upnp_map_udp(3658, o, [&](const std::string& l) { log.push_back(l); });
        require(m.mapped, "mapped: " + m.error);
        require(searches >= 1 && m.gateway == "http://127.0.0.1:5000/rootDesc.xml", "SSDP found the router");
        require(m.control_path == "/ctl/IPConn" && m.service_type.find("WANIPConnection") != std::string::npos,
                "the control URL (relative, on the description's host)");
        require(m.external_port == 3659 && m.internal_port == 3658, "718 ConflictInMappingEntry: the next port");
        require(m.external_ip == "203.0.113.7", "GetExternalIPAddress");
        require(m.internal_ip == 0x7f000001u, "the local address toward the router");
        const auto add = std::find_if(requests.begin(), requests.end(),
                                      [](const std::string& r) { return r.find("<NewExternalPort>3659<") != std::string::npos; });
        require(add != requests.end() && add->find("<NewProtocol>UDP</NewProtocol>") != std::string::npos &&
                    add->find("<NewInternalPort>3658<") != std::string::npos &&
                    add->find("<NewInternalClient>127.0.0.1<") != std::string::npos &&
                    add->find("SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"") != std::string::npos,
                "the AddPortMapping request");
        require(upnp_unmap(m, o, &error), "unmap: " + error);
        require(requests.back().find("#DeletePortMapping\"") != std::string::npos &&
                    requests.back().find("<NewExternalPort>3659<") != std::string::npos,
                "DeletePortMapping of the external port");
        conflicts = 100;
        const UpnpMapping refused = upnp_map_udp(3658, o);
        require(!refused.mapped && refused.error.find("718") != std::string::npos, "every port taken: refused with the reason");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    stop = true;
    responder.join();
    router.close();
    if (!failure.empty()) throw std::runtime_error(failure);
    // No router at all: a clear error after discover_ms.
    UdpSocket silent;
    if (silent.open(0x7f000001u, 0, &error)) {
        UpnpOptions q;
        q.ssdp_ip = 0x7f000001u;
        q.ssdp_port = silent.port();
        q.discover_ms = 150;
        const UpnpMapping none = upnp_map_udp(3658, q);
        require(!none.mapped && none.error.find("no UPnP router answered") != std::string::npos, "no router: " + none.error);
    }
}

// PORT-ONLY (132on2f, online_portmap.hpp): the PCP / NAT-PMP codecs and the chain against FakePortMapGateway.
void test_portmap() {
    const auto nm = natpmp::map_request(3658, 3659, 7200);
    require(nm == std::vector<std::uint8_t>{0, 1, 0, 0, 0x0e, 0x4a, 0x0e, 0x4b, 0, 0, 0x1c, 0x20}, "NAT-PMP map request");
    require(natpmp::external_address_request() == std::vector<std::uint8_t>{0, 0}, "NAT-PMP external address request");
    const std::vector<std::uint8_t> nr{0, 129, 0, 0, 0, 0, 0, 9, 0x0e, 0x4a, 0x0e, 0x4b, 0, 0, 0x0e, 0x10};
    const auto np = natpmp::parse(nr);
    require(np && np->opcode == 129 && np->result == 0 && np->epoch == 9 && np->internal_port == 3658 &&
                np->external_port == 3659 && np->lifetime == 3600,
            "NAT-PMP map response");
    const auto na = natpmp::parse(std::vector<std::uint8_t>{0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 7});
    require(na && na->opcode == 128 && na->external_ip == 0xCB007107u, "NAT-PMP external address response");
    require(!natpmp::parse(std::vector<std::uint8_t>{2, 129, 0, 0, 0, 0, 0, 0}) && !natpmp::parse(std::vector<std::uint8_t>{0, 129}),
            "NAT-PMP: version 0 and 8 bytes at least");
    require(natpmp::result_text(2) == "2 not authorized / refused", "NAT-PMP result text");
    PcpNonce nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) nonce[i] = static_cast<std::uint8_t>(0xa0 + i);
    const auto pm = pcp::map_request(0xC0A8010Au, nonce, 3658, 3658, 0, 7200);
    require(pm.size() == 60 && pm[0] == 2 && pm[1] == 1 && pm[4] == 0 && pm[6] == 0x1c && pm[7] == 0x20 && pm[18] == 0xff &&
                pm[19] == 0xff && pm[20] == 192 && pm[23] == 10 && pm[24] == 0xa0 && pm[35] == 0xab && pm[36] == 17 &&
                pm[40] == 0x0e && pm[41] == 0x4a && pm[42] == 0x0e && pm[43] == 0x4a && pm[54] == 0xff && pm[56] == 0 && pm[59] == 0,
            "PCP MAP request (RFC 6887 §7.1 / §11.1)");
    std::vector<std::uint8_t> pr = pm;
    pr[1] = 0x81;
    pr[3] = 0;
    pr[11] = 5;  // the epoch
    pr[42] = 0x0e;
    pr[43] = 0x4c;
    pr[56] = 203;
    pr[57] = 0;
    pr[58] = 113;
    pr[59] = 7;
    const auto pp = pcp::parse(pr);
    require(pp && pp->version == 2 && pp->opcode == 0x81 && pp->result == 0 && pp->lifetime == 7200 && pp->epoch == 5 &&
                pp->nonce == nonce && pp->protocol == 17 && pp->internal_port == 3658 && pp->external_port == 3660 &&
                pp->external_ip == 0xCB007107u,
            "PCP MAP response");
    const auto pv0 = pcp::parse(std::vector<std::uint8_t>{0, 129, 0, 1, 0, 0, 0, 0});
    require(pv0 && pv0->version == 0 && pv0->result == 1, "PCP: a NAT-PMP gateway's version-0 reply");
    require(!pcp::parse(pm), "PCP: a request is not a response");
    require(pcp::result_text(2) == "2 NOT_AUTHORIZED" && pcp::result_text(99) == "99 unknown", "PCP result text");
    require(std::string(portmap_method_name(PortMapMethod::NatPmp)) == "NAT-PMP" &&
                FakePortMapGateway::parse_mode("natpmp") == FakePortMapGateway::Mode::NatPmp && !FakePortMapGateway::parse_mode("x"),
            "names");

    auto options = [](const FakePortMapGateway& g) {
        PortMapOptions o;
        o.upnp = false;
        o.gateway_ip = 0x7f000001u;
        o.gateway_port = g.port();
        o.tries = 2;
        o.first_wait_ms = 100;
        o.nonce = [] {
            PcpNonce n{};
            n.fill(0x5a);
            return n;
        };
        return o;
    };
    auto count = [](const std::vector<std::string>& v, const std::string& s) {
        return std::count(v.begin(), v.end(), s);
    };
    {  // PCP: mapped (a taken port: the next), renewed, deleted.
        FakePortMapGateway g(FakePortMapGateway::Mode::Pcp);
        if (!g.ok()) {
            std::cout << "  (port mapping fake gateway skipped: " << g.error() << ")\n";
            return;
        }
        g.set_taken({3658});
        std::vector<std::string> log;
        const auto o = options(g);
        const PortMapping m = portmap_udp(3658, o, [&](const std::string& l) { log.push_back(l); });
        require(m.mapped && m.method == PortMapMethod::Pcp, "PCP mapped: " + m.error);
        require(m.external_port == 3659 && m.internal_port == 3658 && m.external_ip == "203.0.113.7" && m.lifetime == 7200 &&
                    m.internal_ip == 0x7f000001u && m.gateway == "127.0.0.1:" + std::to_string(g.port()),
                "PCP: the next free port, the external address, the lifetime");
        require(m.nonce[0] == 0x5a && !log.empty() && log[0].find("PCP: asking the gateway 127.0.0.1:") == 0, "PCP: logged");
        const PortMapping r = portmap_renew(m, o);
        require(r.mapped && r.external_port == 3659 && r.lifetime == 7200, "PCP renewal: " + r.error);
        std::string error;
        require(portmap_unmap(r, o, &error), "PCP delete: " + error);
        const auto req = g.requests();
        require(count(req, "pcp map 3658 lifetime 7200") >= 2 && count(req, "pcp map 3658 lifetime 0") >= 1 &&
                    count(req, "natpmp map 3658 lifetime 7200") == 0,
                "PCP: map, renew, delete; no NAT-PMP");
    }
    {  // NAT-PMP only: PCP's version-0 reply, then NAT-PMP and its external address.
        FakePortMapGateway g(FakePortMapGateway::Mode::NatPmp, 0xC6336409u);
        std::vector<std::string> log;
        const auto o = options(g);
        const PortMapping m = portmap_udp(3658, o, [&](const std::string& l) { log.push_back(l); });
        require(m.mapped && m.method == PortMapMethod::NatPmp && m.external_port == 3658 && m.external_ip == "198.51.100.9" &&
                    m.lifetime == 7200,
                "NAT-PMP fallback: " + m.error);
        require(std::any_of(log.begin(), log.end(),
                            [](const std::string& l) { return l.find("PCP: the gateway speaks only NAT-PMP") == 0; }),
                "the PCP step's reason is logged");
        const PortMapping r = portmap_renew(m, o);
        require(r.mapped && r.external_port == 3658, "NAT-PMP renewal: " + r.error);
        std::string error;
        require(portmap_unmap(r, o, &error), "NAT-PMP delete: " + error);
        const auto req = g.requests();
        require(count(req, "pcp map 3658 lifetime 7200") >= 1 && count(req, "natpmp map 3658 lifetime 7200") >= 2 &&
                    count(req, "natpmp external address") >= 1 && count(req, "natpmp map 3658 lifetime 0") >= 1,
                "NAT-PMP: PCP once, map, external address, renew, delete");
    }
    {  // Refused: both methods' reasons.
        FakePortMapGateway g(FakePortMapGateway::Mode::Refuse);
        const PortMapping m = portmap_udp(3658, options(g));
        require(!m.mapped && m.error == "PCP: refused (2 NOT_AUTHORIZED); NAT-PMP: refused (2 not authorized / refused)",
                "refused: " + m.error);
    }
    {  // Silent: no answer, `tries` sends each.
        FakePortMapGateway g(FakePortMapGateway::Mode::Silent);
        auto o = options(g);
        o.tries = 1;
        o.first_wait_ms = 50;
        const PortMapping m = portmap_udp(3658, o);
        require(!m.mapped && m.error.find("PCP: no answer from 127.0.0.1:") == 0 && m.error.find("; NAT-PMP: no answer") != std::string::npos,
                "silent: " + m.error);
        const auto req = g.requests();
        require(count(req, "pcp map 3658 lifetime 7200") == 1 && count(req, "natpmp map 3658 lifetime 7200") == 1, "one send each");
        PortMapping stale;
        stale.mapped = true;
        stale.method = PortMapMethod::NatPmp;
        stale.gateway_ip = 0x7f000001u;
        stale.internal_port = 3658;
        stale.external_port = 3658;
        const PortMapping r = portmap_renew(stale, o);
        require(!r.mapped && r.error.find("NAT-PMP renewal: no answer") == 0, "a renewal with no answer: " + r.error);
    }
    PortMapOptions off;
    off.upnp = off.pcp = off.natpmp = false;
    const PortMapping none = portmap_udp(3658, off);
    require(!none.mapped && none.error == "every method is off", "every method off");
    require(portmap_unmap(none, off), "an unmapped mapping needs no delete");
}

#ifndef OMEGA_SERVER_STANDALONE
// PORT-ONLY (132on2f): the host's connection-path notice (PCP through the fake gateway) reaches a port client's
// screen; an original-kind session (no hello: what the PS2 sends) maps the port the same but gets no notice.
void test_portmap_notices() {
    AccountStore accounts({}, 1000);
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (port mapping notices skipped: " << error << ")\n";
        return;
    }
    FakePortMapGateway gateway(FakePortMapGateway::Mode::Pcp);
    if (!gateway.ok()) {
        std::cout << "  (port mapping notices skipped: " << gateway.error() << ")\n";
        return;
    }
    OmegaServer server(
        accounts, ServerConfig{}, [&](std::uint32_t c, std::vector<std::uint8_t> f) { tcp.send(c, std::move(f)); },
        [&](std::uint32_t c) { tcp.close(c); }, nullptr, [] { return std::uint64_t{0}; });
    std::atomic<bool> stop{false};
    std::thread thread([&] {
        TcpServer::Events ev;
        ev.connected = [&](std::uint32_t c, std::uint32_t ip) { server.on_connect(c, ip); };
        ev.frame = [&](std::uint32_t c, const Frame& f) { server.on_frame(c, f); };
        ev.disconnected = [&](std::uint32_t c) { server.on_disconnect(c); };
        while (!stop) {
            tcp.poll(10, ev);
            server.tick();
        }
    });
    auto network = omega::lan::LanLoopbackNetwork::make(omega::lan::lan_steady_clock(), 0x132F);
    auto lan_config = [&](std::uint32_t ip) {
        omega::lan::LanSessionConfig c;
        c.game_port = 0;
        c.socket_factory = network->factory(ip);
        c.discovery.socket_factory = network->factory(ip);
        c.discovery.send_beacons = false;
        c.discovery.listen_for_beacons = false;
        return c;
    };
    std::string failure;
    try {
        auto run = [&](bool hello, const std::string& name, std::uint32_t ip) {
            omega::lan::LanSession lan(lan_config(ip));
            OnlineLobby::Options o;
            o.server = "127.0.0.1:" + std::to_string(tcp.port());
            o.hello = hello;
            omega::OnlineLobbyHost host(o);
            host.set_lan(&lan);
            PortMapOptions pm;
            pm.upnp = false;
            pm.gateway_ip = 0x7f000001u;
            pm.gateway_port = gateway.port();
            pm.tries = 2;
            pm.first_wait_ms = 100;
            host.set_portmap(true, false, pm);
            require(host.start() == 1, name + ": start: " + host.lobby().last_error());
            auto joined = [&] {
                std::string s;
                for (const auto& l : host.take_log()) s += " | " + l;
                return s;
            };
            auto step = [&](std::int32_t r, const std::string& what) {
                if (r != 1) throw std::runtime_error("online server: " + name + ": " + what + " (" + host.lobby().last_error() + ")" + joined());
            };
            step(host.connect(0), "connect");
            std::vector<std::string> pages;
            step(host.policy(false, pages), "usage policy");
            step(host.policy(true, pages), "privacy policy");
            std::vector<omega::gui::LobbyAnnouncement> rows;
            step(host.announcements(rows), "announcements");
            step(host.register_account(name, "pw"), "register");
            step(host.login(name, "pw"), "login");
            step(host.create(1, 2, 0), "create");
            std::vector<std::string> log;
            bool mapped = false;
            for (int i = 0; i < 300 && !mapped; ++i) {
                host.update();
                for (auto& l : host.take_log()) {
                    mapped = mapped || l.find("online: port mapping: PCP: the gateway 127.0.0.1:") == 0;
                    log.push_back(std::move(l));
                }
                if (!mapped) std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            require(mapped, name + ": the PCP mapping is logged");
            auto notices = host.take_path_notices();
            const std::string unmapped = "pcp map " + std::to_string(lan.transport() ? lan.transport()->local_port() : 0) + " lifetime 0";
            host.game_cleanup();
            for (int i = 0; i < 100; ++i) {
                const auto req = gateway.requests();
                if (std::find(req.begin(), req.end(), unmapped) != req.end()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            host.leave(0);
            return std::make_pair(notices, log);
        };
        const auto [port_notices, port_log] = run(true, "PortHost", omega::lan::lan_ipv4(10, 0, 0, 1));
        require(port_notices.size() == 1 && port_notices[0].rfind("Connection: PCP mapped ext port ", 0) == 0,
                "the port client is told: " + (port_notices.empty() ? std::string("<none>") : port_notices[0]));
        require(std::any_of(port_log.begin(), port_log.end(),
                            [](const std::string& l) { return l.find("online: connection notice (port-only): Connection: PCP mapped ext port ") == 0; }),
                "the notice is logged");
        const auto [ps2_notices, ps2_log] = run(false, "Ps2Host", omega::lan::lan_ipv4(10, 0, 0, 2));
        require(ps2_notices.empty(), "an original-kind session gets no notice");
        require(std::none_of(ps2_log.begin(), ps2_log.end(),
                             [](const std::string& l) { return l.find("connection notice") != std::string::npos; }),
                "and none is logged");
        const auto req = gateway.requests();
        require(std::count_if(req.begin(), req.end(), [](const std::string& r) { return r.find(" lifetime 7200") != std::string::npos; }) >= 2,
                "both hosts mapped their port");
    } catch (const std::exception& e) {
        failure = e.what();
    }
    stop = true;
    thread.join();
    if (!failure.empty()) throw std::runtime_error(failure);
}
#else
void test_portmap_notices() {}
#endif

// PORT-ONLY (132on2f): the admin `status` health line.
void test_admin_status() {
    Harness h;
    h.now += 90061;  // 1 day, 1 hour, 1 minute, 1 second
    h.connect(1, Platform::Pc);
    h.connect(2, Platform::Ps5);
    h.connect_original(3);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Lian", "pw");
    h.create(1, h.begin(1), "Banned", "pw");
    require(h.sign_in(1, "Gabe", "pw") == status::Success && h.sign_in(2, "Lian", "pw") == status::Success, "sign in");
    h.host(1);
    h.server.admin_command("ban Banned perm", "console");
    const std::string s = h.server.admin_command("status", "console");
    auto has = [&](const std::string& part) { require(s.find(part) != std::string::npos, "status lacks '" + part + "': " + s); };
    has("status ok: ");
    has(", up 1d 01:01:01 (90061 s, since unix 1700000000)");
    has("connections 3 (port 2, original 1), players logged in 2 (in a game 1, admins 0)");
    has("games 1 (1 players in them, max_players ");
    has("accounts 3 (banned 1), failed-login locks 0");
    has("statistics: ");
    has("relay: off (relay_port=0)");
    require(h.server.admin_command("help", "console").find("status         (health:") != std::string::npos, "help lists status");
    RelayCore relay(h.server.relay_limits(), [](std::uint32_t, std::uint16_t, std::vector<std::uint8_t>) {},
                    [&](std::uint32_t c) { return h.server.world_of(c); });
    h.server.set_relay(&relay, 10076);
    const std::string r = h.server.admin_command("status", "console");
    require(r.find("relay: UDP port 10076, endpoints ") != std::string::npos &&
                r.find("datagrams received 0, forwarded 0 (0 bytes), dropped 0") != std::string::npos,
            "status with the relay: " + r);
    h.server.set_relay(nullptr, 0);
}

// PORT-ONLY test of the original wire (132on2g, ONLINE.md §3.7): the contact messages of SFOLobby_Contact.cc.
void test_buddies() {
    const std::filesystem::path file = std::filesystem::current_path() / "online_test_social.txt";
    std::filesystem::remove(file);
    Harness h;
    h.server.social() = SocialStore(file);
    std::uint32_t gabe = 0, lian = 0, mara = 0;
    h.connect(1, Platform::Pc);
    h.connect_original(2);
    h.connect(3, Platform::Pc);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Lian", "pw");
    h.create(3, h.begin(3), "Mara", "pw");
    require(h.sign_in(1, "Gabe", "pw", &gabe) == 0 && h.sign_in(2, "Lian", "pw", &lian) == 0 &&
                h.sign_in(3, "Mara", "pw", &mara) == 0,
            "sign in");
    auto status_of = [&](std::uint32_t c, std::uint16_t id) { return get_i32(h.take_one(c, id).body, kStatusOffset); };

    // 132on2h: 23 -> 24 (00451370): a name's account id, +18 the id, +1c the status (any case; unknown -998).
    h.send(1, mid::AccountGetID, request::account_get_id("", "lian"));
    const Frame idr = h.take_one(1, mid::AccountGetIDResponse);
    require(idr.body.size() == msize::AccountGetIDResponse && get_i32(idr.body, 0x1c) == status::Success &&
                static_cast<std::uint32_t>(get_i32(idr.body, 0x18)) == lian,
            "24: Lian's account id, status 0");
    h.send(2, mid::AccountGetID, request::account_get_id("", "Nobody"));
    require(get_i32(h.take_one(2, mid::AccountGetIDResponse).body, 0x1c) == status::AccountNotFound,
            "24: an unknown name, -998 (the original session asks the same)");
    // 258 -> 68; the online invitee gets 259 at once (its NETMESS type 1 message).
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", static_cast<std::int32_t>(lian)));
    require(status_of(1, mid::AddToBuddyListConfirmationResponse) == status::Success, "invite Lian: 68 status 0");
    const Frame fwd = h.take_one(2, mid::AddToBuddyListFwdConfirmation);
    require(fwd.body.size() == msize::AddToBuddyListFwdConfirmation &&
                static_cast<std::uint32_t>(get_i32(fwd.body, 0x18)) == gabe && get_str(fwd.body, 0x1c, 32) == "Gabe" &&
                get_i32(fwd.body, 0x3c) == 1,
            "259: the inviter's id and name, AddType 1");
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", static_cast<std::int32_t>(gabe)));
    require(status_of(1, mid::AddToBuddyListConfirmationResponse) == status::AccountNotFound, "inviting oneself: -998");
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", 9999));
    require(status_of(1, mid::AddToBuddyListConfirmationResponse) == status::AccountNotFound, "an unknown account: -998");
    // Already forwarded: 261 lists nothing more for this login.
    h.send(2, mid::GetBuddyInvitations, request::buddy_invitations());
    const Frame none = h.take_one(2, mid::GetBuddyInvitationsResponse);
    require(get_i32(none.body, kStatusOffset) == status::NoResult && none.body[0x44] == 1, "262: NoResult, EndOfList");
    // 260: accepted (2) -> contacts of each other; the inviter hears it (133on1: the original's BuddyConfirmation event).
    h.send(2, mid::AddToBuddyListFwdConfirmationResponse, request::buddy_answer("", static_cast<std::int32_t>(gabe), true));
    require(h.inbox[2].empty(), "260 has no reply");
    require(h.server.social().is_contact(gabe, lian) && h.server.social().is_contact(lian, gabe), "contacts both ways");
    {
        const auto ev = h.take(1, rt::SystemMessage);
        require(ev.size() == 1 && decode_system_message(ev[0].body)->text == "<SFO_BuddyConfirmation>Lian\tACCEPT",
                "the inviter gets <SFO_BuddyConfirmation>name\\tACCEPT (NETMESS 7)");
    }

    // 214 -> 215: one row per contact, its state (2 lobby, 3 in a game + the world).
    h.send(1, mid::GetBuddyListExtraInfo, request::buddy_list());
    Frame row = h.take_one(1, mid::GetBuddyListExtraInfoResponse);
    require(row.body.size() == msize::GetBuddyListExtraInfoResponse && get_i32(row.body, kStatusOffset) == 0 &&
                static_cast<std::uint32_t>(get_i32(row.body, 0x1c)) == lian && get_str(row.body, 0x20, 32) == "Lian" &&
                get_i32(row.body, 0x40) == 2 && row.body[0xcc] == 1,
            "215: Lian in the lobby, EndOfList");
    // 134on4 batch 2: an original session's 253 is MediusCreateChannel (a lobby channel), so Lian (PS2) joins the
    // game a port host (Mara) created; the original hosts its games through MGCL (ONLINE.md §8.6).
    const std::uint32_t world = h.host(3, "Mara's game\t4\t0\t1\t0");
    require(get_i32(h.join(2, world).body, kStatusOffset) == 0, "Lian joins Mara's game");
    h.send(1, mid::GetBuddyListExtraInfo, request::buddy_list());
    row = h.take_one(1, mid::GetBuddyListExtraInfoResponse);
    require(get_i32(row.body, 0x40) == 3 && static_cast<std::uint32_t>(get_i32(row.body, 0x48)) == world &&
                get_str(row.body, 0x8c, 64) == "Mara's game\t4\t0\t1\t0",
            "215: Lian in a game");

    // Offline: the invitation waits for the invitee's next login (261 -> 262), each delivered once.
    h.server.on_disconnect(3);
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", static_cast<std::int32_t>(mara)));
    require(status_of(1, mid::AddToBuddyListConfirmationResponse) == status::Success, "invite offline Mara");
    h.send(1, mid::AddToBuddyListConfirmation, request::buddy_add("", static_cast<std::int32_t>(mara)));
    require(status_of(1, mid::AddToBuddyListConfirmationResponse) == status::Success, "the same invitation again: kept once");
    require(h.server.social().invitations(mara).size() == 1, "one pending invitation");
    h.connect(4, Platform::Ps5);
    require(h.sign_in(4, "Mara", "pw") == 0, "Mara back");
    require(h.take(4, mid::AddToBuddyListFwdConfirmation).empty(), "no 259 at login: 261 lists it");
    h.send(4, mid::GetBuddyInvitations, request::buddy_invitations());
    const Frame inv = h.take_one(4, mid::GetBuddyInvitationsResponse);
    require(get_i32(inv.body, kStatusOffset) == 0 && static_cast<std::uint32_t>(get_i32(inv.body, 0x1c)) == gabe &&
                get_str(inv.body, 0x20, 32) == "Gabe" && get_i32(inv.body, 0x40) == 1 && inv.body[0x44] == 1,
            "262: Gabe's invitation, EndOfList");
    h.send(4, mid::GetBuddyInvitations, request::buddy_invitations());
    require(status_of(4, mid::GetBuddyInvitationsResponse) == status::NoResult, "delivered once per login");
    h.send(4, mid::AddToBuddyListFwdConfirmationResponse, request::buddy_answer("", static_cast<std::int32_t>(gabe), false));
    require(!h.server.social().is_contact(gabe, mara) && h.server.social().invitations(mara).empty(), "declined");
    {
        const auto ev = h.take(1, rt::SystemMessage);
        require(!ev.empty() && decode_system_message(ev.back().body)->text == "<SFO_BuddyConfirmation>Mara\tDECLINE",
                "the inviter hears the decline (NETMESS 8)");
    }

    // 65 -> 66: one-sided.
    h.send(1, mid::RemoveFromBuddyList, request::buddy_remove("", static_cast<std::int32_t>(lian)));
    require(status_of(1, mid::RemoveFromBuddyListResponse) == status::Success, "66: removed");
    h.send(1, mid::RemoveFromBuddyList, request::buddy_remove("", static_cast<std::int32_t>(lian)));
    require(status_of(1, mid::RemoveFromBuddyListResponse) == status::NoResult, "66: not a contact");
    require(!h.server.social().is_contact(gabe, lian) && h.server.social().is_contact(lian, gabe), "one-sided");
    {
        const auto ev = h.take(2, rt::SystemMessage);
        require(ev.size() == 1 && decode_system_message(ev[0].body)->text == "<SFO_BuddyRemove>Gabe",
                "the removed contact gets <SFO_BuddyRemove> (NETMESS 3), once");
    }
    h.send(1, mid::GetBuddyListExtraInfo, request::buddy_list());
    const Frame empty = h.take_one(1, mid::GetBuddyListExtraInfoResponse);
    require(get_i32(empty.body, kStatusOffset) == status::NoResult && empty.body[0xcc] == 1, "215: no contacts");
    // Not logged in: WMError.
    h.connect(5, Platform::Pc);
    h.send(5, mid::GetBuddyListExtraInfo, request::buddy_list());
    require(status_of(5, mid::GetBuddyListExtraInfoResponse) == status::WMError, "215 before a login");

    require(h.server.admin_command("contacts Lian", "console").find("\n  Gabe (online)") != std::string::npos,
            "the console's contacts");
    // The store on disk (written at each change).
    SocialStore again(file);
    again.load();
    require(again.is_contact(lian, gabe) && !again.is_contact(gabe, lian), "the social store reloads");
    std::filesystem::remove(file);
}

void test_agency_cells() {
    const std::filesystem::path file = std::filesystem::current_path() / "online_test_cells.txt";
    std::filesystem::remove(file);
    Harness h;
    h.server.social() = SocialStore(file);
    std::uint32_t gabe = 0, lian = 0, mara = 0;
    for (std::uint32_t c = 1; c <= 3; ++c) h.connect(c, Platform::Pc);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Lian", "pw");
    h.create(3, h.begin(3), "Mara", "pw");
    require(h.sign_in(1, "Gabe", "pw", &gabe) == 0 && h.sign_in(2, "Lian", "pw", &lian) == 0 &&
                h.sign_in(3, "Mara", "pw", &mara) == 0,
            "agency-cell accounts sign in");

    h.send(1, mid::CreateClan, request::clan_create("", "Omega"));
    const auto created = h.take_one(1, mid::CreateClanResponse);
    require(created.body.size() == msize::CreateClanResponse &&
                get_i32(created.body, kStatusOffset) == status::Success && get_i32(created.body, 0x1c) > 0,
            "CreateClan creates a cell");
    const auto clan = get_i32(created.body, 0x1c);
    h.send(3, mid::CreateClan, request::clan_create("", "omega"));
    require(get_i32(h.take_one(3, mid::CreateClanResponse).body, kStatusOffset) == status::ClanNameInUse,
            "cell names are case-insensitively unique");

    h.send(1, mid::GetMyClans, request::clan_get_mine(""));
    const auto mine = h.take_one(1, mid::GetMyClansResponse);
    require(mine.body.size() == msize::GetMyClansResponse &&
                get_i32(mine.body, kStatusOffset) == status::Success && get_i32(mine.body, 0x1c) == clan &&
                get_str(mine.body, 0x24, 32) == "Omega" && get_i32(mine.body, 0x44) == static_cast<std::int32_t>(gabe) &&
                mine.body[0x16c] == 1,
            "GetMyClans returns the created cell");

    h.send(1, mid::InvitePlayerToClan, request::clan_invite("", static_cast<std::int32_t>(lian), "Join us"));
    require(get_i32(h.take_one(1, mid::InvitePlayerToClanResponse).body, kStatusOffset) == status::Success,
            "the leader can invite");
    // 133on1: no unsolicited 101; the invitee's 20-second CheckMyClanInvitations (004498c0) finds it, with the
    // ClanInvitationID +1c equal to the leader's account +f0 (004482e0's duplicate test).
    require(h.take(2, mid::CheckMyClanInvitationsResponse).empty(), "no unsolicited invitation response (133on1)");
    h.send(2, mid::CheckMyClanInvitations, request::clan_invitations(""));
    const auto forwarded = h.take_one(2, mid::CheckMyClanInvitationsResponse);
    require(get_i32(forwarded.body, kStatusOffset) == status::Success &&
                get_i32(forwarded.body, 0x20) == clan && get_str(forwarded.body, 0x28, 200) == "Join us" &&
                get_i32(forwarded.body, 0xf0) == static_cast<std::int32_t>(gabe) &&
                get_i32(forwarded.body, 0x1c) == static_cast<std::int32_t>(gabe) &&
                get_str(forwarded.body, 0xf4, 32) == "Gabe" && forwarded.body[0x114] == 1,
            "the invitee's CheckMyClanInvitations lists the invitation keyed by the leader");
    const auto invitation = get_i32(forwarded.body, 0x1c);
    h.send(2, mid::RespondToClanInvitation, request::clan_answer("", invitation, true));
    require(get_i32(h.take_one(2, mid::RespondToClanInvitationResponse).body, kStatusOffset) == status::Success,
            "the invitation can be accepted");
    {
        const auto ev = h.take_one(1, rt::SystemMessage);
        const auto m = decode_system_message(ev.body);
        require(m && m->text == "<SFO_ClanConfirmation>Omega\tLian\tACCEPT", "the leader gets the ClanConfirmation event");
        const auto e = sysmsg::event(m->severity, m->text);
        require(e.kind == sysmsg::Event::Kind::Lobby && e.type == 4 && e.s1 == "Omega" && e.s0 == "Lian",
                "0x00445f90 makes it NETMESS type 4 (s1 the cell, s0 the invitee)");
    }

    h.send(1, mid::GetClanMemberListExtraInfo, request::clan_members(clan));
    const auto members = h.take(1, mid::GetClanMemberListExtraInfoResponse);
    require(members.size() == 2 && get_str(members[0].body, 0x20, 32) == "Gabe" &&
                get_str(members[1].body, 0x20, 32) == "Lian" && members[1].body[0x1d8] == 1,
            "the member list contains leader and invitee");

    h.send(1, mid::SendClanMessage, request::clan_set_message("", "Ready for deployment"));
    require(get_i32(h.take_one(1, mid::SendClanMessageResponse).body, kStatusOffset) == status::Success,
            "the leader sets the cell message");
    h.send(2, mid::GetMyClanMessages, request::clan_get_message("", clan));
    const auto message = h.take_one(2, mid::GetMyClanMessagesResponse);
    require(get_i32(message.body, kStatusOffset) == status::Success &&
                get_str(message.body, 0x20, 200) == "Ready for deployment" && message.body[0xe8] == 1,
            "a member reads the cell message");
    h.send(2, mid::SendClanMessage, request::clan_set_message("", "No"));
    require(get_i32(h.take_one(2, mid::SendClanMessageResponse).body, kStatusOffset) == status::NotClanLeader,
            "a member cannot change the cell message");
    {  // 133on1: 0044a420's GetAllClanMessages / DeleteClanMessage
        h.send(1, mid::GetAllClanMessages, request::clan_get_all_messages(""));
        const auto all = h.take_one(1, mid::GetAllClanMessagesResponse);
        require(all.body.size() == msize::GetAllClanMessagesResponse && get_i32(all.body, kStatusOffset) == 0 &&
                    get_i32(all.body, 0x1c) == clan && get_str(all.body, 0x20, 200) == "Ready for deployment" &&
                    all.body[0xec] == 1,
                "GetAllClanMessages lists the cell's message");
        h.send(2, mid::DeleteClanMessage, request::clan_delete_message("", clan));
        require(get_i32(h.take_one(2, mid::DeleteClanMessageResponse).body, kStatusOffset) == status::NotClanLeader,
                "a member cannot delete it");
        h.send(1, mid::DeleteClanMessage, request::clan_delete_message("", clan + 7));
        require(get_i32(h.take_one(1, mid::DeleteClanMessageResponse).body, kStatusOffset) == status::DataDoesNotExist,
                "another id does not exist");
        h.send(1, mid::DeleteClanMessage, request::clan_delete_message("", clan));
        require(get_i32(h.take_one(1, mid::DeleteClanMessageResponse).body, kStatusOffset) == status::Success,
                "the leader deletes it");
        h.send(1, mid::GetAllClanMessages, request::clan_get_all_messages(""));
        const auto none = h.take_one(1, mid::GetAllClanMessagesResponse);
        require(get_i32(none.body, kStatusOffset) == 1 && none.body[0xec] == 1, "then none is listed (status 1)");
        h.send(1, mid::SendClanMessage, request::clan_set_message("", "Ready for deployment"));
        h.take_one(1, mid::SendClanMessageResponse);
    }

    SocialStore persisted(file);
    persisted.load();
    require(persisted.clan_for(gabe) && persisted.clan_for(lian) &&
                persisted.clan_for(gabe)->message == "Ready for deployment",
            "agency-cell state reloads from the social store");

    h.send(1, mid::RemovePlayerFromClan,
           request::clan_remove("", static_cast<std::int32_t>(lian), clan));
    require(get_i32(h.take_one(1, mid::RemovePlayerFromClanResponse).body, kStatusOffset) == status::Success,
            "the leader removes a member");
    require(decode_system_message(h.take_one(2, rt::SystemMessage).body)->text == "<SFO_ClanKick>Omega\tGabe",
            "the removed member gets the ClanKick event (133on1)");
    // Mara joins (a declined invitation first: the leader hears DECLINE), then resigns: the leader hears ClanResign.
    h.send(1, mid::InvitePlayerToClan, request::clan_invite("", static_cast<std::int32_t>(mara), "x"));
    h.take_one(1, mid::InvitePlayerToClanResponse);
    h.send(3, mid::RespondToClanInvitation, request::clan_answer("", static_cast<std::int32_t>(gabe), false));
    require(get_i32(h.take_one(3, mid::RespondToClanInvitationResponse).body, kStatusOffset) == status::Success &&
                decode_system_message(h.take_one(1, rt::SystemMessage).body)->text ==
                    "<SFO_ClanConfirmation>Omega\tMara\tDECLINE",
            "a declined invitation tells the leader DECLINE");
    h.send(1, mid::InvitePlayerToClan, request::clan_invite("", static_cast<std::int32_t>(mara), "x"));
    h.take_one(1, mid::InvitePlayerToClanResponse);
    h.send(3, mid::RespondToClanInvitation, request::clan_answer("", static_cast<std::int32_t>(gabe), true));
    h.take_one(3, mid::RespondToClanInvitationResponse);
    h.take_one(1, rt::SystemMessage);
    h.send(3, mid::RemovePlayerFromClan, request::clan_remove("", static_cast<std::int32_t>(mara), clan));
    require(get_i32(h.take_one(3, mid::RemovePlayerFromClanResponse).body, kStatusOffset) == status::Success &&
                decode_system_message(h.take_one(1, rt::SystemMessage).body)->text == "<SFO_ClanResign>Omega\tMara",
            "a resignation tells the leader ClanResign");
    h.send(1, mid::InvitePlayerToClan, request::clan_invite("", static_cast<std::int32_t>(mara), "x"));
    h.take_one(1, mid::InvitePlayerToClanResponse);
    h.send(3, mid::RespondToClanInvitation, request::clan_answer("", static_cast<std::int32_t>(gabe), true));
    h.take_one(3, mid::RespondToClanInvitationResponse);
    h.take_one(1, rt::SystemMessage);
    h.send(1, mid::DisbandClan, request::clan_disband("", clan));
    require(get_i32(h.take_one(1, mid::DisbandClanResponse).body, kStatusOffset) == status::Success,
            "the leader disbands the cell");
    {
        const auto m = decode_system_message(h.take_one(3, rt::SystemMessage).body);
        const auto e = sysmsg::event(m->severity, m->text);
        require(m->text == "<SFO_ClanDisband>Omega\tGabe" && e.type == 6 && e.s1 == "Omega" && e.s0 == "Gabe" &&
                    h.take(1, rt::SystemMessage).empty(),
                "the other members get the ClanDisband event (NETMESS 6), the leader none");
    }
    h.send(1, mid::GetMyClans, request::clan_get_mine(""));
    require(get_i32(h.take_one(1, mid::GetMyClansResponse).body, kStatusOffset) != status::Success,
            "the disbanded cell is gone");
    std::filesystem::remove(file);
}

// 133on1 (ONLINE.md §3.7): ParseSystemMessage 0x00446340 / SFOLobby_Callback_SystemMessage 0x00445f90 cases, the
// connect's SetLocalizationParams (163 -> 164) and the RT system message's encoding.
void test_system_messages() {
    using sysmsg::Event;
    // the tag table and the field split / trim
    auto p = sysmsg::parse("<SFO_ClanKick> Omega \t Gabe\t");
    require(p.code == sysmsg::ClanKick && p.fields.size() == 3 && p.fields[0] == "Omega" && p.fields[1] == "Gabe" &&
                p.fields[2].empty(),
            "ParseSystemMessage splits at tabs and trims");
    p = sysmsg::parse("plain text\tstays");
    require(p.code == sysmsg::ServerMessage && p.fields.size() == 1 && p.fields[0] == "plain text\tstays",
            "an untagged text is code 0 with one untrimmed field");
    p = sysmsg::parse("<SFO_ServerMessage>a\tb\tc\td\te");
    require(p.fields.size() == 4 && p.fields[3] == "d\te", "at most four fields (the fourth keeps the rest)");
    require(sysmsg::parse("<SFO_ClanResign>").fields.size() == 1, "a bare tag has one empty field");
    require(sysmsg::compose(sysmsg::BuddyConfirmation, {"Li\tan", "ACCEPT"}) == "<SFO_BuddyConfirmation>Li an\tACCEPT",
            "compose joins with tabs and blanks a field's tab");
    // 0x00445f90's routing
    auto e = sysmsg::event(0, "Server going down");
    require(e.kind == Event::Kind::Lobby && e.type == 10 && e.s1 == "Server going down", "plain text: NETMESS 10");
    e = sysmsg::event(sysmsg::kSeverityBig, "Server going down");
    require(e.kind == Event::Kind::Big && e.type == 0 && e.s1 == "Server going down", "severity 100: the +38 list");
    e = sysmsg::event(0, "<SFO_CheatDetection>x");
    require(e.kind == Event::Kind::Big && e.type == 9 && e.s1 == "x", "CheatDetection: the +38 list, one field");
    e = sysmsg::event(0, "<SFO_CheatDetection>x\ty");
    require(e.kind == Event::Kind::Big && e.s1.empty(), "CheatDetection with two fields: an empty text");
    require(sysmsg::event(0, "<SFO_ClanKick>Omega").kind == Event::Kind::None, "ClanKick needs two fields");
    require(sysmsg::event(0, "<SFO_ClanConfirmation>Omega\tLian\taccept").type == 4 &&
                sysmsg::event(0, "<SFO_ClanConfirmation>Omega\tLian\tno").type == 5,
            "ClanConfirmation: ACCEPT case-insensitive -> 4, else 5");
    e = sysmsg::event(0, "<SFO_BuddyConfirmation>Lian\tACCEPT");
    require(e.type == 7 && e.s0 == "Lian" && e.s1.empty(), "BuddyConfirmation -> 7, s0 the name");
    require(sysmsg::event(0, "<SFO_BuddyConfirmation>Lian\tDECLINE").type == 8, "BuddyConfirmation decline -> 8");
    e = sysmsg::event(0, "<SFO_BuddyRemove>Lian");
    require(e.type == 3 && e.s0 == "Lian", "BuddyRemove -> 3");
    require(sysmsg::event(0, "<SFO_ClanResign>Omega\tMara").type == 11, "ClanResign -> 11");
    require(sysmsg::event(0, std::string(0x80, 'a')).kind == Event::Kind::None &&
                sysmsg::event(sysmsg::kSeverityBig, std::string(0x80, 'a')).kind == Event::Kind::Big &&
                sysmsg::event(sysmsg::kSeverityBig, std::string(0x200, 'a')).kind == Event::Kind::None,
            "the 0x80 / 0x200 limits");
    e = sysmsg::event(0, "<SFO_ClanKick>Omega\t" + std::string(0x20, 'n'));
    require(e.s0 == std::string(0x20, 'n') + "Omega", "an unterminated 32-byte s0 reads on into s1");
    // wire
    const auto body = encode_system_message(0, 2, 1, "<SFO_BuddyRemove>Lian");
    const auto m = decode_system_message(body);
    require(body.size() == 4 + 21 && m && m->severity == 0 && m->encoding == 2 && m->language == 1 && m->end == 1 &&
                m->text == "<SFO_BuddyRemove>Lian",
            "the RT system message body (0x00300450)");
    require(!decode_system_message(std::vector<std::uint8_t>{1, 2}), "a short RT body is refused");
    // the server: SetLocalizationParams and the encoding it uses afterwards
    Harness h;
    h.connect_original(1);
    const std::string key = h.begin(1);
    h.send(1, mid::SetLocalizationParams, request::set_localization(key));
    const auto loc = h.take_one(1, mid::SetLocalizationParamsResponse);
    require(loc.body.size() == msize::SetLocalizationParamsResponse && get_i32(loc.body, kStatusOffset) == 0,
            "SetLocalizationParams (163) is answered by 164 with status 0");
    h.create(1, key, "Ps2", "pw");
    require(h.sign_in(1, "Ps2", "pw") == 0, "the original-kind session signs in");
    h.send(1, mid::SetLocalizationParams, request::set_localization(key));
    h.take_one(1, mid::SetLocalizationParamsResponse);
    h.server.admin_command("broadcast hello there", "test");
    const auto sm = h.take(1, rt::SystemMessage);
    require(!sm.empty(), "an original session gets the server's line as an RT system message");
    const auto d = decode_system_message(sm.back().body);
    require(d && d->encoding == 2 && d->language == 1 && d->text.rfind("<SFO_ServerMessage>", 0) == 0 &&
                sysmsg::event(d->severity, d->text).type == 10,
            "with the session's encoding / language, as NETMESS type 10");
}

// 133on1 (ONLINE_DEPLOY.md §9): a deterministic fuzz of everything that reads bytes from the network: the frame
// reader, the extension / RT / roster / hello / mod-report decoders, the game-name and system-message parsers, and the
// server's dispatch of every message type with random, truncated and mutated bodies from port and original sessions,
// logged in and not. Nothing may throw or crash, and the server must still serve a fresh session afterwards.
void test_protocol_fuzz() {
    std::uint64_t seed = 0x9e3779b97f4a7c15ull;
    auto next = [&] {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return seed;
    };
    auto random_bytes_n = [&](std::size_t n) {
        std::vector<std::uint8_t> v(n);
        for (auto& b : v) b = static_cast<std::uint8_t>(next());
        return v;
    };
    // 1. the stream framing
    for (int round = 0; round < 300; ++round) {
        FrameReader r;
        for (int k = 0; k < 20 && !r.bad(); ++k) {
            auto chunk = random_bytes_n(next() % 64);
            if (next() % 3 == 0) {  // a plausible header: small length, a known-ish type
                const auto body = random_bytes_n(next() % 40);
                chunk = encode_frame(static_cast<std::uint16_t>(next()), body);
                if (next() % 2) chunk.resize(next() % (chunk.size() + 1));
            }
            r.feed(chunk);
            while (const auto f = r.next()) require(f->body.size() <= kMaxFrameBody, "a frame within the limit");
        }
    }
    // 2. the decoders and parsers
    for (int round = 0; round < 3000; ++round) {
        const auto b = random_bytes_n(next() % 300);
        (void)decode_hello(b);
        (void)decode_roster(b);
        (void)decode_mod_report(b);
        if (const auto m = decode_system_message(b)) (void)sysmsg::event(m->severity, m->text);
        const std::string text(b.begin(), b.end());
        (void)parse_game_name(text);
        (void)sysmsg::parse(text);
        // tagged texts with random fields
        static const char* const tags[] = {"<SFO_ServerMessage>", "<SFO_ClanKick>", "<SFO_ClanDisband>",
                                           "<SFO_ClanResign>", "<SFO_ClanConfirmation>", "<SFO_BuddyConfirmation>",
                                           "<SFO_BuddyRemove>", "<SFO_CheatDetection>"};
        std::string tagged = tags[next() % 8];
        for (std::size_t i = 0, n = next() % 8; i < n; ++i)
            tagged += (next() % 2 ? "\t" : "") + std::string(next() % 40, static_cast<char>('A' + next() % 26));
        (void)sysmsg::event(static_cast<std::uint8_t>(next() % 2 ? 100 : next()), tagged);
        ExtReader x(b);
        for (int k = 0; k < 8; ++k) (void)(next() % 2 ? x.str().size() : x.u32());
    }
    // 3. the server's dispatch
    ServerConfig cfg;
    cfg.message_rate = 0;
    cfg.login_failures = 0;
    cfg.registrations_per_hour = 0;
    cfg.login_attempts_per_ip = 0;
    cfg.login_attempts_per_account = 0;
    cfg.chat_per_minute = 0;
    cfg.chat_per_minute_ip = 0;
    cfg.chat_flood_kick = 0;
    cfg.flood_block_after = 0;
    cfg.max_conns_per_ip = 0;
    cfg.admin_token = "tok";
    Harness h(cfg);
    const std::vector<std::uint16_t> ids = {
        mid::SessionBegin, mid::AccountLogin, mid::AccountRegistration, mid::AccountLogout, mid::AccountUpdateStats,
        mid::GetAccountStats, mid::PlayerReport, mid::WorldReport, mid::CreateGame, mid::JoinGame, mid::GameList,
        mid::GameInfo, mid::ChatMessage, mid::GetPolicy, mid::GetAnnouncements, mid::GetAllAnnouncements,
        mid::TextFilter, mid::PlayerList, mid::RemoveFromBuddyList, mid::GetBuddyListExtraInfo,
        mid::AddToBuddyListConfirmation, mid::AddToBuddyListFwdConfirmationResponse, mid::GetBuddyInvitations,
        mid::AccountGetID, mid::CreateClan, mid::DisbandClan, mid::GetClanByID, mid::GetClanByName,
        mid::RemovePlayerFromClan, mid::InvitePlayerToClan, mid::CheckMyClanInvitations, mid::RespondToClanInvitation,
        mid::GetMyClanMessages, mid::SendClanMessage, mid::GetMyClans, mid::GetClanMemberListExtraInfo,
        mid::SetLocalizationParams, mid::GetAllClanMessages, mid::DeleteClanMessage, rt::SystemMessage, ext::Hello,
        ext::AdminCommand, ext::HostEndpoint,
        ext::LeaveGame, ext::GamePassword, ext::ModReport, ext::RecentPlayers, ext::ChatFilter};
    // valid requests to mutate
    std::vector<std::vector<std::uint8_t>> seeds = {
        request::session_begin("sb"), request::login("", "Fuzz", "pw"), request::registration("", "Fuzz", "pw"),
        request::create_game("", "Room\t4\t0\t1\t0"), request::join_game("", 1), request::chat("", "hi"),
        request::clan_create("", "Cell"), request::clan_invite("", 2, "x"), request::clan_answer("", 1, true),
        request::world_report("", WorldReportFields{}), request::set_localization("")};
    for (std::uint32_t c = 1; c <= 6; ++c) {
        if (c % 2) h.connect(c, Platform::Pc);
        else h.connect_original(c);
    }
    for (std::uint32_t c = 1; c <= 4; ++c) {
        const std::string name = "Fz" + std::to_string(c);
        h.create(c, h.begin(c), name, "pw");
        h.sign_in(c, name, "pw");
    }
    for (int round = 0; round < 20000; ++round) {
        const std::uint32_t c = 1 + static_cast<std::uint32_t>(next() % 6);
        std::uint16_t type = next() % 10 ? ids[next() % ids.size()] : static_cast<std::uint16_t>(next());
        std::vector<std::uint8_t> body;
        switch (next() % 3) {
        case 0: body = random_bytes_n(next() % 0x300); break;
        case 1:
            body = std::vector<std::uint8_t>(next() % 0x200, 0);
            for (int k = 0, n = static_cast<int>(next() % 6); k < n && !body.empty(); ++k)
                body[next() % body.size()] = static_cast<std::uint8_t>(next());
            break;
        default:
            body = seeds[next() % seeds.size()];
            for (int k = 0, n = static_cast<int>(next() % 6); k < n && !body.empty(); ++k)
                body[next() % body.size()] = static_cast<std::uint8_t>(next());
            if (next() % 3 == 0) body.resize(next() % (body.size() + 1));
            break;
        }
        try {
            h.server.on_frame(c, Frame{type, std::move(body)});
            if (round % 500 == 0) h.server.tick();
        } catch (const std::exception& e) {
            require(false, "the server threw on fuzz round " + std::to_string(round) + " (type " +
                               std::to_string(type) + "): " + e.what());
        }
        if (h.closed.count(c)) {  // a closed session reconnects (the fuzz keeps six alive)
            h.server.on_disconnect(c);
            h.closed.erase(c);
            if (c % 2) h.connect(c, Platform::Pc);
            else h.connect_original(c);
        }
        if (round % 1000 == 0) h.inbox.clear();
    }
    h.inbox.clear();
    h.connect(9, Platform::Pc);
    const std::string key = h.begin(9);
    require(key.size() == 16, "the server still serves a fresh session after the fuzz");
    require(h.create(9, key, "AfterFuzz", "pw") == status::Success && h.sign_in(9, "AfterFuzz", "pw") == status::Success,
            "and signs it up and in");
}

// 134on5 (ONLINE.md §8.7): the original client's RT security (online_rt_crypto.hpp) and the key exchange in
// RtSession. The RSA keys below are freshly generated 512-bit TEST pairs (e = 17), not the disc's key.
namespace sec_test {
const char* kServerKeyText =
    "# test key, generated for these tests\n"
    "n=0xc7e5341992d87eaf702ba5242ac0382f211e7b7f115d38f5d99ad61a2588fc320fbb48a5e19c7930f4038c521055b4d9c38271a6db8565032cbfdd7cd678b057\n"
    "e=17\n"
    "d=0x7595e26965704a85510a9d60919e3f2ac8300c68dd09a909169750c41614581c67c49f23447a3e5312c181f5fd22534863e067acb609957439d4b130008e3241\n";
const char* kClientKeyText =
    "{\"n\": \"0xa66a3d6710947f9e0233557b14b341c38b5586002830a2e19faf73a650b8927c58d3536dc3f3c7e942af1bf58ef68b4e9e2e5b41ab3ffbf4a5573f842130daa5\", "
    "\"e\": \"17\", "
    "\"d\": \"0x92d6362dc355da03e3d2f1123f70fdcaa81e490f3285446cba1347ed1a0c4502e205fcfad676ec41650e90804fbeaeb73c436680b8abe0c2037d5d1f35e48c85\"}";

std::vector<std::uint8_t> encrypted_message(std::uint8_t type, std::vector<std::uint8_t> data, std::uint8_t ctx,
                                            const rtcrypto::Block& rc_key, const rtcrypto::Block* rsa_n = nullptr) {
    const std::uint32_t h = rtcrypto::rt_hash(data, ctx);
    if (rsa_n) rtcrypto::rsa_encrypt17(*rsa_n, data);
    else rtcrypto::rc_encrypt(rc_key, h, data);
    std::vector<std::uint8_t> m = {static_cast<std::uint8_t>(type | 0x80), static_cast<std::uint8_t>(data.size()),
                                   static_cast<std::uint8_t>(data.size() >> 8)};
    for (int k = 0; k < 4; ++k) m.push_back(static_cast<std::uint8_t>(h >> (8 * k)));
    m.insert(m.end(), data.begin(), data.end());
    return m;
}

// Splits RT bytes from the server into messages, decrypting context 3 with rc_key; checks every hash.
struct Msg {
    std::uint8_t type;
    std::vector<std::uint8_t> data;
    bool encrypted;
};
std::vector<Msg> open_messages(std::span<const std::uint8_t> bytes, const rtcrypto::Block& rc_key) {
    std::vector<Msg> out;
    std::size_t at = 0;
    while (bytes.size() - at >= 3) {
        const std::uint8_t type = bytes[at];
        const std::size_t len = bytes[at + 1] | static_cast<std::size_t>(bytes[at + 2]) << 8;
        const bool enc = (type & 0x80) && len;
        const std::size_t head = enc ? 7 : 3;
        require(bytes.size() - at >= head + len, "a whole RT message");
        std::vector<std::uint8_t> data(bytes.begin() + static_cast<std::ptrdiff_t>(at + head),
                                       bytes.begin() + static_cast<std::ptrdiff_t>(at + head + len));
        if (enc) {
            const std::uint32_t h = bytes[at + 3] | static_cast<std::uint32_t>(bytes[at + 4]) << 8 |
                                    static_cast<std::uint32_t>(bytes[at + 5]) << 16 | static_cast<std::uint32_t>(bytes[at + 6]) << 24;
            require(rtcrypto::hash_context(h) == rtcrypto::kCtxClientSession, "the session encrypts with context 3");
            rtcrypto::rc_decrypt(rc_key, h, data);
            require(rtcrypto::rt_hash(data, 3) == h, "its hash checks out after RCDecrypt");
        }
        out.push_back(Msg{static_cast<std::uint8_t>(type & 0x7f), data, enc});
        at += head + len;
    }
    require(at == bytes.size(), "no trailing bytes");
    return out;
}
}  // namespace sec_test

void test_original_security() {
    using namespace sec_test;
    // SHA-1 (FIPS 180-4 example) and the 4-byte hash with its context bits
    const std::string abc = "abc";
    const auto d = rtcrypto::sha1(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abc.data()), 3));
    require(to_hex(d) == "a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1 of abc");
    // The RC cipher against a vector computed with the Horizon server's independent PS2_RC4 (key i*7+3, context 3)
    rtcrypto::Block key{};
    for (std::size_t i = 0; i < 64; ++i) key[i] = static_cast<std::uint8_t>(i * 7 + 3);
    const std::string pt = "SFOS RT test vector 134on5";
    std::vector<std::uint8_t> buf(pt.begin(), pt.end());
    const std::uint32_t h = rtcrypto::rt_hash(buf, 3);
    require(h == 0x67de24bau, "the hash word: SHA-1 bytes 0..3 little endian, context 3 in the top bits");
    rtcrypto::rc_encrypt(key, h, buf);
    require(to_hex(buf) == "d1343f25b5ab24ee4a0c06dc9f71cbdf611408fe90a999aca6ad", "RCEncrypt matches the vector");
    rtcrypto::rc_decrypt(key, h, buf);
    require(std::string(buf.begin(), buf.end()) == pt, "RCDecrypt inverts it");
    require(!rtcrypto::hash_present(0x00000000u) && !rtcrypto::hash_present(0xE0000000u) && rtcrypto::hash_present(0x60000001u),
            "a header without hash bits is plaintext");

    // The key file: the plain and the JSON shapes, the pair check, the refusals
    const auto server = rtcrypto::parse_rsa_key(kServerKeyText);
    const auto client = rtcrypto::parse_rsa_key(kClientKeyText);
    require(rtcrypto::rsa_pair_consistent(server) && rtcrypto::rsa_pair_consistent(client), "the test pairs check out");
    auto broken = server;
    broken.d[0] ^= 2;
    require(!rtcrypto::rsa_pair_consistent(broken), "a wrong d is caught");
    bool threw = false;
    try { (void)rtcrypto::parse_rsa_key("n=0x10001\ne=3\nd=5\n"); } catch (const std::exception&) { threw = true; }
    require(threw, "e other than 17 is refused");
    threw = false;
    try { (void)rtcrypto::parse_rsa_key("n=0xc7e5\n"); } catch (const std::exception&) { threw = true; }
    require(threw, "a key file without d is refused");
    threw = false;
    try { (void)rtcrypto::parse_big("0x1" + std::string(128, '0')); } catch (const std::exception&) { threw = true; }
    require(threw, "a number over 512 bits is refused");
    require(rtcrypto::parse_big("255")[0] == 0xff && rtcrypto::parse_big("0x0102")[1] == 1, "decimal and hex, little endian");

    // The disc's public key from an ELF: a synthetic ELF32 LE with one PT_LOAD covering 0x00492bf0
    std::vector<std::uint8_t> elf(0x4000, 0);
    const std::uint8_t ident[] = {0x7f, 'E', 'L', 'F', 1, 1, 1};
    std::copy(std::begin(ident), std::end(ident), elf.begin());
    auto put32 = [&](std::size_t o, std::uint32_t v) {
        for (int k = 0; k < 4; ++k) elf[o + k] = static_cast<std::uint8_t>(v >> (8 * k));
    };
    put32(0x1c, 0x34);
    elf[0x2a] = 0x20;
    elf[0x2c] = 1;
    put32(0x34, 1);           // PT_LOAD
    put32(0x38, 0x100);       // offset
    put32(0x3c, 0x00490000);  // vaddr
    put32(0x44, 0x3000);      // filesz
    std::copy(server.n.begin(), server.n.end(), elf.begin() + 0x100 + 0x2bf0);
    const auto pub = rtcrypto::read_disc_public_key(elf);
    require(pub && *pub == server.n, "KM_GetMediusPublicKey's 64 bytes read from the executable");
    elf[1] = 'X';
    require(!rtcrypto::read_disc_public_key(elf), "no ELF, no key");

    // The key exchange (0x00300248) and the encrypted session
    const auto server_key = std::make_shared<rtcrypto::RsaKey>(server);
    rtcrypto::Block rc{};
    for (std::size_t i = 0; i < 64; ++i) rc[i] = static_cast<std::uint8_t>(0xa0 ^ (i * 13));
    RtSession s(3);
    s.set_security(server_key, true, [&] { return rc; });
    const std::vector<std::uint8_t> client_pub(client.n.begin(), client.n.end());
    auto out = s.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, client_pub, rtcrypto::kCtxRsa, rc, &server.n));
    require(!out.close && s.secure(), "the client's key (0x92, RSA to the server key) is taken");
    require(out.to_client.size() == 3 + 4 + 64 && out.to_client[0] == (rtmsg::ServerCryptKeyPeer | 0x80) &&
                out.to_client[1] == 64 && out.to_client[2] == 0,
            "type 0x93: 64 bytes after the hash");
    {
        std::vector<std::uint8_t> k(out.to_client.begin() + 7, out.to_client.end());
        rtcrypto::rsa_decrypt(client, k);
        const std::uint32_t kh = out.to_client[3] | static_cast<std::uint32_t>(out.to_client[4]) << 8 |
                                 static_cast<std::uint32_t>(out.to_client[5]) << 16 |
                                 static_cast<std::uint32_t>(out.to_client[6]) << 24;
        require(rtcrypto::hash_context(kh) == rtcrypto::kCtxRsa && rtcrypto::rt_hash(k, 7) == kh,
                "the client's private key opens it (context 7, the hash checks)");
        rtcrypto::Block got;
        std::copy(k.begin(), k.end(), got.begin());
        require(rtcrypto::less_than(got, client.n), "the RC key is below the client's modulus");
        rc = got;  // the session may have lowered it below the client's modulus
    }
    // the connect, now RC-encrypted (context 3); the answers come back encrypted
    std::vector<std::uint8_t> connect = {1, 8, 0x84, 0, 0, 0xab, 0x28, 0, 0};
    connect.resize(9 + 64, 0);
    auto conn_bytes = encrypted_message(rtmsg::ClientConnectTcp, connect, 3, rc);
    out = s.feed(std::span<const std::uint8_t>(conn_bytes.data(), 6));  // split inside the hash
    require(!out.connected, "a partial encrypted message waits");
    out = s.feed(std::span<const std::uint8_t>(conn_bytes.data() + 6, conn_bytes.size() - 6));
    require(out.connected && out.app_id == 10411, "the encrypted connect supplies the software ID");
    auto msgs = open_messages(out.to_client, rc);
    require(msgs.size() == 2 && msgs[0].encrypted && msgs[0].type == rtmsg::ServerConnectAccept && msgs[0].data[0] == 1 &&
                msgs[1].type == rtmsg::ServerConnectComplete,
            "accept and complete, encrypted with context 3");
    // app messages: 0x8b, and 0x83 with its plain u16 target
    std::vector<std::uint8_t> app = {rtmsg::kMediusChannel, static_cast<std::uint8_t>(mid::SessionBegin)};
    const auto sb = request::session_begin("sb");
    app.insert(app.end(), sb.begin(), sb.end());
    auto both = encrypted_message(rtmsg::ClientAppToServer, app, 3, rc);
    {
        std::vector<std::uint8_t> body = {1, 49, 0, 0};
        const std::uint32_t th = rtcrypto::rt_hash(body, 3);
        rtcrypto::rc_encrypt(rc, th, body);
        const std::vector<std::uint8_t> single = {0x83, 6, 0, static_cast<std::uint8_t>(th), static_cast<std::uint8_t>(th >> 8),
                                                  static_cast<std::uint8_t>(th >> 16), static_cast<std::uint8_t>(th >> 24),
                                                  0xff, 0xff, body[0], body[1], body[2], body[3]};
        both.insert(both.end(), single.begin(), single.end());
    }
    out = s.feed(both);
    require(out.medius.size() == 2 && out.medius[0].type == mid::SessionBegin && out.medius[0].body == sb &&
                out.medius[1].type == 49 && out.medius[1].body.size() == 2,
            "encrypted 0x0b and 3 decrypt to the same Medius frames");
    // the echo and a server frame, sealed
    out = s.feed(encrypted_message(rtmsg::ClientEcho, {0xa5}, 3, rc));
    msgs = open_messages(out.to_client, rc);
    require(msgs.size() == 1 && msgs[0].type == rtmsg::ServerEcho && msgs[0].data == std::vector<std::uint8_t>{0xa5},
            "the echo answer is encrypted too");
    std::vector<std::uint8_t> resp(msize::SessionBeginResponse, 7);
    const auto sealed = s.seal(RtSession::from_server_frame(Frame{mid::SessionBeginResponse, resp}));
    msgs = open_messages(sealed, rc);
    require(msgs.size() == 1 && msgs[0].type == rtmsg::ServerApp && msgs[0].data[1] == mid::SessionBeginResponse &&
                std::equal(resp.begin(), resp.end(), msgs[0].data.begin() + 2),
            "a Medius response goes as 0x8a");
    // a tampered message is dropped
    auto bad = encrypted_message(rtmsg::ClientAppToServer, app, 3, rc);
    bad.back() ^= 1;
    out = s.feed(bad);
    require(out.medius.empty() && !out.log.empty(), "a message whose hash fails is dropped");

    // encrypt_replies off: the exchange still happens, the answers go plain
    RtSession p(4);
    p.set_security(server_key, false, [&] { return rc; });
    (void)p.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, client_pub, rtcrypto::kCtxRsa, rc, &server.n));
    out = p.feed(encrypted_message(rtmsg::ClientConnectTcp, connect, 3, rc));
    require(out.connected && out.to_client[0] == rtmsg::ServerConnectAccept, "plain replies when asked");
    // the wrong key: the hash of the client's key fails, the session closes with the reason
    RtSession w(5);
    w.set_security(std::make_shared<rtcrypto::RsaKey>(client));
    out = w.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, client_pub, rtcrypto::kCtxRsa, rc, &server.n));
    require(out.close && !w.secure(), "a key that is not the disc's is reported and the session closed");
    // no key at all: the old behaviour (the DISABLE_SECURITY patch path)
    RtSession none(6);
    out = none.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, client_pub, rtcrypto::kCtxRsa, rc, &server.n));
    require(out.close, "without original_rt_key an encrypting client is closed with the reason");
    RtSession none2(6);
    out = none2.feed(rt_message(rtmsg::ClientCryptKeyPublic, client_pub));
    require(out.close, "and so is a plain 0x12");
    // fuzz a keyed session after the exchange
    std::uint64_t seed = 777;
    for (int i = 0; i < 300; ++i) {
        RtSession f(1);
        f.set_security(server_key, true, [&] { return rc; });
        (void)f.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, client_pub, rtcrypto::kCtxRsa, rc, &server.n));
        std::vector<std::uint8_t> junk(seed % 200);
        for (auto& b : junk) b = static_cast<std::uint8_t>((seed = seed * 6364136223846793005ull + 1442695040888963407ull) >> 56);
        if (!junk.empty()) junk[0] |= 0x80;
        (void)f.feed(junk);
    }
}

void test_combat_ops_lobby() {
    using namespace sec_test;
    const auto server_key = std::make_shared<rtcrypto::RsaKey>(rtcrypto::parse_rsa_key(kServerKeyText));
    const auto client = rtcrypto::parse_rsa_key(kClientKeyText);
    rtcrypto::Block rc{};
    rc.fill(0x43);
    const auto public_frame = encrypted_message(0x12, {client.n.begin(), client.n.end()}, 7, rc, &server_key->n);
    const auto hello = rt_message(0x24, ExtWriter().u16(1).u16(113).u16(3).u16(0x600).u16(0x400).u16(1).u16(0).u32(0).bytes());
    RtSession invalid(1);
    invalid.set_security(server_key);
    auto bad = hello;
    bad[13] = 2;
    require(invalid.feed(bad).close, "Combat Ops refuses a hello without level one");
    RtSession plain(1);
    plain.set_security(server_key);
    plain.feed(hello);
    require(plain.feed(rt_message(0x12, client.n)).close, "Combat Ops refuses an unencrypted key exchange");

    ServerConfig cfg;
    cfg.original_port = 10071;
    cfg.usage_policy = "Test usage";
    Harness h(cfg);
    for (const int app : {21064, 21074}) {
        const std::uint32_t mas = app, mls = mas + 1;
        const auto connect = [&](RtSession& rt, std::uint32_t conn, const std::string& key) {
            rt.set_security(server_key, true, [&] { return rc; });
            const auto greeting = rt.feed(hello);
            require(greeting.to_client == std::vector<std::uint8_t>{0x25, 4, 0, 113, 0, 1, 0}, "RT 1.13 hello");
            require(!rt.feed(public_frame).close && rt.secure(), "Combat Ops uses the normal encrypted key exchange");
            std::vector<std::uint8_t> body(key.empty() ? 72 : 106);
            put_i32(body, 4, app);
            if (!key.empty()) put_str(body, 72, 17, key);
            const auto out = rt.feed(encrypted_message(0, body, 3, rc));
            const auto replies = open_messages(out.to_client, rc);
            require(out.connected && out.app_id == app && out.connect_session_key == key &&
                        replies.size() == 1 && replies[0].encrypted && replies[0].type == 7 &&
                        replies[0].data.size() == 24 && get_str(replies[0].data, 8, 16) == "127.0.0.1",
                    "Combat Ops connect accepts the application and waits for ready");
            h.connect_original(conn);
            require(h.server.accept_original_client(conn, app, rt.client_info(), out.connect_session_key), "SFCO route");
            const auto ready = open_messages(rt.feed(encrypted_message(0x21, {0, 0}, 3, rc)).to_client, rc);
            require(ready.size() == 1 && ready[0].type == 0x1a && ready[0].encrypted, "Combat Ops ready completes");
        };
        RtSession auth(1, 0x7f000001), lobby(2, 0x7f000001);
        connect(auth, mas, "");
        const auto unknown = auth.feed(encrypted_message(0x0b, {9, 99, 42, 43, 44}, 3, rc));
        require(unknown.medius.empty() && unknown.log.size() == 1 &&
                    unknown.log.front().ends_with("app channel 9 type 99 (no Medius registration)"),
                "unknown Combat Ops messages log only the channel and type, not the payload");
        const auto request_frame = [&](std::uint32_t conn, std::uint8_t channel, std::uint8_t id,
                                       std::size_t size, const std::string& key = "", int value = 0) {
            std::vector<std::uint8_t> body(size);
            put_str(body, 0, 21, "test");
            if (!key.empty()) put_str(body, 0x15, 17, key);
            if (size == 0x1a) put_i32(body, 0x16, 0x000a0001);
            if (id == 0xc8) put_i32(body, 0x18, 0x37c);
            if (id == 0x58) put_i32(body, 0x26, 4);
            if (value) put_i32(body, 0x28, value);
            body.insert(body.begin(), {channel, id});
            auto& rt = conn == mas ? auth : lobby;
            const auto out = rt.feed(encrypted_message(0x0b, body, 3, rc));
            require(!out.close && out.medius.size() == 1, "SFCO request decoded");
            h.server.on_frame(conn, out.medius.front());
        };
        request_frame(mas, 1, 0xc8, 0x24);
        require(h.inbox[mas].size() == 2 && h.inbox[mas][0].type == 0x41e && h.inbox[mas][1].type == 0x411,
                "web-disabled universe includes the page first");
        const auto page = h.take_one(mas, 0x41e).body;
        const auto universe = h.take_one(mas, 0x411);
        const auto wire = RtSession::from_server_frame(universe);
        require(page.size() == 23 && page[21] == 1 && page[22] == 0 && wire.size() == 695 && wire[3] == 4 &&
                    wire[4] == 0x11 && get_i32(universe.body, 0x19) == 0x37c && get_str(universe.body, 0xa1, 128) == "127.0.0.1" &&
                    get_i32(universe.body, 0x121) == 10071 && universe.body.back() == 1, "SFCO universe matches listener");
        request_frame(mas, 4, 0x27, 0x28);
        const auto key = get_str(h.take_one(mas, 4).body, 0x1c, 17);
        require(key.size() == 16, "SFCO issued session key");
        request_frame(mas, 4, 0x7b, 0x38, key);
        require(get_i32(h.take_one(mas, 0xa4).body, 0x18) == 0, "SFCO localization");
        h.send(mas, mid::GetPolicy, request::policy(key, false));
        require(get_str(h.take_one(mas, 0x48).body, 0x1c, 256) == cfg.usage_policy, "SFCO policy");
        request_frame(mas, 4, 0x58, 0x2e, key);
        const auto denial = h.take_one(mas, 0x459).body;
        require(denial.size() == 0xe1 && get_i32(denial, 0x15) < 0 && get_i32(denial, 0x35) < 0 &&
                    get_str(denial, 0x1d, 21) == "test", "unverified tickets fail closed");
        request_frame(mas, 4, 0x1f, 0x1a);
        require(get_i32(h.take_one(mas, 0xed).body, 0x18) < 0, "a ticket alone grants no lobby access");

        const auto name = "Player" + std::to_string(app);
        h.accounts.create(name, "pw", h.now);
        h.accounts.set_game_id(name, "sfco");
        h.send(mas, mid::AccountLogin, request::login(key, name, "wrong"));
        require(get_i32(h.take_one(mas, 8).body, 0x18) == status::InvalidPassword, "SFCO requires account credentials");
        h.send(mas, mid::AccountLogin, request::login(key, name, "pw"));
        const auto login = h.take_one(mas, 8).body;
        require(get_i32(login, 0x18) == 0 && get_i32(login, 0x40) == 10071 && get_str(login, 0xa0, 17) == key,
                "existing account login returns the MLS address and session");
        h.server.on_disconnect(mas);
        h.connect_original(mas + 2);
        require(!h.server.accept_original_client(mas + 2, app == 21064 ? 21074 : 21064, "", key),
                "a different application cannot claim the session");
        h.server.on_disconnect(mas + 2);
        connect(lobby, mls, key);
        require(h.inbox[mls].empty(), "no PS2 hardware probes during PSP resume");
        request_frame(mls, 4, 0x1f, 0x1a);
        const auto channel = h.take_one(mls, 0xed).body;
        const auto world = get_i32(channel, 0x1c);
        require(channel.size() == 0x84 && world > 0 && get_str(channel, 0x40, 64) == "Combat Ops" && channel[0x80],
                "one discoverable Combat Ops channel");
        request_frame(mls, 1, 0x25, 0x4c, key, world);
        const auto joined = h.take_one(mls, 0x26).body;
        require(get_i32(joined, 0x18) == 0 && get_i32(joined, 0x34) == 10071 && get_i32(joined, 0x50) == world,
                "Combat Ops channel join");
        request_frame(mls, 1, 0x2d, 0x2c, key, world);
        const auto roster = h.take(mls, 0x2e);
        require(roster.size() == (app == 21064 ? 1u : 2u) && roster.back().body[0x148] &&
                    std::any_of(roster.begin(), roster.end(), [&](const Frame& row) {
                        return row.body.size() == 0x14c && get_str(row.body, 0x24, 32) == name;
                    }), "both regions share the authenticated roster after MLS reconnect");
        const auto check_empty = [&](std::uint8_t channel_id, std::uint8_t id, std::size_t size,
                                     std::uint16_t answer, std::size_t length, std::size_t end) {
            request_frame(mls, channel_id, id, size, size >= 0x26 ? key : "");
            const auto row = h.take_one(mls, answer).body;
            require(row.size() == length && get_i32(row, answer == 0x477 ? 0x15 : 0x18) == 1 && row[end] == 1,
                    "empty SFCO list terminates");
        };
        check_empty(4, 0x37, 0x1a, 0x438, 0x1a4, 0x1a0);
        check_empty(1, 0xd6, 0x15, 0xd7, 0xd0, 0xcc);
        check_empty(4, 8, 0x15, mid::GetBuddyInvitationsResponse, 0x48, 0x44);
        check_empty(1, 0xc0, 0x26, 0xc1, 0x48, 0x44);
        check_empty(1, 0x7c, 0x30, 0x7d, 0x170, 0x16c);
        check_empty(1, 0x64, 0x30, 0x65, 0x118, 0x114);
        check_empty(1, 0x6c, 0x34, 0x477, 0xea, 0xe9);
    }
}

void test_uya_transport_probe() {
    using namespace sec_test;
    const auto server = std::make_shared<rtcrypto::RsaKey>(rtcrypto::parse_rsa_key(kServerKeyText));
    const auto client = rtcrypto::parse_rsa_key(kClientKeyText);
    rtcrypto::Block rc{};
    rc.fill(0x43);
    const auto public_frame = encrypted_message(rtmsg::ClientCryptKeyPublic, {client.n.begin(), client.n.end()},
                                                rtcrypto::kCtxRsa, rc, &server->n);
    const auto make_connect = [](std::uint16_t app, std::uint8_t version = 1) {
        std::vector<std::uint8_t> body = {1, 8, version, 1, 0, static_cast<std::uint8_t>(app),
                                          static_cast<std::uint8_t>(app >> 8), 0, 0};
        body.resize(73);
        return body;
    };
    for (const auto app : {10684, 10683, 10411}) {
        RtSession probe(0, RtSession::TransportProbe{0xc0000207});
        probe.set_security(server, true, [&] { return rc; });
        const auto key = probe.feed(public_frame);
        require(probe.secure() && !key.close, "UYA probe takes an RSA-encrypted key");
        const auto connect = probe.feed(encrypted_message(rtmsg::ClientConnectTcp, make_connect(app), 3, rc));
        if (app == 10411) {
            require(connect.close && !connect.connected && connect.to_client.empty(), "UYA probe refuses Omega Strain");
            continue;
        }
        require(connect.connected && connect.app_id == app && connect.medius.empty() && !connect.close,
                "UYA probe accepts only the transport for a UYA region");
        const auto messages = open_messages(connect.to_client, rc);
        std::vector<std::uint8_t> accept = {1, 8, 0x10, 0, 0, 1, 0, '1', '9', '2', '.', '0', '.', '2', '.', '7'};
        accept.resize(23);
        require(messages.size() == 3 && messages[0].encrypted && messages[0].type == 0x14 &&
                    messages[0].data == std::vector<std::uint8_t>(rc.begin(), rc.end()) &&
                    messages[1].encrypted && messages[1].type == 0x07 && messages[1].data == accept &&
                    messages[2].encrypted && messages[2].type == 0x1a &&
                    messages[2].data == std::vector<std::uint8_t>{1, 0},
                "UYA legacy game-key, accept, and complete have the reference wire layout");
        const auto ready = probe.feed(encrypted_message(0x21, {0, 0, 0, 0, 0}, 3, rc));
        const auto ready_messages = open_messages(ready.to_client, rc);
        require(ready_messages.size() == 1 && ready_messages[0].type == 0x1a, "legacy ready also receives complete");
        const auto app_frame = probe.feed(encrypted_message(rtmsg::ClientAppToServer, {1, 18, 'p', 'w'}, 3, rc));
        require(app_frame.close && app_frame.medius.empty() && app_frame.to_client.empty() && app_frame.log.size() == 1 &&
                    app_frame.log[0].find("class 1, ID 18") != std::string::npos,
                "the probe reports only application metadata and never forwards application traffic");
    }
    RtSession plain(0, RtSession::TransportProbe{0xc0000207});
    plain.set_security(server, true, [&] { return rc; });
    const auto out = plain.feed(rt_message(rtmsg::ClientConnectTcp, make_connect(10684)));
    require(out.close && !out.connected && out.to_client.empty(), "UYA probe requires the negotiated cipher");

    for (const auto app : {10411, 10414, 10412, 10794, 10684, 10683, 10685}) {
        RtSession probe(3, RtSession::TransportProbe{0xc0000207, true});
        probe.set_security(server, true, [&] { return rc; });
        require(!probe.feed(std::span(public_frame).first(2)).close && !probe.secure(), "wait for complete RT key header");
        require(!probe.feed(std::span(public_frame).subspan(2)).close && probe.secure(), "shared encrypted key exchange");
        const bool legacy_uya = app == 10684 || app == 10683;
        const auto connect = probe.feed(encrypted_message(rtmsg::ClientConnectTcp,
                                                           make_connect(app, legacy_uya ? 1 : 0x84), 3, rc));
        if (app == 10685) {
            require(connect.close && !connect.connected && connect.to_client.empty(), "shared probe rejects unknown application");
            continue;
        }
        require(connect.connected && connect.app_id == app && !connect.close, "shared transport selects declared application");
        const auto replies = open_messages(connect.to_client, rc);
        const auto accept = legacy_uya ? 1u : 0u;
        require(replies.size() == accept + 2 && replies[accept].type == rtmsg::ServerConnectAccept &&
                    replies[accept].data[2] == (legacy_uya ? 0x10 : 0x84) &&
                    (!legacy_uya || replies[0].type == rtmsg::ServerCryptKeyGame) &&
                    replies.back().type == rtmsg::ServerConnectComplete,
                "shared listener acknowledges with the selected game's wire dialect");
        const auto app_frame = probe.feed(encrypted_message(rtmsg::ClientAppToServer, {1, 7, 'p', 'w'}, 3, rc));
        require(app_frame.close && app_frame.medius.empty() && app_frame.to_client.empty(),
                "neither shared probe route forwards account authentication");
    }
}

// 134on5 (online_dns.hpp): the optional DNS responder and its forwarder.
void test_dns_responder() {
    DnsResponder dns;
    dns.add(kMasHostName, 0x0a010203u);
    for (const char* n : kDnasHostNames) dns.add(n, 0x0a010204u);
    for (const char* n : kOutbreakHostNames) dns.add(n, 0x0a010203u);
    dns.add("*.example.test", 0x0a010205u);
    auto r = dns.handle(dns_query(0x1234, "syphonfilter-prod.pdonline.scea.com"), false);
    int rcode = -1;
    require(r.kind == DnsResponder::Kind::Answer && r.reply[0] == 0x12 && r.reply[1] == 0x34 &&
                dns_first_a(r.reply, &rcode) == 0x0a010203u && rcode == 0,
            "the MAS name answers with the server's address");
    r = dns.handle(dns_query(1, "GATE1.US.DNAS.PLAYSTATION.ORG."), false);
    require(r.kind == DnsResponder::Kind::Answer && dns_first_a(r.reply) == 0x0a010204u, "a DNAS name, any case");
    for (const char* ob_host : {
             "app01.reo.capcom.sf.yav4.com",
             "snap01.reo.capcom.sf.yav4.com",
             "snap01.capcom.client.sf.yav4.com",
             "regweb.reo.capcom.sf.yav4.com",
             "www01.kddi-mmbb.jp",
             "kddi-mmbb.jp",
         }) {
        const auto obr = dns.handle(dns_query(0x22, ob_host), false);
        require(obr.kind == DnsResponder::Kind::Answer && dns_first_a(obr.reply, &rcode) == 0x0a010203u && rcode == 0,
                std::string("Outbreak DNS host answers with public IP: ") + ob_host);
    }
    {
        ServerConfig ob_cfg;
        require(ob_cfg.umbrellanet_state_file == "umbrellanet_state.json" &&
                    ob_cfg.umbrellanet_rankings_file == "umbrellanet_rankings.json" &&
                    !ob_cfg.umbrellanet_verbose_wire_log &&
                    ob_cfg.umbrellanet_https_port == 0,
                "UmbrellaNet defaults enable persistent state/rankings files and quiet wire logs");
        parse_server_config(
            "umbrellanet_http_port=10088\n"
            "umbrellanet_https_port=8445\n"
            "umbrellanet_tls_cert=/etc/omega/unet.crt\n"
            "umbrellanet_tls_key=/etc/omega/unet.key\n"
            "umbrellanet_state_file=/var/lib/omega_server/umbrellanet_state.json\n"
            "umbrellanet_rankings_file=/var/lib/omega_server/umbrellanet_rankings.json\n"
            "umbrellanet_f1_patch_file=/var/lib/omega_server/reobf1_v101.bin\n"
            "umbrellanet_verbose_wire_log=1\n",
            ob_cfg);
        require(ob_cfg.umbrellanet_http_port == 10088 &&
                    ob_cfg.umbrellanet_https_port == 8445 &&
                    ob_cfg.umbrellanet_tls_cert == "/etc/omega/unet.crt" &&
                    ob_cfg.umbrellanet_tls_key == "/etc/omega/unet.key" &&
                    ob_cfg.umbrellanet_state_file == "/var/lib/omega_server/umbrellanet_state.json" &&
                    ob_cfg.umbrellanet_rankings_file == "/var/lib/omega_server/umbrellanet_rankings.json" &&
                    ob_cfg.umbrellanet_f1_patch_file == "/var/lib/omega_server/reobf1_v101.bin" &&
                    ob_cfg.umbrellanet_verbose_wire_log,
                "parse_server_config parses all UmbrellaNet 61eebbe TLS/persistence/patch keys");

        Harness ob_h;
        require(ob_h.server.register_or_verify_outbreak_account("KevinRPD@cui-auth", "", true),
                "SNAP auto-registration strips @cui-auth realm and succeeds");
        const Account* kevin = ob_h.accounts.find("KevinRPD");
        require(kevin && kevin->game_id == "reobf1" &&
                    ob_h.accounts.check("KevinRPD", "outbreak_auto", ob_h.now) == CheckResult::WrongPassword &&
                    !kevin->can_access_game("sfos", true),
                "SNAP auto-registered Outbreak account is scoped to reobf1 and has no predictable placeholder password");
        require(ob_h.server.register_or_verify_outbreak_account("KevinRPD", "jp-crs-pass", true),
                "existing non-banned Outbreak account passes OpenMedius gate for WorldState verifier check");
        require(ob_h.server.admin_command("ban KevinRPD 2h Outbreak griefing", "console").find("banned KevinRPD") != std::string::npos,
                "ban Outbreak account in OpenMedius");
        require(!ob_h.server.register_or_verify_outbreak_account("KevinRPD@cee-auth", "", true) &&
                    !ob_h.server.register_or_verify_outbreak_account("KevinRPD", "jp-crs-pass", false),
                "OpenMedius ban blocks Outbreak SNAP (@cee-auth) and CRS/regweb logins");
    }
    r = dns.handle(dns_query(2, "a.b.example.test"), false);
    require(dns_first_a(r.reply) == 0x0a010205u, "a wildcard entry");
    require(dns.handle(dns_query(2, "example.test"), false).kind == DnsResponder::Kind::Refuse, "the wildcard is below its suffix");
    r = dns.handle(dns_query(3, kMasHostName, 28), false);
    require(r.kind == DnsResponder::Kind::Answer && !dns_first_a(r.reply, &rcode) && rcode == 0,
            "another type for our name: an empty NOERROR answer");
    r = dns.handle(dns_query(4, "www.google.com"), false);
    require(r.kind == DnsResponder::Kind::Refuse && !dns_first_a(r.reply, &rcode) && rcode == 5, "a foreign name is refused");
    require(dns.handle(dns_query(4, "www.google.com"), true).kind == DnsResponder::Kind::Forward,
            "or forwarded when an upstream is set");
    auto response = dns_query(5, kMasHostName);
    response[2] |= 0x80;
    require(dns.handle(response, false).kind == DnsResponder::Kind::Ignore, "a response datagram is ignored");
    require(dns.handle(std::vector<std::uint8_t>(5, 0), false).kind == DnsResponder::Kind::Ignore, "a short datagram is ignored");
    // the forwarder
    DnsForwarder fw(1000);
    const auto q = dns_query(0xbeef, "www.google.com");
    const auto up = fw.outgoing(q, 0xc0a80002u, 5353, 0);
    require(up.size() == q.size() && fw.pending() == 1, "the query goes upstream");
    auto answer = up;
    answer[2] |= 0x80;
    auto back = fw.incoming(answer, 10);
    require(back && back->ip == 0xc0a80002u && back->port == 5353 && back->reply[0] == 0xbe && back->reply[1] == 0xef,
            "the answer returns to its asker with the asker's id");
    require(!fw.incoming(answer, 20), "only once");
    (void)fw.outgoing(q, 1, 1, 0);
    (void)fw.outgoing(q, 1, 1, 5000);
    require(fw.pending() == 1, "an unanswered query expires");
    // fuzz
    std::uint64_t seed = 99;
    for (int i = 0; i < 3000; ++i) {
        std::vector<std::uint8_t> junk(seed % 80);
        for (auto& b : junk) b = static_cast<std::uint8_t>((seed = seed * 6364136223846793005ull + 1442695040888963407ull) >> 56);
        if (junk.size() > 5) junk[4] = 0, junk[5] = 1;
        (void)dns.handle(junk, i & 1);
        (void)dns_first_a(junk);
    }
}

// 133on1 (ONLINE.md §8.4): the original client's SCE-RT layer (online_rt.hpp) and the MAS -> MLS resume.
void test_original_wire() {
    RtSession rt(7);
    // the client's connect (0x002fea88): 1.8.0x84, target 0, software id, 64 zero bytes, 4 bytes of data
    std::vector<std::uint8_t> connect = {1, 8, 0x84, 0, 0, 0xab, 0x28, 0, 0};
    connect.resize(9 + 64, 0);
    connect.insert(connect.end(), {0xde, 0xad, 0xbe, 0xef});
    auto bytes = rt_message(rtmsg::ClientConnectTcp, connect);
    // split across two reads
    auto out = rt.feed(std::span<const std::uint8_t>(bytes.data(), 5));
    require(out.to_client.empty() && !rt.connected(), "a partial RT message waits");
    out = rt.feed(std::span<const std::uint8_t>(bytes.data() + 5, bytes.size() - 5));
    require(out.connected && rt.connected() && out.app_id == 10411, "the split connect supplies the software ID");
    const auto& w = out.to_client;
    require(w.size() == 3 + 23 + 3 + 2 && w[0] == rtmsg::ServerConnectAccept && w[1] == 23 && w[2] == 0 && w[3] != 0 &&
                w[4] >= 7 && w[6] == 7 && w[7] == 0 && w[26] == rtmsg::ServerConnectComplete && w[27] == 2,
            "type 7 (b0 != 0, b1 >= 7 as 0x003017b0 needs, the client index) then type 26");
    // an app message: channel 1, SessionBegin (27)
    std::vector<std::uint8_t> app = {rtmsg::kMediusChannel, static_cast<std::uint8_t>(mid::SessionBegin)};
    const auto sb = request::session_begin("sb");
    app.insert(app.end(), sb.begin(), sb.end());
    const auto app_bytes = rt_message(rtmsg::ClientAppToServer, app);
    {
        RtSession pending(1);
        auto early = pending.feed(app_bytes);
        require(early.medius.empty() && !early.log.empty(), "Medius is not dispatched before an RT connect");
        const auto truncated = pending.feed(rt_message(rtmsg::ClientConnectTcp, std::span(connect).first(8)));
        require(truncated.close && !truncated.connected && truncated.to_client.empty(),
                "an incomplete RT connect cannot enter a default game's protocol");
    }
    const auto both = [&] {
        auto v = app_bytes;
        const auto t = rt_message(rtmsg::ClientAppSingle, std::vector<std::uint8_t>{0xff, 0xff, 1, 49, 0, 0});
        v.insert(v.end(), t.begin(), t.end());
        return v;
    }();
    out = rt.feed(both);
    require(out.medius.size() == 2 && out.medius[0].type == mid::SessionBegin && out.medius[0].body == sb &&
                out.medius[1].type == 49 && out.medius[1].body.size() == 2,
            "types 0x0b and 3 carry [channel 1][Medius id][struct]");
    // 134on5: an encrypted message is [type|0x80][u16 data length][u32 hash][data]; a context this session holds no
    // key for (3 before any key exchange) is logged and dropped
    out = rt.feed(std::vector<std::uint8_t>{0x80 | rtmsg::ClientAppToServer, 2, 0, 0x11, 0x22, 0x33, 0x60, 1, 2});
    require(out.medius.empty() && !out.log.empty() && !out.close, "an encrypted message without its key is logged and dropped");
    out = rt.feed(bytes);
    require(out.close && !out.connected && out.to_client.empty(), "a second connect cannot change the RT identity");
    RtSession keyed(1);
    out = keyed.feed(rt_message(rtmsg::ClientCryptKeyPublic, std::vector<std::uint8_t>(64, 1)));
    require(out.close, "a client that sends its RSA key (security on) is closed with the reason");
    // server -> client
    std::vector<std::uint8_t> resp(msize::SessionBeginResponse, 0);
    auto wrapped = RtSession::from_server_frame(Frame{mid::SessionBeginResponse, resp});
    require(wrapped.size() == 3 + 2 + resp.size() && wrapped[0] == rtmsg::ServerApp && wrapped[3] == 1 &&
                wrapped[4] == mid::SessionBeginResponse,
            "a Medius response as type 10 [1][id][struct]");
    wrapped = RtSession::from_server_frame(Frame{rt::SystemMessage, encode_system_message(0, 2, 1, "x")});
    require(wrapped.size() == 3 + 5 && wrapped[0] == rtmsg::ServerSystemMessage, "the system message as type 28");
    require(RtSession::from_server_frame(Frame{ext::Notice, {1}}).empty(), "no extension on the original wire");
    std::string note;
    // 134on4: a class-4 registration goes as channel 4 and its per-class index (GetBuddyInvitationsResponse 262 =
    // RegisterPackets' class-4 entry 9); an id past the 270 registrations is not sent (noted).
    wrapped = RtSession::from_server_frame(Frame{mid::GetBuddyInvitationsResponse, resp}, &note);
    require(wrapped.size() == 3 + 2 + resp.size() && wrapped[3] == 4 && wrapped[4] == 9 && note.empty(),
            "262 goes as channel 4, sub-type 9");
    require(RtSession::from_server_frame(Frame{static_cast<std::uint16_t>(mid::kClass4Base + mid::kClass4Count), resp},
                                         &note).empty() && !note.empty(),
            "an id past the registrations is not sent (noted)");
    // fuzz the session
    std::uint64_t seed = 12345;
    for (int i = 0; i < 2000; ++i) {
        RtSession f(1);
        std::vector<std::uint8_t> junk(seed % 300);
        for (auto& b : junk) b = static_cast<std::uint8_t>((seed = seed * 6364136223846793005ull + 1442695040888963407ull) >> 56);
        (void)f.feed(junk);
    }
    // the MAS -> MLS resume: an original login, its connection closed, a new one carrying its SessionKey
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    Harness h(cfg);
    {
        // Both Up Your Arsenal regions (10684 NTSC-U/C and 10683 PAL) are accepted natively on the original listener,
        // whereas an unimplemented app ID (e.g. 99999) is refused.
        h.server.find_game_module_mutable("rcuya")->status = "online";
        for (const std::int32_t app_id : {10684, 10683}) {
            RtSession uya(1);
            put_i32(connect, 5, app_id);
            auto req = rt_message(rtmsg::ClientConnectTcp, connect);
            req.insert(req.end(), app_bytes.begin(), app_bytes.end());
            const auto reply = uya.feed(req);
            const auto conn = static_cast<std::uint32_t>(app_id);
            h.connect_original(conn);
            require(reply.connected && reply.app_id == app_id &&
                        h.server.accept_original_client(conn, reply.app_id, uya.client_info()),
                    "both Up Your Arsenal regions are accepted natively on the original listener");
            for (const auto& frame : reply.medius) h.server.on_frame(conn, frame);
            require(!h.take(conn, mid::SessionBeginResponse).empty(), "a native UYA client begins a Medius session");
            h.server.on_disconnect(conn);
        }
        {
            RtSession unimplemented(1);
            put_i32(connect, 5, 10472);
            auto req = rt_message(rtmsg::ClientConnectTcp, connect);
            req.insert(req.end(), app_bytes.begin(), app_bytes.end());
            const auto reply = unimplemented.feed(req);
            const std::uint32_t conn = 10472;
            h.connect_original(conn);
            require(reply.connected && !h.server.accept_original_client(conn, reply.app_id, unimplemented.client_info()),
                    "unimplemented app ID is refused on the original listener");
            for (const auto& frame : reply.medius) h.server.on_frame(conn, frame);
            require(h.take(conn, mid::SessionBeginResponse).empty(), "a refused client cannot begin a Medius session");
        }
    }
    h.connect_original(1);
    std::uint32_t id = 0;
    h.create(1, h.begin(1), "Ps2Agent", "pw");
    h.inbox.clear();
    h.send(1, mid::SessionBegin, request::session_begin("sb"));
    const std::string key = get_str(h.take_one(1, mid::SessionBeginResponse).body, kSessionKeyOffset, kSessionKeyLength);
    h.send(1, mid::GetPolicy, request::policy(key, false));
    h.send(1, mid::GetPolicy, request::policy(key, true));
    h.send(1, mid::AccountLogin, request::login(key, "Ps2Agent", "pw"));
    const auto login = h.take_one(1, mid::AccountLoginResponse);
    id = static_cast<std::uint32_t>(get_i32(login.body, 0x1c));
    require(get_i32(login.body, kStatusOffset) == 0, "the original logs in");
    bool port_seen = false;
    for (std::size_t o = 0x28; o + 2 <= login.body.size(); ++o)
        if (login.body[o] == (10075 & 0xff) && login.body[o + 1] == (10075 >> 8)) port_seen = true;
    require(port_seen, "its ConnectInfo names the original port");
    h.server.on_disconnect(1);
    h.connect_original(2);
    h.send(2, mid::GetAccountStats, request::get_account_stats(key, static_cast<std::int32_t>(id)));
    const auto stats = h.take_one(2, mid::GetAccountStatsResponse);
    require(get_i32(stats.body, kStatusOffset) != status::WMError, "the new connection resumed the login");
    h.connect_original(3);
    h.send(3, mid::GetAccountStats, request::get_account_stats("0123456789abcdef", static_cast<std::int32_t>(id)));
    require(get_i32(h.take_one(3, mid::GetAccountStatsResponse).body, kStatusOffset) == status::WMError,
            "another key resumes nothing");
}

// 134on4 (ONLINE.md §8.5): the retail client's connect, region list, login and MLS move on the original wire, each
// request built as bytes from the decomp's layouts (the API's NetSendMessage size, the SFOLobby code that fills it).
void test_original_connect_flow() {
    // -- the RT layer: the bytes the retail disc sent in the first PCSX2 run (server.log of 2026-11-01).
    RtSession rt(1);
    std::vector<std::uint8_t> connect = {1, 8, 0x84, 1, 0, 0xab, 0x28, 0, 0};
    connect.resize(9 + 64, 0);
    auto out = rt.feed(rt_message(rtmsg::ClientConnectTcp, connect));
    require(out.connected, "connect accepted");
    // "0b 1e 00 01 03 31 00 ... 01 00 00 00": channel 1, registration 3 = SessionBegin (MediusSessionBegin 0x00469000,
    // 0x1c bytes: MessageID "1", ConnectionClass 1 at +0x18, SFOLobby_SessionBeginRequest 0x0044cbe0).
    std::vector<std::uint8_t> logged = {0x0b, 0x1e, 0x00, 0x01, 0x03, 0x31};
    logged.resize(3 + 0x1e, 0);
    logged[3 + 2 + 0x18] = 1;
    out = rt.feed(logged);
    require(out.medius.size() == 1 && out.medius[0].type == mid::MediusSessionBegin &&
                out.medius[0].body.size() == msize::MediusSessionBegin && out.medius[0].body[0] == '1' &&
                get_i32(out.medius[0].body, 0x18) == 1,
            "the logged first app message is SessionBegin (3, 0x1c bytes)");
    // the keep-alive "05 01 00 a5" (0x002fddf0) is answered with type 5 and the same byte (0x002ff760)
    out = rt.feed(std::vector<std::uint8_t>{0x05, 0x01, 0x00, 0xa5});
    require(out.to_client == std::vector<std::uint8_t>({0x05, 0x01, 0x00, 0xa5}) && out.medius.empty() && !out.close,
            "the RT echo is answered");
    // class 4: DnasSignature (MediusDnasSignature 0x004691d8: NetSendMessage(.., 4, entry 10, 0x50, ..))
    std::vector<std::uint8_t> dnas = {4, 10};
    dnas.resize(2 + msize::DnasSignature, 0);
    dnas[2] = '1';
    out = rt.feed(rt_message(rtmsg::ClientAppToServer, dnas));
    require(out.medius.size() == 1 && out.medius[0].type == mid::DnasSignature &&
                out.medius[0].body.size() == msize::DnasSignature,
            "channel 4 entry 10 is DnasSignature (263)");
    out = rt.feed(rt_message(rtmsg::ClientAppToServer, std::vector<std::uint8_t>{4, 17, 0}));
    require(out.medius.empty() && !out.log.empty(), "a class-4 index past its 17 entries is logged, not served");
    out = rt.feed(std::vector<std::uint8_t>{0x01, 0x00, 0x00});
    require(out.close && !out.log.empty(), "type 1, the client's disconnect, closes the session");

    // -- the server: SFOLobby_ConnectUniverse 0x00442b50 (Authenticate + region list), the GUI's policy pages, the
    // login (ACNTLOGN) and the MLS move, on an original session.
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    cfg.server_name = "Omega Lobby";
    Harness h(cfg);
    h.connect_original(1);
    auto mk = [](std::size_t size, const std::string& message_id, const std::string& key = "") {
        std::vector<std::uint8_t> b(size, 0);
        put_str(b, 0, 21, message_id);
        if (!key.empty()) put_str(b, 0x15, 17, key);
        return b;
    };
    std::vector<std::uint8_t> sb = mk(0x1c, "1");
    put_i32(sb, 0x18, 1);
    h.send(1, mid::MediusSessionBegin, sb);
    const Frame sbr = h.take_one(1, mid::MediusSessionBeginResponse);
    const std::string key = get_str(sbr.body, 0x1c, 17);
    require(sbr.body.size() == 0x30 && get_i32(sbr.body, 0x18) == 0 && key.size() == 16 && sbr.body[0] == '1',
            "SessionBeginResponse (4): 0x30 bytes, status +18 = 0, SessionKey +1c (handler 0x0046c8b0)");
    h.send(1, mid::DnasSignature, mk(0x50, "1", key));
    require(h.inbox[1].empty(), "the DNAS signature post has no answer");
    h.send(1, mid::SessionBegin, mk(0x26, "1", key));  // registration 27 = GetMyIP (SFOLobby_GetMyIP 0x0044c620)
    const Frame ip = h.take_one(1, mid::SessionBeginResponse);
    require(ip.body.size() == 0x30 && get_str(ip.body, 0x15, 0x2c - 0x15) == "127.0.0.1" && get_i32(ip.body, 0x2c) == 0,
            "GetMyIPResponse (28): the address at +15, status +2c (SFOLobby_Callback_GetMyIP 0x00446d00)");
    std::vector<std::uint8_t> loc = mk(0x30, "1", key);  // 0044d3d0: CharacterEncoding 2, Language
    put_i32(loc, 0x28, 2);
    put_i32(loc, 0x2c, 1);
    h.send(1, mid::SetLocalizationParams, loc);
    require(get_i32(h.take_one(1, mid::SetLocalizationParamsResponse).body, 0x18) == 0, "SetLocalizationParams (163 -> 164)");
    h.send(1, mid::GetLocations, mk(0x26, "1", key));  // SFOLobby_ServerMuisGetRegionList 0x00442d80
    const auto regions = h.take(1, mid::GetLocationsResponse);
    static constexpr const char* kExpectedRegions[8] = {
        "USA",
        "EUROPE",
        "ASIA",
        "USA (CHEATS ALLOWED)",
        "EUROPE (CHEATS ALLOWED)",
        "ASIA (CHEATS ALLOWED)",
        "EXPERIMENTAL",
        "FUNTUNA / OPENTUNA",
    };
    require(regions.size() == 8, "the region list (141): 8 rows (USA, EUROPE, ASIA + CHEATS ALLOWED variants + EXPERIMENTAL + FUNTUNA)");
    for (std::size_t i = 0; i < 8; ++i) {
        require(regions[i].body.size() == 0x64 &&
                    get_i32(regions[i].body, 0x18) == static_cast<std::int32_t>(i + 1) &&
                    get_str(regions[i].body, 0x1c, 64) == kExpectedRegions[i] &&
                    get_i32(regions[i].body, 0x5c) == 0 &&
                    regions[i].body[0x60] == (i + 1 == 8 ? 1 : 0),
                "GetLocations row " + std::to_string(i + 1) + ": LocationID +18, name +1c, status +5c 0, EndOfList +60 (0x00446ea0)");
        require(std::string_view(OmegaServer::location_name(static_cast<std::int32_t>(i + 1))) == kExpectedRegions[i],
                "OmegaServer::location_name matches region " + std::to_string(i + 1));
    }
    h.server.manage_sfos_region(7, "disable", "test");
    h.send(1, mid::GetLocations, mk(0x26, "1", key));
    const auto regions_disabled = h.take(1, mid::GetLocationsResponse);
    require(regions_disabled.size() == 7 && regions_disabled.back().body[0x60] == 1,
            "disabling EXPERIMENTAL hides region 7 from GetLocations and marks last row EndOfList");
    h.server.manage_sfos_region(7, "enable", "test");
    require(std::string_view(OmegaServer::location_name(99)) == "USA", "unknown location_id defaults to USA");
    for (std::int32_t loc_id : {99, 2, 3, 4, 5, 6, 7, 1}) {
        std::vector<std::uint8_t> pick = mk(0x2c, "1", key);  // SFOLobby_RegionSelect 0x00442840
        put_i32(pick, 0x28, loc_id);
        h.send(1, mid::PickLocation, pick);
        const Frame picked = h.take_one(1, mid::PickLocationResponse);
        require(picked.body.size() == 0x1c && get_i32(picked.body, 0x18) == status::Success,
                "PickLocation (142 -> 143, 0x1c)");
    }
    // GuiOnlineConnect_DnasRetry 0x0029d390 -> Start: announcements, usage policy, privacy policy
    h.send(1, mid::GetAnnouncements, mk(0x2c, "", key));
    for (const auto& f : h.take(1, mid::GetAnnouncementsResponse))
        require(f.body.size() == msize::GetAnnouncementsResponse, "GetAnnouncementsResponse is 0x40c bytes");
    std::vector<std::uint8_t> usage = mk(0x2c, "USAGE", key), privacy = mk(0x2c, "PRIVACY", key);
    put_i32(privacy, 0x28, 1);
    h.send(1, mid::GetPolicy, usage);
    h.send(1, mid::GetPolicy, privacy);
    const auto pol = h.take(1, mid::GetPolicyResponse);
    require(!pol.empty() && pol.back().body.size() == 0x120 && pol.back().body[0x11c] == 1 &&
                get_str(pol.back().body, 0, 21) == "PRIVACY",
            "GetPolicyResponse (72): 0x120 bytes, the echoed MessageID, EndOfText +11c");
    // ACNTLOGN: AccountRegistration (0x6c: name +2c, password +4c), AccountLogin (0x66: name +26, password +46)
    std::vector<std::uint8_t> reg = mk(0x6c, "1", key);
    put_str(reg, 0x2c, 32, "Ps2Retail");
    put_str(reg, 0x4c, 32, "pw");
    h.send(1, mid::AccountRegistration, reg);
    const Frame regr = h.take_one(1, mid::AccountRegistrationResponse);
    require(regr.body.size() == 0x20 && get_i32(regr.body, 0x18) == 0, "AccountRegistration (9 -> 10)");
    std::vector<std::uint8_t> login = mk(0x66, "1", key);
    put_str(login, 0x26, 32, "Ps2Retail");
    put_str(login, 0x46, 32, "pw");
    h.send(1, mid::AccountLogin, login);
    const Frame lr = h.take_one(1, mid::AccountLoginResponse);
    const std::int32_t account = get_i32(lr.body, 0x1c);
    require(lr.body.size() == 0xc4 && get_i32(lr.body, 0x18) == 0 && account > 0, "AccountLogin (7 -> 8, 0xc4)");
    // the MLS move (0044ce60) while the MAS connection is still open: UpdateUserState (0x18: key +0, state 1 +14)
    h.connect_original(2);
    std::vector<std::uint8_t> state(0x18, 0);
    put_str(state, 0, 17, key);
    put_i32(state, 0x14, 1);
    h.send(2, mid::UpdateUserState, state);
    require(h.inbox[2].empty(), "UpdateUserState has no answer");
    std::vector<std::uint8_t> info = mk(0x2c, "1", key);  // SFOLobby_GetAgentDetails: PlayerInfo (49), account +28
    put_i32(info, 0x28, account);
    h.send(2, mid::GetAccountStats, info);
    const Frame ir = h.take_one(2, mid::GetAccountStatsResponse);
    require(ir.body.size() == 0x148 && get_i32(ir.body, 0x18) != status::WMError,
            "the MLS connection took the login over by its SessionKey");
    h.server.on_disconnect(1);
    h.send(2, mid::GetAccountStats, info);
    require(get_i32(h.take_one(2, mid::GetAccountStatsResponse).body, 0x18) != status::WMError,
            "and keeps it when the MAS connection closes");
    // MediusJoinGame 0x00469c10 sends registration 243 (0xc4: world id +28)
    std::vector<std::uint8_t> join = mk(0xc4, "1", key);
    put_i32(join, 0x28, 999);
    put_i32(join, 0x50, 2);
    h.send(2, mid::JoinGameRequest, join);
    require(h.take_one(2, mid::JoinGameResponse).body.size() == msize::JoinGameResponse, "243 is served as JoinGame (-> 36)");
    // SessionEnd (5 -> 6, 0x1c)
    h.send(2, mid::SessionEnd, mk(0x26, "1", key));
    const Frame se = h.take_one(2, mid::SessionEndResponse);
    require(se.body.size() == 0x1c && get_i32(se.body, 0x18) == 0, "SessionEnd (5 -> 6)");
    // a port session's 27 is still the port's session start (PORT-ONLY)
    h.connect(3, Platform::Pc);
    require(h.begin(3).size() == 16, "the port's own 27 still starts a session");
}

// 134on4 batch 2: an original request as the decomp's API fills it (MessageID, SessionKey +0x15).
std::vector<std::uint8_t> original_request(std::size_t size, const std::string& message_id, const std::string& key) {
    std::vector<std::uint8_t> b(size, 0);
    put_str(b, 0, 21, message_id);
    if (!key.empty()) put_str(b, 0x15, 17, key);
    return b;
}

void test_combat_ops_games() {
    for (const auto app : {21064, 21074}) {
        Harness h;
        const auto other = app == 21064 ? 21074 : 21064;
        auto page = original_request(0x1a, "list", "");
        put_i32(page, 0x16, 0x000a0001);
        const auto login = [&](std::uint32_t id, int region) {
            const auto name = "Agent" + std::to_string(id);
            h.accounts.create(name, "pw", h.now);
            h.accounts.set_game_id(name, "sfco");
            h.connect_original(id);
            require(h.server.accept_original_client(id, region, ""), "SFCO game client accepted");
            h.send(id, 0x427, original_request(0x28, "begin", ""));
            const auto key = get_str(h.take_one(id, 4).body, 0x1c, 17);
            h.send(id, mid::GetPolicy, request::policy(key, false));
            h.take_one(id, mid::GetPolicyResponse);
            h.send(id, mid::AccountLogin, request::login(key, name, "pw"));
            require(get_i32(h.take_one(id, 8).body, 0x18) == 0, "SFCO game account authenticated");
            h.send(id, 0x41f, page);
            auto join = original_request(0x4c, "channel", key);
            put_i32(join, 0x28, get_i32(h.take_one(id, 0xed).body, 0x1c));
            h.send(id, 0x25, join);
            require(get_i32(h.take_one(id, 0x26).body, 0x18) == 0, "SFCO game client joined channel");
            return key;
        };
        const auto host = login(1, app), guest = login(2, app), third = login(3, app), remote = login(4, other);
        h.connect_original(5);
        require(h.server.accept_original_client(5, app, ""), "unauthenticated SFCO connection");
        auto create = original_request(0xe8, "create", host);
        put_i32(create, 0x28, app);
        put_i32(create, 0x2c, 1);
        put_i32(create, 0x30, 2);
        put_str(create, 0x38, 64, "Agent1_1_2");
        put_str(create, 0x78, 32, "room");
        put_i32(create, 0xb8, -1);
        put_i32(create, 0xbc, 7);
        put_i32(create, 0xc8, 999);
        put_i32(create, 0xdc, 123);
        put_i32(create, 0xe0, 4);
        const auto make = [&](std::uint32_t id, const auto& body) {
            h.send(id, 0x42f, body);
            return h.take_one(id, mid::sfco::CreateGameResponse).body;
        };
        auto* module = h.server.find_game_module_mutable("sfco");
        module->status = "maintenance";
        require(get_i32(make(1, create), 0x18) < 0, "maintenance blocks creation");
        module->status = "online";
        require(get_i32(make(5, create), 0x18) < 0 && get_i32(make(2, create), 0x18) < 0,
                "creation requires login and the calling session's key");
        auto invalid = create;
        put_i32(invalid, 0x28, other);
        require(get_i32(make(1, invalid), 0x18) < 0 && h.server.games().empty(), "cannot create as another app");
        const auto made = make(1, create);
        const auto world = get_i32(made, 0x1c);
        require(made.size() == 0x20 && get_i32(made, 0x18) == 0 && world > 0 && get_str(made, 0, 21) == "create",
                "SFCO create returns a world via 1:0x1E");
        // Verify idempotent CreateGame retry and >31 char GameName support:
        const auto retry_made = make(1, create);
        require(get_i32(retry_made, 0x18) == 0 && get_i32(retry_made, 0x1c) == world,
                "idempotent CreateGame retry returns existing world");
        const auto list = [&](std::uint32_t id) {
            h.send(id, 0x437, page);
            return h.take_one(id, 0x438).body;
        };
        const auto info = [&](std::uint32_t id, const std::string& key) {
            auto req = original_request(0x2c, "info", key);
            put_i32(req, 0x28, world);
            h.send(id, 0x435, req);
            return h.take_one(id, 0x436).body;
        };
        const auto join = [&](std::uint32_t id, const std::string& key, const std::string& password = "room") {
            auto req = request::join_game(key, world, password);
            put_i32(req, 0x50, 4);
            h.send(id, 0xf3, req);
            return h.take_one(id, 0x24).body;
        };
        require(get_i32(list(5), 0x18) < 0 && get_i32(join(5, host), 0x18) < 0, "no anonymous listing or join");
        auto profile = original_request(0x126, "stats", host);
        profile[0x26] = 42;
        profile.back() = 87;
        h.send(5, 0x11, profile);
        require(get_i32(h.take_one(5, 0x12).body, 0x18) < 0, "anonymous profile update denied");
        h.send(1, 0x11, profile);
        require(get_i32(h.take_one(1, 0x12).body, 0x18) == 0, "session profile updated");
        auto player = original_request(0x2c, "info", remote);
        put_i32(player, 0x28, h.accounts.find("Agent1")->id);
        h.send(4, 0x31, player);
        const auto person = h.take_one(4, 0x32).body;
        require(person.size() == 0x148 && get_str(person, 0x1c, 32) == "Agent1" &&
                    get_i32(person, 0x3c) == app && person[0x48] == 42 && person.back() == 87,
                "other region can read a channel member's full profile");
        auto text = original_request(0x2e + 2, "filter", remote);
        put_i32(text, 0x2a, 2);
        text[0x2e] = 'h';
        text[0x2f] = 'i';
        h.send(4, 0x475, text);
        const auto clean = h.take_one(4, 0x476).body;
        require(get_i32(clean, 0x15) == 0 && get_i32(clean, 0x19) == 3 && get_str(clean, 0x1d, 3) == "hi" &&
                    clean.back() == 0,
                "variable-length NUL-terminated filter response");
        auto chat = original_request(0x32 + 2, "chat", remote);
        put_i32(chat, 0x26, 1);
        put_i32(chat, 0x2a, h.accounts.find("Agent1")->id);
        chat[0x32] = 'h';
        chat[0x33] = 'i';
        h.send(4, 0x473, chat);
        require(h.take(1, 0x474).empty(), "chat rejects inconsistent length");
        put_i32(chat, 0x2e, 2);
        h.send(4, 0x473, chat);
        const auto whisper = h.take_one(1, 0x474).body;
        require(get_i32(whisper, 0x00) == static_cast<int>(h.now) &&
                    get_i32(whisper, 0x04) == static_cast<int>(h.accounts.find("Agent4")->id) &&
                    get_i32(whisper, 0x08) == 1 && get_str(whisper, 0xc, 32) == "Agent4" &&
                    get_i32(whisper, 0x2c) == 3 && get_str(whisper, 0x30, 3) == "hi" && whisper.back() == 0 &&
                    h.take(2, 0x474).empty(),
                "cross-region whisper reaches only the target with TimeStamp@+0x00 and MessageType@+0x08");
        put_i32(chat, 0x26, 0);
        put_i32(chat, 0x2a, 999);  // real PSP/Vita sends channel world ID as TargetID on Broadcast
        h.send(4, 0x473, chat);
        require(h.take(1, 0x474).size() == 1 && h.take(2, 0x474).size() == 1 && h.take(3, 0x474).size() == 1 &&
                    h.take(4, 0x474).empty() && h.take(5, 0x474).empty(),
                "broadcast chat accepts non-zero channel TargetID and stays within the shared lobby");
        // Also test BinaryMessage (4:0x5B -> 4:0x5C) with non-zero channel TargetID:
        auto binm = original_request(0x32 + 4, "binm", remote);
        put_i32(binm, 0x26, 0);
        put_i32(binm, 0x2a, 999);
        put_i32(binm, 0x2e, 4);
        binm[0x32] = 0xDE;
        binm[0x33] = 0xAD;
        binm[0x34] = 0xBE;
        binm[0x35] = 0xEF;
        h.send(4, mid::sfco::BinaryMessage, binm);
        const auto bin_rx = h.take_one(1, mid::sfco::BinaryMessageReceived).body;
        require(bin_rx.size() == 0x21 + 4 && get_str(bin_rx, 0, 21) == "binm" && get_i32(bin_rx, 0x15) == 0 &&
                    get_i32(bin_rx, 0x19) == static_cast<int>(h.accounts.find("Agent4")->id) &&
                    get_i32(bin_rx, 0x1d) == 4 && bin_rx[0x21] == 0xDE && bin_rx[0x24] == 0xEF,
                "BinaryMessage (4:0x5B -> 4:0x5C) broadcasts with non-zero TargetID");
        h.take(2, mid::sfco::BinaryMessageReceived);
        h.take(3, mid::sfco::BinaryMessageReceived);
        h.send(4, 0x41f, page);
        const auto channel = h.take_one(4, 0xed).body;
        auto roster = original_request(0x2c, "players", remote);
        put_i32(roster, 0x28, get_i32(channel, 0x1c));
        h.send(4, 0x2d, roster);
        const auto members = h.take(4, 0x2e);
        require(channel[0x20] == 4 && members.size() == 4 && members.back().body[0x148] &&
                    std::any_of(members.begin(), members.end(), [](const Frame& member) {
                        return get_str(member.body, 0x24, 32) == "Agent1" && member.body[0x143] == 87;
                    }),
                "US and EU share one channel and roster");
        require(get_i32(list(4), 0x1c) == world && get_i32(info(4, remote), 0x1c) == app &&
                    get_i32(join(4, remote), 0x18) == 0 && list(2)[0x20] == 2,
                "other region can discover and join the host's room");
        // Regression: UpdateUserState(2) (MediusUserActionLeftChatChannel) is sent when entering staging and MUST NOT leave/close the game!
        std::vector<std::uint8_t> left_chat(0x18);
        put_str(left_chat, 0, 17, host);
        put_i32(left_chat, 0x14, 2);
        h.send(1, 0x49, left_chat);
        require(list(2)[0x20] == 2 && h.server.games().contains(world),
                "UpdateUserState(2) leaves chat channel without closing or leaving the hosted game");
        std::vector<std::uint8_t> leave_end(0x7c);
        put_str(leave_end, 0, 17, remote);
        put_i32(leave_end, 0x14, world);
        h.send(4, mid::EndGameReport, leave_end);
        require(list(2)[0x20] == 1, "cross-region leave releases the slot");
        h.connect_original(6);
        require(h.server.accept_original_client(6, 10411, ""), "legacy client connected");
        auto foreign_end = original_request(0x7c, "", "");
        put_i32(foreign_end, 0x14, world);
        h.send(6, mid::EndGameReport, foreign_end);
        require(h.server.games().size() == 1, "legacy end reports cannot close Combat Ops worlds");
        auto second = create;
        put_str(second, 0x15, 17, third);
        put_str(second, 0x38, 64, "Agent3_1_2");
        const auto second_world = get_i32(make(3, second), 0x1c);
        h.send(2, 0x437, page);
        const auto both = h.take(2, 0x438);
        require(both.size() == 2 && !both.front().body[0x1a0] && both.back().body[0x1a0],
                "only the final row ends a multi-game list");
        put_i32(page, 0x16, 0x00010002);
        require(get_i32(list(2), 0x1c) == second_world, "second page skips the first game");
        put_i32(page, 0x16, 0x000a0001);
        put_str(leave_end, 0, 17, third);
        put_i32(leave_end, 0x14, second_world);
        h.send(3, mid::EndGameReport, leave_end);
        std::vector<std::uint8_t> report(0x180);
        put_i32(report, 0, world);
        put_i32(report, 4, 99);
        report[0x48] = 11;
        report[0x147] = 22;
        for (std::size_t gf = 0; gf < 8; ++gf) {
            put_i32(report, 0x15c + gf * 4, get_i32(create, 0xc0 + gf * 4));
        }
        put_i32(report, 0x17c, kWorldActive);
        h.send(1, 0x430, report);
        require(h.server.games().at(world).world_status == kWorldActive, "WorldReport transitions staging -> active");
        put_i32(report, 0x17c, kWorldStaging);
        h.send(1, 0x430, report);
        report[0x48] = 33;
        h.send(2, 0x430, report);
        const auto row = list(2);
        require(row.size() == 0x1a4 && get_i32(row, 0x1c) == world && row[0x20] == 1 && row[0x24] == 2 &&
                    get_i32(row, 0x3c) == static_cast<int>(h.accounts.find("Agent1")->id) && get_i32(row, 0x50) == 123 &&
                    get_i32(row, 0x54) == 1 && get_i32(row, 0x5c) == 4 && get_str(row, 0x60, 64) == "Agent1_1_2" &&
                    row[0xa0] == 11 && row[0x19f] == 22 && row[0x1a0] == 1, "SFCO list uses server counts and host metadata");
        module->status = "maintenance";
        require(get_i32(join(2, guest), 0x18) == status::RequestDenied, "maintenance blocks new joins");
        module->status = "online";
        require(get_i32(join(2, guest, "other"), 0x18) == status::InvalidPassword, "room password checked");
        const auto joined = join(2, guest);
        require(joined.size() == 0xbc && get_i32(joined, 0x18) == 0 && get_i32(joined, 0x1c) == 4 &&
                    get_i32(joined, 0x54) == world && get_i32(joined, 0x38) == 0, "lobby slot only, no match endpoint");
        require(get_i32(join(2, guest), 0x18) == 0 && get_i32(join(3, third), 0x18) == status::RequestDenied,
                "retry is idempotent and capacity is enforced");
        const auto details = info(2, guest);
        require(details.size() == 0x1a0 && get_i32(details, 0x1c) == app && get_i32(details, 0x30) == 2 &&
                    details[0x34] == 11 && details[0x133] == 22 && get_str(details, 0x134, 64) == "Agent1_1_2" &&
                    get_i32(details, 0x174) == 7 && get_i32(details, 0x19c) == 4, "SFCO details reflect membership");
        std::vector<std::uint8_t> end(0x7c);
        put_str(end, 0, 17, third);
        put_i32(end, 0x14, world);
        h.send(3, 2, end);
        require(list(2)[0x20] == 2, "nonmember cannot close the host's game");
        put_str(end, 0, 17, guest);
        h.send(2, 2, end);
        require(list(3)[0x20] == 1 && get_i32(join(3, third), 0x18) == 0, "leaving frees a slot");
        put_str(end, 0, 17, third);
        h.send(3, 2, end);
        require(list(2)[0x20] == 1, "guest end report only releases its own slot");
        put_str(end, 0, 17, host);
        h.send(1, 2, end);
        require(get_i32(list(2), 0x18) == 1 && get_i32(join(2, guest), 0x18) == status::GameNotFound &&
                    h.server.stats().results().empty(), "host end removes unranked world without recording a result");
        require(get_i32(make(1, create), 0x18) == 0, "host can open another game");
        h.server.on_disconnect(1);
        require(h.server.games().empty(), "disconnect closes hosted world");
    }
}

// The original's connect and login on connection c (SessionBegin 3, the usage policy, AccountRegistration,
// AccountLogin): its SessionKey.
std::string original_login(Harness& h, std::uint32_t c, const std::string& name, Frame* login_response = nullptr) {
    h.connect_original(c);
    std::vector<std::uint8_t> sb = original_request(0x1c, "1", "");
    put_i32(sb, 0x18, 1);
    h.send(c, mid::MediusSessionBegin, sb);
    const std::string key = get_str(h.take_one(c, mid::MediusSessionBeginResponse).body, 0x1c, 17);
    h.send(c, mid::GetPolicy, original_request(0x2c, "USAGE", key));
    h.take(c, mid::GetPolicyResponse);
    std::vector<std::uint8_t> reg = original_request(0x6c, "1", key);
    put_str(reg, 0x2c, 32, name);
    put_str(reg, 0x4c, 32, "pw");
    h.send(c, mid::AccountRegistration, reg);
    h.take(c, mid::AccountRegistrationResponse);
    std::vector<std::uint8_t> login = original_request(0x66, "1", key);
    put_str(login, 0x26, 32, name);
    put_str(login, 0x46, 32, "pw");
    h.send(c, mid::AccountLogin, login);
    const Frame lr = h.take_one(c, mid::AccountLoginResponse);
    require(get_i32(lr.body, 0x18) == 0, "original login " + name);
    if (login_response) *login_response = lr;
    return key;
}

// The move SFOLobby_JoinChannel 0x00452050 makes after a successful JoinChannel (and the login's MLS move, 0x0044ce60):
// the old connection closes, a new one sends UpdateUserState (73: SessionKey +0, state 1 +0x14).
void original_move(Harness& h, std::uint32_t from, std::uint32_t to, const std::string& key) {
    h.server.on_disconnect(from);
    h.connect_original(to);
    std::vector<std::uint8_t> state(0x18, 0);
    put_str(state, 0, 17, key);
    put_i32(state, 0x14, 1);
    h.send(to, mid::UpdateUserState, state);
}

// A native port that runs the original lobby code: it says Hello on the port listener and then sends the original's own
// requests, in the original's order. It stays a port with its platform; the older port client keeps its meanings.
void test_port_retail_flow() {
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    Harness h(cfg);
    const auto login = [&](std::uint32_t c, Platform platform, const std::string& name) {
        h.connect(c, platform, 0);
        h.inbox[c].clear();
        std::vector<std::uint8_t> sb = original_request(0x1c, "1", "");
        put_i32(sb, 0x18, 1);
        h.send(c, mid::MediusSessionBegin, sb);
        const std::string key = get_str(h.take_one(c, mid::MediusSessionBeginResponse).body, 0x1c, 17);
        h.send(c, mid::SessionBegin, original_request(0x26, "1", key));
        const Frame ip = h.take_one(c, mid::SessionBeginResponse);
        require(get_str(ip.body, 0x15, 0x2c - 0x15) == "127.0.0.1" && get_i32(ip.body, 0x2c) == 0,
                "after the original SessionBegin a port's 27 is GetMyIP");
        h.send(c, mid::GetPolicy, original_request(0x2c, "USAGE", key));
        h.take(c, mid::GetPolicyResponse);
        std::vector<std::uint8_t> reg = original_request(0x6c, "1", key);
        put_str(reg, 0x2c, 32, name);
        put_str(reg, 0x4c, 32, "pw");
        h.send(c, mid::AccountRegistration, reg);
        h.take(c, mid::AccountRegistrationResponse);
        std::vector<std::uint8_t> in = original_request(0x66, "1", key);
        put_str(in, 0x26, 32, name);
        put_str(in, 0x46, 32, "pw");
        h.send(c, mid::AccountLogin, in);
        const Frame lr = h.take_one(c, mid::AccountLoginResponse);
        require(get_i32(lr.body, 0x18) == 0 && get_i32(lr.body, 0x40) == 10080,
                "a port logs in with the original's request and is sent to the port listener");

        return key;
    };
    const auto move = [&](std::uint32_t from, std::uint32_t to, Platform platform, const std::string& key) {
        h.server.on_disconnect(from);
        h.connect(to, platform, 0);
        h.inbox[to].clear();
        std::vector<std::uint8_t> state(0x18, 0);
        put_str(state, 0, 17, key);
        put_i32(state, 0x14, 1);
        h.send(to, mid::UpdateUserState, state);
    };
    const auto logged = [&](const std::string& text) {
        return std::any_of(h.logs.begin(), h.logs.end(), [&](const std::string& l) { return l.find(text) != std::string::npos; });
    };
    const std::string pc = login(1, Platform::Pc, "PortPc"), vita = login(2, Platform::Vita, "PortVita");
    require(logged("login: PortPc (id 1, pc)") && logged("login: PortVita (id 2, vita)"), "the server records each port's platform");
    move(1, 11, Platform::Pc, pc);
    move(2, 12, Platform::Vita, vita);
    require(logged("login: PortPc resumed on conn 11") && logged("login: PortVita resumed on conn 12"),
            "a port takes its login to the lobby connection by the SessionKey");
    // SFOLobby's channel: 37 looks for it, 253 makes it, 53 joins it, 55 asks about it.
    std::vector<std::uint8_t> find = original_request(msize::FindWorldByName, "1", pc);
    put_str(find, 0x26, 32, "PortChannel");
    h.send(11, mid::FindWorldByName, find);
    require(!h.take(11, mid::FindWorldByNameResponse).empty(), "a port's channel search is answered");
    std::vector<std::uint8_t> make = original_request(0x94, "1", pc);
    put_i32(make, 0x2c, 64);
    put_str(make, 0x30, 64, "PortChannel");
    h.send(11, mid::CreateGame, make);
    const std::int32_t channel = get_i32(h.take_one(11, mid::CreateGameResponse).body, 0x1c);
    const auto joined_port = [&](std::uint32_t c, const std::string& key) {
        std::vector<std::uint8_t> join = original_request(0x4c, "1", key);
        put_i32(join, 0x28, channel);
        h.send(c, mid::JoinChannel, join);
        const Frame answer = h.take_one(c, mid::JoinChannelResponse);
        require(get_i32(answer.body, 0x18) == 0, "the channel is joined");
        return read_connect_info(answer.body, 0x1c).port;
    };
    require(joined_port(11, pc) == 10080, "a port that joins a channel comes back to the port listener");
    // The PS2 is not affected: its login still names its own port, and it is logged as a PS2.
    Frame ps2;
    const std::string original = original_login(h, 3, "RealPs2", &ps2);
    require(read_connect_info(ps2.body, 0x28).port == 10075 && logged("login: RealPs2 (id 3, ps2)"), "a PS2 stays a PS2");
    require(joined_port(3, original) == 10075, "a PS2 that joins it comes back to its own listener");
    // A port hosts through MGCL, as the original does, on the port listener; another port and a PS2 join its game.
    h.connect(13, Platform::Pc, 0);
    h.inbox[13].clear();
    std::vector<std::uint8_t> begin(0x38, 0);
    put_str(begin, 0, 21, "1");
    put_i32(begin, 0x20, 2);
    h.send(13, mid::MgclSessionBeginRequest, begin);
    const std::string mgcl = get_str(h.take_one(13, mid::MgclSessionBeginResponse).body, 0x90, 17);
    std::vector<std::uint8_t> auth(0x4c, 0);
    put_str(auth, 0, 21, "1");
    put_i32(auth, 0x1c, 1);
    put_str(auth, 0x20, 16, "127.0.0.1");
    put_i32(auth, 0x30, 3658);
    h.send(13, mid::MgclAuthenticationRequest, auth);
    const Frame authenticated = h.take_one(13, mid::MgclAuthenticationResponse);
    require(authenticated.body[0x15] == 0 && read_connect_info(authenticated.body, 0x18).port == 10080,
            "a port's MGCL comes back to the port listener");
    h.server.on_disconnect(13);
    h.connect(14, Platform::Pc, 0);
    h.inbox[14].clear();
    std::vector<std::uint8_t> report(0x20, 0);
    put_str(report, 0, 17, mgcl);
    h.send(14, mid::MgclServerReport, report);
    const auto create = [&](const std::string& name) {
        std::vector<std::uint8_t> game(msize::MgclCreateGameOnMeRequest, 0);
        put_str(game, 0, 21, "1");
        put_str(game, 0x15, 64, name);
        put_i32(game, 0x17c, 4);
        h.send(14, mid::MgclCreateGameOnMeRequest, game);
        return h.take_one(14, mid::MgclCreateGameOnMeResponse).body;
    };
    require(static_cast<std::int8_t>(create("PortPc\t4\t2\t0\t999")[0x15]) < 0, "a port hosts only for an account that is logged in");
    require(static_cast<std::int8_t>(create("RealPs2\t4\t2\t0\t3")[0x15]) < 0, "a port does not host in a PS2's name");
    const auto created = create("PortPc\t4\t2\t0\t1");
    const std::int32_t world = get_i32(created, 0x18);
    require(created[0x15] == 0 && world > 0, "a port's game is created on its host");
    const auto join_game = [&](std::uint32_t c, const std::string& key) {
        std::vector<std::uint8_t> join = original_request(msize::JoinGame, "1", key);
        put_i32(join, 0x28, world);
        put_i32(join, 0x50, 2);
        h.send(c, mid::JoinGame, join);
        const Frame ask = h.take_one(14, mid::MgclJoinGameRequest);
        std::vector<std::uint8_t> yes(msize::MgclJoinGameResponse, 0);
        put_str(yes, 0, 21, get_str(ask.body, 0, 21));
        h.send(14, mid::MgclJoinGameResponse, yes);
        const Frame answer = h.take_one(c, mid::JoinGameResponse);
        return get_i32(answer.body, 0x18) == 0 && get_i32(answer.body, 0x20) == 2 && get_i32(answer.body, 0x24) == 1 &&
               get_i32(answer.body, 0x3c) == 2 && get_i32(answer.body, 0x38) == 3658 && get_i32(answer.body, 0x50) == 3658;
    };
    require(join_game(12, vita) && join_game(3, original),
            "a port and a PS2 both get a port host's two addresses (ConnectInfo type 2), after it said yes");
    // A port's key does not open a PS2's session, nor the other way round.
    h.server.on_disconnect(11);
    h.connect_original(20);
    std::vector<std::uint8_t> state(0x18, 0);
    put_str(state, 0, 17, vita);
    put_i32(state, 0x14, 1);
    h.send(20, mid::UpdateUserState, state);
    require(!logged("resumed on conn 20"), "an original connection does not take over a port's open login");
    // With a NAT service, the login of a port in the original flow names it (type 3), as a PS2's does; the older client's does not.
    ServerConfig with_nat = cfg;
    with_nat.nat_port = 10076;
    Harness n(with_nat);
    const auto second_address = [&](std::uint32_t c, const std::string& name, bool original_flow) {
        n.connect(c, Platform::Pc, 0);
        n.inbox[c].clear();
        std::string key;
        if (original_flow) {
            std::vector<std::uint8_t> sb = original_request(0x1c, "1", "");
            put_i32(sb, 0x18, 1);
            n.send(c, mid::MediusSessionBegin, sb);
            key = get_str(n.take_one(c, mid::MediusSessionBeginResponse).body, 0x1c, 17);
            n.send(c, mid::GetPolicy, original_request(0x2c, "USAGE", key));
            n.take(c, mid::GetPolicyResponse);
        } else {
            key = n.begin(c);
            n.send(c, mid::GetPolicy, request::policy(key, false));
            n.take(c, mid::GetPolicyResponse);
        }
        std::vector<std::uint8_t> reg = original_request(0x6c, "1", key), in = original_request(0x66, "1", key);
        put_str(reg, 0x2c, 32, name);
        put_str(reg, 0x4c, 32, "pw");
        n.send(c, mid::AccountRegistration, original_flow ? reg : request::registration(key, name, "pw"));
        put_str(in, 0x26, 32, name);
        put_str(in, 0x46, 32, "pw");
        n.send(c, mid::AccountLogin, original_flow ? in : request::login(key, name, "pw"));
        const Frame answer = n.take_one(c, mid::AccountLoginResponse);
        require(get_i32(answer.body, 0x18) == 0 && get_i32(answer.body, 0x40) == 10080,
                name + " logs in with a NAT service configured: status " + std::to_string(get_i32(answer.body, 0x18)) + ", port " +
                    std::to_string(get_i32(answer.body, 0x40)));
        return std::pair{get_i32(answer.body, 0x44), get_i32(answer.body, 0x58)};
    };
    require(second_address(1, "FlowPort", true) == std::pair{3, 10076}, "a port in the original flow is told of the NAT service");
    require(second_address(2, "OlderPort", false) == std::pair{1, 10080}, "the older port client still reads the server's own address");
    // The older port client, which starts with 27 and never sends 3, keeps its own start.
    h.connect(30, Platform::Pc);
    require(h.begin(30).size() == 16, "the older port client's 27 still starts a session");
}

void test_port_region_routing() {
    const auto handoff = std::filesystem::temp_directory_path() / "openmedius_port_region_handoff.txt";
    std::filesystem::remove(handoff);
    ServerConfig main_cfg;
    main_cfg.original_port = 10075;
    main_cfg.port = 10080;
    main_cfg.public_ip = "10.0.0.5";
    main_cfg.handoff_path = handoff.string();
    main_cfg.sfos_region_ports[7] = 10078;
    main_cfg.sfos_region_port_ports[7] = 10084;

    ServerConfig worker_cfg;
    worker_cfg.original_port = 10078;
    worker_cfg.port = 10084;
    worker_cfg.public_ip = "10.0.0.5";
    worker_cfg.handoff_path = handoff.string();
    worker_cfg.sfos_region_ports[1] = 10075;
    worker_cfg.sfos_region_port_ports[1] = 10080;

    Harness main_h(main_cfg);
    Harness worker_h(worker_cfg);

    // Retail-flow port logs in with location 7 (EXPERIMENTAL): AccountLoginResponse hands it off to port 10084.
    main_h.connect(1, Platform::Pc, 0);
    main_h.inbox[1].clear();
    std::vector<std::uint8_t> sb = original_request(0x1c, "1", "");
    put_i32(sb, 0x18, 1);
    main_h.send(1, mid::MediusSessionBegin, sb);
    const std::string key = get_str(main_h.take_one(1, mid::MediusSessionBeginResponse).body, 0x1c, 17);
    main_h.send(1, mid::GetPolicy, original_request(0x2c, "USAGE", key));
    main_h.take(1, mid::GetPolicyResponse);
    std::vector<std::uint8_t> reg = original_request(0x6c, "1", key), in = original_request(0x66, "1", key);
    put_str(reg, 0x2c, 32, "PortExp");
    put_str(reg, 0x4c, 32, "pw");
    main_h.send(1, mid::AccountRegistration, reg);
    main_h.take_one(1, mid::AccountRegistrationResponse);
    std::vector<std::uint8_t> loc = original_request(0x2c, "1", key);
    put_i32(loc, 0x28, 7);
    main_h.send(1, mid::PickLocation, loc);
    main_h.take_one(1, mid::PickLocationResponse);
    put_str(in, 0x26, 32, "PortExp");
    put_str(in, 0x46, 32, "pw");
    main_h.send(1, mid::AccountLogin, in);
    const Frame login_ans = main_h.take_one(1, mid::AccountLoginResponse);
    require(get_i32(login_ans.body, 0x18) == 0 && get_i32(login_ans.body, 0x40) == 10084,
            "port in region 7 is routed to the worker port 10084 on login");
    main_h.server.on_disconnect(1);

    // Sync accounts to worker so resume_original finds account_id, then ensure an Original conn cannot hijack a Port handoff.
    worker_h.accounts = main_h.accounts;
    worker_h.connect_original(2);
    std::vector<std::uint8_t> state(0x18, 0);
    put_str(state, 0, 17, key);
    put_i32(state, 0x14, 1);
    worker_h.send(2, mid::UpdateUserState, state);
    require(worker_h.server.players().empty(), "an original PS2 connection cannot resume a Port handoff");

    // A Port connection on the worker resumes the handoff cleanly as ClientKind::Port without PS2 patches.
    worker_h.connect(3, Platform::Pc, 0);
    worker_h.inbox[3].clear();
    worker_h.send(3, mid::UpdateUserState, state);
    const auto players = worker_h.server.players();
    require(players.size() == 1 && players[0].name == "PortExp" && players[0].kind == ClientKind::Port &&
                players[0].platform == Platform::Pc,
            "port resumes on worker 10084 via handoff as ClientKind::Port");

    // Port hosting in region 7: MgclAuthenticationRequest hands off to the worker's port listener (10084), not 10078.
    main_h.connect(4, Platform::Pc, 0);
    main_h.inbox[4].clear();
    std::vector<std::uint8_t> msb(msize::MgclSessionBeginRequest, 0);
    put_i32(msb, 0x18, 7);
    put_i32(msb, 0x1c, 10411);
    put_i32(msb, 0x20, 1);
    main_h.send(4, mid::MgclSessionBeginRequest, msb);
    const std::string mkey = get_str(main_h.take_one(4, mid::MgclSessionBeginResponse).body, 0x90, 17);
    std::vector<std::uint8_t> mauth(msize::MgclAuthenticationRequest, 0);
    put_i32(mauth, 0x18, 1);
    put_i32(mauth, 0x1c, 1);
    put_str(mauth, 0x20, 16, "10.0.0.5");
    put_i32(mauth, 0x30, 3658);
    main_h.send(4, mid::MgclAuthenticationRequest, mauth);
    const Frame mauth_ans = main_h.take_one(4, mid::MgclAuthenticationResponse);
    require(mauth_ans.body[0x15] == 0 && get_i32(mauth_ans.body, 0x30) == 10084,
            "port MGCL host in region 7 is routed to worker port 10084");

    std::filesystem::remove(handoff);
}

// Encrypted port logins: the listener behind a TLS front takes the player's address from the PROXY line, and nothing else.
void test_port_behind_tls() {
    require(TcpServer::proxy_source("PROXY TCP4 203.0.113.7 127.0.0.1 5555 10080") == 0xCB007107u, "the PROXY line's source");
    for (const char* bad : {"PROXY UNKNOWN", "PROXY TCP6 ::1 ::1 1 2", "PROXY TCP4 256.0.0.1 1.1.1.1 1 2", "PROXY TCP4 1.2.3", "GET / HTTP/1.1", ""})
        require(!TcpServer::proxy_source(bad), std::string("refused: ") + bad);
    ServerConfig cfg;
    cfg.port = 10080;
    cfg.port_public = 10443;
    cfg.original_port = 10075;
    Harness h(cfg);
    h.connect(1, Platform::Vita);
    const std::string key = h.begin(1);
    h.create(1, key, "TlsPort", "pw");
    h.send(1, mid::GetPolicy, request::policy(key, false));
    h.send(1, mid::AccountLogin, request::login(key, "TlsPort", "pw"));
    require(read_connect_info(h.take(1, mid::AccountLoginResponse).back().body, 0x28).port == 10443, "a port is sent to the front");
    Frame ps2;
    original_login(h, 2, "PlainPs2", &ps2);
    require(read_connect_info(ps2.body, 0x28).port == 10075, "a PS2 is not");

    TcpServer tcp;
    std::string error;
    tcp.expect_proxy_line(true);
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (PROXY line over TCP skipped: " << error << ")\n";
        return;
    }
    std::vector<std::uint32_t> from;
    int frames = 0, gone = 0;
    TcpServer::Events ev;
    ev.connected = [&](std::uint32_t, std::uint32_t ip) { from.push_back(ip); };
    ev.frame = [&](std::uint32_t, const Frame&) { ++frames; };
    ev.disconnected = [&](std::uint32_t) { ++gone; };
    const auto run = [&] {
        for (int i = 0; i < 20; ++i) tcp.poll(5, ev);
    };
    const auto hello = encode_frame(ext::Hello, encode_hello(HelloInfo{}));
    TcpClient good, clear;
    require(good.connect(0x7f000001u, tcp.port(), 2000, &error) && clear.connect(0x7f000001u, tcp.port(), 2000, &error), "connect: " + error);
    good.send(bytes("PROXY TCP4 203.0.1"));
    run();
    require(from.empty(), "half a line waits");
    good.send(bytes("13.7 127.0.0.1 5555 10080\r\n"));
    good.send(hello);
    clear.send(hello);
    run();
    require(from == std::vector<std::uint32_t>{0xCB007107u} && frames == 1, "the player's own address, then the frames");
    require(tcp.connection_count() == 1 && gone == 0, "a connection that did not come through the front ends unseen");
    good.disconnect();
    run();
    require(gone == 1, "the named connection's end is reported");

    // Verify a single write containing PROXY TCP4 + HTTP payload fires both connected and raw in a SINGLE poll(0) pass:
    {
        TcpServer raw_tcp;
        raw_tcp.expect_proxy_line(true);
        require(raw_tcp.listen(0x7f000001u, 0, &error), "raw_tcp listen: " + error);
        std::vector<std::uint32_t> raw_from;
        std::string raw_payload;
        TcpServer::Events raw_ev;
        raw_ev.connected = [&](std::uint32_t, std::uint32_t ip) { raw_from.push_back(ip); };
        raw_ev.raw = [&](std::uint32_t, std::span<const std::uint8_t> b) {
            raw_payload.append(reinterpret_cast<const char*>(b.data()), b.size());
        };
        TcpClient one_shot;
        require(one_shot.connect(0x7f000001u, raw_tcp.port(), 2000, &error), "one_shot connect: " + error);
        const std::string combined = "PROXY TCP4 90.188.238.237 127.0.0.1 40000 10070\r\nGET /test HTTP/1.0\r\n\r\n";
        one_shot.send(bytes(combined));
        // Wait briefly for kernel loopback delivery, then invoke poll(0) ONCE:
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        raw_tcp.poll(0, raw_ev);
        require(raw_from == std::vector<std::uint32_t>{0x5ABCEEEDu} &&
                    raw_payload == "GET /test HTTP/1.0\r\n\r\n",
                "Single TcpServer::poll(0) delivers both PROXY connected IP and post-PROXY raw HTTP payload");
    }
}

// Without port_behind_tls (the default) the port listener is what it was: it reports a connection at once, with the
// peer's own address, and passes on every byte as it came, also a PROXY line.
void test_port_listener_default() {
    const ServerConfig cfg;
    require(!cfg.port_behind_tls && cfg.port_public == 0, "the encrypted port listener is off unless the settings name it");
    TcpServer tcp;
    std::string error;
    if (!tcp.listen(0x7f000001u, 0, &error)) {
        std::cout << "  (default listener skipped: " << error << ")\n";
        return;
    }
    std::vector<std::uint32_t> from;
    std::vector<std::uint8_t> seen;
    int gone = 0;
    TcpServer::Events ev;
    ev.connected = [&](std::uint32_t, std::uint32_t ip) { from.push_back(ip); };
    ev.raw = [&](std::uint32_t, std::span<const std::uint8_t> b) { seen.insert(seen.end(), b.begin(), b.end()); };
    ev.disconnected = [&](std::uint32_t) { ++gone; };
    const auto run = [&] {
        for (int i = 0; i < 20; ++i) tcp.poll(5, ev);
    };
    TcpClient client;
    require(client.connect(0x7f000001u, tcp.port(), 2000, &error), "connect: " + error);
    run();
    require(from == std::vector<std::uint32_t>{0x7f000001u} && seen.empty(), "a connection is reported before its first byte");
    std::vector<std::uint8_t> sent = bytes("PROXY TCP4 203.0.113.7 127.0.0.1 5555 10080\r\n");
    for (int i = 0; i < 256; ++i) sent.push_back(static_cast<std::uint8_t>(i));
    client.send(sent);
    run();
    require(seen == sent && from.size() == 1, "every byte arrives as it was sent");
    client.disconnect();
    run();
    require(gone == 1, "the connection's end is reported");
}

// 134on4 batch 2 (ONLINE.md §8.6): the lobby channels of the original client, every request as the decomp builds it.
void test_original_channels() {
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    cfg.public_ip = "10.0.0.5";
    Harness h(cfg);
    const std::string ka = original_login(h, 1, "AgentA");
    original_move(h, 1, 2, ka);  // the MLS move
    // 0x004526d0: FindWorldByName (0x6c: MessageID "" (D_004c0fa8), the name +0x26, +0x68 = 1)
    auto find = [&](std::uint32_t c, const std::string& key, const std::string& name) {
        std::vector<std::uint8_t> f = original_request(0x6c, "", key);
        put_str(f, 0x26, 0x42, name);
        put_i32(f, 0x68, 1);
        h.send(c, mid::FindWorldByName, f);
        return h.take(c, mid::FindWorldByNameResponse);
    };
    auto rows = find(2, ka, "MediusLobby_1");
    require(rows.size() == 1 && rows[0].body.size() == 0x90 && get_i32(rows[0].body, 0x18) == 1 && rows[0].body[0x8c] == 1,
            "no channel yet: one 0x90 row, status 1 (MediusNoResult, what 0x00451ed0 tests), EndOfList +8c");
    // SFOLobby_CreateChannel 0x004524c0 (253 = class 4 entry 0, 0x94: AppID +28, MaxPlayers +2c, name +30, password +70)
    auto create = [&](std::uint32_t c, const std::string& key, const std::string& name, std::int32_t max) {
        std::vector<std::uint8_t> cc = original_request(0x94, "1", key);
        put_i32(cc, 0x28, 10411);
        put_i32(cc, 0x2c, max);
        put_str(cc, 0x30, 64, name);
        h.send(c, mid::CreateGame, cc);
        return h.take_one(c, mid::CreateGameResponse);
    };
    const Frame made = create(2, ka, "MediusLobby_1_0:", 64);
    const std::int32_t lobby = get_i32(made.body, 0x1c);
    require(made.body.size() == 0x20 && get_i32(made.body, 0x18) == 0 && lobby > 0 && h.server.games().empty() &&
                h.server.channel_count() == 1,
            "an original's 253 creates a channel (34: status +18, id +1c), not a game");
    require(get_i32(create(2, ka, "MediusLobby_10_0:", 64).body, 0x18) == 0, "a second channel");
    rows = find(2, ka, "MediusLobby_1");
    require(rows.size() == 1 && get_i32(rows[0].body, 0x18) == 0 && get_i32(rows[0].body, 0x44) == lobby &&
                get_str(rows[0].body, 0x48, 64) == "MediusLobby_1_0:" && get_i32(rows[0].body, 0x1c) == 10411 &&
                rows[0].body[0x8c] == 1,
            "the prefix finds \"MediusLobby_1_0:\" only (func_00452a70 files it by its '_0'), world id +44, name +48");
    rows = find(2, ka, "MediusLobby_1_0:");
    require(rows.size() == 1 && get_i32(rows[0].body, 0x44) == lobby, "the exact name (SFOLobby_FindChannel)");
    // SFOLobby_JoinChannel 0x00452050 (0x4c: MessageID "1", the id +0x28) -> 38 (0xb8: status +18, ConnectInfo +1c)
    auto join = [&](std::uint32_t c, const std::string& key, std::int32_t id) {
        std::vector<std::uint8_t> j = original_request(0x4c, "1", key);
        put_i32(j, 0x28, id);
        h.send(c, mid::JoinChannel, j);
        return h.take_one(c, mid::JoinChannelResponse);
    };
    const Frame joined = join(2, ka, lobby);
    require(joined.body.size() == 0xb8 && get_i32(joined.body, 0x18) == 0 && get_i32(joined.body, 0x1c) == 1 &&
                get_str(joined.body, 0x1c + 4 + 4, 16) == "10.0.0.5" && get_i32(joined.body, 0x1c + 4 + 0x14) == 10075 &&
                get_i32(joined.body, 0x1c + 0x34) == lobby && get_str(joined.body, 0x1c + 0x78, 17) == ka,
            "JoinChannelResponse: ConnectInfo (public_ip, the original port, the channel, the SessionKey)");
    original_move(h, 2, 3, ka);
    // SFOLobby_ChannelInfoRequest 0x00451d70 (0x2c, id +28) -> 54 (0x64: name +1c, active +5c, max +60)
    auto info = [&](std::uint32_t c, const std::string& key, std::int32_t id) {
        std::vector<std::uint8_t> q = original_request(0x2c, "1", key);
        put_i32(q, 0x28, id);
        h.send(c, mid::ChannelInfo, q);
        return h.take_one(c, mid::ChannelInfoResponse);
    };
    Frame ci = info(3, ka, lobby);
    require(ci.body.size() == 0x64 && get_i32(ci.body, 0x18) == 0 && get_str(ci.body, 0x1c, 64) == "MediusLobby_1_0:" &&
                get_i32(ci.body, 0x5c) == 1 && get_i32(ci.body, 0x60) == 64,
            "ChannelInfo after the move: one player of 64");
    // a second agent joins the same lobby; a third one goes to a mission room
    const std::string kb = original_login(h, 4, "AgentB");
    original_move(h, 4, 5, kb);
    require(get_i32(join(5, kb, lobby).body, 0x18) == 0, "B joins the lobby");
    original_move(h, 5, 6, kb);
    require(get_i32(info(6, kb, lobby).body, 0x5c) == 2, "two players in the lobby");
    const std::string kc = original_login(h, 7, "AgentC");
    original_move(h, 7, 8, kc);
    const std::int32_t room = get_i32(create(8, kc, "Carthage_1_0:", 8).body, 0x1c);
    require(get_i32(join(8, kc, room).body, 0x18) == 0, "C joins a mission room");
    original_move(h, 8, 9, kc);
    // 004516e0's PlayerList (0x1c: +0x18 the channel, lobby +0x1eac): the channel's players only
    std::vector<std::uint8_t> pl(0x1c, 0);
    put_str(pl, 0, 21, "1");
    put_i32(pl, 0x18, lobby);
    h.send(3, mid::PlayerList, pl);
    const auto players = h.take(3, mid::PlayerListResponse);
    std::set<std::string> names;
    for (const auto& f : players) names.insert(get_str(f.body, 0x20, 32));
    require(players.size() == 2 && names.count("AgentA") && names.count("AgentB") && players.back().body[0xcc] == 1,
            "the lobby's player list: A and B, not C");
    // room chat (MediusSendChatMessage, 0x70: +28 type 0, +30 text) stays in the channel
    std::vector<std::uint8_t> chat = original_request(0x70, "1", ka);
    put_str(chat, 0x30, 64, "hello lobby");
    h.send(3, mid::ChatMessage, chat);
    const auto got_b = h.take(6, mid::ChatFwdMessage);
    require(got_b.size() == 1 && get_str(got_b[0].body, 0x40, 64) == "hello lobby" && get_str(got_b[0].body, 0x1c, 32) == "AgentA",
            "B gets A's room chat");
    require(h.take(9, mid::ChatFwdMessage).empty(), "C (another channel) does not");
    // SFOLobby_FilterGameListByMyMission 0x0044e1a0: SetGameListFilter (0x34) -> 79 (0x1c)
    std::vector<std::uint8_t> filt = original_request(0x34, "4", kc);
    put_i32(filt, 0x28, 4);
    put_i32(filt, 0x2c, 2);
    put_i32(filt, 0x30, 1);
    h.send(9, mid::SetGameListFilter, filt);
    const Frame fr = h.take_one(9, mid::SetGameListFilterResponse);
    require(fr.body.size() == 0x1c && get_i32(fr.body, 0x18) == 0 && get_str(fr.body, 0, 21) == "4", "SetGameListFilter (78 -> 79)");
    // refusals: an unknown channel, a full one (MaxPlayers 1)
    require(get_i32(join(9, kc, 999).body, 0x18) == status::GameNotFound, "an unknown channel is refused");
    const std::int32_t tiny = get_i32(create(9, kc, "Tiny_1_0:", 1).body, 0x1c);
    require(get_i32(join(9, kc, tiny).body, 0x18) == 0, "C takes the one place");
    require(get_i32(join(6, kb, tiny).body, 0x18) == status::RequestDenied && get_i32(info(6, kb, tiny).body, 0x5c) == 1,
            "a full channel is refused (ChannelInfo: 1 of 1, so HandleOverflowJoinChannel tries the next room)");
    // the port's own 253 still creates its game
    h.connect(20, Platform::Pc);
    h.create(20, h.begin(20), "PortHost", "pw");
    require(h.sign_in(20, "PortHost", "pw") == 0, "port host signs in");
    h.host(20);
    require(h.server.games().size() == 1, "a port client's 253 is still the port's game create");

    // Banning an online original (PS2) player sends <SFO_CheatDetection> with the custom reason, remaining time, and
    // return date; logging back in as a banned PS2 player succeeds AccountLogin and sends <SFO_CheatDetection> on
    // ChannelInfo completion so GuiCommandCenter immediately kicks the player with the modal popup instead of -989.
    require(parse_ban_duration("2h") == 7200ull && parse_ban_duration("30m") == 1800ull &&
                parse_ban_duration("45s") == 45ull && parse_ban_duration("1h30m15s") == 5415ull &&
                parse_ban_duration("7d") == 7ull * 86400 && parse_ban_duration("2w") == 14ull * 86400 &&
                parse_ban_duration("1y") == 365ull * 86400 && parse_ban_duration("indefinite") == kBanForever,
            "ban duration units: hours, minutes, seconds, compound, days, weeks, years, indefinite");
    require(h.server.admin_command("ban AgentB 2w Team killing in co-op", "console") == "banned AgentB for 2w",
            "ban online PS2 player for 2 weeks");
    const Frame kick_sys = h.take_one(6, rt::SystemMessage);
    const std::string kick_text = decode_system_message(kick_sys.body).value().text;
    require(kick_text.rfind("<SFO_CheatDetection>You have been banned for breaking the rules. Team killing in co-op.", 0) == 0 &&
                kick_text.find("Remaining: 2w") != std::string::npos && kick_text.find("Return: ") != std::string::npos,
            "online PS2 ban sends <SFO_CheatDetection> with custom reason, remaining time, and return date: " + kick_text);
    require(!h.closed.count(6), "socket stays open briefly so PS2 reads the CheatDetection frame");
    h.now += 6;
    h.server.tick();
    require(h.closed.count(6), "socket closes after ban_kick_until");

    // Banned PS2 player logs back in after 1 day + 19 seconds (total 86425s elapsed out of 2w): AccountLogin succeeds (0),
    // joins lobby channel, and gets kicked on ChannelInfo with updated remaining time including hours, minutes, and seconds.
    h.now += 86419;
    h.connect_original(30, 0x0a000042u);
    std::vector<std::uint8_t> sb = original_request(0x1c, "1", "");
    put_i32(sb, 0x18, 1);
    h.send(30, mid::MediusSessionBegin, sb);
    const std::string kb2 = get_str(h.take_one(30, mid::MediusSessionBeginResponse).body, 0x1c, 17);
    std::vector<std::uint8_t> pol = original_request(0x2c, "USAGE", kb2);
    h.send(30, mid::GetPolicy, pol);
    h.take(30, mid::GetPolicyResponse);
    std::vector<std::uint8_t> lreq = original_request(0x66, "1", kb2);
    put_str(lreq, 0x26, 32, "AgentB");
    put_str(lreq, 0x46, 32, "pw");
    h.send(30, mid::AccountLogin, lreq);
    require(get_i32(h.take_one(30, mid::AccountLoginResponse).body, 0x18) == status::Success,
            "banned PS2 login returns Success instead of -989");
    original_move(h, 30, 31, kb2);
    require(get_i32(join(31, kb2, lobby).body, 0x18) == status::Success, "banned PS2 joins lobby channel");
    original_move(h, 31, 32, kb2);
    require(get_i32(info(32, kb2, lobby).body, 0x18) == status::Success, "banned PS2 receives ChannelInfoResponse");
    const Frame login_sys = h.take_one(32, rt::SystemMessage);
    const std::string login_ban_text = decode_system_message(login_sys.body).value().text;
    require(login_ban_text.rfind("<SFO_CheatDetection>You have been banned for breaking the rules. Team killing in co-op.", 0) == 0 &&
                login_ban_text.find("Remaining: 1w 5d 23h 59m 35s") != std::string::npos,
            "banned PS2 login kicked immediately on ChannelInfo with remaining hours, minutes, and seconds: " + login_ban_text);
}

// 134on4 batch 3 (ONLINE.md §8.7): an original host's game through MGCL (class 3), every message as the decomp's
// MGCLInitialize 0x002cf648 lays it out.
// 134x2 (research/ORIGINAL_P2P_WIRE.md section 7): a port host that negotiated cap::OriginalWire hosts on the original
// wire, so every joiner of its game gets ConnectInfo Type 2 (the port joiner then joins with OriginalLanTransport); a
// port host without it keeps Type 1 for port joiners.
void test_original_wire_port_host() {
    Harness h;
    h.connect(1, Platform::Pc);  // cap::All: with cap::OriginalWire
    h.connect(2, Platform::Pc);
    h.connect(3, Platform::Pc, cap::All & ~cap::OriginalWire);
    h.connect(4, Platform::Pc, cap::All & ~cap::OriginalWire);
    const char* names[] = {"", "OwHost", "OwJoin", "LtHost", "LtJoin"};
    for (std::uint32_t c = 1; c <= 4; ++c)
        require(h.create(c, h.begin(c), names[c], "pw") == status::Success && h.sign_in(c, names[c], "pw") == status::Success,
                std::string("original wire: login ") + names[c]);
    const auto w1 = h.host(1);
    const Frame j = h.join(2, w1);
    require(get_i32(j.body, kStatusOffset) == 0 && get_i32(j.body, 0x20) == kNetConnectionTypePeerToPeerUdp &&
                get_i32(j.body, 0x24) == kNetAddressTypeExternal && get_i32(j.body, 0x3c) == kNetAddressTypeInternal &&
                get_str(j.body, 0x40, 16) == "127.0.0.1",
            "original wire: a port host with cap::OriginalWire gives its port joiner Type 2, {1, host} {2, host}");
    const auto w3 = h.host(3);
    const Frame k = h.join(4, w3);
    require(get_i32(k.body, kStatusOffset) == 0 && get_i32(k.body, 0x20) != kNetConnectionTypePeerToPeerUdp,
            "original wire: a port host without it keeps Type 1 for a port joiner");
}

void test_original_mgcl_host() {
    // the RT layer: channel 3 both ways
    {
        RtSession rt(1);
        std::vector<std::uint8_t> connect = {1, 8, 0x84, 1, 0, 0xab, 0x28, 0, 0};
        connect.resize(9 + 64, 0);
        (void)rt.feed(rt_message(rtmsg::ClientConnectTcp, connect));
        std::vector<std::uint8_t> app = {3, 15};
        app.resize(2 + msize::MgclCreateGameOnMeRequest, 0);
        auto out = rt.feed(rt_message(rtmsg::ClientAppToServer, app));
        require(out.medius.size() == 1 && out.medius[0].type == mid::MgclCreateGameOnMeRequest &&
                    out.medius[0].body.size() == 0x1d4,
                "channel 3 entry 15 is CreateGameOnMe");
        const auto w = RtSession::from_server_frame(Frame{mid::MgclJoinGameRequest, std::vector<std::uint8_t>(0xb4, 0)});
        require(w.size() == 3 + 2 + 0xb4 && w[0] == rtmsg::ServerApp && w[3] == 3 && w[4] == 9,
                "the MGCL JoinGame request goes as channel 3, entry 9");
    }
    // 134on7: the NAT service probe and answer, byte for byte (func_0030EA40 / process_nat_resolution_timeslice
    // 0x0030d610): 4 bytes with byte 2 0xe4 (0, 1, 3 unset) -> 6 bytes, the IPv4 in network order, the port big-endian.
    {
        const std::uint8_t probe[4] = {0x5a, 0x00, 0xe4, 0x7f};
        const auto a = nat_service_answer(probe, 0x0A010192u /* 10.1.1.146 */, 3658);
        require(a && (*a == std::array<std::uint8_t, 6>{10, 1, 1, 146, 0x0e, 0x4a}),
                "the NAT answer: 0a 01 01 92 0e 4a for 10.1.1.146:3658");
        const std::uint8_t heartbeat[4] = {0, 0, 0, 0xd4};
        require(!nat_service_answer(heartbeat, 0x0A010192u, 3658), "the 0xd4 heartbeat gets no answer");
        const std::uint8_t longer[5] = {0, 0, 0xe4, 0, 0};
        require(!nat_service_answer(longer, 0x0A010192u, 3658), "only a 4-byte probe is answered");
        require(!nat_service_answer(std::span<const std::uint8_t>(probe, 3), 0x0A010192u, 3658), "a 3-byte datagram is not");
    }
    // 134on7: without a NAT service the SessionBegin answer's first address stays type 1, which NetIResolveAddr
    // 0x002e0f90 refuses (the PCSX2 run of 2026-11-01: 771 -> 772, then nothing, "Failed to create mission").
    {
        ServerConfig plain;
        plain.original_port = 10075;
        plain.port = 10080;
        plain.public_ip = "10.0.0.5";
        Harness h0(plain);
        h0.connect_original(3);
        std::vector<std::uint8_t> sb(0x38, 0);
        put_str(sb, 0, 21, "1");
        put_i32(sb, 0x20, 2);
        h0.send(3, mid::MgclSessionBeginRequest, sb);
        const Frame r0 = h0.take_one(3, mid::MgclSessionBeginResponse);
        require(get_i32(r0.body, 0x1c) == 1, "nat_port 0: no NAT service address (type 1)");
        Frame l0;
        (void)original_login(h0, 4, "NoNat", &l0);
        require(get_i32(l0.body, 0x44) == 1 && get_i32(l0.body, 0x58) == 10075,
                "nat_port 0: the login's second NetAddress stays the server's (type 1)");
    }
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    cfg.public_ip = "10.0.0.5";
    cfg.nat_port = 10076;
    Harness h(cfg);
    Frame login_a;
    const std::string ka = original_login(h, 1, "HostA", &login_a);
    // 134on8: the login answer (0xc4) against MediusUniqueCallbackAccountLoginResponseHandler 0x0046c9a0 /
    // SFOLobby_Callback_AccountLogin 0x004475e0: status +18, the account id +1c, ConnectInfo +28 (Type 1, the MLS
    // address {1, text, port} +2c, the NAT service +44 that MediusSetNatServiceAddress 0x00467d18 keeps: {3, the
    // server's text, nat_port}, WorldID +5c, SessionKey +a0, AccessKey +b1).
    {
        const auto& b = login_a.body;
        std::vector<std::uint8_t> want(0xc4, 0);
        std::copy(b.begin(), b.begin() + 0x15, want.begin());
        put_i32(want, 0x1c, get_i32(b, 0x1c));
        put_i32(want, 0x20, 1);
        put_i32(want, 0x28, 1);
        put_i32(want, 0x2c, 1);
        put_str(want, 0x30, 16, "10.0.0.5");
        put_i32(want, 0x40, 10075);
        put_i32(want, 0x44, 3);
        put_str(want, 0x48, 16, "10.0.0.5");
        put_i32(want, 0x58, 10076);
        put_str(want, 0xa0, 17, ka);
        std::copy(b.begin() + 0xb1, b.begin() + 0xc2, want.begin() + 0xb1);  // the AccessKey
        require(b.size() == 0xc4 && get_i32(b, 0x1c) > 0 && get_str(b, 0xb1, 17).size() == 16 && b == want,
                "AccountLoginResponse bytes: the NAT service 3 / 10.0.0.5 / 10076 as the second NetAddress (+44)");
    }
    original_move(h, 1, 2, ka);
    std::uint32_t host_id = 0;
    for (const auto& p : h.server.players())
        if (p.name == "HostA") host_id = p.account_id;
    require(host_id != 0, "the host is logged in");
    // SFOMGCL_Connect_MAS 0x004449c0: a new RT connection; ServerSessionBegin (entry 3, 0x38)
    h.connect_original(3);
    std::vector<std::uint8_t> sb(0x38, 0);
    put_str(sb, 0, 21, "1");
    put_i32(sb, 0x18, 1);      // the LocationID (lobby +0x1f38)
    put_i32(sb, 0x1c, 10411);  // KM_GetSoftwareID
    put_i32(sb, 0x20, 2);
    h.send(3, mid::MgclSessionBeginRequest, sb);
    const Frame sbr = h.take_one(3, mid::MgclSessionBeginResponse);
    const std::string mkey = get_str(sbr.body, 0x90, 17);
    require(sbr.body.size() == 0xb4 && sbr.body[0x15] == 0 && get_i32(sbr.body, 0x18) == 1 && mkey.size() == 16,
            "ServerSessionBeginResponse (entry 4): Confirmation +15 0, the MGCL SessionKey +90 (0x00445260)");
    // 134on7: MGCLInitialize's entry-4 fields (Msg04): +18 Type, +1c / +20 / +30 the first NetAddress, which
    // GlobalMediusTypeServerSessionBeginCallback 0x002cef90 keeps as the NAT service: type 3, the server's address
    // text (process_nat_resolution_timeslice compares the answer's source with it), the NAT UDP port.
    {
        std::vector<std::uint8_t> want(0xb4, 0);
        std::copy(sbr.body.begin(), sbr.body.begin() + 0x15, want.begin());  // the MessageID echo
        put_i32(want, 0x18, 1);
        put_i32(want, 0x1c, 3);
        put_str(want, 0x20, 16, "10.0.0.5");
        put_i32(want, 0x30, 10076);
        put_i32(want, 0x34, 1);
        put_str(want, 0x38, 16, "10.0.0.5");
        put_i32(want, 0x48, 10075);
        put_str(want, 0x90, 17, mkey);
        std::copy(sbr.body.begin() + 0xa1, sbr.body.begin() + 0xb2, want.begin() + 0xa1);  // the AccessKey
        require(get_str(sbr.body, 0, 21) == "1" && sbr.body == want,
                "ServerSessionBeginResponse bytes: NAT service 3 / 10.0.0.5 / 10076 at +1c, the server at +34");
    }
    // ServerAuthentication (entry 1, 0x4c: TrustLevel +18, NetAddress +1c: type 1, IP +20, port +30)
    std::vector<std::uint8_t> auth(0x4c, 0);
    put_str(auth, 0, 21, "1");
    put_i32(auth, 0x18, 1);
    put_i32(auth, 0x1c, 1);
    put_str(auth, 0x20, 16, "192.168.1.20");
    put_i32(auth, 0x30, 2002);
    h.send(3, mid::MgclAuthenticationRequest, auth);
    const Frame ar = h.take_one(3, mid::MgclAuthenticationResponse);
    require(ar.body.size() == 0xb4 && ar.body[0x15] == 0 && get_str(ar.body, 0x90, 17) == mkey &&
                get_i32(ar.body, 0x18 + 4 + 0x14) == 10075,
            "ServerAuthenticationResponse (entry 2): the ConnectInfo of the reconnect (0x00444e10)");
    // MGCLDisconnect, then the reconnect's ServerReport (entry 0, 0x20: the MGCL key +0), no answer
    h.server.on_disconnect(3);
    h.connect_original(4);
    std::vector<std::uint8_t> rep(0x20, 0);
    put_str(rep, 0, 17, mkey);
    rep[0x12] = 1;
    rep[0x14] = 4;
    h.send(4, mid::MgclServerReport, rep);
    require(h.inbox[4].empty(), "ServerReport has no answer");
    // SFOMGCL_CreateGameOnSelf 0x00444460: CreateGameOnMe (entry 15, 0x1d4)
    auto create_on_me = [&](std::uint32_t c) {
        std::vector<std::uint8_t> cg(0x1d4, 0);
        put_str(cg, 0, 21, "1");
        put_str(cg, 0x15, 64, "HostA\t4\t2\t1\t" + std::to_string(host_id));  // SFOLobby_CreateGame's "%s\t%d\t%d\t%d\t%d"
        put_i32(cg, 0x55, static_cast<std::int32_t>(host_id));                 // GameStats: 00585e70 (creator, mission)
        put_i32(cg, 0x55 + 4, 2);
        put_i32(cg, 0x178, 10411);
        put_i32(cg, 0x17c, 4);
        put_i32(cg, 0x180, 1);
        put_i32(cg, 0x1d0, 1);
        h.send(c, mid::MgclCreateGameOnMeRequest, cg);
        return h.take_one(c, mid::MgclCreateGameOnMeResponse);
    };
    const Frame cr = create_on_me(4);
    const std::uint32_t world = static_cast<std::uint32_t>(get_i32(cr.body, 0x18));
    require(cr.body.size() == 0x1c && cr.body[0x15] == 0 && world > 0 && h.server.games().count(world) &&
                h.server.games().at(world).host_account == host_id && h.server.games().at(world).host_port == 2002,
            "CreateGameOnMeResponse (entry 16): Confirmation 0, the MediusWorldID +18; the game is the host's");
    // a PS2 joiner lists it, reads its info and joins (243 -> MGCL JoinGame to the host -> 36)
    const std::string kb = original_login(h, 5, "JoinerB");
    original_move(h, 5, 6, kb);
    std::vector<std::uint8_t> gl = original_request(0x30, "1", kb);
    h.send(6, mid::GameList, gl);
    const auto list = h.take(6, mid::GameListResponse);
    require(list.size() == 1 && static_cast<std::uint32_t>(get_i32(list[0].body, 0x1c)) == world &&
                get_str(list[0].body, 0x20, 64) == "HostA\t4\t2\t1\t" + std::to_string(host_id),
            "the game list shows the MGCL game");
    std::vector<std::uint8_t> gi = original_request(0x2c, "1", kb);
    put_i32(gi, 0x28, static_cast<std::int32_t>(world));
    h.send(6, mid::GameInfo, gi);
    const Frame info = h.take_one(6, mid::GameInfoResponse);
    require(static_cast<std::uint32_t>(get_i32(info.body, 0x34)) == host_id && get_i32(info.body, 0x38) == 2 &&
                get_i32(info.body, 0x184) == 1,
            "GameInfo: the host's GameStats (+34 creator, +38 mission), world status 1 (open, 0x0044e430)");
    auto join = [&](std::uint32_t c, const std::string& key) {
        std::vector<std::uint8_t> j = original_request(0xc4, "1", key);
        put_i32(j, 0x28, static_cast<std::int32_t>(world));
        put_i32(j, 0x50, 2);
        h.send(c, mid::JoinGameRequest, j);
    };
    join(6, kb);
    require(h.take(6, mid::JoinGameResponse).empty(), "the joiner waits for the host");
    const Frame ask = h.take_one(4, mid::MgclJoinGameRequest);
    require(ask.body.size() == 0xb4 && static_cast<std::uint32_t>(get_i32(ask.body, 0x18 + 0x34)) == world &&
                get_str(ask.body, 0x18 + 0x78, 17) == kb,
            "MGCL JoinGame (entry 9, 0xb4): the joiner's ConnectInfo +18 (the world +4c, its SessionKey +90)");
    std::vector<std::uint8_t> yes(0x68, 0);
    put_str(yes, 0, 21, get_str(ask.body, 0, 21));  // Callback_ServerJoinGame 0x004451b0 echoes the MessageID
    h.send(4, mid::MgclJoinGameResponse, yes);
    const Frame jr = h.take_one(6, mid::JoinGameResponse);
    require(jr.body.size() == 0xbc && get_i32(jr.body, 0x18) == 0 && get_i32(jr.body, 0x1c) == 2 &&
                get_str(jr.body, 0x20 + 8, 16) == "127.0.0.1" && get_i32(jr.body, 0x20 + 4 + 0x14) == 2002,
            "the host accepted: 36 with the host's address and its MGCL port");
    // 134on8: the JoinGameResponse (0xbc) against SFOLobby_Callback_JoinGame 0x0044e280 (+0x20.. to lobby +0x1c50,
    // the ConnectInfo Net_StartSessionSingleTry 0x0042a960 -> Net_ConnectGame 0x0042ab00 copies, 0x9c bytes) and
    // NetIConnect 0x002e0118: Type 2 (peer-to-peer UDP, NetConnect_PeerToPeerUDP 0x002e0760), the host as
    // {1 external, 2 internal} with the ServerAuthentication's port, the world +54, the joiner's SessionKey +98.
    {
        const auto& b = jr.body;
        std::vector<std::uint8_t> want(0xbc, 0);
        std::copy(b.begin(), b.begin() + 0x15, want.begin());
        put_i32(want, 0x1c, 2);
        put_i32(want, 0x20, 2);
        put_i32(want, 0x24, 1);
        put_str(want, 0x28, 16, "127.0.0.1");
        put_i32(want, 0x38, 2002);
        put_i32(want, 0x3c, 2);
        put_str(want, 0x40, 16, "127.0.0.1");
        put_i32(want, 0x50, 2002);
        put_i32(want, 0x54, static_cast<std::int32_t>(world));
        put_str(want, 0x98, 17, kb);
        std::copy(b.begin() + 0xa9, b.begin() + 0xba, want.begin() + 0xa9);  // the AccessKey
        require(b == want, "JoinGameResponse bytes: ConnectInfo Type 2, {1, host, 2002} {2, host, 2002}, the world");
    }
    // 134x1: a port joiner of the original host's game gets ConnectInfo Type 2 as well (the original wire is needed).
    h.connect(9, Platform::Pc);
    require(h.create(9, h.begin(9), "PortP", "pw") == status::Success && h.sign_in(9, "PortP", "pw") == status::Success,
            "port joiner login");
    h.send(9, mid::JoinGame, request::join_game("", world));
    const Frame ask_p = h.take_one(4, mid::MgclJoinGameRequest);
    std::vector<std::uint8_t> yes_p(0x68, 0);
    put_str(yes_p, 0, 21, get_str(ask_p.body, 0, 21));
    h.send(4, mid::MgclJoinGameResponse, yes_p);
    const Frame pj = h.take_one(9, mid::JoinGameResponse);
    require(get_i32(pj.body, 0x18) == 0 && get_i32(pj.body, 0x20) == 2 && get_i32(pj.body, 0x24) == 1 &&
                get_i32(pj.body, 0x3c) == 2 && get_str(pj.body, 0x40, 16) == "127.0.0.1" && get_i32(pj.body, 0x50) == 2002,
            "a port joiner of an original host: Type 2, {1, host, 2002} {2, host, 2002}");
    require(read_connect_info(pj.body, 0x20).port == 2002, "the port client's reader still finds the host's port");
    // the host refuses a second joiner (Confirmation nonzero)
    const std::string kc = original_login(h, 7, "JoinerC");
    original_move(h, 7, 8, kc);
    join(8, kc);
    const Frame ask2 = h.take_one(4, mid::MgclJoinGameRequest);
    std::vector<std::uint8_t> no(0x68, 0);
    put_str(no, 0, 21, get_str(ask2.body, 0, 21));
    no[0x15] = 1;
    h.send(4, mid::MgclJoinGameResponse, no);
    require(get_i32(h.take_one(8, mid::JoinGameResponse).body, 0x18) == status::RequestDenied, "the host refused: -985");
    // EndGameOnMe (entry 17, 0x1c: the world +18) -> entry 18 (0x16)
    std::vector<std::uint8_t> end(0x1c, 0);
    put_str(end, 0, 21, "1");
    put_i32(end, 0x18, static_cast<std::int32_t>(world));
    h.send(4, mid::MgclEndGameOnMeRequest, end);
    const Frame er = h.take_one(4, mid::MgclEndGameOnMeResponse);
    require(er.body.size() == 0x16 && er.body[0x15] == 0 && !h.server.games().count(world), "EndGameOnMe closes it");
    // a second game; losing the MGCL connection closes it
    const std::uint32_t world2 = static_cast<std::uint32_t>(get_i32(create_on_me(4).body, 0x18));
    require(h.server.games().count(world2), "a second game");
    h.server.on_disconnect(4);
    require(!h.server.games().count(world2), "the host's MGCL connection closed: the game is gone");
}

// 134on6 (ONLINE.md §8.8): two original clients (two PCSX2 copies) in one lobby channel, then one hosts through MGCL
// and the other joins. Each request is laid out as the decomp's API builds it (the helpers above). The two consoles
// come from different addresses here as in the PCSX2 pair (each copy on its own host adapter).
void test_original_two_clients() {
    ServerConfig cfg;
    cfg.original_port = 10075;
    cfg.port = 10080;
    cfg.public_ip = "10.0.0.5";
    Harness h(cfg);
    // both log in and make the MLS move
    const std::string ka = original_login(h, 1, "AgentA");
    original_move(h, 1, 2, ka);
    const std::string kb = original_login(h, 11, "AgentB");
    original_move(h, 11, 12, kb);
    std::uint32_t id_a = 0, id_b = 0;
    for (const auto& p : h.server.players()) {
        if (p.name == "AgentA") id_a = p.account_id;
        if (p.name == "AgentB") id_b = p.account_id;
    }
    require(id_a && id_b && id_a != id_b, "two original accounts are logged in");
    // the main lobby channel: A's FindWorldByName finds none and A creates it (SFOLobby_CreateChannel 0x004524c0);
    // B finds it by the same name and joins (SFOLobby_JoinChannel 0x00452050); each then moves its connection
    auto find = [&](std::uint32_t c, const std::string& key, const std::string& name) {
        std::vector<std::uint8_t> f = original_request(0x6c, "", key);
        put_str(f, 0x26, 0x42, name);
        put_i32(f, 0x68, 1);
        h.send(c, mid::FindWorldByName, f);
        return h.take(c, mid::FindWorldByNameResponse);
    };
    require(get_i32(find(2, ka, "MediusLobby_1").at(0).body, 0x18) == 1, "no channel yet");
    std::vector<std::uint8_t> cc = original_request(0x94, "1", ka);
    put_i32(cc, 0x28, 10411);
    put_i32(cc, 0x2c, 64);
    put_str(cc, 0x30, 64, "MediusLobby_1_0:");
    h.send(2, mid::CreateGame, cc);
    const std::int32_t lobby = get_i32(h.take_one(2, mid::CreateGameResponse).body, 0x1c);
    auto join_channel = [&](std::uint32_t c, const std::string& key) {
        std::vector<std::uint8_t> j = original_request(0x4c, "1", key);
        put_i32(j, 0x28, lobby);
        h.send(c, mid::JoinChannel, j);
        return get_i32(h.take_one(c, mid::JoinChannelResponse).body, 0x18);
    };
    require(join_channel(2, ka) == 0, "A joins the lobby channel");
    original_move(h, 2, 3, ka);
    const auto rows = find(12, kb, "MediusLobby_1");
    require(rows.size() == 1 && get_i32(rows[0].body, 0x44) == lobby, "B finds A's channel by name");
    require(join_channel(12, kb) == 0, "B joins the same channel");
    original_move(h, 12, 13, kb);
    // the player list (004516e0: PlayerList 0x1c, the channel +0x18) from both sides
    auto players = [&](std::uint32_t c) {
        std::vector<std::uint8_t> pl(0x1c, 0);
        put_str(pl, 0, 21, "1");
        put_i32(pl, 0x18, lobby);
        h.send(c, mid::PlayerList, pl);
        std::set<std::string> names;
        const auto list = h.take(c, mid::PlayerListResponse);
        for (const auto& f : list) names.insert(get_str(f.body, 0x20, 32));
        require(!list.empty() && list.back().body[0xcc] == 1, "the player list ends with EndOfList");
        return names;
    };
    const std::set<std::string> both = {"AgentA", "AgentB"};
    require(players(3) == both, "A's player list names A and B");
    require(players(13) == both, "B's player list names A and B");
    // chat both ways (MediusSendChatMessage, 0x70: +28 type 0, +30 text): ChatFwd (sender +1c, text +40)
    auto chat = [&](std::uint32_t c, const std::string& key, const std::string& text) {
        std::vector<std::uint8_t> m = original_request(0x70, "1", key);
        put_str(m, 0x30, 64, text);
        h.send(c, mid::ChatMessage, m);
    };
    chat(3, ka, "Hello from A");
    auto fwd = h.take(13, mid::ChatFwdMessage);
    require(fwd.size() == 1 && get_str(fwd[0].body, 0x1c, 32) == "AgentA" && get_str(fwd[0].body, 0x40, 64) == "Hello from A",
            "B gets A's chat line");
    chat(13, kb, "Hi A, this is B");
    fwd = h.take(3, mid::ChatFwdMessage);
    require(fwd.size() == 1 && get_str(fwd[0].body, 0x1c, 32) == "AgentB" && get_str(fwd[0].body, 0x40, 64) == "Hi A, this is B",
            "A gets B's reply");
    // A hosts through MGCL (SFOMGCL_Connect_MAS 0x004449c0): ServerSessionBegin, ServerAuthentication, the
    // reconnect's ServerReport, then CreateGameOnMe (SFOMGCL_CreateGameOnSelf 0x00444460)
    h.connect_original(4);
    std::vector<std::uint8_t> sb(0x38, 0);
    put_str(sb, 0, 21, "1");
    put_i32(sb, 0x18, 1);
    put_i32(sb, 0x1c, 10411);
    put_i32(sb, 0x20, 2);
    h.send(4, mid::MgclSessionBeginRequest, sb);
    const std::string mkey = get_str(h.take_one(4, mid::MgclSessionBeginResponse).body, 0x90, 17);
    std::vector<std::uint8_t> auth(0x4c, 0);
    put_str(auth, 0, 21, "1");
    put_i32(auth, 0x18, 1);
    put_i32(auth, 0x1c, 1);
    put_str(auth, 0x20, 16, "10.1.1.146");
    put_i32(auth, 0x30, 2002);
    h.send(4, mid::MgclAuthenticationRequest, auth);
    require(h.take_one(4, mid::MgclAuthenticationResponse).body[0x15] == 0, "A's MGCL authentication");
    h.server.on_disconnect(4);
    h.connect_original(5);
    std::vector<std::uint8_t> rep(0x20, 0);
    put_str(rep, 0, 17, mkey);
    h.send(5, mid::MgclServerReport, rep);
    std::vector<std::uint8_t> cg(0x1d4, 0);
    put_str(cg, 0, 21, "1");
    const std::string game_name = "AgentA\t4\t0\t0\t" + std::to_string(id_a);  // TORONTO1 (mission 0), open filter
    put_str(cg, 0x15, 64, game_name);
    put_i32(cg, 0x55, static_cast<std::int32_t>(id_a));
    put_i32(cg, 0x178, 10411);
    put_i32(cg, 0x17c, 4);
    put_i32(cg, 0x180, 1);
    put_i32(cg, 0x1b8, 2);
    put_str(cg, 0x1bc, 16, "10.1.1.146");
    put_i32(cg, 0x1cc, 6771);
    put_i32(cg, 0x1d0, 1);
    h.send(5, mid::MgclCreateGameOnMeRequest, cg);
    const Frame cr = h.take_one(5, mid::MgclCreateGameOnMeResponse);
    const std::uint32_t world = static_cast<std::uint32_t>(get_i32(cr.body, 0x18));
    require(cr.body[0x15] == 0 && h.server.games().count(world) && h.server.games().at(world).host_account == id_a,
            "A's game exists, owned by A");
    // B (still on its channel connection) lists it and joins: 243 -> MGCL JoinGame 9 to A -> A's 10 -> B's 36
    h.send(13, mid::GameList, original_request(0x30, "1", kb));
    const auto list = h.take(13, mid::GameListResponse);
    require(list.size() == 1 && static_cast<std::uint32_t>(get_i32(list[0].body, 0x1c)) == world &&
                get_str(list[0].body, 0x20, 64) == game_name,
            "B's game list shows A's game");
    std::vector<std::uint8_t> j = original_request(0xc4, "1", kb);
    put_i32(j, 0x28, static_cast<std::int32_t>(world));
    put_i32(j, 0x50, 2);
    j[0x54] = 0xAA;
    j[0x93] = 0xBB;
    put_i32(j, 0x94, 1);
    put_str(j, 0x98, 16, "98.121.232.151");
    put_i32(j, 0xa8, 6417);
    put_i32(j, 0xac, 2);
    put_str(j, 0xb0, 16, "10.1.1.146");
    put_i32(j, 0xc0, 6417);
    h.send(13, mid::JoinGameRequest, j);
    require(h.take(13, mid::JoinGameResponse).empty(), "B waits for A's answer");
    // a third original (C) asks at the same time: each forwarded join carries its own MessageID token
    const std::string kc = original_login(h, 21, "AgentC");
    original_move(h, 21, 22, kc);
    std::vector<std::uint8_t> jc = original_request(0xc4, "1", kc);
    put_i32(jc, 0x28, static_cast<std::int32_t>(world));
    put_i32(jc, 0x50, 2);
    h.send(22, mid::JoinGameRequest, jc);
    const auto asks = h.take(5, mid::MgclJoinGameRequest);
    require(asks.size() == 2 && get_str(asks[0].body, 0x18 + 0x78, 17) == kb && get_str(asks[1].body, 0x18 + 0x78, 17) == kc &&
                get_str(asks[0].body, 0, 21) != get_str(asks[1].body, 0, 21) &&
                get_i32(asks[0].body, 0x18) == 2 && get_i32(asks[0].body, 0x1c) == 1 &&
                get_i32(asks[0].body, 0x30) == 6417 && get_i32(asks[0].body, 0x34) == 2 &&
                get_str(asks[0].body, 0x38, 16) == "10.1.1.146" && get_i32(asks[0].body, 0x48) == 6417 &&
                asks[0].body[0x50] == 0xAA && asks[0].body[0x8f] == 0xBB,
            "both joins reach A as MGCL JoinGame (entry 9), with Type 2 P2P ConnectInfo, LAN address, and RSA key");
    // A answers C first (refused), then B (accepted): each answer reaches its own joiner
    std::vector<std::uint8_t> no(0x68, 0);
    put_str(no, 0, 21, get_str(asks[1].body, 0, 21));
    no[0x15] = 1;
    h.send(5, mid::MgclJoinGameResponse, no);
    require(h.take(13, mid::JoinGameResponse).empty() &&
                get_i32(h.take_one(22, mid::JoinGameResponse).body, 0x18) == status::RequestDenied,
            "A's refusal goes to C only");
    std::vector<std::uint8_t> yes(0x68, 0);
    put_str(yes, 0, 21, get_str(asks[0].body, 0, 21));
    yes[0x28] = 0xCC;
    yes[0x67] = 0xDD;
    h.send(5, mid::MgclJoinGameResponse, yes);
    const Frame jr = h.take_one(13, mid::JoinGameResponse);
    require(jr.body.size() == 0xbc && get_i32(jr.body, 0x18) == 0 && get_i32(jr.body, 0x1c) == 2 &&
                get_i32(jr.body, 0x20 + 4 + 0x14) == 2002 && get_i32(jr.body, 0x3c) == 2 &&
                get_str(jr.body, 0x40, 16) == "10.1.1.146" && get_i32(jr.body, 0x50) == 6771 &&
                jr.body[0x58] == 0xCC && jr.body[0x97] == 0xDD,
            "B's 36: success, peer to peer, A's external port, internal LAN address, and host RSA key");
    const auto& g = h.server.games().at(world);
    require(std::find(g.players.begin(), g.players.end(), id_b) != g.players.end(), "B is in A's game");
    // If B fails to connect P2P and runs SFOLobby_ExitGame (UpdateUserState 2 then 1), B leaves A's game cleanly
    std::vector<std::uint8_t> us2(0x18, 0);
    put_str(us2, 0, 17, kb);
    put_i32(us2, 0x14, 2);
    h.send(13, mid::UpdateUserState, us2);
    require(std::find(g.players.begin(), g.players.end(), id_b) == g.players.end() && g.players.size() == 1,
            "UpdateUserState(2) removes B from A's game so no ghost player remains");
    require(players(3).count("AgentA"), "A's lobby connection still answers the player list");

    // Server-side CGNAT UDP relay: a remote joiner behind CGNAT (100.64.0.0/10 / Symmetric NAT port rotation)
    // triggers ephemeral relay allocation, endpoint rewriting in MgclJoinGameRequest + JoinGameResponse, and
    // source-learned cross-socket UDP forwarding.
    {
        ServerConfig rcfg;
        rcfg.original_port = 10075;
        rcfg.port = 10080;
        rcfg.public_ip = "127.0.0.1";
        Harness rh(rcfg);
        rh.server.set_p2p_relay_bind_ip(0x7f000001u);

        UdpSocket host_udp, joiner_udp;
        std::string uerr;
        require(host_udp.open(0x7f000001u, 0, &uerr) && joiner_udp.open(0x7f000002u, 0, &uerr),
                "open local UDP sockets simulating PS2 host and CGNAT joiner");

        const std::string rka = original_login(rh, 1, "HostR");
        original_move(rh, 1, 2, rka);
        rh.connect_original(31, 0x7f000002u);  // distinct remote public IP
        std::vector<std::uint8_t> sb_b(msize::SessionBegin, 0);
        put_str(sb_b, 0, 21, "1");
        put_i32(sb_b, 0x28, 1);
        rh.send(31, mid::SessionBegin, sb_b);
        const std::string rkb = get_str(rh.take_one(31, mid::SessionBeginResponse).body, 0x30, 17);
        rh.send(31, mid::GetPolicy, request::policy(rkb, false));
        rh.take(31, mid::GetPolicyResponse);
        rh.send(31, mid::AccountRegistration, request::registration(rkb, "JoinerCG", "pw"));
        rh.take_one(31, mid::AccountRegistrationResponse);
        rh.send(31, mid::AccountLogin, request::login(rkb, "JoinerCG", "pw"));
        require(get_i32(rh.take_one(31, mid::AccountLoginResponse).body, 0x18) == 0, "JoinerCG login");

        std::uint32_t rid_a = 0, rid_b = 0;
        for (const auto& p : rh.server.players()) {
            if (p.name == "HostR") rid_a = p.account_id;
            if (p.name == "JoinerCG") rid_b = p.account_id;
        }
        require(rid_a && rid_b, "HostR and JoinerCG logged in");

        // In Region 1 (USA), default p2p_relay_mode="experimental" preserves direct P2P even for CGNAT joiners:
        rh.connect_original(4);
        std::vector<std::uint8_t> rsb(0x38, 0);
        put_str(rsb, 0, 21, "1");
        put_i32(rsb, 0x18, 1);
        put_i32(rsb, 0x1c, 10411);
        put_i32(rsb, 0x20, 2);
        rh.send(4, mid::MgclSessionBeginRequest, rsb);
        const std::string rmkey_usa = get_str(rh.take_one(4, mid::MgclSessionBeginResponse).body, 0x90, 17);
        std::vector<std::uint8_t> rauth(0x4c, 0);
        put_str(rauth, 0, 21, "1");
        put_i32(rauth, 0x18, 1);
        put_i32(rauth, 0x1c, 1);
        put_str(rauth, 0x20, 16, "127.0.0.1");
        put_i32(rauth, 0x30, host_udp.port());
        rh.send(4, mid::MgclAuthenticationRequest, rauth);
        rh.take_one(4, mid::MgclAuthenticationResponse);
        rh.server.on_disconnect(4);
        rh.connect_original(5);
        std::vector<std::uint8_t> rrep(0x20, 0);
        put_str(rrep, 0, 17, rmkey_usa);
        rh.send(5, mid::MgclServerReport, rrep);
        std::vector<std::uint8_t> rcg(0x1d4, 0);
        put_str(rcg, 0, 21, "1");
        put_str(rcg, 0x15, 64, "HostR\t4\t0\t0\t" + std::to_string(rid_a));
        put_i32(rcg, 0x55, static_cast<std::int32_t>(rid_a));
        put_i32(rcg, 0x178, 10411);
        put_i32(rcg, 0x17c, 4);
        put_i32(rcg, 0x180, 1);
        put_i32(rcg, 0x1b8, 2);
        put_str(rcg, 0x1bc, 16, "192.168.1.10");
        put_i32(rcg, 0x1cc, host_udp.port());
        put_i32(rcg, 0x1d0, 1);
        rh.send(5, mid::MgclCreateGameOnMeRequest, rcg);
        const std::uint32_t usa_world = static_cast<std::uint32_t>(get_i32(rh.take_one(5, mid::MgclCreateGameOnMeResponse).body, 0x18));

        std::vector<std::uint8_t> rj_usa = original_request(0xc4, "1", rkb);
        put_i32(rj_usa, 0x28, static_cast<std::int32_t>(usa_world));
        put_i32(rj_usa, 0x50, 2);
        put_i32(rj_usa, 0x94, 1);
        put_str(rj_usa, 0x98, 16, "127.0.0.2");
        put_i32(rj_usa, 0xa8, 38346);
        put_i32(rj_usa, 0xac, 2);
        put_str(rj_usa, 0xb0, 16, "100.64.1.25");
        put_i32(rj_usa, 0xc0, 6387);
        rh.send(31, mid::JoinGameRequest, rj_usa);
        const Frame rask_usa = rh.take_one(5, mid::MgclJoinGameRequest);
        require(static_cast<std::uint16_t>(get_i32(rask_usa.body, 0x30)) == 38346 &&
                    rh.server.p2p_relay().active_world_count() == 0,
                "Region 1 (USA) stays on direct P2P when p2p_relay_mode is experimental");
        rh.server.on_disconnect(5);

        // Now HostR selects Region 7 (EXPERIMENTAL) and hosts a game there:
        std::vector<std::uint8_t> pick_exp(msize::PickLocation, 0);
        put_str(pick_exp, 0, 21, "1");
        put_str(pick_exp, 0x15, 17, rka);
        put_i32(pick_exp, 0x28, kLocationExperimental);
        rh.send(2, mid::PickLocation, pick_exp);
        rh.take_one(2, mid::PickLocationResponse);

        rh.connect_original(6);
        put_i32(rsb, 0x18, kLocationExperimental);
        rh.send(6, mid::MgclSessionBeginRequest, rsb);
        const std::string rmkey = get_str(rh.take_one(6, mid::MgclSessionBeginResponse).body, 0x90, 17);
        rh.send(6, mid::MgclAuthenticationRequest, rauth);
        rh.take_one(6, mid::MgclAuthenticationResponse);
        rh.server.on_disconnect(6);
        rh.connect_original(5);
        put_str(rrep, 0, 17, rmkey);
        rh.send(5, mid::MgclServerReport, rrep);
        rh.send(5, mid::MgclCreateGameOnMeRequest, rcg);
        const std::uint32_t rworld = static_cast<std::uint32_t>(get_i32(rh.take_one(5, mid::MgclCreateGameOnMeResponse).body, 0x18));

        // JoinerCG reports CGNAT internal address 100.64.1.25 and a NAT-translated port (38346 != 6387),
        // while its actual outbound UDP socket uses joiner_udp.port() (simulating Symmetric NAT port rotation):
        std::vector<std::uint8_t> rj = original_request(0xc4, "1", rkb);
        put_i32(rj, 0x28, static_cast<std::int32_t>(rworld));
        put_i32(rj, 0x50, 2);
        put_i32(rj, 0x94, 1);
        put_str(rj, 0x98, 16, "127.0.0.2");
        put_i32(rj, 0xa8, 38346);
        put_i32(rj, 0xac, 2);
        put_str(rj, 0xb0, 16, "100.64.1.25");
        put_i32(rj, 0xc0, 6387);
        rh.send(31, mid::JoinGameRequest, rj);

        const Frame rask = rh.take_one(5, mid::MgclJoinGameRequest);
        const std::uint16_t joiner_relay_port = static_cast<std::uint16_t>(get_i32(rask.body, 0x30));
        require(rh.server.is_account_cgnat(rid_b) &&
                    joiner_relay_port != 0 && joiner_relay_port != 38346 && joiner_relay_port != 6387 &&
                    get_str(rask.body, 0x20, 16) == "127.0.0.1" &&
                    get_str(rask.body, 0x38, 16) == "127.0.0.1" &&
                    static_cast<std::uint16_t>(get_i32(rask.body, 0x48)) == joiner_relay_port,
                "MgclJoinGameRequest rewrites both External and Internal NetAddress to the server relay endpoint");

        std::vector<std::uint8_t> ryes(0x68, 0);
        put_str(ryes, 0, 21, get_str(rask.body, 0, 21));
        rh.send(5, mid::MgclJoinGameResponse, ryes);
        const Frame rjr = rh.take_one(31, mid::JoinGameResponse);
        const std::uint16_t host_relay_port = static_cast<std::uint16_t>(get_i32(rjr.body, 0x38));
        require(host_relay_port != 0 && host_relay_port != host_udp.port() &&
                    host_relay_port != joiner_relay_port &&
                    get_str(rjr.body, 0x28, 16) == "127.0.0.1" &&
                    get_str(rjr.body, 0x40, 16) == "127.0.0.1" &&
                    static_cast<std::uint16_t>(get_i32(rjr.body, 0x50)) == host_relay_port,
                "JoinGameResponse rewrites both External and Internal NetAddress to the host's relay endpoint");

        // Host sends its initial rt_udp pre-accept packet to joiner_relay_port BEFORE JoinerCG has sent its first packet
        // (JoinerCG's actual socket is on 127.0.0.1:joiner_udp.port(), not 127.0.0.2:38346):
        const std::vector<std::uint8_t> host_pkt = {0x40, 0x00, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x01, 0x00, 0x00, 0x00, 'H', 'O', 'S', 'T'};
        const std::vector<std::uint8_t> joiner_pkt = {0x40, 0x00, 0x04, 0x00, 0x55, 0x66, 0x77, 0x88, 0x01, 0x00, 0x00, 0x00, 'J', 'O', 'I', 'N'};
        require(host_udp.send_to(0x7f000001u, joiner_relay_port, host_pkt), "host sends to joiner relay port");
        for (int tries = 0; tries < 20 && rh.server.poll_p2p_relay() == 0; ++tries) {}
        // Now JoinerCG sends its rt_udp connect packet from its Symmetric-NAT port (joiner_udp.port()) to host_relay_port:
        require(joiner_udp.send_to(0x7f000001u, host_relay_port, joiner_pkt), "joiner sends to host relay port");
        for (int tries = 0; tries < 20 && rh.server.poll_p2p_relay() == 0; ++tries) {}

        std::optional<UdpSocket::Datagram> rx_host, rx_joiner;
        for (int tries = 0; tries < 20 && (!rx_host || !rx_joiner); ++tries) {
            rh.server.poll_p2p_relay();
            if (!rx_host) rx_host = host_udp.receive();
            if (!rx_joiner) rx_joiner = joiner_udp.receive();
        }
        require(rx_host && rx_host->port == joiner_relay_port && rx_host->bytes == joiner_pkt,
                "host receives joiner's packet from joiner_relay_port");
        require(rx_joiner && rx_joiner->port == host_relay_port && rx_joiner->bytes == host_pkt,
                "joiner receives host's replayed handshake packet from host_relay_port at its Symmetric-NAT port");

        rh.server.on_disconnect(5);
        require(rh.server.p2p_relay().active_world_count() == 0, "closing the world cleans up all CGNAT relay sockets");

        // Cross-process EXPERIMENTAL region worker handoff (front-door 10075 -> worker 10078 via handoff_path):
        const std::string handoff_file = "test_omega_handoff_exp.txt";
        std::error_code ec;
        std::filesystem::remove(handoff_file, ec);
        ServerConfig mas_cfg;
        mas_cfg.public_ip = "127.0.0.1";
        mas_cfg.original_port = 10075;
        mas_cfg.nat_port = 10075;
        mas_cfg.sfos_region_ports[OmegaServer::kLocationExperimental] = 10078;
        mas_cfg.handoff_path = handoff_file;
        Harness mas_h(mas_cfg);

        ServerConfig exp_cfg;
        exp_cfg.public_ip = "127.0.0.1";
        exp_cfg.original_port = 10078;
        exp_cfg.nat_port = 10078;
        exp_cfg.sfos_region_ports[OmegaServer::kLocationExperimental] = 10078;
        exp_cfg.handoff_path = handoff_file;
        Harness exp_h(exp_cfg);
        // Share the same account for handoff login:
        mas_h.connect_original(10);
        const std::string exp_key = mas_h.begin(10);
        mas_h.send(10, mid::GetPolicy, request::policy(exp_key, false));
        mas_h.take(10, mid::GetPolicyResponse);
        mas_h.create(10, exp_key, "ExpWorkerUser", "pw");
        exp_h.accounts.create("ExpWorkerUser", "pw", 1000);
        std::vector<std::uint8_t> pick7(msize::PickLocation, 0);
        put_str(pick7, kSessionKeyOffset, kSessionKeyLength, exp_key);
        put_i32(pick7, 0x28, OmegaServer::kLocationExperimental);
        mas_h.send(10, mid::PickLocation, pick7);
        (void)mas_h.take_one(10, mid::PickLocationResponse);

        mas_h.send(10, mid::AccountLogin, request::login(exp_key, "ExpWorkerUser", "pw"));
        const Frame login_resp = mas_h.take_one(10, mid::AccountLoginResponse);
        require(get_i32(login_resp.body, kStatusOffset) == status::Success &&
                    static_cast<std::uint16_t>(get_i32(login_resp.body, 0x40)) == 10078,
                "AccountLoginResponse in EXPERIMENTAL region hands off ConnectInfo port to worker 10078");
        mas_h.server.on_disconnect(10);

        // Client connects to worker (10078) and resumes its session via handoff_path:
        exp_h.connect_original(20);
        std::vector<std::uint8_t> st20(msize::UpdateUserState, 0);
        put_str(st20, 0, kSessionKeyLength, exp_key);
        put_i32(st20, 0x14, 1);
        exp_h.send(20, mid::UpdateUserState, st20);
        require(exp_h.server.players().size() == 1 && exp_h.server.players()[0].name == "ExpWorkerUser",
                "worker 10078 resumes the handed-off EXPERIMENTAL login session");
        {
            // Verify default EXPERIMENTAL region game fixes (tokyo_hazmat, carthage3_swat, ukraine_ivankov, audio_dialogue):
            require(exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationExperimental, "tokyo_hazmat") &&
                        exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationExperimental, "carthage3_swat") &&
                        exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationExperimental, "ukraine_ivankov") &&
                        exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationExperimental, "audio_dialogue") &&
                        !exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationUsa, "ukraine_ivankov"),
                    "default SFOS region fixes enabled only in EXPERIMENTAL");
            const auto pokes = exp_h.take(20, rt::MemoryPoke);
            std::map<std::uint32_t, std::uint32_t> poked_words;
            for (const auto& pk : pokes) {
                if (pk.body.size() >= 12) {
                    const auto addr = static_cast<std::uint32_t>(get_i32(pk.body, 0));
                    const auto len = static_cast<std::uint32_t>(get_i32(pk.body, 4));
                    if (len == 4 && pk.body.size() == 12)
                        poked_words[addr] = static_cast<std::uint32_t>(get_i32(pk.body, 8));
                    else if (len >= 4 && pk.body.size() == 8 + len)
                        poked_words[addr] = static_cast<std::uint32_t>(get_i32(pk.body, 8));
                }
            }
            require(poked_words[0x000D0000u] == 0x0C03414Fu &&
                        poked_words[0x001C8870u] == 0x08034000u &&
                        poked_words[0x001C93C0u] == 0x0C034040u &&
                        !poked_words.contains(0x003DE33Cu) &&
                        !poked_words.contains(0x00133DE0u) &&
                        !poked_words.contains(0x00133DE8u),
                    "EXPERIMENTAL worker pokes global Audio Dialogue Manager in lobby and holds mission-scoped fixes until mission entry");

            // Disabling audio_dialogue live via admin command unhooks 0x001C8870 back to vanilla 0x24080001:
            exp_h.server.admin_command("region 7 fix audio_dialogue 0", "test");
            const auto unhook_pokes = exp_h.take(20, rt::MemoryPoke);
            bool restored_vanilla = false;
            for (const auto& pk : unhook_pokes) {
                if (pk.body.size() == 12 && static_cast<std::uint32_t>(get_i32(pk.body, 0)) == 0x001C8870u &&
                    static_cast<std::uint32_t>(get_i32(pk.body, 8)) == 0x24080001u)
                    restored_vanilla = true;
            }
            require(!exp_h.server.sfos_region_fix_enabled(OmegaServer::kLocationExperimental, "audio_dialogue") &&
                        restored_vanilla,
                    "disabling audio_dialogue restores vanilla instruction at 0x001C8870");
            exp_h.server.admin_command("region 7 fix audio_dialogue 1", "test");
            (void)exp_h.take(20, rt::MemoryPoke);
        }

        // Host starts MGCL session on front-door MAS (10075) for EXPERIMENTAL (location 7) and is handed off to 10078:
        mas_h.connect_original(11);
        std::vector<std::uint8_t> msb7(msize::MgclSessionBeginRequest, 0);
        put_str(msb7, 0, kMessageIdLength, "M7");
        put_i32(msb7, 0x18, OmegaServer::kLocationExperimental);
        put_i32(msb7, 0x1c, 10411);
        put_i32(msb7, 0x20, 2);
        mas_h.send(11, mid::MgclSessionBeginRequest, msb7);
        const Frame msbr7 = mas_h.take_one(11, mid::MgclSessionBeginResponse);
        const std::string mkey7 = get_str(msbr7.body, 0x90, 17);
        std::vector<std::uint8_t> ma7(msize::MgclAuthenticationRequest, 0);
        put_str(ma7, 0, kMessageIdLength, "A7");
        put_i32(ma7, 0x18, 1);
        put_i32(ma7, 0x1c, 1);
        put_str(ma7, 0x20, 16, "127.0.0.1");
        put_i32(ma7, 0x30, 3658);
        mas_h.send(11, mid::MgclAuthenticationRequest, ma7);
        const Frame mar7 = mas_h.take_one(11, mid::MgclAuthenticationResponse);
        require(mar7.body[0x15] == 0 && static_cast<std::uint16_t>(get_i32(mar7.body, 0x30)) == 10078,
                "MgclAuthenticationResponse for EXPERIMENTAL hands off ConnectInfo port to worker 10078");
        mas_h.server.on_disconnect(11);

        // Host connects MGCL socket to worker (10078) and creates Carthage 3 (mission 2) game on worker:
        exp_h.connect_original(21);
        std::vector<std::uint8_t> mrep7(msize::MgclServerReport, 0);
        put_str(mrep7, 0, 17, mkey7);
        exp_h.send(21, mid::MgclServerReport, mrep7);
        std::vector<std::uint8_t> mcg7(msize::MgclCreateGameOnMeRequest, 0);
        put_str(mcg7, 0, kMessageIdLength, "C7");
        put_str(mcg7, 0x15, 64, "ExpWorkerUser\t4\t2\t0\t1");
        put_i32(mcg7, 0x178, 10411);
        put_i32(mcg7, 0x17c, 4);
        put_i32(mcg7, 0x180, 1);
        exp_h.send(21, mid::MgclCreateGameOnMeRequest, mcg7);
        const Frame mcgr7 = exp_h.take_one(21, mid::MgclCreateGameOnMeResponse);
        require(mcgr7.body[0x15] == 0 && exp_h.server.games().size() == 1 && mas_h.server.games().empty(),
                "MGCL game in EXPERIMENTAL region is created on worker 10078 and isolated from MAS 10075");
        {
            const auto host_pokes = exp_h.take(20, rt::MemoryPoke);
            std::map<std::uint32_t, std::uint32_t> host_words;
            for (const auto& pk : host_pokes) {
                if (pk.body.size() >= 12)
                    host_words[static_cast<std::uint32_t>(get_i32(pk.body, 0))] =
                        static_cast<std::uint32_t>(get_i32(pk.body, 8));
            }
            require(host_words[0x00365600u] == 0xDFBF0030u &&
                        host_words[0x00133DE0u] == 0x080D9580u &&
                        !host_words.contains(0x003DE33Cu) &&
                        !host_words.contains(0x00133DE8u),
                    "hosting Carthage 3 pokes host-only Carthage 3 cave/hook without hooking Tokyo or Ukraine");
        }
        std::filesystem::remove(handoff_file, ec);
    }
}

// PORT-ONLY (132on2g, ONLINE.md §6.15): the recent players (cap::Social, ext 0xF080 -> 0xF081) and the chat filter
// (the server's default for every session; a port client's own choice, ext 0xF082).
void test_recent_players_and_chat_filter() {
    Harness h;
    std::uint32_t gabe = 0, ps2 = 0;
    h.connect(1, Platform::Pc);
    h.connect_original(2);
    h.connect(3, Platform::Switch);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Ps2Guy", "pw");
    h.create(3, h.begin(3), "Nina", "pw");
    require(h.sign_in(1, "Gabe", "pw", &gabe) == 0 && h.sign_in(2, "Ps2Guy", "pw", &ps2) == 0 &&
                h.sign_in(3, "Nina", "pw") == 0,
            "sign in");
    auto chat_texts = [&](std::uint32_t c) {
        std::vector<std::string> out;
        for (const Frame& f : h.take(c, mid::ChatFwdMessage)) out.push_back(get_str(f.body, 0x40, 64));
        return out;
    };
    // The filter: on by default for every session (the original's server-side filter); Nina turns hers off.
    h.send(3, ext::ChatFilter, ExtWriter().u8(0).bytes());
    h.send(1, mid::ChatMessage, request::chat("", "oh shit, a cockpit"));
    require(chat_texts(2) == std::vector<std::string>{"oh ****, a cockpit"}, "the PS2 session gets the filtered text");
    require(chat_texts(3) == std::vector<std::string>{"oh shit, a cockpit"}, "Nina chose no filter");
    h.send(2, mid::TextFilter, request::text_filter("", "bastards", 0));
    require(get_str(h.take_one(2, mid::TextFilterResponse).body, 0x15, 64) == "********", "TextFilter (152 -> 153) masks");
    require(h.server.admin_command("filter off", "console").find("chat_filter=0") == 0, "filter off");
    h.send(1, mid::ChatMessage, request::chat("", "shit"));
    require(chat_texts(2) == std::vector<std::string>{"shit"}, "the server's default off");
    require(h.server.admin_command("filter test what the fuck", "console") == "what the ****", "filter test");
    h.server.admin_command("filter on", "console");
    require(std::any_of(h.logs.begin(), h.logs.end(),
                        [](const std::string& l) { return l.find("oh shit, a cockpit") != std::string::npos; }),
            "the log keeps the raw text");

    // The recent players: both sides of a game, newest first; the PS2 session never gets the list.
    const std::uint32_t world = h.host(1);
    require(get_i32(h.join(2, world).body, kStatusOffset) == 0, "the PS2 player joins");
    h.inbox.clear();
    h.send(1, ext::RecentPlayers, {});
    const Frame list = h.take_one(1, ext::RecentPlayersList);
    ExtReader r(list.body);
    require(r.u16() == 1 && r.u32() == ps2 && r.str() == "Ps2Guy", "Gabe's recent player");
    const auto platform = r.u8();
    const auto online = r.u8();
    r.u32();
    require(r.ok() && online == 1 && static_cast<Platform>(platform) == Platform::Ps2,
            "online; an original session is a PS2");
    require(h.server.social().recent(ps2).size() == 1 && h.server.social().recent(ps2)[0].account == gabe,
            "the PS2 player's recent list is kept (for the console)");
    h.send(2, ext::RecentPlayers, {});
    for (const Frame& f : h.inbox[2]) require(f.type < 0xF000, "a PS2 session got extension " + std::to_string(f.type));
    h.connect(4, Platform::Pc, cap::All & ~cap::Social);
    h.create(4, h.begin(4), "Old", "pw");
    h.sign_in(4, "Old", "pw");
    h.send(4, ext::RecentPlayers, {});
    require(h.take(4, ext::RecentPlayersList).empty(), "no list without cap::Social");
    require(h.server.admin_command("recent Gabe", "console").find("\n  Ps2Guy (world ") != std::string::npos,
            "the console's recent");
}

// PORT-ONLY (132on2g, ONLINE_DEPLOY.md): the admin shutdown / restart: warnings, the due time, the closing.
void test_lifecycle() {
    Harness h;
    h.connect(1, Platform::Pc);
    h.connect_original(2);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Ps2Guy", "pw");
    h.sign_in(1, "Gabe", "pw");
    h.sign_in(2, "Ps2Guy", "pw");
    h.inbox.clear();
    require(h.server.admin_command("shutdown 60 maintenance", "console").rfind("shutdown in 60 s", 0) == 0, "shutdown 60");
    auto n = h.notices(1);
    require(n.size() == 1 && n[0].first == notice::Shutdown && n[0].second == "The server shuts down in 60 s: maintenance",
            "the port player's notice");
    auto ps2 = h.take(2, rt::SystemMessage);
    require(ps2.size() == 1 && decode_system_message(ps2[0].body)->text ==
                                   "<SFO_ServerMessage>The server shuts down in 60 s: maintenance",
            "the PS2 player's server message (RT system message, 133on1)");
    require(h.server.admin_command("status", "console").find("shutdown pending in 60 s: maintenance") != std::string::npos,
            "status shows the pending shutdown");
    h.now += 20;
    h.server.tick();
    require(h.notices(1).empty(), "no warning between the marks");
    h.now += 11;
    h.server.tick();
    n = h.notices(1);
    require(n.size() == 1 && n[0].second == "The server shuts down in 29 s: maintenance", "the 30 s mark");
    require(h.server.lifecycle_due() == OmegaServer::Lifecycle::None, "not due yet");
    require(h.server.admin_command("shutdown cancel", "console") == "cancelled" &&
                h.server.lifecycle_pending() == OmegaServer::Lifecycle::None,
            "cancel");
    require(h.notices(1).back().second == "The server shutdown was cancelled.", "the cancel is announced");
    h.server.admin_command("restart now", "console");
    require(h.server.lifecycle_due() == OmegaServer::Lifecycle::Restart, "restart now: due");
    const std::uint32_t world = h.host(1);
    require(world != 0, "a game");
    h.server.shutdown_sessions("The server is restarting now.");
    require(h.closed.count(1) && h.closed.count(2) && h.server.games().empty() && h.server.players().empty(),
            "every session closed, every game ended");
    require(h.notices(1).back().second == "The server is restarting now.", "the goodbye");
    require(h.server.lifecycle_pending() == OmegaServer::Lifecycle::None, "the stop is consumed");
    require(h.server.admin_command("shutdown soon", "console").rfind("shutdown in 60 s", 0) == 0,
            "a reason without a time: the default 60 s");
}

// PORT-ONLY (132on2g): the stores' durable writes and recovery, and the rotating log.
void test_durable_files() {
    const std::filesystem::path dir = std::filesystem::current_path() / "online_test_files";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto file = dir / "store.txt";
    auto read = [](const std::filesystem::path& p) {
        std::ifstream in(p, std::ios::binary);
        std::stringstream s;
        s << in.rdbuf();
        return s.str();
    };
    write_file_atomic(file, "good 1\n", 2, 0);
    write_file_atomic(file, "good 2\n", 2, 0);
    require(read(file) == "good 2\n" && read(backup_path(file, 1)) == "good 1\n" && !std::filesystem::exists(file.string() + ".tmp"),
            "the write and its backup");
    std::string loaded;
    std::vector<std::string> log;
    auto load = [&] {
        const std::string text = read(file);
        if (text.rfind("good", 0) != 0) throw std::runtime_error("malformed line 1");
        loaded = text;
    };
    auto say = [&](const std::string& l) { log.push_back(l); };
    // A torn save: the file is garbage, a .tmp is left behind.
    { std::ofstream(file, std::ios::binary) << "\x01\x02garbage"; }
    { std::ofstream(file.string() + ".tmp", std::ios::binary) << "half"; }
    load_or_recover(file, 2, load, say, 1234);
    require(loaded == "good 1\n" && read(file) == "good 1\n", "recovered from .bak.1");
    require(std::filesystem::exists(file.string() + ".corrupt-1234") && !std::filesystem::exists(file.string() + ".tmp"),
            "the bad file kept aside, the .tmp removed");
    require(log.size() == 3 && log[2].find("recovered from") != std::string::npos, "each step logged");
    // No good backup: the error stands and the file is left as it was.
    { std::ofstream(file, std::ios::binary) << "bad"; }
    std::filesystem::remove(backup_path(file, 1));
    std::filesystem::remove(backup_path(file, 2));
    bool threw = false;
    try {
        load_or_recover(file, 2, load, say, 1235);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    require(threw && read(file) == "bad" && !std::filesystem::exists(file.string() + ".corrupt-1235"), "no backup: refused");

    // The log: rotated at the cap, `keep` files kept.
    const auto log_path = dir / "server.log";
    {
        RotatingLog rl;
        require(rl.open(log_path, 100, 2), "log open");
        for (int i = 0; i < 12; ++i) rl.write_line(std::string(29, static_cast<char>('a' + i)));  // 30 bytes a line
        require(rl.rotations() == 3 && rl.size() == 90, "rotated three times: " + std::to_string(rl.rotations()));
    }
    require(read(log_path) == std::string(29, 'j') + "\n" + std::string(29, 'k') + "\n" + std::string(29, 'l') + "\n" &&
                read(RotatingLog::rotated_path(log_path, 1)).substr(0, 29) == std::string(29, 'g') &&
                read(RotatingLog::rotated_path(log_path, 2)).substr(0, 29) == std::string(29, 'd') &&
                !std::filesystem::exists(RotatingLog::rotated_path(log_path, 3)),
            "the newest lines in the log, two older files");
    {
        RotatingLog rl;
        rl.open(log_path, 0, 2);
        for (int i = 0; i < 10; ++i) rl.write_line("unbounded");
        require(rl.rotations() == 0, "log_max_bytes 0: never rotated");
        // An operator (or a test script) reads the log while the server still writes it.
        require(read(log_path).find("unbounded\n") != std::string::npos, "the open log is readable");
    }
    std::filesystem::remove_all(dir);
}

// 132on2h (ONLINE.md §6.16): the anti-abuse limits: login attempts per address and per account name, the chat budget
// (drop, tell, then disconnect a flooder), repeated flood disconnects blocking the address, the keys, `limits clear`,
// the pruning, and an original (PS2-kind) session told only through the original wire.
void test_anti_abuse() {
    {
        ServerConfig cfg;
        const auto extra = parse_server_config(
            "login_attempts_per_ip=7\nlogin_attempts_per_account=4\nchat_per_minute=12\nchat_burst=5\n"
            "chat_per_minute_ip=50\nchat_flood_kick=2\nflood_block_after=4\nflood_window=5m\nflood_block=1h\n",
            cfg);
        require(extra.empty() && cfg.login_attempts_per_ip == 7 && cfg.login_attempts_per_account == 4 &&
                    cfg.chat_per_minute == 12 && cfg.chat_burst == 5 && cfg.chat_per_minute_ip == 50 &&
                    cfg.chat_flood_kick == 2 && cfg.flood_block_after == 4 && cfg.flood_window == 300 &&
                    cfg.flood_block == 3600,
                "the anti-abuse keys parse (durations too)");
        const ServerConfig d;
        require(d.login_attempts_per_ip == 30 && d.login_attempts_per_account == 10 && d.chat_per_minute == 30 &&
                    d.chat_burst == 10 && d.chat_per_minute_ip == 120 && d.chat_flood_kick == 5 &&
                    d.flood_block_after == 3 && d.flood_window == 600 && d.flood_block == 900,
                "the anti-abuse defaults");
    }
    {  // login attempts per address (account creation counts too)
        ServerConfig cfg;
        cfg.login_attempts_per_ip = 4;
        cfg.login_attempts_per_account = 0;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        require(h.create(1, h.begin(1), "Gabe", "right") == status::Success, "created (attempt 1)");
        for (int i = 0; i < 3; ++i) require(h.sign_in(1, "Gabe", "right") == status::Success, "attempts 2..4");
        h.notices(1);
        require(h.sign_in(1, "Gabe", "right") == status::PlayerNotPrivileged, "the fifth attempt in a minute is refused");
        const auto n = h.notices(1);
        require(!n.empty() && n.back().second.find("Too many login attempts") != std::string::npos, "the refusal's notice");
        require(std::any_of(h.logs.begin(), h.logs.end(),
                            [](const std::string& l) { return l.find("abuse: login 'Gabe' from 127.0.0.1 refused, over login_attempts_per_ip=4") == 0; }),
                "the refusal is logged");
        require(h.create(1, h.begin(1), "Other", "pw") == status::WMError && !h.accounts.find("Other"),
                "account creation is refused too");
        h.connect(2, Platform::Pc, cap::All, 0x0a000002);
        require(h.create(2, h.begin(2), "Second", "pw") == status::Success && h.sign_in(2, "Second", "pw") == status::Success,
                "another address creates and logs in");
        h.server.on_disconnect(2);
        h.now += 15;  // a quarter of a minute: one attempt back
        require(h.sign_in(1, "Gabe", "right") == status::Success, "the budget refills");
        require(h.sign_in(1, "Gabe", "right") == status::PlayerNotPrivileged, "but only by the rate");
        require(h.server.admin_command("limits", "console").find("1 address block(s)") == std::string::npos &&
                    h.server.admin_command("limits", "console").find("3 login attempt(s) refused") != std::string::npos,
                "limits counts the refusals");
        h.server.admin_command("limits clear", "console");
        require(h.sign_in(1, "Gabe", "right") == status::Success, "limits clear empties the buckets");
    }
    {  // login attempts per account name, from many addresses
        ServerConfig cfg;
        cfg.login_attempts_per_ip = 0;
        cfg.login_attempts_per_account = 3;
        cfg.login_failures = 0;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        require(h.create(1, h.begin(1), "Lian", "right") == status::Success, "created (not a login attempt)");
        for (std::uint32_t c = 2; c <= 4; ++c) {
            h.connect(c, Platform::Pc, cap::All, 0x0a000000 + c);
            require(h.sign_in(c, "lian", c == 4 ? "right" : "guess") ==
                        (c == 4 ? status::Success : status::InvalidPassword),
                    "attempts 1..3 from three addresses");
        }
        h.connect(5, Platform::Pc, cap::All, 0x0a000005);
        h.server.on_disconnect(4);
        require(h.sign_in(5, "LIAN", "right") == status::PlayerNotPrivileged, "the fourth on that name is refused (any case)");
        require(h.sign_in(5, "Nobody", "x") == status::AccountNotFound, "other names are not affected");
        h.now += 61;
        h.server.tick();  // the pruning forgets the refilled buckets
        h.connect(6, Platform::Pc, cap::All, 0x0a000006);
        require(h.sign_in(6, "Lian", "right") == status::Success, "a minute later");
    }
    {  // chat: dropped past the budget, the sender told; chat_flood_kick drops a minute disconnect it
        ServerConfig cfg;
        cfg.chat_per_minute = 6;
        cfg.chat_burst = 3;
        cfg.chat_per_minute_ip = 0;
        cfg.chat_flood_kick = 2;
        cfg.flood_block_after = 0;
        Harness h(cfg);
        h.connect(1, Platform::Pc);
        h.create(1, h.begin(1), "Spam", "pw");
        require(h.sign_in(1, "Spam", "pw") == status::Success, "sender");
        h.connect_original(2);
        h.create(2, h.begin(2), "Ps2Reader", "pw");
        require(h.sign_in(2, "Ps2Reader", "pw") == status::Success, "an original reader");
        h.inbox.clear();
        for (int i = 0; i < 4; ++i) h.send(1, mid::ChatMessage, request::chat("", "msg " + std::to_string(i)));
        require(h.take(2, mid::ChatFwdMessage).size() == 3, "the burst is delivered, the fourth dropped");
        auto n = h.notices(1);
        require(n.size() == 1 && n[0].first == notice::Info && n[0].second.find("too fast") != std::string::npos,
                "the sender is told (an ext::Notice for a port session)");
        h.now += 10;  // one message's worth
        h.send(1, mid::ChatMessage, request::chat("", "later"));
        require(h.take(2, mid::ChatFwdMessage).size() == 1 && !h.closed.count(1), "the budget refills");
        h.send(1, mid::ChatMessage, request::chat("", "again"));
        require(h.take(2, mid::ChatFwdMessage).empty() && h.closed.count(1), "the second drop in a minute disconnects");
        n = h.notices(1);
        require(!n.empty() && n.back().first == notice::Kicked, "with a Kicked notice");
        require(std::any_of(h.logs.begin(), h.logs.end(),
                            [](const std::string& l) { return l.find("abuse: Spam (127.0.0.1) disconnected for chat flooding") == 0; }),
                "the kick is logged");
    }
    {  // an original sender is told through a private ChatFwd from omega_server and gets no extension frame
        ServerConfig cfg;
        cfg.chat_per_minute = 60;
        cfg.chat_burst = 2;
        cfg.chat_flood_kick = 0;
        Harness h(cfg);
        h.connect_original(1);
        h.create(1, h.begin(1), "Ps2Spam", "pw");
        require(h.sign_in(1, "Ps2Spam", "pw") == status::Success, "an original sender");
        h.connect(2, Platform::Pc);
        h.create(2, h.begin(2), "Reader", "pw");
        require(h.sign_in(2, "Reader", "pw") == status::Success, "a reader");
        h.inbox.clear();
        for (int i = 0; i < 5; ++i) h.send(1, mid::ChatMessage, request::chat("", "x" + std::to_string(i)));
        require(h.take(2, mid::ChatFwdMessage).size() == 2 && !h.closed.count(1), "two delivered; no kick when chat_flood_kick=0");
        const auto own = h.take(1, rt::SystemMessage);
        require(own.size() == 3 && sysmsg::event(0, decode_system_message(own[0].body)->text).type == 10,
                "each drop is told as a server message (RT system message, NETMESS 10; 133on1)");
        for (const auto& f : h.inbox[1]) require(f.type < 0xF000, "no extension frame reaches an original session");
    }
    {  // flood disconnects: flood_block_after of them within flood_window block the address for flood_block
        ServerConfig cfg;
        cfg.message_rate = 10;
        cfg.message_burst = 10;
        cfg.flood_block_after = 2;
        cfg.flood_window = 1200;
        cfg.flood_block = 900;
        Harness h(cfg);
        const std::uint32_t ip = 0x0a000007;
        for (std::uint32_t c = 1; c <= 2; ++c) {
            h.connect(c, Platform::Pc, cap::All, ip);
            for (int i = 0; i < 15; ++i) h.send(c, mid::SessionBegin, request::session_begin("sb"));
            require(h.closed.count(c), "a frame flood closes the connection");
        }
        require(std::any_of(h.logs.begin(), h.logs.end(),
                            [](const std::string& l) { return l.find("abuse: 10.0.0.7 blocked for 900 s after 2 flood disconnects") == 0; }),
                "the block is logged");
        h.server.on_connect(3, ip, ClientKind::Port);
        require(h.closed.count(3), "a blocked address is closed at once");
        h.server.on_connect(4, 0x0a000008, ClientKind::Port);
        require(!h.closed.count(4), "other addresses connect");
        const std::string limits = h.server.admin_command("limits", "console");
        require(limits.find("blocked: 10.0.0.7 for 900 s (2 flood disconnect(s))") != std::string::npos &&
                    limits.find("1 address block(s), 1 connection(s) from blocked addresses") != std::string::npos,
                "limits lists the block");
        require(h.server.admin_command("status", "console").find("abuse: 1 blocked address(es)") != std::string::npos,
                "status counts it");
        h.now += 901;
        h.server.on_connect(5, ip, ClientKind::Port);
        require(!h.closed.count(5), "the block expires");
        h.server.tick();
        require(h.server.admin_command("limits", "console").find("10.0.0.7") != std::string::npos,
                "the flood record stays while within flood_window ...");
        h.now += 600;
        h.server.tick();
        require(h.server.admin_command("limits", "console").find("10.0.0.7") == std::string::npos, "... then is pruned");
        h.connect(6, Platform::Pc, cap::All, 0x0a000009);
        for (int i = 0; i < 15; ++i) h.send(6, mid::SessionBegin, request::session_begin("sb"));
        h.connect(7, Platform::Pc, cap::All, 0x0a000009);
        for (int i = 0; i < 15; ++i) h.send(7, mid::SessionBegin, request::session_begin("sb"));
        h.server.admin_command("limits clear", "console");
        h.server.on_connect(8, 0x0a000009, ClientKind::Port);
        require(!h.closed.count(8), "limits clear lifts a block");
    }
}

// 132on2h: the password work on a runner (omega_server_main's worker pool): the answer waits for it, a second
// request meanwhile is refused, a connection gone meanwhile gets nothing, a name taken meanwhile is refused.
void test_password_workers() {
    Harness h;
    std::vector<std::pair<OmegaServer::PasswordWork, OmegaServer::PasswordDone>> jobs;
    h.server.set_hash_runner([&](OmegaServer::PasswordWork w, OmegaServer::PasswordDone d) { jobs.emplace_back(std::move(w), std::move(d)); });
    auto run_job = [&](std::size_t i) {
        auto job = std::move(jobs.at(i));
        jobs.erase(jobs.begin() + static_cast<std::ptrdiff_t>(i));
        job.second(job.first());
    };
    auto policies = [&](std::uint32_t c, const std::string& key) {
        h.send(c, mid::GetPolicy, request::policy(key, false));
        h.send(c, mid::GetPolicy, request::policy(key, true));
        h.take(c, mid::GetPolicyResponse);
    };
    h.connect(1, Platform::Pc);
    const std::string key = h.begin(1);
    h.send(1, mid::AccountRegistration, request::registration(key, "Async", "pw-async"));
    require(jobs.size() == 1 && h.take(1, mid::AccountRegistrationResponse).empty() && h.server.password_jobs_pending() == 1,
            "the account creation's answer waits for its password work");
    h.send(1, mid::AccountLogin, request::login(key, "Async", "pw-async"));
    require(get_i32(h.take_one(1, mid::AccountLoginResponse).body, kStatusOffset) == status::PlayerNotPrivileged && jobs.size() == 1,
            "a second password request of the connection meanwhile is refused at once");
    run_job(0);
    require(get_i32(h.take_one(1, mid::AccountRegistrationResponse).body, kStatusOffset) == status::Success &&
                h.accounts.find("Async") && h.server.password_jobs_pending() == 0,
            "created when the work is done");
    policies(1, key);
    h.send(1, mid::AccountLogin, request::login(key, "Async", "pw-async"));
    require(jobs.size() == 1 && h.take(1, mid::AccountLoginResponse).empty(), "the login waits too");
    h.server.on_disconnect(1);
    run_job(0);
    require(h.take(1, mid::AccountLoginResponse).empty() && h.server.password_jobs_pending() == 0 &&
                h.server.admin_command("players", "console").find("Async") == std::string::npos,
            "a connection gone meanwhile gets no answer and is not logged in");
    h.connect(2, Platform::Pc);
    const std::string key2 = h.begin(2);
    policies(2, key2);
    h.send(2, mid::AccountLogin, request::login(key2, "Async", "wrong"));
    run_job(0);
    require(get_i32(h.take_one(2, mid::AccountLoginResponse).body, kStatusOffset) == status::InvalidPassword, "a wrong password");
    h.send(2, mid::AccountLogin, request::login(key2, "async", "pw-async"));
    run_job(0);
    require(get_i32(h.take_one(2, mid::AccountLoginResponse).body, kStatusOffset) == status::Success, "the right one");
    h.connect(3, Platform::Pc, cap::All, 0x0a000003);
    h.connect(4, Platform::Pc, cap::All, 0x0a000004);
    h.send(3, mid::AccountRegistration, request::registration(h.begin(3), "Twin", "pw-twin"));
    h.send(4, mid::AccountRegistration, request::registration(h.begin(4), "TWIN", "pw-twin"));
    require(jobs.size() == 2, "two creations of one name at once");
    run_job(0);
    run_job(0);
    require(get_i32(h.take_one(3, mid::AccountRegistrationResponse).body, kStatusOffset) == status::Success &&
                get_i32(h.take_one(4, mid::AccountRegistrationResponse).body, kStatusOffset) == status::AccountAlreadyExists,
            "the name taken while the second digest was computed is refused");
    require(h.server.admin_command("status", "console").find("password work (PBKDF2): 6 job(s) since the start, 0 pending (worker threads)") !=
                std::string::npos,
            "status counts the password work");
}

void test_discord_and_mission_decode() {
    require(online_mission_name(0) == "Carthage 1" && online_mission_name(1) == "Carthage 2" &&
                online_mission_name(2) == "Carthage 3" && online_mission_name(3) == "Belarus 1" &&
                online_mission_name(4) == "Belarus 2" && online_mission_name(5) == "Yemen 2" &&
                online_mission_name(8) == "Ukraine" && online_mission_name(9) == "Italy" &&
                online_mission_name(10) == "Kyrgyzstan" && online_mission_name(11) == "Yemen 1" &&
                online_mission_name(17) == "Training Center" && online_mission_name(99) == "Unknown Mission",
            "online_mission_name maps 0..17");
    require(online_filter_name(0) == "None" && online_filter_name(1) == "Contacts Only" &&
                online_filter_name(2) == "Cell Only" && online_filter_name(4) == "Fair Connection" &&
                online_filter_name(5) == "None",
            "online_filter_name maps 0..4");
    require(format_game_display("Gabe\t4\t3\t2\t100") == "Gabe - Belarus 1 (Cell Only)",
            "format_game_display decodes PS2 tab-delimited game name with regular dash");
    require(std::string_view(OmegaServer::location_name(1)) == "USA" &&
                std::string_view(OmegaServer::location_name(2)) == "EUROPE" &&
                std::string_view(OmegaServer::location_name(3)) == "ASIA" &&
                std::string_view(OmegaServer::location_name(4)) == "USA (CHEATS ALLOWED)" &&
                std::string_view(OmegaServer::location_name(5)) == "EUROPE (CHEATS ALLOWED)" &&
                std::string_view(OmegaServer::location_name(6)) == "ASIA (CHEATS ALLOWED)" &&
                std::string_view(OmegaServer::location_name(7)) == "EXPERIMENTAL" &&
                std::string_view(OmegaServer::location_name(8)) == "FUNTUNA / OPENTUNA",
            "location_name maps all 8 regions");

    ServerConfig cfg;
    cfg.public_ip = "192.0.2.42";
    cfg.discord_card.show_top_logo = true;  // Previously saved SFOS layouts may still request a logo.
    Harness h(cfg);
    struct Event {
        std::uint32_t world_id = 0;
        OmegaServer::DiscordAction action{};
        std::string url;
        std::string payload;
    };
    std::vector<Event> events;
    h.server.set_discord_notify([&](std::uint32_t world_id, OmegaServer::DiscordAction action,
                                    const std::string& url, const std::string& payload) -> std::string {
        events.push_back({world_id, action, url, payload});
        return "queued";
    });
    require(h.server.admin_command("discord set https://example.com/bad", "console").find("discord:") != std::string::npos,
            "rejects non-Discord webhook URL");
    const std::string hook = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789";
    const std::string hook2 = "https://discord.com/api/webhooks/223456789012345678/secondwebhooktoken0123456789abcdef";
    const std::string uya_hook1 = "https://discord.com/api/webhooks/323456789012345678/uyawebhooktoken11111111111111111";
    const std::string uya_hook2 = "https://discord.com/api/webhooks/423456789012345678/uyawebhooktoken22222222222222222";
    require(h.server.admin_command("discord set " + hook, "console").find("saved") != std::string::npos,
            "accepts valid Discord webhook URL");
    require(h.server.config().discord_webhook_url.empty() &&
                h.server.find_game_module("sfos")->discord_webhook_url == hook &&
                h.server.discord_webhooks_for_module("rcuya").empty(),
            "Omega Strain webhook is isolated from UYA");
    require(h.server.admin_command("discord add " + hook2, "console").find("added") != std::string::npos &&
                h.server.discord_webhooks_for_module("sfos").size() == 2 &&
                h.server.admin_command("discord remove " + hook2, "console").find("removed") != std::string::npos &&
                h.server.discord_webhooks_for_module("sfos").size() == 1,
            "multiple webhooks can be added and removed per game module");
    require(h.server.admin_command("gamemodule webhook rcuya " + uya_hook1, "console").find("saved") != std::string::npos &&
                h.server.admin_command("discord mod rcuya add " + uya_hook2, "console").find("added") != std::string::npos &&
                h.server.discord_webhooks_for_module("rcuya").size() == 2 &&
                h.server.discord_webhooks_for_module("sfos").size() == 1 &&
                h.server.discord_webhooks_for_module("sfos")[0] == hook,
            "UYA has its own multi-webhook list independent of Omega Strain");
    require(h.server.admin_command("discord test", "web:Daniel").find("sent") != std::string::npos &&
                events.size() == 1 && events[0].action == OmegaServer::DiscordAction::Test && events[0].world_id == 0 &&
                events[0].payload.find("\"username\":\"Omega Server\"") != std::string::npos &&
                events[0].payload.find("\xF0\x9F\x9F\xA2 Syphon Filter: The Omega Strain (NTSC-U/C) (Test)") != std::string::npos &&
                events[0].payload.find("\"description\":\"**Mission:** Carthage 3\"") != std::string::npos &&
                events[0].payload.find("Server Region") != std::string::npos &&
                events[0].payload.find("Join Filter") != std::string::npos &&
                events[0].payload.find("Max Agents") != std::string::npos &&
                events[0].payload.find("PS2 / PCSX2 / PS3") != std::string::npos &&
                events[0].payload.find("**Cobra:** Daniel\"") != std::string::npos &&
                events[0].payload.find("Agency Cell") == std::string::npos &&
                events[0].payload.find("web:Daniel") == std::string::npos &&
                events[0].payload.find("\xE2\x80\x94") == std::string::npos,
            "discord test queues a test payload with bold Cobra codename, non-bold name, and no rank");
    const auto& card = events[0].payload;
    for (bool edit : {false, true}) {
        const auto dns = discord_dns_content(cfg.public_ip, false);
        const auto image = discord_sfos_image_payload(dns, "Omega \"Server\"", edit);
        const auto root = web_uya::JsonReader(image).parse().object;
        require(root.at("flags").raw == "32768" && !root.contains("content") && !root.contains("embeds") &&
                    (edit ? !root.contains("username") : root.at("username").text == "Omega \"Server\""),
                "rendered SFOS cards use Components V2, with username only on creation");
        const auto& containers = root.at("components").array;
        require(containers.size() == 1 && containers.front().object.at("type").raw == "17",
                "one shared container for the DNS block and image");
        const auto& items = containers.front().object.at("components").array;
        require(items.size() == 2 && items[0].object.at("type").raw == "10" &&
                    items[0].object.at("content").text == "**DNS:**\n```\n192.0.2.42\n```" &&
                    items[1].object.at("type").raw == "12" &&
                    items[1].object.at("items").array.at(0).object.at("media").object.at("url").text == "attachment://card.png",
                "copyable IP above the attached image on creation and edits");
        const auto& attachments = root.at("attachments").array;
        require(attachments.size() == 1 && attachments.front().object.at("id").raw == "0" &&
                    attachments.front().object.at("filename").text == "card.png",
                "only the current card is retained when replacing the attachment");
    }
    require(card.find("\"content\":\"**DNS:**\\n```\\n192.0.2.42\\n```\"") != std::string::npos &&
                card.find("DNS:") == card.rfind("DNS:") &&
                card.find("\"thumbnail\"") == std::string::npos &&
                card.find("attachment://right_us.png") != std::string::npos,
            "SFOS sends only the IP in a copyable block above the cover-only embed");
    require(h.server.social().create_clan(900002, "Guest Cell").first == 0, "give the sample guest a cell");
    // Live 2/2 PS2 MGCL room: Playing (yellow #fdcb58 = 16632664) -> Ended (red)
    require(h.server.admin_command("discord test progress pal 4 0", "web:Daniel").find("sent") != std::string::npos &&
                events.back().payload.find("\"color\":16632664") != std::string::npos,
            "Playing state uses yellow border");
    events.clear();
    require(h.server.admin_command("discord test full pal 4 2", "web:Daniel").find("sent") != std::string::npos &&
                events.size() == 1 &&
                events[0].payload.find("\"color\":5614830") != std::string::npos &&
                events[0].payload.find("Syphon Filter: The Omega Strain (PAL) (Test)") != std::string::npos &&
                events[0].payload.find("**Mission:** Belarus 2") != std::string::npos &&
                events[0].payload.find("\"name\":\"Agency Cell\",\"value\":\"\xE2\x88\x85 No cell\"") != std::string::npos &&
                events[0].payload.find("Cell Only") != std::string::npos &&
                events[0].payload.find("**Cobra:** Daniel\\n**Python:** Lian\\n**Viper:** Gabe\\n**Dragon:** Teresa") != std::string::npos,
            "Cell Only does not borrow a guest's cell when the host has none");
    require(h.server.social().create_clan(900001, "Host Cell").first == 0 &&
                h.server.admin_command("discord test full pal 4 2", "web:Daniel").find("sent") != std::string::npos &&
                events.back().payload.find("\"name\":\"Agency Cell\",\"value\":\"Host Cell\"") != std::string::npos,
            "Cell Only uses the host's actual cell");
    auto with_icons = h.server.config().discord_card;
    with_icons.player_show_platform = true;
    with_icons.icon_ps2 = "<:ps2:123456789012345678>";
    with_icons.always_green_border = true;
    require(h.server.admin_command("discord card " + format_discord_card_config(with_icons), "console").find("saved") != std::string::npos &&
                h.server.admin_command("discord test full", "web:Daniel").find("sent") != std::string::npos &&
                events.back().payload.find("**Cobra:** Daniel <:ps2:123456789012345678>\\n**Python:** Lian <:ps2:123456789012345678>") != std::string::npos,
            "SFOS appends each platform emoji after the agent's name with a space");
    require(events.back().payload.find("\"color\":7909721") != std::string::npos &&
                h.server.admin_command("discord test ended", "web:Daniel").find("sent") != std::string::npos &&
                events.back().payload.find("\"color\":7909721") != std::string::npos &&
                events.back().payload.find("Ended") != std::string::npos &&
                events.back().payload.find("\xF0\x9F\x94\xB4") != std::string::npos,
            "fixed green applies to full and ended cards without changing the ended badge or red circle");
    require(h.server.admin_command("discord card player_show_platform=1;icon_pc=%5BPC%5D;", "console").find("saved") != std::string::npos,
            "a saved layout without a border setting restores status colors for live updates");
    events.clear();

    h.connect(1, Platform::Pc);
    h.connect(2, Platform::Pc);
    h.create(1, h.begin(1), "Gabe", "pw");
    h.create(2, h.begin(2), "Lian", "pw");
    require(h.sign_in(1, "Gabe", "pw") == 0 && h.sign_in(2, "Lian", "pw") == 0, "sign in for Discord lifecycle");
    std::vector<std::uint8_t> pick(0x2c, 0);
    put_i32(pick, 0x28, 5);
    h.send(1, mid::PickLocation, pick);
    require(get_i32(h.take_one(1, mid::PickLocationResponse).body, kStatusOffset) == status::Success, "pick region 5");
    h.send(2, mid::PickLocation, pick);
    require(get_i32(h.take_one(2, mid::PickLocationResponse).body, kStatusOffset) == status::Success, "pick region 5");

    // Host a 2-player game (max_players=2) to verify Open -> Full (in Loadout) -> In Progress -> Ended:
    const std::uint32_t wid = h.host(1, "Gabe\t2\t5\t0\t1");
    require(events.size() == 1 && events[0].world_id == wid &&
                events[0].action == OmegaServer::DiscordAction::Create &&
                events[0].payload.find("\"color\":7909721") != std::string::npos &&
                events[0].payload.find("**Mission:** Yemen 2") != std::string::npos &&
                events[0].payload.find("EUROPE (CHEATS ALLOWED)") != std::string::npos &&
                events[0].payload.find("Open to join") != std::string::npos &&
                events[0].payload.find("\"name\":\"Max Agents\",\"value\":\"2\"") != std::string::npos,
            "CreateGame emits DiscordAction::Create with Open to join and Max Agents 2");
    require(get_i32(h.join(2, wid).body, kStatusOffset) == status::Success, "Lian joins 2-player game");
    require(events.size() == 2 && events[1].world_id == wid &&
                events[1].action == OmegaServer::DiscordAction::Update &&
                events[1].payload.find("\"color\":5614830") != std::string::npos &&
                events[1].payload.find("Full") != std::string::npos &&
                events[1].payload.find("Playing") == std::string::npos &&
                events[1].payload.find("Players (2/2)") != std::string::npos &&
                events[1].payload.find("**Cobra:** Gabe [PC]\\n**Python:** Lian [PC]") != std::string::npos,
            "Filling the room in loadout emits Full (not Playing) and groups Cobra + Python slots");
    // Host starts the mission and reports WorldStatus = kWorldClosed:
    WorldReportFields wr;
    wr.world = static_cast<std::int32_t>(wid);
    wr.player_count = 2;
    wr.world_status = kWorldClosed;
    h.send(1, mid::WorldReport, request::world_report("", wr));
    require(events.size() == 3 && events[2].world_id == wid &&
                events[2].action == OmegaServer::DiscordAction::Update &&
                events[2].payload.find("\"color\":16632664") != std::string::npos &&
                events[2].payload.find("Playing") != std::string::npos,
            "WorldReport transitions the full loadout room to Playing");
    h.send(1, ext::LeaveGame, {});
    h.send(2, ext::LeaveGame, {});
    require(events.size() >= 4 && events.back().world_id == wid &&
                events.back().action == OmegaServer::DiscordAction::End &&
                events.back().payload.find("\"color\":14495300") != std::string::npos &&
                events.back().payload.find("Ended") != std::string::npos &&
                events.back().payload.find("Session Duration") != std::string::npos,
            "Closing the game emits DiscordAction::End with Ended badge and Session Duration");
    events.clear();
    h.server.on_disconnect(1);
    h.server.on_disconnect(2);

    // Original PS2 MGCL host: a full 2/2 room in EQSETUP sends WorldReport with kWorldClosed because
    // SFOLibInit_AllowPlayer 0042b770 returns 0 when player_count >= max_players. Verify that the server probes
    // D_005723F8..D_00572400 via RT CheatQuery (0x1d) and keeps the room in Full (not In Progress) until the host
    // actually sets D_005723F8 or D_00572400.
    h.server.on_connect(10, 0x0a00000au, ClientKind::Original);
    h.server.on_connect(11, 0x0a00000bu, ClientKind::Original);
    h.send(10, mid::SessionBegin, request::session_begin("10"));
    const std::string k10 = get_str(h.take_one(10, mid::SessionBeginResponse).body, kSessionKeyOffset, kSessionKeyLength);
    h.send(10, mid::GetPolicy, request::policy(k10, false));
    h.take(10, mid::GetPolicyResponse);
    h.send(10, mid::AccountLogin, request::login(k10, "Gabe", "pw"));
    require(get_i32(h.take_one(10, mid::AccountLoginResponse).body, kStatusOffset) == status::Success, "PS2 host login");
    h.send(11, mid::SessionBegin, request::session_begin("11"));
    const std::string k11 = get_str(h.take_one(11, mid::SessionBeginResponse).body, kSessionKeyOffset, kSessionKeyLength);
    h.send(11, mid::GetPolicy, request::policy(k11, false));
    h.take(11, mid::GetPolicyResponse);
    h.send(11, mid::AccountLogin, request::login(k11, "Lian", "pw"));
    require(get_i32(h.take_one(11, mid::AccountLoginResponse).body, kStatusOffset) == status::Success, "PS2 joiner login");

    h.server.on_connect(12, 0x0a00000au, ClientKind::Original);
    std::vector<std::uint8_t> sb_mgcl(msize::MgclSessionBeginRequest, 0);
    put_i32(sb_mgcl, 0x18, 2);
    put_i32(sb_mgcl, 0x1c, 10414);  // PAL SCES-52033
    h.send(12, mid::MgclSessionBeginRequest, sb_mgcl);
    const std::string mgcl_key = get_str(h.take_one(12, mid::MgclSessionBeginResponse).body, 0x90, 17);
    std::vector<std::uint8_t> cg_mgcl(msize::MgclCreateGameOnMeRequest, 0);
    put_str(cg_mgcl, 0x15, 64, "Gabe\t2\t5\t0\t1");
    put_i32(cg_mgcl, 0x178, 10414);
    put_i32(cg_mgcl, 0x17c, 2);
    put_str(cg_mgcl, 0x194, 17, mgcl_key);
    h.send(12, mid::MgclCreateGameOnMeRequest, cg_mgcl);
    const std::uint32_t wid_ps2 = static_cast<std::uint32_t>(get_i32(h.take_one(12, mid::MgclCreateGameOnMeResponse).body, 0x18));
    h.send(11, mid::JoinGame, request::join_game(k11, wid_ps2));
    const std::string jtok = get_str(h.take_one(12, mid::MgclJoinGameRequest).body, 0, kMessageIdLength);
    std::vector<std::uint8_t> jresp(msize::MgclJoinGameResponse, 0);
    put_str(jresp, 0, kMessageIdLength, jtok);
    jresp[0x15] = 0;
    h.send(12, mid::MgclJoinGameResponse, jresp);
    h.take_one(11, mid::JoinGameResponse);
    require(events.size() == 2 && events[1].payload.find("Full") != std::string::npos &&
                events[1].payload.find("Playing") == std::string::npos,
            "2/2 PS2 MGCL room in loadout shows Full");
    WorldReportFields wr_ps2;
    wr_ps2.world = static_cast<std::int32_t>(wid_ps2);
    wr_ps2.player_count = 2;
    wr_ps2.world_status = kWorldClosed;
    h.send(10, mid::WorldReport, request::world_report(k10, wr_ps2));
    const auto probe = h.take_one(10, rt::CheatQuery);
    require(probe.body.size() == 13 && static_cast<std::uint32_t>(get_i32(probe.body, 5)) == 0x0057D668u,
            "server probes PAL D_005723F8..D_00572400 over RT CheatQuery (0x1d)");
    std::vector<std::uint8_t> probe_reply(13 + 9, 0);
    put_i32(probe_reply, 1, static_cast<std::int32_t>(wid_ps2));
    put_i32(probe_reply, 5, static_cast<std::int32_t>(0x0057D668u));
    put_i32(probe_reply, 9, 9);
    h.send(10, rt::CheatQuery, probe_reply);
    require(!h.server.games().at(wid_ps2).in_progress, "zero admission flags keep PS2 room in Full Loadout state");
    probe_reply[13] = 1;  // D_005723F8 = 1 (host pressed Ready in Loadout, still waiting)
    h.send(10, rt::CheatQuery, probe_reply);
    require(!h.server.games().at(wid_ps2).in_progress, "D_005723F8 Ready flag keeps PS2 room in Full Loadout state");
    probe_reply[13 + 8] = 1;  // D_00572400 = 1 (mission launched)
    h.send(10, rt::CheatQuery, probe_reply);
    require(h.server.games().at(wid_ps2).in_progress &&
                events.back().payload.find("Playing") != std::string::npos,
            "non-zero admission flag transitions PS2 room to Playing");

    // Match creation & join install the USB keyboard chat handler (0x000D1600 prompt + 0x000D1800 kbd_stub +
    // PAL cMachine_KeyboardHandler hook at 0x00175CE4):
    const auto init_pokes = h.take(10, rt::MemoryPoke);
    require(init_pokes.size() == 12 &&
                static_cast<std::uint32_t>(get_i32(init_pokes[9].body, 0)) == 0x000D1600u &&
                static_cast<std::uint32_t>(get_i32(init_pokes[10].body, 0)) == 0x000D1800u &&
                static_cast<std::uint32_t>(get_i32(init_pokes[11].body, 0)) == 0x00175CE4u,
            "match entry installs PS2 USB keyboard chat handler (Y to open, Enter to send)");
    h.take(11, rt::MemoryPoke);

    // In-match & Loadout HUD chat injection: send_match_chat immediately pokes the bottom-left scrolling colored
    // overlay (0x000D1000 code + 0x000D1300..0x000D1540 slots + PAL vtables 0x004E95CC/0x004E963C) via RT MemoryPoke
    // (0x1e) without overwriting 0x000D1600, and queries PAL g_Hud (0x004F1CA4) via RT CheatQuery (0x1d).
    require(h.server.send_match_chat(wid_ps2, "Lian", "Cover me at the vault"), "send_match_chat succeeds");
    const auto overlay_pokes = h.take(10, rt::MemoryPoke);
    require(overlay_pokes.size() == 9 &&
                static_cast<std::uint32_t>(get_i32(overlay_pokes[0].body, 0)) == 0x000D1000u &&
                static_cast<std::uint32_t>(get_i32(overlay_pokes[1].body, 0)) == 0x000D1300u &&
                get_str(overlay_pokes[1].body, 8 + 0x30, 0x90) == "Lian : \x12" "Cover me at the vault" &&
                static_cast<std::uint32_t>(get_i32(overlay_pokes[6].body, 0)) == 0x004E95CCu,
            "send_match_chat immediately pokes PS2 bottom-left scrolling colored chat overlay");
    h.take(11, rt::MemoryPoke);
    h.take(11, rt::CheatQuery);
    const auto hud_q = h.take_one(10, rt::CheatQuery);
    require(hud_q.body.size() == 13 && static_cast<std::uint32_t>(get_i32(hud_q.body, 1)) == 0x48554400u &&
                static_cast<std::uint32_t>(get_i32(hud_q.body, 5)) == 0x004F1CA4u,
            "send_match_chat queries PAL g_Hud pointer");
    std::vector<std::uint8_t> hud_reply(13 + 4, 0);
    put_i32(hud_reply, 1, static_cast<std::int32_t>(0x48554400u));
    put_i32(hud_reply, 5, static_cast<std::int32_t>(0x004F1CA4u));
    put_i32(hud_reply, 9, 4);
    put_i32(hud_reply, 13, 0x00800000);  // valid EE heap cHud*
    h.send(10, rt::CheatQuery, hud_reply);
    const auto hud_poke = h.take_one(10, rt::MemoryPoke);
    require(hud_poke.body.size() == 8 + 0x9C &&
                static_cast<std::uint32_t>(get_i32(hud_poke.body, 0)) == 0x00800100u &&
                get_i32(hud_poke.body, 4) == 0x9C &&
                get_str(hud_poke.body, 8, 0x80) == "Lian : Cover me at the vault" &&
                hud_poke.body[8 + 0x90] == 10 && hud_poke.body[8 + 0x91] == 1,
            "valid g_Hud pointer triggers RT MemoryPoke (0x1e) into cInfoBar slot 0");

    // In-match USB keyboard Enter sends MediusSendChatMessage with type = 2 -> broadcast to match overlay & chat_log:
    std::vector<std::uint8_t> kbd_chat(msize::ChatMessage, 0);
    put_str(kbd_chat, 0, kMessageIdLength, "1");
    put_i32(kbd_chat, 0x28, 2);  // type = 2 (in-match USB keyboard chat)
    put_str(kbd_chat, 0x30, 64, "On my way");
    h.send(11, mid::ChatMessage, kbd_chat);
    const auto kbd_overlay_pokes = h.take(10, rt::MemoryPoke);
    require(kbd_overlay_pokes.size() == 9 &&
                get_str(kbd_overlay_pokes[1].body, 8 + 0x30, 0x90).find("On my way") != std::string::npos &&
                h.server.games().at(wid_ps2).chat_log.size() == 2,
            "PS2 USB keyboard MediusSendChatMessage (type=2) broadcasts to match overlay and web portal chat log");
    h.take(10, rt::CheatQuery);
    h.take(11, rt::MemoryPoke);
    h.take(11, rt::CheatQuery);

    // Hardware probe (0x48575031 VIF0_MARK 32-bit latch + 0x48575033 ROMDIR -> 0x48575032 ROMVER):
    // distinguishes Real PS2, PCSX2, and PS3.
    auto send_hw_probe_reply = [&](std::uint32_t conn_id, std::uint32_t mark_read_val, const char* romver14) {
        std::vector<std::uint8_t> r1(13 + 4, 0);
        put_i32(r1, 1, static_cast<std::int32_t>(0x48575031u));
        put_i32(r1, 5, static_cast<std::int32_t>(0x10003830u));
        put_i32(r1, 9, 4);
        put_i32(r1, 13, static_cast<std::int32_t>(mark_read_val));
        h.send(conn_id, rt::CheatQuery, r1);
        std::vector<std::uint8_t> r2(13 + 14, 0);
        put_i32(r2, 1, static_cast<std::int32_t>(0x48575032u));
        put_i32(r2, 5, static_cast<std::int32_t>(0x1FC03490u));
        put_i32(r2, 9, 14);
        std::memcpy(r2.data() + 13, romver14, 14);
        h.send(conn_id, rt::CheatQuery, r2);
    };
    auto os_of_conn = [&](std::uint32_t cid) {
        for (const auto& p : h.server.players())
            if (p.conn == cid) return p.os;
        return std::string{};
    };
    // Verify ROMDIR (0x48575033) parsing resolves the exact ROMVER address (0x1FC03490):
    {
        std::vector<std::uint8_t> romdir_reply(13 + 256, 0);
        put_i32(romdir_reply, 1, static_cast<std::int32_t>(0x48575033u));
        put_i32(romdir_reply, 5, static_cast<std::int32_t>(0x1FC02700u));
        put_i32(romdir_reply, 9, 256);
        const std::size_t base = 13 + 0x40;
        std::memcpy(romdir_reply.data() + base + 0, "RESET\0\0\0\0\0", 10);
        put_i32(romdir_reply, base + 12, 0x2740);
        std::memcpy(romdir_reply.data() + base + 16, "ROMDIR\0\0\0\0", 10);
        put_i32(romdir_reply, base + 28, 0x0610);
        std::memcpy(romdir_reply.data() + base + 32, "EXTINFO\0\0\0", 10);
        put_i32(romdir_reply, base + 44, 0x0740);
        std::memcpy(romdir_reply.data() + base + 48, "ROMVER\0\0\0\0", 10);
        put_i32(romdir_reply, base + 60, 0x0010);
        h.send(10, rt::CheatQuery, romdir_reply);
        const auto romver_q = h.take_one(10, rt::CheatQuery);
        require(romver_q.body.size() == 13 &&
                    static_cast<std::uint32_t>(get_i32(romver_q.body, 1)) == 0x48575032u &&
                    static_cast<std::uint32_t>(get_i32(romver_q.body, 5)) == 0x1FC03490u &&
                    get_i32(romver_q.body, 9) == 14,
                "ROMDIR parser locates ROMVER at 0x1FC03490 inside rom0:");
    }
    send_hw_probe_reply(10, 0x50430000u, "0160AC20020207");
    require(os_of_conn(10) == "pcsx2", "32-bit VIF0_MARK latch + 0160 ROMVER detected as pcsx2");
    send_hw_probe_reply(11, 0x50430000u, "0160AC20020207");
    require(events.back().payload.find("**Python:** Lian [PCSX2]") != std::string::npos,
            "a recognized emulator gets its own roster icon");
    send_hw_probe_reply(11, 0x00000000u, "0160AC20020207");
    require(os_of_conn(11) == "ps2" &&
                events.back().payload.find("**Python:** Lian [PS2]") != std::string::npos &&
                events.back().payload.find("**Cobra:** Gabe [PCSX2]") != std::string::npos,
            "16-bit VIF0_MARK hardware readback switches the guest to real PS2 without changing the host");
    send_hw_probe_reply(10, 0x00000000u, "0160AC20020207");
    require(os_of_conn(10) == "ps2", "16-bit VIF0_MARK + 0160 ROMVER detected as real ps2");
    send_hw_probe_reply(10, 0x00000000u, "0210AC20060901");
    require(os_of_conn(10) == "ps3", "0210 ROMVER detected as ps3");
    send_hw_probe_reply(11, 0x50430000u, "0160AC20020207");
    h.server.on_disconnect(11);
    h.connect_original(13);
    require(h.sign_in(13, "Lian", "pw") == status::Success && os_of_conn(13).empty(),
            "a fresh login on another device does not inherit the previous PCSX2 result");
    // Verify a port client (even without an os string) is never sent RT hardware probe packets:
    h.server.on_disconnect(13);
    h.connect(14, Platform::Pc);
    require(h.sign_in(14, "Lian", "pw") == status::Success, "port login");
    h.send(14, mid::PickLocation, pick);
    h.take_one(14, mid::PickLocationResponse);
    require(h.take(14, rt::MemoryPoke).empty() && h.take(14, rt::CheatQuery).empty(),
            "port clients never receive PS2 RT hardware probes");
    h.server.on_disconnect(14);

    // Multi-game module isolation, per-game maintenance/drain, and per-game moderators:
    require(h.server.game_id_for_app(10684) == "rcuya" && h.server.game_id_for_app(10683) == "rcuya" &&
                h.server.game_id_for_app(10411) == "sfos",
            "both Up Your Arsenal regions route to their own module, not The Omega Strain");
    require(h.server.admin_command("gamemodule status socom2 online", "console").find("online") != std::string::npos,
            "enable socom2 module");
    require(h.server.admin_command("usergame Lian socom2", "console").find("socom2") != std::string::npos,
            "assign Lian to socom2");
    require(h.server.admin_command("modgame Gabe socom2", "console").find("socom2") != std::string::npos,
            "grant Gabe per-game moderator on socom2");
    require(h.accounts.find("Gabe")->can_moderate_game("socom2") && !h.accounts.find("Gabe")->can_moderate_game("killzone"),
            "per-game moderator scoped to socom2 only");
    require(h.server.admin_command("gamemodule drain sfos", "console").find("closed 1") != std::string::npos,
            "draining sfos closes active sfos room");

    // Outbreak (reobf1 / reobf2) Discord live timestamps (<t:EPOCH:R>), survivor telemetry cards, and 20s throttling:
    events.clear();
    const std::string ob_hook = "https://discord.com/api/webhooks/523456789012345678/outbreakwebhooktoken11111111111111";
    require(h.server.admin_command("discord mod reobf1 set " + ob_hook, "console").find("saved") != std::string::npos,
            "configure reobf1 Discord webhook");
    require(h.server.discord_card_for_module("reobf1").title_us.find("Resident Evil Outbreak") != std::string::npos,
            "default reobf1 card uses Outbreak title rather than SFOS");
    require(h.server.admin_command("discord mod reobf1 test progress us 0 2", "web:Leon").find("sent") != std::string::npos &&
                events.size() == 1 &&
                events[0].payload.find("<t:") != std::string::npos &&
                events[0].payload.find(":R>") != std::string::npos &&
                events[0].payload.find("\"name\":\"Session Time\"") != std::string::npos &&
                events[0].payload.find("\"outbreak_card\":{\"game_id\":\"reobf1\"") != std::string::npos &&
                events[0].payload.find("\"J's BAR\"") != std::string::npos &&
                events[0].payload.find("\"depart_reason\":\"died\"") != std::string::npos,
            "Outbreak Discord test emits native live <t:...:R> timer, Session Time field, and structured survivor telemetry");

    events.clear();
    OmegaServer::OutbreakSnapshot ob;
    ob.running = true;
    ob.reobf1.enabled = true;
    OmegaServer::OutbreakRoomView rm;
    rm.room_oid = 42;
    rm.game_id = "reobf1";
    rm.name = "RPD Squad";
    rm.town_name = "Down Town";
    rm.area_name = "Area 1";
    rm.scenario_id = 1;
    rm.scenario_name = "Outbreak";
    rm.difficulty = 2;
    rm.host_region = "NTSC-U/C";
    rm.cur_players = 1;
    rm.launched_players = 1;
    rm.max_players = 4;
    rm.in_game = true;
    rm.age_s = 30;
    rm.match_elapsed_s = 10;
    OmegaServer::OutbreakRoomMemberView mem;
    mem.user_id = 7001;
    mem.slot_index = 0;
    mem.username = "KevinP1";
    mem.nickname = "KevinP1";
    mem.character_id = 0;
    mem.is_host = true;
    mem.in_game_connected = true;
    mem.telemetry.active = true;
    mem.telemetry.character_id = 0;
    mem.telemetry.character_name = "Kevin Ryman";
    mem.telemetry.room_name = "J's BAR";
    mem.telemetry.hp = 2300;
    mem.telemetry.max_hp = 2300;
    mem.telemetry.condition = "Fine";
    rm.members.push_back(mem);
    ob.reobf1.rooms.push_back(rm);

    h.now += 5;
    h.server.set_outbreak_snapshot(ob);
    h.server.tick();
    require(events.size() == 1 && events[0].action == OmegaServer::DiscordAction::Create &&
                events[0].payload.find("<t:" + std::to_string(h.now - 10) + ":R>") != std::string::npos,
            "Outbreak room creation posts Create with live <t:ANCHOR:R> timer");

    // Minor HP change within <20s throttle window should NOT spam Discord Update:
    ob.reobf1.rooms[0].members[0].telemetry.hp = 2100;
    ob.reobf1.rooms[0].match_elapsed_s = 15;
    h.now += 5;
    h.server.set_outbreak_snapshot(ob);
    h.server.tick();
    require(events.size() == 1, "minor in-game HP update within 20s throttle window is coalesced");

    // After 20s elapsed, throttled telemetry refresh fires Update:
    ob.reobf1.rooms[0].match_elapsed_s = 32;
    h.now += 17;
    h.server.set_outbreak_snapshot(ob);
    h.server.tick();
    require(events.size() == 2 && events[1].action == OmegaServer::DiscordAction::Update &&
                events[1].payload.find("\"hp\":2100") != std::string::npos,
            "in-game telemetry update fires once 20s throttle window elapses");

    // Closing the room fires End immediately with frozen final duration (no live <t:...:R> relative ticker):
    ob.reobf1.rooms.clear();
    h.now += 3;
    h.server.set_outbreak_snapshot(ob);
    h.server.tick();
    require(events.size() == 3 && events[2].action == OmegaServer::DiscordAction::End &&
                events[2].payload.find("Final time: `00:32`") != std::string::npos &&
                events[2].payload.find(":R>") == std::string::npos,
            "closing Outbreak room emits End with frozen final duration and no live relative timestamp");
}

void test_combat_ops_vita_signin_svo_and_dme() {
    using namespace sec_test;
    const auto key_us = rtcrypto::parse_rsa_key(kServerKeyText);
    const auto key_eu = rtcrypto::parse_rsa_key(kClientKeyText);

    // 1. Synthetic ELF32 with embedded X.509 DER certs (21064 & 21074) + (n, d) pairs -> runtime extraction & matching.
    auto make_synth_der_cert = [](const rtcrypto::Block& n_le, std::string_view label) {
        std::vector<std::uint8_t> inner;
        inner.insert(inner.end(), label.begin(), label.end());
        inner.push_back(0x02);
        inner.push_back(0x41);
        inner.push_back(0x00);
        for (std::size_t i = 0; i < rtcrypto::kBlock; ++i) inner.push_back(n_le[rtcrypto::kBlock - 1 - i]);
        // 3-byte ASN.1 INTEGER 17 (02 03 00 00 11), matching Sony's certificate encoding.
        inner.insert(inner.end(), {0x02, 0x03, 0x00, 0x00, 0x11});
        while (inner.size() < 260) inner.push_back(0x05);
        std::vector<std::uint8_t> tbs = {0x30, 0x82, static_cast<std::uint8_t>(inner.size() >> 8),
                                         static_cast<std::uint8_t>(inner.size() & 0xff)};
        tbs.insert(tbs.end(), inner.begin(), inner.end());
        std::vector<std::uint8_t> outer = {0x30, 0x82, static_cast<std::uint8_t>(tbs.size() >> 8),
                                           static_cast<std::uint8_t>(tbs.size() & 0xff)};
        outer.insert(outer.end(), tbs.begin(), tbs.end());
        return outer;
    };
    const auto cert_us = make_synth_der_cert(key_us.n, "SCEA PSP 21064");
    const auto cert_eu = make_synth_der_cert(key_eu.n, "SCEE PSP 21074");
    {
        std::vector<std::uint8_t> seg;
        seg.insert(seg.end(), 16, 0);
        seg.insert(seg.end(), cert_us.begin(), cert_us.end());
        seg.insert(seg.end(), 16, 0);
        seg.insert(seg.end(), cert_eu.begin(), cert_eu.end());
        seg.insert(seg.end(), 32, 0);
        seg.insert(seg.end(), key_us.n.begin(), key_us.n.end());
        seg.insert(seg.end(), key_us.d.begin(), key_us.d.end());
        seg.insert(seg.end(), 16, 0);
        seg.insert(seg.end(), key_eu.n.begin(), key_eu.n.end());
        seg.insert(seg.end(), key_eu.d.begin(), key_eu.d.end());

        std::vector<std::uint8_t> elf(0x80 + seg.size(), 0);
        elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F'; elf[4] = 1; elf[5] = 1;
        put_i32(elf, 0x1c, 0x34);  // e_phoff
        elf[0x2a] = 0x20;          // e_phentsize
        elf[0x2c] = 1;             // e_phnum
        put_i32(elf, 0x34 + 0, 1); // PT_LOAD
        put_i32(elf, 0x34 + 4, 0x80);
        put_i32(elf, 0x34 + 8, 0);
        put_i32(elf, 0x34 + 16, static_cast<std::int32_t>(seg.size()));
        put_i32(elf, 0x34 + 20, static_cast<std::int32_t>(seg.size()));
        std::copy(seg.begin(), seg.end(), elf.begin() + 0x80);

        const auto loaded = rtcrypto::read_sfco_elf_keys(elf);
        require(loaded.size() == 2 && loaded[0].app_id == 21064 && loaded[1].app_id == 21074 &&
                    loaded[0].cert == cert_us && loaded[1].cert == cert_eu &&
                    loaded[0].key.n == key_us.n && loaded[1].key.n == key_eu.n,
                "read_sfco_elf_keys extracts DER certificates and verified (n, d) pairs for US and EU");

        std::vector<std::shared_ptr<const rtcrypto::RsaKey>> pool = {
            std::make_shared<rtcrypto::RsaKey>(loaded[0].key),
            std::make_shared<rtcrypto::RsaKey>(loaded[1].key),
        };
        auto hello_with_cert = [](std::span<const std::uint8_t> der) {
            ExtWriter w;
            w.u16(1).u16(113).u16(3).u16(0x600).u16(0x400).u16(1).u16(static_cast<std::uint16_t>(der.size()));
            for (std::uint8_t b : der) w.u8(b);
            w.u32(0);
            return rt_message(0x24, w.bytes());
        };
        RtSession s_eu(1, 0x7f000001u);
        rtcrypto::Block rc{};
        rc.fill(0x31);
        s_eu.set_sfco_keys(pool);
        require(!s_eu.feed(hello_with_cert(cert_eu)).close && s_eu.active_rsa_key() &&
                    s_eu.active_rsa_key()->n == key_eu.n,
                "ClientHello selects EU key pair from client X.509 DER certificate modulus");
        require(!s_eu.feed(encrypted_message(0x12, {key_us.n.begin(), key_us.n.end()}, 7, rc, &key_eu.n)).close &&
                    s_eu.secure(),
                "EU session decrypts 0x12 using EU RSA key pair");

        auto bytes_hex = [](std::span<const std::uint8_t> b) {
            std::string s;
            s.reserve(b.size() * 2);
            char buf[3];
            for (std::uint8_t v : b) {
                std::snprintf(buf, sizeof buf, "%02x", v);
                s += buf;
            }
            return s;
        };
        const std::string key_file_text =
            "# Operator key+cert file\napp_id=21064\nn=0x" + rtcrypto::to_hex_be(key_us.n) +
            "\nd=0x" + rtcrypto::to_hex_be(key_us.d) + "\ncert=0x" + bytes_hex(cert_us) + "\n";
        const auto parsed_ck = rtcrypto::parse_sfco_cert_key(key_file_text);
        require(parsed_ck.app_id == 21064 && parsed_ck.key.n == key_us.n && parsed_ck.key.d == key_us.d &&
                    parsed_ck.cert == cert_us,
                "parse_sfco_cert_key loads n, d, DER cert, and app_id from compact key file");
        bool bad_cert_threw = false;
        try {
            (void)rtcrypto::parse_sfco_cert_key(
                "app_id=21064\nn=0x" + rtcrypto::to_hex_be(key_us.n) + "\nd=0x" + rtcrypto::to_hex_be(key_us.d) +
                "\ncert=0x" + bytes_hex(cert_eu) + "\n");
        } catch (const std::exception&) {
            bad_cert_threw = true;
        }
        require(bad_cert_threw, "parse_sfco_cert_key rejects mismatched DER certificate modulus");
        // Verify truncated inner TBSCertificate (30 82 .. .. A0 03 .. instead of outer signed 30 82 .. .. 30 82 ..) is rejected!
        auto trunc_tbs = std::vector<std::uint8_t>(cert_us.begin() + 4, cert_us.end());
        trunc_tbs[4] = 0xa0;
        bool trunc_threw = false;
        try {
            (void)rtcrypto::parse_sfco_cert_key(
                "app_id=21064\nn=0x" + rtcrypto::to_hex_be(key_us.n) + "\nd=0x" + rtcrypto::to_hex_be(key_us.d) +
                "\ncert=0x" + bytes_hex(trunc_tbs) + "\n");
        } catch (const std::exception&) {
            trunc_threw = true;
        }
        require(trunc_threw, "parse_sfco_cert_key rejects truncated TBSCertificate lacking outer Certificate SEQUENCE");

        // Verify SSL 3.0 client alert logging includes alert level and description!
        SfcoSsl3Session alert_ssl(cert_us, key_us);
        const std::uint8_t fatal_bad_cert[] = {21, 3, 0, 0, 2, 2, 42};
        const auto alert_out = alert_ssl.feed(fatal_bad_cert);
        require(alert_out.error && alert_out.closed &&
                    alert_out.log == "ssl3: client alert level=2 desc=42",
                "SfcoSsl3Session logs SSL 3.0 client alert level and description");
    }

    // 2. NP Ticket v2.1 (Vita PSN + PPSSPP 0xF8 with trailing zero padding), reserved IDs 10..12, and OpenPSID binding.
    auto build_np_ticket = [](std::string_view online_id, bool ppsspp_padding) {
        std::vector<std::uint8_t> sec3000;
        auto push_be16 = [&](std::vector<std::uint8_t>& v, std::uint16_t x) {
            v.push_back(static_cast<std::uint8_t>(x >> 8));
            v.push_back(static_cast<std::uint8_t>(x & 0xff));
        };
        auto push_tlv = [&](std::uint16_t t, std::span<const std::uint8_t> d) {
            push_be16(sec3000, t);
            push_be16(sec3000, static_cast<std::uint16_t>(d.size()));
            sec3000.insert(sec3000.end(), d.begin(), d.end());
        };
        std::vector<std::uint8_t> serial(20, 0x11), u32_b(4, 0), date_b(8, 0), uid_b(8, 1), name_b(32, 0), dom_b(4, 'u');
        std::copy_n(online_id.begin(), std::min<std::size_t>(online_id.size(), 31), name_b.begin());
        push_tlv(8, serial);
        push_tlv(1, u32_b);
        push_tlv(7, date_b);
        push_tlv(7, date_b);
        push_tlv(2, uid_b);
        push_tlv(4, name_b);
        push_tlv(4, dom_b);

        std::vector<std::uint8_t> body;
        push_be16(body, 0x3000);
        push_be16(body, static_cast<std::uint16_t>(sec3000.size()));
        body.insert(body.end(), sec3000.begin(), sec3000.end());
        push_be16(body, 0x3002);
        push_be16(body, 32);
        body.insert(body.end(), 32, 0xaa);
        if (ppsspp_padding) body.insert(body.end(), 36, 0x00);

        std::vector<std::uint8_t> pkt = {0x21, 0x01, 0x00, 0x00,
                                         0x00, 0x00, static_cast<std::uint8_t>(body.size() >> 8),
                                         static_cast<std::uint8_t>(body.size() & 0xff)};
        pkt.insert(pkt.end(), body.begin(), body.end());
        return pkt;
    };
    const auto vita_ticket = build_np_ticket("VitaAgent_US", false);
    const auto ppsspp_ticket = build_np_ticket("Ppsspp_EU", true);
    require(parse_sfco_np_ticket_online_id(vita_ticket) == std::optional<std::string>("VitaAgent_US") &&
                parse_sfco_np_ticket_online_id(ppsspp_ticket) == std::optional<std::string>("Ppsspp_EU"),
            "NP Ticket v2.1 parser accepts both PSN and trailing-zero PPSSPP tickets");

    const auto acct_file = std::filesystem::temp_directory_path() / "omega_sfco_psid_test.txt";
    std::filesystem::remove(acct_file);
    ServerConfig cfg;
    const auto cfg_extra = parse_server_config("original_port=10075\nsfco_port=10071\n", cfg);
    require(cfg.sfco_port == 10071 && cfg_extra.at("sfco_port") == "10071",
            "parse_server_config parses dedicated sfco_port alongside original_port");
    cfg.public_ip = "10.1.1.146";
    cfg.original_port = 10075;
    cfg.sfco_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.sfco_dme_port = 10074;
    AccountStore store(acct_file, 1000);
    // Create 9 accounts first so the next auto-created SFCO account must skip reserved IDs 10, 11, 12 -> 13!
    for (int i = 1; i <= 9; ++i) {
        std::uint32_t cid = 0;
        require(store.create("Filler" + std::to_string(i), "pw", 100, &cid, "sfco") == CreateResult::Created && cid == static_cast<std::uint32_t>(i),
                "filler account 1..9");
    }
    std::uint64_t now = 1700000000;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    OmegaServer srv(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, [&] { return now; });

    srv.on_connect(101, 0x0a010150u, ClientKind::Original);
    srv.set_conn_sfco_rsa_public_key(101, key_us.n);
    require(srv.accept_original_client(101, 21064, "RT 1.13, software id 21064"), "Vita MAS accepted");
    auto univ_req = original_request(0x24, "uni", "");
    put_i32(univ_req, 0x18, 0x37c);
    srv.on_frame(101, Frame{mid::sfco::Universe, univ_req});
    require(inbox[101].size() == 2 && inbox[101][1].type == mid::sfco::UniverseResponse &&
                get_i32(inbox[101][1].body, 0x121) == 10071,
            "UniverseResponse advertises dedicated sfco_port 10071 while original_port is 10075");
    inbox[101].clear();
    srv.on_frame(101, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
    const std::string skey = get_str(inbox[101].back().body, 0x1c, 17);
    inbox[101].clear();

    // Send 4/86 library notice (no reply) and 4/0A OpenPSID.
    srv.on_frame(101, Frame{mid::sfco::LibraryNotice, original_request(0x34, "lib", "")});
    require(inbox[101].empty(), "4/86 library notice produces no reply");
    auto psid_msg = original_request(0x4d, "sig", skey);
    put_i32(psid_msg, 0x28, 32);
    for (int i = 0; i < 16; ++i) psid_msg[0x2d + i] = static_cast<std::uint8_t>(0xA0 + i);
    srv.on_frame(101, Frame{mid::DnasSignature, psid_msg});

    // Send TicketLogin (4/58 -> 4/59).
    auto tlogin = original_request(0x2a + vita_ticket.size(), "tlog", skey);
    put_i32(tlogin, 0x26, static_cast<std::int32_t>(vita_ticket.size()));
    std::copy(vita_ticket.begin(), vita_ticket.end(), tlogin.begin() + 0x2a);
    srv.on_frame(101, Frame{mid::sfco::TicketLogin, tlogin});
    require(inbox[101].size() == 1 && inbox[101][0].type == mid::sfco::TicketLoginResponse, "TicketLoginResponse sent");
    const auto& tr = inbox[101][0].body;
    rtcrypto::Block got_mod{};
    std::copy_n(tr.begin() + 0x1d + 0x60, 64, got_mod.begin());
    require(tr.size() == 0xe1 && get_i32(tr, 0x15) == 0 && get_i32(tr, 0x19) == 0 &&
                get_i32(tr, 0x35) == 0 && get_i32(tr, 0x39) == 13 &&
                get_str(tr, 0x4d, 16) == "10.1.1.146" && get_i32(tr, 0x5d) == 10071 &&
                got_mod == key_us.n && get_str(tr, 0xbd, 17) == skey,
            "TicketLogin auto-creates account #13 (skipping 10..12) and embeds MLS IP, port, RSA modulus, and session key");
    inbox[101].clear();

    // Verify OpenPSID persistence & spoof rejection with a different OpenPSID or missing OpenPSID.
    {
        AccountStore reloaded(acct_file, 1000);
        reloaded.load();
        const Account* persisted = reloaded.find("VitaAgent_US");
        require(persisted && persisted->id == 13 && !persisted->sfco_psid_hash.empty(),
                "OpenPSID binding persisted to AccountStore");
    }
    srv.on_connect(102, 0x0a010151u, ClientKind::Original);
    require(srv.accept_original_client(102, 21064, ""), "spoof conn accepted");
    srv.on_frame(102, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb2", "")});
    const std::string skey2 = get_str(inbox[102].back().body, 0x1c, 17);
    inbox[102].clear();
    auto wrong_psid = original_request(0x4d, "sig2", skey2);
    put_i32(wrong_psid, 0x28, 32);
    wrong_psid[0x2d] = 0xFF;
    srv.on_frame(102, Frame{mid::DnasSignature, wrong_psid});
    auto tlogin2 = tlogin;
    put_str(tlogin2, 0x15, 17, skey2);
    srv.on_frame(102, Frame{mid::sfco::TicketLogin, tlogin2});
    require(get_i32(inbox[102].back().body, 0x15) == status::InvalidPassword &&
                get_i32(inbox[102].back().body, 0x35) == status::InvalidPassword,
            "different OpenPSID cannot claim a bound Combat Ops account (-978)");
    srv.on_disconnect(102);

    // MAS -> MLS reconnect, QueryA (0x9B->0x9C), QueryB (0xA1->0xA2), SetGameListFilter (4/33->4/34), CreateGame, JoinGame DME block.
    srv.on_connect(103, 0x0a010150u, ClientKind::Original);
    srv.set_conn_sfco_rsa_public_key(103, key_us.n);
    require(srv.accept_original_client(103, 21064, "RT 1.13, software id 21064", skey), "MLS resume succeeds");
    // Upload 256B sfco_profile BEFORE JoinChannel, then disconnect & reconnect via resumable_ (without resending RSA
    // key or AccountUpdateStats) to verify both sfco_profile and sfco_rsa_public_key survive JoinChannel reconnect!
    auto pre_prof = original_request(msize::AccountUpdateStats, "prof", skey);
    pre_prof[0x26] = 0x77;
    pre_prof.back() = 0x99;
    srv.on_frame(103, Frame{mid::AccountUpdateStats, pre_prof});
    require(inbox[103].back().type == mid::AccountUpdateStatsResponse &&
                get_i32(inbox[103].back().body, 0x18) == 0,
            "pre-JoinChannel AccountUpdateStats accepted");
    srv.on_frame(103, Frame{mid::sfco::QueryA, original_request(0x2c, "qa", skey)});
    require(inbox[103].back().type == mid::sfco::QueryAResponse && inbox[103].back().body.size() == 0x20 &&
                get_i32(inbox[103].back().body, 0x18) == 0 && get_i32(inbox[103].back().body, 0x1c) == 0,
            "QueryA (1/9B -> 1/9C) returns 0 active games and StatusCode 0 at +0x1C");
    srv.on_frame(103, Frame{mid::sfco::QueryB, original_request(0x2c, "qb", skey)});
    require(inbox[103].back().type == mid::sfco::QueryBResponse && inbox[103].back().body.size() == 0x24 &&
                get_i32(inbox[103].back().body, 0x18) == 1 && get_i32(inbox[103].back().body, 0x1c) == 0 &&
                get_i32(inbox[103].back().body, 0x20) == 0,
            "QueryB (1/A1 -> 1/A2) returns TotalOnline=1, TotalInGame=0, StatusCode=0 at +0x20");
    // Verify QueryA/QueryB denial writes error code at +0x1C / +0x20, not +0x18:
    srv.on_frame(103, Frame{mid::sfco::QueryA, original_request(0x2c, "qabad", "wrongkey")});
    require(get_i32(inbox[103].back().body, 0x18) == 0 &&
                get_i32(inbox[103].back().body, 0x1c) == status::RequestDenied,
            "QueryA denial writes error at +0x1C");
    srv.on_frame(103, Frame{mid::sfco::QueryB, original_request(0x2c, "qbbad", "wrongkey")});
    require(get_i32(inbox[103].back().body, 0x18) == 0 && get_i32(inbox[103].back().body, 0x1c) == 0 &&
                get_i32(inbox[103].back().body, 0x20) == status::RequestDenied,
            "QueryB denial writes error at +0x20");
    auto ch_page = original_request(0x1a, "ch", "");
    put_i32(ch_page, 0x16, 0x000a0001);
    srv.on_frame(103, Frame{mid::ChannelListExtraInfo, ch_page});
    const std::int32_t ch_id = get_i32(inbox[103].back().body, 0x1c);
    auto jch = original_request(0x4c, "jch", skey);
    put_i32(jch, 0x28, ch_id);
    srv.on_frame(103, Frame{mid::JoinChannel, jch});
    require(get_i32(inbox[103].back().body, 0x18) == 0 && get_i32(inbox[103].back().body, 0x34) == 10071,
            "joined Combat Ops channel with dedicated sfco_port 10071");
    // Simulate client closing initial MLS socket (103) and reconnecting on channel MLS socket (104) via resumable_:
    srv.on_disconnect(101);
    srv.on_disconnect(103);
    srv.on_connect(104, 0x0a010150u, ClientKind::Original);
    // Deliberately omit set_conn_sfco_rsa_public_key(104, ...) to prove account_sfco_rsa_public_key_ restores it!
    require(srv.accept_original_client(104, 21064, "RT 1.13, software id 21064", skey),
            "channel MLS reconnect via resumable_ succeeds");
    auto pinfo_chk = original_request(0x2c, "pi", skey);
    put_i32(pinfo_chk, 0x28, 13);
    srv.on_frame(104, Frame{mid::PlayerInfo, pinfo_chk});
    require(inbox[104].back().type == mid::PlayerInfoResponse &&
                inbox[104].back().body[0x48] == 0x77 && inbox[104].back().body.back() == 0x99,
            "sfco_profile preserved across JoinChannel resumable_ reconnect");

    auto flt = original_request(0x28, "flt", "");
    put_i32(flt, 0x18, 10);
    put_i32(flt, 0x1c, -1);
    put_i32(flt, 0x20, 2);
    put_i32(flt, 0x24, 77);
    srv.on_frame(104, Frame{mid::sfco::SetGameListFilter, flt});
    require(inbox[104].back().type == mid::sfco::SetGameListFilterResponse &&
                get_i32(inbox[104].back().body, 0x18) == 0 && get_i32(inbox[104].back().body, 0x1c) == 1,
            "SetGameListFilter (4/33 -> 4/34) accepted");
    srv.on_frame(104, Frame{mid::ClearGameListFilter, original_request(0x2c, "cflt", skey)});
    require(inbox[104].back().type == mid::ClearGameListFilterResponse &&
                get_i32(inbox[104].back().body, 0x18) == 0,
            "ClearGameListFilter (1/50 -> 1/51) clears filter");

    auto cg = original_request(0xe8, "cg", skey);
    put_i32(cg, 0x28, 21064);
    put_i32(cg, 0x2c, 1);
    put_i32(cg, 0x30, 4);
    put_str(cg, 0x38, 64, "VitaAgent_US_LongGameName_1234567890_63chars");
    put_i32(cg, 0xb8, -1);
    put_i32(cg, 0xe0, 4);
    srv.on_frame(104, Frame{mid::sfco::CreateGame, cg});
    require(inbox[104].back().type == mid::sfco::CreateGameResponse && inbox[104].back().body.size() == 0x20 &&
                get_i32(inbox[104].back().body, 0x18) == 0,
            "CreateGame replies with 1:0x1E (30) and allows >31 char GameName");
    const std::int32_t dme_world = get_i32(inbox[104].back().body, 0x1c);
    require(dme_world > 0, "CreateGame created world");
    // Verify QueryA and QueryB now report 1 active game and 1 online / 1 in-game player!
    srv.on_frame(104, Frame{mid::sfco::QueryA, original_request(0x2c, "qa2", skey)});
    require(get_i32(inbox[104].back().body, 0x18) == 1 && get_i32(inbox[104].back().body, 0x1c) == 0,
            "QueryA reports 1 active game");
    srv.on_frame(104, Frame{mid::sfco::QueryB, original_request(0x2c, "qb2", skey)});
    require(get_i32(inbox[104].back().body, 0x18) == 1 && get_i32(inbox[104].back().body, 0x1c) == 1 &&
                get_i32(inbox[104].back().body, 0x20) == 0,
            "QueryB reports TotalOnline=1 and TotalInGame=1");
    auto jg = request::join_game(skey, static_cast<std::uint32_t>(dme_world), "");
    put_i32(jg, 0x50, 4);
    srv.on_frame(104, Frame{mid::JoinGameRequest, jg});
    const auto& jgr = inbox[104].back().body;
    rtcrypto::Block dme_mod{};
    std::copy_n(jgr.begin() + 0x58, 64, dme_mod.begin());
    require(jgr.size() == 0xbc && get_i32(jgr, 0x18) == 0 && get_i32(jgr, 0x1c) == 4 &&
                get_i32(jgr, 0x20) == 3 && get_i32(jgr, 0x24) == kNetAddressTypeExternal &&
                get_str(jgr, 0x28, 16) == "10.1.1.146" && get_i32(jgr, 0x38) == 10074 &&
                get_i32(jgr, 0x54) == dme_world && dme_mod == key_us.n && get_str(jgr, 0x98, 17) == skey,
            "JoinGameResponse populates ClientServerTCPAuxUDP DME connect block with preserved RSA key");

    // 3. RFC 6101 SSL 3.0 (RC4-128-MD5) handshake + SVO TicketLoginURI + custom mission upload/download lifecycle.
    {
        SfcoSsl3Session ssl(cert_us, key_us);
        std::array<std::uint8_t, 32> crand{};
        crand.fill(0x22);
        const auto ch_wire = SfcoSsl3Session::build_test_client_hello(crand, 0x0004);
        auto out1 = ssl.feed(ch_wire);
        require(!out1.error && !out1.to_client.empty() && out1.to_client[0] == 22 && out1.to_client[1] == 3 &&
                    out1.to_client[2] == 0,
                "SSL 3.0 ServerHello + Certificate + ServerHelloDone emitted");
        // Extract server_random from ServerHello (record header 5B + hs header 4B + ver 2B = offset 11..43).
        std::array<std::uint8_t, 32> srand{};
        std::copy_n(out1.to_client.begin() + 11, 32, srand.begin());
        std::vector<std::uint8_t> client_transcript(ch_wire.begin() + 5, ch_wire.end());
        const std::size_t sh_rec_len = (static_cast<std::size_t>(out1.to_client[3]) << 8) | out1.to_client[4];
        client_transcript.insert(client_transcript.end(), out1.to_client.begin() + 5,
                                 out1.to_client.begin() + 5 + static_cast<std::ptrdiff_t>(sh_rec_len));

        // Build PKCS#1 v1.5 RSA-512 encrypted premaster secret (03 00 + 46 bytes).
        std::array<std::uint8_t, 48> pms{};
        pms.fill(0x55);
        pms[0] = 3;
        pms[1] = 0;
        std::array<std::uint8_t, 64> pkcs{};
        pkcs[0] = 0x00;
        pkcs[1] = 0x02;
        for (std::size_t i = 2; i < 15; ++i) pkcs[i] = static_cast<std::uint8_t>(0x10 + i);
        pkcs[15] = 0x00;
        std::copy(pms.begin(), pms.end(), pkcs.begin() + 16);
        rtcrypto::Block m_le{};
        for (std::size_t i = 0; i < 64; ++i) m_le[i] = pkcs[63 - i];
        rtcrypto::rsa_encrypt17(key_us.n, m_le);
        std::vector<std::uint8_t> cke_msg = {16, 0, 0, 64};
        for (std::size_t i = 0; i < 64; ++i) cke_msg.push_back(m_le[63 - i]);
        client_transcript.insert(client_transcript.end(), cke_msg.begin(), cke_msg.end());

        // Derive SSL 3.0 master_secret & key_block on client side.
        std::array<std::uint8_t, 48> master{};
        for (int b = 0; b < 3; ++b) {
            std::vector<std::uint8_t> sin(static_cast<std::size_t>(b + 1), static_cast<std::uint8_t>('A' + b));
            sin.insert(sin.end(), pms.begin(), pms.end());
            sin.insert(sin.end(), crand.begin(), crand.end());
            sin.insert(sin.end(), srand.begin(), srand.end());
            const auto sh = rtcrypto::sha1(sin);
            std::vector<std::uint8_t> min(pms.begin(), pms.end());
            min.insert(min.end(), sh.begin(), sh.end());
            const auto md = rtcrypto::md5(min);
            std::copy(md.begin(), md.end(), master.begin() + 16 * b);
        }
        std::array<std::uint8_t, 64> kb{};
        for (int b = 0; b < 4; ++b) {
            std::vector<std::uint8_t> sin(static_cast<std::size_t>(b + 1), static_cast<std::uint8_t>('A' + b));
            sin.insert(sin.end(), master.begin(), master.end());
            sin.insert(sin.end(), srand.begin(), srand.end());
            sin.insert(sin.end(), crand.begin(), crand.end());
            const auto sh = rtcrypto::sha1(sin);
            std::vector<std::uint8_t> min(master.begin(), master.end());
            min.insert(min.end(), sh.begin(), sh.end());
            const auto md = rtcrypto::md5(min);
            std::copy(md.begin(), md.end(), kb.begin() + 16 * b);
        }
        struct SimpleRc4 {
            std::uint8_t s[256]{}, i = 0, j = 0;
            void init(const std::uint8_t* k) {
                for (int n = 0; n < 256; ++n) s[n] = static_cast<std::uint8_t>(n);
                std::uint8_t jj = 0;
                for (int n = 0; n < 256; ++n) {
                    jj = static_cast<std::uint8_t>(jj + s[n] + k[n & 15]);
                    std::swap(s[n], s[jj]);
                }
            }
            void run(std::span<std::uint8_t> d) {
                for (auto& b : d) {
                    i = static_cast<std::uint8_t>(i + 1);
                    j = static_cast<std::uint8_t>(j + s[i]);
                    std::swap(s[i], s[j]);
                    b ^= s[static_cast<std::uint8_t>(s[i] + s[j])];
                }
            }
        } c_write, s_read;
        c_write.init(kb.data() + 32);
        s_read.init(kb.data() + 48);

        auto ssl3_seal = [&](std::uint8_t ctype, std::uint64_t seq, std::span<const std::uint8_t> content) {
            std::vector<std::uint8_t> in1(kb.begin(), kb.begin() + 16);
            in1.insert(in1.end(), 48, 0x36);
            for (int k = 7; k >= 0; --k) in1.push_back(static_cast<std::uint8_t>((seq >> (8 * k)) & 0xff));
            in1.push_back(ctype);
            in1.push_back(static_cast<std::uint8_t>(content.size() >> 8));
            in1.push_back(static_cast<std::uint8_t>(content.size() & 0xff));
            in1.insert(in1.end(), content.begin(), content.end());
            const auto m1 = rtcrypto::md5(in1);
            std::vector<std::uint8_t> in2(kb.begin(), kb.begin() + 16);
            in2.insert(in2.end(), 48, 0x5c);
            in2.insert(in2.end(), m1.begin(), m1.end());
            const auto mac = rtcrypto::md5(in2);
            std::vector<std::uint8_t> frag(content.begin(), content.end());
            frag.insert(frag.end(), mac.begin(), mac.end());
            c_write.run(frag);
            std::vector<std::uint8_t> rec = {ctype, 3, 0, static_cast<std::uint8_t>(frag.size() >> 8),
                                             static_cast<std::uint8_t>(frag.size() & 0xff)};
            rec.insert(rec.end(), frag.begin(), frag.end());
            return rec;
        };

        // Client Finished ("CLNT").
        std::vector<std::uint8_t> fin_m1 = client_transcript;
        fin_m1.insert(fin_m1.end(), {'C', 'L', 'N', 'T'});
        fin_m1.insert(fin_m1.end(), master.begin(), master.end());
        fin_m1.insert(fin_m1.end(), 48, 0x36);
        const auto fm1 = rtcrypto::md5(fin_m1);
        std::vector<std::uint8_t> fin_m2(master.begin(), master.end());
        fin_m2.insert(fin_m2.end(), 48, 0x5c);
        fin_m2.insert(fin_m2.end(), fm1.begin(), fm1.end());
        const auto fm2 = rtcrypto::md5(fin_m2);

        std::vector<std::uint8_t> fin_s1 = client_transcript;
        fin_s1.insert(fin_s1.end(), {'C', 'L', 'N', 'T'});
        fin_s1.insert(fin_s1.end(), master.begin(), master.end());
        fin_s1.insert(fin_s1.end(), 40, 0x36);
        const auto fs1 = rtcrypto::sha1(fin_s1);
        std::vector<std::uint8_t> fin_s2(master.begin(), master.end());
        fin_s2.insert(fin_s2.end(), 40, 0x5c);
        fin_s2.insert(fin_s2.end(), fs1.begin(), fs1.end());
        const auto fs2 = rtcrypto::sha1(fin_s2);

        std::vector<std::uint8_t> fin_hs = {20, 0, 0, 36};
        fin_hs.insert(fin_hs.end(), fm2.begin(), fm2.end());
        fin_hs.insert(fin_hs.end(), fs2.begin(), fs2.end());

        std::vector<std::uint8_t> flight2 = {22, 3, 0, 0, static_cast<std::uint8_t>(cke_msg.size())};
        flight2.insert(flight2.end(), cke_msg.begin(), cke_msg.end());
        const std::uint8_t ccs_rec[] = {20, 3, 0, 0, 1, 1};
        flight2.insert(flight2.end(), std::begin(ccs_rec), std::end(ccs_rec));
        const auto enc_fin = ssl3_seal(22, 0, fin_hs);
        flight2.insert(flight2.end(), enc_fin.begin(), enc_fin.end());

        // Also pipeline an ApplicationData POST /SPYWARSGPS_SVML/login right after Finished!
        std::array<std::uint8_t, 32> sig_block{};
        for (int i = 0; i < 16; ++i) sig_block[i] = static_cast<std::uint8_t>(0xA0 + i);
        const std::string sig_b64 = SfcoMissionStore::encode_base64(sig_block);
        const std::string http_head = "POST /SPYWARSGPS_SVML/login?sig=" + sig_b64 +
                                      "&userContext=7&sigclass=0&siglength=32 HTTP/1.0\r\n"
                                      "Content-Type: application/octet-stream\r\nContent-Length: " +
                                      std::to_string(vita_ticket.size()) + "\r\n\r\n";
        std::vector<std::uint8_t> http_raw(http_head.begin(), http_head.end());
        http_raw.insert(http_raw.end(), vita_ticket.begin(), vita_ticket.end());
        const auto enc_app = ssl3_seal(23, 1, http_raw);
        flight2.insert(flight2.end(), enc_app.begin(), enc_app.end());

        auto out2 = ssl.feed(flight2);
        require(!out2.error && out2.handshake_done && out2.app_plain == http_raw,
                "SSL 3.0 handshake completes and decrypts pipelined TicketLoginURI POST");

        // Also verify RFC 6101 Appendix E SSLv2-compatible ClientHello (16-byte challenge left-padded to 32 bytes +
        // 66-byte length-prefixed CKE) as sent by Sony's rt_ssl 3.02 on real PS Vita / PSP hardware!
        {
            SfcoSsl3Session ssl2(cert_us, key_us);
            std::array<std::uint8_t, 16> ch16{};
            for (std::size_t i = 0; i < 16; ++i) ch16[i] = static_cast<std::uint8_t>(0x90 + i);
            const auto v2_wire = SfcoSsl3Session::build_test_ssl2_client_hello(ch16, 0x000004);
            auto v2_part = ssl2.feed(std::span<const std::uint8_t>(v2_wire.data(), 1));
            require(!v2_part.error && v2_part.to_client.empty(), "SSLv2 1-byte partial header buffered");
            auto v2_out1 = ssl2.feed(std::span<const std::uint8_t>(v2_wire.data() + 1, v2_wire.size() - 1));
            require(!v2_out1.error && !v2_out1.to_client.empty() && v2_out1.to_client[0] == 22,
                    "SSLv2-compatible ClientHello produces SSL 3.0 ServerHello flight");

            std::array<std::uint8_t, 32> v2_crand{};
            std::copy(ch16.begin(), ch16.end(), v2_crand.begin() + 16);
            std::array<std::uint8_t, 32> v2_srand{};
            std::copy_n(v2_out1.to_client.begin() + 11, 32, v2_srand.begin());
            std::vector<std::uint8_t> cke66 = {16, 0, 0, 66, 0, 64};
            cke66.insert(cke66.end(), cke_msg.begin() + 4, cke_msg.end());
            std::vector<std::uint8_t> v2_tx(v2_wire.begin() + 2, v2_wire.end());
            const std::size_t v2_sh_len = (static_cast<std::size_t>(v2_out1.to_client[3]) << 8) | v2_out1.to_client[4];
            v2_tx.insert(v2_tx.end(), v2_out1.to_client.begin() + 5,
                         v2_out1.to_client.begin() + 5 + static_cast<std::ptrdiff_t>(v2_sh_len));
            v2_tx.insert(v2_tx.end(), cke66.begin(), cke66.end());

            std::array<std::uint8_t, 48> v2_master{};
            for (int b = 0; b < 3; ++b) {
                std::vector<std::uint8_t> sin(static_cast<std::size_t>(b + 1), static_cast<std::uint8_t>('A' + b));
                sin.insert(sin.end(), pms.begin(), pms.end());
                sin.insert(sin.end(), v2_crand.begin(), v2_crand.end());
                sin.insert(sin.end(), v2_srand.begin(), v2_srand.end());
                const auto sh = rtcrypto::sha1(sin);
                std::vector<std::uint8_t> min(pms.begin(), pms.end());
                min.insert(min.end(), sh.begin(), sh.end());
                const auto md = rtcrypto::md5(min);
                std::copy(md.begin(), md.end(), v2_master.begin() + 16 * b);
            }
            std::array<std::uint8_t, 64> v2_kb{};
            for (int b = 0; b < 4; ++b) {
                std::vector<std::uint8_t> sin(static_cast<std::size_t>(b + 1), static_cast<std::uint8_t>('A' + b));
                sin.insert(sin.end(), v2_master.begin(), v2_master.end());
                sin.insert(sin.end(), v2_srand.begin(), v2_srand.end());
                sin.insert(sin.end(), v2_crand.begin(), v2_crand.end());
                const auto sh = rtcrypto::sha1(sin);
                std::vector<std::uint8_t> min(v2_master.begin(), v2_master.end());
                min.insert(min.end(), sh.begin(), sh.end());
                const auto md = rtcrypto::md5(min);
                std::copy(md.begin(), md.end(), v2_kb.begin() + 16 * b);
            }
            SimpleRc4 v2_cw;
            v2_cw.init(v2_kb.data() + 32);
            auto v2_seal = [&](std::uint8_t ctype, std::uint64_t seq, std::span<const std::uint8_t> content) {
                std::vector<std::uint8_t> in1(v2_kb.begin(), v2_kb.begin() + 16);
                in1.insert(in1.end(), 48, 0x36);
                for (int k = 7; k >= 0; --k) in1.push_back(static_cast<std::uint8_t>((seq >> (8 * k)) & 0xff));
                in1.push_back(ctype);
                in1.push_back(static_cast<std::uint8_t>(content.size() >> 8));
                in1.push_back(static_cast<std::uint8_t>(content.size() & 0xff));
                in1.insert(in1.end(), content.begin(), content.end());
                const auto m1 = rtcrypto::md5(in1);
                std::vector<std::uint8_t> in2(v2_kb.begin(), v2_kb.begin() + 16);
                in2.insert(in2.end(), 48, 0x5c);
                in2.insert(in2.end(), m1.begin(), m1.end());
                const auto mac = rtcrypto::md5(in2);
                std::vector<std::uint8_t> frag(content.begin(), content.end());
                frag.insert(frag.end(), mac.begin(), mac.end());
                v2_cw.run(frag);
                std::vector<std::uint8_t> rec = {ctype, 3, 0, static_cast<std::uint8_t>(frag.size() >> 8),
                                                 static_cast<std::uint8_t>(frag.size() & 0xff)};
                rec.insert(rec.end(), frag.begin(), frag.end());
                return rec;
            };
            std::vector<std::uint8_t> m_a = v2_tx;
            m_a.insert(m_a.end(), {'C', 'L', 'N', 'T'});
            m_a.insert(m_a.end(), v2_master.begin(), v2_master.end());
            m_a.insert(m_a.end(), 48, 0x36);
            const auto d1 = rtcrypto::md5(m_a);
            std::vector<std::uint8_t> m_b(v2_master.begin(), v2_master.end());
            m_b.insert(m_b.end(), 48, 0x5c);
            m_b.insert(m_b.end(), d1.begin(), d1.end());
            const auto d2 = rtcrypto::md5(m_b);

            std::vector<std::uint8_t> s_a = v2_tx;
            s_a.insert(s_a.end(), {'C', 'L', 'N', 'T'});
            s_a.insert(s_a.end(), v2_master.begin(), v2_master.end());
            s_a.insert(s_a.end(), 40, 0x36);
            const auto e1 = rtcrypto::sha1(s_a);
            std::vector<std::uint8_t> s_b(v2_master.begin(), v2_master.end());
            s_b.insert(s_b.end(), 40, 0x5c);
            s_b.insert(s_b.end(), e1.begin(), e1.end());
            const auto e2 = rtcrypto::sha1(s_b);

            std::vector<std::uint8_t> v2_fin = {20, 0, 0, 36};
            v2_fin.insert(v2_fin.end(), d2.begin(), d2.end());
            v2_fin.insert(v2_fin.end(), e2.begin(), e2.end());

            std::vector<std::uint8_t> v2_f2 = {22, 3, 0, 0, static_cast<std::uint8_t>(cke66.size())};
            v2_f2.insert(v2_f2.end(), cke66.begin(), cke66.end());
            v2_f2.insert(v2_f2.end(), std::begin(ccs_rec), std::end(ccs_rec));
            const auto v2_enc_fin = v2_seal(22, 0, v2_fin);
            v2_f2.insert(v2_f2.end(), v2_enc_fin.begin(), v2_enc_fin.end());
            const auto v2_enc_app = v2_seal(23, 1, http_raw);
            v2_f2.insert(v2_f2.end(), v2_enc_app.begin(), v2_enc_app.end());

            auto v2_out2 = ssl2.feed(v2_f2);
            require(!v2_out2.error && v2_out2.handshake_done && v2_out2.app_plain == http_raw,
                    "SSLv2 ClientHello + 66B CKE completes SSL 3.0 handshake and decrypts TicketLoginURI POST");
        }

        SfcoSvoServer svo("10.1.1.146", 0x7f000001u, 10070, 10072, rtcrypto::SfcoCertKey{key_us, cert_us, 21064});
        svo.attach(&srv);
        SfcoHttpReader reader;
        require(reader.feed(out2.app_plain) == SfcoHttpReader::State::Complete, "SVO HTTP POST parsed");
        const auto login_reply = svo.handle_request(reader.request(), 0x0a010150u, true);
        const std::string login_xml(login_reply.body.begin(), login_reply.body.end());
        require(login_reply.status == 200 && login_reply.content_type == "text/xml" &&
                    !login_reply.set_cookie.empty() &&
                    login_xml == "<XML><SP_Login><status><id>20600</id></status><accountID>13</accountID>"
                                 "<userContext>7</userContext></SP_Login></XML>",
                "TicketLoginURI returns status 20600, Medius accountID 13, userContext, and Set-Cookie");

        const auto app_wire = ssl.send_app_and_close(login_reply.serialize());
        require(app_wire.size() > 25 && app_wire[0] == 23, "SSL 3.0 ApplicationData + close_notify sealed");
        const std::size_t app_rlen = (static_cast<std::size_t>(app_wire[3]) << 8) | app_wire[4];
        std::vector<std::uint8_t> srv_fin_frag(out2.to_client.begin() + 6 + 5, out2.to_client.end());
        s_read.run(srv_fin_frag);  // advance server RC4 stream past Server Finished
        std::vector<std::uint8_t> app_frag(app_wire.begin() + 5, app_wire.begin() + 5 + static_cast<std::ptrdiff_t>(app_rlen));
        s_read.run(app_frag);
        const std::string dec_http(app_frag.begin(), app_frag.end() - 16);
        require(dec_http.rfind("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n", 0) == 0 &&
                    dec_http.find("Cache-Control: no-cache\r\n") != std::string::npos &&
                    dec_http.find("Connection: close\r\n") != std::string::npos &&
                    dec_http.find("<id>20600</id>") != std::string::npos,
                "client RC4 stream decrypts SSL 3.0 HTTP/1.1 response with Cache-Control: no-cache");

        // Verify start page Host header honor, Globe /SPYWARSGPS_SVML/home portal, XML prolog, and -9999 unvoted sentinel.
        SfcoHttpReader host_reader;
        const std::string raw_start_http =
            "GET /SPYWARSGPS_SVML/ HTTP/1.1\r\nHost: combatops.psp.online.scea.com:10070\r\n\r\n";
        require(host_reader.feed(std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(raw_start_http.data()), raw_start_http.size())) ==
                    SfcoHttpReader::State::Complete &&
                    host_reader.request().host == "combatops.psp.online.scea.com",
                "SfcoHttpReader captures and strips port from Host header");
        const auto start_rep = svo.handle_request(host_reader.request(), 0x7f000001u, false);
        const std::string start_body(start_rep.body.begin(), start_rep.body.end());
        require(start_rep.content_type == "text/svml" &&
                    start_body.find("<BROWSER_INIT name=\"init\"/>") != std::string::npos &&
                    start_body.find("<LOBBY_PLUGIN name=\"notify\" type=\"NOTIFY\" message=\"SVO_STATE\" disconnect_fatal=\"true\"/>") !=
                        std::string::npos &&
                    start_body.find("http://combatops.psp.online.scea.com:10070/SPYWARSGPS_SVML/MissionListGet") !=
                        std::string::npos,
                "SVML start page honors Host header and includes BROWSER_INIT, SVO_STATE, and Mission*URIs");

        const auto home_rep = svo.handle_request(
            {"GET", "/SPYWARSGPS_SVML/home", "", "", {}, "combatops.psp.online.scea.com"}, 0x7f000001u, false);
        const std::string home_body(home_rep.body.begin(), home_rep.body.end());
        require(home_rep.status == 200 && home_rep.content_type == "text/svml" &&
                    home_body.find("OPENMEDIUS // COMBAT OPS PORTAL") != std::string::npos &&
                    home_body.find("Online: 1  In Game: 1  Matches: 1") != std::string::npos &&
                    home_body.find("Memory Stick") != std::string::npos &&
                    home_body.find("href=\"http://combatops.psp.online.scea.com:10070/SPYWARSGPS_SVML/home/missions\"") !=
                        std::string::npos,
                "Globe /SPYWARSGPS_SVML/home SVML portal renders live counts, Memory Stick tip, and navigation");

        const auto vote_rep = svo.handle_request(
            {"GET", "/SPYWARSGPS_SVML/MissionVoteGet", "TransactionID=9&AccountID=13&MissionID=1", "", {}},
            0x7f000001u, false);
        const std::string vote_xml(vote_rep.body.begin(), vote_rep.body.end());
        require(vote_xml.rfind("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", 0) == 0 &&
                    vote_xml.find("<Rating>-9999</Rating>") != std::string::npos,
                "MissionVoteGet includes XML prolog and returns -9999 when unvoted");
    }

    // 4. Loopback SfcoDmeServer TCP + Aux UDP match relay between US (21064) and EU (21074) players.
    {
        std::vector<std::shared_ptr<const rtcrypto::RsaKey>> dme_keys = {
            std::make_shared<rtcrypto::RsaKey>(key_us),
            std::make_shared<rtcrypto::RsaKey>(key_eu),
        };
        SfcoDmeServer dme("127.0.0.1", 0x7f000001u, 0, 0, dme_keys);
        std::string err;
        if (dme.start(&err)) {
            std::atomic<bool> stop_dme{false};
            std::thread dme_thread([&] {
                while (!stop_dme) dme.poll(2);
            });
            struct JoinGuard {
                std::atomic<bool>& stop;
                std::thread& t;
                ~JoinGuard() {
                    stop = true;
                    if (t.joinable()) t.join();
                }
            } join_guard{stop_dme, dme_thread};
            struct DmePeer {
                TcpRawClient tcp;
                UdpSocket udp;
                rtcrypto::Block rc{};
                std::uint16_t pid = 0;
                std::uint16_t srv_udp_port = 0;
            };
            auto connect_dme_peer = [&](DmePeer& peer, std::int32_t app_id, std::span<const std::uint8_t> cert,
                                        const rtcrypto::RsaKey& app_rsa, const rtcrypto::RsaKey& client_rsa) {
                require(peer.tcp.start_loopback(dme.tcp_port()), "DME TCP connect");
                require(peer.udp.open(0x7f000001u, 0, &err), "DME client UDP open");
                ExtWriter hw;
                hw.u16(1).u16(113).u16(1).u16(1).u16(static_cast<std::uint16_t>(cert.size()));
                for (std::uint8_t b : cert) hw.u8(b);
                hw.u32(0);
                require(peer.tcp.queue(rt_message(0x24, hw.bytes()), 65536), "queue hello");

                auto recv_tcp_bytes = [&](std::size_t min_bytes) {
                    std::vector<std::uint8_t> acc;
                    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                    while (acc.size() < min_bytes && std::chrono::steady_clock::now() < dl) {
                        peer.tcp.poll(acc);
                        if (acc.size() < min_bytes) std::this_thread::sleep_for(std::chrono::milliseconds(2));
                    }
                    return acc;
                };
                const auto sh = recv_tcp_bytes(7);
                require(sh == std::vector<std::uint8_t>{0x25, 4, 0, 113, 0, 1, 0}, "DME ServerHello");

                rtcrypto::Block dummy_rc{};
                dummy_rc.fill(0x11);
                require(peer.tcp.queue(
                            encrypted_message(0x12, {client_rsa.n.begin(), client_rsa.n.end()}, 7, dummy_rc, &app_rsa.n),
                            65536),
                        "queue 0x12");
                const auto key_rep = recv_tcp_bytes(71);
                require(key_rep.size() == 71 && key_rep[0] == 0x93, "DME 0x93 RC key");
                std::vector<std::uint8_t> dec_rc(key_rep.begin() + 7, key_rep.end());
                rtcrypto::rsa_decrypt(client_rsa, dec_rc);
                std::copy_n(dec_rc.begin(), 64, peer.rc.begin());

                std::vector<std::uint8_t> c15(106, 0);
                put_i32(c15, 0, dme_world);
                put_i32(c15, 4, app_id);
                put_str(c15, 72, 17, skey);
                require(peer.tcp.queue(encrypted_message(0x15, c15, 3, peer.rc), 65536), "queue 0x15");
                const auto acc_and_aux = open_messages(recv_tcp_bytes(31 + 25), peer.rc);
                require(acc_and_aux.size() == 2 && acc_and_aux[0].type == 0x07 && acc_and_aux[0].data.size() == 24 &&
                            acc_and_aux[1].type == 0x18 && acc_and_aux[1].data.size() == 18,
                        "DME 0x07 (24B) + 0x18 (18B) received");
                peer.pid = static_cast<std::uint16_t>(acc_and_aux[0].data[0] | (acc_and_aux[0].data[1] << 8));
                peer.srv_udp_port =
                    static_cast<std::uint16_t>(acc_and_aux[1].data[16] | (acc_and_aux[1].data[17] << 8));

                // Send 0x16 on UDP -> expect encrypted 26-byte 0x19!
                std::vector<std::uint8_t> c16(32, 0);
                put_i32(c16, 0, dme_world);
                put_i32(c16, 4, app_id);
                peer.udp.send_to(0x7f000001u, peer.srv_udp_port, encrypted_message(0x16, c16, 3, peer.rc));
                std::optional<UdpSocket::Datagram> urep;
                const auto udl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                while (!urep && std::chrono::steady_clock::now() < udl) {
                    urep = peer.udp.receive();
                    if (!urep) std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                require(urep.has_value(), "DME 0x19 Aux UDP accept received");
                const auto u19 = open_messages(urep->bytes, peer.rc);
                require(u19.size() == 1 && u19[0].encrypted && u19[0].type == 0x19 && u19[0].data.size() == 26,
                        "DME 0x19 is 26 encrypted bytes in RT 3.02");

                // Send 0x97 (encrypted zero-length 0x17 ready) on TCP -> expect 0x1A complete!
                require(peer.tcp.queue(rt_message(0x97, {}), 65536), "queue 0x97 ready");
                const auto comp = open_messages(recv_tcp_bytes(9), peer.rc);
                require(!comp.empty() && comp[0].type == 0x1a && comp[0].data.size() == 2, "DME 0x1A complete");
            };

            DmePeer p_us, p_eu;
            connect_dme_peer(p_us, 21064, cert_us, key_us, key_eu);
            connect_dme_peer(p_eu, 21074, cert_eu, key_eu, key_us);
            require(p_us.pid == 0 && p_eu.pid == 1, "US host is player 0, EU joiner is player 1");

            // Host should receive 86-byte 0x08 ServerConnectNotify when EU joiner becomes ready!
            std::vector<std::uint8_t> host_rx;
            const auto ndl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (host_rx.size() < 93 && std::chrono::steady_clock::now() < ndl) {
                p_us.tcp.poll(host_rx);
                if (host_rx.size() < 93) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            const auto n08 = open_messages(host_rx, p_us.rc);
            require(n08.size() == 1 && n08[0].type == 0x08 && n08[0].data.size() == 86 && n08[0].data[0] == 1,
                    "host receives 86-byte RT 3.02 0x08 ServerConnectNotify for EU joiner");

            // EU sends UDP broadcast (0x02) -> US receives encrypted 0x83 with plain sender_pid=1 + decrypted payload!
            const std::vector<std::uint8_t> game_pkt = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
            p_eu.udp.send_to(0x7f000001u, p_eu.srv_udp_port, encrypted_message(0x02, game_pkt, 3, p_eu.rc));
            std::optional<UdpSocket::Datagram> relayed;
            const auto rdl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!relayed && std::chrono::steady_clock::now() < rdl) {
                relayed = p_us.udp.receive();
                if (!relayed) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            require(relayed.has_value() && relayed->bytes.size() == 3 + 4 + 2 + game_pkt.size() &&
                        relayed->bytes[0] == 0x83 && relayed->bytes[7] == 1 && relayed->bytes[8] == 0,
                    "DME UDP relay keeps 2-byte sender ID plain in 0x83");
            const std::uint32_t rh = relayed->bytes[3] | (static_cast<std::uint32_t>(relayed->bytes[4]) << 8) |
                                     (static_cast<std::uint32_t>(relayed->bytes[5]) << 16) |
                                     (static_cast<std::uint32_t>(relayed->bytes[6]) << 24);
            std::vector<std::uint8_t> rbody(relayed->bytes.begin() + 9, relayed->bytes.end());
            rtcrypto::rc_decrypt(p_us.rc, rh, rbody);
            require(rtcrypto::rt_hash(rbody, 3) == rh && rbody == game_pkt,
                    "US host decrypts EU joiner's DME UDP packet with matching RT hash");
        }
    }

    // 7. Live Vita / PPSSPP wire flow through RtSession:
    //    - MUIS & MAS have HasServerKey == 0 (0x53c5bc -> 0x53c734): client skips 0x12 and runs UNENCRYPTED
    //      0x24 -> 0x25 -> 0x00 -> 0x21 -> 0x0B / 0x3B, receiving unencrypted server replies.
    //    - MLS & DME receive the 64-byte server RSA modulus in ConnectInfo (HasServerKey == 1), so they run
    //      RSA+RC ENCRYPTED 0x24 -> 0x25 -> 0x92 -> 0x93 -> 0x80 -> 0xA1 -> 0x8B, plus RT 3.02 control frames.
    {
        std::vector<std::shared_ptr<const rtcrypto::RsaKey>> rt_pool = {
            std::make_shared<rtcrypto::RsaKey>(key_us),
            std::make_shared<rtcrypto::RsaKey>(key_eu),
        };
        auto make_cert_hello = [](std::span<const std::uint8_t> der) {
            ExtWriter w;
            w.u16(1).u16(113).u16(3).u16(0x600).u16(0x400).u16(1).u16(static_cast<std::uint16_t>(der.size()));
            for (std::uint8_t b : der) w.u8(b);
            w.u32(0);
            return rt_message(0x24, w.bytes());
        };
        auto wrap_med = [](std::uint16_t med_type, const std::vector<std::uint8_t>& body) {
            std::vector<std::uint8_t> app;
            if (med_type >= mid::kClass4ExtBase) {
                app.push_back(4);
                app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4ExtBase));
            } else if (med_type >= mid::kClass4Base) {
                app.push_back(4);
                app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4Base));
            } else {
                app.push_back(1);
                app.push_back(static_cast<std::uint8_t>(med_type));
            }
            app.insert(app.end(), body.begin(), body.end());
            return app;
        };

        // 7a. Unencrypted MUIS connection: 0x24 -> 0x25 -> 0x00 -> 0x21 -> 0x0B Universe.
        RtSession muis_rt(1, 0x0a010160u);
        muis_rt.set_sfco_keys(rt_pool);
        auto muis_h = muis_rt.feed(make_cert_hello(cert_us));
        require(!muis_h.close && muis_h.to_client == std::vector<std::uint8_t>{0x25, 4, 0, 113, 0, 1, 0} &&
                    !muis_rt.secure() && muis_rt.active_rsa_key() && muis_rt.active_rsa_key()->n == key_us.n,
                "MUIS ClientHello selects US key while remaining unencrypted before 0x12");
        std::vector<std::uint8_t> muis_conn(72, 0);
        put_i32(muis_conn, 0, 1);
        put_i32(muis_conn, 4, 21064);
        auto muis_c = muis_rt.feed(rt_message(0x00, muis_conn));
        require(!muis_c.close && muis_c.connected && !muis_rt.secure() &&
                    muis_c.to_client.size() == 27 && muis_c.to_client[0] == 0x07,
                "MUIS accepts unencrypted 0x00 ClientConnectTcp and sends plain 0x07");
        srv.on_connect(201, 0x0a010160u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(201, muis_rt.active_rsa_key()->n);
        require(srv.accept_original_client(201, muis_c.app_id, muis_rt.client_info()), "MUIS conn accepted");
        auto muis_rdy = muis_rt.feed(rt_message(0x21, std::array<std::uint8_t, 2>{0, 0}));
        require(!muis_rdy.close && muis_rdy.to_client == std::vector<std::uint8_t>{0x1a, 2, 0, 1, 0},
                "MUIS accepts unencrypted 0x21 ready and sends plain 0x1A");
        inbox[201].clear();
        auto u_req = original_request(0x24, "muis", "");
        put_i32(u_req, 0x18, 0x37c);
        auto muis_app = muis_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::Universe, u_req)));
        require(!muis_app.close && muis_app.medius.size() == 1, "MUIS decodes unencrypted 0x0B Universe");
        srv.on_frame(201, muis_app.medius[0]);
        require(inbox[201].size() == 2, "MUIS Universe produces page + universe");
        const auto sealed_univ = muis_rt.seal(RtSession::from_server_frame(inbox[201][1]));
        require(!sealed_univ.empty() && sealed_univ[0] == 0x0a && (sealed_univ[0] & 0x80) == 0,
                "RtSession::seal leaves MUIS replies unencrypted when !secure_");
        srv.on_disconnect(201);

        // 7b. Unencrypted MAS connection: 0x24 -> 0x25 -> 0x00 -> 0x21 -> SessionBegin + Localization + Policy (via 0x3B MultiApp) + TicketLogin!
        RtSession mas_rt(2, 0x0a010160u);
        mas_rt.set_sfco_keys(rt_pool);
        require(!mas_rt.feed(make_cert_hello(cert_eu)).close &&
                    mas_rt.active_rsa_key() && mas_rt.active_rsa_key()->n == key_eu.n,
                "MAS ClientHello selects EU key");
        std::vector<std::uint8_t> mas_conn(72, 0);
        put_i32(mas_conn, 0, 1);
        put_i32(mas_conn, 4, 21074);
        auto mas_c = mas_rt.feed(rt_message(0x00, mas_conn));
        require(!mas_c.close && mas_c.connected && !mas_rt.secure(), "MAS unencrypted connect succeeds");
        srv.on_connect(202, 0x0a010160u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(202, mas_rt.active_rsa_key()->n);
        require(srv.accept_original_client(202, mas_c.app_id, mas_rt.client_info()), "MAS conn accepted");
        require(!mas_rt.feed(rt_message(0x21, std::array<std::uint8_t, 2>{0, 0})).close, "MAS unencrypted ready");
        inbox[202].clear();

        auto sb_out = mas_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::SessionBegin, original_request(0x28, "msb", ""))));
        require(!sb_out.close && sb_out.medius.size() == 1, "MAS unencrypted SessionBegin");
        srv.on_frame(202, sb_out.medius[0]);
        const std::string eu_skey = get_str(inbox[202].back().body, 0x1c, 17);
        require((mas_rt.seal(RtSession::from_server_frame(inbox[202].back()))[0] & 0x80) == 0,
                "MAS SessionBeginResponse sent plain");
        inbox[202].clear();

        // Bundle Localization (4/7B), Policy (1/47), and OpenPSID (4/0A) inside an RT 3.02 0x3B MultiApp frame!
        auto loc_req = original_request(0x38, "loc", eu_skey);
        auto pol_req = request::policy(eu_skey, false);
        auto eu_psid = original_request(0x4d, "psid", eu_skey);
        put_i32(eu_psid, 0x28, 32);
        for (int i = 0; i < 16; ++i) eu_psid[0x2d + i] = static_cast<std::uint8_t>(0x50 + i);
        std::vector<std::uint8_t> multi_body;
        for (const auto& sub : {rt_message(0x0b, wrap_med(static_cast<std::uint16_t>(mid::kClass4ExtBase + 0x7b), loc_req)),
                                rt_message(0x0b, wrap_med(mid::GetPolicy, pol_req)),
                                rt_message(0x0b, wrap_med(mid::DnasSignature, eu_psid))}) {
            multi_body.insert(multi_body.end(), sub.begin(), sub.end());
        }
        auto multi_out = mas_rt.feed(rt_message(0x3b, multi_body));
        require(!multi_out.close && multi_out.medius.size() == 3, "MAS unpacks 3 Medius requests from 0x3B MultiApp");
        for (const auto& mf : multi_out.medius) srv.on_frame(202, mf);
        inbox[202].clear();

        auto eu_tlogin = original_request(0x2a + ppsspp_ticket.size(), "tlog", eu_skey);
        put_i32(eu_tlogin, 0x26, static_cast<std::int32_t>(ppsspp_ticket.size()));
        std::copy(ppsspp_ticket.begin(), ppsspp_ticket.end(), eu_tlogin.begin() + 0x2a);
        auto tl_out = mas_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::TicketLogin, eu_tlogin)));
        require(!tl_out.close && tl_out.medius.size() == 1, "MAS unencrypted TicketLogin");
        srv.on_frame(202, tl_out.medius[0]);
        const auto& eu_tr = inbox[202].back().body;
        rtcrypto::Block mls_srv_pub{};
        std::copy_n(eu_tr.begin() + 0x1d + 0x60, 64, mls_srv_pub.begin());
        const std::string eu_mls_skey = get_str(eu_tr, 0xbd, 17);
        require(get_i32(eu_tr, 0x15) == 0 && mls_srv_pub == key_eu.n && eu_mls_skey == eu_skey &&
                    (mas_rt.seal(RtSession::from_server_frame(inbox[202].back()))[0] & 0x80) == 0,
                "Unencrypted MAS TicketLogin returns EU 64-byte RSA public key for encrypted MLS reconnect");
        srv.on_disconnect(202);

        // 7c. Encrypted MLS connection using the 64-byte RSA public key from TicketLoginResponse:
        //     0x24 -> 0x25 -> 0x92 -> 0x93 -> 0x80 -> 0xA1 -> RT 3.02 control frames -> 0x8B Channel/Create/Join!
        rtcrypto::Block mls_rc{};
        mls_rc.fill(0x5c);
        RtSession mls_rt(3, 0x0a010160u);
        mls_rt.set_security(nullptr, true, [&] { return mls_rc; });
        mls_rt.set_sfco_keys(rt_pool);
        require(!mls_rt.feed(make_cert_hello(cert_eu)).close, "MLS ClientHello");
        auto kex = mls_rt.feed(encrypted_message(0x12, {key_us.n.begin(), key_us.n.end()}, 7, mls_rc, &mls_srv_pub));
        require(!kex.close && mls_rt.secure() && !kex.to_client.empty() && kex.to_client[0] == 0x93,
                "MLS completes RSA 0x92 -> 0x93 key exchange");
        std::vector<std::uint8_t> mls_conn_b(106, 0);
        put_i32(mls_conn_b, 0, 1);
        put_i32(mls_conn_b, 4, 21074);
        std::copy(key_us.n.begin(), key_us.n.end(), mls_conn_b.begin() + 8);
        put_str(mls_conn_b, 72, 17, eu_mls_skey);
        auto mls_c = mls_rt.feed(encrypted_message(0x00, mls_conn_b, 3, mls_rc));
        const auto mls_acc = open_messages(mls_c.to_client, mls_rc);
        require(!mls_c.close && mls_c.connected && mls_acc.size() == 1 && mls_acc[0].encrypted && mls_acc[0].type == 0x07,
                "MLS encrypted 0x80 connect returns encrypted 0x87 accept");
        srv.on_connect(203, 0x0a010160u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(203, mls_rt.active_rsa_key()->n);
        require(srv.accept_original_client(203, mls_c.app_id, mls_rt.client_info(), mls_c.connect_session_key),
                "MLS session resumed");
        auto mls_rdy = mls_rt.feed(encrypted_message(0x21, {0, 0}, 3, mls_rc));
        const auto mls_done = open_messages(mls_rdy.to_client, mls_rc);
        require(!mls_rdy.close && mls_done.size() == 1 && mls_done[0].encrypted && mls_done[0].type == 0x1a,
                "MLS encrypted 0xA1 ready returns encrypted 0x9A complete");

        // Verify benign RT 3.02 control frames (0x0E aggtime, 0x1F server echo, 0x2B wallclock, 0x2D timebase, 0x35 maxmsglen) never close MLS!
        require(!mls_rt.feed(encrypted_message(0x0e, {10, 0}, 3, mls_rc)).close, "0x0E aggtime accepted");
        const auto e1f = open_messages(mls_rt.feed(encrypted_message(0x1f, {0x55}, 3, mls_rc)).to_client, mls_rc);
        require(e1f.size() == 1 && e1f[0].type == 0x1f && e1f[0].encrypted, "0x1F echoed encrypted");
        const auto w2c = open_messages(mls_rt.feed(rt_message(0xab, {})).to_client, mls_rc);
        require(w2c.size() == 1 && w2c[0].type == 0x2c && w2c[0].data.size() == 8, "0x2B wallclock query answered with 0x2C");
        const auto t2e = open_messages(mls_rt.feed(encrypted_message(0x2d, {1, 2, 3, 4}, 3, mls_rc)).to_client, mls_rc);
        require(t2e.size() == 1 && t2e[0].type == 0x2e && t2e[0].data.size() == 8, "0x2D timebase query answered with 0x2E");
        const auto m36 = open_messages(mls_rt.feed(encrypted_message(0x35, {0x00, 0x10}, 3, mls_rc)).to_client, mls_rc);
        require(m36.size() == 1 && m36[0].type == 0x36 && m36[0].data == std::vector<std::uint8_t>{0x00, 0x10},
                "0x35 ClientMaxMsglen answered with 0x36 ServerMaxMsglen");

        inbox[203].clear();
        // Verify pre-channel PlayerInfo (0x31 -> 0x32) BEFORE ChannelListExtraInfo / JoinChannel (live Vita step)!
        const std::uint32_t eu_acct_id = store.find("Ppsspp_EU")->id;
        auto pre_pinfo = original_request(0x2c, "pinf", eu_mls_skey);
        put_i32(pre_pinfo, 0x28, static_cast<std::int32_t>(eu_acct_id));
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(mid::PlayerInfo, pre_pinfo), 3, mls_rc)).medius.at(0));
        require(inbox[203].size() == 1 && inbox[203].back().type == mid::PlayerInfoResponse &&
                    get_i32(inbox[203].back().body, 0x18) == 0 &&
                    get_str(inbox[203].back().body, 0x1c, 32) == "Ppsspp_EU" &&
                    get_i32(inbox[203].back().body, 0x3c) == 21074 &&
                    get_i32(inbox[203].back().body, 0x40) == 1 &&
                    get_i32(inbox[203].back().body, 0x44) == 1,
                "Pre-channel PlayerInfo (0x31 -> 0x32) succeeds with status 0 and online state 1 before JoinChannel");
        inbox[203].clear();

        // Also verify offline PlayerInfo fallback + FileDownload (0xAC -> 0xAD) pre-channel!
        auto off_pinfo = original_request(0x2c, "oinf", eu_mls_skey);
        put_i32(off_pinfo, 0x28, 1);  // Filler1 (offline account)
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(mid::PlayerInfo, off_pinfo), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == mid::PlayerInfoResponse &&
                    get_i32(inbox[203].back().body, 0x18) == 0 &&
                    get_str(inbox[203].back().body, 0x1c, 32) == "Filler1" &&
                    get_i32(inbox[203].back().body, 0x40) == 0,
                "Offline PlayerInfo returns status 0 and offline state 0");
        inbox[203].clear();

        // 1) Missing file on FileDownload (0xAC -> 0xAD) MUST return StatusCode = -963 (FILE_DOES_NOT_EXIST) and XferStatus = 0 (XFER_ERROR)!
        std::vector<std::uint8_t> fdl(0xc1, 0);
        put_str(fdl, 0x00, 128, "BonusPvP.dat");
        put_str(fdl, 0xac, 21, "fdl1");
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xac, fdl), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == 0xad && inbox[203].back().body.size() == 0x1fc &&
                    get_i32(inbox[203].back().body, 0x1dc) == 0 &&
                    get_i32(inbox[203].back().body, 0x1e0) == -963 &&
                    get_str(inbox[203].back().body, 0x1e4, 21) == "fdl1",
                "Missing FileDownload (0xAC -> 0xAD) returns StatusCode=-963 (FILE_DOES_NOT_EXIST) and XferStatus=0");
        inbox[203].clear();

        // 2) Full multi-chunk FileCreate (0xA5->0xA6) + FileUpload (0xA7->0xA9, 3x 0xA8->0xA9) + FileClose (0xAA->0xAB) +
        //    FileDownload (0xAC->3x 0xAD) + FileDelete (0xB0->0xB1)!
        std::vector<std::uint8_t> bonus_data(1000);
        for (std::size_t i = 0; i < bonus_data.size(); ++i) bonus_data[i] = static_cast<std::uint8_t>((i * 37 + 11) & 0xff);
        std::vector<std::uint8_t> fc_req(0x1d5, 0);
        put_str(fc_req, 0x00, 128, "BonusPvP.dat");
        put_i32(fc_req, 0x94, static_cast<std::int32_t>(bonus_data.size()));
        put_str(fc_req, 0x1c0, 21, "fcr1");
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xa5, fc_req), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == 0xa6 && inbox[203].back().body.size() == 0xc8 &&
                    get_i32(inbox[203].back().body, 0xac) == 0 &&
                    get_str(inbox[203].back().body, 0xb0, 21) == "fcr1",
                "FileCreate (0xA5 -> 0xA6) succeeds");
        inbox[203].clear();

        std::vector<std::uint8_t> fu_req(0xc9, 0);
        put_str(fu_req, 0x00, 128, "BonusPvP.dat");
        put_i32(fu_req, 0x94, static_cast<std::int32_t>(bonus_data.size()));
        put_i32(fu_req, 0xb0, 0);
        put_str(fu_req, 0xb4, 21, "fup1");
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xa7, fu_req), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == 0xa9 && inbox[203].back().body.size() == 0x28 &&
                    get_i32(inbox[203].back().body, 0x00) == 0 &&
                    get_i32(inbox[203].back().body, 0x08) == 1 &&
                    get_i32(inbox[203].back().body, 0x0c) == 0 &&
                    get_str(inbox[203].back().body, 0x10, 21) == "fup1",
                "FileUpload (0xA7 -> 0xA9) requests initial chunk with XferStatus=1");
        inbox[203].clear();

        for (std::int32_t pkt = 0; pkt < 3; ++pkt) {
            const std::size_t off = static_cast<std::size_t>(pkt) * 464;
            const std::size_t clen = std::min<std::size_t>(464, bonus_data.size() - off);
            std::vector<std::uint8_t> chunk_msg(0x1fc, 0);
            std::copy_n(bonus_data.begin() + static_cast<std::ptrdiff_t>(off), clen, chunk_msg.begin());
            put_i32(chunk_msg, 0x1d0, static_cast<std::int32_t>(off));
            put_i32(chunk_msg, 0x1d4, static_cast<std::int32_t>(clen));
            put_i32(chunk_msg, 0x1d8, pkt);
            put_i32(chunk_msg, 0x1dc, pkt == 2 ? 3 : (pkt == 0 ? 1 : 2));
            put_str(chunk_msg, 0x1e4, 21, "fup1");
            srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xa8, chunk_msg), 3, mls_rc)).medius.at(0));
            const auto& req_next = inbox[203].back().body;
            require(inbox[203].back().type == 0xa9 && req_next.size() == 0x28 &&
                        get_i32(req_next, 0x0c) == 0 &&
                        get_i32(req_next, 0x08) == (pkt == 2 ? 3 : 2),
                    "FileUploadResp (0xA8 -> 0xA9) advances XferStatus 2 -> 3");
            inbox[203].clear();
        }

        std::vector<std::uint8_t> fcl_req(0xc1, 0);
        put_str(fcl_req, 0x00, 128, "BonusPvP.dat");
        put_str(fcl_req, 0xac, 21, "fcl1");
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xaa, fcl_req), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == 0xab && get_i32(inbox[203].back().body, 0x94) == 1000 &&
                    get_i32(inbox[203].back().body, 0xac) == 0,
                "FileClose (0xAA -> 0xAB) reports committed 1000-byte size");
        inbox[203].clear();

        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xac, fdl), 3, mls_rc)).medius.at(0));
        require(inbox[203].size() == 3, "FileDownload streams 3 chunks (464 + 464 + 72) for 1000-byte file");
        std::vector<std::uint8_t> reassembled;
        for (std::size_t idx = 0; idx < 3; ++idx) {
            const auto& bchunk = inbox[203][idx].body;
            const std::int32_t csz = get_i32(bchunk, 0x1d4);
            require(inbox[203][idx].type == 0xad && get_i32(bchunk, 0x1e0) == 0 &&
                        get_i32(bchunk, 0x1dc) == (idx == 2 ? 3 : (idx == 0 ? 1 : 2)),
                    "FileDownload chunk XferStatus is 1 -> 2 -> 3");
            reassembled.insert(reassembled.end(), bchunk.begin(), bchunk.begin() + csz);
        }
        require(reassembled == bonus_data, "FileDownload reassembles exact 1000-byte payload");
        inbox[203].clear();

        std::vector<std::uint8_t> fdel(0xc1, 0);
        put_str(fdel, 0x00, 128, "BonusPvP.dat");
        put_str(fdel, 0xac, 21, "del1");
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xb0, fdel), 3, mls_rc)).medius.at(0));
        require(inbox[203].back().type == 0xb1 && inbox[203].back().body.size() == 0x1c &&
                    get_i32(inbox[203].back().body, 0x00) == 0 &&
                    get_str(inbox[203].back().body, 0x04, 21) == "del1",
                "FileDelete (0xB0 -> 0xB1) deletes file cleanly");
        inbox[203].clear();
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(0xac, fdl), 3, mls_rc)).medius.at(0));
        require(get_i32(inbox[203].back().body, 0x1dc) == 0 && get_i32(inbox[203].back().body, 0x1e0) == -963,
                "Deleted file returns -963 FILE_DOES_NOT_EXIST again");
        inbox[203].clear();

        // Live Vita test #4 regression: Medius 3.02 sends session-key-less requests (ChannelList_ExtraInfo 4:0x1F,
        // GetGames_ExtraInfo 4:0x37) as PLAIN 0x0B ((type & 0x80) == 0, ctx=-1) even when secure_ == true!
        auto ch_req = original_request(0x1a, "mch", "");
        put_i32(ch_req, 0x16, 0x000a0001);
        const auto plain_ch_wire = rt_message(0x0b, wrap_med(mid::ChannelListExtraInfo, ch_req));
        require((plain_ch_wire[0] & 0x80) == 0 && plain_ch_wire.size() == 3 + 28,
                "plain 0x0B ChannelList_ExtraInfo is 28 payload bytes");
        auto ch_out = mls_rt.feed(plain_ch_wire);
        require(!ch_out.close && ch_out.medius.size() == 1,
                "RtSession accepts plain 0x0B ChannelList_ExtraInfo when secure_ && sfco_ready_");
        srv.on_frame(203, ch_out.medius.at(0));
        const std::int32_t mls_ch = get_i32(inbox[203].back().body, 0x1c);
        require((mls_rt.seal(RtSession::from_server_frame(inbox[203].back()))[0] & 0x80) != 0,
                "RtSession::seal encrypts MLS replies once secure_ == true");
        auto jch_req = original_request(0x4c, "mjch", eu_mls_skey);
        put_i32(jch_req, 0x28, mls_ch);
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(mid::JoinChannel, jch_req), 3, mls_rc)).medius.at(0));
        require(get_i32(inbox[203].back().body, 0x18) == 0, "MLS JoinChannel succeeds");

        auto cg_req = original_request(0xe8, "mcg", eu_mls_skey);
        put_i32(cg_req, 0x28, 21074);
        put_i32(cg_req, 0x2c, 1);
        put_i32(cg_req, 0x30, 4);
        put_str(cg_req, 0x38, 64, "Ppsspp_EU_1_1");
        put_i32(cg_req, 0xb8, -1);
        put_i32(cg_req, 0xe0, 4);
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(mid::sfco::CreateGame, cg_req), 3, mls_rc)).medius.at(0));
        const std::int32_t eu_game = get_i32(inbox[203].back().body, 0x1c);

        // Plain 0x0B GetGames_ExtraInfo (4:0x37) on secure_ == true MLS session:
        auto gl_req = original_request(0x1a, "mgl", "");
        put_i32(gl_req, 0x16, 0x000a0001);
        auto gl_out = mls_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::Games, gl_req)));
        require(!gl_out.close && gl_out.medius.size() == 1,
                "RtSession accepts plain 0x0B GetGames_ExtraInfo when secure_ && sfco_ready_");
        srv.on_frame(203, gl_out.medius.at(0));
        require(inbox[203].back().type == mid::sfco::GamesResponse &&
                    get_i32(inbox[203].back().body, 0x1c) == eu_game,
                "Plain 0x0B GetGames_ExtraInfo returns created Combat Ops game");

        auto jg_req = request::join_game(eu_mls_skey, static_cast<std::uint32_t>(eu_game), "");
        put_i32(jg_req, 0x50, 4);
        srv.on_frame(203, mls_rt.feed(encrypted_message(0x0b, wrap_med(mid::JoinGameRequest, jg_req), 3, mls_rc)).medius.at(0));
        const auto& eu_jgr = inbox[203].back().body;
        rtcrypto::Block dme_pub{};
        std::copy_n(eu_jgr.begin() + 0x58, 64, dme_pub.begin());
        require(get_i32(eu_jgr, 0x18) == 0 && dme_pub == key_eu.n,
                "Encrypted MLS JoinGameResponse supplies EU 64-byte RSA public key for DME");
        srv.on_disconnect(203);

        // 7d. PSP / PS Vita (LiveArea vs Adrenaline) / PPSSPP / PSPC client detection:
        auto find_plat = [&](std::string_view uname) -> std::string {
            for (const auto& ps : srv.admin_sessions()) {
                if (ps.name == uname) return ps.platform_label;
            }
            return {};
        };

        auto login_and_open_mls = [&](std::uint32_t mas_cid, std::uint32_t mls_cid, std::int32_t app_id,
                                      const std::vector<std::uint8_t>& ticket,
                                      std::optional<std::array<std::uint8_t, 16>> psid) {
            srv.on_connect(mas_cid, 0x0a010170u + mas_cid, ClientKind::Original);
            srv.set_conn_sfco_rsa_public_key(mas_cid, key_us.n);
            require(srv.accept_original_client(mas_cid, app_id, "RT 1.13, software id " + std::to_string(app_id)),
                    "MAS accept");
            srv.on_frame(mas_cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
            const std::string sk = get_str(inbox[mas_cid].back().body, 0x1c, 17);
            inbox[mas_cid].clear();
            if (psid) {
                auto sig = original_request(0x4d, "sig", sk);
                put_i32(sig, 0x28, 32);
                std::copy(psid->begin(), psid->end(), sig.begin() + 0x2d);
                srv.on_frame(mas_cid, Frame{mid::DnasSignature, sig});
            }
            auto tl = original_request(0x2a + ticket.size(), "tl", sk);
            put_i32(tl, 0x26, static_cast<std::int32_t>(ticket.size()));
            std::copy(ticket.begin(), ticket.end(), tl.begin() + 0x2a);
            srv.on_frame(mas_cid, Frame{mid::sfco::TicketLogin, tl});
            require(get_i32(inbox[mas_cid].back().body, 0x15) == 0, "TicketLogin status 0");
            srv.on_disconnect(mas_cid);

            srv.on_connect(mls_cid, 0x0a010170u + mls_cid, ClientKind::Original);
            srv.set_conn_sfco_rsa_public_key(mls_cid, key_us.n);
            require(srv.accept_original_client(mls_cid, app_id, "RT 1.13, software id " + std::to_string(app_id), sk),
                    "MLS accept");
            inbox[mls_cid].clear();
            auto stats = original_request(msize::AccountUpdateStats, "st", sk);
            srv.on_frame(mls_cid, Frame{mid::AccountUpdateStats, stats});
            return sk;
        };

        auto make_custom_ticket = [&](std::string_view online_id, std::string_view sig_tag) {
            std::vector<std::uint8_t> sec0;
            auto be16 = [&](std::vector<std::uint8_t>& v, std::uint16_t x) {
                v.push_back(static_cast<std::uint8_t>((x >> 8) & 0xff));
                v.push_back(static_cast<std::uint8_t>(x & 0xff));
            };
            auto be32 = [&](std::vector<std::uint8_t>& v, std::uint32_t x) {
                v.push_back(static_cast<std::uint8_t>((x >> 24) & 0xff));
                v.push_back(static_cast<std::uint8_t>((x >> 16) & 0xff));
                v.push_back(static_cast<std::uint8_t>((x >> 8) & 0xff));
                v.push_back(static_cast<std::uint8_t>(x & 0xff));
            };
            be16(sec0, 4);
            be16(sec0, 32);
            const std::size_t s0 = sec0.size();
            sec0.resize(s0 + 32, 0);
            std::copy_n(online_id.data(), std::min<std::size_t>(31, online_id.size()), sec0.begin() + s0);

            std::vector<std::uint8_t> body;
            be16(body, 0x3000);
            be16(body, static_cast<std::uint16_t>(sec0.size()));
            body.insert(body.end(), sec0.begin(), sec0.end());
            be16(body, 0x3002);
            be16(body, 16);
            for (std::size_t i = 0; i < 16; ++i)
                body.push_back(i < sig_tag.size() ? static_cast<std::uint8_t>(sig_tag[i]) : 0x55u);

            std::vector<std::uint8_t> t;
            be32(t, 0x21010000u);
            be32(t, static_cast<std::uint32_t>(body.size()));
            t.insert(t.end(), body.begin(), body.end());
            return t;
        };

        // Case 1: PPSSPP via OpenPSID[6..15] signature (passive, zero CheatQuery frames!)
        std::array<std::uint8_t, 16> ppsspp_psid = {
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x93, 0xb0, 0xcc, 0x6e, 0xd1, 0x32, 0x27, 0x85, 0x0f, 0x9d};
        login_and_open_mls(301, 302, 21064, make_custom_ticket("Emu_PPSSPP", "SCERT"), ppsspp_psid);
        require(inbox[302].size() == 1 && inbox[302][0].type == mid::AccountUpdateStatsResponse &&
                    find_plat("Emu_PPSSPP") == "PPSSPP",
                "PPSSPP OpenPSID detected passively with zero CheatQuery probes");
        srv.on_disconnect(302);

        // Case 2: PSPC via TicketLogin 0x3002 cipher tag "PSPC" (passive, zero CheatQuery frames!)
        std::array<std::uint8_t, 16> pspc_psid{};
        pspc_psid.fill(0x42);
        login_and_open_mls(303, 304, 21064, make_custom_ticket("Emu_PSPC", "PSPC"), pspc_psid);
        require(inbox[304].size() == 1 && inbox[304][0].type == mid::AccountUpdateStatsResponse &&
                    find_plat("Emu_PSPC") == "PSPC",
                "PSPC 0x3002 ticket tag detected passively with zero CheatQuery probes");
        srv.on_disconnect(304);

        // Helper simulating client-side user RAM + D-cache / ScePspemu alias behavior over encrypted RtSession!
        auto simulate_hw_client = [&](std::uint32_t mas_cid, std::uint32_t mls_cid, std::string_view uname,
                                      std::uint8_t psid_seed, bool coherent_alias, bool stock_base, bool adr_string) {
            std::array<std::uint8_t, 16> hw_psid{};
            hw_psid.fill(psid_seed);
            login_and_open_mls(mas_cid, mls_cid, 21064, make_custom_ticket(uname, "SCERT"), hw_psid);

            // Verify AccountUpdateStats emitted the 3 read-only pre-check CheatQueries (0x50535030, 0x50535031, 0x50535033)
            // BEFORE AccountUpdateStatsResponse!
            require(inbox[mls_cid].size() == 4 &&
                        inbox[mls_cid][0].type == rt::CheatQuery &&
                        inbox[mls_cid][1].type == rt::CheatQuery &&
                        inbox[mls_cid][2].type == rt::CheatQuery &&
                        inbox[mls_cid][3].type == mid::AccountUpdateStatsResponse,
                    "MLS AccountUpdateStats emits 3 read-only CheatQuery pre-checks before response");

            // Also verify RtSession seals CheatQuery (0x9D) and accepts encrypted client 0x9D replies!
            RtSession probe_rt(9, 0x0a010199u);
            probe_rt.set_security(nullptr, true, [&] { return mls_rc; });
            probe_rt.set_sfco_keys(rt_pool);
            (void)probe_rt.feed(make_cert_hello(cert_us));
            (void)probe_rt.feed(encrypted_message(rtmsg::ClientCryptKeyPublic, {key_us.n.begin(), key_us.n.end()},
                                                  rtcrypto::kCtxRsa, mls_rc, &key_us.n));
            std::vector<std::uint8_t> c72(72, 0);
            put_i32(c72, 4, 21064);
            (void)probe_rt.feed(encrypted_message(rtmsg::ClientConnectTcp, c72, 3, mls_rc));
            (void)probe_rt.feed(encrypted_message(rtmsg::ClientConnectReadyTcp, {1, 0}, 3, mls_rc));

            auto make_cq_reply = [&](const Frame& q, const std::vector<std::uint8_t>& mem) {
                std::vector<std::uint8_t> rep(13 + mem.size(), 0);
                std::copy_n(q.body.begin(), 13, rep.begin());
                std::copy(mem.begin(), mem.end(), rep.begin() + 13);
                const auto out = probe_rt.feed(encrypted_message(rtmsg::ServerCheatQuery, rep, 3, mls_rc));
                require(!out.close && out.medius.size() == 1 && out.medius[0].type == rt::CheatQuery,
                        "RtSession decodes encrypted 0x9D ServerCheatQuery reply");
                return out.medius[0];
            };

            const Frame q_line = inbox[mls_cid][0];
            const Frame q_mod = inbox[mls_cid][1];
            const Frame q_base = inbox[mls_cid][2];
            inbox[mls_cid].clear();

            // Answer modinfo (0x50535031) & base (0x50535033):
            std::vector<std::uint8_t> mod_bytes(32, 0);
            if (stock_base) std::memcpy(mod_bytes.data() + 4, "SpyWars\0", 8);
            srv.on_frame(mls_cid, make_cq_reply(q_mod, mod_bytes));

            std::vector<std::uint8_t> base_bytes(128, 0);
            if (adr_string) std::memcpy(base_bytes.data() + 16, "stargate", 8);
            srv.on_frame(mls_cid, make_cq_reply(q_base, base_bytes));

            // Answer 0x08803F00 read (first 64B line dirty, second 64B line all-zero -> server must pick line 2 = 0x08803F60!):
            std::vector<std::uint8_t> line_bytes(192, 0);
            line_bytes[0] = 0xAA;  // non-zero byte in line 0 -> must NOT poke 0x08803F20!
            srv.on_frame(mls_cid, make_cq_reply(q_line, line_bytes));

            // Server must emit: Poke(0x08803F60, "PSP1"), Poke(0x48803F60, "VITA"), CheatQuery(0x08803F60),
            // Poke(0x08803F60, 0), Poke(0x48803F60, 0)!
            require(inbox[mls_cid].size() == 5 &&
                        inbox[mls_cid][0].type == rt::MemoryPoke &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][0].body, 0)) == 0x08803F60u &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][0].body, 8)) == 0x50535031u &&
                        inbox[mls_cid][1].type == rt::MemoryPoke &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][1].body, 0)) == 0x48803F60u &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][1].body, 8)) == 0x56495441u &&
                        inbox[mls_cid][2].type == rt::CheatQuery &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][2].body, 5)) == 0x08803F60u &&
                        inbox[mls_cid][3].type == rt::MemoryPoke &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][3].body, 0)) == 0x08803F60u &&
                        get_i32(inbox[mls_cid][3].body, 8) == 0 &&
                        inbox[mls_cid][4].type == rt::MemoryPoke &&
                        static_cast<std::uint32_t>(get_i32(inbox[mls_cid][4].body, 0)) == 0x48803F60u &&
                        get_i32(inbox[mls_cid][4].body, 8) == 0,
                    "D-cache vs ScePspemu probe selects confirmed zeroed cache line 0x08803F60 and restores 0 to both aliases");

            // Simulate Allegrex D-cache vs ScePspemu unified ARM host RAM!
            std::uint32_t cached_word = 0;
            std::uint32_t ram_word = 0;
            std::vector<std::uint8_t> read_word(4, 0);
            for (const Frame& step : inbox[mls_cid]) {
                // Verify every server MemoryPoke/CheatQuery seals cleanly on encrypted RtSession!
                require((probe_rt.seal(RtSession::from_server_frame(step))[0] & 0x80) != 0,
                        "RtSession encrypts server MemoryPoke/CheatQuery on MLS");
                if (step.type == rt::MemoryPoke) {
                    const auto addr = static_cast<std::uint32_t>(get_i32(step.body, 0));
                    const auto val = static_cast<std::uint32_t>(get_i32(step.body, 8));
                    if (coherent_alias) {
                        ram_word = cached_word = val;
                    } else if ((addr & 0x40000000u) != 0) {
                        ram_word = val;
                    } else {
                        cached_word = val;
                    }
                } else if (step.type == rt::CheatQuery) {
                    put_i32(read_word, 0, static_cast<std::int32_t>(cached_word));
                }
            }
            require(cached_word == 0 && ram_word == 0, "both cached and uncached words restored to 0");
            const Frame q_res = inbox[mls_cid][2];
            inbox[mls_cid].clear();
            srv.on_frame(mls_cid, make_cq_reply(q_res, read_word));
            const std::string detected = find_plat(uname);
            srv.on_disconnect(mls_cid);
            return detected;
        };

        require(simulate_hw_client(305, 306, "Real_PSP", 0x51, false, true, false) == "PSP (hardware)",
                "Physical PSP Allegrex write-back D-cache detected as PSP (hardware)");
        require(simulate_hw_client(307, 308, "Real_Vita_LA", 0x52, true, true, false) == "PS Vita (LiveArea)",
                "PS Vita LiveArea (ScePspemu alias + stock 0x08804000 SpyWars base) detected as PS Vita (LiveArea)");
        require(simulate_hw_client(309, 310, "Real_Vita_Adr", 0x53, true, false, true) == "PS Vita (Adrenaline)",
                "PS Vita Adrenaline (ScePspemu alias + shifted base / stargate) detected as PS Vita (Adrenaline)");
    }
    std::filesystem::remove(acct_file);
}

void test_logans_shadow_online() {
    using namespace sec_test;
    const auto key_sfls = rtcrypto::parse_rsa_key(kServerKeyText);
    const auto key_sfco = rtcrypto::parse_rsa_key(kClientKeyText);

    auto make_synth_der_cert = [](const rtcrypto::Block& n_le, std::string_view label) {
        std::vector<std::uint8_t> inner;
        inner.insert(inner.end(), label.begin(), label.end());
        inner.push_back(0x02);
        inner.push_back(0x41);
        inner.push_back(0x00);
        for (std::size_t i = 0; i < rtcrypto::kBlock; ++i) inner.push_back(n_le[rtcrypto::kBlock - 1 - i]);
        inner.insert(inner.end(), {0x02, 0x03, 0x00, 0x00, 0x11});
        while (inner.size() < 260) inner.push_back(0x05);
        std::vector<std::uint8_t> tbs = {0x30, 0x82, static_cast<std::uint8_t>(inner.size() >> 8),
                                         static_cast<std::uint8_t>(inner.size() & 0xff)};
        tbs.insert(tbs.end(), inner.begin(), inner.end());
        std::vector<std::uint8_t> outer = {0x30, 0x82, static_cast<std::uint8_t>(tbs.size() >> 8),
                                           static_cast<std::uint8_t>(tbs.size() & 0xff)};
        outer.insert(outer.end(), tbs.begin(), tbs.end());
        return outer;
    };
    const auto cert_sfls_us = make_synth_der_cert(key_sfls.n, "Logan Shadow SCEA PSP 21514");

    // 1. Verify read_sfco_elf_keys & parse_sfco_cert_key tag 21514 / 21513 and sfls_rt_* config keys parse cleanly.
    {
        std::vector<std::uint8_t> seg;
        seg.insert(seg.end(), 16, 0);
        seg.insert(seg.end(), cert_sfls_us.begin(), cert_sfls_us.end());
        seg.insert(seg.end(), 32, 0);
        seg.insert(seg.end(), key_sfls.n.begin(), key_sfls.n.end());
        seg.insert(seg.end(), key_sfls.d.begin(), key_sfls.d.end());

        std::vector<std::uint8_t> elf(0x80 + seg.size(), 0);
        elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F'; elf[4] = 1; elf[5] = 1;
        put_i32(elf, 0x1c, 0x34);
        elf[0x2a] = 0x20;
        elf[0x2c] = 1;
        put_i32(elf, 0x34 + 0, 1);
        put_i32(elf, 0x34 + 4, 0x80);
        put_i32(elf, 0x34 + 16, static_cast<std::int32_t>(seg.size()));
        put_i32(elf, 0x34 + 20, static_cast<std::int32_t>(seg.size()));
        std::copy(seg.begin(), seg.end(), elf.begin() + 0x80);

        const auto loaded = rtcrypto::read_sfco_elf_keys(elf);
        require(loaded.size() == 1 && loaded[0].app_id == 21514 && loaded[0].key.n == key_sfls.n,
                "read_sfco_elf_keys tags Logan's Shadow US retail AppID 21514");

        std::string hex_cert;
        for (std::uint8_t v : make_synth_der_cert(key_sfls.n, "Logan Shadow SCEA PSP 21513")) {
            char b[3];
            std::snprintf(b, sizeof b, "%02x", v);
            hex_cert += b;
        }
        const auto parsed_qa = rtcrypto::parse_sfco_cert_key(
            "n=0x" + rtcrypto::to_hex_be(key_sfls.n) + "\nd=0x" + rtcrypto::to_hex_be(key_sfls.d) +
            "\ncert=0x" + hex_cert + "\n");
        require(parsed_qa.app_id == 21513, "parse_sfco_cert_key auto-tags Logan's Shadow QA AppID 21513");
    }

    const auto missions_base = std::filesystem::temp_directory_path() / "omega_sfls_cloud_test.bin";
    std::filesystem::remove(missions_base);
    std::filesystem::remove(std::filesystem::path(missions_base.string() + ".files"));

    ServerConfig cfg;
    const auto extra = parse_server_config("sfco_port=10071\nsfls_rt_elf=LS_PVP.PRX\nsfls_rt_key=sfls.key\n", cfg);
    require(cfg.sfco_port == 10071 && extra.at("sfls_rt_elf") == "LS_PVP.PRX" && extra.at("sfls_rt_key") == "sfls.key",
            "parse_server_config accepts sfls_rt_elf and sfls_rt_key");
    cfg.public_ip = "10.1.1.146";
    cfg.original_port = 10075;
    cfg.sfco_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.sfco_https_port = 10072;
    cfg.sfco_dme_port = 10074;

    AccountStore store;
    std::uint64_t now = 1700000100;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    OmegaServer srv(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv.sfco_missions().set_file(missions_base);

    const auto* sfls_mod = srv.find_game_module("sfls");
    require(sfls_mod && sfls_mod->name == "Syphon Filter: Logan's Shadow" && sfls_mod->platform_family == "PSP" &&
                sfls_mod->status == "online" && sfls_mod->separate_users &&
                games::is_sfls(21514) && games::is_sfls(21513) &&
                games::is_psp_syphon(21514) && games::is_psp_syphon(21064),
            "sfls module registered with AppIDs 21514 & 21513");

    std::vector<std::shared_ptr<const rtcrypto::RsaKey>> shared_pool = {
        std::make_shared<rtcrypto::RsaKey>(key_sfco),
        std::make_shared<rtcrypto::RsaKey>(key_sfls),
    };
    auto make_cert_hello = [](std::span<const std::uint8_t> der) {
        ExtWriter w;
        w.u16(1).u16(113).u16(3).u16(0x600).u16(0x400).u16(1).u16(static_cast<std::uint16_t>(der.size()));
        for (std::uint8_t b : der) w.u8(b);
        w.u32(0);
        return rt_message(0x24, w.bytes());
    };
    auto wrap_med = [](std::uint16_t med_type, const std::vector<std::uint8_t>& body) {
        std::vector<std::uint8_t> app;
        if (med_type >= mid::kClass4ExtBase) {
            app.push_back(4);
            app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4ExtBase));
        } else if (med_type >= mid::kClass4Base) {
            app.push_back(4);
            app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4Base));
        } else {
            app.push_back(1);
            app.push_back(static_cast<std::uint8_t>(med_type));
        }
        app.insert(app.end(), body.begin(), body.end());
        return app;
    };

    // 2. Unencrypted MUIS & MAS (21514) -> AccountRegistration (1:0x09) + AccountLogin (1:0x07).
    {
        RtSession muis_rt(1, 0x0a010170u);
        muis_rt.set_sfco_keys(shared_pool);
        auto mh = muis_rt.feed(make_cert_hello(cert_sfls_us));
        require(!mh.close && muis_rt.active_rsa_key() && muis_rt.active_rsa_key()->n == key_sfls.n,
                "Shared sfco_port selects SFLS 21514 key from ClientHello cert while SFCO key is also loaded");
        std::vector<std::uint8_t> c72(72, 0);
        put_i32(c72, 0, 1);
        put_i32(c72, 4, 21514);
        auto mc = muis_rt.feed(rt_message(0x00, c72));
        require(!mc.close && mc.connected && mc.app_id == 21514 && !muis_rt.secure(),
                "SFLS unencrypted MUIS connect accepted");
        srv.on_connect(301, 0x0a010170u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(301, muis_rt.active_rsa_key()->n);
        require(srv.accept_original_client(301, 21514, muis_rt.client_info()), "SFLS MUIS client routed");
        require(!muis_rt.feed(rt_message(0x21, std::array<std::uint8_t, 2>{0, 0})).close, "SFLS MUIS ready");
        auto u_req = original_request(0x24, "lsuni", "");
        put_i32(u_req, 0x18, 0x37c);
        srv.on_frame(301, muis_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::Universe, u_req))).medius.at(0));
        require(inbox[301].size() == 2 && inbox[301][0].type == mid::sfco::UniversePage &&
                    get_str(inbox[301][0].body, 0x16, 64) == "http://10.1.1.146:10070/SFLS_SVML/" &&
                    inbox[301][1].type == mid::sfco::UniverseResponse &&
                    get_i32(inbox[301][1].body, 0x121) == 10071,
                "SFLS UniversePage + UniverseResponse advertise /SFLS_SVML/ and sfco_port 10071");
        srv.on_disconnect(301);
    }

    RtSession mas_rt(2, 0x0a010170u);
    mas_rt.set_sfco_keys(shared_pool);
    require(!mas_rt.feed(make_cert_hello(cert_sfls_us)).close, "SFLS MAS ClientHello");
    std::vector<std::uint8_t> mas_c72(72, 0);
    put_i32(mas_c72, 0, 1);
    put_i32(mas_c72, 4, 21514);
    auto mas_c = mas_rt.feed(rt_message(0x00, mas_c72));
    require(!mas_c.close && mas_c.connected, "SFLS MAS connect");
    srv.on_connect(302, 0x0a010170u, ClientKind::Original);
    srv.set_conn_sfco_rsa_public_key(302, mas_rt.active_rsa_key()->n);
    require(srv.accept_original_client(302, 21514, mas_rt.client_info()), "SFLS MAS accepted");
    require(!mas_rt.feed(rt_message(0x21, std::array<std::uint8_t, 2>{0, 0})).close, "SFLS MAS ready");

    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::SessionBegin, original_request(0x28, "lssb", "")))).medius.at(0));
    const std::string sfls_skey = get_str(inbox[302].back().body, 0x1c, 17);
    inbox[302].clear();

    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::Localization, original_request(0x38, "lsloc", sfls_skey)))).medius.at(0));
    require(get_i32(inbox[302].back().body, 0x18) == 0, "SFLS Localization accepted");
    auto psid_msg = original_request(0x4d, "lspsid", sfls_skey);
    put_i32(psid_msg, 0x28, 32);
    psid_msg[0x2d] = 0x77;
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::DnasSignature, psid_msg))).medius.at(0));
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::GetPolicy, request::policy(sfls_skey, false)))).medius.at(0));
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::GetPolicy, request::policy(sfls_skey, true)))).medius.at(0));
    inbox[302].clear();

    auto fake_tlog = original_request(0x2e, "tlog", sfls_skey);
    put_i32(fake_tlog, 0x26, 4);
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::TicketLogin, fake_tlog))).medius.at(0));
    require(get_i32(inbox[302].back().body, 0x15) == status::RequestDenied, "TicketLogin rejected on sfls");
    inbox[302].clear();

    auto reg_req = request::registration(sfls_skey, "GabeLogan", "shadow-pw-1");
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountRegistration, reg_req))).medius.at(0));
    require(inbox[302].back().type == mid::AccountRegistrationResponse &&
                inbox[302].back().body.size() == 0x20 &&
                get_i32(inbox[302].back().body, 0x18) == 0,
            "SFLS AccountRegistration (1:0x09 -> 1:0x0A) creates account");
    const auto gabe_id = static_cast<std::uint32_t>(get_i32(inbox[302].back().body, 0x1c));
    require(store.find(gabe_id) && store.find(gabe_id)->game_id == "sfls", "Registered account scoped to sfls");
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountRegistration, reg_req))).medius.at(0));
    require(get_i32(inbox[302].back().body, 0x18) == status::AccountAlreadyExists,
            "Duplicate SFLS AccountRegistration returns -999");

    auto login_req = request::login(sfls_skey, "GabeLogan", "shadow-pw-1");
    srv.on_frame(302, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountLogin, login_req))).medius.at(0));
    const auto& lr = inbox[302].back().body;
    rtcrypto::Block login_mod{};
    std::copy_n(lr.begin() + 0x60, 64, login_mod.begin());
    require(inbox[302].back().type == mid::AccountLoginResponse && lr.size() == 0xc4 &&
                get_i32(lr, 0x18) == 0 && static_cast<std::uint32_t>(get_i32(lr, 0x1c)) == gabe_id &&
                get_str(lr, 0x30, 16) == "10.1.1.146" && get_i32(lr, 0x40) == 10071 &&
                login_mod == key_sfls.n && get_str(lr, 0xa0, 17) == sfls_skey,
            "SFLS AccountLoginResponse advertises sfco_port 10071 and embeds 21514 64-byte RSA public key at +0x60");
    srv.on_disconnect(302);

    // 3. SVO start page + loginEncryptedURI over SSLv2/SSL 3.0 + cross-game SFCO isolation.
    {
        std::uint32_t sfco_acct_id = 0;
        require(store.create("CombatOnly", "sfco-pw-1", now, &sfco_acct_id) == CreateResult::Created, "create sfco user");
        store.set_game_id("CombatOnly", "sfco");

        SfcoSvoServer svo("10.1.1.146", 0x7f000001u, 10070, 10072, rtcrypto::SfcoCertKey{key_sfls, cert_sfls_us, 21514});
        svo.attach(&srv);

        SfcoHttpRequest get_start{"GET", "/SPYWARSGPS_SVML/", "", "", {}, "loganshadow.psp.online.scea.com"};
        const auto start_rep = svo.handle_request(get_start, 0x0a010170u, false);
        const std::string start_xml(start_rep.body.begin(), start_rep.body.end());
        const auto raw_start_http = start_rep.serialize();
        const std::string raw_start_str(raw_start_http.begin(), raw_start_http.end());
        require(raw_start_str.rfind("HTTP/1.1 200 OK\r\n", 0) == 0 &&
                    raw_start_str.find("Cache-Control: no-cache\r\n") != std::string::npos &&
                    start_xml.find("<BROWSER_INIT name=\"init\"/>") != std::string::npos &&
                    start_xml.find("<LOBBY_PLUGIN name=\"notify\" type=\"NOTIFY\" message=\"SVO_STATE\" disconnect_fatal=\"true\"/>") !=
                        std::string::npos &&
                    start_xml.find("https://loganshadow.psp.online.scea.com:10072/SFLS_SVML/login") !=
                        std::string::npos &&
                    start_xml.find("TicketLoginURI") != std::string::npos &&
                    start_xml.find("loginEncryptedURI") != std::string::npos &&
                    start_xml.find("finishGameURI") != std::string::npos &&
                    start_xml.find("CellGetStatsURI") != std::string::npos,
                "SVML start page honors Host header and serves both SFCO TicketLoginURI and SFLS loginEncryptedURI");

        auto post_login_form = [&](std::string_view body_str) {
            SfcoHttpRequest r;
            r.method = "POST";
            r.path = "/SPYWARSGPS_SVML/login";
            r.body.assign(body_str.begin(), body_str.end());
            return svo.handle_request(r, 0x0a010170u, true);
        };

        const auto ok_rep = post_login_form("userName=GabeLogan&passWord=shadow-pw-1&userContext=9");
        const std::string ok_xml(ok_rep.body.begin(), ok_rep.body.end());
        require(ok_rep.status == 200 && !ok_rep.set_cookie.empty() &&
                    ok_xml == "<XML><SP_Login><status><id>20600</id></status><accountID>" + std::to_string(gabe_id) +
                                  "</accountID><userContext>9</userContext></SP_Login></XML>",
                "SVO loginEncryptedURI authenticates SFLS user and returns 20600 + accountID + cookie");

        const auto bad_pw = post_login_form("userName=GabeLogan&passWord=wrong&userContext=9");
        require(std::string(bad_pw.body.begin(), bad_pw.body.end()).find("<id>-20147</id>") != std::string::npos,
                "SVO loginEncryptedURI returns -20147 on wrong password");

        const auto wrong_game = post_login_form("userName=CombatOnly&passWord=sfco-pw-1&userContext=9");
        require(std::string(wrong_game.body.begin(), wrong_game.body.end()).find("<id>-20145</id>") != std::string::npos,
                "SVO loginEncryptedURI isolates sfco accounts from sfls");
    }

    // 4. RSA+RC encrypted MLS reconnect on sfco_port, PlayerInfo before JoinChannel, 3.02 wide file ops, and SFCO/SFLS isolation.
    rtcrypto::Block mls_rc{};
    mls_rc.fill(0x6a);
    RtSession mls_rt(3, 0x0a010170u);
    mls_rt.set_security(nullptr, true, [&] { return mls_rc; });
    mls_rt.set_sfco_keys(shared_pool);
    require(!mls_rt.feed(make_cert_hello(cert_sfls_us)).close, "SFLS MLS ClientHello");
    require(!mls_rt.feed(encrypted_message(0x12, {key_sfco.n.begin(), key_sfco.n.end()}, 7, mls_rc, &login_mod)).close &&
                mls_rt.secure(),
            "SFLS MLS RSA+RC key exchange succeeds");
    std::vector<std::uint8_t> mls_c106(106, 0);
    put_i32(mls_c106, 0, 1);
    put_i32(mls_c106, 4, 21514);
    std::copy(key_sfco.n.begin(), key_sfco.n.end(), mls_c106.begin() + 8);
    put_str(mls_c106, 72, 17, sfls_skey);
    auto mls_conn_out = mls_rt.feed(encrypted_message(0x00, mls_c106, 3, mls_rc));
    require(!mls_conn_out.close && mls_conn_out.connected, "SFLS MLS encrypted connect");
    srv.on_connect(303, 0x0a010170u, ClientKind::Original);
    srv.set_conn_sfco_rsa_public_key(303, mls_rt.active_rsa_key()->n);
    require(srv.accept_original_client(303, 21514, mls_rt.client_info(), mls_conn_out.connect_session_key),
            "SFLS MLS session resumed");
    require(!mls_rt.feed(encrypted_message(0x21, {0, 0}, 3, mls_rc)).close, "SFLS MLS ready");

    auto send_mls = [&](std::uint16_t type, const std::vector<std::uint8_t>& body) {
        auto out = mls_rt.feed(encrypted_message(0x0b, wrap_med(type, body), 3, mls_rc));
        require(!out.close && out.medius.size() == 1, "SFLS MLS frame decoded");
        srv.on_frame(303, out.medius[0]);
    };

    auto pre_prof = original_request(msize::AccountUpdateStats, "lsprof", sfls_skey);
    pre_prof[0x26] = 0x51;
    pre_prof.back() = 0x88;
    send_mls(mid::AccountUpdateStats, pre_prof);
    require(inbox[303].back().type == mid::AccountUpdateStatsResponse &&
                get_i32(inbox[303].back().body, 0x18) == 0,
            "SFLS pre-JoinChannel AccountUpdateStats accepted");

    send_mls(mid::sfco::QueryA, original_request(0x2c, "qa0", sfls_skey));
    require(inbox[303].back().type == mid::sfco::QueryAResponse &&
                get_i32(inbox[303].back().body, 0x18) == 0 &&
                get_i32(inbox[303].back().body, 0x1c) == 0,
            "SFLS QueryA (1:0x9B -> 1:0x9C) returns 0 active games and StatusCode 0 at +0x1C");

    send_mls(mid::sfco::QueryB, original_request(0x2c, "qb", sfls_skey));
    require(inbox[303].back().type == mid::sfco::QueryBResponse &&
                get_i32(inbox[303].back().body, 0x18) == 1 &&
                get_i32(inbox[303].back().body, 0x1c) == 0 &&
                get_i32(inbox[303].back().body, 0x20) == 0,
            "SFLS QueryB (1:0xA1 -> 1:0xA2) returns TotalOnline=1, TotalInGame=0, StatusCode=0 at +0x20");

    auto self_pi = original_request(0x2c, "pi0", sfls_skey);
    put_i32(self_pi, 0x28, static_cast<std::int32_t>(gabe_id));
    send_mls(mid::PlayerInfo, self_pi);
    require(inbox[303].back().type == mid::PlayerInfoResponse &&
                get_i32(inbox[303].back().body, 0x18) == 0 &&
                get_str(inbox[303].back().body, 0x1c, 32) == "GabeLogan" &&
                get_i32(inbox[303].back().body, 0x40) == 1,
            "SFLS PlayerInfo succeeds with state 1 before JoinChannel");

    // Medius 3.02 wide file ops: missing LobbySettings.ini -> XferError=0 & -963, then multi-chunk 700B upload & download!
    {
        std::vector<std::uint8_t> dl_req(0xc1, 0);
        put_str(dl_req, 0x00, 128, "LobbySettings.ini");
        put_str(dl_req, 0xac, 21, "dl_missing");
        inbox[303].clear();
        send_mls(mid::FileDownload, dl_req);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileDownloadResponse &&
                    inbox[303][0].body.size() == 0x1fc &&
                    get_i32(inbox[303][0].body, 0x1dc) == 0 &&
                    get_i32(inbox[303][0].body, 0x1e0) == status::FileDoesNotExist &&
                    get_str(inbox[303][0].body, 0x1e4, 21) == "dl_missing",
                "Missing LobbySettings.ini returns 0x1FC FileDownloadResponse with XferError=0 and -963 MediusFileDoesNotExist");

        std::vector<std::uint8_t> file_bytes(700);
        for (std::size_t i = 0; i < file_bytes.size(); ++i) file_bytes[i] = static_cast<std::uint8_t>((i * 7 + 3) & 0xff);

        std::vector<std::uint8_t> fc_req(0x1d5, 0);
        put_str(fc_req, 0x00, 128, "LobbySettings.ini");
        put_i32(fc_req, 0x94, static_cast<std::int32_t>(file_bytes.size()));
        put_str(fc_req, 0xac, 256, "SFLS settings");
        put_str(fc_req, 0x1c0, 21, "fc1");
        inbox[303].clear();
        send_mls(mid::FileCreate, fc_req);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileCreateResponse &&
                    inbox[303][0].body.size() == 0xc8 && get_i32(inbox[303][0].body, 0xac) == 0 &&
                    get_str(inbox[303][0].body, 0xb0, 21) == "fc1",
                "Medius 3.02 FileCreate (0x1D5 -> 0xC8) succeeds");

        std::vector<std::uint8_t> fu_req(0xc9, 0);
        put_str(fu_req, 0x00, 128, "LobbySettings.ini");
        put_i32(fu_req, 0x94, static_cast<std::int32_t>(file_bytes.size()));
        put_i32(fu_req, 0xb0, 0);
        put_str(fu_req, 0xb4, 21, "fu1");
        inbox[303].clear();
        send_mls(mid::FileUpload, fu_req);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileUploadServerReq &&
                    inbox[303][0].body.size() == 0x28 && get_i32(inbox[303][0].body, 0x00) == 0 &&
                    get_i32(inbox[303][0].body, 0x08) == 1 && get_i32(inbox[303][0].body, 0x0c) == 0 &&
                    get_str(inbox[303][0].body, 0x10, 21) == "fu1",
                "FileUpload (0xC9 -> 0xA9 0x28B) requests chunk 0 with XferStatus=1");

        std::vector<std::uint8_t> c1(0x1fc, 0);
        std::copy_n(file_bytes.begin(), 464, c1.begin());
        put_i32(c1, 0x1d0, 0);
        put_i32(c1, 0x1d4, 464);
        put_i32(c1, 0x1dc, 1);
        put_str(c1, 0x1e4, 21, "fu1");
        inbox[303].clear();
        send_mls(mid::FileUploadResponse, c1);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileUploadServerReq &&
                    get_i32(inbox[303][0].body, 0x00) == 464 && get_i32(inbox[303][0].body, 0x08) == 2,
                "Server requests second upload chunk at byte 464 with XferStatus=2");

        std::vector<std::uint8_t> c2(0x1fc, 0);
        std::copy_n(file_bytes.begin() + 464, 236, c2.begin());
        put_i32(c2, 0x1d0, 464);
        put_i32(c2, 0x1d4, 236);
        put_i32(c2, 0x1d8, 1);
        put_i32(c2, 0x1dc, 3);
        put_str(c2, 0x1e4, 21, "fu1");
        inbox[303].clear();
        send_mls(mid::FileUploadResponse, c2);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileUploadServerReq &&
                    get_i32(inbox[303][0].body, 0x00) == 700 && get_i32(inbox[303][0].body, 0x08) == 3 &&
                    get_i32(inbox[303][0].body, 0x0c) == 0,
                "Final upload chunk completes with XferStatus=3");

        std::vector<std::uint8_t> fcl_req(0xc1, 0);
        put_str(fcl_req, 0x00, 128, "LobbySettings.ini");
        put_str(fcl_req, 0xac, 21, "fcl1");
        inbox[303].clear();
        send_mls(mid::FileClose, fcl_req);
        require(inbox[303].size() == 1 && inbox[303][0].type == mid::FileCloseResponse &&
                    inbox[303][0].body.size() == 0xc8 && get_i32(inbox[303][0].body, 0x94) == 700 &&
                    get_i32(inbox[303][0].body, 0xac) == 0 && get_str(inbox[303][0].body, 0xb0, 21) == "fcl1",
                "FileClose (0xC1 -> 0xC8) echoes stored file size 700");

        put_str(dl_req, 0xac, 21, "dl_ok");
        inbox[303].clear();
        send_mls(mid::FileDownload, dl_req);
        require(inbox[303].size() == 2 &&
                    get_i32(inbox[303][0].body, 0x1d0) == 0 && get_i32(inbox[303][0].body, 0x1d4) == 464 &&
                    get_i32(inbox[303][0].body, 0x1dc) == 1 && get_i32(inbox[303][0].body, 0x1e0) == 0 &&
                    get_i32(inbox[303][1].body, 0x1d0) == 464 && get_i32(inbox[303][1].body, 0x1d4) == 236 &&
                    get_i32(inbox[303][1].body, 0x1dc) == 3 && get_i32(inbox[303][1].body, 0x1e0) == 0 &&
                    get_str(inbox[303][1].body, 0x1e4, 21) == "dl_ok",
                "FileDownload streams back 2 chunks (464 + 236 = 700 bytes)");
        std::vector<std::uint8_t> reassembled(inbox[303][0].body.begin(), inbox[303][0].body.begin() + 464);
        reassembled.insert(reassembled.end(), inbox[303][1].body.begin(), inbox[303][1].body.begin() + 236);
        require(reassembled == file_bytes, "Downloaded LobbySettings.ini matches uploaded bytes verbatim");
    }

    // Channel discovery, JoinChannel, SFCO isolation, 8-player room creation, and 2-player SFLS DME relay!
    {
        srv.on_connect(304, 0x0a010171u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(304, key_sfco.n);
        require(srv.accept_original_client(304, 21064, "RT 1.13, software id 21064"), "SFCO peer accepted");
        srv.on_frame(304, Frame{mid::sfco::SessionBegin, original_request(0x28, "cosb", "")});
        const std::string sfco_skey = get_str(inbox[304].back().body, 0x1c, 17);
        srv.on_frame(304, Frame{mid::GetPolicy, request::policy(sfco_skey, false)});
        srv.on_frame(304, Frame{mid::AccountLogin, request::login(sfco_skey, "CombatOnly", "sfco-pw-1")});
        require(get_i32(inbox[304].back().body, 0x18) == 0, "SFCO peer logged in");

        auto ch_page = original_request(0x1a, "chp", "");
        put_i32(ch_page, 0x16, 0x000a0001);
        srv.on_frame(304, Frame{mid::ChannelListExtraInfo, ch_page});
        const std::int32_t sfco_ch = get_i32(inbox[304].back().body, 0x1c);
        require(get_str(inbox[304].back().body, 0x40, 64) == "Combat Ops", "SFCO sees Combat Ops channel");
        auto sfco_jch = original_request(0x4c, "coj", sfco_skey);
        put_i32(sfco_jch, 0x28, sfco_ch);
        srv.on_frame(304, Frame{mid::JoinChannel, sfco_jch});
        require(get_i32(inbox[304].back().body, 0x18) == 0, "SFCO joined Combat Ops channel");

        inbox[303].clear();
        auto plain_ch_out = mls_rt.feed(rt_message(0x0b, wrap_med(mid::ChannelListExtraInfo, ch_page)));
        require(!plain_ch_out.close && plain_ch_out.medius.size() == 1,
                "SFLS MLS accepts plain 0x0B ChannelList_ExtraInfo when secure_ && sfco_ready_");
        srv.on_frame(303, plain_ch_out.medius[0]);
        const std::int32_t sfls_ch = get_i32(inbox[303].back().body, 0x1c);
        require(sfls_ch != sfco_ch && get_str(inbox[303].back().body, 0x40, 64) == "Logan's Shadow",
                "SFLS discovers isolated Logan's Shadow channel");

        inbox[303].clear();
        auto cross_jch = original_request(0x4c, "xjch", sfls_skey);
        put_i32(cross_jch, 0x28, sfco_ch);
        send_mls(mid::JoinChannel, cross_jch);
        require(inbox[303].size() == 1 &&
                    get_i32(inbox[303].back().body, 0x18) == status::GameNotFound,
                "SFLS client cannot join SFCO channel");

        put_i32(cross_jch, 0x28, sfls_ch);
        send_mls(mid::JoinChannel, cross_jch);
        rtcrypto::Block jch_mod{};
        std::copy_n(inbox[303].back().body.begin() + 0x54, 64, jch_mod.begin());
        require(get_i32(inbox[303].back().body, 0x18) == 0 &&
                    get_i32(inbox[303].back().body, 0x34) == 10071 && jch_mod == key_sfls.n,
                "SFLS JoinChannelResponse carries sfco_port 10071 and 21514 RSA modulus at +0x54");

        // Simulate JoinChannel reconnect via resumable_ (without calling set_conn_sfco_rsa_public_key) to prove
        // account_sfco_profile_ and account_sfco_rsa_public_key_ survive SFLS channel MLS reconnect!
        srv.on_disconnect(303);
        srv.on_connect(303, 0x0a010170u, ClientKind::Original);
        require(srv.accept_original_client(303, 21514, mls_rt.client_info(), sfls_skey),
                "SFLS channel MLS reconnect via resumable_ succeeds");
        inbox[303].clear();
        send_mls(mid::PlayerInfo, self_pi);
        require(inbox[303].back().type == mid::PlayerInfoResponse &&
                    inbox[303].back().body[0x48] == 0x51 && inbox[303].back().body.back() == 0x88,
                "SFLS profile preserved across JoinChannel resumable_ reconnect");

        auto plist_req = original_request(0x2c, "pl", sfls_skey);
        put_i32(plist_req, 0x28, sfls_ch);
        inbox[303].clear();
        send_mls(mid::LobbyWorldPlayerList, plist_req);
        require(inbox[303].size() == 1 && get_str(inbox[303][0].body, 0x24, 32) == "GabeLogan" &&
                    inbox[303][0].body[0x148] == 1,
                "SFLS roster excludes SFCO players");

        // Second SFLS peer in sfls_ch to verify dual-offset Chat & BinaryMessage delivery and SFCO isolation:
        std::uint32_t teresa_id = 0;
        require(store.create("TeresaLipan", "shadow-pw-t", now, &teresa_id) == CreateResult::Created, "create Teresa");
        store.set_game_id("TeresaLipan", "sfls");
        srv.on_connect(305, 0x0a010172u, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(305, key_sfls.n);
        require(srv.accept_original_client(305, 21514, "RT 1.13, software id 21514"), "SFLS peer 2 accepted");
        srv.on_frame(305, Frame{mid::sfco::SessionBegin, original_request(0x28, "tsb", "")});
        const std::string teresa_skey = get_str(inbox[305].back().body, 0x1c, 17);
        srv.on_frame(305, Frame{mid::GetPolicy, request::policy(teresa_skey, false)});
        srv.on_frame(305, Frame{mid::AccountLogin, request::login(teresa_skey, "TeresaLipan", "shadow-pw-t")});
        auto t_jch = original_request(0x4c, "tjch", teresa_skey);
        put_i32(t_jch, 0x28, sfls_ch);
        srv.on_frame(305, Frame{mid::JoinChannel, t_jch});
        inbox[304].clear();
        inbox[305].clear();

        auto tf_req = original_request(0x30 + 3, "lstf", sfls_skey);
        put_i32(tf_req, 0x2c, 3);
        tf_req[0x30] = 'g';
        tf_req[0x31] = 'g';
        send_mls(mid::sfco::TextFilter, tf_req);
        require(inbox[303].back().type == mid::sfco::TextFilterResponse &&
                    get_i32(inbox[303].back().body, 0x15) == 0 &&
                    get_i32(inbox[303].back().body, 0x19) == 3 &&
                    get_str(inbox[303].back().body, 0x1d, 3) == "gg",
                "SFLS TextFilter (4:0x75 -> 4:0x76) accepts +0x30 layout");

        auto chat_req = original_request(0x34 + 3, "lschat", sfls_skey);
        put_i32(chat_req, 0x28, 0);
        put_i32(chat_req, 0x2c, sfls_ch);
        put_i32(chat_req, 0x30, 3);
        chat_req[0x34] = 'g';
        chat_req[0x35] = 'g';
        send_mls(mid::sfco::Chat, chat_req);
        require(inbox[305].size() == 1 && inbox[305][0].type == mid::sfco::ChatReceived &&
                    get_i32(inbox[305][0].body, 0x00) == static_cast<std::int32_t>(now) &&
                    static_cast<std::uint32_t>(get_i32(inbox[305][0].body, 0x04)) == gabe_id &&
                    get_i32(inbox[305][0].body, 0x08) == 0 &&
                    get_str(inbox[305][0].body, 0x0c, 32) == "GabeLogan" &&
                    get_str(inbox[305][0].body, 0x30, 3) == "gg" &&
                    inbox[304].empty(),
                "SFLS broadcast Chat delivers to SFLS peers and isolates from SFCO");

        auto bin_req = original_request(0x34 + 2, "lsbin", sfls_skey);
        put_i32(bin_req, 0x28, 1);
        put_i32(bin_req, 0x2c, static_cast<std::int32_t>(teresa_id));
        put_i32(bin_req, 0x30, 2);
        bin_req[0x34] = 0xCA;
        bin_req[0x35] = 0xFE;
        inbox[305].clear();
        send_mls(mid::sfco::BinaryMessage, bin_req);
        require(inbox[305].size() == 1 && inbox[305][0].type == mid::sfco::BinaryMessageReceived &&
                    inbox[305][0].body[0x21] == 0xCA && inbox[305][0].body[0x22] == 0xFE &&
                    inbox[304].empty(),
                "SFLS BinaryMessage delivers to SFLS target and isolates from SFCO");
        srv.on_disconnect(305);

        auto cg = original_request(0xe8, "lscg", sfls_skey);
        put_i32(cg, 0x28, 21514);
        put_i32(cg, 0x2c, 1);
        put_i32(cg, 0x30, 8);
        put_str(cg, 0x38, 64, "GabeLogan_US_LongGameName_1234567890_PvP8");
        put_i32(cg, 0xb8, -1);
        put_i32(cg, 0xbc, 3);
        put_i32(cg, 0xe0, 4);
        inbox[303].clear();
        send_mls(mid::sfco::CreateGame, cg);
        const std::int32_t sfls_world = get_i32(inbox[303].back().body, 0x1c);
        require(inbox[303].back().type == mid::sfco::CreateGameResponse &&
                    get_i32(inbox[303].back().body, 0x18) == 0 && sfls_world > 0,
                "8-player SFLS PvP CreateGame replies via 1:0x1E and allows >31 char GameName");
        send_mls(mid::sfco::CreateGame, cg);
        require(inbox[303].back().type == mid::sfco::CreateGameResponse &&
                    get_i32(inbox[303].back().body, 0x18) == 0 &&
                    get_i32(inbox[303].back().body, 0x1c) == sfls_world,
                "Idempotent SFLS CreateGame retry returns existing world");

        // Verify game-scoped QueryA & QueryB isolate SFLS (1 game, 1 online, 1 in-game) from SFCO (0 games, 1 online, 0 in-game):
        send_mls(mid::sfco::QueryA, original_request(0x2c, "qa1", sfls_skey));
        require(get_i32(inbox[303].back().body, 0x18) == 1 && get_i32(inbox[303].back().body, 0x1c) == 0,
                "SFLS QueryA reports 1 active SFLS game");
        send_mls(mid::sfco::QueryB, original_request(0x2c, "qb1", sfls_skey));
        require(get_i32(inbox[303].back().body, 0x18) == 1 &&
                    get_i32(inbox[303].back().body, 0x1c) == 1 &&
                    get_i32(inbox[303].back().body, 0x20) == 0,
                "SFLS QueryB reports 1 online / 1 in-game SFLS player");
        srv.on_frame(304, Frame{mid::sfco::QueryA, original_request(0x2c, "coqa", sfco_skey)});
        require(get_i32(inbox[304].back().body, 0x18) == 0 && get_i32(inbox[304].back().body, 0x1c) == 0,
                "SFCO QueryA excludes SFLS active games");
        srv.on_frame(304, Frame{mid::sfco::QueryB, original_request(0x2c, "coqb", sfco_skey)});
        require(get_i32(inbox[304].back().body, 0x18) == 1 &&
                    get_i32(inbox[304].back().body, 0x1c) == 0 &&
                    get_i32(inbox[304].back().body, 0x20) == 0,
                "SFCO QueryB excludes SFLS online/in-game players");

        inbox[304].clear();
        srv.on_frame(304, Frame{mid::sfco::Games, ch_page});
        require(get_i32(inbox[304].back().body, 0x18) == 1, "SFCO GetGames_ExtraInfo does not list SFLS games");
        auto sfco_jg = request::join_game(sfco_skey, static_cast<std::uint32_t>(sfls_world), "");
        put_i32(sfco_jg, 0x50, 4);
        srv.on_frame(304, Frame{mid::JoinGameRequest, sfco_jg});
        require(get_i32(inbox[304].back().body, 0x18) == status::GameNotFound, "SFCO cannot join SFLS room");

        std::vector<std::uint8_t> wrep(0x180, 0);
        put_i32(wrep, 0, sfls_world);
        wrep[0x48] = 0x5A;
        send_mls(mid::sfco::WorldReport, wrep);

        inbox[303].clear();
        auto plain_gl_out = mls_rt.feed(rt_message(0x0b, wrap_med(mid::sfco::Games, ch_page)));
        require(!plain_gl_out.close && plain_gl_out.medius.size() == 1,
                "SFLS MLS accepts plain 0x0B GetGames_ExtraInfo when secure_ && sfco_ready_");
        srv.on_frame(303, plain_gl_out.medius[0]);
        require(get_i32(inbox[303].back().body, 0x18) == 0 &&
                    get_i32(inbox[303].back().body, 0x1c) == sfls_world &&
                    inbox[303].back().body[0x24] == 8 && inbox[303].back().body[0xa0] == 0x5A,
                "SFLS GetGames_ExtraInfo returns 8-player room and WorldReport GameStats");

        auto ginfo_req = original_request(0x2c, "gi", sfls_skey);
        put_i32(ginfo_req, 0x28, sfls_world);
        send_mls(mid::sfco::GameInfo, ginfo_req);
        require(inbox[303].back().type == mid::sfco::GameInfoResponse &&
                    get_i32(inbox[303].back().body, 0x1c) == 21514 &&
                    get_i32(inbox[303].back().body, 0x24) == 8 &&
                    inbox[303].back().body[0x34] == 0x5A,
                "SFLS GetGameInfo returns 21514 world details");

        auto sfls_jg = request::join_game(sfls_skey, static_cast<std::uint32_t>(sfls_world), "");
        put_i32(sfls_jg, 0x50, 4);
        send_mls(mid::JoinGameRequest, sfls_jg);
        const auto& jgr = inbox[303].back().body;
        rtcrypto::Block dme_mod{};
        std::copy_n(jgr.begin() + 0x58, 64, dme_mod.begin());
        require(get_i32(jgr, 0x18) == 0 && get_i32(jgr, 0x20) == 3 && get_i32(jgr, 0x38) == 10074 &&
                    dme_mod == key_sfls.n,
                "SFLS JoinGameResponse points to SfcoDmeServer 10074 with 21514 RSA modulus");

        // 5. Loopback 2-player SFLS (21514 + 21513) SfcoDmeServer match relay!
        SfcoDmeServer dme("127.0.0.1", 0x7f000001u, 0, 0, shared_pool);
        std::string err;
        if (dme.start(&err)) {
            std::atomic<bool> stop_dme{false};
            std::thread dme_thread([&] {
                while (!stop_dme) dme.poll(2);
            });
            struct JoinGuard {
                std::atomic<bool>& stop;
                std::thread& t;
                ~JoinGuard() {
                    stop = true;
                    if (t.joinable()) t.join();
                }
            } guard{stop_dme, dme_thread};

            struct Peer {
                TcpRawClient tcp;
                UdpSocket udp;
                rtcrypto::Block rc{};
                std::uint16_t pid = 0;
                std::uint16_t srv_udp = 0;
            };
            auto connect_peer = [&](Peer& peer, std::int32_t app_id, const rtcrypto::RsaKey& client_rsa) {
                require(peer.tcp.start_loopback(dme.tcp_port()), "SFLS DME TCP connect");
                require(peer.udp.open(0x7f000001u, 0, &err), "SFLS DME UDP open");
                require(peer.tcp.queue(make_cert_hello(cert_sfls_us), 65536), "SFLS DME hello");
                auto rx = [&](std::size_t n) {
                    std::vector<std::uint8_t> acc;
                    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                    while (acc.size() < n && std::chrono::steady_clock::now() < dl) {
                        peer.tcp.poll(acc);
                        if (acc.size() < n) std::this_thread::sleep_for(std::chrono::milliseconds(2));
                    }
                    return acc;
                };
                require(rx(7) == std::vector<std::uint8_t>{0x25, 4, 0, 113, 0, 1, 0}, "SFLS DME ServerHello");
                rtcrypto::Block dummy{};
                dummy.fill(0x21);
                require(peer.tcp.queue(
                            encrypted_message(0x12, {client_rsa.n.begin(), client_rsa.n.end()}, 7, dummy, &key_sfls.n),
                            65536),
                        "SFLS DME 0x12");
                const auto k93 = rx(71);
                require(k93.size() == 71 && k93[0] == 0x93, "SFLS DME 0x93");
                std::vector<std::uint8_t> dec(k93.begin() + 7, k93.end());
                rtcrypto::rsa_decrypt(client_rsa, dec);
                std::copy_n(dec.begin(), 64, peer.rc.begin());

                std::vector<std::uint8_t> c15(106, 0);
                put_i32(c15, 0, sfls_world);
                put_i32(c15, 4, app_id);
                put_str(c15, 72, 17, sfls_skey);
                require(peer.tcp.queue(encrypted_message(0x15, c15, 3, peer.rc), 65536), "SFLS DME 0x15");
                const auto acc = open_messages(rx(31 + 25), peer.rc);
                require(acc.size() == 2 && acc[0].type == 0x07 && acc[1].type == 0x18, "SFLS DME 0x07 + 0x18");
                peer.pid = static_cast<std::uint16_t>(acc[0].data[0] | (acc[0].data[1] << 8));
                peer.srv_udp = static_cast<std::uint16_t>(acc[1].data[16] | (acc[1].data[17] << 8));

                std::vector<std::uint8_t> c16(32, 0);
                put_i32(c16, 0, sfls_world);
                put_i32(c16, 4, app_id);
                peer.udp.send_to(0x7f000001u, peer.srv_udp, encrypted_message(0x16, c16, 3, peer.rc));
                std::optional<UdpSocket::Datagram> urep;
                const auto udl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                while (!urep && std::chrono::steady_clock::now() < udl) {
                    urep = peer.udp.receive();
                    if (!urep) std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                require(urep.has_value(), "SFLS DME 0x19 Aux UDP accept");
                require(peer.tcp.queue(rt_message(0x97, {}), 65536), "SFLS DME 0x97 ready");
                require(!open_messages(rx(9), peer.rc).empty(), "SFLS DME 0x1A complete");
            };

            Peer host_p, join_p;
            connect_peer(host_p, 21514, key_sfco);
            connect_peer(join_p, 21513, key_sfls);
            require(host_p.pid == 0 && join_p.pid == 1, "SFLS DME assigns player IDs 0 and 1");

            const std::vector<std::uint8_t> pkt = {0x53, 0x46, 0x4C, 0x53, 0x01};
            join_p.udp.send_to(0x7f000001u, join_p.srv_udp, encrypted_message(0x02, pkt, 3, join_p.rc));
            std::optional<UdpSocket::Datagram> got;
            const auto rdl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!got && std::chrono::steady_clock::now() < rdl) {
                got = host_p.udp.receive();
                if (!got) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            require(got.has_value() && got->bytes[0] == 0x83 && got->bytes[7] == 1 && got->bytes[8] == 0,
                    "SFLS 2-player DME Aux UDP packet relayed");
            const std::uint32_t rh = got->bytes[3] | (static_cast<std::uint32_t>(got->bytes[4]) << 8) |
                                     (static_cast<std::uint32_t>(got->bytes[5]) << 16) |
                                     (static_cast<std::uint32_t>(got->bytes[6]) << 24);
            std::vector<std::uint8_t> rbody(got->bytes.begin() + 9, got->bytes.end());
            rtcrypto::rc_decrypt(host_p.rc, rh, rbody);
            require(rtcrypto::rt_hash(rbody, 3) == rh && rbody == pkt,
                    "SFLS host decrypts joiner DME UDP packet cleanly");

            // Plain 0x02 ((type & 0x80) == 0) DME TCP broadcast when c.secure && c.ready:
            require(host_p.tcp.queue(rt_message(0x02, pkt), 65536), "SFLS DME plain 0x02 send");
            std::vector<std::uint8_t> h_sink;
            std::vector<std::uint8_t> jrx;
            const auto pdl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (jrx.size() < 9 + pkt.size() && std::chrono::steady_clock::now() < pdl) {
                host_p.tcp.poll(h_sink);
                join_p.tcp.poll(jrx);
                if (jrx.size() < 9 + pkt.size()) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            require(jrx.size() == 9 + pkt.size() && jrx[0] == 0x83 && jrx[7] == 0 && jrx[8] == 0,
                    "SFLS DME relays plain 0x02 gameplay frame from player 0");
            const std::uint32_t jh = jrx[3] | (static_cast<std::uint32_t>(jrx[4]) << 8) |
                                     (static_cast<std::uint32_t>(jrx[5]) << 16) |
                                     (static_cast<std::uint32_t>(jrx[6]) << 24);
            std::vector<std::uint8_t> jbody(jrx.begin() + 9, jrx.end());
            rtcrypto::rc_decrypt(join_p.rc, jh, jbody);
            require(rtcrypto::rt_hash(jbody, 3) == jh && jbody == pkt,
                    "SFLS joiner decrypts plain-origin DME TCP broadcast cleanly");
        }

        std::vector<std::uint8_t> prep(0x118, 0);
        put_str(prep, 0, 17, sfls_skey);
        put_i32(prep, 0x14, sfls_world);
        send_mls(mid::PlayerReport, prep);

        std::vector<std::uint8_t> erep(0x7c, 0);
        put_str(erep, 0, 17, sfls_skey);
        put_i32(erep, 0x14, sfls_world);
        send_mls(mid::EndGameReport, erep);
        require(srv.games().empty(), "SFLS host EndGameReport closes world cleanly");

        srv.on_disconnect(304);
    }
    srv.on_disconnect(303);

    // 6. Passive PPSSPP OpenPSID detection on SFLS (DnasSignature + AccountLogin -> zero CheatQuery probes on MLS).
    {
        srv.on_connect(311, 0x0a01017au, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(311, key_sfls.n);
        require(srv.accept_original_client(311, 21514, "RT 1.13, software id 21514"), "SFLS PPSSPP MAS accepted");
        srv.on_frame(311, Frame{mid::sfco::SessionBegin, original_request(0x28, "psb", "")});
        const std::string psk = get_str(inbox[311].back().body, 0x1c, 17);
        srv.on_frame(311, Frame{mid::GetPolicy, request::policy(psk, false)});
        auto ppsspp_sig = original_request(0x4d, "psig", psk);
        put_i32(ppsspp_sig, 0x28, 32);
        const std::array<std::uint8_t, 16> ppsspp_psid = {
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x93, 0xb0, 0xcc, 0x6e, 0xd1, 0x32, 0x27, 0x85, 0x0f, 0x9d};
        std::copy(ppsspp_psid.begin(), ppsspp_psid.end(), ppsspp_sig.begin() + 0x2d);
        srv.on_frame(311, Frame{mid::DnasSignature, ppsspp_sig});
        srv.on_frame(311, Frame{mid::AccountRegistration, request::registration(psk, "LianXing", "shadow-pw-2")});
        srv.on_frame(311, Frame{mid::AccountLogin, request::login(psk, "LianXing", "shadow-pw-2")});
        require(get_i32(inbox[311].back().body, 0x18) == 0, "SFLS PPSSPP user logged in");
        srv.on_disconnect(311);

        srv.on_connect(312, 0x0a01017au, ClientKind::Original);
        srv.set_conn_sfco_rsa_public_key(312, key_sfls.n);
        require(srv.accept_original_client(312, 21514, "RT 1.13, software id 21514", psk), "SFLS PPSSPP MLS resumed");
        inbox[312].clear();
        srv.on_frame(312, Frame{mid::AccountUpdateStats, original_request(msize::AccountUpdateStats, "pst", psk)});
        std::string plat;
        for (const auto& ps : srv.admin_sessions()) {
            if (ps.name == "LianXing") plat = ps.platform_label;
        }
        require(inbox[312].size() == 1 && inbox[312][0].type == mid::AccountUpdateStatsResponse && plat == "PPSSPP",
                "SFLS PPSSPP OpenPSID detected passively across MAS->MLS handoff with zero CheatQuery probes");
        srv.on_disconnect(312);
    }
    std::filesystem::remove(missions_base);
    std::filesystem::remove(std::filesystem::path(missions_base.string() + ".files"));
}

void test_psp_cells_buddies_and_ignore() {
    const auto social_path = std::filesystem::temp_directory_path() / "omega_psp_cells_buddies_test.txt";
    std::filesystem::remove(social_path);

    ServerConfig cfg;
    cfg.public_ip = "10.1.1.146";
    cfg.original_port = 10075;
    cfg.sfco_port = 10071;

    AccountStore store;
    std::uint64_t now = 1700000500;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    OmegaServer srv(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv.social() = SocialStore(social_path);

    auto login_psp = [&](std::uint32_t cid, std::int32_t app_id, const char* game_id, const char* name) {
        std::uint32_t aid = 0;
        require(store.create(name, "pw123", now, &aid) == CreateResult::Created, "create PSP account");
        store.set_game_id(name, game_id);
        srv.on_connect(cid, 0x0a010200u + cid, ClientKind::Original);
        require(srv.accept_original_client(cid, app_id, "RT 1.13, software id " + std::to_string(app_id)),
                "accept PSP client");
        srv.on_frame(cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
        const std::string sk = get_str(inbox[cid].back().body, 0x1c, 17);
        srv.on_frame(cid, Frame{mid::GetPolicy, request::policy(sk, false)});
        srv.on_frame(cid, Frame{mid::AccountLogin, request::login(sk, name, "pw123")});
        require(get_i32(inbox[cid].back().body, 0x18) == 0, "PSP login ok");
        auto ch_page = original_request(0x1a, "chp", "");
        put_i32(ch_page, 0x16, 0x000a0001);
        srv.on_frame(cid, Frame{mid::ChannelListExtraInfo, ch_page});
        const std::int32_t ch_id = get_i32(inbox[cid].back().body, 0x1c);
        auto jch = original_request(0x4c, "jch", sk);
        put_i32(jch, 0x28, ch_id);
        srv.on_frame(cid, Frame{mid::JoinChannel, jch});
        require(get_i32(inbox[cid].back().body, 0x18) == 0, "PSP join channel ok");
        inbox[cid].clear();
        return std::make_tuple(aid, sk, ch_id);
    };

    const auto [co_us_id, co_us_sk, co_ch] = login_psp(401, 21064, "sfco", "CoLeaderUS");
    const auto [co_eu_id, co_eu_sk, co_eu_ch] = login_psp(402, 21074, "sfco", "CoMemberEU");
    const auto [co_other_id, co_other_sk, co_other_ch] = login_psp(403, 21064, "sfco", "CoOutsider");
    const auto [ls_id, ls_sk, ls_ch] = login_psp(404, 21514, "sfls", "LsLeader");
    (void)co_eu_ch;
    (void)co_other_ch;

    // Upload 256B profile for CoLeaderUS to verify GetClanMemberList_ExtraInfo (1:0xDA -> 1:0xDB) embeds PSP profile!
    auto prof_req = original_request(msize::AccountUpdateStats, "p1", co_us_sk);
    prof_req[0x26] = 0x78;
    prof_req[0x27] = 0x56;
    prof_req[0x28] = 0x34;
    prof_req[0x29] = 0x12;
    prof_req.back() = 0xAB;
    srv.on_frame(401, Frame{mid::AccountUpdateStats, prof_req});
    inbox[401].clear();

    // 1. CreateClan (1:0x54 -> 1:0x55) on SFCO & SFLS with identical name ("Agency Alpha") to verify game_id scoping!
    auto make_create_clan = [](const std::string& sk, std::int32_t app_id, const char* cname) {
        auto r = original_request(0x4c, "cc", sk);
        put_i32(r, 0x28, app_id);
        put_str(r, 0x2c, 32, cname);
        return r;
    };
    srv.on_frame(401, Frame{mid::CreateClan, make_create_clan(co_us_sk, 21064, "Agency Alpha")});
    require(inbox[401].back().type == mid::CreateClanResponse && inbox[401].back().body.size() == 0x20 &&
                get_i32(inbox[401].back().body, 0x18) == 0,
            "SFCO CreateClan (1:0x54 -> 1:0x55, 76B -> 32B) succeeds");
    const auto co_clan_id = static_cast<std::uint32_t>(get_i32(inbox[401].back().body, 0x1c));
    require(co_clan_id > 0, "SFCO CreateClan returns non-zero ClanID at +0x1C");

    // Duplicate name in SFCO fails with -970 ClanNameInUse, while SFLS can create "Agency Alpha" independently!
    srv.on_frame(402, Frame{mid::CreateClan, make_create_clan(co_eu_sk, 21074, "Agency Alpha")});
    require(get_i32(inbox[402].back().body, 0x18) == status::ClanNameInUse,
            "Duplicate SFCO Cell name across US/EU returns -970 ClanNameInUse");
    srv.on_frame(404, Frame{mid::CreateClan, make_create_clan(ls_sk, 21514, "Agency Alpha")});
    require(get_i32(inbox[404].back().body, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(inbox[404].back().body, 0x1c)) != co_clan_id,
            "SFLS CreateClan allows same Cell name in isolated sfls pool");
    const auto ls_clan_id = static_cast<std::uint32_t>(get_i32(inbox[404].back().body, 0x1c));

    // SFLS cannot read SFCO's Cell by ID:
    auto gbi_cross = original_request(0x30, "gbi", ls_sk);
    put_i32(gbi_cross, 0x28, 21514);
    put_i32(gbi_cross, 0x2c, static_cast<std::int32_t>(co_clan_id));
    srv.on_frame(404, Frame{mid::GetClanByID, gbi_cross});
    require(get_i32(inbox[404].back().body, 0x18) == status::ClanNotFound,
            "GetClanByID isolates SFCO Cells from SFLS");

    // 2. UpdateClanStats (1:0x84 -> 1:0x85, 300B), GetMyClans (1:0x7C -> 1:0x7D, 368B), GetClanByID (1:0x58 -> 1:0x59, 360B), GetClanByName (1:0x5A -> 1:0x5B, 328B)
    auto ucs = original_request(0x12c, "ucs", co_us_sk);
    put_i32(ucs, 0x28, static_cast<std::int32_t>(co_clan_id));
    put_str(ucs, 0x2c, 8, "IPCA");
    ucs[0x12b] = 0xEE;
    srv.on_frame(401, Frame{mid::UpdateClanStats, ucs});
    require(inbox[401].back().type == mid::UpdateClanStatsResponse && get_i32(inbox[401].back().body, 0x18) == 0,
            "UpdateClanStats (1:0x84 -> 1:0x85) stores 256-byte Cell stats blob");

    auto gmc = original_request(0x30, "gmc", co_us_sk);
    put_i32(gmc, 0x28, 1);
    put_i32(gmc, 0x2c, 10);
    srv.on_frame(401, Frame{mid::GetMyClans, gmc});
    const auto& my_clan = inbox[401].back().body;
    require(inbox[401].back().type == mid::GetMyClansResponse && my_clan.size() == 0x170 &&
                get_i32(my_clan, 0x18) == 0 && static_cast<std::uint32_t>(get_i32(my_clan, 0x1c)) == co_clan_id &&
                get_i32(my_clan, 0x20) == 21064 && get_str(my_clan, 0x24, 32) == "Agency Alpha" &&
                static_cast<std::uint32_t>(get_i32(my_clan, 0x44)) == co_us_id &&
                get_str(my_clan, 0x48, 32) == "CoLeaderUS" && get_str(my_clan, 0x68, 8) == "IPCA" &&
                my_clan[0x167] == 0xEE && my_clan[0x16c] == 1,
            "GetMyClans (1:0x7C -> 1:0x7D) returns full 368B Cell record + 256B stats");

    auto gbi_eu = original_request(0x30, "gbieu", co_eu_sk);
    put_i32(gbi_eu, 0x28, 21074);
    put_i32(gbi_eu, 0x2c, static_cast<std::int32_t>(co_clan_id));
    srv.on_frame(402, Frame{mid::GetClanByID, gbi_eu});
    require(inbox[402].back().type == mid::GetClanByIDResponse && inbox[402].back().body.size() == 0x168 &&
                get_i32(inbox[402].back().body, 0x18) == 0 &&
                get_str(inbox[402].back().body, 0x20, 32) == "Agency Alpha" &&
                get_str(inbox[402].back().body, 0x64, 8) == "IPCA",
            "EU Combat Ops peer reads US Cell via GetClanByID (shared sfco pool)");

    auto gbn = original_request(0x4c, "gbn", co_eu_sk);
    put_i32(gbn, 0x28, 21074);
    put_str(gbn, 0x2c, 32, "Agency Alpha");
    srv.on_frame(402, Frame{mid::GetClanByName, gbn});
    require(inbox[402].back().type == mid::GetClanByNameResponse && inbox[402].back().body.size() == 0x148 &&
                get_i32(inbox[402].back().body, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(inbox[402].back().body, 0x1c)) == co_clan_id,
            "GetClanByName (1:0x5A -> 1:0x5B) resolves SFCO Cell ID");

    // 3. InvitePlayerToClan (1:0x62 -> 1:0x63), CheckMyClanInvitations (1:0x64 -> 1:0x65), RespondToClanInvitation (1:0x66 -> 1:0x67), GetClanMemberList_ExtraInfo (1:0xDA -> 1:0xDB)
    auto inv_req = original_request(0xf4, "inv", co_us_sk);
    put_i32(inv_req, 0x28, static_cast<std::int32_t>(ls_id));
    put_str(inv_req, 0x2c, 200, "Cross-game invite");
    srv.on_frame(401, Frame{mid::InvitePlayerToClan, inv_req});
    require(get_i32(inbox[401].back().body, 0x18) == status::AccountNotFound,
            "SFCO leader cannot invite SFLS player into SFCO Cell");

    put_i32(inv_req, 0x28, static_cast<std::int32_t>(co_eu_id));
    put_str(inv_req, 0x2c, 200, "Join Agency Alpha");
    srv.on_frame(401, Frame{mid::InvitePlayerToClan, inv_req});
    require(inbox[401].back().type == mid::InvitePlayerToClanResponse && get_i32(inbox[401].back().body, 0x18) == 0,
            "InvitePlayerToClan (1:0x62 -> 1:0x63) invites EU Combat Ops agent");

    auto chk_inv = original_request(0x30, "chi", co_eu_sk);
    put_i32(chk_inv, 0x28, 1);
    put_i32(chk_inv, 0x2c, 10);
    srv.on_frame(402, Frame{mid::CheckMyClanInvitations, chk_inv});
    const auto& inv_row = inbox[402].back().body;
    const std::int32_t clan_inv_id = get_i32(inv_row, 0x1c);
    require(inbox[402].back().type == mid::CheckMyClanInvitationsResponse && inv_row.size() == 0x118 &&
                get_i32(inv_row, 0x18) == 0 && clan_inv_id > 0 &&
                static_cast<std::uint32_t>(get_i32(inv_row, 0x20)) == co_clan_id &&
                get_str(inv_row, 0x28, 200) == "Join Agency Alpha" &&
                static_cast<std::uint32_t>(get_i32(inv_row, 0xf0)) == co_us_id &&
                get_str(inv_row, 0xf4, 32) == "CoLeaderUS" && inv_row[0x114] == 1,
            "CheckMyClanInvitations (1:0x64 -> 1:0x65) returns 280B invitation row");

    auto ans_inv = original_request(0xf8, "ansi", co_eu_sk);
    put_i32(ans_inv, 0x28, clan_inv_id);
    put_i32(ans_inv, 0x2c, 1);
    put_str(ans_inv, 0x30, 200, "Reporting in");
    srv.on_frame(402, Frame{mid::RespondToClanInvitation, ans_inv});
    require(inbox[402].back().type == mid::RespondToClanInvitationResponse &&
                get_i32(inbox[402].back().body, 0x18) == 0,
            "RespondToClanInvitation (1:0x66 -> 1:0x67) accepts Cell invite");

    auto mlist_req = original_request(0x24, "ml", "");
    put_i32(mlist_req, 0x18, static_cast<std::int32_t>(co_clan_id));
    inbox[402].clear();
    srv.on_frame(402, Frame{mid::GetClanMemberListExtraInfo, mlist_req});
    require(inbox[402].size() == 2 &&
                inbox[402][0].type == mid::GetClanMemberListExtraInfoResponse &&
                inbox[402][0].body.size() == 0x1dc &&
                inbox[402][0].body[0x1d8] == 0 && inbox[402][1].body[0x1d8] == 1 &&
                inbox[402][0].body[0x40] == 0x78 && inbox[402][0].body[0x13f] == 0xAB &&
                get_i32(inbox[402][0].body, 0x140) == 2,
            "GetClanMemberList_ExtraInfo (1:0xDA -> 1:0xDB) returns 2 members with 256B PSP profile & lobby state");

    // 4. Clan Messages (SendClanMessage 1:0x6E, GetMyClanMessages 1:0x6C -> 4:0x77, ModifyClanMessage 1:0x70, DeleteClanMessage 1:0x72) & Cell Chat (type 3)
    auto send_cm = original_request(0xee, "scm", co_us_sk);
    put_str(send_cm, 0x26, 200, "Briefing at 2100 UTC");
    srv.on_frame(401, Frame{mid::SendClanMessage, send_cm});
    require(inbox[401].back().type == mid::SendClanMessageResponse && get_i32(inbox[401].back().body, 0x18) == 0,
            "SendClanMessage (1:0x6E -> 1:0x6F) posts Cell MOTD/message");

    auto get_cm = original_request(0x34, "gcm", co_eu_sk);
    put_i32(get_cm, 0x28, static_cast<std::int32_t>(co_clan_id));
    put_i32(get_cm, 0x2c, 1);
    put_i32(get_cm, 0x30, 10);
    srv.on_frame(402, Frame{mid::GetMyClanMessages, get_cm});
    const auto& cm_row = inbox[402].back().body;
    const std::int32_t cm_id = get_i32(cm_row, 0x19);
    require(inbox[402].back().type == mid::sfco::ClanMessagesResponse && cm_row.size() == 0xea &&
                get_i32(cm_row, 0x15) == 0 && cm_id > 0 &&
                get_str(cm_row, 0x21, 200) == "Briefing at 2100 UTC" && cm_row[0xe9] == 1,
            "GetMyClanMessages (1:0x6C -> 4:0x77) packs StatusCode@+0x15, MsgID@+0x19, Text@+0x21, EndOfList@+0xE9");

    auto mod_cm = original_request(0xf4, "mcm", co_us_sk);
    put_i32(mod_cm, 0x28, cm_id);
    put_str(mod_cm, 0x2c, 200, "Updated briefing 2200 UTC");
    srv.on_frame(401, Frame{mid::ModifyClanMessage, mod_cm});
    require(get_i32(inbox[401].back().body, 0x18) == 0, "ModifyClanMessage (1:0x70 -> 1:0x71) updates message");
    srv.on_frame(402, Frame{mid::GetMyClanMessages, get_cm});
    require(get_str(inbox[402].back().body, 0x21, 200) == "Updated briefing 2200 UTC",
            "Modified Cell message visible to members");

    // Cell Chat (4:0x73 with MessageType=3) reaches only Cell members, NOT CoOutsider or LsLeader!
    inbox[402].clear();
    inbox[403].clear();
    inbox[404].clear();
    auto cchat = original_request(0x34 + 5, "cchat", co_us_sk);
    put_i32(cchat, 0x28, 3);
    put_i32(cchat, 0x2c, static_cast<std::int32_t>(co_clan_id));
    put_i32(cchat, 0x30, 5);
    put_str(cchat, 0x34, 5, "cell");
    srv.on_frame(401, Frame{mid::sfco::Chat, cchat});
    require(inbox[402].size() == 1 && inbox[402][0].type == mid::sfco::ChatReceived &&
                get_i32(inbox[402][0].body, 0x08) == 3 &&
                get_str(inbox[402][0].body, 0x30, 5) == "cell" &&
                inbox[403].empty() && inbox[404].empty(),
            "Cell Chat (type 3) delivers only to Cell members in the same game");

    auto del_cm = original_request(0x2c, "dcm", co_us_sk);
    put_i32(del_cm, 0x28, cm_id);
    srv.on_frame(401, Frame{mid::DeleteClanMessage, del_cm});
    require(get_i32(inbox[401].back().body, 0x18) == 0, "DeleteClanMessage (1:0x72 -> 1:0x73) removes message");

    // 5. BuddyGetPermission (4:0x63 -> 4:0x64), GetBuddyInvitations (4:0x08 -> 4:0x09), BuddyAddConfirmation (4:0x07), GetBuddyList_ExtraInfo (1:0xD6 -> 1:0xD7), RemoveFromBuddyList (1:0x41 -> 1:0x42), and Ignore List (1:0xC2 / 1:0xC0 / 1:0xC4)
    inbox[403].clear();
    auto bperm = original_request(0x30, "bp", co_us_sk);
    put_i32(bperm, 0x28, static_cast<std::int32_t>(co_other_id));
    put_i32(bperm, 0x2c, 1);
    srv.on_frame(401, Frame{mid::sfco::BuddyGetPermission, bperm});
    require(inbox[401].back().type == mid::sfco::BuddyGetPermissionResponse &&
                inbox[401].back().body.size() == 0x40 &&
                get_i32(inbox[401].back().body, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(inbox[401].back().body, 0x1c)) == co_other_id &&
                get_str(inbox[401].back().body, 0x20, 32) == "CoOutsider",
            "BuddyGetPermission (4:0x63 -> 4:0x64) writes StatusCode=0@+0x18, AccountID@+0x1c, AccountName@+0x20");
    require(!inbox[403].empty() && inbox[403].back().type == mid::AddToBuddyListFwdConfirmation &&
                inbox[403].back().body.size() == 0x40 &&
                static_cast<std::uint32_t>(get_i32(inbox[403].back().body, 0x18)) == co_us_id &&
                get_str(inbox[403].back().body, 0x1c, 32) == "CoLeaderUS" &&
                get_i32(inbox[403].back().body, 0x3c) == 1,
            "BuddyGetPermission pushes unsolicited 4:0x06 AddToBuddyListFwdConfirmation to online invitee");

    // Duplicate BuddyGetPermission returns -958 DataAlreadyExists at +0x18:
    srv.on_frame(401, Frame{mid::sfco::BuddyGetPermission, bperm});
    require(get_i32(inbox[401].back().body, 0x18) == status::DataAlreadyExists &&
                static_cast<std::uint32_t>(get_i32(inbox[401].back().body, 0x1c)) == co_other_id,
            "Duplicate BuddyGetPermission returns -958 DataAlreadyExists at +0x18");

    // CoOutsider polls GetBuddyInvitations (4:0x08 -> 4:0x09) and accepts via 4:0x07:
    srv.on_frame(403, Frame{mid::GetBuddyInvitations, original_request(0x15, "gbi", "")});
    require(inbox[403].back().type == mid::GetBuddyInvitationsResponse &&
                get_i32(inbox[403].back().body, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(inbox[403].back().body, 0x1c)) == co_us_id &&
                get_str(inbox[403].back().body, 0x20, 32) == "CoLeaderUS",
            "GetBuddyInvitations (4:0x08 -> 4:0x09) delivers pending buddy request even when target was online");

    std::vector<std::uint8_t> bconf(0x38, 0);
    put_str(bconf, 0x00, 21, "bc");
    put_i32(bconf, 0x18, 2);  // MediusRequestAccepted
    put_str(bconf, 0x1c, 17, co_other_sk);
    put_i32(bconf, 0x30, static_cast<std::int32_t>(co_us_id));
    put_i32(bconf, 0x34, 1);
    srv.on_frame(403, Frame{mid::AddToBuddyListFwdConfirmationResponse, bconf});

    srv.on_frame(401, Frame{mid::GetBuddyListExtraInfo, original_request(0x15, "bl", "")});
    require(inbox[401].back().type == mid::GetBuddyListExtraInfoResponse &&
                inbox[401].back().body.size() == 0xd0 &&
                get_i32(inbox[401].back().body, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(inbox[401].back().body, 0x1c)) == co_other_id &&
                get_i32(inbox[401].back().body, 0x40) == 2 &&
                get_i32(inbox[401].back().body, 0x44) == co_ch &&
                inbox[401].back().body[0xcc] == 1,
            "GetBuddyList_ExtraInfo (1:0xD6 -> 1:0xD7) lists accepted online buddy with channel status");

    // Ignore list (AddToIgnoreList 1:0xC2 -> GetIgnoreList 1:0xC0 -> chat suppression -> RemoveFromIgnoreList 1:0xC4):
    auto ig_add = original_request(0x2c, "iga", co_us_sk);
    put_i32(ig_add, 0x28, static_cast<std::int32_t>(co_other_id));
    srv.on_frame(401, Frame{mid::AddToIgnoreList, ig_add});
    require(inbox[401].back().type == mid::AddToIgnoreListResponse && get_i32(inbox[401].back().body, 0x18) == 0,
            "AddToIgnoreList (1:0xC2 -> 1:0xC3) succeeds");
    srv.on_frame(401, Frame{mid::GetIgnoreList, original_request(0x26, "igl", co_us_sk)});
    require(inbox[401].back().type == mid::GetIgnoreListResponse &&
                static_cast<std::uint32_t>(get_i32(inbox[401].back().body, 0x1c)) == co_other_id &&
                inbox[401].back().body[0x44] == 1,
            "GetIgnoreList (1:0xC0 -> 1:0xC1) returns ignored agent");
    inbox[401].clear();
    auto ig_chat = original_request(0x34 + 3, "igc", co_other_sk);
    put_i32(ig_chat, 0x28, 1);
    put_i32(ig_chat, 0x2c, static_cast<std::int32_t>(co_us_id));
    put_i32(ig_chat, 0x30, 3);
    put_str(ig_chat, 0x34, 3, "hi");
    srv.on_frame(403, Frame{mid::sfco::Chat, ig_chat});
    require(inbox[401].empty(), "Ignored sender's chat is suppressed");
    srv.on_frame(401, Frame{mid::RemoveFromIgnoreList, ig_add});
    require(inbox[401].back().type == mid::RemoveFromIgnoreListResponse && get_i32(inbox[401].back().body, 0x18) == 0,
            "RemoveFromIgnoreList (1:0xC4 -> 1:0xC5) clears ignore");

    // Verify SocialStore disk persistence preserves game_id, stats, and memberships across reload!
    SocialStore reloaded(social_path);
    reloaded.load();
    require(reloaded.clan(co_clan_id) && reloaded.clan(co_clan_id)->game_id == "sfco" &&
                reloaded.clan(co_clan_id)->members.size() == 2 &&
                reloaded.clan(ls_clan_id) && reloaded.clan(ls_clan_id)->game_id == "sfls" &&
                reloaded.clan_by_name("Agency Alpha", "sfco")->id == co_clan_id &&
                reloaded.clan_by_name("Agency Alpha", "sfls")->id == ls_clan_id,
            "SocialStore persists game-scoped sfco and sfls Cells cleanly on disk");

    // TransferClanLeadership (1:0x5C -> 1:0x5D), RemovePlayerFromClan (1:0x60 -> 1:0x61), DisbandClan (1:0x56 -> 1:0x57)
    auto xfer = original_request(0x4c, "xf", co_us_sk);
    put_i32(xfer, 0x28, static_cast<std::int32_t>(co_eu_id));
    put_str(xfer, 0x2c, 32, "CoMemberEU");
    srv.on_frame(401, Frame{mid::TransferClanLeadership, xfer});
    require(inbox[401].back().type == mid::TransferClanLeadershipResponse &&
                get_i32(inbox[401].back().body, 0x18) == 0,
            "TransferClanLeadership (1:0x5C -> 1:0x5D, 76B) transfers Cell leadership");

    auto rem_mem = original_request(0x30, "rmm", co_us_sk);
    put_i32(rem_mem, 0x28, static_cast<std::int32_t>(co_us_id));
    put_i32(rem_mem, 0x2c, static_cast<std::int32_t>(co_clan_id));
    srv.on_frame(401, Frame{mid::RemovePlayerFromClan, rem_mem});
    require(inbox[401].back().type == mid::RemovePlayerFromClanResponse &&
                get_i32(inbox[401].back().body, 0x18) == 0,
            "Former leader can leave Cell via RemovePlayerFromClan (1:0x60 -> 1:0x61)");

    auto rem_buddy = original_request(0x2c, "rmb", co_us_sk);
    put_i32(rem_buddy, 0x28, static_cast<std::int32_t>(co_other_id));
    srv.on_frame(401, Frame{mid::RemoveFromBuddyList, rem_buddy});
    require(inbox[401].back().type == mid::RemoveFromBuddyListResponse &&
                get_i32(inbox[401].back().body, 0x18) == 0,
            "RemoveFromBuddyList (1:0x41 -> 1:0x42) removes buddy");

    auto disband = original_request(0x2c, "dis", co_eu_sk);
    put_i32(disband, 0x28, static_cast<std::int32_t>(co_clan_id));
    srv.on_frame(402, Frame{mid::DisbandClan, disband});
    require(inbox[402].back().type == mid::DisbandClanResponse && get_i32(inbox[402].back().body, 0x18) == 0 &&
                srv.social_view().clan(co_clan_id) == nullptr,
            "New leader disbands Cell via DisbandClan (1:0x56 -> 1:0x57)");

    std::filesystem::remove(social_path);
}

void test_psp_stats_leaderboards_and_isolation() {
    const auto tmp = std::filesystem::temp_directory_path();
    const auto acct_path = tmp / "omega_test_psp_iso_accounts.txt";
    const auto sfco_mpath = tmp / "omega_test_psp_sfco_missions.bin";
    const auto sfls_mpath = tmp / "omega_test_psp_sfls_missions.bin";
    const auto stats_path = std::filesystem::path(sfco_mpath.string() + ".stats");
    std::filesystem::remove(acct_path);
    std::filesystem::remove(sfco_mpath);
    std::filesystem::remove(sfls_mpath);
    std::filesystem::remove(stats_path);

    std::uint64_t now = 1713500000;
    AccountStore store(acct_path, 1000);
    std::uint32_t tos_id = 0;
    require(store.create("zm1868179", "tos-secret-pw", now, &tos_id, "sfos") == CreateResult::Created,
            "create zm1868179 in sfos");
    require(store.set_admin(tos_id, true), "grant admin on sfos zm1868179");
    store.save();

    ServerConfig cfg;
    cfg.public_ip = "10.1.1.146";
    cfg.sfco_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.sfco_https_port = 10072;
    cfg.sfco_dme_port = 10074;

    std::map<std::uint32_t, std::vector<Frame>> inbox;
    auto push_frames = [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
        FrameReader fr;
        fr.feed(bytes);
        while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
    };
    OmegaServer srv(store, cfg, push_frames, [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv.sfco_missions().set_file(sfco_mpath);
    srv.sfls_missions().set_file(sfls_mpath);

    // 1. Same username ('zm1868179') is strictly isolated across sfos (even with admin=true!), sfls, and sfco:
    srv.on_connect(501, 0x0a010180u, ClientKind::Original);
    require(srv.accept_original_client(501, 21514, "RT 1.13, software id 21514"), "accept SFLS MAS client");
    srv.on_frame(501, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
    std::string mas_sk = get_str(inbox[501].back().body, 0x1c, 17);
    srv.on_frame(501, Frame{mid::GetPolicy, request::policy(mas_sk, false)});

    srv.on_frame(501, Frame{mid::AccountLogin, request::login(mas_sk, "zm1868179", "tos-secret-pw")});
    require(inbox[501].back().type == mid::AccountLoginResponse &&
                get_i32(inbox[501].back().body, 0x18) == status::AccountNotFound,
            "TOS admin account zm1868179 is invisible (-980 AccountNotFound) on Logan's Shadow");

    // Register 'zm1868179' in Logan's Shadow with its own password!
    srv.on_frame(501, Frame{mid::AccountRegistration, request::registration(mas_sk, "zm1868179", "ls-shadow-pw")});
    const auto sfls_id = static_cast<std::uint32_t>(get_i32(inbox[501].back().body, 0x1c));
    require(inbox[501].back().type == mid::AccountRegistrationResponse &&
                get_i32(inbox[501].back().body, 0x18) == status::Success &&
                sfls_id != 0 && sfls_id != tos_id,
            "AccountRegistration creates separate zm1868179 record for sfls alongside sfos");

    // Also create 'zm1868179' in Combat Ops ("sfco") and a second SFLS agent + Cell:
    std::uint32_t sfco_id = 0, lian_ls_id = 0, gabe_co_id = 0;
    require(store.create("zm1868179", "co-combat-pw", now, &sfco_id, "sfco") == CreateResult::Created &&
                sfco_id != tos_id && sfco_id != sfls_id,
            "AccountStore creates separate zm1868179 record for sfco");
    require(store.create("LianXing", "ls-pw-2", now, &lian_ls_id, "sfls") == CreateResult::Created,
            "create LianXing in sfls");
    require(store.create("GabeCO", "co-pw-2", now, &gabe_co_id, "sfco") == CreateResult::Created,
            "create GabeCO in sfco");
    store.save();

    AccountStore reloaded_accts(acct_path, 1000);
    reloaded_accts.load();
    require(reloaded_accts.check("zm1868179", "tos-secret-pw", now, nullptr, "sfos") == CheckResult::Ok &&
                reloaded_accts.check("zm1868179", "ls-shadow-pw", now, nullptr, "sfls") == CheckResult::Ok &&
                reloaded_accts.check("zm1868179", "co-combat-pw", now, nullptr, "sfco") == CheckResult::Ok &&
                reloaded_accts.check("zm1868179", "tos-secret-pw", now, nullptr, "sfls") == CheckResult::WrongPassword,
            "Reloaded AccountStore preserves all three per-game zm1868179 records and passwords independently");

    // Admin web login still resolves the staff account even when player accounts share the same name:
    bool admin_ok = false;
    srv.admin_sign_in(0x7f000001u, "zm1868179", "tos-secret-pw",
                      [&](OmegaServer::AdminSignIn r) { admin_ok = r.ok && r.role == "admin"; });
    require(admin_ok, "admin_sign_in resolves staff zm1868179 despite same-named sfls/sfco player accounts");

    // Log zm1868179 into SFLS MAS -> MLS and upload 256-byte AccountUpdateStats:
    srv.on_frame(501, Frame{mid::AccountLogin, request::login(mas_sk, "zm1868179", "ls-shadow-pw")});
    require(get_i32(inbox[501].back().body, 0x18) == status::Success &&
                static_cast<std::uint32_t>(get_i32(inbox[501].back().body, 0x1c)) == sfls_id,
            "zm1868179 logs into Logan's Shadow with sfls credentials");

    srv.on_disconnect(501);

    srv.on_connect(502, 0x0a010180u, ClientKind::Original);
    require(srv.accept_original_client(502, 21514, "RT 1.13, software id 21514", mas_sk), "SFLS MLS resume");
    const std::string mls_sk = mas_sk;

    const auto [ls_cell_rc, ls_cell_id] = srv.social().create_clan(sfls_id, "Shadow Unit", {}, "sfls");
    const auto [co_cell_rc, co_cell_id] = srv.social().create_clan(gabe_co_id, "Combat Cell", {}, "sfco");
    require(ls_cell_rc == 0 && co_cell_rc == 0, "create sfls and sfco Cells");

    auto upd = original_request(msize::AccountUpdateStats, "aus", mls_sk);
    put_i32(upd, 0x26 + 0x00, 0x12345678);
    put_i32(upd, 0x26 + 0x04, static_cast<std::int32_t>(ls_cell_id));
    put_str(upd, 0x26 + 0x0c, 16, "Commander");
    put_str(upd, 0x26 + 0x1c, 5, "SHDW");
    put_i32(upd, 0x26 + 0x24, 12);  // level = 12
    upd[0x26 + 0x28] = 8;           // 8 games played
    upd[0x26 + 0x32] = 6;           // 6 games won
    put_i32(upd, 0x26 + 0x40, 95);  // kills
    put_i32(upd, 0x26 + 0x44, 30);  // deaths
    put_i32(upd, 0x26 + 0x4c, 4);   // revives
    put_i32(upd, 0x26 + 0x54, 21);  // headshots
    srv.on_frame(502, Frame{mid::AccountUpdateStats, upd});
    require(inbox[502].back().type == mid::AccountUpdateStatsResponse &&
                get_i32(inbox[502].back().body, 0x18) == status::Success,
            "AccountUpdateStats (1:0x11) accepted and persisted");
    srv.on_disconnect(502);

    // 2. Separate sfls_missions CLI + SVO X-SVOTitleID routing + /download_sfls + finishGame + CellGetStats + SVML Leaderboards:
    SfcoMissionStore::ImportSpec co_spec;
    co_spec.owner_account = 10;
    co_spec.name = "CO Custom Bunker";
    co_spec.author = "SCE";
    co_spec.theme = 1;
    co_spec.combat_type = 3;
    co_spec.featured = true;
    co_spec.raw_data = {'E', 'N', 'C', 'B', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const std::int32_t co_mid = srv.sfco_missions().import_mission(co_spec);

    const std::string sfls_bundle =
        "{\"missions\":[{\"owner_account\":10,\"name\":\"Detroit Sabotage\",\"author\":\"Bend Studio\","
        "\"theme\":9,\"combat_type\":1,\"terrain\":1,\"featured\":true,\"raw_base64\":\"RU5DQlNGTFNERVRST0lUMQ==\"}]}";
    const std::string imp_out = srv.admin_command("sfls_missions import " + sfls_bundle, "console");
    require(imp_out.find("imported 1 mission(s)") != std::string::npos && co_mid > 0 &&
                srv.admin_command("sfls_missions list", "console").find("Detroit Sabotage") != std::string::npos &&
                srv.admin_command("sfco_missions list", "console").find("Detroit Sabotage") == std::string::npos,
            "sfls_missions CLI stores Logan's Shadow missions separately from sfco_missions");

    SfcoSvoServer svo("10.1.1.146", 0x7f000001u, 10070, 10072, std::nullopt);
    svo.attach(&srv);

    // Parse real HTTP wire request with X-SVOTitleID: 21514:
    SfcoHttpReader rdr;
    const std::string wire_req =
        "GET /SPYWARSGPS_SVML/MissionListGet?TransactionID=1&AccountID=" + std::to_string(sfls_id) +
        "&MissionListType=3 HTTP/1.1\r\nHost: loganshadow.psp.online.scea.com\r\nX-SVOTitleID: 21514\r\n\r\n";
    require(rdr.feed({reinterpret_cast<const std::uint8_t*>(wire_req.data()), wire_req.size()}) ==
                SfcoHttpReader::State::Complete &&
                rdr.request().svo_title_id == 21514,
            "SfcoHttpReader parses X-SVOTitleID header");
    const auto mlist_rep = svo.handle_request(rdr.request(), 0x0a010180u, false);
    const std::string mlist_xml(mlist_rep.body.begin(), mlist_rep.body.end());
    require(mlist_xml.find("Detroit Sabotage") != std::string::npos &&
                mlist_xml.find("CO Custom Bunker") == std::string::npos,
            "MissionListGet with X-SVOTitleID: 21514 serves only sfls_missions");

    SfcoHttpRequest get_raw_ls{"GET", "/SPYWARSGPS_SVML/MissionGetRaw", "TransactionID=2&MissionID=1", "", {},
                               "loganshadow.psp.online.scea.com", 21514};
    const auto raw_meta_rep = svo.handle_request(get_raw_ls, 0x0a010180u, false);
    const std::string raw_meta_xml(raw_meta_rep.body.begin(), raw_meta_rep.body.end());
    require(raw_meta_xml.find("DownloadServlet=\"http://loganshadow.psp.online.scea.com:10070/SFLS_SVML/download_sfls\"") !=
                std::string::npos &&
                raw_meta_xml.find("download_sfls?") == std::string::npos,
            "Logan's Shadow MissionGetRaw advertises query-free /SFLS_SVML/download_sfls");

    // SVFileDownloadQueue appends ?fileID=1&fileNameBeginsWith=m000001 without X-SVOTitleID:
    SfcoHttpRequest dl_ls{"GET", "/SPYWARSGPS_SVML/download_sfls", "fileID=1&fileNameBeginsWith=m000001", "", {},
                          "loganshadow.psp.online.scea.com", 0};
    const auto dl_rep = svo.handle_request(dl_ls, 0x0a010180u, false);
    require(dl_rep.status == 200 &&
                std::string(dl_rep.body.begin(), dl_rep.body.end()) == "ENCBSFLSDETROIT1",
            "/SPYWARSGPS_SVML/download_sfls serves Logan's Shadow mission payload even without X-SVOTitleID");

    // POST finishGame score + Cell war stats and verify deduplication per (scertGameID, account_id):
    const std::string finish_body =
        "AccountID=" + std::to_string(sfls_id) +
        "&scertGameID=777&MissionID=1&PlayTime=300&CombatType=1&level=15&wins=1&losses=0"
        "&totalKills=20&deaths=4&headshots=9&revives=2"
        "&clanA=" + std::to_string(ls_cell_id) + "&clanAWins=1&clanALosses=0&clanADiscos=0";
    SfcoHttpRequest fin_req{"POST", "/SPYWARSGPS_SVML/finishGame", "", "",
                            {finish_body.begin(), finish_body.end()}, "loganshadow.psp.online.scea.com", 21514};
    require(svo.handle_request(fin_req, 0x0a010180u, false).status == 200, "finishGame POST succeeds");
    // Duplicate POST with same scertGameID=777 must not double-count!
    require(svo.handle_request(fin_req, 0x0a010180u, false).status == 200, "duplicate finishGame POST handled");

    // Also record a Combat Ops score for GabeCO so we can verify SVML leaderboard game isolation:
    const std::string co_finish =
        "AccountID=" + std::to_string(gabe_co_id) +
        "&scertGameID=888&CombatType=3&level=7&wins=3&losses=1&totalKills=42&deaths=10&headshots=11"
        "&clanA=" + std::to_string(co_cell_id) + "&clanAWins=2&clanALosses=1";
    SfcoHttpRequest co_fin_req{"POST", "/SPYWARSGPS_SVML/finishGame", "", "",
                               {co_finish.begin(), co_finish.end()}, "combatops.psp.online.scea.com", 21064};
    require(svo.handle_request(co_fin_req, 0x0a010180u, false).status == 200, "SFCO finishGame POST succeeds");

    // CellGetStatsURI returns updated Sabotage W/L for Shadow Unit:
    SfcoHttpRequest cell_stats_req{"GET", "/SPYWARSGPS_SVML/CellGetStats",
                                   "TransactionID=9&CellD=" + std::to_string(ls_cell_id), "", {},
                                   "loganshadow.psp.online.scea.com", 21514};
    const auto cs_rep = svo.handle_request(cell_stats_req, 0x0a010180u, false);
    const std::string cs_xml(cs_rep.body.begin(), cs_rep.body.end());
    require(cs_xml.find("<ClanName>Shadow Unit</ClanName>") != std::string::npos &&
                cs_xml.find("<Sabotage><PlayCount>1</PlayCount><WinCount>1</WinCount></Sabotage>") != std::string::npos,
            "CellGetStatsURI returns persisted Cell war stats");

    // Distinct SVML Community & Leaderboard pages for SFLS (21514) vs SFCO (21064):
    const auto ls_home = svo.handle_request(
        SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/home", "", "", {}, "loganshadow.psp.online.scea.com", 21514},
        0x0a010180u, false);
    const std::string ls_home_xml(ls_home.body.begin(), ls_home.body.end());
    const auto co_home = svo.handle_request(
        SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/home", "", "", {}, "combatops.psp.online.scea.com", 21064},
        0x0a010180u, false);
    const std::string co_home_xml(co_home.body.begin(), co_home.body.end());
    require(ls_home_xml.find("SYPHON FILTER: LOGAN'S SHADOW") != std::string::npos &&
                ls_home_xml.find("Detroit Sabotage") != std::string::npos &&
                ls_home_xml.find("Memory Stick") == std::string::npos &&
                ls_home_xml.find("home/leaderboard") != std::string::npos &&
                ls_home_xml.find("home/cells") != std::string::npos &&
                co_home_xml.find("COMBAT OPS PORTAL") != std::string::npos &&
                co_home_xml.find("CO Custom Bunker") != std::string::npos,
            "SVML /home renders distinct Logan's Shadow vs Combat Ops community portals");

    const auto ls_lb = svo.handle_request(
        SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/home/leaderboard", "", "", {}, "loganshadow.psp.online.scea.com", 21514},
        0x0a010180u, false);
    const std::string ls_lb_xml(ls_lb.body.begin(), ls_lb.body.end());
    const auto ls_cells_svml = svo.handle_request(
        SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/home/cells", "", "", {}, "loganshadow.psp.online.scea.com", 21514},
        0x0a010180u, false);
    const std::string ls_cells_xml(ls_cells_svml.body.begin(), ls_cells_svml.body.end());
    require(ls_lb_xml.find("LOGAN'S SHADOW // TOP AGENTS") != std::string::npos &&
                ls_lb_xml.find("[SHDW] zm1868179") != std::string::npos &&
                ls_lb_xml.find("GabeCO") == std::string::npos &&
                ls_cells_xml.find("LOGAN'S SHADOW // TOP CELLS") != std::string::npos &&
                ls_cells_xml.find("Shadow Unit") != std::string::npos &&
                ls_cells_xml.find("Combat Cell") == std::string::npos,
            "SVML /home/leaderboard and /home/cells scope agents and Cells strictly by X-SVOTitleID");

    // 3. Restart persistence: a brand-new OmegaServer reloads .stats and serves offline PlayerInfo (0x31) & GetAccountStats (0x0D)!
    OmegaServer srv2(reloaded_accts, cfg, push_frames, [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv2.sfco_missions().set_file(sfco_mpath);
    const auto reloaded_pst = srv2.psp_player_stats(sfls_id);
    require(reloaded_pst.has_value() && reloaded_pst->level == 15 && reloaded_pst->kills == 95 &&
                reloaded_pst->wins == 6 && reloaded_pst->headshots == 21 && reloaded_pst->cell_tag == "SHDW",
            "Reloaded OmegaServer combines persisted 256B AccountUpdateStats and finishGame stats without double-counting");

    srv2.on_connect(503, 0x0a010181u, ClientKind::Original);
    require(srv2.accept_original_client(503, 21514, "RT 1.13, software id 21514"), "Lian connects to restarted SFLS");
    srv2.on_frame(503, Frame{mid::sfco::SessionBegin, original_request(0x28, "s3", "")});
    std::string lian_sk = get_str(inbox[503].back().body, 0x1c, 17);
    srv2.on_frame(503, Frame{mid::GetPolicy, request::policy(lian_sk, false)});
    srv2.on_frame(503, Frame{mid::AccountLogin, request::login(lian_sk, "LianXing", "ls-pw-2")});

    auto pinfo = original_request(msize::GetAccountStats, "pi", lian_sk);
    put_i32(pinfo, 0x28, static_cast<std::int32_t>(sfls_id));
    srv2.on_frame(503, Frame{mid::PlayerInfo, pinfo});
    require(inbox[503].back().type == mid::PlayerInfoResponse &&
                get_i32(inbox[503].back().body, 0x18) == status::Success &&
                get_str(inbox[503].back().body, 0x1c, 32) == "zm1868179" &&
                get_i32(inbox[503].back().body, 0x48 + 0x00) == 0x12345678 &&
                get_i32(inbox[503].back().body, 0x48 + 0x24) == 12,
            "Offline PlayerInfo (1:0x31 -> 1:0x32) returns persisted 256B stats card across server restart");

    srv2.on_frame(503, Frame{0x0d, pinfo});
    require(inbox[503].back().type == 0x0e &&
                get_i32(inbox[503].back().body, 0x48 + 0x24) == 12,
            "GetAccountStats (1:0x0D -> 1:0x0E) also returns persisted 256B PSP stats card");

    std::filesystem::remove(acct_path);
    std::filesystem::remove(sfco_mpath);
    std::filesystem::remove(sfls_mpath);
    std::filesystem::remove(stats_path);
}

void test_psp_svo_latency_and_dme_staging_cleanup() {
    const auto tmp = std::filesystem::temp_directory_path();
    const auto mpath = tmp / "omega_test_foxhand_missions.bin";
    const auto ls_mpath = tmp / "omega_test_foxhand_sfls_missions.bin";
    std::filesystem::remove(mpath);
    std::filesystem::remove(ls_mpath);

    std::uint64_t now = 1713600000;
    AccountStore store({}, 1000);
    std::uint32_t fox_id = 0, guest_id = 0, ls_host_id = 0;
    require(store.create("FoxHand", "fox-pw-1", now, &fox_id, "sfco") == CreateResult::Created, "create FoxHand");
    require(store.create("GuestAgent", "guest-pw-1", now, &guest_id, "sfco") == CreateResult::Created, "create GuestAgent");
    require(store.create("ShadowFox", "ls-pw-1", now, &ls_host_id, "sfls") == CreateResult::Created, "create ShadowFox");

    ServerConfig cfg;
    cfg.public_ip = "127.0.0.1";
    cfg.sfco_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.sfco_dme_port = 10074;

    std::map<std::uint32_t, std::vector<Frame>> inbox;
    std::vector<std::string> svo_logs;
    OmegaServer srv(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv.sfco_missions().set_file(mpath);
    srv.sfls_missions().set_file(ls_mpath);

    SfcoMissionStore::ImportSpec spec;
    spec.owner_account = 10;
    spec.name = "FoxHand Depot";
    spec.author = "FoxHand";
    spec.theme = 2;
    spec.combat_type = 3;
    spec.featured = true;
    spec.raw_data = {'E', 'N', 'C', 'B', 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0};
    const std::int32_t mid = srv.sfco_missions().import_mission(spec);
    require(mid == 1 && !srv.sfco_missions().dirty(), "initial mission import saved cleanly");

    SfcoMissionStore::ImportSpec ls_spec = spec;
    ls_spec.name = "Canyon Retrieval";
    ls_spec.author = "Bend Studio";
    ls_spec.theme = 10;
    const std::int32_t ls_mid = srv.sfls_missions().import_mission(ls_spec);
    require(ls_mid == 1 && !srv.sfls_missions().dirty(), "initial SFLS mission import saved cleanly");

    SfcoSvoServer svo("127.0.0.1", 0x7f000001u, 10070, 0, std::nullopt, {},
                      [&](const std::string& line) { svo_logs.push_back(line); });
    svo.attach(&srv);
    int guard_calls = 0;
    svo.set_data_guard([&](const std::function<void()>& fn) {
        ++guard_calls;
        fn();
    });

    // 1. Hot SVO mission/read routes bypass data_guard_ AND defer disk writes on MissionGetRaw!
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/", "", "", {}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO start page ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/home", "", "", {}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO home ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/MissionListGet",
                                               "TransactionID=1&AccountID=10&MissionListType=3", "", {}, "127.0.0.1",
                                               21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO MissionListGet ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/MissionVoteGet",
                                               "TransactionID=2&AccountID=1&MissionID=1", "", {}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO MissionVoteGet ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/MissionGetRaw",
                                               "TransactionID=3&MissionID=1", "", {}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO MissionGetRaw ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/download",
                                               "fileID=1&fileNameBeginsWith=m000001", "", {}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200,
            "SVO download ok");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/MissionGetRaw",
                                               "TransactionID=4&MissionID=1", "", {},
                                               "loganshadow.psp.online.scea.com", 21514},
                               0x5abcee01u, false)
                    .status == 200 &&
                svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/download_sfls",
                                                   "fileID=1&fileNameBeginsWith=m000001", "", {},
                                                   "loganshadow.psp.online.scea.com", 0},
                                   0x5abcee01u, false)
                        .status == 200,
            "SFLS MissionGetRaw + download_sfls ok");
    require(guard_calls == 0, "Zero PostgreSQL data_guard_ invocations across all SFCO & SFLS SVO mission/read routes");
    require(srv.sfco_missions().dirty() && srv.sfco_missions().find_by_id(1)->downloads == 1 &&
                srv.sfls_missions().dirty() && srv.sfls_missions().find_by_id(1)->downloads == 1,
            "MissionGetRaw increments downloads in memory and marks both SFCO and SFLS stores dirty");

    {
        SfcoMissionStore on_disk_before_flush(mpath);
        on_disk_before_flush.load();
        SfcoMissionStore ls_before_flush(ls_mpath);
        ls_before_flush.load();
        require(on_disk_before_flush.find_by_id(1) && on_disk_before_flush.find_by_id(1)->downloads == 0 &&
                    ls_before_flush.find_by_id(1) && ls_before_flush.find_by_id(1)->downloads == 0,
                "MissionGetRaw does NOT synchronously rewrite SFCO or SFLS mission files on hot path");
    }
    srv.sfco_missions().flush();
    srv.sfls_missions().flush();
    require(!srv.sfco_missions().dirty() && !srv.sfls_missions().dirty(), "flush() clears dirty flags on SFCO & SFLS");
    {
        SfcoMissionStore scoped_store(mpath);
        scoped_store.load();
        require(scoped_store.find_by_id(1) && scoped_store.find_by_id(1)->downloads == 1,
                "flush() persists deferred download counter");
        require(scoped_store.increment_download(1) != nullptr && scoped_store.dirty(),
                "second increment_download marks scoped store dirty");
    }
    {
        SfcoMissionStore after_dtor(mpath);
        after_dtor.load();
        require(after_dtor.find_by_id(1) && after_dtor.find_by_id(1)->downloads == 2,
                "~SfcoMissionStore() flushes dirty download counter on scope exit");
    }

    // Auth & finishGame routes DO invoke data_guard_, and missing downloads log status=404 + peer IP:
    const std::string fin = "AccountID=" + std::to_string(fox_id) + "&scertGameID=910&wins=1&totalKills=5";
    require(svo.handle_request(SfcoHttpRequest{"POST", "/SPYWARSGPS_SVML/finishGame", "", "",
                                               {fin.begin(), fin.end()}, "127.0.0.1", 21064},
                               0x5abcee01u, false)
                    .status == 200 &&
                guard_calls == 1,
            "finishGame invokes data_guard_ once");
    require(svo.handle_request(SfcoHttpRequest{"GET", "/SPYWARSGPS_SVML/download", "fileID=999", "", {}, "127.0.0.1",
                                               21064},
                               0x5abcee01u, false)
                    .status == 404 &&
                std::any_of(svo_logs.begin(), svo_logs.end(), [](const std::string& l) {
                    return l.find("status=404") != std::string::npos && l.find("peer=90.188.238.1") != std::string::npos;
                }),
            "Failed SVO download logs status=404 and peer IP");

    // 2. CreateGame stale-staging replacement + SfcoDmeServer disconnect world cleanup (FoxHand reproduction):
    auto login_sfco = [&](std::uint32_t cid, const char* uname, const char* pw) {
        srv.on_connect(cid, 0x5abcee00u + cid, ClientKind::Original);
        require(srv.accept_original_client(cid, 21064, "RT 1.13, software id 21064"), "accept SFCO client");
        srv.on_frame(cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
        const std::string sk = get_str(inbox[cid].back().body, 0x1c, 17);
        srv.on_frame(cid, Frame{mid::GetPolicy, request::policy(sk, false)});
        srv.on_frame(cid, Frame{mid::AccountLogin, request::login(sk, uname, pw)});
        require(get_i32(inbox[cid].back().body, 0x18) == status::Success, "SFCO login ok");
        auto ch_req = original_request(0x1a, "cl", "");
        put_i32(ch_req, 0x16, 0x000a0001);
        srv.on_frame(cid, Frame{mid::ChannelListExtraInfo, ch_req});
        const std::int32_t ch_id = get_i32(inbox[cid].back().body, 0x1c);
        auto jc = original_request(0x4c, "jc", sk);
        put_i32(jc, 0x28, ch_id);
        srv.on_frame(cid, Frame{mid::JoinChannel, jc});
        require(get_i32(inbox[cid].back().body, 0x18) == status::Success, "SFCO join channel ok");
        return sk;
    };
    const std::string fox_sk = login_sfco(601, "FoxHand", "fox-pw-1");
    const std::string guest_sk = login_sfco(602, "GuestAgent", "guest-pw-1");

    auto make_cg = [&](const std::string& sk, const char* gname) {
        auto cg = original_request(0xe8, "cg", sk);
        put_i32(cg, 0x28, 21064);
        put_i32(cg, 0x2c, 2);
        put_i32(cg, 0x30, 8);
        put_str(cg, 0x38, 64, gname);
        put_i32(cg, 0xe0, 4);
        return cg;
    };

    srv.on_frame(601, Frame{mid::sfco::CreateGame, make_cg(fox_sk, "FoxHand_Room_A")});
    const auto w1 = static_cast<std::uint32_t>(get_i32(inbox[601].back().body, 0x1c));
    require(get_i32(inbox[601].back().body, 0x18) == status::Success && w1 != 0, "FoxHand creates Room A");

    // Re-hosting with a new game_name while c.world_id != 0 closes Room A and creates Room B cleanly:
    srv.on_frame(601, Frame{mid::sfco::CreateGame, make_cg(fox_sk, "FoxHand_Room_B")});
    const auto w2 = static_cast<std::uint32_t>(get_i32(inbox[601].back().body, 0x1c));
    require(get_i32(inbox[601].back().body, 0x18) == status::Success && w2 != 0 && w2 != w1 &&
                !srv.games().contains(w1) && srv.games().contains(w2),
            "CreateGame with new game_name automatically closes stale staging room and opens new room");

    // Both FoxHand (host) and GuestAgent join Room B and connect to SfcoDmeServer:
    auto jg_fox = request::join_game(fox_sk, w2, "");
    put_i32(jg_fox, 0x50, 4);
    srv.on_frame(601, Frame{mid::JoinGameRequest, jg_fox});
    require(get_i32(inbox[601].back().body, 0x18) == status::Success, "FoxHand joins Room B");

    auto jg_guest = request::join_game(guest_sk, w2, "");
    put_i32(jg_guest, 0x50, 4);
    srv.on_frame(602, Frame{mid::JoinGameRequest, jg_guest});
    require(get_i32(inbox[602].back().body, 0x18) == status::Success && srv.games().at(w2).players.size() == 2,
            "GuestAgent joins Room B");

    auto dme_rsa = std::make_shared<rtcrypto::RsaKey>();
    dme_rsa->n.fill(0);
    dme_rsa->n[0] = 1;
    dme_rsa->n[63] = 0x80;
    dme_rsa->d.fill(0);
    dme_rsa->d[0] = 1;
    SfcoDmeServer dme("127.0.0.1", 0x7f000001u, 0, 0, {dme_rsa});
    dme.set_on_player_disconnected([&](std::uint32_t wid, const std::string& sk, bool any_left) {
        srv.on_psp_dme_disconnect(wid, sk, any_left);
    });
    std::string dme_err;
    if (dme.start(&dme_err)) {
        auto connect_dme_plain = [&](TcpRawClient& cli, const std::string& sk) {
            require(cli.start_loopback(dme.tcp_port()), "DME loopback TCP start");
            const auto hello = rt_message(0x24, ExtWriter().u16(1).u16(113).u16(1).u16(1).u16(0).u32(0).bytes());
            require(cli.queue(hello, 65536), "queue DME hello");
            std::vector<std::uint8_t> rx;
            const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (rx.size() < 7 && std::chrono::steady_clock::now() < dl) {
                dme.poll(1);
                cli.poll(rx);
            }
            require(rx.size() >= 7 && rx[0] == 0x25, "DME ServerHello");
            rx.clear();
            std::vector<std::uint8_t> c00(106, 0);
            put_i32(c00, 0, static_cast<std::int32_t>(w2));
            put_i32(c00, 4, 21064);
            put_str(c00, 72, 17, sk);
            require(cli.queue(rt_message(0x00, c00), 65536), "queue DME ClientConnectTcp");
            require(cli.queue(rt_message(0x21, {}), 65536), "queue DME ClientConnectReadyTcp");
            while (rx.size() < 27 + 5 && std::chrono::steady_clock::now() < dl) {
                dme.poll(1);
                cli.poll(rx);
            }
            require(rx.size() >= 32, "DME connect + ready complete");
        };

        auto fox_dme = std::make_unique<TcpRawClient>();
        auto guest_dme = std::make_unique<TcpRawClient>();
        connect_dme_plain(*fox_dme, fox_sk);
        connect_dme_plain(*guest_dme, guest_sk);
        require(dme.has_active_clients(), "SfcoDmeServer reports active clients while staging");

        // Guest backs out of DME first -> Guest leaves w2, FoxHand's Room B stays open with 1 player:
        guest_dme.reset();
        const auto dl1 = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (srv.games().at(w2).players.size() != 1 && std::chrono::steady_clock::now() < dl1) {
            dme.poll(1);
        }
        require(srv.games().contains(w2) && srv.games().at(w2).players.size() == 1,
                "Joiner DME disconnect removes joiner while keeping host staging room alive");

        // Host (FoxHand) backs out of DME without sending EndGameReport -> Room B closes and FoxHand can host Room C!
        fox_dme.reset();
        const auto dl2 = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (srv.games().contains(w2) && std::chrono::steady_clock::now() < dl2) {
            dme.poll(1);
        }
        require(!dme.has_active_clients() && !srv.games().contains(w2),
                "Host DME disconnect closes staging world without requiring EndGameReport");

        srv.on_frame(601, Frame{mid::sfco::CreateGame, make_cg(fox_sk, "FoxHand_Room_C")});
        require(get_i32(inbox[601].back().body, 0x18) == status::Success &&
                    get_i32(inbox[601].back().body, 0x1c) > static_cast<std::int32_t>(w2),
                "FoxHand can immediately create a new game after backing out of DME staging");

        // Verify exact same CreateGame replacement + DME-disconnect staging cleanup for Logan's Shadow ("sfls", 21514):
        srv.on_connect(603, 0x5abcee03u, ClientKind::Original);
        require(srv.accept_original_client(603, 21514, "RT 1.13, software id 21514"), "accept SFLS client");
        srv.on_frame(603, Frame{mid::sfco::SessionBegin, original_request(0x28, "lsb", "")});
        const std::string ls_sk = get_str(inbox[603].back().body, 0x1c, 17);
        srv.on_frame(603, Frame{mid::GetPolicy, request::policy(ls_sk, false)});
        srv.on_frame(603, Frame{mid::AccountLogin, request::login(ls_sk, "ShadowFox", "ls-pw-1")});
        auto ls_ch_req = original_request(0x1a, "lcl", "");
        put_i32(ls_ch_req, 0x16, 0x000a0001);
        srv.on_frame(603, Frame{mid::ChannelListExtraInfo, ls_ch_req});
        const std::int32_t ls_ch_id = get_i32(inbox[603].back().body, 0x1c);
        auto ls_jc = original_request(0x4c, "ljc", ls_sk);
        put_i32(ls_jc, 0x28, ls_ch_id);
        srv.on_frame(603, Frame{mid::JoinChannel, ls_jc});

        auto make_ls_cg = [&](const char* gname) {
            auto cg = original_request(0xe8, "lcg", ls_sk);
            put_i32(cg, 0x28, 21514);
            put_i32(cg, 0x2c, 2);
            put_i32(cg, 0x30, 8);
            put_str(cg, 0x38, 64, gname);
            put_i32(cg, 0xe0, 4);
            return cg;
        };
        srv.on_frame(603, Frame{mid::sfco::CreateGame, make_ls_cg("SFLS_Staging_A")});
        const auto lsw1 = static_cast<std::uint32_t>(get_i32(inbox[603].back().body, 0x1c));
        srv.on_frame(603, Frame{mid::sfco::CreateGame, make_ls_cg("SFLS_Staging_B")});
        const auto lsw2 = static_cast<std::uint32_t>(get_i32(inbox[603].back().body, 0x1c));
        require(lsw1 != 0 && lsw2 != 0 && lsw2 != lsw1 && !srv.games().contains(lsw1) && srv.games().contains(lsw2),
                "SFLS CreateGame replaces stale staging world when hosting a new room");

        auto ls_dme = std::make_unique<TcpRawClient>();
        require(ls_dme->start_loopback(dme.tcp_port()), "SFLS DME loopback TCP start");
        require(ls_dme->queue(rt_message(0x24, ExtWriter().u16(1).u16(113).u16(1).u16(1).u16(0).u32(0).bytes()), 65536),
                "SFLS DME hello");
        std::vector<std::uint8_t> ls_rx;
        const auto ls_dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (ls_rx.size() < 7 && std::chrono::steady_clock::now() < ls_dl) {
            dme.poll(1);
            ls_dme->poll(ls_rx);
        }
        ls_rx.clear();
        std::vector<std::uint8_t> ls_c00(106, 0);
        put_i32(ls_c00, 0, static_cast<std::int32_t>(lsw2));
        put_i32(ls_c00, 4, 21514);
        put_str(ls_c00, 72, 17, ls_sk);
        require(ls_dme->queue(rt_message(0x00, ls_c00), 65536), "SFLS DME ClientConnectTcp");
        require(ls_dme->queue(rt_message(0x21, {}), 65536), "SFLS DME ClientConnectReadyTcp");
        while (ls_rx.size() < 32 && std::chrono::steady_clock::now() < ls_dl) {
            dme.poll(1);
            ls_dme->poll(ls_rx);
        }
        ls_dme.reset();
        const auto ls_dl2 = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (srv.games().contains(lsw2) && std::chrono::steady_clock::now() < ls_dl2) {
            dme.poll(1);
        }
        require(!srv.games().contains(lsw2), "SFLS host DME disconnect closes staging world");
        srv.on_frame(603, Frame{mid::sfco::CreateGame, make_ls_cg("SFLS_Staging_C")});
        require(get_i32(inbox[603].back().body, 0x18) == status::Success,
                "SFLS host can immediately create a new game after backing out of DME staging");
    }

    std::filesystem::remove(mpath);
    std::filesystem::remove(ls_mpath);
    std::filesystem::remove(std::filesystem::path(mpath.string() + ".stats"));
}

void test_psp_live_hardware_bugfixes() {
    AccountStore accounts({}, 1000);

    // Verify legacy 'game_id == "all"' accounts are NEVER shared across separate_users games
    // and never block registering the same username in sfco, sfls, or sfdm:
    std::uint32_t legacy_all_id = 0;
    require(accounts.create("zm1231", "pw-all-only", 100, &legacy_all_id, "all") == CreateResult::Created,
            "create legacy 'all' account (maps to sfos only)");
    require(!accounts.find(legacy_all_id)->can_access_game("sfco", true) &&
                !accounts.find(legacy_all_id)->can_access_game("sfls", true) &&
                !accounts.find(legacy_all_id)->can_access_game("sfdm", true) &&
                accounts.find("zm1231", "sfco") == nullptr &&
                accounts.find("zm1231", "sfls") == nullptr &&
                accounts.find("zm1231", "sfdm") == nullptr,
            "game_id == 'all' cannot access sfco/sfls/sfdm and is invisible in those scopes");
    std::uint32_t co_peer_id = 0;
    require(accounts.create("SFCOTEST", "pw1234", 100, &co_peer_id, "sfco") == CreateResult::Created,
            "create sfco account");
    std::uint32_t ls_peer_id = 0;
    require(accounts.create("SFLSTEST", "pw1234", 100, &ls_peer_id, "sfls") == CreateResult::Created,
            "create sfls account");

    const auto tmp_dir = std::filesystem::temp_directory_path();
    const auto ls_mpath = tmp_dir / "omega_sfls_35_missions_test.bin";
    std::filesystem::remove(ls_mpath);

    // Seed 35 official Logan's Shadow missions (7 maps x 5 modes, valid themes {3,6,8,9,10,11,12}):
    {
        SfcoMissionStore seed(ls_mpath);
        static constexpr std::int32_t kThemes[7] = {3, 6, 8, 9, 10, 11, 12};
        for (int i = 0; i < 35; ++i) {
            SfcoMissionStore::ImportSpec sp;
            sp.owner_account = 10;
            sp.name = "LS Official Map " + std::to_string(i + 1);
            sp.author = "Bend Studio";
            sp.theme = kThemes[i % 7];
            sp.combat_type = i % 5;
            sp.featured = true;
            sp.newest = true;
            sp.raw_data.assign(64, static_cast<std::uint8_t>(0x30 + i));
            require(seed.import_mission(std::move(sp)) > 0, "seed 35 official SFLS missions");
        }
        require(seed.get_list(10, 0).size() == 35 && seed.get_list(10, 3).size() == 35 &&
                    seed.get_list(12, 2).size() == 35,
                "SfcoMissionStore list_add retains all 35 official SFLS missions in (10, 0), (10, 3), and (12, 2)");
        // Simulate a legacy .bin saved before (10, 0) was populated to verify load() backfills (10, 0):
        for (std::int32_t mid = 1; mid <= 35; ++mid) seed.list_remove(10, 0, mid);
        require(seed.get_list(10, 0).empty(), "cleared (10, 0) to simulate pre-fix mission store");
    }

    ServerConfig cfg;
    cfg.port = 10078;
    cfg.sfco_port = 10071;
    cfg.sfco_start_port = 10070;
    cfg.sfco_dme_port = 10074;
    cfg.public_ip = "40.117.248.140";

    std::map<std::uint32_t, std::vector<Frame>> inbox;
    std::vector<std::string> server_logs;
    std::uint64_t now = 5000;
    OmegaServer srv(
        accounts, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {},
        [&](const std::string& ln) { server_logs.push_back(ln); },
        [&] { return now; });
    srv.sfls_missions().set_file(ls_mpath);
    srv.sfls_missions().load();

    // Verify 'game_id == "all"' cannot log into sfco (21064), sfls (21514), or sfdm (20214),
    // and that registering 'zm1231' independently in each of those 3 games succeeds:
    std::uint32_t co_zm_id = 0, ls_zm_id = 0, dm_zm_id = 0;
    {
        for (const auto [cid, app] : {std::pair{690u, 21064}, std::pair{691u, 21514}, std::pair{692u, 20214}}) {
            srv.on_connect(cid, 0x6279e880u + cid, ClientKind::Original);
            require(srv.accept_original_client(cid, app, "RT 1.13"), "accept PSP probe client");
            if (app == 20214) {
                auto sb = original_request(msize::MediusSessionBegin, "sb", "");
                put_i32(sb, 0x18, 1);
                srv.on_frame(cid, Frame{mid::MediusSessionBegin, sb});
            } else {
                srv.on_frame(cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
            }
            const std::string sk = get_str(inbox[cid].back().body, 0x1c, 17);
            srv.on_frame(cid, Frame{mid::GetPolicy, request::policy(sk, false)});
            srv.on_frame(cid, Frame{mid::AccountLogin, request::login(sk, "zm1231", "pw-all-only")});
            require(get_i32(inbox[cid].back().body, 0x18) == status::AccountNotFound,
                    "game_id == 'all' rejected on PSP login with AccountNotFound");
            srv.on_frame(cid, Frame{mid::AccountRegistration, request::registration(sk, "zm1231", "pw1234")});
            require(get_i32(inbox[cid].back().body, 0x18) == status::Success,
                    "game_id == 'all' does not block registering zm1231 in sfco/sfls/sfdm");
            const auto new_id = static_cast<std::uint32_t>(get_i32(inbox[cid].back().body, 0x1c));
            if (app == 21064) co_zm_id = new_id;
            else if (app == 21514) ls_zm_id = new_id;
            else dm_zm_id = new_id;
            srv.on_disconnect(cid);
        }
        require(co_zm_id != legacy_all_id && ls_zm_id != co_zm_id && dm_zm_id != ls_zm_id && dm_zm_id != co_zm_id,
                "Distinct per-game account IDs allocated for zm1231 across all/sfco/sfls/sfdm");
    }

    auto login_psp = [&](std::uint32_t cid, std::uint32_t ip, std::int32_t app_id, const std::string& user) {
        srv.on_connect(cid, ip, ClientKind::Original);
        require(srv.accept_original_client(cid, app_id, "RT 1.13"), "accept PSP client");
        srv.on_frame(cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
        const std::string sk = get_str(inbox[cid].back().body, 0x1c, 17);
        srv.on_frame(cid, Frame{mid::GetPolicy, request::policy(sk, false)});
        srv.on_frame(cid, Frame{mid::AccountLogin, request::login(sk, user, "pw1234")});
        require(get_i32(inbox[cid].back().body, 0x18) == status::Success, "PSP login succeeds");
        return sk;
    };

    // 1. Bug 2 + Bug 5: SFCOTEST logs in first and joins channel; zm1231 (sfco) logs in second (not yet in channel) ->
    // SFCOTEST's ChannelListExtraInfo & LobbyWorldPlayerList immediately reflect 2 online players!
    const std::string sfco_p1_sk = login_psp(701, 0x6279e897u, 21064, "SFCOTEST");
    auto page = original_request(0x1a, "pg", "");
    put_i32(page, 0x16, 0x000a0001);
    srv.on_frame(701, Frame{mid::ChannelListExtraInfo, page});
    const std::int32_t co_ch = get_i32(inbox[701].back().body, 0x1c);
    auto jch = original_request(0x4c, "jc", sfco_p1_sk);
    put_i32(jch, 0x28, co_ch);
    srv.on_frame(701, Frame{mid::JoinChannel, jch});
    require(get_i32(inbox[701].back().body, 0x18) == status::Success, "SFCOTEST joined Combat Ops channel");

    const std::string sfco_p2_sk = login_psp(702, 0x6279e898u, 21064, "zm1231");
    srv.on_frame(701, Frame{mid::ChannelListExtraInfo, page});
    require(inbox[701].back().body[0x20] == 2,
            "ChannelListExtraInfo immediately reports 2 online Combat Ops players before Player 2 joins channel");
    auto plist_req = original_request(0x2c, "pl", sfco_p1_sk);
    put_i32(plist_req, 0x28, co_ch);
    inbox[701].clear();
    srv.on_frame(701, Frame{mid::LobbyWorldPlayerList, plist_req});
    require(inbox[701].size() == 2 && inbox[701].back().body[0x148] == 1,
            "LobbyWorldPlayerList includes newly logged-in Combat Ops player immediately");

    // Join channel for zm1231 and host a staging game:
    auto jch2 = original_request(0x4c, "jc2", sfco_p2_sk);
    put_i32(jch2, 0x28, co_ch);
    srv.on_frame(702, Frame{mid::JoinChannel, jch2});

    // 2. Bug 1: Hosted staging game reports WorldStatus == 1 (kWorldStaging, NOT 2!) and matches SetGameListFilter(field=10, channel_id)!
    auto cg = original_request(0xe8, "cg", sfco_p2_sk);
    put_i32(cg, 0x28, 21064);
    put_i32(cg, 0x2c, 1);
    put_i32(cg, 0x30, 8);
    put_str(cg, 0x38, 64, "zm1231_Staging_Test");
    put_i32(cg, 0xb8, 0);  // skill_level = 0 (distinct from co_ch!)
    put_i32(cg, 0xe0, 4);
    srv.on_frame(702, Frame{mid::sfco::CreateGame, cg});
    const std::int32_t world_id = get_i32(inbox[702].back().body, 0x1c);
    require(world_id > 0, "zm1231 hosted Combat Ops staging room");

    // Set lobby channel filter (4:0x33 field=10, mask=0, op=2, value=co_ch) just like 0x4e35d4 in LS_PVP.PRX:
    auto flt_ch = original_request(0x28, "fch", "");
    put_i32(flt_ch, 0x18, 10);
    put_i32(flt_ch, 0x1c, 0);
    put_i32(flt_ch, 0x20, 2);
    put_i32(flt_ch, 0x24, co_ch);
    srv.on_frame(701, Frame{mid::sfco::SetGameListFilter, flt_ch});
    const std::int32_t fid = get_i32(inbox[701].back().body, 0x1c);
    require(get_i32(inbox[701].back().body, 0x18) == status::Success && fid >= 1,
            "SetGameListFilter0 returns assigned FilterID");

    inbox[701].clear();
    srv.on_frame(701, Frame{mid::sfco::Games, page});
    require(inbox[701].size() == 1 &&
                get_i32(inbox[701].back().body, 0x18) == status::Success &&
                get_i32(inbox[701].back().body, 0x1c) == world_id &&
                get_i32(inbox[701].back().body, 0x58) == kWorldStaging,
            "GamesResponse returns WorldStatus=1 (kWorldStaging) and matches field=10 channel filter");

    auto ginfo_req = original_request(0x2c, "gi", sfco_p1_sk);
    put_i32(ginfo_req, 0x28, world_id);
    srv.on_frame(701, Frame{mid::sfco::GameInfo, ginfo_req});
    require(get_i32(inbox[701].back().body, 0x198) == kWorldStaging,
            "GameInfoResponse returns WorldStatus=1 while in staging");

    // ClearGameListFilter0 (4:0x31 -> 4:0x32, 0x1c bytes):
    auto cflt0 = original_request(0x1c, "cf0", "");
    put_i32(cflt0, 0x18, fid);
    srv.on_frame(701, Frame{mid::sfco::ClearGameListFilter, cflt0});
    require(inbox[701].back().type == mid::sfco::ClearGameListFilterResponse &&
                inbox[701].back().body.size() == 0x1c &&
                get_i32(inbox[701].back().body, 0x18) == status::Success,
            "ClearGameListFilter0 (4:0x31 -> 4:0x32) clears filter cleanly");

    // 3. Bug 3: SFCOTEST invites sfco account zm1231 (id=co_zm_id) via BuddyGetPermission (4:0x63 -> 4:0x64),
    //    while inviting cross-game legacy_all_id is rejected:
    {
        auto bp_bad = original_request(0x30, "bpbad", sfco_p1_sk);
        put_i32(bp_bad, 0x28, static_cast<std::int32_t>(legacy_all_id));
        put_i32(bp_bad, 0x2c, 1);
        srv.on_frame(701, Frame{mid::sfco::BuddyGetPermission, bp_bad});
        require(get_i32(inbox[701].back().body, 0x18) == status::AccountNotFound,
                "BuddyGetPermission rejects cross-game 'all' account");
    }
    inbox[702].clear();
    auto bp = original_request(0x30, "bp61", sfco_p1_sk);
    put_i32(bp, 0x28, static_cast<std::int32_t>(co_zm_id));
    put_i32(bp, 0x2c, 1);
    srv.on_frame(701, Frame{mid::sfco::BuddyGetPermission, bp});
    require(inbox[701].back().type == mid::sfco::BuddyGetPermissionResponse &&
                get_i32(inbox[701].back().body, 0x18) == status::Success &&
                static_cast<std::uint32_t>(get_i32(inbox[701].back().body, 0x1c)) == co_zm_id &&
                get_str(inbox[701].back().body, 0x20, 32) == "zm1231",
            "BuddyGetPermission succeeds for sfco-scoped account with StatusCode=0 at +0x18 and AccountID at +0x1c");
    require(!inbox[702].empty() && inbox[702].back().type == mid::AddToBuddyListFwdConfirmation,
            "Online sfco account receives live 4:0x06 AddToBuddyListFwdConfirmation");

    // Disconnect zm1231 from Combat Ops and connect zm1231 (sfls account ls_zm_id) on Logan's Shadow from Vita IP 0x6279e899:
    srv.on_disconnect(702);
    server_logs.clear();
    const std::string sfls_sk = login_psp(703, 0x6279e899u, 21514, "zm1231");
    (void)sfls_sk;
    require(std::any_of(server_logs.begin(), server_logs.end(), [](const std::string& ln) {
                return ln.find("login: zm1231") != std::string::npos &&
                       ln.find("Logan's Shadow)") != std::string::npos;
            }),
            "finish_login logs 'Logan's Shadow' instead of 'ps2'");

    // 4 & 5. Bug 4 + Bug 5: Logan's Shadow SVO with raw IP Host: 40.117.248.140 and NO X-SVOTitleID!
    SfcoSvoServer svo("40.117.248.140", 0x7f000001u, 10070, 10072, std::nullopt);
    svo.attach(&srv);

    SfcoHttpRequest start_req;
    start_req.method = "GET";
    start_req.path = "/SPYWARSGPS_SVML/";
    start_req.host = "40.117.248.140";
    const auto start_rep = svo.handle_request(start_req, 0x6279e899u, false);
    const std::string start_svml(start_rep.body.begin(), start_rep.body.end());
    require(start_rep.status == 200 &&
                start_svml.find("/SFLS_SVML/home\"") != std::string::npos &&
                start_svml.find("/SFLS_SVML/MissionListGet\"") != std::string::npos &&
                start_svml.find("/SFLS_SVML/MissionListGetPopular\"") != std::string::npos,
            "SFLS start page resolves game=sfls from active Medius peer_ip and emits /SFLS_SVML/ URIs");

    // loginEncryptedURI with sfls account zm1231 records sfls session game:
    SfcoHttpRequest enc_login;
    enc_login.method = "POST";
    enc_login.path = "/SFLS_SVML/login";
    enc_login.host = "40.117.248.140";
    const std::string form_body = "userName=zm1231&passWord=pw1234&userContext=7";
    enc_login.body.assign(form_body.begin(), form_body.end());
    const auto login_rep = svo.handle_request(enc_login, 0x6279e899u, true);
    require(login_rep.status == 200 && !login_rep.set_cookie.empty(),
            "SFLS loginEncryptedURI authenticates sfls account on /SFLS_SVML/login");
    const std::string sid_cookie = login_rep.set_cookie.substr(0, login_rep.set_cookie.find(';'));

    // Community home page (both via /SFLS_SVML/home and legacy /SPYWARSGPS_SVML/home + cookie) renders pure ASCII SFLS portal!
    for (const char* hpath : {"/SFLS_SVML/home", "/SPYWARSGPS_SVML/home"}) {
        SfcoHttpRequest home_req;
        home_req.method = "GET";
        home_req.path = hpath;
        home_req.host = "40.117.248.140";
        home_req.cookie = sid_cookie;
        const auto home_rep = svo.handle_request(home_req, 0x6279e899u, false);
        const std::string home_svml(home_rep.body.begin(), home_rep.body.end());
        require(home_rep.status == 200 &&
                    home_svml.find("LOGAN'S SHADOW") != std::string::npos &&
                    home_svml.find("COMBAT OPS PORTAL") == std::string::npos &&
                    home_svml.find("/SFLS_SVML/home/leaderboard") != std::string::npos &&
                    std::all_of(home_svml.begin(), home_svml.end(),
                                [](unsigned char ch) { return ch == '\n' || ch == '\r' || ch == '\t' || (ch >= 0x20 && ch < 0x7f); }),
                "SFLS Community SVML serves Logan's Shadow portal in pure 7-bit ASCII");
    }

    // Exact LS_PVP.PRX (0x1774ec / 0x729e8 IsEntitledToMission) official list request:
    // GET /SFLS_SVML/MissionListGet?TransactionID=0&AccountID=10&MissionListType=0 -> all 35 missions!
    {
        SfcoHttpRequest off_req;
        off_req.method = "GET";
        off_req.path = "/SFLS_SVML/MissionListGet";
        off_req.query = "TransactionID=0&AccountID=10&MissionListType=0";
        off_req.host = "40.117.248.140";
        const auto off_rep = svo.handle_request(off_req, 0x6279e899u, false);
        const std::string off_xml(off_rep.body.begin(), off_rep.body.end());
        std::size_t off_count = 0;
        for (std::size_t pos = 0; (pos = off_xml.find("<Mission>", pos)) != std::string::npos; pos += 9) ++off_count;
        require(off_rep.status == 200 && off_count == 35,
                "SFLS MissionListGet(AccountID=10, MissionListType=0) returns all 35 official missions for Host Game & IsEntitledToMission");
    }

    // Cookie-less cMissionServer MissionListGet(type=3) and MissionListGetPopular(Size=25) with Host: 40.117.248.140 return all 35 missions!
    SfcoHttpRequest mlist_req;
    mlist_req.method = "GET";
    mlist_req.path = "/SFLS_SVML/MissionListGet";
    mlist_req.query = "TransactionID=1&AccountID=" + std::to_string(ls_zm_id) + "&MissionListType=3";
    mlist_req.host = "40.117.248.140";
    const auto mlist_rep = svo.handle_request(mlist_req, 0x6279e899u, false);
    const std::string mlist_xml(mlist_rep.body.begin(), mlist_rep.body.end());
    std::size_t mcount = 0;
    for (std::size_t pos = 0; (pos = mlist_xml.find("<Mission>", pos)) != std::string::npos; pos += 9) ++mcount;
    require(mlist_rep.status == 200 && mcount == 35,
            "SFLS MissionListGet(type=3) returns all 35 official Logan's Shadow missions");

    SfcoHttpRequest mpop_req;
    mpop_req.method = "GET";
    mpop_req.path = "/SPYWARSGPS_SVML/MissionListGetPopular";
    mpop_req.query = "TransactionID=2&Size=25&AccountID=" + std::to_string(ls_zm_id);
    mpop_req.host = "40.117.248.140";
    const auto mpop_rep = svo.handle_request(mpop_req, 0x6279e899u, false);
    const std::string mpop_xml(mpop_rep.body.begin(), mpop_rep.body.end());
    std::size_t pop_count = 0;
    for (std::size_t pos = 0; (pos = mpop_xml.find("<Mission>", pos)) != std::string::npos; pos += 9) ++pop_count;
    require(mpop_rep.status == 200 && pop_count == 35,
            "Cookie-less SFLS MissionListGetPopular(Size=25) resolves game=sfls and returns all 35 missions");

    std::filesystem::remove(ls_mpath);
}

void test_psp_dme_match_launch_and_buddy_status() {
    using namespace sec_test;
    const auto key_srv = rtcrypto::parse_rsa_key(kServerKeyText);
    const auto key_p0 = rtcrypto::parse_rsa_key(kClientKeyText);
    const auto key_p1 = rtcrypto::parse_rsa_key(kServerKeyText);

    auto make_synth_der_cert = [](const rtcrypto::Block& n_le, std::string_view label) {
        std::vector<std::uint8_t> inner;
        inner.insert(inner.end(), label.begin(), label.end());
        inner.push_back(0x02);
        inner.push_back(0x41);
        inner.push_back(0x00);
        for (std::size_t i = 0; i < rtcrypto::kBlock; ++i) inner.push_back(n_le[rtcrypto::kBlock - 1 - i]);
        inner.insert(inner.end(), {0x02, 0x03, 0x00, 0x00, 0x11});
        while (inner.size() < 260) inner.push_back(0x05);
        std::vector<std::uint8_t> tbs = {0x30, 0x82, static_cast<std::uint8_t>(inner.size() >> 8),
                                         static_cast<std::uint8_t>(inner.size() & 0xff)};
        tbs.insert(tbs.end(), inner.begin(), inner.end());
        std::vector<std::uint8_t> outer = {0x30, 0x82, static_cast<std::uint8_t>(tbs.size() >> 8),
                                           static_cast<std::uint8_t>(tbs.size() & 0xff)};
        outer.insert(outer.end(), tbs.begin(), tbs.end());
        return outer;
    };
    const auto cert_sfls = make_synth_der_cert(key_srv.n, "Logan Shadow SCEA PSP 21514");

    // 1. Verify non-JIP WorldReport(ws = kWorldClosed = 3) preserves active PSP match world while hiding it from
    //    lobby browsers and blocking late joiners, then closes cleanly on EndGameReport.
    {
        AccountStore store;
        ServerConfig cfg;
        cfg.public_ip = "40.117.248.140";
        cfg.sfco_port = 10071;
        cfg.sfco_dme_port = 10074;
        std::uint64_t now = 1713400000;
        std::map<std::uint32_t, std::vector<Frame>> inbox;
        OmegaServer srv(
            store, cfg,
            [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
                FrameReader fr;
                fr.feed(bytes);
                while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
            },
            [](std::uint32_t) {}, nullptr, [&] { return now; });

        std::uint32_t ch_id = 0;
        auto connect_ls = [&](std::uint32_t cid, std::uint32_t ip, const char* user) {
            srv.on_connect(cid, ip, ClientKind::Original);
            require(srv.accept_original_client(cid, 21514, "RT 1.13"), "accept SFLS player");
            srv.on_frame(cid, Frame{mid::sfco::SessionBegin, original_request(0x28, "sb", "")});
            const std::string sk = get_str(inbox[cid].back().body, 0x1c, 17);
            auto reg = original_request(0x6c, "rg", sk);
            put_i32(reg, 0x28, 0);
            put_str(reg, 0x2c, 32, user);
            put_str(reg, 0x4c, 32, "pw");
            srv.on_frame(cid, Frame{mid::AccountRegistration, reg});
            srv.on_frame(cid, Frame{mid::GetPolicy, request::policy(sk, false)});
            srv.on_frame(cid, Frame{mid::AccountLogin, request::login(sk, user, "pw")});
            if (ch_id == 0) {
                auto cl = original_request(0x1a, "cl", "");
                put_i32(cl, 0x16, 0x000a0001);
                srv.on_frame(cid, Frame{mid::ChannelListExtraInfo, cl});
                ch_id = static_cast<std::uint32_t>(get_i32(inbox[cid].back().body, 0x1c));
            }
            auto jc = original_request(0x4c, "jc", sk);
            put_i32(jc, 0x28, static_cast<std::int32_t>(ch_id));
            srv.on_frame(cid, Frame{mid::JoinChannel, jc});
            return sk;
        };

        const std::string host_sk = connect_ls(801, 0x0a010101u, "HostVita");
        const std::string join_sk = connect_ls(802, 0x0a010102u, "JoinPsp");
        const std::string late_sk = connect_ls(803, 0x0a010103u, "LatePsp");

        std::vector<std::uint8_t> cg(0xe8, 0);
        put_str(cg, 0x00, 21, "cg");
        put_str(cg, 0x15, 17, host_sk);
        put_i32(cg, 0x28, 21514);
        put_i32(cg, 0x2c, 2);
        put_i32(cg, 0x30, 8);
        put_i32(cg, 0x34, 1);
        put_str(cg, 0x38, 64, "NonJipMatch");
        put_i32(cg, 0xc4, (3 << 22) | 1);
        put_i32(cg, 0xe0, 4);
        srv.on_frame(801, Frame{mid::sfco::CreateGame, cg});
        const auto world_id = static_cast<std::uint32_t>(get_i32(inbox[801].back().body, 0x1c));
        require(world_id > 0 && srv.games().contains(world_id), "SFLS room created");

        auto jg = request::join_game(join_sk, world_id, "");
        put_i32(jg, 0x50, 4);
        srv.on_frame(802, Frame{mid::JoinGameRequest, jg});
        require(get_i32(inbox[802].back().body, 0x18) == status::Success &&
                    srv.games().at(world_id).players.size() == 2,
                "JoinPsp joins staging room");

        // Host launches non-JIP match -> sends Medius 1072 (4:0x30 WorldReport) with ws = kWorldClosed (3)!
        std::vector<std::uint8_t> wr(0x180, 0);
        put_i32(wr, 0x00, static_cast<std::int32_t>(world_id));
        put_str(wr, 0x08, 64, "NonJipMatch");
        put_i32(wr, 0x17c, 3);  // kWorldClosed
        srv.on_frame(801, Frame{mid::sfco::WorldReport, wr});

        require(srv.games().contains(world_id) &&
                    srv.games().at(world_id).world_status == 3 &&
                    srv.games().at(world_id).in_progress &&
                    srv.games().at(world_id).players.size() == 2,
                "WorldReport(ws=3) keeps active PSP match world and both players alive");

        // Lobby browser (GamesResponse 4:0x38) hides closed non-JIP match and JoinGame rejects late joiner:
        auto gl = original_request(0x1a, "gl", "");
        gl[0x16] = 1;
        gl[0x18] = 50;
        srv.on_frame(803, Frame{mid::sfco::Games, gl});
        require(get_i32(inbox[803].back().body, 0x18) != status::Success,
                "Closed non-JIP match is hidden from lobby GamesResponse");

        auto late_jg = request::join_game(late_sk, world_id, "");
        put_i32(late_jg, 0x50, 4);
        srv.on_frame(803, Frame{mid::JoinGameRequest, late_jg});
        require(get_i32(inbox[803].back().body, 0x18) == status::RequestDenied,
                "JoinGame rejects late joiner while match world_status == kWorldClosed");

        // Returning to staging (ws = 1) re-opens the room, and EndGameReport closes it cleanly:
        put_i32(wr, 0x17c, 1);
        srv.on_frame(801, Frame{mid::sfco::WorldReport, wr});
        require(srv.games().at(world_id).world_status == 1 && !srv.games().at(world_id).in_progress,
                "WorldReport(ws=1) returns room to staging and clears in_progress");

        std::vector<std::uint8_t> egr(0x7c, 0);
        put_str(egr, 0x00, 17, host_sk);
        put_i32(egr, 0x14, static_cast<std::int32_t>(world_id));
        srv.on_frame(801, Frame{mid::EndGameReport, egr});
        require(!srv.games().contains(world_id), "Host EndGameReport closes PSP world");
    }

    // 2. Full 2-player SCE-RT 3.02 DME simulation:
    //    - Bidirectional ServerConnectNotify (0x08) after ServerConnectComplete (0x1a)
    //    - Peer key exchange (0x9B RSA + session-encrypted)
    //    - Encrypted QoS AppBroadcast (0xB2, skip=1), QoS AppSingle (0xB3, skip=3 [u8 qos][u16 dst_pid]),
    //      QoS AppList (0xB4, skip=1+hdr), and encrypted MultiApp (0xBB) on BOTH TCP and Aux UDP!
    {
        SfcoDmeServer dme("127.0.0.1", 0x7f000001u, 0, 0, {std::make_shared<rtcrypto::RsaKey>(key_srv)});
        std::string err;
        require(dme.start(&err), "Start SfcoDmeServer for 2-player QoS + MultiApp test");
        std::atomic<bool> stop_dme{false};
        std::thread dme_thread([&] {
            while (!stop_dme) dme.poll(1);
        });
        struct JoinGuard {
            std::atomic<bool>& stop;
            std::thread& t;
            ~JoinGuard() {
                stop = true;
                if (t.joinable()) t.join();
            }
        } guard{stop_dme, dme_thread};

        auto make_cert_hello = [](std::span<const std::uint8_t> der) {
            ExtWriter w;
            w.u16(1).u16(113).u16(1).u16(1).u16(static_cast<std::uint16_t>(der.size()));
            for (std::uint8_t b : der) w.u8(b);
            w.u32(0);
            return rt_message(0x24, w.bytes());
        };

        // Exact SCE-RT 3.02 client frame sealer (0x52b0ec..0x52b31c): leaves `plain_skip` header bytes unencrypted
        // immediately after the 4-byte rt_hash and encrypts only `payload.subspan(plain_skip)` under `rc_key`.
        auto seal_client_rt_skip = [](std::uint8_t base_type, std::span<const std::uint8_t> payload,
                                      std::size_t plain_skip, const rtcrypto::Block& rc_key) {
            std::vector<std::uint8_t> body(payload.begin(), payload.end());
            std::span<std::uint8_t> sub(body.data() + plain_skip, body.size() - plain_skip);
            const std::uint32_t h = rtcrypto::rt_hash(sub, rtcrypto::kCtxClientSession);
            if (!sub.empty()) rtcrypto::rc_encrypt(rc_key, h, sub);
            std::vector<std::uint8_t> wire(3 + 4 + body.size());
            wire[0] = static_cast<std::uint8_t>(base_type | rtmsg::kEncrypted);
            wire[1] = static_cast<std::uint8_t>(body.size() & 0xffu);
            wire[2] = static_cast<std::uint8_t>((body.size() >> 8) & 0xffu);
            wire[3] = static_cast<std::uint8_t>(h);
            wire[4] = static_cast<std::uint8_t>(h >> 8);
            wire[5] = static_cast<std::uint8_t>(h >> 16);
            wire[6] = static_cast<std::uint8_t>(h >> 24);
            std::copy(body.begin(), body.end(), wire.begin() + 7);
            return wire;
        };

        auto decrypt_server_app_single = [](std::span<const std::uint8_t> wire, const rtcrypto::Block& target_rc,
                                            std::uint16_t* sender_pid_out) {
            require(wire.size() >= 9 && wire[0] == 0x83, "Server relays app frame as 0x83");
            const std::uint16_t len = static_cast<std::uint16_t>(wire[1] | (static_cast<std::uint16_t>(wire[2]) << 8));
            require(wire.size() == static_cast<std::size_t>(3 + 4 + len) && len >= 2, "0x83 length matches");
            const std::uint32_t h = wire[3] | (static_cast<std::uint32_t>(wire[4]) << 8) |
                                    (static_cast<std::uint32_t>(wire[5]) << 16) |
                                    (static_cast<std::uint32_t>(wire[6]) << 24);
            *sender_pid_out = static_cast<std::uint16_t>(wire[7] | (static_cast<std::uint16_t>(wire[8]) << 8));
            std::vector<std::uint8_t> app(wire.begin() + 9, wire.end());
            if (!app.empty()) rtcrypto::rc_decrypt(target_rc, h, app);
            require(rtcrypto::rt_hash(app, rtcrypto::kCtxClientSession) == h, "0x83 rt_hash verifies cleanly");
            return app;
        };

        struct DmeClientSim {
            TcpRawClient tcp;
            UdpSocket udp;
            rtcrypto::Block rc{};
            std::uint16_t pid = 0;
            std::uint16_t srv_udp = 0;
            std::vector<std::uint8_t> rx_buf;

            void send_tcp(std::span<const std::uint8_t> bytes) {
                require(tcp.queue(bytes, 65536), "DME sim queue TCP");
                tcp.poll(rx_buf);
            }

            void pump_bytes(std::size_t min_bytes, DmeClientSim* peer = nullptr) {
                const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                while (rx_buf.size() < min_bytes && std::chrono::steady_clock::now() < dl) {
                    if (peer) peer->tcp.poll(peer->rx_buf);
                    tcp.poll(rx_buf);
                    if (rx_buf.size() < min_bytes) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }

            std::vector<std::uint8_t> pop_one_frame(DmeClientSim* peer = nullptr) {
                pump_bytes(3, peer);
                require(rx_buf.size() >= 3, "TCP frame header available");
                const std::uint8_t t = rx_buf[0];
                const std::uint16_t l = static_cast<std::uint16_t>(rx_buf[1] | (static_cast<std::uint16_t>(rx_buf[2]) << 8));
                const std::size_t total = 3 + l + (((t & rtmsg::kEncrypted) && l != 0) ? 4u : 0u);
                pump_bytes(total, peer);
                require(rx_buf.size() >= total, "TCP full frame available");
                std::vector<std::uint8_t> out(rx_buf.begin(), rx_buf.begin() + static_cast<std::ptrdiff_t>(total));
                rx_buf.erase(rx_buf.begin(), rx_buf.begin() + static_cast<std::ptrdiff_t>(total));
                return out;
            }
        };

        auto connect_sim = [&](DmeClientSim& cli, const rtcrypto::RsaKey& client_rsa, const char* skey) {
            require(cli.tcp.start_loopback(dme.tcp_port()), "DME sim TCP start");
            require(cli.udp.open(0x7f000001u, 0, &err), "DME sim UDP open");
            require(cli.tcp.queue(make_cert_hello(cert_sfls), 65536), "DME sim hello");
            const auto sh = cli.pop_one_frame();
            require(sh == std::vector<std::uint8_t>{0x25, 4, 0, 113, 0, 1, 0}, "DME sim ServerHello");

            rtcrypto::Block dummy{};
            dummy.fill(0x33);
            require(cli.tcp.queue(
                        encrypted_message(0x12, {client_rsa.n.begin(), client_rsa.n.end()}, 7, dummy, &key_srv.n),
                        65536),
                    "DME sim 0x12");
            const auto k93 = cli.pop_one_frame();
            require(k93.size() == 71 && k93[0] == 0x93, "DME sim 0x93");
            std::vector<std::uint8_t> dec(k93.begin() + 7, k93.end());
            rtcrypto::rsa_decrypt(client_rsa, dec);
            std::copy_n(dec.begin(), 64, cli.rc.begin());

            std::vector<std::uint8_t> c15(106, 0);
            put_i32(c15, 0, 42);
            put_i32(c15, 4, 21514);
            put_str(c15, 72, 17, skey);
            require(cli.tcp.queue(encrypted_message(0x15, c15, 3, cli.rc), 65536), "DME sim 0x15");
            const auto f07 = open_messages(cli.pop_one_frame(), cli.rc);
            const auto f18 = open_messages(cli.pop_one_frame(), cli.rc);
            require(f07.size() == 1 && f07[0].type == 0x07 && f18.size() == 1 && f18[0].type == 0x18,
                    "DME sim 0x07 + 0x18");
            cli.pid = static_cast<std::uint16_t>(f07[0].data[0] | (f07[0].data[1] << 8));
            cli.srv_udp = static_cast<std::uint16_t>(f18[0].data[16] | (f18[0].data[17] << 8));

            std::vector<std::uint8_t> c16(32, 0);
            put_i32(c16, 0, 42);
            put_i32(c16, 4, 21514);
            cli.udp.send_to(0x7f000001u, cli.srv_udp, encrypted_message(0x16, c16, 3, cli.rc));
            std::optional<UdpSocket::Datagram> u19;
            const auto udl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!u19 && std::chrono::steady_clock::now() < udl) {
                u19 = cli.udp.receive();
                if (!u19) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            require(u19.has_value(), "DME sim 0x19 Aux UDP accept");
            require(cli.tcp.queue(rt_message(0x97, {}), 65536), "DME sim 0x97 ready");
            const auto f1a = open_messages(cli.pop_one_frame(), cli.rc);
            require(f1a.size() == 1 && f1a[0].type == 0x1a && f1a[0].data.size() == 2, "DME sim 0x1a complete");
        };

        DmeClientSim p0, p1;
        connect_sim(p0, key_p0, "sk_host_0");
        connect_sim(p1, key_p1, "sk_join_1");
        require(p0.pid == 0 && p1.pid == 1, "Players assigned PIDs 0 and 1");

        // Verify BOTH p0 AND p1 received 86-byte ServerConnectNotify (0x08) with each other's PID + 64B RSA key!
        const auto p0_n08 = open_messages(p0.pop_one_frame(), p0.rc);
        const auto p1_n08 = open_messages(p1.pop_one_frame(), p1.rc);
        rtcrypto::Block p0_got_key{}, p1_got_key{};
        require(p0_n08.size() == 1 && p0_n08[0].type == 0x08 && p0_n08[0].data.size() == 86 &&
                    p0_n08[0].data[0] == 1 && p0_n08[0].data[1] == 0,
                "Player 0 receives 0x08 ServerConnectNotify about Player 1");
        require(p1_n08.size() == 1 && p1_n08[0].type == 0x08 && p1_n08[0].data.size() == 86 &&
                    p1_n08[0].data[0] == 0 && p1_n08[0].data[1] == 0,
                "Player 1 receives 0x08 ServerConnectNotify about already-connected Player 0 right after 0x1a");
        std::copy_n(p0_n08[0].data.begin() + 22, 64, p0_got_key.begin());
        std::copy_n(p1_n08[0].data.begin() + 22, 64, p1_got_key.begin());
        require(p0_got_key == key_p1.n && p1_got_key == key_p0.n,
                "Bidirectional 0x08 ServerConnectNotify delivers exact 64B peer RSA public keys");

        // Verify 0x9B (RSA kCtxRsa=7 peer key exchange) from p0 -> p1 rewrites dst_pid=1 -> sender_pid=0 and RSA-decrypts:
        {
            rtcrypto::Block peer_secret{};
            for (std::size_t i = 0; i < 64; ++i) peer_secret[i] = static_cast<std::uint8_t>(i + 1);
            peer_secret[63] = 0x01;
            rtcrypto::Block enc_blk = peer_secret;
            const std::uint32_t h_rsa = rtcrypto::rt_hash(enc_blk, rtcrypto::kCtxRsa);
            rtcrypto::rsa_encrypt17(p0_got_key, enc_blk);
            std::vector<std::uint8_t> pkt9b(3 + 4 + 2 + 64, 0);
            pkt9b[0] = 0x9b;
            pkt9b[1] = 66;
            pkt9b[3] = static_cast<std::uint8_t>(h_rsa);
            pkt9b[4] = static_cast<std::uint8_t>(h_rsa >> 8);
            pkt9b[5] = static_cast<std::uint8_t>(h_rsa >> 16);
            pkt9b[6] = static_cast<std::uint8_t>(h_rsa >> 24);
            pkt9b[7] = 1;  // dst_pid = 1
            std::copy(enc_blk.begin(), enc_blk.end(), pkt9b.begin() + 9);
            p0.send_tcp(pkt9b);

            const auto rx9b = p1.pop_one_frame(&p0);
            require(rx9b.size() == 73 && rx9b[0] == 0x9b && rx9b[7] == 0 && rx9b[8] == 0,
                    "p1 receives 0x9B with plain sender_pid=0");
            std::vector<std::uint8_t> dec_peer(rx9b.begin() + 9, rx9b.end());
            rtcrypto::rsa_decrypt(key_p1, dec_peer);
            require(std::equal(peer_secret.begin(), peer_secret.end(), dec_peer.begin()),
                    "p1 RSA-decrypts p0's 64B peer key cleanly");
        }

        // Verify TCP encrypted QoS AppBroadcast (0xB2, skip=1), QoS AppSingle (0xB3, skip=3), QoS AppList (0xB4, skip=3),
        // and encrypted MultiApp (0xBB) containing plain sub-frames:
        {
            const std::vector<std::uint8_t> bcast_qos_body = {0x05, 0x50, 0xAA, 0xBB};  // qos=0x05 + app={0x50,0xAA,0xBB}
            p0.send_tcp(seal_client_rt_skip(0x32, bcast_qos_body, 1, p0.rc));
            std::uint16_t spid = 99;
            require(decrypt_server_app_single(p1.pop_one_frame(&p0), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x50, 0xAA, 0xBB}) &&
                        spid == 0,
                    "TCP 0xB2 (AppBroadcastQos, skip=1) strips QoS byte and decrypts cleanly on peer");

            const std::vector<std::uint8_t> single_qos_body = {0x07, 0x00, 0x00, 0x51, 0xCC, 0xDD};  // qos=7, dst=0
            p1.send_tcp(seal_client_rt_skip(0x33, single_qos_body, 3, p1.rc));
            require(decrypt_server_app_single(p0.pop_one_frame(&p1), p0.rc, &spid) ==
                        std::vector<std::uint8_t>({0x51, 0xCC, 0xDD}) &&
                        spid == 1,
                    "TCP 0xB3 (AppSingleQos, skip=3 [u8 qos][u16 dst]) routes to target 0 and decrypts cleanly");

            // QoS AppList (0xB4): [u8 qos=3][u8 mask_len=1][u8 mask=0x02 (bit 1 -> p1)][app={0x52, 0xEE}]
            const std::vector<std::uint8_t> list_qos_body = {0x03, 0x01, 0x02, 0x52, 0xEE};
            p0.send_tcp(seal_client_rt_skip(0x34, list_qos_body, 3, p0.rc));
            require(decrypt_server_app_single(p1.pop_one_frame(&p0), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x52, 0xEE}) &&
                        spid == 0,
                    "TCP 0xB4 (AppListQos) parses RT 3.02 bitmask and delivers clean app payload to p1");

            // TCP MultiApp (0xBB): aggregates plain 0x33 + plain 0x02 inside one session-encrypted 0xBB!
            std::vector<std::uint8_t> multi_inner;
            const auto sub1 = rt_message(0x33, std::vector<std::uint8_t>{0x01, 0x01, 0x00, 0x61, 0x62});
            const auto sub2 = rt_message(0x02, std::vector<std::uint8_t>{0x63, 0x64, 0x65});
            multi_inner.insert(multi_inner.end(), sub1.begin(), sub1.end());
            multi_inner.insert(multi_inner.end(), sub2.begin(), sub2.end());
            p0.send_tcp(seal_client_rt_skip(0x3b, multi_inner, 0, p0.rc));
            require(decrypt_server_app_single(p1.pop_one_frame(&p0), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x61, 0x62}) &&
                        spid == 0,
                    "TCP 0xBB MultiApp sub-frame 1 (0x33) delivered");
            require(decrypt_server_app_single(p1.pop_one_frame(&p0), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x63, 0x64, 0x65}) &&
                        spid == 0,
                    "TCP 0xBB MultiApp sub-frame 2 (0x02) delivered");
        }

        // Verify Aux UDP QoS AppSingle (0xB3, skip=3) AND Aux UDP encrypted MultiApp (0xBB)!!
        auto recv_udp = [](UdpSocket& s) {
            std::optional<UdpSocket::Datagram> dg;
            const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!dg && std::chrono::steady_clock::now() < dl) {
                dg = s.receive();
                if (!dg) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            require(dg.has_value(), "Expected Aux UDP datagram received");
            return dg->bytes;
        };
        {
            std::uint16_t spid = 99;
            const std::vector<std::uint8_t> udp_single_qos = {0x40, 0x00, 0x00, 0x77, 0x88, 0x99};
            p1.udp.send_to(0x7f000001u, p1.srv_udp, seal_client_rt_skip(0x33, udp_single_qos, 3, p1.rc));
            require(decrypt_server_app_single(recv_udp(p0.udp), p0.rc, &spid) ==
                        std::vector<std::uint8_t>({0x77, 0x88, 0x99}) &&
                        spid == 1,
                    "Aux UDP 0xB3 (AppSingleQos, skip=3) decrypts and relays cleanly over UDP");

            // Aux UDP MultiApp (0xBB) with two aggregated movement/sync packets:
            std::vector<std::uint8_t> udp_multi;
            const auto us1 = rt_message(0x32, std::vector<std::uint8_t>{0x40, 0x10, 0x20, 0x30});
            const auto us2 = rt_message(0x33, std::vector<std::uint8_t>{0x40, 0x01, 0x00, 0x40, 0x50});
            udp_multi.insert(udp_multi.end(), us1.begin(), us1.end());
            udp_multi.insert(udp_multi.end(), us2.begin(), us2.end());
            p0.udp.send_to(0x7f000001u, p0.srv_udp, seal_client_rt_skip(0x3b, udp_multi, 0, p0.rc));
            require(decrypt_server_app_single(recv_udp(p1.udp), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x10, 0x20, 0x30}) &&
                        spid == 0,
                    "Aux UDP 0xBB MultiApp sub-frame 1 (0x32 QoS broadcast) relayed over UDP");
            require(decrypt_server_app_single(recv_udp(p1.udp), p1.rc, &spid) ==
                        std::vector<std::uint8_t>({0x40, 0x50}) &&
                        spid == 0,
                    "Aux UDP 0xBB MultiApp sub-frame 2 (0x33 QoS single) relayed over UDP");
        }
    }
}

void test_dark_mirror_online() {
    using namespace sec_test;
    const auto key_sfco = rtcrypto::parse_rsa_key(kServerKeyText);
    const auto key_sfdm = rtcrypto::parse_rsa_key(kClientKeyText);

    const auto acct_path = std::filesystem::temp_directory_path() / "omega_sfdm_accts_test.txt";
    const auto psp_base = std::filesystem::temp_directory_path() / "omega_sfdm_psp_test.bin";
    std::filesystem::remove(acct_path);
    std::filesystem::remove(psp_base);
    std::filesystem::remove(std::filesystem::path(psp_base.string() + ".files"));
    std::filesystem::remove(std::filesystem::path(psp_base.string() + ".stats"));

    ServerConfig cfg;
    const auto extra = parse_server_config(
        "sfco_port=10071\nsfdm_rt_key=omega_sfdm_key.txt\nsfdm_http_port=10070\n", cfg);
    require(cfg.sfco_port == 10071 && extra.at("sfdm_rt_key") == "omega_sfdm_key.txt" &&
                extra.at("sfdm_http_port") == "10070",
            "parse_server_config accepts sfdm_rt_key and sfdm_http_port");
    cfg.public_ip = "127.0.0.1";
    cfg.original_port = 10075;
    cfg.sfco_port = 10071;

    AccountStore store(acct_path.string(), 1000);
    std::uint64_t now = 1700005000;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    OmegaServer srv(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, nullptr, [&] { return now; });
    srv.set_psp_stats_file(psp_base);

    const auto* sfdm_mod = srv.find_game_module("sfdm");
    require(sfdm_mod && sfdm_mod->name == "Syphon Filter: Dark Mirror" && sfdm_mod->platform_family == "PSP" &&
                sfdm_mod->status == "online" && sfdm_mod->separate_users &&
                games::is_sfdm(20214) && games::is_psp_syphon(20214) && games::is_psp_syphon_game("sfdm"),
            "sfdm module online with PSP AppID 20214 and separate_users=true");

    // 1. Strict per-game AccountStore isolation across sfos, rcuya, sfco, sfls, and sfdm + persistence:
    std::uint32_t id_sfos = 0, id_uya = 0, id_sfco = 0, id_sfls = 0;
    require(store.create("GabeLogan", "pw-sfos", now, &id_sfos, "sfos") == CreateResult::Created &&
                store.create("GabeLogan", "pw-uya", now, &id_uya, "rcuya") == CreateResult::Created &&
                store.create("GabeLogan", "pw-sfco", now, &id_sfco, "sfco") == CreateResult::Created &&
                store.create("GabeLogan", "pw-sfls", now, &id_sfls, "sfls") == CreateResult::Created,
            "create same username GabeLogan in sfos, rcuya, sfco, and sfls");

    // Shared RSA pool: key_sfco is front(), key_sfdm is second (proving multi-key 0x92 selection when cert_size==0!).
    std::vector<std::shared_ptr<const rtcrypto::RsaKey>> shared_pool = {
        std::make_shared<rtcrypto::RsaKey>(key_sfco),
        std::make_shared<rtcrypto::RsaKey>(key_sfdm),
    };

    // Exact Dark Mirror SCE-RT 2.11 ClientHello payloads from sfdm.elf (0x0046cff4):
    const std::vector<std::uint8_t> rt211_plain_hello = {
        0x03, 0x00, 0x6f, 0x00, 0x6e, 0x00, 0x6d, 0x00, 0x01, 0x00, 0x00, 0x00};
    const std::vector<std::uint8_t> rt211_enc_hello = {
        0x03, 0x00, 0x6f, 0x00, 0x6e, 0x00, 0x6d, 0x00,
        0x03, 0x00, 0x00, 0x06, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};

    auto wrap_med = [](std::uint16_t med_type, const std::vector<std::uint8_t>& body) {
        std::vector<std::uint8_t> app;
        if (med_type >= mid::kClass4ExtBase) {
            app.push_back(4);
            app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4ExtBase));
        } else if (med_type >= mid::kClass4Base) {
            app.push_back(4);
            app.push_back(static_cast<std::uint8_t>(med_type - mid::kClass4Base));
        } else {
            app.push_back(1);
            app.push_back(static_cast<std::uint8_t>(med_type));
        }
        app.insert(app.end(), body.begin(), body.end());
        return app;
    };

    // 2. Unencrypted MAS on port 10075 (MUIS_SKIP=1) -> Medius 2.11 SessionBegin, 80B DnasSignature,
    //    SetLocalizationParams (163->164), GetPolicy, AccountRegistration, and AccountLogin:
    RtSession mas_rt(1, 0x0a020201u);
    mas_rt.set_sfco_keys(shared_pool);
    auto mh = mas_rt.feed(rt_message(0x24, rt211_plain_hello));
    require(!mh.close && mh.to_client.size() == 7 && mh.to_client[0] == 0x25 &&
                mh.to_client[3] == 111 && mh.to_client[4] == 0 && mh.to_client[5] == 1 && mh.to_client[6] == 0,
            "RT 2.11 12-byte unencrypted ClientHello negotiated as version 111 (1.11)");
    std::vector<std::uint8_t> mas_c72(72, 0);
    put_i32(mas_c72, 0, 1);
    put_i32(mas_c72, 4, 20214);
    auto mc = mas_rt.feed(rt_message(0x00, mas_c72));
    require(!mc.close && mc.connected && mc.app_id == 20214, "SFDM unencrypted MAS connect accepted");
    srv.on_connect(701, 0x0a020201u, ClientKind::Original);
    srv.set_conn_sfco_rsa_public_key(701, key_sfdm.n);
    require(srv.accept_original_client(701, 20214, mas_rt.client_info()), "SFDM MAS client accepted");
    require(!mas_rt.feed(rt_message(0x21, std::array<std::uint8_t, 2>{0, 0})).close, "SFDM MAS ready");

    auto sb28 = original_request(msize::MediusSessionBegin, "dmsb", "");
    put_i32(sb28, 0x18, 1);
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::MediusSessionBegin, sb28))).medius.at(0));
    require(inbox[701].back().type == mid::MediusSessionBeginResponse &&
                get_i32(inbox[701].back().body, 0x18) == 0,
            "SFDM MediusSessionBegin (1:3 -> 1:4) succeeds");
    const std::string dm_skey = get_str(inbox[701].back().body, 0x1c, 17);
    inbox[701].clear();

    auto dnas80 = original_request(0x50, "dmdnas", dm_skey);
    put_i32(dnas80, 0x28, 0);
    dnas80[0x2c] = 16;
    for (int i = 0; i < 16; ++i) dnas80[0x2d + i] = static_cast<std::uint8_t>(0x30 + i);
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::DnasSignature, dnas80))).medius.at(0));

    auto loc48 = original_request(msize::SetLocalizationParams, "dmloc", dm_skey);
    put_i32(loc48, 0x28, 2);
    put_i32(loc48, 0x2c, 1);
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::SetLocalizationParams, loc48))).medius.at(0));
    require(inbox[701].back().type == mid::SetLocalizationParamsResponse &&
                get_i32(inbox[701].back().body, 0x18) == 0,
            "SFDM SetLocalizationParams (1:163 -> 1:164) succeeds");

    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::GetPolicy, request::policy(dm_skey, false)))).medius.at(0));
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::GetPolicy, request::policy(dm_skey, true)))).medius.at(0));
    inbox[701].clear();

    // Trying to log in with sfls/sfco/sfos password before registering in sfdm must return AccountNotFound:
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountLogin, request::login(dm_skey, "GabeLogan", "pw-sfls")))).medius.at(0));
    require(get_i32(inbox[701].back().body, 0x18) == status::AccountNotFound,
            "sfdm login rejects sfls GabeLogan account before sfdm registration");
    inbox[701].clear();

    // Register GabeLogan in sfdm with its own independent password:
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountRegistration, request::registration(dm_skey, "GabeLogan", "pw-sfdm")))).medius.at(0));
    require(inbox[701].back().type == mid::AccountRegistrationResponse &&
                get_i32(inbox[701].back().body, 0x18) == 0,
            "sfdm AccountRegistration allows same username GabeLogan with separate password");
    const auto id_sfdm = static_cast<std::uint32_t>(get_i32(inbox[701].back().body, 0x1c));
    require(id_sfdm != id_sfos && id_sfdm != id_uya && id_sfdm != id_sfco && id_sfdm != id_sfls &&
                store.find(id_sfdm) && store.find(id_sfdm)->game_id == "sfdm",
            "sfdm GabeLogan receives distinct AccountID scoped to sfdm");

    store.save();
    AccountStore reloaded(acct_path.string(), 1000);
    reloaded.load();
    const Account* rel_dm = nullptr;
    require(reloaded.check("GabeLogan", "pw-sfdm", now, &rel_dm, "sfdm") == CheckResult::Ok &&
                rel_dm && rel_dm->id == id_sfdm &&
                reloaded.check("GabeLogan", "pw-sfls", now, nullptr, "sfdm") == CheckResult::WrongPassword,
            "AccountStore persists isolated sfdm account across save/load");

    // Verify sfdm ban returns AccountBanned (-953) without affecting sfls:
    store.ban(id_sfdm, now + 60, "test ban");
    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountLogin, request::login(dm_skey, "GabeLogan", "pw-sfdm")))).medius.at(0));
    require(get_i32(inbox[701].back().body, 0x18) == status::AccountBanned,
            "Banned sfdm account returns status::AccountBanned (-953)");
    require(srv.authenticate_sfls_credentials("GabeLogan", "pw-sfls", 0x0a020201u) == status::Success,
            "sfdm ban does not affect sfls account with same username");
    store.unban(id_sfdm);
    inbox[701].clear();

    srv.on_frame(701, mas_rt.feed(rt_message(0x0b, wrap_med(mid::AccountLogin, request::login(dm_skey, "GabeLogan", "pw-sfdm")))).medius.at(0));
    const auto& dmlr = inbox[701].back().body;
    rtcrypto::Block dm_login_mod{};
    std::copy_n(dmlr.begin() + 0x60, 64, dm_login_mod.begin());
    require(inbox[701].back().type == mid::AccountLoginResponse && get_i32(dmlr, 0x18) == 0 &&
                static_cast<std::uint32_t>(get_i32(dmlr, 0x1c)) == id_sfdm &&
                get_i32(dmlr, 0x40) == 10071 && dm_login_mod == key_sfdm.n,
            "sfdm AccountLoginResponse returns MLS port 10071 and dedicated key_sfdm modulus");
    srv.on_disconnect(701);

    // 3. Encrypted RT 2.11 MLS reconnect (cert_size==0, key_sfdm is 2nd in pool!), Lobby, Chat, Binary, Cells,
    //    LadderStatsWide, 4-byte-aligned Cloud Files, CreateGame/GameList/JoinGame, and 2-player DME relay:
    SfcoDmeServer dme("127.0.0.1", 0x7f000001u, 0, 0, shared_pool, nullptr);
    std::string dme_err;
    require(dme.start(&dme_err), "SFDM DME loopback start: " + dme_err);

    // Reconfigure srv with live DME port via a fresh server instance sharing store:
    cfg.sfco_dme_port = dme.tcp_port();
    std::vector<std::string> srv2_logs;
    OmegaServer srv2(
        store, cfg,
        [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
            FrameReader fr;
            fr.feed(bytes);
            while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
        },
        [](std::uint32_t) {}, [&](const std::string& l) { srv2_logs.push_back(l); }, [&] { return now; });
    srv2.set_psp_stats_file(psp_base);
    dme.set_on_player_disconnected([&](std::uint32_t wid, const std::string& sk, bool left) {
        srv2.on_psp_dme_disconnect(wid, sk, left);
    });

    auto connect_sfdm_agent = [&](std::uint32_t mas_cid, std::uint32_t mls_cid, const char* uname, const char* pw,
                                  bool register_first, RtSession& mls_out, rtcrypto::Block& rc_out) -> std::pair<std::uint32_t, std::string> {
        srv2.on_connect(mas_cid, 0x0a020210u + mas_cid, ClientKind::Original);
        srv2.set_conn_sfco_rsa_public_key(mas_cid, key_sfdm.n);
        require(srv2.accept_original_client(mas_cid, 20214, "RT 1.11, software id 20214"), "accept SFDM MAS");
        auto sb = original_request(msize::MediusSessionBegin, "sb", "");
        put_i32(sb, 0x18, 1);
        srv2.on_frame(mas_cid, Frame{mid::MediusSessionBegin, sb});
        const std::string sk = get_str(inbox[mas_cid].back().body, 0x1c, 17);
        srv2.on_frame(mas_cid, Frame{mid::GetPolicy, request::policy(sk, false)});
        if (register_first) {
            srv2.on_frame(mas_cid, Frame{mid::AccountRegistration, request::registration(sk, uname, pw)});
            require(get_i32(inbox[mas_cid].back().body, 0x18) == 0, "register SFDM peer");
        }
        srv2.on_frame(mas_cid, Frame{mid::AccountLogin, request::login(sk, uname, pw)});
        require(get_i32(inbox[mas_cid].back().body, 0x18) == 0, "login SFDM peer");
        const auto uid = static_cast<std::uint32_t>(get_i32(inbox[mas_cid].back().body, 0x1c));
        srv2.on_disconnect(mas_cid);

        mls_out.set_security(nullptr, true, [&] { return rc_out; });
        mls_out.set_sfco_keys(shared_pool);
        auto eh = mls_out.feed(rt_message(0x24, rt211_enc_hello));
        require(!eh.close && eh.to_client.size() == 7 && eh.to_client[3] == 111, "SFDM MLS RT 2.11 ServerHello");
        auto kx = mls_out.feed(encrypted_message(0x12, {key_sfco.n.begin(), key_sfco.n.end()}, 7, rc_out, &key_sfdm.n));
        require(!kx.close && mls_out.secure() && mls_out.active_rsa_key()->n == key_sfdm.n,
                "SFDM MLS selects key_sfdm from multi-key pool on 0x92 without X.509 cert");
        std::vector<std::uint8_t> c106(106, 0);
        put_i32(c106, 0, 1);
        put_i32(c106, 4, 20214);
        std::copy(key_sfco.n.begin(), key_sfco.n.end(), c106.begin() + 8);
        put_str(c106, 72, 17, sk);
        auto co = mls_out.feed(encrypted_message(0x00, c106, 3, rc_out));
        require(!co.close && co.connected, "SFDM MLS encrypted connect");
        srv2.on_connect(mls_cid, 0x0a020210u + mls_cid, ClientKind::Original);
        srv2.set_conn_sfco_rsa_public_key(mls_cid, key_sfdm.n);
        require(srv2.accept_original_client(mls_cid, 20214, mls_out.client_info(), co.connect_session_key),
                "SFDM MLS session resumed");
        require(!mls_out.feed(encrypted_message(0x21, {0, 0}, 3, rc_out)).close, "SFDM MLS ready");
        return {uid, sk};
    };

    rtcrypto::Block rc1{}, rc2{};
    rc1.fill(0x41);
    rc2.fill(0x52);
    RtSession mls1(2, 0x0a020212u), mls2(3, 0x0a020214u);
    const auto [uid1, sk1] = connect_sfdm_agent(710, 711, "GabeLogan", "pw-sfdm", false, mls1, rc1);
    const auto [uid2, sk2] = connect_sfdm_agent(712, 713, "LianXing", "pw-lian", true, mls2, rc2);
    require(uid1 == id_sfdm && uid2 != uid1, "Both Dark Mirror agents connected on encrypted MLS");

    auto send_mls1 = [&](std::uint16_t type, const std::vector<std::uint8_t>& body) {
        auto out = mls1.feed(encrypted_message(0x0b, wrap_med(type, body), 3, rc1));
        require(!out.close && out.medius.size() == 1, "MLS1 frame decoded");
        srv2.on_frame(711, out.medius[0]);
    };
    auto send_mls2 = [&](std::uint16_t type, const std::vector<std::uint8_t>& body) {
        auto out = mls2.feed(encrypted_message(0x0b, wrap_med(type, body), 3, rc2));
        require(!out.close && out.medius.size() == 1, "MLS2 frame decoded");
        srv2.on_frame(713, out.medius[0]);
    };

    // ChannelListExtraInfo -> "Dark Mirror", SetLobbyWorldFilter, JoinChannel:
    auto ch_req = original_request(0x1a, "dmcl", "");
    put_i32(ch_req, 0x16, 0x000a0001);
    inbox[711].clear();
    srv2.on_frame(711, mls1.feed(rt_message(0x0b, wrap_med(mid::ChannelListExtraInfo, ch_req))).medius.at(0));
    const std::int32_t dm_ch = get_i32(inbox[711].back().body, 0x1c);
    require(get_str(inbox[711].back().body, 0x40, 64) == "Dark Mirror",
            "SFDM discovers dedicated 'Dark Mirror' channel");

    auto lwf = original_request(0x30, "lwf", sk1);
    send_mls1(mid::SetLobbyWorldFilter, lwf);
    require(inbox[711].back().type == mid::SetLobbyWorldFilterResponse &&
                get_i32(inbox[711].back().body, 0x18) == 0,
            "SFDM SetLobbyWorldFilter (4:0x12 -> 4:0x13) succeeds");

    auto jc1 = original_request(0x4c, "jc1", sk1);
    put_i32(jc1, 0x28, dm_ch);
    send_mls1(mid::JoinChannel, jc1);
    require(get_i32(inbox[711].back().body, 0x18) == 0, "GabeLogan joined Dark Mirror channel");
    auto jc2 = original_request(0x4c, "jc2", sk2);
    put_i32(jc2, 0x28, dm_ch);
    send_mls2(mid::JoinChannel, jc2);
    require(get_i32(inbox[713].back().body, 0x18) == 0, "LianXing joined Dark Mirror channel");

    // AccountUpdateStats (0x12345678 256B profile) + LadderStatsWide (preserving w[0] without UYA city overwrite!):
    auto prof = original_request(msize::AccountUpdateStats, "dmp", sk1);
    put_i32(prof, 0x26 + 0x00, 0x12345678);
    put_str(std::span<std::uint8_t>(prof).subspan(0x26 + 0x0c, 16), 0, 16, "Cobra");
    put_str(std::span<std::uint8_t>(prof).subspan(0x26 + 0x1c, 5), 0, 5, "IPCA");
    put_i32(prof, 0x26 + 0x24, 14);
    put_i32(prof, 0x26 + 0x40, 25);
    put_i32(prof, 0x26 + 0x44, 9);
    put_i32(prof, 0x26 + 0x54, 7);
    send_mls1(mid::AccountUpdateStats, prof);
    require(get_i32(inbox[711].back().body, 0x18) == 0, "SFDM 0x12345678 profile upload succeeds");

    auto ulw = original_request(0x1ac, "ulw", "");
    put_i32(ulw, 0x18, 0);
    put_i32(ulw, 0x1c + 0 * 4, 7);
    put_i32(ulw, 0x1c + 12 * 4, 999);
    send_mls1(mid::UpdateLadderStatsWide, ulw);
    require(inbox[711].back().type == mid::UpdateLadderStatsWideResponse &&
                get_i32(inbox[711].back().body, 0x18) == 0,
            "SFDM UpdateLadderStatsWide (4:11 -> 4:12) succeeds");
    auto glw = original_request(0x20, "glw", "");
    put_i32(glw, 0x18, static_cast<std::int32_t>(uid1));
    put_i32(glw, 0x1c, 0);
    send_mls2(mid::GetLadderStatsWide, glw);
    require(inbox[713].back().type == mid::GetLadderStatsWideResponse &&
                get_i32(inbox[713].back().body, 0x20 + 0 * 4) == 7 &&
                get_i32(inbox[713].back().body, 0x20 + 12 * 4) == 999,
            "SFDM GetLadderStatsWide preserves raw ladder words w[0]=7 and w[12]=999");

    // Medius 2.11 4-byte-aligned Cloud File ops (0x1D8, 0xCC, 0xC4, 0xB0):
    {
        std::vector<std::uint8_t> fc(0x1d8, 0);
        put_str(fc, 0x00, 128, "DMConfig.cfg");
        put_i32(fc, 0x94, 16);
        put_str(fc, 0x1c0, 21, "dmfc");
        send_mls1(mid::FileCreate, fc);
        require(inbox[711].back().type == mid::FileCreateResponse && get_i32(inbox[711].back().body, 0xac) == 0,
                "Medius 2.11 4-byte-aligned FileCreate (0x1D8) succeeds");

        std::vector<std::uint8_t> fu(0xcc, 0);
        put_str(fu, 0x00, 128, "DMConfig.cfg");
        put_i32(fu, 0x94, 16);
        put_str(fu, 0xb4, 21, "dmfu");
        send_mls1(mid::FileUpload, fu);
        require(inbox[711].back().type == mid::FileUploadServerReq && get_i32(inbox[711].back().body, 0x08) == 1,
                "Medius 2.11 FileUpload (0xCC -> 0x28) requests chunk 0");

        std::vector<std::uint8_t> chunk(0x1fc, 0);
        put_str(chunk, 0x00, 16, "DARK_MIRROR_CFG");
        put_i32(chunk, 0x1d4, 16);
        put_i32(chunk, 0x1dc, 3);
        put_str(chunk, 0x1e4, 21, "dmfu");
        send_mls1(mid::FileUploadResponse, chunk);
        require(get_i32(inbox[711].back().body, 0x08) == 3, "Medius 2.11 upload completes");

        std::vector<std::uint8_t> fcl(0xc4, 0);
        put_str(fcl, 0x00, 128, "DMConfig.cfg");
        put_str(fcl, 0xac, 21, "dmcl");
        send_mls1(mid::FileClose, fcl);
        require(inbox[711].back().type == mid::FileCloseResponse && get_i32(inbox[711].back().body, 0x94) == 16,
                "Medius 2.11 FileClose (0xC4) echoes 16 bytes");

        std::vector<std::uint8_t> fdl(0xc4, 0);
        put_str(fdl, 0x00, 128, "DMConfig.cfg");
        put_str(fdl, 0xac, 21, "dmdl");
        send_mls1(mid::FileDownload, fdl);
        require(inbox[711].back().type == mid::FileDownloadResponse &&
                    get_str(inbox[711].back().body, 0x00, 16) == "DARK_MIRROR_CFG",
                "Medius 2.11 FileDownload (0xC4) streams stored payload");

        std::vector<std::uint8_t> fls(0xb0, 0);
        put_str(fls, 0x98, 21, "dmls");
        send_mls1(0xb2, fls);
        require(inbox[711].back().type == 0xb3 && get_str(inbox[711].back().body, 0x00, 16) == "DMConfig.cfg",
                "Medius 2.11 FileList (0xB0) lists DMConfig.cfg");

        // Exact Dark Mirror Ranked cFileStore / cBonusSystemPvP flow (`stats_<uid2>`, 256B):
        // 1) Initial login FileDownload on missing stats_<uid2> returns -963 (FILE_DOES_NOT_EXIST, xfer=0):
        const std::string stats_fname = "stats_" + std::to_string(uid2);
        std::vector<std::uint8_t> s_dl(0xc4, 0);
        put_str(s_dl, 0x00, 128, stats_fname);
        put_i32(s_dl, 0x9c, static_cast<std::int32_t>(uid2));
        put_str(s_dl, 0xac, 21, "sfdl0");
        inbox[713].clear();
        send_mls2(mid::FileDownload, s_dl);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileDownloadResponse &&
                    get_i32(inbox[713][0].body, 0x1dc) == 0 && get_i32(inbox[713][0].body, 0x1e0) == -963,
                "Missing Dark Mirror stats_<id> returns -963 (kFileDoesNotExist) so cFileStore initializes fresh stats");

        // 2) Interrupted FileCreate (0B/all-zero stats_<uid2> with no completed upload) still returns -963 on download:
        std::vector<std::uint8_t> s_fc(0x1d8, 0);
        put_str(s_fc, 0x00, 128, stats_fname);
        put_i32(s_fc, 0x94, 256);
        put_i32(s_fc, 0x9c, static_cast<std::int32_t>(uid2));
        put_str(s_fc, 0x1c0, 21, "sffc0");
        inbox[713].clear();
        send_mls2(mid::FileCreate, s_fc);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileCreateResponse &&
                    get_i32(inbox[713][0].body, 0xac) == 0,
                "Dark Mirror stats_<id> FileCreate (256B) succeeds");
        inbox[713].clear();
        send_mls2(mid::FileDownload, s_dl);
        require(inbox[713].size() == 1 && get_i32(inbox[713][0].body, 0x1dc) == 0 &&
                    get_i32(inbox[713][0].body, 0x1e0) == -963,
                "Incomplete/zeroed Dark Mirror stats_<id> is cleaned and returns -963 instead of corrupt zeroes");

        // 3) Full post-match Ranked save: FileCreate (0x1d8) -> FileUpload (0xcc with PUploadData@+0xac & uiDataSize=256@+0xb0)
        //    -> FileUploadResponse (256B, cli_xfer=1) -> XFER_COMPLETED (0xa9 xfer=3) -> SDK trailing 0xa8 (dsize=0, cli_xfer=3)
        //    -> FileClose (0xc4):
        send_mls2(mid::FileCreate, s_fc);
        std::vector<std::uint8_t> s_fu(0xcc, 0);
        put_str(s_fu, 0x00, 128, stats_fname);
        put_i32(s_fu, 0x94, 256);
        put_i32(s_fu, 0x9c, static_cast<std::int32_t>(uid2));
        put_i32(s_fu, 0xac, 0x08951234);  // Medius 2.11 client PUploadData pointer
        put_i32(s_fu, 0xb0, 256);         // Medius 2.11 uiDataSize = 256 (NOT iReqStartByteIndex!)
        put_str(s_fu, 0xb4, 21, "sffu1");
        inbox[713].clear();
        send_mls2(mid::FileUpload, s_fu);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileUploadServerReq &&
                    get_i32(inbox[713][0].body, 0x00) == 0 &&   // req_start MUST be 0, not 256!
                    get_i32(inbox[713][0].body, 0x08) == 1 &&   // XFER_START
                    get_i32(inbox[713][0].body, 0x0c) == 0,
                "Medius 2.11 0xCC FileUpload with uiDataSize=256 @+0xB0 requests offset 0");

        std::vector<std::uint8_t> stats_blob(256, 0);
        put_i32(stats_blob, 0x00, 400);  // XP category 0 = 400 (>= 348 -> R2, rank_idx=2, level=3)
        put_i32(stats_blob, 0x44, 4);    // PVP_TDM_PLAYED = 4
        put_i32(stats_blob, 0x54, 3);    // PVP_TDM_WON = 3 (losses = 1)
        stats_blob[0x64] = 'R';
        stats_blob[0x65] = '2';
        stats_blob[0x66] = '\0';
        put_i32(stats_blob, 0x88, 42);   // PVP_KILLS_L = 42
        put_i32(stats_blob, 0x8c, 11);   // PVP_DEATHS_L = 11
        put_i32(stats_blob, 0x90, 1);    // PVP_SUICIDES_L = 1
        put_i32(stats_blob, 0x94, 5);    // PVP_REVIVES_L = 5
        put_i32(stats_blob, 0x9c, 13);   // PVP_HEADSHOTS_L = 13

        std::vector<std::uint8_t> s_chunk(0x1fc, 0);
        std::copy(stats_blob.begin(), stats_blob.end(), s_chunk.begin());
        put_i32(s_chunk, 0x1d0, 0);    // start_off = 0
        put_i32(s_chunk, 0x1d4, 256);  // dsize = 256
        put_i32(s_chunk, 0x1d8, 0);    // pkt_num = 0
        put_i32(s_chunk, 0x1dc, 1);    // cli_xfer = 1 (sfdm.elf echoes XFER_START on first chunk!)
        put_i32(s_chunk, 0x1e0, 0);    // cli_status = 0
        put_str(s_chunk, 0x1e4, 21, "sffu1");
        inbox[713].clear();
        send_mls2(mid::FileUploadResponse, s_chunk);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileUploadServerReq &&
                    get_i32(inbox[713][0].body, 0x00) == 256 &&
                    get_i32(inbox[713][0].body, 0x04) == 1 &&
                    get_i32(inbox[713][0].body, 0x08) == 3 &&
                    get_i32(inbox[713][0].body, 0x0c) == 0,
                "256B Dark Mirror stats upload completes with XFER_COMPLETED (3)");

        // Medius 2.11 SDK Callback_FileUploadServerReq (0x4653fc..0x4654d4) unconditionally sends a trailing 0xa8
        // (start_off=256, dsize=0, pkt_num=1, cli_xfer=3) alongside swFile::close (0xaa):
        std::vector<std::uint8_t> s_ack(0x1fc, 0);
        put_i32(s_ack, 0x1d0, 256);
        put_i32(s_ack, 0x1d4, 0);
        put_i32(s_ack, 0x1d8, 1);
        put_i32(s_ack, 0x1dc, 3);
        put_i32(s_ack, 0x1e0, 0);
        put_str(s_ack, 0x1e4, 21, "sffu1");
        std::vector<std::uint8_t> s_cl(0xc4, 0);
        put_str(s_cl, 0x00, 128, stats_fname);
        put_i32(s_cl, 0x9c, static_cast<std::int32_t>(uid2));
        put_str(s_cl, 0xac, 21, "sfcl1");
        inbox[713].clear();
        send_mls2(mid::FileUploadResponse, s_ack);
        send_mls2(mid::FileClose, s_cl);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileCloseResponse &&
                    get_i32(inbox[713][0].body, 0x94) == 256 && get_i32(inbox[713][0].body, 0xac) == 0,
                "Trailing Medius 2.11 0xa8 completion ACK triggers ZERO extra 0xa9 frames and FileClose echoes 256B");

        // 4) Subsequent FileDownload returns the exact 256-byte stats_<uid2> record, and leaderboard reflects it:
        inbox[713].clear();
        send_mls2(mid::FileDownload, s_dl);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::FileDownloadResponse &&
                    get_i32(inbox[713][0].body, 0x1d0) == 0 &&
                    get_i32(inbox[713][0].body, 0x1d4) == 256 &&
                    get_i32(inbox[713][0].body, 0x1dc) == 3 &&
                    get_i32(inbox[713][0].body, 0x1e0) == 0 &&
                    std::equal(stats_blob.begin(), stats_blob.end(), inbox[713][0].body.begin()),
                "Dark Mirror stats_<id> FileDownload round-trips all 256 bytes cleanly");

        const auto dm_st2 = srv2.psp_player_stats(uid2, "sfdm");
        const auto dm_lb = srv2.psp_player_leaderboard("sfdm", 10);
        require(dm_st2.has_value() && dm_st2->level == 3 && dm_st2->wins == 3 && dm_st2->losses == 1 &&
                    dm_st2->kills == 42 && dm_st2->deaths == 11 && dm_st2->revives == 5 && dm_st2->headshots == 13 &&
                    !dm_lb.empty() && dm_lb.front().account_id == uid2 && dm_lb.front().kills == 42,
                "Uploading Dark Mirror stats_<id> automatically syncs rank/W-L/K-D/HS into sfdm leaderboard");
    }

    // GenericChatMessage (4:0x23 -> 4:0x24, 108B) & BinaryMessage (4:0x16 -> 4:0x17, 432B):
    {
        inbox[713].clear();
        auto chat = original_request(0x70, "dmc", sk1);
        put_i32(chat, 0x28, 0);
        put_str(chat, 0x30, 64, "Lian, move to Shanty Town!");
        send_mls1(mid::GenericChatMessage, chat);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::GenericChatFwdMessage &&
                    inbox[713][0].body.size() == 0x6c &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x04)) == uid1 &&
                    get_str(inbox[713][0].body, 0x0c, 32) == "GabeLogan" &&
                    get_str(inbox[713][0].body, 0x2c, 64) == "Lian, move to Shanty Town!",
                "SFDM GenericChatMessage (4:0x23) forwards 108B GenericChatFwdMessage (4:0x24)");

        inbox[713].clear();
        auto bin = original_request(0x1c0, "dmb", sk1);
        put_i32(bin, 0x28, 1);
        put_i32(bin, 0x2c, static_cast<std::int32_t>(uid2));
        put_i32(bin, 0x30, 6);
        bin[0x34] = 0xde; bin[0x35] = 0xad; bin[0x36] = 0xbe; bin[0x37] = 0xef; bin[0x38] = 0x20; bin[0x39] = 0x06;
        send_mls1(mid::BinaryMessage, bin);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::BinaryFwdMessage &&
                    inbox[713][0].body.size() == 0x1b0 &&
                    get_i32(inbox[713][0].body, 0x18) == 1 &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x1c)) == uid1 &&
                    get_i32(inbox[713][0].body, 0x20) == 6 &&
                    inbox[713][0].body[0x24] == 0xde && inbox[713][0].body[0x29] == 0x06,
                "SFDM BinaryMessage (4:0x16) forwards 432B BinaryFwdMessage (4:0x17)");
    }

    // Agency Cell messages: GetMyClanMessages (1:108 -> 1:109 0xECB) & GetAllClanMessages (1:126 -> 1:127 0xF0B):
    std::uint32_t dm_cell_id = 0;
    {
        auto cc = original_request(0x4c, "dmcc", sk1);
        put_str(cc, 0x2c, 32, "IPCA Strike");
        send_mls1(mid::CreateClan, cc);
        dm_cell_id = static_cast<std::uint32_t>(get_i32(inbox[711].back().body, 0x1c));
        require(get_i32(inbox[711].back().body, 0x18) == 0 && dm_cell_id > 0, "SFDM CreateClan succeeds");

        auto scm = original_request(0xee, "scm", sk1);
        put_str(scm, 0x26, 200, "Dark Mirror Cell MOTD");
        send_mls1(mid::SendClanMessage, scm);
        require(get_i32(inbox[711].back().body, 0x18) == 0, "SFDM SendClanMessage succeeds");

        auto gmc1 = original_request(msize::GetMyClans, "gmc1", sk1);
        put_i32(gmc1, 0x28, 1);
        put_i32(gmc1, 0x2c, 20);
        inbox[711].clear();
        send_mls1(mid::GetMyClans, gmc1);
        require(inbox[711].size() == 1 && inbox[711][0].type == mid::GetMyClansResponse &&
                    get_i32(inbox[711][0].body, 0x18) == 0 &&
                    static_cast<std::uint32_t>(get_i32(inbox[711][0].body, 0x1c)) == dm_cell_id &&
                    inbox[711][0].body[0x16c] == 1,
                "GetMyClans page 1 (Start=1, PageSize=20) returns the player's Cell");

        auto gmc2 = original_request(msize::GetMyClans, "gmc2", sk1);
        put_i32(gmc2, 0x28, 2);
        put_i32(gmc2, 0x2c, 20);
        inbox[711].clear();
        send_mls1(mid::GetMyClans, gmc2);
        require(inbox[711].size() == 1 && inbox[711][0].type == mid::GetMyClansResponse &&
                    get_i32(inbox[711][0].body, 0x18) == 1 && inbox[711][0].body[0x16c] == 1,
                "GetMyClans page 2 (Start=2, PageSize=20) returns MediusNoResult (1) so cGetMyClansJob finishes");

        auto gmm = original_request(0x34, "gmm", sk1);
        put_i32(gmm, 0x28, static_cast<std::int32_t>(dm_cell_id));
        put_i32(gmm, 0x2c, 1);
        put_i32(gmm, 0x30, 10);
        inbox[711].clear();
        send_mls1(mid::GetMyClanMessages, gmm);
        require(inbox[711].size() == 1 && inbox[711][0].type == mid::GetMyClanMessagesResponse &&
                    inbox[711][0].body.size() == msize::GetMyClanMessagesResponse &&
                    get_i32(inbox[711][0].body, 0x18) == 0 &&
                    get_str(inbox[711][0].body, 0x20, 200) == "Dark Mirror Cell MOTD" &&
                    inbox[711][0].body[0xe8] == 1,
                "SFDM GetMyClanMessages returns Medius 2.11 1:109 (0xECB) instead of 3.02 4:0x77");

        put_i32(gmm, 0x2c, 2);
        inbox[711].clear();
        send_mls1(mid::GetMyClanMessages, gmm);
        require(inbox[711].size() == 1 && get_i32(inbox[711][0].body, 0x18) == 1 && inbox[711][0].body[0xe8] == 1,
                "GetMyClanMessages page 2 (Start=2) returns MediusNoResult (1)");

        auto gam = original_request(0x30, "gam", sk1);
        put_i32(gam, 0x28, 1);
        put_i32(gam, 0x2c, 10);
        inbox[711].clear();
        send_mls1(mid::GetAllClanMessages, gam);
        require(inbox[711].size() == 1 && inbox[711][0].type == mid::GetAllClanMessagesResponse &&
                    inbox[711][0].body.size() == msize::GetAllClanMessagesResponse &&
                    get_i32(inbox[711][0].body, 0x18) == 0 &&
                    get_str(inbox[711][0].body, 0x20, 200) == "Dark Mirror Cell MOTD" &&
                    inbox[711][0].body[0xec] == 1,
                "SFDM GetAllClanMessages (1:126 -> 1:127 0xF0B) returns cell MOTD");
    }

    // CreateGame (4:0x2F), GameList_ExtraInfo (4:0x37) + classic GameList (1:41), JoinGame (1:243), and RT 2.11 DME relay:
    std::uint32_t dm_world = 0;
    {
        auto cg = original_request(0xe8, "dmcg", sk1);
        put_i32(cg, 0x28, 20214);
        put_i32(cg, 0x2c, 2);
        put_i32(cg, 0x30, 8);
        put_str(cg, 0x38, 64, "Shanty Town TDM");
        put_i32(cg, 0xe0, 4);
        send_mls1(mid::sfco::CreateGame, cg);
        dm_world = static_cast<std::uint32_t>(get_i32(inbox[711].back().body, 0x1c));
        require(get_i32(inbox[711].back().body, 0x18) == 0 && dm_world > 0, "SFDM CreateGame succeeds");

        auto glex = original_request(0x1a, "glex", "");
        put_i32(glex, 0x16, 0x00100001);
        inbox[713].clear();
        srv2.on_frame(713, mls2.feed(rt_message(0x0b, wrap_med(mid::sfco::Games, glex))).medius.at(0));
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::sfco::GamesResponse &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x1c)) == dm_world &&
                    get_str(inbox[713][0].body, 0x60, 64) == "Shanty Town TDM",
                "LianXing sees Shanty Town TDM via GameList_ExtraInfo0");

        inbox[713].clear();
        auto gl41 = original_request(msize::GameList, "gl41", sk2);
        put_i32(gl41, 0x28, 20214);  // +0x28: ApplicationID (20214 in Dark Mirror!)
        gl41[0x2c] = 1;              // +0x2c: u16 LE PageStart = 1
        gl41[0x2d] = 0;
        gl41[0x2e] = 50;             // +0x2e: u16 LE PageSize = 50
        gl41[0x2f] = 0;
        send_mls2(mid::GameList, gl41);
        require(inbox[713].size() == 2 &&
                    inbox[713][0].type == mid::GameListResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 0 &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x1c)) == dm_world &&
                    get_str(inbox[713][0].body, 0x20, 64) == "Shanty Town TDM" &&
                    get_i32(inbox[713][0].body, 0x64) == 4 &&
                    get_i32(inbox[713][0].body, 0x68) == 1 &&
                    inbox[713][0].body[0x6c] == 0 &&
                    inbox[713][1].type == mid::GameListResponse &&
                    get_i32(inbox[713][1].body, 0x18) == 0 &&
                    get_i32(inbox[713][1].body, 0x68) == 0 &&
                    inbox[713][1].body[0x6c] == 1,
                "SFDM GameList (1:41 -> 1:42, AppID=20214 @+0x28, u16 PageStart=1 @+0x2c) emits EndOfList=0 game row + trailing sentinel");

        inbox[713].clear();
        gl41[0x2c] = 2;              // +0x2c: u16 LE PageStart = 2
        gl41[0x2d] = 0;
        send_mls2(mid::GameList, gl41);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::GameListResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 1 && inbox[713][0].body[0x6c] == 1,
                "SFDM GameList page 2 (u16 PageStart=2 @+0x2c) returns MediusNoResult (1)");

        auto gi = original_request(msize::GameInfo, "gi", sk2);
        put_i32(gi, 0x28, static_cast<std::int32_t>(dm_world));
        inbox[713].clear();
        send_mls2(mid::GameInfo, gi);
        send_mls2(mid::sfco::GameInfo, gi);
        require(inbox[713].size() == 2 &&
                    inbox[713][0].type == mid::GameInfoResponse &&
                    inbox[713][0].body.size() == msize::GameInfoResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 0 &&
                    get_str(inbox[713][0].body, 0x134, 64) == "Shanty Town TDM" &&
                    inbox[713][1].type == mid::sfco::GameInfoResponse &&
                    inbox[713][1].body.size() == 0x1a0 &&
                    get_i32(inbox[713][1].body, 0x18) == 0 &&
                    get_str(inbox[713][1].body, 0x134, 64) == "Shanty Town TDM",
                "SFDM handles both class-1 GameInfo (51->52) and class-4 GameInfo (1077->1078)");

        auto jg1 = original_request(msize::JoinGame, "jg1", sk1);
        put_i32(jg1, 0x28, static_cast<std::int32_t>(dm_world));
        put_i32(jg1, 0x50, 4);
        send_mls1(mid::JoinGameRequest, jg1);
        const auto& jr1 = inbox[711].back().body;
        rtcrypto::Block dme_mod{};
        std::copy_n(jr1.begin() + 0x58, 64, dme_mod.begin());
        require(inbox[711].back().type == mid::JoinGameResponse && get_i32(jr1, 0x18) == 0 &&
                    get_i32(jr1, 0x20) == 3 && get_i32(jr1, 0x38) == static_cast<std::int32_t>(dme.tcp_port()) &&
                    dme_mod == key_sfdm.n,
                "SFDM JoinGameResponse advertises DME port and dedicated key_sfdm RSA modulus");

        auto jg2 = original_request(msize::JoinGame, "jg2", sk2);
        put_i32(jg2, 0x28, static_cast<std::int32_t>(dm_world));
        put_i32(jg2, 0x50, 4);
        send_mls2(mid::JoinGameRequest, jg2);
        require(get_i32(inbox[713].back().body, 0x18) == 0, "LianXing joins Shanty Town TDM");

        // Connect both players to SfcoDmeServer using encrypted SCE-RT 2.11 (hello=111 + key_sfdm RSA 0x92 + Aux UDP):
        TcpRawClient dme_c1, dme_c2;
        require(dme_c1.start_loopback(dme.tcp_port()) && dme_c2.start_loopback(dme.tcp_port()),
                "SFDM DME TCP clients started");
        require(dme_c1.queue(rt_message(0x24, rt211_enc_hello), 65536) &&
                    dme_c2.queue(rt_message(0x24, rt211_enc_hello), 65536),
                "SFDM DME RT 2.11 ClientHello queued");
        std::vector<std::uint8_t> rx1, rx2;
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((rx1.size() < 7 || rx2.size() < 7) && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            dme_c1.poll(rx1);
            dme_c2.poll(rx2);
        }
        require(rx1.size() >= 7 && rx1[0] == 0x25 && rx1[3] == 111 &&
                    rx2.size() >= 7 && rx2[0] == 0x25 && rx2[3] == 111,
                "SfcoDmeServer answers RT 2.11 ClientHello with version 111");
        rx1.clear();
        rx2.clear();

        require(dme_c1.queue(encrypted_message(0x12, {key_sfco.n.begin(), key_sfco.n.end()}, 7, rc1, &key_sfdm.n), 65536) &&
                    dme_c2.queue(encrypted_message(0x12, {key_sfco.n.begin(), key_sfco.n.end()}, 7, rc2, &key_sfdm.n), 65536),
                "SFDM DME 0x92 ClientCryptKeyPublic queued using key_sfdm");
        while ((rx1.size() < 71 || rx2.size() < 71) && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            dme_c1.poll(rx1);
            dme_c2.poll(rx2);
        }
        require(rx1.size() >= 71 && rx1[0] == (0x13 | 0x80) && rx2.size() >= 71 && rx2[0] == (0x13 | 0x80),
                "SfcoDmeServer completes multi-key RSA key exchange for Dark Mirror");
        auto extract_srv_rc = [&](const std::vector<std::uint8_t>& wire) {
            std::vector<std::uint8_t> dec(wire.begin() + 7, wire.begin() + 71);
            rtcrypto::rsa_decrypt(key_sfco, dec);
            const std::uint32_t h = wire[3] | (static_cast<std::uint32_t>(wire[4]) << 8) |
                                    (static_cast<std::uint32_t>(wire[5]) << 16) |
                                    (static_cast<std::uint32_t>(wire[6]) << 24);
            if (rtcrypto::rt_hash(dec, 7) != h) {
                rtcrypto::Block b{};
                std::copy(dec.begin(), dec.end(), b.begin());
                b = rtcrypto::add_mod_2_512(b, key_sfco.n);
                std::copy(b.begin(), b.end(), dec.begin());
            }
            rtcrypto::Block out_rc{};
            std::copy_n(dec.begin(), 64, out_rc.begin());
            return out_rc;
        };
        const rtcrypto::Block dme_rc1 = extract_srv_rc(rx1);
        const rtcrypto::Block dme_rc2 = extract_srv_rc(rx2);
        rx1.clear();
        rx2.clear();

        auto make_dme_c15 = [&](const std::string& sk) {
            std::vector<std::uint8_t> c106(106, 0);
            put_i32(c106, 0, static_cast<std::int32_t>(dm_world));
            put_i32(c106, 4, 20214);
            std::copy(key_sfco.n.begin(), key_sfco.n.end(), c106.begin() + 8);
            put_str(c106, 72, 17, sk);
            return c106;
        };
        require(dme_c1.queue(encrypted_message(0x15, make_dme_c15(sk1), 3, dme_rc1), 65536) &&
                    dme_c2.queue(encrypted_message(0x15, make_dme_c15(sk2), 3, dme_rc2), 65536),
                "SFDM DME encrypted ClientConnectTcpAuxUdp queued");
        while ((rx1.size() < 56 || rx2.size() < 56) && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            dme_c1.poll(rx1);
            dme_c2.poll(rx2);
        }
        const auto pre_ready_1 = open_messages(rx1, dme_rc1);
        const auto pre_ready_2 = open_messages(rx2, dme_rc2);
        require(pre_ready_1.size() == 2 && pre_ready_1[0].type == 0x07 && pre_ready_1[0].data.size() == 24 &&
                    pre_ready_1[1].type == 0x18 && pre_ready_1[1].data.size() == 18 &&
                    pre_ready_2.size() == 2 && pre_ready_2[0].type == 0x07 && pre_ready_2[0].data.size() == 24 &&
                    pre_ready_2[1].type == 0x18 && pre_ready_2[1].data.size() == 18,
                "SFDM DME TCP handshake emits 24B ServerConnectAcceptTcp (0x07) + 18B ServerInfoAuxUdp (0x18)");
        const std::uint16_t dm_pid1 =
            static_cast<std::uint16_t>(pre_ready_1[0].data[0] | (static_cast<std::uint16_t>(pre_ready_1[0].data[1]) << 8));
        const std::uint16_t dm_srv_udp1 =
            static_cast<std::uint16_t>(pre_ready_1[1].data[16] | (static_cast<std::uint16_t>(pre_ready_1[1].data[17]) << 8));
        const std::uint16_t dm_srv_udp2 =
            static_cast<std::uint16_t>(pre_ready_2[1].data[16] | (static_cast<std::uint16_t>(pre_ready_2[1].data[17]) << 8));
        rx1.clear();
        rx2.clear();

        // Bind both players' Aux UDP sockets (0x16 -> 26B 0x19) and complete DME ready (0x97 -> 2B 0x1a + 86B 0x08):
        UdpSocket dm_u1, dm_u2;
        std::string uerr;
        require(dm_u1.open(0x7f000001u, 0, &uerr) && dm_u2.open(0x7f000001u, 0, &uerr), "SFDM Aux UDP sockets open");
        auto make_dme_c16 = [&](std::uint16_t pid) {
            std::vector<std::uint8_t> c16(32, 0);
            put_i32(c16, 0, static_cast<std::int32_t>(dm_world));
            put_i32(c16, 4, 20214);
            c16[26] = static_cast<std::uint8_t>(pid & 0xffu);
            c16[27] = static_cast<std::uint8_t>((pid >> 8) & 0xffu);
            return c16;
        };
        const std::uint16_t dm_pid2 =
            static_cast<std::uint16_t>(pre_ready_2[0].data[0] | (static_cast<std::uint16_t>(pre_ready_2[0].data[1]) << 8));
        dm_u1.send_to(0x7f000001u, dm_srv_udp1, encrypted_message(0x16, make_dme_c16(dm_pid1), 3, dme_rc1));
        dm_u2.send_to(0x7f000001u, dm_srv_udp2, encrypted_message(0x16, make_dme_c16(dm_pid2), 3, dme_rc2));
        std::optional<UdpSocket::Datagram> u19_1, u19_2;
        while ((!u19_1 || !u19_2) && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            if (!u19_1) u19_1 = dm_u1.receive();
            if (!u19_2) u19_2 = dm_u2.receive();
        }
        require(u19_1.has_value() && u19_2.has_value(), "SFDM Aux UDP 0x19 accept received");
        const auto m19_1 = open_messages(u19_1->bytes, dme_rc1);
        require(m19_1.size() == 1 && m19_1[0].type == 0x19 && m19_1[0].data.size() == 26,
                "SFDM Aux UDP ServerConnectAcceptAuxUdp (0x19) is 26 bytes");

        require(dme_c1.queue(rt_message(0x97, {}), 65536) && dme_c2.queue(rt_message(0x97, {}), 65536),
                "SFDM DME ClientConnectReadyAuxUdp queued");
        while ((rx1.size() < 98 || rx2.size() < 98) && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            dme_c1.poll(rx1);
            dme_c2.poll(rx2);
        }
        const auto post_ready_1 = open_messages(rx1, dme_rc1);
        const auto post_ready_2 = open_messages(rx2, dme_rc2);
        require(post_ready_1.size() == 2 && post_ready_1[0].type == 0x1a && post_ready_1[0].data.size() == 2 &&
                    post_ready_1[1].type == 0x08 && post_ready_1[1].data.size() == 86 &&
                    post_ready_2.size() == 2 && post_ready_2[0].type == 0x1a && post_ready_2[0].data.size() == 2 &&
                    post_ready_2[1].type == 0x08 && post_ready_2[1].data.size() == 86,
                "SFDM DME ready emits 2B ServerConnectComplete (0x1a) + 86B ServerConnectNotify (0x08) to both peers");
        rx1.clear();
        rx2.clear();

        // Relay an encrypted broadcast game packet over TCP AND an Aux UDP packet between GabeLogan and LianXing:
        const std::vector<std::uint8_t> game_pkt = {0x53, 0x46, 0x44, 0x4d, 0x01, 0x02};
        require(dme_c1.queue(encrypted_message(0x02, game_pkt, 3, dme_rc1), 65536), "queue SFDM DME TCP broadcast");
        while (rx2.size() < 15 && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            dme_c1.poll(rx1);
            dme_c2.poll(rx2);
        }
        require(rx2.size() >= 15 && rx2.back() != 0xFF && (rx2[0] & 0x7f) == 0x03,
                "SfcoDmeServer relays Dark Mirror match broadcast to peer over RT 2.11 TCP");

        dm_u1.send_to(0x7f000001u, dm_srv_udp1, encrypted_message(0x02, game_pkt, 3, dme_rc1));
        std::optional<UdpSocket::Datagram> u_relayed;
        while (!u_relayed && std::chrono::steady_clock::now() < dl) {
            dme.poll(1);
            u_relayed = dm_u2.receive();
        }
        require(u_relayed.has_value() && u_relayed->bytes.size() == 3 + 4 + 2 + game_pkt.size() &&
                    u_relayed->bytes[0] == 0x83,
                "SfcoDmeServer relays Dark Mirror Aux UDP broadcast to peer");
        const std::uint32_t uh = u_relayed->bytes[3] | (static_cast<std::uint32_t>(u_relayed->bytes[4]) << 8) |
                                 (static_cast<std::uint32_t>(u_relayed->bytes[5]) << 16) |
                                 (static_cast<std::uint32_t>(u_relayed->bytes[6]) << 24);
        const std::uint16_t sender_pid =
            static_cast<std::uint16_t>(u_relayed->bytes[7] | (static_cast<std::uint16_t>(u_relayed->bytes[8]) << 8));
        std::vector<std::uint8_t> dec_app(u_relayed->bytes.begin() + 9, u_relayed->bytes.end());
        rtcrypto::rc_decrypt(dme_rc2, uh, dec_app);
        require(sender_pid == dm_pid1 && rtcrypto::rt_hash(dec_app, rtcrypto::kCtxClientSession) == uh &&
                    dec_app == game_pkt,
                "SFDM Aux UDP relayed 0x83 packet decrypts cleanly with plain sender_pid header");
    }
    // Pump DME after dme_c1/dme_c2 scope exit so DME disconnect closes dm_world before EndGameReport arrives:
    {
        const auto close_dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (srv2.games().contains(dm_world) && std::chrono::steady_clock::now() < close_dl) {
            dme.poll(1);
        }
        require(!srv2.games().contains(dm_world), "SFDM DME disconnect closes dm_world");

        // Send post-DME-disconnect EndGameReport (1:0x02, 0x7cB) with zeroed SessionKey (as sfdm.elf does at match end):
        std::vector<std::uint8_t> egr(0x7c, 0);
        put_i32(egr, 0x14, static_cast<std::int32_t>(dm_world));
        srv2_logs.clear();
        send_mls1(mid::EndGameReport, egr);
        require(std::none_of(srv2_logs.begin(), srv2_logs.end(),
                             [](const std::string& l) { return l.find("unhandled Medius request") != std::string::npos; }),
                "Post-DME-disconnect SFDM EndGameReport (zero SessionKey) is consumed cleanly without unhandled log");

        // Verify Dark Mirror buddy invite + zero-SessionKey Medius 260 (4:0x07 AddToBuddyListFwdConfirmationResponse):
        inbox[711].clear();
        inbox[713].clear();
        auto binv = original_request(0x30, "binv", sk1);
        put_i32(binv, 0x28, static_cast<std::int32_t>(uid2));
        put_i32(binv, 0x2c, 1);
        send_mls1(mid::AddToBuddyListConfirmation, binv);
        require(!inbox[711].empty() && inbox[711].back().type == mid::AddToBuddyListConfirmationResponse &&
                    get_i32(inbox[711].back().body, 0x18) == 0 &&
                    !inbox[713].empty() && inbox[713].back().type == mid::AddToBuddyListFwdConfirmation &&
                    static_cast<std::uint32_t>(get_i32(inbox[713].back().body, 0x18)) == uid1,
                "GabeLogan buddy invite forwards AddToBuddyListFwdConfirmation (259) to LianXing");

        inbox[713].clear();
        std::vector<std::uint8_t> gbi(msize::GetBuddyInvitations, 0);
        put_str(gbi, 0x00, 21, "gbi1");
        send_mls2(mid::GetBuddyInvitations, gbi);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::GetBuddyInvitationsResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 0 &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x1c)) == uid1,
                "GetBuddyInvitations (261 -> 262) lists pending invitation before acceptance");

        // sfdm.elf swBuddyList::sendPermissionResponse (0x49d33c): 0x38B with StatusCode=2 @+0x18, SessionKey="" @+0x1c,
        // OriginatorAccountID @+0x30, AddType=1 @+0x34:
        std::vector<std::uint8_t> bacc(0x38, 0);
        put_str(bacc, 0x00, 21, "bacc");
        put_i32(bacc, 0x18, 2);
        put_i32(bacc, 0x30, static_cast<std::int32_t>(uid1));
        put_i32(bacc, 0x34, 1);
        srv2_logs.clear();
        send_mls2(mid::AddToBuddyListFwdConfirmationResponse, bacc);
        send_mls2(mid::AddToBuddyListFwdConfirmationResponse, bacc);  // duplicate packet must also be consumed cleanly
        require(std::none_of(srv2_logs.begin(), srv2_logs.end(),
                             [](const std::string& l) { return l.find("unhandled Medius request") != std::string::npos; }),
                "SFDM zero-SessionKey AddToBuddyListFwdConfirmationResponse (260) + duplicate log no unhandled errors");

        inbox[713].clear();
        send_mls2(mid::GetBuddyInvitations, gbi);
        require(inbox[713].size() == 1 && inbox[713][0].type == mid::GetBuddyInvitationsResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 1 && inbox[713][0].body[0x44] == 1,
                "GetBuddyInvitations returns MediusNoResult (1) after zero-SessionKey acceptance so popup stops");

        inbox[711].clear();
        inbox[713].clear();
        send_mls1(mid::GetBuddyList, original_request(0x26, "gbl1", sk1));
        send_mls2(mid::GetBuddyListExtraInfo, std::vector<std::uint8_t>(msize::GetBuddyListExtraInfo, 0));
        require(inbox[711].size() == 1 && inbox[711][0].type == mid::GetBuddyListResponse &&
                    get_i32(inbox[711][0].body, 0x18) == 0 &&
                    static_cast<std::uint32_t>(get_i32(inbox[711][0].body, 0x1c)) == uid2 &&
                    get_str(inbox[711][0].body, 0x20, 32) == "LianXing" &&
                    inbox[713].size() == 1 && inbox[713][0].type == mid::GetBuddyListExtraInfoResponse &&
                    get_i32(inbox[713][0].body, 0x18) == 0 &&
                    static_cast<std::uint32_t>(get_i32(inbox[713][0].body, 0x1c)) == uid1 &&
                    get_str(inbox[713][0].body, 0x20, 32) == "GabeLogan",
                "Both GabeLogan and LianXing see each other in GetBuddyList and GetBuddyListExtraInfo");
    }

    // 4. Dark Mirror SVO (/SFO2PSP_SVML/*) + dedicated secondary HTTP port listener + 7-bit ASCII Community/Leaderboards:
    {
        std::string perr;
        std::uint16_t want_dm_http = 0;
        {
            TcpServer probe_p2;
            require(probe_p2.listen(0x7f000001u, 0, &perr), "probe ephemeral sfdm_http_port");
            want_dm_http = probe_p2.port();
        }

        SfcoSvoServer svo("127.0.0.1", 0x7f000001u, 0, 0, std::nullopt);
        svo.attach(&srv2);
        svo.set_sfdm_http_port(want_dm_http);
        require(svo.start(&perr) && svo.sfdm_http_port() == want_dm_http && svo.http_port() != svo.sfdm_http_port(),
                "SfcoSvoServer opens dedicated secondary sfdm_http_port alongside primary http_port");

        // Also verify shared-port mode (production 40.117.248.140 where http_port == sfdm_http_port == 10070) never double-binds:
        {
            std::string serr;
            std::uint16_t shared_p = 0;
            {
                TcpServer probe_shared;
                require(probe_shared.listen(0x7f000001u, 0, &serr), "probe shared_p");
                shared_p = probe_shared.port();
            }
            SfcoSvoServer shared_svo("127.0.0.1", 0x7f000001u, shared_p, 0, std::nullopt);
            shared_svo.attach(&srv2);
            shared_svo.set_sfdm_http_port(shared_p);
            require(shared_svo.start(&serr) && shared_svo.http_port() == shared_p &&
                        shared_svo.sfdm_http_port() == shared_p,
                    "SfcoSvoServer shares primary listener cleanly when sfdm_http_port == http_port");
        }

        // Test live TCP connection directly to sfdm_http_port:
        TcpRawClient hc;
        require(hc.start_loopback(svo.sfdm_http_port()), "TCP client connects to sfdm_http_port");
        const std::string req_wire =
            "GET /SFO2PSP_SVML/ HTTP/1.0\r\nHost: syphonfilterdm-prod.svo.pdonline.scea.com:" +
            std::to_string(svo.sfdm_http_port()) + "\r\nX-SVOTitleID: 20214\r\n\r\n";
        require(hc.queue(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(req_wire.data()),
                                                       req_wire.size()),
                         65536),
                "queue GET /SFO2PSP_SVML/");
        std::vector<std::uint8_t> hrx;
        const auto hdl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::string_view(reinterpret_cast<const char*>(hrx.data()), hrx.size()).find("</SVML>") ==
                   std::string_view::npos &&
               std::chrono::steady_clock::now() < hdl) {
            svo.poll(1);
            hc.poll(hrx);
        }
        const std::string hstr(hrx.begin(), hrx.end());
        const std::string expected_base = "http://syphonfilterdm-prod.svo.pdonline.scea.com:" +
                                          std::to_string(svo.sfdm_http_port()) + "/SFO2PSP_SVML/";
        require(hstr.find("Content-Type: text/svml\r\n") != std::string::npos &&
                    hstr.find("<BROWSER_INIT name=\"init\"/>") != std::string::npos &&
                    hstr.find("<LOBBY_PLUGIN name=\"notify\" type=\"NOTIFY\" message=\"SVO_STATE\" disconnect_fatal=\"false\"/>") !=
                        std::string::npos &&
                    hstr.find(expected_base + "home") != std::string::npos &&
                    hstr.find(expected_base + "login") != std::string::npos &&
                    hstr.find(expected_base + "createGame") != std::string::npos &&
                    hstr.find(expected_base + "finishGame") != std::string::npos,
                "Dark Mirror /SFO2PSP_SVML/ start page advertises exact Svo3 URIs on sfdm_http_port");

        // Login, cross-game rejection, createGame, finishGame, and pure 7-bit ASCII community/leaderboard SVML:
        auto dm_post = [&](std::string path, std::string query, std::string body_str, std::string cookie = {}) {
            SfcoHttpRequest r;
            r.method = "POST";
            r.path = std::move(path);
            r.query = std::move(query);
            r.cookie = std::move(cookie);
            r.host = "syphonfilterdm-prod.svo.pdonline.scea.com";
            r.svo_title_id = 20214;
            r.body.assign(body_str.begin(), body_str.end());
            return svo.handle_request(r, 0x0a020212u, false, svo.sfdm_http_port());
        };
        auto dm_get = [&](std::string path, std::string query = {}, std::string cookie = {}) {
            SfcoHttpRequest r;
            r.method = "GET";
            r.path = std::move(path);
            r.query = std::move(query);
            r.cookie = std::move(cookie);
            r.host = "syphonfilterdm-prod.svo.pdonline.scea.com";
            r.svo_title_id = 20214;
            return svo.handle_request(r, 0x0a020212u, false, svo.sfdm_http_port());
        };

        const auto wrong_ls = dm_post("/SFO2PSP_SVML/login", "", "userName=GabeLogan&passWord=pw-sfls");
        const std::string wrong_ls_svml(wrong_ls.body.begin(), wrong_ls.body.end());
        require(wrong_ls_svml.find("action=") == std::string::npos &&
                    wrong_ls_svml.find("<status><id>20601</id><message>ACCT_LOGIN_FAILED</message></status>") !=
                        std::string::npos,
                "Dark Mirror SVO login rejects Logan's Shadow password with action-free <status><message>ACCT_LOGIN_FAILED</message></status>");

        const auto ok_login = dm_post("/SFO2PSP_SVML/login.jsp", "", "userName=GabeLogan&passWord=pw-sfdm");
        const std::string ok_login_svml(ok_login.body.begin(), ok_login.body.end());
        require(ok_login.status == 200 && ok_login.content_type == "text/svml" && !ok_login.set_cookie.empty() &&
                    ok_login_svml.find("action=") == std::string::npos &&
                    ok_login_svml.find("<Login name=\"login\" accountID=\"" + std::to_string(uid1) +
                                       "\" userName=\"GabeLogan\"") != std::string::npos &&
                    ok_login_svml.find("<status><id>20600</id><message>ACCT_LOGIN_SUCCESS</message></status>") !=
                        std::string::npos,
                "Dark Mirror SVO login returns Svo3 action-free <Login><status><message>ACCT_LOGIN_SUCCESS</message></status></Login>");
        const std::string dm_cookie = ok_login.set_cookie.substr(0, ok_login.set_cookie.find(';'));

        // Two-step Svo3 CreateGameTagModule flow (sfdm.elf 0x004be230 + 0x004c7f60):
        const auto cg_tpl = dm_get("/SFO2PSP_SVML/createGame", "", dm_cookie);
        const std::string cg_tpl_svml(cg_tpl.body.begin(), cg_tpl.body.end());
        require(cg_tpl.status == 200 &&
                    cg_tpl_svml.find("<status>") == std::string::npos &&
                    cg_tpl_svml.find("action=\"" + expected_base + "createGameSubmit\"") != std::string::npos &&
                    cg_tpl_svml.find("<param name=\"scertGameID\"/>") != std::string::npos &&
                    cg_tpl_svml.find("<param name=\"hostPlayerList\"/>") != std::string::npos,
                "Dark Mirror SVO createGame step 1 serves <Create_Game action=.../createGameSubmit> parameter template");

        const auto cg_svo = dm_get("/SFO2PSP_SVML/createGameSubmit",
                                   "scertGameID=" + std::to_string(dm_world) + "&hostPlayerList=" +
                                       std::to_string(uid1) + "&remotePlayerList=" + std::to_string(uid2),
                                   dm_cookie);
        const std::string cg_svml(cg_svo.body.begin(), cg_svo.body.end());
        require(cg_svo.status == 200 &&
                    cg_svml.find("action=") == std::string::npos &&
                    cg_svml.find("<status><message>GAME_CREATE_SUCCESS</message></status>") != std::string::npos &&
                    cg_svml.find("<gameID>" + std::to_string(dm_world) + "</gameID>") != std::string::npos &&
                    cg_svml.find("<GamePlayer><status><message>GAME_CREATE_SUCCESS</message></status><id>" +
                                 std::to_string(uid1) + "</id></GamePlayer>") != std::string::npos &&
                    cg_svml.find("<GamePlayer><status><message>GAME_CREATE_SUCCESS</message></status><id>" +
                                 std::to_string(uid2) + "</id></GamePlayer>") != std::string::npos,
                "Dark Mirror SVO createGame step 2 returns action-free <Create_Game><status><message>GAME_CREATE_SUCCESS</message></status>");

        require(dm_get("/SFO2PSP_SVML/NONE", "", dm_cookie).status == 200,
                "Dark Mirror SVO /SFO2PSP_SVML/NONE fallback returns 200 OK instead of 404");

        const auto fg_svo = dm_post(
            "/SFO2PSP_SVML/finishGame", "",
            "SVOGameID=20214&scertGameID=777&AccountID=" + std::to_string(uid1) +
                "&level=18&wins=1&losses=0&totalKills=31&killsRifle=19&headshots=11&deaths=10&heals=4"
                "&clanA=" + std::to_string(dm_cell_id) + "&clanAWins=1&clanALosses=0",
            dm_cookie);
        require(fg_svo.status == 200 &&
                    std::string(fg_svo.body.begin(), fg_svo.body.end()).find("<id>20600</id>") != std::string::npos,
                "Dark Mirror SVO finishGame records match stats and returns <id>20600</id>");

        for (const char* route : {"/SFO2PSP_SVML/home", "/SFO2PSP_SVML/home/maps",
                                  "/SFO2PSP_SVML/home/leaderboard", "/SFO2PSP_SVML/home/cells"}) {
            const auto rep = dm_get(route, "", dm_cookie);
            const std::string svml(rep.body.begin(), rep.body.end());
            const bool pure_ascii = std::all_of(svml.begin(), svml.end(), [](unsigned char ch) {
                return ch == '\n' || ch == '\r' || ch == '\t' || (ch >= 0x20 && ch <= 0x7e);
            });
            require(rep.status == 200 && rep.content_type == "text/svml" && pure_ascii &&
                        svml.find("DARK MIRROR //") != std::string::npos,
                    std::string("Dark Mirror SVML page is pure 7-bit ASCII: ") + route);
            if (std::string_view(route) == "/SFO2PSP_SVML/home/leaderboard") {
                require(svml.find("[IPCA] GabeLogan") != std::string::npos && svml.find("31/10") != std::string::npos,
                        "Dark Mirror Top Agents SVML renders [IPCA] GabeLogan with 31/10 K/D");
            }
            if (std::string_view(route) == "/SFO2PSP_SVML/home/cells") {
                require(svml.find("IPCA Strike") != std::string::npos && svml.find("1-0") != std::string::npos,
                        "Dark Mirror Top Cells SVML renders IPCA Strike 1-0 record");
            }
        }
    }

    // 5. Regression test for live 01:54:39..01:54:56 UTC bug:
    //    With policy_version == 5, MAS login -> MAS disconnect -> MLS resume (via resumable_) ->
    //    Medius 21 AccountLogout -> Medius 7 AccountLogin on the SAME MLS connection must succeed (status 0, not -989!),
    //    and a subsequent MLS reconnect using that SessionKey must also resume cleanly.
    {
        cfg.policy_version = 5;
        cfg.usage_policy = "Dark Mirror EULA v5";
        OmegaServer srv_pol(
            store, cfg,
            [&](std::uint32_t c, std::vector<std::uint8_t> bytes) {
                FrameReader fr;
                fr.feed(bytes);
                while (auto f = fr.next()) inbox[c].push_back(std::move(*f));
            },
            [](std::uint32_t) {}, nullptr, [&] { return now; });

        srv_pol.on_connect(750, 0x6279e897u, ClientKind::Original);
        srv_pol.set_conn_sfco_rsa_public_key(750, key_sfdm.n);
        require(srv_pol.accept_original_client(750, 20214, "RT 1.11, software id 20214"), "accept SFDM MAS pol=5");
        auto sb = original_request(msize::MediusSessionBegin, "sb5", "");
        put_i32(sb, 0x18, 1);
        srv_pol.on_frame(750, Frame{mid::MediusSessionBegin, sb});
        const std::string sk5 = get_str(inbox[750].back().body, 0x1c, 17);
        srv_pol.on_frame(750, Frame{mid::GetPolicy, request::policy(sk5, false)});
        srv_pol.on_frame(750, Frame{mid::AccountLogin, request::login(sk5, "GabeLogan", "pw-sfdm")});
        require(inbox[750].back().type == mid::AccountLoginResponse &&
                    get_i32(inbox[750].back().body, 0x18) == status::Success,
                "Initial MAS login with policy_version=5 succeeds");
        srv_pol.on_disconnect(750);  // MAS disconnects -> saved into resumable_

        srv_pol.on_connect(751, 0x6279e897u, ClientKind::Original);
        srv_pol.set_conn_sfco_rsa_public_key(751, key_sfdm.n);
        require(srv_pol.accept_original_client(751, 20214, "RT 1.11, software id 20214", sk5),
                "MLS connection 751 resumes GabeLogan from resumable_");

        // Explicit AccountLogout (Medius 21 -> 22) on MLS 751:
        auto lo = original_request(msize::AccountLogout, "lo5", sk5);
        srv_pol.on_frame(751, Frame{mid::AccountLogout, lo});
        require(inbox[751].back().type == mid::AccountLogoutResponse &&
                    get_i32(inbox[751].back().body, 0x18) == status::Success,
                "AccountLogout (Medius 21) succeeds on MLS 751");

        // Re-login (Medius 7 -> 8) on the SAME MLS 751 without re-fetching GetPolicy:
        srv_pol.on_frame(751, Frame{mid::AccountLogin, request::login(sk5, "GabeLogan", "pw-sfdm")});
        require(inbox[751].back().type == mid::AccountLoginResponse &&
                    get_i32(inbox[751].back().body, 0x18) == status::Success,
                "Re-login (Medius 7) on same MLS connection after AccountLogout succeeds without -989");
        srv_pol.on_disconnect(751);

        // And a fresh MLS reconnect carrying sk5 also resumes cleanly:
        srv_pol.on_connect(752, 0x6279e897u, ClientKind::Original);
        srv_pol.set_conn_sfco_rsa_public_key(752, key_sfdm.n);
        require(srv_pol.accept_original_client(752, 20214, "RT 1.11, software id 20214", sk5),
                "Second MLS reconnect carrying reused SessionKey resumes cleanly");
        srv_pol.on_disconnect(752);
    }

    std::filesystem::remove(acct_path);
    std::filesystem::remove(psp_base);
    std::filesystem::remove(std::filesystem::path(psp_base.string() + ".files"));
    std::filesystem::remove(std::filesystem::path(psp_base.string() + ".stats"));
}

void test_online_server() {
    test_hashes();
    test_discord_and_mission_decode();
    test_codecs();
    test_online_settings();
    test_accounts();
    test_login_and_moderation();
    test_games_chat_platforms();
    test_original_kind_gets_no_extensions();
    test_ps2_kind_gets_only_original_messages();
    test_game_password();
    test_cheat_policy_mixed_games();
    test_policy_and_announcements();
    test_stats_and_results();
    test_operations_limits();
    test_anti_abuse();
    test_password_workers();
    test_tcp_loopback();
    test_tcp_blocking_client_guard();
    test_online_lobby_host();
    test_relay_codec();
    test_relay_core();
    test_relay_server();
    test_relay_socket();
    test_upnp();
    test_portmap();
    test_portmap_notices();
    test_admin_status();
    test_buddies();
    test_agency_cells();
    test_system_messages();
    test_protocol_fuzz();
    test_original_wire();
    test_original_security();
    test_combat_ops_lobby();
    test_combat_ops_games();
    test_combat_ops_vita_signin_svo_and_dme();
    test_logans_shadow_online();
    test_dark_mirror_online();
    test_psp_cells_buddies_and_ignore();
    test_psp_stats_leaderboards_and_isolation();
    test_psp_svo_latency_and_dme_staging_cleanup();
    test_psp_live_hardware_bugfixes();
    test_psp_dme_match_launch_and_buddy_status();
    test_uya_transport_probe();
    test_dns_responder();
    test_original_connect_flow();
    test_port_retail_flow();
    test_port_region_routing();
    test_port_behind_tls();
    test_port_listener_default();
    test_original_channels();
    test_original_mgcl_host();
    test_original_wire_port_host();
    test_original_two_clients();
    test_recent_players_and_chat_filter();
    test_lifecycle();
    test_durable_files();
}
