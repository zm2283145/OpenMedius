// Public web-player authentication against the same store and original-wire
// account path used by SFOLobby. No HTTP listener or game session is created.
#include "online_accounts.hpp"
#include "online_client.hpp"
#include "online_protocol.hpp"
#include "online_server.hpp"

#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace omega::online;

void require(bool yes, const char* why) {
    if (!yes) throw std::runtime_error(std::string("online player auth: ") + why);
}

struct Harness {
    AccountStore accounts{{}, 1000};
    std::uint64_t now = 1700000000;
    std::map<std::uint32_t, std::vector<Frame>> inbox;
    OmegaServer server;
    explicit Harness(ServerConfig config = {})
        : server(accounts, std::move(config),
                 [this](std::uint32_t id, std::vector<std::uint8_t> bytes) {
                     FrameReader reader;
                     reader.feed(bytes);
                     while (auto frame = reader.next()) inbox[id].push_back(std::move(*frame));
                 }, [](std::uint32_t) {}, [](const std::string&) {}, [this] { return now; }) {}
    Frame take(std::uint32_t id, std::uint16_t type) {
        auto& frames = inbox[id];
        for (auto it = frames.begin(); it != frames.end(); ++it) {
            if (it->type != type) continue;
            Frame frame = std::move(*it);
            frames.erase(it);
            return frame;
        }
        throw std::runtime_error("online player auth: missing original response");
    }
};

void test_web_account_on_original_wire() {
    ServerConfig config;
    config.policy_version = 7;
    Harness h(config);
    OmegaServer::PlayerSignIn created;
    h.server.player_register(0x0a000001, "PortalAgent", "shared-password", 7,
                             [&](auto r) { created = std::move(r); });
    require(created.ok && created.account_id && created.name == "PortalAgent", "web registration succeeds");
    require(h.accounts.find("portalagent") && h.accounts.find("portalagent")->accepted_policy == 7,
            "web account uses the shared case-insensitive store and current policy version");
    require(h.server.players().empty(), "web registration does not create an in-game presence");

    constexpr std::uint32_t conn = 41;
    h.server.on_connect(conn, 0x0a000002, ClientKind::Original);
    h.server.on_frame(conn, {mid::SessionBegin, request::session_begin("sb")});
    const auto key = get_str(h.take(conn, mid::SessionBeginResponse).body, kSessionKeyOffset, kSessionKeyLength);
    h.server.on_frame(conn, {mid::GetPolicy, request::policy(key, false)});
    h.take(conn, mid::GetPolicyResponse);
    h.server.on_frame(conn, {mid::GetPolicy, request::policy(key, true)});
    h.take(conn, mid::GetPolicyResponse);
    h.server.on_frame(conn, {mid::AccountLogin, request::login(key, "PortalAgent", "shared-password")});
    const auto answer = h.take(conn, mid::AccountLoginResponse);
    require(get_i32(answer.body, kStatusOffset) == status::Success &&
            static_cast<std::uint32_t>(get_i32(answer.body, 0x1c)) == created.account_id,
            "original-wire login accepts the web-created account and same password");
}

void test_web_auth_guards() {
    Harness h;
    OmegaServer::PlayerSignIn answer;
    auto result = [&](auto r) { answer = std::move(r); };
    h.server.player_register(1, "Shared", "password", 1, result);
    require(answer.ok, "setup registration");
    h.server.player_sign_in(2, "shared", "password", result);
    require(answer.ok && answer.name == "Shared", "case-insensitive player sign-in");
    h.server.player_sign_in(2, "shared", "wrong", result);
    require(!answer.ok && answer.error == "denied", "wrong password is denied generically");
    h.server.player_sign_in(2, "missing", "wrong", result);
    require(!answer.ok && answer.error == "denied", "missing account gets the same public denial");
    require(h.accounts.ban("Shared", kBanForever, "private reason"), "ban fixture");
    h.server.player_sign_in(3, "Shared", "password", result);
    require(!answer.ok && answer.error == "denied" && answer.error.find("private reason") == std::string::npos,
            "banned account and private ban reason are not exposed");
    h.server.player_register(4, "SHARED", "another", 1, result);
    require(!answer.ok && answer.error == "account name is taken", "case-insensitive duplicate registration");
    h.server.player_register(4, "TooLongNameThatWillNotFitOnThePS2", "another", 1, result);
    require(!answer.ok, "PS2 name field limit applies to portal registration");

    ServerConfig disabled;
    disabled.player_registration_enabled = false;
    Harness off(disabled);
    off.server.player_register(5, "Disabled", "password", 1, result);
    require(!answer.ok && !off.accounts.find("Disabled"), "registration config disables only the web create path");
    h.server.player_register(6, "Stale", "password", 2, result);
    require(!answer.ok && !h.accounts.find("Stale"), "stale policy version is rejected");

    ServerConfig bounded;
    bounded.login_attempts_per_ip = 1;
    Harness rate(bounded);
    rate.server.player_sign_in(9, "Unknown", "password", result);
    require(!answer.ok && !answer.throttled, "unknown account is checked through the normal hash path");
    rate.server.player_sign_in(9, "Unknown", "password", result);
    require(!answer.ok && answer.throttled, "web sign-in uses the per-IP login attempt limit");
    ServerConfig parsed;
    parse_server_config("player_registration_enabled=0\n", parsed);
    require(!parsed.player_registration_enabled, "registration switch is parsed from server config");
}

void test_async_registration_races_and_save_failure() {
    Harness h;
    using Job = std::pair<OmegaServer::PasswordWork, OmegaServer::PasswordDone>;
    std::vector<Job> jobs;
    h.server.set_hash_runner([&](auto work, auto done) { jobs.emplace_back(std::move(work), std::move(done)); });
    auto finish = [&] {
        Job job = std::move(jobs.front());
        jobs.erase(jobs.begin());
        job.second(job.first());
    };
    OmegaServer::PlayerSignIn first, second, stale;
    h.server.player_register(1, "Race", "password", 1, [&](auto r) { first = std::move(r); });
    h.server.player_register(2, "RACE", "password", 1, [&](auto r) { second = std::move(r); });
    require(jobs.size() == 2 && !h.accounts.find("Race") && h.server.password_jobs_pending() == 2,
            "registration work is asynchronous and no account exists before completion");
    finish(); finish();
    require(first.ok && !second.ok && second.error == "account name is taken" &&
            h.server.password_jobs_pending() == 0, "second completion rechecks case-insensitive name ownership");
    h.server.player_register(3, "PolicyRace", "password", 1, [&](auto r) { stale = std::move(r); });
    require(jobs.size() == 1, "policy race has pending password work");
    h.server.admin_command("policy usage revised", "console");
    finish();
    require(!stale.ok && !h.accounts.find("PolicyRace"), "changed policy is rechecked before account creation");
    OmegaServer::PlayerSignIn asynchronous;
    h.server.player_sign_in(5, "Race", "password", [&](auto r) { asynchronous = std::move(r); });
    require(jobs.size() == 1 && !asynchronous.ok && h.server.password_jobs_pending() == 1,
            "player sign-in waits for bounded password work");
    finish();
    require(asynchronous.ok && asynchronous.account_id == first.account_id && h.server.password_jobs_pending() == 0,
            "completed player sign-in returns the shared account ID without a game session");

    // A save failure must leave no web-only account in memory that a PS2
    // connection could use while the on-disk account file lacks it.
    const auto blocker = std::filesystem::temp_directory_path() /
        ("omega-player-auth-blocker-" + std::to_string(reinterpret_cast<std::uintptr_t>(&h)));
    { std::ofstream file(blocker); file << "not a directory"; }
    AccountStore disk(blocker / "accounts.txt", 1000);
    OmegaServer server(disk, {}, [](std::uint32_t, std::vector<std::uint8_t>) {},
                       [](std::uint32_t) {}, [](const std::string&) {}, [] { return 1700000000ULL; });
    OmegaServer::PlayerSignIn failed;
    server.player_register(4, "NotDurable", "password", 1, [&](auto r) { failed = std::move(r); });
    require(!failed.ok && !disk.find("NotDurable"), "failed durable save rolls back the in-memory registration");
    std::filesystem::remove(blocker);

    ServerConfig limited;
    limited.registrations_per_hour = 1;
    Harness bounded(limited);
    std::vector<Job> bounded_jobs;
    bounded.server.set_hash_runner([&](auto work, auto done) {
        bounded_jobs.emplace_back(std::move(work), std::move(done));
    });
    OmegaServer::PlayerSignIn one, two;
    bounded.server.player_register(8, "First", "password", 1, [&](auto r) { one = std::move(r); });
    bounded.server.player_register(8, "Second", "password", 1, [&](auto r) { two = std::move(r); });
    require(bounded_jobs.size() == 2, "pending registration work may share an IP");
    for (auto& job : bounded_jobs) job.second(job.first());
    require(one.ok && !two.ok && two.throttled && !bounded.accounts.find("Second"),
            "the hourly registration limit is rechecked when pending work finishes");
}
} // namespace

void test_online_player_auth() {
    test_web_account_on_original_wire();
    test_web_auth_guards();
    test_async_registration_races_and_save_failure();
}
