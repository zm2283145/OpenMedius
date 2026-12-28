#pragma once
// PORT-ONLY (not in the original; checkpoint 132on1, research/ONLINE.md §5.2): omega_server's account store. The
// original accounts lived on SCEA's Medius servers; the client only sends AccountRegistration (id 9, 0x00445b90) and
// AccountLogin (id 7, 0x00445420) with a name and a password (32 bytes each). This store keeps, per account, a salted
// PBKDF2-HMAC-SHA-256 digest of the password (never the text), the admin flag and the ban (until when, why).
//
// File format (UTF-8 text, one account per line, tab separated; '#' lines are comments):
//   account <id> <name> <salt hex> <digest hex> <iterations> <admin 0|1> <ban_until> <created> <accepted policy version> <ban reason>
// ban_until: 0 = not banned, kBanForever = permanent, else a Unix time in seconds. The reason is the rest of the line
// (tabs and newlines in a reason are written as spaces). Writes go to "<file>.tmp" and replace the file; checkpoint
// 132on2d keeps rotated backups ("<file>.bak.1" newest, online_files.hpp).
//
// Hashing (132on2d review, ONLINE.md §6.10): PBKDF2-HMAC-SHA-256, a 16-byte random salt per digest, 32-byte digests
// compared in constant time; the iteration count is stored per account, so raising the server's count (the default
// is kDefaultPbkdf2Iterations) upgrades each account's digest at its next successful login (upgrade_hash).

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <span>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace omega::online {

class PostgresPlayerStore;

constexpr std::uint64_t kBanForever = ~std::uint64_t{0};
constexpr std::size_t kMaxAccountName = 31;  // the request's AccountName[32] with its NUL
constexpr std::size_t kMaxPassword = 31;     // Password[32]
constexpr std::uint32_t kDefaultPbkdf2Iterations = 120000;  // 132on2d (was 20000; ONLINE.md §6.10)

struct Account {
    std::uint32_t id = 0;
    std::string name;
    std::string salt_hex;
    std::string digest_hex;
    std::uint32_t iterations = 0;
    bool admin = false;
    bool moderator = false;
    std::string game_id;                // game scope ("sfos", "socom2", ..., or ""/"all" for global/legacy)
    std::set<std::string> mod_games;    // per-game moderator permissions (e.g. {"sfos", "socom2"})
    std::string totp_secret;            // Base32 secret when TOTP MFA is enabled; empty: disabled
    std::uint64_t totp_last_step = 0;   // last accepted 30 s TOTP step (replay protection)
    std::uint64_t ban_until = 0;
    std::uint64_t created = 0;
    std::uint32_t accepted_policy = 0;  // the policy version accepted at the last login (0: never)
    std::string ban_reason;
    std::uint32_t last_ip = 0;          // most recent IPv4 address used by this account (0: unknown)
    std::string sfco_psid_hash;         // SHA-256 hex digest of bound 16-byte OpenPSID for Combat Ops (empty: unbound)

    static std::string_view effective_game_id(std::string_view gid) {
        return gid.empty() ? std::string_view("sfos") : gid;
    }
    std::string_view effective_game() const { return effective_game_id(game_id); }

    bool banned_at(std::uint64_t now) const { return ban_until != 0 && (ban_until == kBanForever || now < ban_until); }
    bool can_moderate_game(std::string_view gid) const {
        if (admin || moderator) return true;
        if (gid.empty()) return !mod_games.empty();
        return mod_games.contains(std::string(gid));
    }
    bool can_access_game(std::string_view gid, bool separate_users) const {
        if (!separate_users || gid.empty() || game_id == "all") return true;
        return effective_game() == gid;
    }
};

enum class CreateResult { Created, NameTaken, BadName, BadPassword };
enum class CheckResult { Ok, NotFound, WrongPassword, Banned };

class AccountStore {
public:
    // file empty: memory only (tests). iterations: the PBKDF2 cost of new digests.
    explicit AccountStore(std::filesystem::path file = {}, std::uint32_t iterations = kDefaultPbkdf2Iterations);
    // Rotated backups kept by save() (0: none), at most one per interval (seconds; 0: at every save).
    void set_backups(int count, std::uint64_t interval_seconds) { backups_ = count, backup_interval_ = interval_seconds; }
    std::uint32_t iterations() const { return iterations_; }

    void load();  // a missing file is an empty store; a malformed line throws std::runtime_error
    void load(std::istream& snapshot);
    void save() const;
    void use_postgres(PostgresPlayerStore& storage) { postgres_ = &storage; }

    CreateResult create(std::string_view name, std::string_view password, std::uint64_t now,
                        std::uint32_t* id_out = nullptr, std::string_view game_scope = {});
    CheckResult check(std::string_view name, std::string_view password, std::uint64_t now,
                      const Account** out = nullptr, std::string_view game_scope = {}) const;

    // 132on2h: the same two operations with the PBKDF2 work taken out, so a server can run it on worker threads
    // (pbkdf2_sha256(password, params.salt, params.iterations, 32) is pure): create() == the checks, new_hash_params,
    // the digest, create_with_digest; check() == hash_params, the digest, check_digest.
    struct HashParams {
        std::vector<std::uint8_t> salt;
        std::uint32_t iterations = 0;
    };
    HashParams new_hash_params() const;  // a fresh random salt at the store's cost
    HashParams hash_params(std::string_view name, std::string_view game_scope = {}) const;
    CreateResult create_with_digest(std::string_view name, const HashParams& params, std::span<const std::uint8_t> digest,
                                    std::uint64_t now, std::uint32_t* id_out = nullptr,
                                    std::string_view game_scope = {});
    CheckResult check_digest(std::string_view name, std::span<const std::uint8_t> digest, std::uint64_t now,
                             const Account** out = nullptr, std::string_view game_scope = {}) const;
    // After a successful check: rehashes the password with the store's iteration count when the account's digest
    // used fewer (true: changed, save the store).
    bool upgrade_hash(std::uint32_t id, std::string_view password);

    const Account* find(std::string_view name, std::string_view game_scope = {}) const;  // case-insensitive
    const Account* find_exact_game(std::string_view name, std::string_view game_scope) const;
    const Account* find(std::uint32_t id) const;
    bool set_admin(std::string_view name, bool admin, std::string_view game_scope = {});
    bool set_admin(std::uint32_t id, bool admin);
    bool set_moderator(std::string_view name, bool moderator, std::string_view game_scope = {});
    bool set_moderator(std::uint32_t id, bool moderator);
    bool set_game_id(std::string_view name, std::string_view game_id, std::string_view game_scope = {});
    bool set_game_id(std::uint32_t id, std::string_view game_id);
    bool set_mod_games(std::string_view name, const std::set<std::string>& games, std::string_view game_scope = {});
    bool set_mod_games(std::uint32_t id, const std::set<std::string>& games);
    bool add_mod_game(std::string_view name, std::string_view game_id, std::string_view game_scope = {});
    bool add_mod_game(std::uint32_t id, std::string_view game_id);
    bool remove_mod_game(std::string_view name, std::string_view game_id, std::string_view game_scope = {});
    bool remove_mod_game(std::uint32_t id, std::string_view game_id);
    bool set_totp(std::string_view name, std::string_view base32_secret, std::string_view game_scope = {});
    bool set_totp(std::uint32_t id, std::string_view base32_secret);
    bool verify_and_consume_totp(std::string_view name, std::string_view code, std::uint64_t now,
                                 std::string_view game_scope = {});
    bool verify_and_consume_totp(std::uint32_t id, std::string_view code, std::uint64_t now);
    bool ban(std::string_view name, std::uint64_t until, std::string_view reason, std::string_view game_scope = {});
    bool ban(std::uint32_t id, std::uint64_t until, std::string_view reason);
    bool unban(std::string_view name, std::string_view game_scope = {});
    bool unban(std::uint32_t id);
    bool set_password(std::string_view name, std::string_view password, std::string_view game_scope = {});
    bool set_password(std::uint32_t id, std::string_view password);
    bool set_password_with_digest(std::string_view name, const HashParams& params,
                                  std::span<const std::uint8_t> digest, std::string_view game_scope = {});
    bool set_password_with_digest(std::uint32_t id, const HashParams& params,
                                  std::span<const std::uint8_t> digest);
    bool set_accepted_policy(std::uint32_t id, std::uint32_t version);
    bool set_last_ip(std::uint32_t id, std::uint32_t ip);
    bool set_sfco_psid_hash(std::uint32_t id, std::string_view hash_hex);
    const Account* active_ban_for_ip(std::uint32_t ip, std::uint64_t now) const;
    const std::vector<Account>& accounts() const { return accounts_; }

    bool erase(std::uint32_t id);
    const std::set<std::uint32_t>& deleted_ids() const { return deleted_ids_; }

    static bool valid_name(std::string_view name);
    static bool valid_password(std::string_view password);

private:
    Account* find_mutable(std::string_view name, std::string_view game_scope = {});
    Account* find_mutable(std::uint32_t id);
    void hash_into(Account& a, std::string_view password) const;

    std::filesystem::path file_;
    PostgresPlayerStore* postgres_ = nullptr;
    std::uint32_t iterations_;
    int backups_ = 0;
    std::uint64_t backup_interval_ = 0;
    std::vector<Account> accounts_;
    std::uint32_t next_id_ = 1;
    std::set<std::uint32_t> deleted_ids_;
};

}  // namespace omega::online
