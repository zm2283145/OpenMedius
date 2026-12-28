// PORT-ONLY (checkpoint 132on1): see online_accounts.hpp.
#include "online_accounts.hpp"

#include "online_files.hpp"
#include "online_hash.hpp"
#include "online_postgres.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace omega::online {
namespace {

bool same_ci(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

std::vector<std::string> split_tabs(const std::string& line, std::size_t max_fields) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (out.size() + 1 < max_fields) {
        const std::size_t tab = line.find('\t', start);
        if (tab == std::string::npos) break;
        out.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
    out.push_back(line.substr(start));
    return out;
}

std::string one_line(std::string_view s) {
    std::string out(s);
    for (char& c : out)
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    return out;
}

}  // namespace

AccountStore::AccountStore(std::filesystem::path file, std::uint32_t iterations)
    : file_(std::move(file)), iterations_(iterations ? iterations : 1) {}

bool AccountStore::valid_name(std::string_view name) {
    if (name.empty() || name.size() > kMaxAccountName) return false;
    for (char c : name) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f || c == '\t') return false;
    }
    return name.front() != ' ' && name.back() != ' ';
}

bool AccountStore::valid_password(std::string_view password) {
    return !password.empty() && password.size() <= kMaxPassword;
}

void AccountStore::load() {
    if (postgres_ || file_.empty() || !std::filesystem::exists(file_)) {
        std::istringstream in(postgres_ ? postgres_->read(PlayerStore::Accounts) : std::string{});
        return load(in);
    }
    std::ifstream in(file_, std::ios::binary);
    if (!in) throw std::runtime_error("accounts: cannot read " + file_.string());
    load(in);
}

void AccountStore::load(std::istream& in) {
    accounts_.clear();
    next_id_ = 1;
    deleted_ids_.clear();
    std::string line;
    int number = 0;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pending_ips;
    std::set<std::uint32_t> pending_moderators;
    std::vector<std::pair<std::uint32_t, std::string>> pending_game_ids;
    std::vector<std::pair<std::uint32_t, std::string>> pending_mod_games;
    struct PendingTotp {
        std::uint32_t id = 0;
        std::string secret;
        std::uint64_t last_step = 0;
    };
    std::vector<PendingTotp> pending_totps;
    std::vector<std::pair<std::uint32_t, std::string>> pending_sfco_psids;
    while (std::getline(in, line)) {
        ++number;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("# deleted-id ", 0) == 0) {
            const auto text = line.substr(13);
            if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos) throw std::runtime_error("accounts: invalid deleted id");
            const auto value = std::stoull(text);
            if (!value || value >= UINT32_MAX) throw std::runtime_error("accounts: invalid deleted id");
            deleted_ids_.insert(static_cast<std::uint32_t>(value));
            next_id_ = std::max(next_id_, static_cast<std::uint32_t>(value + 1));
        } else if (line.rfind("# last-ip\t", 0) == 0) {
            const auto f = split_tabs(line.substr(10), 2);
            if (f.size() == 2) {
                try {
                    const auto id = static_cast<std::uint32_t>(std::stoul(f[0]));
                    const auto ip = static_cast<std::uint32_t>(std::stoul(f[1]));
                    pending_ips.emplace_back(id, ip);
                } catch (const std::exception&) {
                }
            }
        } else if (line.rfind("# moderator\t", 0) == 0) {
            const auto text = line.substr(12);
            try {
                const auto id = static_cast<std::uint32_t>(std::stoul(text));
                if (id != 0) pending_moderators.insert(id);
            } catch (const std::exception&) {
            }
        } else if (line.rfind("# game-id\t", 0) == 0) {
            const auto f = split_tabs(line.substr(10), 2);
            if (f.size() == 2 && !f[1].empty()) {
                try {
                    const auto id = static_cast<std::uint32_t>(std::stoul(f[0]));
                    if (id != 0) pending_game_ids.emplace_back(id, f[1]);
                } catch (const std::exception&) {
                }
            }
        } else if (line.rfind("# mod-game\t", 0) == 0) {
            const auto f = split_tabs(line.substr(11), 2);
            if (f.size() == 2 && !f[1].empty()) {
                try {
                    const auto id = static_cast<std::uint32_t>(std::stoul(f[0]));
                    if (id != 0) pending_mod_games.emplace_back(id, f[1]);
                } catch (const std::exception&) {
                }
            }
        } else if (line.rfind("# totp\t", 0) == 0) {
            const auto f = split_tabs(line.substr(7), 3);
            if (f.size() >= 2) {
                try {
                    const auto id = static_cast<std::uint32_t>(std::stoul(f[0]));
                    std::vector<std::uint8_t> raw;
                    if (id != 0 && from_base32(f[1], &raw) && raw.size() >= 10) {
                        const std::uint64_t step = f.size() >= 3 ? std::stoull(f[2]) : 0;
                        pending_totps.push_back(PendingTotp{id, f[1], step});
                    }
                } catch (const std::exception&) {
                }
            }
        } else if (line.rfind("# sfco-psid\t", 0) == 0) {
            const auto f = split_tabs(line.substr(12), 2);
            if (f.size() == 2 && !f[1].empty()) {
                try {
                    const auto id = static_cast<std::uint32_t>(std::stoul(f[0]));
                    (void)from_hex(f[1]);
                    if (id != 0) pending_sfco_psids.emplace_back(id, f[1]);
                } catch (const std::exception&) {
                }
            }
        }
        if (line.empty() || line[0] == '#') continue;
        const auto f = split_tabs(line, 11);
        if (f.size() != 11 || f[0] != "account")
            throw std::runtime_error("accounts: malformed line " + std::to_string(number));
        Account a;
        try {
            a.id = static_cast<std::uint32_t>(std::stoul(f[1]));
            a.name = f[2];
            a.salt_hex = f[3];
            a.digest_hex = f[4];
            a.iterations = static_cast<std::uint32_t>(std::stoul(f[5]));
            a.admin = f[6] == "1";
            a.ban_until = std::stoull(f[7]);
            a.created = std::stoull(f[8]);
            a.accepted_policy = static_cast<std::uint32_t>(std::stoul(f[9]));
            a.ban_reason = f[10];
            (void)from_hex(a.salt_hex);
            (void)from_hex(a.digest_hex);
        } catch (const std::exception&) {
            throw std::runtime_error("accounts: malformed line " + std::to_string(number));
        }
        if (!valid_name(a.name) || a.iterations == 0)
            throw std::runtime_error("accounts: malformed line " + std::to_string(number));
        next_id_ = std::max(next_id_, a.id + 1);
        accounts_.push_back(std::move(a));
    }
    if (in.bad()) throw std::runtime_error("accounts: input read failed");
    for (const auto& [id, ip] : pending_ips) {
        for (auto& a : accounts_) {
            if (a.id == id) {
                a.last_ip = ip;
                break;
            }
        }
    }
    for (const auto id : pending_moderators) {
        for (auto& a : accounts_) {
            if (a.id == id) {
                a.moderator = true;
                break;
            }
        }
    }
    for (const auto& [id, gid] : pending_game_ids) {
        for (auto& a : accounts_) {
            if (a.id == id) {
                a.game_id = gid;
                break;
            }
        }
    }
    for (const auto& [id, gid] : pending_mod_games) {
        for (auto& a : accounts_) {
            if (a.id == id) {
                a.mod_games.insert(gid);
                break;
            }
        }
    }
    for (const auto& t : pending_totps) {
        for (auto& a : accounts_) {
            if (a.id == t.id) {
                a.totp_secret = t.secret;
                a.totp_last_step = t.last_step;
                break;
            }
        }
    }
    for (const auto& [id, psid] : pending_sfco_psids) {
        for (auto& a : accounts_) {
            if (a.id == id) {
                a.sfco_psid_hash = psid;
                break;
            }
        }
    }
    std::erase_if(accounts_, [this](const Account& a) { return deleted_ids_.contains(a.id); });
}

void AccountStore::save() const {
    if (!postgres_ && file_.empty()) return;
    std::ostringstream out;
    out << "# omega_server accounts (PORT-ONLY). Passwords are salted PBKDF2-HMAC-SHA-256 digests.\n";
    out << "# account\tid\tname\tsalt\tdigest\titerations\tadmin\tban_until\tcreated\taccepted_policy\tban_reason\n";
    for (const auto id : deleted_ids_) out << "# deleted-id " << id << '\n';
    for (const auto& a : accounts_)
        if (a.last_ip != 0) out << "# last-ip\t" << a.id << '\t' << a.last_ip << '\n';
    for (const auto& a : accounts_)
        if (a.moderator) out << "# moderator\t" << a.id << '\n';
    for (const auto& a : accounts_)
        if (!a.game_id.empty()) out << "# game-id\t" << a.id << '\t' << one_line(a.game_id) << '\n';
    for (const auto& a : accounts_)
        for (const auto& gid : a.mod_games)
            if (!gid.empty()) out << "# mod-game\t" << a.id << '\t' << one_line(gid) << '\n';
    for (const auto& a : accounts_)
        if (!a.totp_secret.empty()) out << "# totp\t" << a.id << '\t' << a.totp_secret << '\t' << a.totp_last_step << '\n';
    for (const auto& a : accounts_)
        if (!a.sfco_psid_hash.empty()) out << "# sfco-psid\t" << a.id << '\t' << one_line(a.sfco_psid_hash) << '\n';
    for (const auto& a : accounts_)
        out << "account\t" << a.id << '\t' << a.name << '\t' << a.salt_hex << '\t' << a.digest_hex << '\t'
            << a.iterations << '\t' << (a.admin ? 1 : 0) << '\t' << a.ban_until << '\t' << a.created << '\t'
            << a.accepted_policy << '\t' << one_line(a.ban_reason) << '\n';
    if (postgres_) postgres_->write(PlayerStore::Accounts, out.view());
    else write_file_atomic(file_, out.str(), backups_, backup_interval_);
}

bool AccountStore::erase(std::uint32_t id) {
    if (!find(id)) return false;
    deleted_ids_.insert(id);
    std::erase_if(accounts_, [id](const Account& a) { return a.id == id; });
    return true;
}

void AccountStore::hash_into(Account& a, std::string_view password) const {
    const auto salt = random_bytes(16);
    a.salt_hex = to_hex(salt);
    a.iterations = iterations_;
    a.digest_hex = to_hex(pbkdf2_sha256(password, salt, a.iterations, 32));
}

CreateResult AccountStore::create(std::string_view name, std::string_view password, std::uint64_t now,
                                  std::uint32_t* id_out, std::string_view game_scope) {
    if (!valid_name(name)) return CreateResult::BadName;
    if (!valid_password(password)) return CreateResult::BadPassword;
    const Account* taken = game_scope.empty() ? find(name) : find_exact_game(name, game_scope);
    if (taken) return CreateResult::NameTaken;
    const HashParams params = new_hash_params();
    return create_with_digest(name, params, pbkdf2_sha256(password, params.salt, params.iterations, 32), now, id_out,
                              game_scope);
}

AccountStore::HashParams AccountStore::new_hash_params() const { return HashParams{random_bytes(16), iterations_}; }

AccountStore::HashParams AccountStore::hash_params(std::string_view name, std::string_view game_scope) const {
    // 132on2d review: an unknown name costs the same PBKDF2 work as a real check, so the time does not tell which
    // names exist (the status still does: the original client shows ACCOUNT_NOT_FOUND, 0x004475e0; the login
    // throttle bounds it).
    if (const Account* a = find(name, game_scope)) return HashParams{from_hex(a->salt_hex), a->iterations};
    return HashParams{std::vector<std::uint8_t>(16, 0x5a), iterations_};
}

CreateResult AccountStore::create_with_digest(std::string_view name, const HashParams& params,
                                              std::span<const std::uint8_t> digest, std::uint64_t now,
                                              std::uint32_t* id_out, std::string_view game_scope) {
    if (!valid_name(name)) return CreateResult::BadName;
    const Account* taken = game_scope.empty() ? find(name) : find_exact_game(name, game_scope);
    if (taken) return CreateResult::NameTaken;  // (taken while the digest was computed)
    while (next_id_ >= 10 && next_id_ <= 12) ++next_id_;  // Reserve IDs 10..12 for Combat Ops service lists.
    if (next_id_ == UINT32_MAX || digest.size() != 32) return CreateResult::BadName;
    Account a;
    a.id = next_id_++;
    a.name = std::string(name);
    if (!game_scope.empty()) {
        a.game_id = std::string(game_scope == "all" ? std::string_view("all") : Account::effective_game_id(game_scope));
    }
    a.created = now;
    a.salt_hex = to_hex(params.salt);
    a.iterations = params.iterations;
    a.digest_hex = to_hex(digest);
    if (id_out) *id_out = a.id;
    accounts_.push_back(std::move(a));
    return CreateResult::Created;
}

CheckResult AccountStore::check(std::string_view name, std::string_view password, std::uint64_t now,
                                const Account** out, std::string_view game_scope) const {
    const HashParams params = hash_params(name, game_scope);
    return check_digest(name, pbkdf2_sha256(password, params.salt, params.iterations, 32), now, out, game_scope);
}

CheckResult AccountStore::check_digest(std::string_view name, std::span<const std::uint8_t> digest, std::uint64_t now,
                                       const Account** out, std::string_view game_scope) const {
    const Account* a = find(name, game_scope);
    if (out) *out = a;
    if (!a) return CheckResult::NotFound;
    if (!equal_digest(digest, from_hex(a->digest_hex))) return CheckResult::WrongPassword;
    if (a->banned_at(now)) return CheckResult::Banned;
    return CheckResult::Ok;
}

bool AccountStore::upgrade_hash(std::uint32_t id, std::string_view password) {
    Account* a = find_mutable(id);
    if (!a || a->iterations >= iterations_ || !valid_password(password)) return false;
    hash_into(*a, password);
    return true;
}

const Account* AccountStore::find_exact_game(std::string_view name, std::string_view game_scope) const {
    if (game_scope.empty()) return find(name);
    const std::string_view eff = (game_scope == "all") ? std::string_view("all") : Account::effective_game_id(game_scope);
    for (const auto& a : accounts_) {
        const std::string_view acct_eff = (a.game_id == "all") ? std::string_view("all") : a.effective_game();
        if (acct_eff == eff && same_ci(a.name, name)) return &a;
    }
    return nullptr;
}

const Account* AccountStore::find(std::string_view name, std::string_view game_scope) const {
    if (!game_scope.empty()) {
        if (const Account* exact = find_exact_game(name, game_scope)) return exact;
        if (game_scope != "all") {
            for (const auto& a : accounts_) {
                if (a.game_id == "all" && same_ci(a.name, name)) return &a;
            }
        }
        return nullptr;
    }
    for (const auto& a : accounts_)
        if (same_ci(a.name, name)) return &a;
    return nullptr;
}

const Account* AccountStore::find(std::uint32_t id) const {
    for (const auto& a : accounts_)
        if (a.id == id) return &a;
    return nullptr;
}

Account* AccountStore::find_mutable(std::string_view name, std::string_view game_scope) {
    return const_cast<Account*>(find(name, game_scope));
}

Account* AccountStore::find_mutable(std::uint32_t id) { return const_cast<Account*>(find(id)); }

bool AccountStore::set_admin(std::uint32_t id, bool admin) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->admin = admin;
    if (admin) a->moderator = false;
    return true;
}

bool AccountStore::set_admin(std::string_view name, bool admin, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_admin(a->id, admin);
}

bool AccountStore::set_moderator(std::uint32_t id, bool moderator) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->moderator = moderator;
    if (moderator) a->admin = false;
    return true;
}

bool AccountStore::set_moderator(std::string_view name, bool moderator, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_moderator(a->id, moderator);
}

bool AccountStore::set_game_id(std::uint32_t id, std::string_view game_id) {
    Account* a = find_mutable(id);
    if (!a) return false;
    if (!game_id.empty() && game_id != "all") {
        if (const Account* clash = find_exact_game(a->name, game_id); clash && clash->id != a->id) return false;
    }
    a->game_id = std::string(game_id);
    return true;
}

bool AccountStore::set_game_id(std::string_view name, std::string_view game_id, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_game_id(a->id, game_id);
}

bool AccountStore::set_mod_games(std::uint32_t id, const std::set<std::string>& games) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->mod_games = games;
    return true;
}

bool AccountStore::set_mod_games(std::string_view name, const std::set<std::string>& games, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_mod_games(a->id, games);
}

bool AccountStore::add_mod_game(std::uint32_t id, std::string_view game_id) {
    Account* a = find_mutable(id);
    if (!a || game_id.empty()) return false;
    a->mod_games.insert(std::string(game_id));
    return true;
}

bool AccountStore::add_mod_game(std::string_view name, std::string_view game_id, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && add_mod_game(a->id, game_id);
}

bool AccountStore::remove_mod_game(std::uint32_t id, std::string_view game_id) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->mod_games.erase(std::string(game_id));
    return true;
}

bool AccountStore::remove_mod_game(std::string_view name, std::string_view game_id, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && remove_mod_game(a->id, game_id);
}

bool AccountStore::set_totp(std::uint32_t id, std::string_view base32_secret) {
    Account* a = find_mutable(id);
    if (!a) return false;
    if (base32_secret.empty()) {
        a->totp_secret.clear();
        a->totp_last_step = 0;
        return true;
    }
    std::vector<std::uint8_t> raw;
    if (!from_base32(base32_secret, &raw) || raw.size() < 10) return false;
    a->totp_secret = to_base32(raw);
    a->totp_last_step = 0;
    return true;
}

bool AccountStore::set_totp(std::string_view name, std::string_view base32_secret, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_totp(a->id, base32_secret);
}

bool AccountStore::verify_and_consume_totp(std::uint32_t id, std::string_view code, std::uint64_t now) {
    Account* a = find_mutable(id);
    if (!a || a->totp_secret.empty()) return false;
    std::uint64_t matched = 0;
    if (!verify_totp(a->totp_secret, code, now, a->totp_last_step, &matched)) return false;
    a->totp_last_step = matched;
    return true;
}

bool AccountStore::verify_and_consume_totp(std::string_view name, std::string_view code, std::uint64_t now,
                                           std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && verify_and_consume_totp(a->id, code, now);
}

bool AccountStore::ban(std::uint32_t id, std::uint64_t until, std::string_view reason) {
    Account* a = find_mutable(id);
    if (!a || until == 0) return false;
    a->ban_until = until;
    a->ban_reason = one_line(reason);
    return true;
}

bool AccountStore::ban(std::string_view name, std::uint64_t until, std::string_view reason, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && ban(a->id, until, reason);
}

bool AccountStore::unban(std::uint32_t id) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->ban_until = 0;
    a->ban_reason.clear();
    return true;
}

bool AccountStore::unban(std::string_view name, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && unban(a->id);
}

bool AccountStore::set_accepted_policy(std::uint32_t id, std::uint32_t version) {
    Account* a = find_mutable(id);
    if (!a) return false;
    a->accepted_policy = version;
    return true;
}

bool AccountStore::set_last_ip(std::uint32_t id, std::uint32_t ip) {
    if (ip == 0) return false;
    Account* a = find_mutable(id);
    if (!a || a->last_ip == ip) return false;
    a->last_ip = ip;
    return true;
}

bool AccountStore::set_sfco_psid_hash(std::uint32_t id, std::string_view hash_hex) {
    Account* a = find_mutable(id);
    if (!a) return false;
    if (!hash_hex.empty()) (void)from_hex(hash_hex);
    a->sfco_psid_hash = std::string(hash_hex);
    return true;
}

const Account* AccountStore::active_ban_for_ip(std::uint32_t ip, std::uint64_t now) const {
    if (ip == 0 || (ip >> 24) == 127) return nullptr;
    const Account* match = nullptr;
    for (const auto& a : accounts_) {
        if (a.last_ip == ip && a.banned_at(now)) {
            if (!match || a.ban_until > match->ban_until) match = &a;
        }
    }
    return match;
}

bool AccountStore::set_password(std::uint32_t id, std::string_view password) {
    Account* a = find_mutable(id);
    if (!a || !valid_password(password)) return false;
    hash_into(*a, password);
    return true;
}

bool AccountStore::set_password(std::string_view name, std::string_view password, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_password(a->id, password);
}

bool AccountStore::set_password_with_digest(std::uint32_t id, const HashParams& params,
                                            std::span<const std::uint8_t> digest) {
    Account* a = find_mutable(id);
    if (!a || digest.size() != 32 || params.salt.empty() || params.iterations == 0) return false;
    a->salt_hex = to_hex(params.salt);
    a->iterations = params.iterations;
    a->digest_hex = to_hex(digest);
    return true;
}

bool AccountStore::set_password_with_digest(std::string_view name, const HashParams& params,
                                            std::span<const std::uint8_t> digest, std::string_view game_scope) {
    Account* a = find_mutable(name, game_scope);
    return a && set_password_with_digest(a->id, params, digest);
}

}  // namespace omega::online
