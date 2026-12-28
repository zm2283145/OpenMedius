// Checkpoint 132on2g: see online_social.hpp.
#include "online_social.hpp"

#include "online_files.hpp"
#include "online_postgres.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace omega::online {

namespace {

const std::set<std::uint32_t> kNoContacts;
const std::vector<SocialStore::Invitation> kNoInvitations;
const std::vector<SocialStore::Recent> kNoRecent;

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        const auto tab = line.find('\t', start);
        out.push_back(line.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
        if (tab == std::string::npos) break;
        start = tab + 1;
    }
    return out;
}

std::uint32_t to_u32(const std::string& s) {
    std::size_t used = 0;
    const unsigned long v = std::stoul(s, &used);
    if (used != s.size() || v == 0 || v > 0xffffffffUL) throw std::invalid_argument("id");
    return static_cast<std::uint32_t>(v);
}

std::uint64_t to_u64(const std::string& s) {
    std::size_t used = 0;
    const unsigned long long v = std::stoull(s, &used);
    if (used != s.size()) throw std::invalid_argument("number");
    return v;
}

bool same_name(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

}  // namespace

void SocialStore::load() {
    if (postgres_ || file_.empty() || !std::filesystem::exists(file_)) {
        std::istringstream in(postgres_ ? postgres_->read(PlayerStore::Social) : std::string{});
        return load(in);
    }
    std::ifstream in(file_, std::ios::binary);
    if (!in) throw std::runtime_error("social: cannot read " + file_.string());
    load(in);
}

void SocialStore::load(std::istream& in) {
    contacts_.clear();
    ignored_.clear();
    invitations_.clear();
    recent_.clear();
    clans_.clear();
    clan_invitations_.clear();
    next_clan_id_ = 1;
    next_clan_invitation_id_ = 1;
    next_clan_note_id_ = 1;
    std::string line;
    int number = 0;
    while (std::getline(in, line)) {
        ++number;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const auto f = split_tabs(line);
        try {
            if (f[0] == "contact" && f.size() == 3) {
                contacts_[to_u32(f[1])].insert(to_u32(f[2]));
            } else if (f[0] == "ignore" && f.size() == 3) {
                ignored_[to_u32(f[1])].insert(to_u32(f[2]));
            } else if (f[0] == "invite" && f.size() == 4) {
                invitations_[to_u32(f[2])].push_back({to_u32(f[1]), to_u64(f[3])});
            } else if (f[0] == "recent" && f.size() == 5) {
                recent_[to_u32(f[1])].push_back({to_u32(f[2]), to_u64(f[3]), static_cast<std::uint32_t>(to_u64(f[4]))});
            } else if (f[0] == "cell" && f.size() == 5) {
                Clan clan;
                clan.id = to_u32(f[1]);
                clan.leader = to_u32(f[2]);
                clan.name = f[3];
                clan.message = f[4];
                clan.members.insert(clan.leader);
                if (clan.name.empty() || clans_.contains(clan.id)) throw std::invalid_argument("cell");
                next_clan_id_ = std::max(next_clan_id_, clan.id + 1);
                next_clan_note_id_ = std::max(next_clan_note_id_, clan.id + 1);
                clans_.emplace(clan.id, std::move(clan));
            } else if (f[0] == "cell_game" && f.size() == 3) {
                const auto clan = to_u32(f[1]);
                const auto it = clans_.find(clan);
                if (it == clans_.end()) throw std::invalid_argument("cell game");
                it->second.game_id = f[2];
            } else if (f[0] == "cell_note" && f.size() == 4) {
                const auto clan = to_u32(f[1]);
                const auto note_id = to_u32(f[2]);
                const auto it = clans_.find(clan);
                if (it == clans_.end()) throw std::invalid_argument("cell note");
                it->second.notes.push_back({note_id, f[3]});
                it->second.message = f[3];
                next_clan_note_id_ = std::max(next_clan_note_id_, note_id + 1);
            } else if (f[0] == "cell_stats" && f.size() == 3 && f[2].size() == 512) {
                const auto clan = to_u32(f[1]);
                const auto it = clans_.find(clan);
                if (it == clans_.end()) throw std::invalid_argument("cell stats");
                auto nib = [](char ch) -> int {
                    if (ch >= '0' && ch <= '9') return ch - '0';
                    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
                    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
                    throw std::invalid_argument("hex");
                };
                for (std::size_t i = 0; i < 256; ++i)
                    it->second.stats[i] = static_cast<std::uint8_t>((nib(f[2][2 * i]) << 4) | nib(f[2][2 * i + 1]));
            } else if (f[0] == "cell_member" && f.size() == 3) {
                const auto clan = to_u32(f[1]);
                const auto account = to_u32(f[2]);
                const auto it = clans_.find(clan);
                if (it == clans_.end()) throw std::invalid_argument("cell member");
                it->second.members.insert(account);
            } else if (f[0] == "cell_invite" && f.size() == 5) {
                ClanInvitation invitation;
                invitation.id = to_u32(f[1]);
                invitation.clan = to_u32(f[2]);
                invitation.account = to_u32(f[3]);
                invitation.message = f[4];
                if (!clans_.contains(invitation.clan)) throw std::invalid_argument("cell invitation");
                next_clan_invitation_id_ = std::max(next_clan_invitation_id_, invitation.id + 1);
                clan_invitations_.push_back(std::move(invitation));
            } else {
                throw std::invalid_argument("kind");
            }
        } catch (const std::exception&) {
            throw std::runtime_error("social: malformed line " + std::to_string(number));
        }
    }
    if (in.bad()) throw std::runtime_error("social: input read failed");
    for (auto& [id, clan] : clans_) {
        if (clan.notes.empty() && !clan.message.empty()) {
            clan.notes.push_back({id, clan.message});
            next_clan_note_id_ = std::max(next_clan_note_id_, id + 1);
        }
    }
}

void SocialStore::save() const {
    if (!postgres_ && file_.empty()) return;
    std::ostringstream out;
    out << "# omega_server contacts, invitations, recent players and agency cells.\n";
    out << "# Fields are tab-separated; cell names/messages must not contain tabs or newlines.\n";
    for (const auto& [owner, set] : contacts_)
        for (const auto other : set) out << "contact\t" << owner << '\t' << other << '\n';
    for (const auto& [owner, set] : ignored_)
        for (const auto other : set) out << "ignore\t" << owner << '\t' << other << '\n';
    for (const auto& [to, list] : invitations_)
        for (const auto& i : list) out << "invite\t" << i.from << '\t' << to << '\t' << i.when << '\n';
    for (const auto& [owner, list] : recent_)
        for (const auto& r : list)
            out << "recent\t" << owner << '\t' << r.account << '\t' << r.when << '\t' << r.world << '\n';
    for (const auto& [id, clan] : clans_) {
        out << "cell\t" << id << '\t' << clan.leader << '\t' << clan.name << '\t' << clan.message << '\n';
        if (!clan.game_id.empty()) out << "cell_game\t" << id << '\t' << clan.game_id << '\n';
        for (const auto& note : clan.notes)
            out << "cell_note\t" << id << '\t' << note.id << '\t' << note.text << '\n';
        if (std::any_of(clan.stats.begin(), clan.stats.end(), [](std::uint8_t b) { return b != 0; })) {
            static constexpr char kHex[] = "0123456789abcdef";
            out << "cell_stats\t" << id << '\t';
            for (std::uint8_t b : clan.stats) out << kHex[b >> 4] << kHex[b & 0xf];
            out << '\n';
        }
        for (const auto member : clan.members) out << "cell_member\t" << id << '\t' << member << '\n';
    }
    for (const auto& invitation : clan_invitations_)
        out << "cell_invite\t" << invitation.id << '\t' << invitation.clan << '\t' << invitation.account << '\t'
            << invitation.message << '\n';
    if (postgres_) postgres_->write(PlayerStore::Social, out.view());
    else write_file_atomic(file_, out.str(), backups_, backup_interval_);
}

const std::set<std::uint32_t>& SocialStore::contacts(std::uint32_t account) const {
    const auto it = contacts_.find(account);
    return it == contacts_.end() ? kNoContacts : it->second;
}

bool SocialStore::is_contact(std::uint32_t owner, std::uint32_t other) const {
    return contacts(owner).count(other) != 0;
}

bool SocialStore::add_contacts(std::uint32_t a, std::uint32_t b) {
    if (a == b) return false;
    auto& la = contacts_[a];
    auto& lb = contacts_[b];
    if ((!la.count(b) && la.size() >= kMaxContacts) || (!lb.count(a) && lb.size() >= kMaxContacts)) return false;
    la.insert(b);
    lb.insert(a);
    return true;
}

bool SocialStore::remove_contact(std::uint32_t owner, std::uint32_t other) {
    const auto it = contacts_.find(owner);
    if (it == contacts_.end() || it->second.erase(other) == 0) return false;
    if (it->second.empty()) contacts_.erase(it);
    return true;
}

bool SocialStore::invite(std::uint32_t from, std::uint32_t to, std::uint64_t now) {
    if (from == to) return false;
    auto& list = invitations_[to];
    for (const auto& i : list)
        if (i.from == from) return false;
    if (list.size() >= kMaxInvitations) return false;
    list.push_back({from, now});
    return true;
}

const std::vector<SocialStore::Invitation>& SocialStore::invitations(std::uint32_t to) const {
    const auto it = invitations_.find(to);
    return it == invitations_.end() ? kNoInvitations : it->second;
}

bool SocialStore::take_invitation(std::uint32_t from, std::uint32_t to) {
    const auto it = invitations_.find(to);
    if (it == invitations_.end()) return false;
    auto& list = it->second;
    const auto i = std::find_if(list.begin(), list.end(), [&](const Invitation& v) { return v.from == from; });
    if (i == list.end()) return false;
    list.erase(i);
    if (list.empty()) invitations_.erase(it);
    return true;
}

void SocialStore::played_with(std::uint32_t owner, std::uint32_t other, std::uint32_t world, std::uint64_t now) {
    if (owner == other || owner == 0 || other == 0) return;
    auto& list = recent_[owner];
    list.erase(std::remove_if(list.begin(), list.end(), [&](const Recent& r) { return r.account == other; }), list.end());
    list.insert(list.begin(), {other, now, world});
    if (list.size() > kMaxRecent) list.resize(kMaxRecent);
}

const std::vector<SocialStore::Recent>& SocialStore::recent(std::uint32_t owner) const {
    const auto it = recent_.find(owner);
    return it == recent_.end() ? kNoRecent : it->second;
}

const SocialStore::Clan* SocialStore::clan(std::uint32_t id) const {
    const auto it = clans_.find(id);
    return it == clans_.end() ? nullptr : &it->second;
}

const SocialStore::Clan* SocialStore::clan_by_name(std::string_view name, std::string_view game_id) const {
    for (const auto& [_, clan] : clans_)
        if (clan.game_id == game_id && same_name(clan.name, name)) return &clan;
    return nullptr;
}

const SocialStore::Clan* SocialStore::clan_for(std::uint32_t account) const {
    for (const auto& [_, clan] : clans_)
        if (clan.members.contains(account)) return &clan;
    return nullptr;
}

std::pair<std::int32_t, std::uint32_t> SocialStore::create_clan(std::uint32_t leader, std::string name,
                                                                std::span<const std::uint8_t> initial_stats,
                                                                std::string game_id) {
    if (!leader || name.empty() || name.size() > 32 || name.find_first_of("\t\r\n") != std::string::npos ||
        game_id.find_first_of("\t\r\n") != std::string::npos)
        return {-968, 0};
    if (clan_for(leader)) return {-992, 0};
    if (clan_by_name(name, game_id)) return {-970, 0};
    Clan clan;
    clan.id = next_clan_id_++;
    next_clan_note_id_ = std::max(next_clan_note_id_, clan.id + 1);
    clan.leader = leader;
    clan.game_id = std::move(game_id);
    clan.name = std::move(name);
    clan.members.insert(leader);
    if (!initial_stats.empty())
        std::copy_n(initial_stats.begin(), std::min<std::size_t>(initial_stats.size(), 256), clan.stats.begin());
    const auto id = clan.id;
    clans_.emplace(id, std::move(clan));
    return {0, id};
}

std::int32_t SocialStore::disband_clan(std::uint32_t account, std::uint32_t clan_id) {
    const auto it = clans_.find(clan_id);
    if (it == clans_.end()) return -971;
    if (it->second.leader != account) return -990;
    clans_.erase(it);
    clan_invitations_.erase(
        std::remove_if(clan_invitations_.begin(), clan_invitations_.end(),
                       [=](const ClanInvitation& invitation) { return invitation.clan == clan_id; }),
        clan_invitations_.end());
    return 0;
}

std::int32_t SocialStore::set_clan_message(std::uint32_t account, std::string message) {
    auto* found = const_cast<Clan*>(clan_for(account));
    if (!found) return -947;
    if (found->leader != account) return -990;
    if (message.size() > 200 || message.find_first_of("\t\r\n") != std::string::npos) return -968;
    found->message = std::move(message);
    found->notes.clear();
    if (!found->message.empty()) {
        const std::uint32_t nid = found->id ? found->id : next_clan_note_id_++;
        next_clan_note_id_ = std::max(next_clan_note_id_, nid + 1);
        found->notes.push_back({nid, found->message});
    }
    return 0;
}

std::pair<std::int32_t, std::uint32_t> SocialStore::add_clan_note(std::uint32_t account, std::string message) {
    auto* found = const_cast<Clan*>(clan_for(account));
    if (!found) return {-947, 0};
    if (found->leader != account) return {-990, 0};
    if (message.empty() || message.size() > 200 || message.find_first_of("\t\r\n") != std::string::npos)
        return {-968, 0};
    if (found->notes.size() >= 32) found->notes.erase(found->notes.begin());
    const std::uint32_t nid = next_clan_note_id_++;
    found->message = message;
    found->notes.push_back({nid, std::move(message)});
    return {0, nid};
}

std::int32_t SocialStore::modify_clan_note(std::uint32_t account, std::uint32_t note_id, std::string message) {
    auto* found = const_cast<Clan*>(clan_for(account));
    if (!found) return -947;
    if (found->leader != account) return -990;
    if (message.size() > 200 || message.find_first_of("\t\r\n") != std::string::npos) return -968;
    auto it = std::find_if(found->notes.begin(), found->notes.end(),
                           [=](const ClanNote& n) { return n.id == note_id; });
    if (it == found->notes.end()) {
        if (found->notes.size() == 1 && note_id == found->id) it = found->notes.begin();
        else return -957;
    }
    it->text = std::move(message);
    found->message = found->notes.back().text;
    return 0;
}

std::int32_t SocialStore::delete_clan_note(std::uint32_t account, std::uint32_t note_id) {
    auto* found = const_cast<Clan*>(clan_for(account));
    if (!found) return -947;
    if (found->leader != account) return -990;
    auto it = std::find_if(found->notes.begin(), found->notes.end(),
                           [=](const ClanNote& n) { return n.id == note_id; });
    if (it == found->notes.end()) {
        if (found->notes.size() == 1 && note_id == found->id) it = found->notes.begin();
        else return -957;
    }
    found->notes.erase(it);
    found->message = found->notes.empty() ? std::string{} : found->notes.back().text;
    return 0;
}

std::int32_t SocialStore::add_clan_member(std::uint32_t leader, std::uint32_t account) {
    auto* found = const_cast<Clan*>(clan_for(leader));
    if (!found) return -947;
    if (found->leader != leader) return -990;
    if (!account || account == leader || clan_for(account)) return -958;
    found->members.insert(account);
    clan_invitations_.erase(
        std::remove_if(clan_invitations_.begin(), clan_invitations_.end(),
                       [=](const ClanInvitation& inv) { return inv.account == account; }),
        clan_invitations_.end());
    return 0;
}

std::int32_t SocialStore::set_clan_stats(std::uint32_t account, std::uint32_t clan_id,
                                         std::span<const std::uint8_t> stats) {
    auto* found = const_cast<Clan*>(clan_id ? clan(clan_id) : clan_for(account));
    if (!found) return -971;
    if (found->leader != account) return -990;
    found->stats.fill(0);
    std::copy_n(stats.begin(), std::min<std::size_t>(stats.size(), 256), found->stats.begin());
    return 0;
}

std::int32_t SocialStore::transfer_clan_leadership(std::uint32_t leader, std::uint32_t new_leader) {
    auto* found = const_cast<Clan*>(clan_for(leader));
    if (!found) return -947;
    if (found->leader != leader) return -990;
    if (!found->members.contains(new_leader)) return -947;
    found->leader = new_leader;
    return 0;
}

std::pair<std::int32_t, std::uint32_t> SocialStore::invite_to_clan(std::uint32_t leader, std::uint32_t account,
                                                                  std::string message) {
    auto* found = const_cast<Clan*>(clan_for(leader));
    if (!found) return {-947, 0};
    if (found->leader != leader) return {-990, 0};
    if (!account || account == leader || clan_for(account)) return {-958, 0};
    if (message.size() > 200 || message.find_first_of("\t\r\n") != std::string::npos) return {-968, 0};
    const auto pending = std::find_if(clan_invitations_.begin(), clan_invitations_.end(),
                                      [&](const ClanInvitation& invitation) {
                                          return invitation.clan == found->id && invitation.account == account;
                                      });
    if (pending != clan_invitations_.end()) return {-958, pending->id};
    ClanInvitation invitation;
    invitation.id = next_clan_invitation_id_++;
    invitation.clan = found->id;
    invitation.account = account;
    invitation.message = std::move(message);
    const auto id = invitation.id;
    clan_invitations_.push_back(std::move(invitation));
    return {0, id};
}

std::vector<SocialStore::ClanInvitation> SocialStore::clan_invitations(std::uint32_t account) const {
    std::vector<ClanInvitation> out;
    for (const auto& invitation : clan_invitations_)
        if (invitation.account == account) out.push_back(invitation);
    return out;
}

std::vector<SocialStore::ClanInvitation> SocialStore::clan_invitations_sent(std::uint32_t leader) const {
    std::vector<ClanInvitation> out;
    const auto* c = clan_for(leader);
    if (!c) return out;
    for (const auto& invitation : clan_invitations_)
        if (invitation.clan == c->id) out.push_back(invitation);
    return out;
}

std::int32_t SocialStore::revoke_clan_invitation(std::uint32_t leader, std::uint32_t invitation_or_account) {
    const auto* c = clan_for(leader);
    if (!c) return -947;
    if (c->leader != leader) return -990;
    const auto before = clan_invitations_.size();
    clan_invitations_.erase(
        std::remove_if(clan_invitations_.begin(), clan_invitations_.end(),
                       [&](const ClanInvitation& inv) {
                           return inv.clan == c->id &&
                                  (inv.id == invitation_or_account || inv.account == invitation_or_account);
                       }),
        clan_invitations_.end());
    return clan_invitations_.size() < before ? 0 : -957;
}

const std::set<std::uint32_t>& SocialStore::ignored(std::uint32_t account) const {
    const auto it = ignored_.find(account);
    return it == ignored_.end() ? kNoContacts : it->second;
}

bool SocialStore::add_ignore(std::uint32_t owner, std::uint32_t other) {
    if (!owner || !other || owner == other) return false;
    auto& list = ignored_[owner];
    if (!list.count(other) && list.size() >= kMaxContacts) return false;
    list.insert(other);
    return true;
}

bool SocialStore::remove_ignore(std::uint32_t owner, std::uint32_t other) {
    const auto it = ignored_.find(owner);
    if (it == ignored_.end() || it->second.erase(other) == 0) return false;
    if (it->second.empty()) ignored_.erase(it);
    return true;
}

std::int32_t SocialStore::answer_clan_invitation(std::uint32_t account, std::uint32_t invitation_id, bool accept) {
    const auto it = std::find_if(clan_invitations_.begin(), clan_invitations_.end(),
                                 [=](const ClanInvitation& invitation) {
                                     return invitation.id == invitation_id && invitation.account == account;
                                 });
    if (it == clan_invitations_.end()) return -957;
    const auto clan_id = it->clan;
    clan_invitations_.erase(it);
    if (!accept) return 0;
    if (clan_for(account)) return -958;
    const auto clan_it = clans_.find(clan_id);
    if (clan_it == clans_.end()) return -971;
    clan_it->second.members.insert(account);
    clan_invitations_.erase(
        std::remove_if(clan_invitations_.begin(), clan_invitations_.end(),
                       [=](const ClanInvitation& invitation) { return invitation.account == account; }),
        clan_invitations_.end());
    return 0;
}

std::int32_t SocialStore::remove_clan_member(std::uint32_t actor, std::uint32_t clan_id, std::uint32_t account) {
    const auto it = clans_.find(clan_id);
    if (it == clans_.end()) return -971;
    if (!it->second.members.contains(account)) return -947;
    if (account == it->second.leader) return -951;
    if (actor != account && actor != it->second.leader) return -990;
    it->second.members.erase(account);
    return 0;
}

void SocialStore::forget(std::uint32_t account) {
    contacts_.erase(account);
    for (auto& [owner, set] : contacts_) set.erase(account);
    ignored_.erase(account);
    for (auto& [owner, set] : ignored_) set.erase(account);
    invitations_.erase(account);
    for (auto& [to, list] : invitations_)
        list.erase(std::remove_if(list.begin(), list.end(), [&](const Invitation& i) { return i.from == account; }),
                   list.end());
    recent_.erase(account);
    for (auto& [owner, list] : recent_)
        list.erase(std::remove_if(list.begin(), list.end(), [&](const Recent& r) { return r.account == account; }),
                   list.end());
    if (const auto* found = clan_for(account)) {
        if (found->leader == account)
            (void)disband_clan(account, found->id);
        else
            (void)remove_clan_member(account, found->id, account);
    }
    clan_invitations_.erase(
        std::remove_if(clan_invitations_.begin(), clan_invitations_.end(),
                       [=](const ClanInvitation& invitation) { return invitation.account == account; }),
        clan_invitations_.end());
}

// ---- ChatFilter -------------------------------------------------------------------------------------------------

namespace {
// The built-in list: the common English profanity stems (a word STARTING with one is masked, so "fucking" goes but
// "Scunthorpe" or "class" do not); a word written "=word" is masked only whole (so "cockpit" stays). An operator's
// chat_filter_words file replaces or extends it.
const char* const kBuiltinWords[] = {"fuck", "shit", "cunt", "bitch", "bastard", "asshole", "=dick", "=dicks",
                                     "=cock", "=cocks", "pussy", "whore", "slut", "=fag", "=fags", "faggot",
                                     "nigger", "nigga", "retard", "wank", "twat", "motherfuck", "bollock", "piss"};

bool word_char(unsigned char c) { return std::isalnum(c) != 0; }
}  // namespace

ChatFilter::ChatFilter() {
    for (const char* w : kBuiltinWords) words_.emplace_back(w);
}

void ChatFilter::load_words(std::string_view text) {
    std::vector<std::string> words;
    bool keep_builtin = false;
    bool first = true;
    std::size_t start = 0;
    while (start <= text.size()) {
        auto end = text.find('\n', start);
        if (end == std::string_view::npos) end = text.size();
        std::string w(text.substr(start, end - start));
        start = end + 1;
        while (!w.empty() && std::isspace(static_cast<unsigned char>(w.back()))) w.pop_back();
        std::size_t lead = 0;
        while (lead < w.size() && std::isspace(static_cast<unsigned char>(w[lead]))) ++lead;
        w.erase(0, lead);
        if (w.empty() || w[0] == '#') continue;
        if (first && w == "+") {
            keep_builtin = true;
            first = false;
            continue;
        }
        first = false;
        for (auto& ch : w) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        words.push_back(std::move(w));
        if (end == text.size()) break;
    }
    if (keep_builtin)
        for (const char* w : kBuiltinWords) words.emplace_back(w);
    words_ = std::move(words);
}

std::string ChatFilter::apply(std::string_view text) const {
    std::string out(text);
    std::size_t i = 0;
    while (i < out.size()) {
        if (!word_char(static_cast<unsigned char>(out[i]))) {
            ++i;
            continue;
        }
        std::size_t j = i;
        std::string lower;
        while (j < out.size() && word_char(static_cast<unsigned char>(out[j]))) {
            lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(out[j]))));
            ++j;
        }
        for (const auto& w : words_)
            if (w.size() > 1 && w[0] == '=' ? lower == std::string_view(w).substr(1)
                                            : !w.empty() && lower.compare(0, w.size(), w) == 0) {
                std::fill(out.begin() + static_cast<std::ptrdiff_t>(i), out.begin() + static_cast<std::ptrdiff_t>(j), '*');
                break;
            }
        i = j;
    }
    return out;
}

}  // namespace omega::online
