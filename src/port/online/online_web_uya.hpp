#pragma once

#include "online_files.hpp"
#include "online_hash.hpp"
#include "online_web_admin.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <optional>
#include <set>
#include <stdexcept>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace omega::online::web_uya {

namespace fs = std::filesystem;

// Only the two local Horizon files use this reader. Keep raw values so editing one
// pair of menu strings does not discard other settings.
class JsonReader {
public:
    struct Value {
        std::string_view raw;
        std::string text;
        std::map<std::string, Value> object;
        std::vector<Value> array;
    };

    explicit JsonReader(std::string_view text) : input_(text) {}

    Value parse() {
        auto value = read(0);
        space();
        if (pos_ != input_.size()) fail();
        return value;
    }

private:
    [[noreturn]] static void fail() { throw std::runtime_error("invalid Horizon JSON"); }
    char peek() const { return pos_ < input_.size() ? input_[pos_] : '\0'; }
    bool take(char c) {
        if (pos_ == input_.size() || input_[pos_] != c) return false;
        ++pos_;
        return true;
    }
    void expect(char c) { if (!take(c)) fail(); }
    void space() { while (peek() == ' ' || peek() == '\t' || peek() == '\n' || peek() == '\r') ++pos_; }
    static bool digit(char c) { return c >= '0' && c <= '9'; }
    unsigned hex4() {
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = peek();
            if (digit(c)) value = 16 * value + (c - '0');
            else if (c >= 'a' && c <= 'f') value = 16 * value + (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') value = 16 * value + (c - 'A' + 10);
            else fail();
            ++pos_;
        }
        return value;
    }
    static void append_utf8(std::string& out, unsigned cp) {
        if (cp <= 0x7f) { out += static_cast<char>(cp); return; }
        const int trailing = cp <= 0x7ff ? 1 : cp <= 0xffff ? 2 : 3;
        out += static_cast<char>((0x100 - (0x80 >> trailing)) | (cp >> (6 * trailing)));
        for (int i = trailing - 1; i >= 0; --i) out += static_cast<char>(0x80 | ((cp >> (6 * i)) & 63));
    }
    std::string string() {
        std::string out;
        expect('"');
        while (!take('"')) {
            const auto c = static_cast<unsigned char>(peek());
            if (c < 0x20) fail();
            ++pos_;
            if (c >= 0x80) {
                if (c < 0xc2 || c > 0xf4) fail();
                const int trailing = c <= 0xdf ? 1 : c <= 0xef ? 2 : 3;
                unsigned cp = c & (0x7f >> (trailing + 1));
                for (int i = 0; i < trailing; ++i) {
                    const auto byte = static_cast<unsigned char>(peek());
                    if ((byte & 0xc0) != 0x80) fail();
                    cp = (cp << 6) | (byte & 63);
                    ++pos_;
                }
                if (cp < (trailing == 1 ? 0x80u : trailing == 2 ? 0x800u : 0x10000u) ||
                    (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) fail();
                append_utf8(out, cp);
                continue;
            }
            if (c != '\\') { out += static_cast<char>(c); continue; }
            const char escape = peek();
            if (pos_ == input_.size()) fail();
            ++pos_;
            switch (escape) {
            case '"': case '/': case '\\': out += escape; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'u': {
                unsigned cp = hex4();
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    expect('\\'); expect('u');
                    const unsigned low = hex4();
                    if (low < 0xdc00 || low > 0xdfff) fail();
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                } else if (cp >= 0xdc00 && cp <= 0xdfff) fail();
                append_utf8(out, cp);
                break;
            }
            default: fail();
            }
        }
        return out;
    }
    void digits() {
        if (!digit(peek())) fail();
        do { ++pos_; } while (digit(peek()));
    }
    Value read(int depth) {
        if (depth > 16) fail();
        space();
        const auto start = pos_;
        Value value;
        if (take('{')) {
            space();
            if (!take('}')) {
                do {
                    space();
                    auto key = string();
                    space(); expect(':');
                    if (!value.object.emplace(std::move(key), read(depth + 1)).second) fail();
                    space();
                } while (take(','));
                expect('}');
            }
        } else if (take('[')) {
            space();
            if (!take(']')) {
                do { value.array.push_back(read(depth + 1)); space(); } while (take(','));
                expect(']');
            }
        } else if (peek() == '"') value.text = string();
        else if (peek() == 't' || peek() == 'f' || peek() == 'n') {
            const std::string_view word = peek() == 't' ? "true" : peek() == 'f' ? "false" : "null";
            if (input_.substr(pos_, word.size()) != word) fail();
            pos_ += word.size();
        } else {
            take('-');
            if (!take('0')) digits();
            if (take('.')) digits();
            if (take('e') || take('E')) {
                if (!take('+')) take('-');
                digits();
            }
        }
        value.raw = input_.substr(start, pos_ - start);
        return value;
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

inline fs::path directory() {
    const char* configured = std::getenv("OPENMEDIUS_UYA_CONTROL_DIR");
    const fs::path path = configured ? fs::path(configured) : fs::path{};
#ifdef _WIN32
    // The control path is a provisioned local drive path, not a UNC share.
    if (path.root_name().native().size() != 2 || GetDriveTypeW(path.root_path().c_str()) == DRIVE_REMOTE) return {};
#endif
    return path.is_absolute() ? path : fs::path{};
}

inline fs::file_type file_type(const fs::path& path) {
    std::error_code ec;
    return fs::symlink_status(path, ec).type();
}

inline bool local_directory(const fs::path& path) {
    return !path.empty() && file_type(path) == fs::file_type::directory;
}

inline std::optional<std::string> read_file(const fs::path& path, std::size_t limit) {
    if (file_type(path) != fs::file_type::regular) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string text(limit + 1, '\0');
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (!in.eof() || in.bad() || static_cast<std::size_t>(in.gcount()) > limit) return std::nullopt;
    text.resize(static_cast<std::size_t>(in.gcount()));
    return text;
}

inline constexpr std::array<std::string_view, 4> menu_keys{
    "UyaEulaTitle", "UyaEulaBody", "UyaAnnouncementTitle", "UyaAnnouncementBody"};
inline constexpr std::array<std::string_view, 4> menu_defaults{
    "OpenMedius UYA Test Terms",
    "This is an unofficial community test server. Use a unique test password. Do not cheat, harass players, or disrupt matches. Test accounts and progress may be reset.",
    "Welcome to OpenMedius UYA",
    "Two-player online matches are working in staging. Please report menu errors with the exact message and the screen where it appeared."};
inline constexpr std::size_t menu_file_limit = 8192;

inline bool valid_pair(std::string_view title, std::string_view body, bool eula) {
    const auto printable = [](unsigned char c) { return c >= 0x20 && c <= 0x7e; };
    return title.size() + (title.empty() ? 0 : eula ? 1 : 2) + body.size() <= (eula ? 255u : 998u) &&
           std::all_of(title.begin(), title.end(), printable) &&
           std::all_of(body.begin(), body.end(), [&](unsigned char c) { return c == '\n' || printable(c); });
}

struct Menu {
    std::map<std::string, std::string> raw;
    std::array<std::string, 4> text;

    std::string eula_revision() const { return to_hex(sha256(text[0] + '\n' + text[1])); }
};

inline std::optional<Menu> load_menu(const fs::path& dir) {
    if (!local_directory(dir)) return std::nullopt;
    Menu menu;
    for (std::size_t i = 0; i < menu_keys.size(); ++i) menu.text[i] = menu_defaults[i];
    const auto path = dir / "menu.json";
    if (file_type(path) == fs::file_type::not_found) return menu;
    const auto source = read_file(path, menu_file_limit);
    if (!source) return std::nullopt;
    try {
        const auto root = JsonReader(*source).parse();
        if (!root.raw.starts_with('{')) return std::nullopt;
        for (const auto& [key, value] : root.object) menu.raw.emplace(key, value.raw);
        for (std::size_t i = 0; i < menu_keys.size(); ++i) {
            if (auto it = root.object.find(std::string(menu_keys[i])); it != root.object.end()) {
                if (it->second.raw == "null") continue;
                if (!it->second.raw.starts_with('"')) return std::nullopt;
                menu.text[i] = it->second.text;
            }
        }
        if (valid_pair(menu.text[0], menu.text[1], true) && valid_pair(menu.text[2], menu.text[3], false)) return menu;
    } catch (const std::runtime_error&) {}
    return std::nullopt;
}

inline void write_menu(const fs::path& dir, Menu& menu, std::size_t at,
                       std::string_view title, std::string_view body) {
    menu.raw[std::string(menu_keys[at])] = json_escape(title);
    menu.raw[std::string(menu_keys[at + 1])] = json_escape(body);
    std::string json = "{";
    for (const auto& [key, value] : menu.raw) {
        if (json.size() > 1) json += ',';
        json += '\n' + json_escape(key) + ": " + value;
    }
    json += "\n}\n";
    if (json.size() > menu_file_limit) throw std::runtime_error("invalid UYA menu target");
#ifdef _WIN32
    const auto temp_type = file_type(dir / "menu.json.tmp");
    if (temp_type != fs::file_type::not_found && temp_type != fs::file_type::regular)
        throw std::runtime_error("invalid UYA menu target");
    write_file_atomic(dir / "menu.json", json);
#else
    // The deployment directory inherits the shared group through setgid.
    // Grant group read before publishing even when the process umask is 0077.
    const auto temp = dir / ("menu.json." + to_hex(random_bytes(12)) + ".tmp");
    const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw std::runtime_error("cannot create UYA menu file");
    std::size_t written = 0;
    while (written < json.size()) {
        const auto count = ::write(fd, json.data() + written, json.size() - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        written += static_cast<std::size_t>(count);
    }
    const bool ready = written == json.size() && ::fchmod(fd, 0640) == 0 && ::fsync(fd) == 0;
    const bool closed = ::close(fd) == 0;
    const auto target = dir / "menu.json";
    std::error_code ec;
    if (ready && closed) fs::rename(temp, target, ec);
    if (!ready || !closed || ec) {
        fs::remove(temp, ec);
        throw std::runtime_error("cannot replace UYA menu file");
    }
    const int parent = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parent >= 0) { (void)::fsync(parent); ::close(parent); }
#endif
}

inline void menu_fields(JsonWriter& w, const Menu& menu) {
    for (std::size_t i = 0; i < menu_keys.size(); ++i) w.key(menu_keys[i]).str(menu.text[i]);
}

inline void menu_json(JsonWriter& w, const std::optional<Menu>& menu) {
    if (!menu) { w.null(); return; }
    w.begin_object();
    menu_fields(w, *menu);
    w.end_object();
}

inline std::optional<std::uint64_t> decimal(std::string_view text) {
    if (text.empty() || (text.size() > 1 && text.front() == '0') ||
        text.front() < '0' || text.front() > '9') return std::nullopt;
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end ? std::optional{value} : std::nullopt;
}

inline std::optional<std::uint32_t> account_id(std::string_view text) {
    const auto id = decimal(text);
    if (!id || !*id || *id > std::numeric_limits<std::int32_t>::max()) return std::nullopt;
    return static_cast<std::uint32_t>(*id);
}

struct Snapshot {
    struct Player {
        std::uint32_t id = 0;
        std::string name;
        bool stale = false;
        std::string platform = "Original disc (platform unknown)";
        std::string os;
        std::string romver;
        std::string kind = "original";
        std::string region = "NTSC-U/C";
        std::string address;
        std::string where;
        std::string game;
        std::uint32_t world_id = 0;
        std::uint32_t channel_id = 0;
        std::uint64_t connected_s = 0;
    };
    struct Channel {
        std::uint32_t id = 0;
        std::string name;
        std::string display_name;
        std::string kind;
        std::uint64_t player_count = 0;
        std::uint64_t max_players = 0;
        std::uint64_t game_count = 0;
        bool password = false;
    };
    struct Game {
        struct Slot { std::string name; std::string platform; };
        std::uint32_t world_id = 0;
        std::string name;
        std::string region;
        std::string city;
        std::string map;
        std::string mode;
        std::string rules;
        std::string time_limit;
        std::string score_limit;
        std::string vehicles;
        std::string friendly_fire;
        std::string nodes;
        std::string base_defenses;
        std::string unlimited_ammo;
        std::string spawn_weapons;
        std::string weapons;
        std::string status;
        std::string host;
        std::string host_address;
        std::uint64_t player_count = 0;
        std::uint64_t max_players = 0;
        bool password = false;
        std::uint64_t age_s = 0;
        std::vector<Slot> players;
    };
    std::vector<Player> players;
    std::vector<Channel> channels;
    std::vector<Game> games;
    std::uint64_t matches = 0, connections = 0, custom_rooms = 0;
};

inline std::optional<Snapshot> load_snapshot(const fs::path& dir) {
    if (!local_directory(dir)) return std::nullopt;
    const auto path = dir / "status.json";
    std::error_code ec;
    const auto mtime = fs::last_write_time(path, ec);
    if (ec || fs::file_time_type::clock::now() - mtime > std::chrono::seconds(10)) return std::nullopt;
    const auto source = read_file(path, 256 * 1024);
    if (!source) return std::nullopt;
    try {
        const auto root = JsonReader(*source).parse();
        const auto players = root.object.find("players"), matches = root.object.find("active_matches"),
                   connections = root.object.find("connections");
        if (players == root.object.end() || !players->second.raw.starts_with('[') ||
            matches == root.object.end() || connections == root.object.end()) return std::nullopt;
        const auto m = decimal(matches->second.raw), c = decimal(connections->second.raw);
        if (!m || !c) return std::nullopt;
        Snapshot out;
        out.matches = *m;
        out.connections = *c;
        if (const auto cr = root.object.find("custom_rooms"); cr != root.object.end()) {
            if (const auto v = decimal(cr->second.raw)) out.custom_rooms = *v;
        }
        auto opt_str = [](const std::map<std::string, JsonReader::Value>& obj, const char* key, std::string_view def = {}) {
            const auto it = obj.find(key);
            return (it != obj.end() && it->second.raw.starts_with('"')) ? it->second.text : std::string(def);
        };
        auto opt_u64 = [](const std::map<std::string, JsonReader::Value>& obj, const char* key) -> std::uint64_t {
            const auto it = obj.find(key);
            if (it == obj.end()) return 0;
            const auto v = decimal(it->second.raw);
            return v.value_or(0);
        };
        std::set<std::uint32_t> ids;
        for (const auto& value : players->second.array) {
            const auto id = value.object.find("account_id"), name = value.object.find("name"), state = value.object.find("state");
            if (id == value.object.end() || name == value.object.end() || !name->second.raw.starts_with('"') ||
                state == value.object.end() || (state->second.text != "active" && state->second.text != "stale")) return std::nullopt;
            const auto n = account_id(id->second.raw);
            if (!n || !ids.insert(*n).second) return std::nullopt;
            const bool is_stale = state->second.text == "stale";
            Snapshot::Player p;
            p.id = *n;
            p.name = name->second.text;
            p.stale = is_stale;
            p.platform = opt_str(value.object, "platform", "Original disc (platform unknown)");
            p.os = opt_str(value.object, "os");
            p.romver = opt_str(value.object, "romver");
            p.kind = opt_str(value.object, "kind", "original");
            p.region = opt_str(value.object, "region", "NTSC-U/C");
            p.address = opt_str(value.object, "address");
            p.where = opt_str(value.object, "where", is_stale ? "Stale session" : "Lobby");
            p.game = opt_str(value.object, "game");
            p.world_id = static_cast<std::uint32_t>(opt_u64(value.object, "world_id"));
            p.channel_id = static_cast<std::uint32_t>(opt_u64(value.object, "channel_id"));
            p.connected_s = opt_u64(value.object, "connected_s");
            out.players.push_back(std::move(p));
        }
        if (const auto channels = root.object.find("channels"); channels != root.object.end() && channels->second.raw.starts_with('[')) {
            for (const auto& value : channels->second.array) {
                Snapshot::Channel ch;
                ch.id = static_cast<std::uint32_t>(opt_u64(value.object, "id"));
                ch.name = opt_str(value.object, "name");
                ch.display_name = opt_str(value.object, "display_name", ch.name);
                ch.kind = opt_str(value.object, "kind", "custom");
                ch.player_count = opt_u64(value.object, "player_count");
                ch.max_players = opt_u64(value.object, "max_players");
                ch.game_count = opt_u64(value.object, "game_count");
                if (const auto pw = value.object.find("password"); pw != value.object.end()) ch.password = (pw->second.raw == "true");
                out.channels.push_back(std::move(ch));
            }
        }
        if (const auto games = root.object.find("games"); games != root.object.end() && games->second.raw.starts_with('[')) {
            for (const auto& value : games->second.array) {
                Snapshot::Game g;
                g.world_id = static_cast<std::uint32_t>(opt_u64(value.object, "world_id"));
                g.name = opt_str(value.object, "name");
                g.region = opt_str(value.object, "region", "NTSC-U/C");
                g.city = opt_str(value.object, "city", "Aquatos");
                g.map = opt_str(value.object, "map");
                g.mode = opt_str(value.object, "mode");
                g.rules = opt_str(value.object, "rules");
                g.time_limit = opt_str(value.object, "time_limit", "No limit");
                g.score_limit = opt_str(value.object, "score_limit", "No limit");
                g.vehicles = opt_str(value.object, "vehicles", "Enabled");
                g.friendly_fire = opt_str(value.object, "friendly_fire", "Off");
                g.nodes = opt_str(value.object, "nodes", "On");
                g.base_defenses = opt_str(value.object, "base_defenses", "On");
                g.unlimited_ammo = opt_str(value.object, "unlimited_ammo", "Off");
                g.spawn_weapons = opt_str(value.object, "spawn_weapons", "Chargeboots");
                g.weapons = opt_str(value.object, "weapons", "All 8 Enabled");
                g.status = opt_str(value.object, "status", "open");
                g.host = opt_str(value.object, "host", "-");
                g.host_address = opt_str(value.object, "host_address");
                g.player_count = opt_u64(value.object, "player_count");
                g.max_players = opt_u64(value.object, "max_players");
                g.age_s = opt_u64(value.object, "age_s");
                if (const auto pw = value.object.find("password"); pw != value.object.end()) g.password = (pw->second.raw == "true");
                if (const auto gp = value.object.find("players"); gp != value.object.end() && gp->second.raw.starts_with('[')) {
                    for (const auto& pv : gp->second.array) {
                        g.players.push_back({opt_str(pv.object, "name"), opt_str(pv.object, "platform", "Original disc (platform unknown)")});
                    }
                }
                out.games.push_back(std::move(g));
            }
        }
        return out;
    } catch (const std::runtime_error&) {}
    return std::nullopt;
}

inline fs::path reset_path(const fs::path& dir, std::uint32_t id) {
    return dir / "reset" / (std::to_string(id) + ".request");
}

inline bool reset_pending(const fs::path& path) {
    std::error_code ec;
    return file_type(path) == fs::file_type::regular && fs::file_size(path, ec) == 0 && !ec;
}

enum class Reset { queued, pending, failed };

inline Reset queue_reset(const fs::path& dir, std::uint32_t id) {
    if (!local_directory(dir / "reset")) return Reset::failed;
    const auto path = reset_path(dir, id);
    // An exclusive create publishes the complete (empty) request in one operation.
#ifdef _WIN32
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                    nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); return Reset::queued; }
    if (GetLastError() != ERROR_FILE_EXISTS) return Reset::failed;
#else
    const int file = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (file >= 0) { ::close(file); return Reset::queued; }
    if (errno != EEXIST) return Reset::failed;
#endif
    return reset_pending(path) ? Reset::pending : Reset::failed;
}

inline bool write_control_request(const fs::path& dir, std::uint32_t id, std::string_view ext, std::string_view payload = {}) {
    if (!local_directory(dir / "reset") || payload.size() > 200) return false;
    for (const unsigned char c : payload) {
        if (c < 0x20 || c > 0x7e) return false;
    }
    const auto target = dir / "reset" / (std::to_string(id) + std::string(ext));
    const auto temp = dir / "reset" / ("tmp." + to_hex(random_bytes(8)) + ".part");
#ifdef _WIN32
    try {
        write_file_atomic(target, payload);
        return true;
    } catch (const std::exception&) {
        return false;
    }
#else
    const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
    if (fd < 0) return false;
    std::size_t written = 0;
    while (written < payload.size()) {
        const auto n = ::write(fd, payload.data() + written, payload.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        written += static_cast<std::size_t>(n);
    }
    const bool ok = written == payload.size() && ::fchmod(fd, 0640) == 0 && ::close(fd) == 0;
    std::error_code ec;
    if (ok) fs::rename(temp, target, ec);
    if (!ok || ec) {
        fs::remove(temp, ec);
        return false;
    }
    return true;
#endif
}

}  // namespace omega::online::web_uya
