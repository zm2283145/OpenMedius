#pragma once
// PORT-ONLY (not in the original; checkpoint 132on1, research/ONLINE.md §5): omega_server's core. It stands in for the
// SCEA Medius servers the original client talked to (the authentication / lobby servers behind the MCL API
// 0x00466a28..0x0046e0f0) and answers the requests the SFOLobby code sends with the response layouts its callbacks read
// (ONLINE.md §3 / §4). Transport independent: the caller feeds frames per connection and gets frames to send through a
// callback, so the unit tests drive it in memory and omega_server_main.cpp drives it over TCP.
//
// Port-only additions (ONLINE.md §5 - §7): the platform of each player (hello / roster), the admin console (bans,
// kicks, lists, broadcast, cheat policy), the server log, the host's in-level endpoint for the join hand-off, and the
// mod policy (132md4's mod report, folded in by 132on2c; ONLINE.md §6.9). Checkpoint 132on2d: the statistics the
// original client reports (AccountUpdateStats / GetAccountStats / PlayerReport / WorldReport, ONLINE.md §3.6) kept per
// account with each finished game's result, and the operations limits (connections and frames per address, the
// failed-login throttle, account creations per hour; ONLINE.md §6.10). Checkpoint 132on2g: the contact (buddy) list
// and its invitations on the original wire (ONLINE.md §3.7), the chat filter, the PORT-ONLY recent players
// (cap::Social), and the graceful shutdown / restart (the admin `shutdown` / `restart`, ONLINE_DEPLOY.md).

#include "online_accounts.hpp"
#include "online_mod_report.hpp"
#include "online_protocol.hpp"
#include "online_relay.hpp"
#include "online_sfco_missions.hpp"
#include "online_social.hpp"
#include "online_stats.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace omega::online {

struct ServerConfig {
    bool allow_cheats = true;  // PORT-ONLY dev setting: on for now; `cheats off` (or allow_cheats=0) disables
    std::string server_name = "omega_server";  // PORT-ONLY: the Welcome's text (port clients only)
    // The texts the original shows after DNAS and before the account login (ONLINE.md §4.3): the usage policy
    // (PolicyTitle1), the privacy policy (PolicyTitle2; empty: the page is skipped) and the announcements, one page
    // each. Port-written placeholders; editable by an admin and kept in the policy file.
    std::string usage_policy =
        "omega_server usage policy (placeholder written for the PC port).\n"
        "Play fair. No cheating against other players, no harassment, no impersonation.\n"
        "Accounts that break these rules can be suspended or banned by the server's administrators.";
    std::string privacy_policy =
        "omega_server privacy policy (placeholder written for the PC port).\n"
        "The server stores your account name, a salted digest of your password (never the password), "
        "the policy version you accepted, your bans and a log of logins, games and chat.";
    std::vector<std::string> announcements = {"Welcome to omega_server, the community server of the Omega Strain PC port."};
    std::string uya_usage_policy =
        "OpenMedius UYA \n"
        "Play fair. No cheating against other players, no harassment, no impersonation.\n"
        "Accounts that break these rules can be suspended or banned by the server's administrators.\n";
    std::vector<std::string> uya_announcements = {
        "Welcome to OpenMedius UYA\n\n"
        "Welcome to Open Medius the community server of the Ratchet & Clank UYA and reimplementation of the Original PS2 server."};
    std::uint32_t policy_version = 1;  // bumped by every policy edit; each login records it on the account
    std::string admin_token;            // empty: only admin accounts can run admin commands
    std::string public_ip = "127.0.0.1";  // the address written into the login response's connect info
    std::uint16_t port = kDefaultServerPort;
    // Encrypted port logins (docs/SFOS_PORT_ENCRYPTION.md). The port listener then binds 127.0.0.1 only and takes its
    // connections from a TLS front on this machine (nginx, stunnel), which names each player's address in a PROXY line.
    // The PS2's SCE-RT listener has no part in this.
    bool port_behind_tls = false;
    std::uint16_t port_public = 0;  // the front's own port, which the login response gives a port client (0: port)
    // 133on1 (ONLINE.md §8.4): the original clients' SCE-RT port (0: none); an original session's login ConnectInfo
    // names it, since the original moves from the MAS to the MLS address it is given (0044ce60).
    std::uint16_t original_port = 0;
    std::uint16_t sfco_port = 0;        // Dedicated Combat Ops SCE-RT TCP port (0: fall back to original_port).
    std::uint16_t sfco_start_port = 0;  // Combat Ops SVO HTTP listener port (0: disabled).
    std::uint16_t sfdm_start_port = 0;  // Dark Mirror SVO HTTP listener port (0: shares sfco_start_port or disabled).
    std::uint16_t sfco_https_port = 0;  // Combat Ops SVO SSL 3.0 HTTPS listener port (0: disabled).
    std::uint16_t sfco_dme_port = 0;    // Combat Ops DME TCP relay port (0: lobby-only).
    std::uint16_t sfco_dme_udp_base = 50100;
    // Process-isolated per-module workers (`worker_isolation=1` / `--supervisor`, `--module-worker <game_id>`):
    bool worker_isolation = false;
    std::uint16_t advertised_port = 0;
    std::uint16_t advertised_original_port = 0;
    std::uint16_t advertised_sfco_port = 0;
    std::uint16_t advertised_sfco_dme_port = 0;
    std::uint16_t advertised_uya_dme_port = 0;
    std::uint16_t advertised_nat_port = 0;
    std::uint32_t world_id_base = 1;
    std::uint32_t world_id_max = 0;
    std::uint32_t channel_id_base = 1;
    // 134on7 (ONLINE.md §8.7, online_rt.hpp nat_service_answer): the UDP port of the NAT service an original MGCL host
    // resolves its public address with before its ServerAuthentication (0: none; the MGCL SessionBegin answer then
    // names no NAT service and the original host cannot create a game). omega_server opens it next to original_port.
    std::uint16_t nat_port = 0;
    std::uint16_t uya_dme_port = 10073;
    std::uint16_t uya_dme_udp_base = 50000;
    std::array<std::uint8_t, 64> uya_rsa_public_key{};
    std::uint16_t default_game_port = 47525;  // kLanGamePort: the host's in-level port if it reports none
    int max_players = 4;                       // kLanMaxClients
    // PORT-ONLY (132md4, ONLINE.md §6.9): who may create or join a game by the mods its client reports
    // (ext::ModReport). Original (PS2) sessions are never checked by any / cosmetic / none. 132md16: gameplay (the
    // default) lets a session join only a game whose creator has the same gameplay set (gameplay_refusal).
    ModPolicy mod_policy = ModPolicy::Gameplay;
    // PORT-ONLY operations (checkpoint 132on2d, ONLINE.md §6.10). 0 turns a limit off.
    int max_conns_per_ip = 16;        // connections open at once from one address (more are closed at once)
    int message_rate = 100;           // client frames per second per connection, on average ...
    int message_burst = 1000;         // ... with this many at once; a connection past it is closed
    int login_failures = 5;           // failed logins of one name from one address within login_window ...
    std::uint64_t login_window = 600;  // (seconds) ...
    std::uint64_t login_lockout = 300;  // lock that name on that address this long; 4x login_failures from one
                                        // address (any names) lock the address
    int registrations_per_hour = 20;  // new accounts per address per hour
    bool player_registration_enabled = true; // web player registration; the original account-registration wire is unchanged
    // PORT-ONLY anti-abuse (checkpoint 132on2h, ONLINE.md §6.16, ONLINE_DEPLOY.md §4). 0 turns a limit off. The rates
    // are token buckets: the burst at once, then refilled at the rate. Every refusal is logged with "abuse:".
    int login_attempts_per_ip = 30;       // login + account-creation attempts per address per minute (any outcome) ...
    int login_attempts_per_account = 10;  // ... and logins of one account name per minute (from any address)
    int chat_per_minute = 30;             // chat messages (ChatMessage) per player per minute ...
    int chat_burst = 10;                  // ... with this many at once (a message past it is dropped, the sender told)
    int chat_per_minute_ip = 120;         // the chat of every player of one address together (burst: the same)
    int chat_flood_kick = 5;              // chat messages dropped within a minute before the player is disconnected
    int flood_block_after = 3;            // flood disconnects (message_rate, chat_flood_kick) of one address ...
    std::uint64_t flood_window = 600;     // ... within this many seconds ...
    std::uint64_t flood_block = 900;      // ... block new connections from that address this long (seconds)
    std::size_t max_results = 200;    // finished games kept in the statistics file
    // PORT-ONLY (checkpoint 132on2e, online_relay.hpp, ONLINE_DEPLOY.md §2.3): the in-level UDP relay. relay_port 0
    // (the default) turns it off; the other keys are RelayLimits (relay_idle in seconds).
    std::uint16_t relay_port = 0;
    std::size_t relay_max_endpoints = 64;
    int relay_packet_rate = 200;
    int relay_byte_rate = 256 * 1024;
    std::uint64_t relay_idle = 60;
    // Server-side transparent UDP relay for original PS2 / PCSX2 (SCE-RT rt_p2p / rt_udp) matches with CGNAT peers:
    // "experimental" (default: active only in SFOS Region 7 EXPERIMENTAL), "auto" (all regions when CGNAT detected),
    // "always", or "off".
    std::string p2p_relay_mode = "experimental";
    std::uint16_t p2p_relay_udp_base = 0;
    // Checkpoint 132on2g (online_social.hpp): the chat filter's default (TextFilter / ChatMessage); a port client can
    // turn it off for itself (ext::ChatFilter); an original session always gets this.
    bool chat_filter = true;
    // UmbrellaNet (Resident Evil Outbreak F1/F2) ports, TLS, persistence & MOTDs
    std::uint16_t umbrellanet_http_port = 8085;
    std::uint16_t umbrellanet_https_port = 0;  // >0 enables built-in SSL 3.0 / TLS 1.0-1.2 listener
    std::string umbrellanet_tls_cert;
    std::string umbrellanet_tls_key;
    std::string umbrellanet_state_file = "umbrellanet_state.json";
    std::string umbrellanet_rankings_file = "umbrellanet_rankings.json";
    std::string umbrellanet_f1_patch_file;
    std::string umbrellanet_admin_token;
    bool umbrellanet_verbose_wire_log = false;
    std::uint16_t umbrellanet_app01_port = 10127;
    std::uint16_t umbrellanet_snap_port = 9090;
    std::uint16_t umbrellanet_f1_lbs_port = 8300;
    std::uint16_t umbrellanet_f1_gs_port = 8690;
    std::uint16_t umbrellanet_f2_lbs_port = 8200;
    std::uint16_t umbrellanet_f2_gs_port = 8590;
    std::string outbreak_f1_motd =
        "<BODY><LF=1><SIZE=3><COLOR=3><CENTER>UmbrellaNet - Resident Evil Outbreak<BR>"
        "<SIZE=2><COLOR=2>US SNAP & JP Cross-Region Server Online.<END>";
    std::string outbreak_f2_motd =
        "<BODY><LF=1><SIZE=3><COLOR=3><CENTER>UmbrellaNet - Outbreak File #2<BR>"
        "<SIZE=2><COLOR=2>US / PAL SNAP & JP Cross-Region Server Online.<END>";
    std::string discord_webhook_url;  // legacy config key for the Omega Strain match webhook
    struct DiscordCardField {
        std::string id;
        std::string label;
        bool enabled = true;
        bool is_inline = true;
        bool operator==(const DiscordCardField&) const = default;
    };
    struct DiscordPlatformEntry {
        std::string id;
        std::string label;
        std::string icon;
        std::string icon_img;
        bool operator==(const DiscordPlatformEntry&) const = default;
    };
    struct DiscordCardConfig {
        std::string bot_username;
        std::string title_us = "Syphon Filter: The Omega Strain (NTSC-U/C)";
        std::string title_pal = "Syphon Filter: The Omega Strain (PAL)";
        std::string title_jp = "Syphon Filter: The Omega Virus (NTSC-J)";
        std::string image_us = "https://images-ext-1.discordapp.net/external/-0jKlpw2qUpF8Yj4Q3j9h8bPPeFb9NFC5SchRZu4XjU/https/i.imgur.com/SMpqpLz.jpeg?format=webp&width=724&height=1024";
        std::string image_pal = "https://images-ext-1.discordapp.net/external/VO-eds_0mOuJSI48ONG8VATHmPB4QqbcNvA7VAPobfs/https/i.imgur.com/poniM5R.jpeg?format=webp&width=724&height=1024";
        std::string image_jp = "https://images-ext-1.discordapp.net/external/-0jKlpw2qUpF8Yj4Q3j9h8bPPeFb9NFC5SchRZu4XjU/https/i.imgur.com/SMpqpLz.jpeg?format=webp&width=724&height=1024";
        std::string logo_url;  // top-right game logo for modules that support it
        bool show_title_region = true;
        bool show_title_status_prefix = true;
        bool always_green_border = false;
        bool show_mission_subtitle = true;
        bool show_top_logo = true;
        std::string mission_subtitle_prefix = "Mission: ";
        std::string thumbnail_mode = "right_bottom";  // "right_bottom" | "right_both" | "right" | "logo_only" | "logo_top_cover_bottom" | "bottom" | "none"
        bool show_timestamp = true;
        bool show_runtime_on_end = true;
        bool grid_lock = true;
        bool render_card_image = false;
        int cover_w = 136;
        int cover_h = 192;
        int logo_w = 104;
        int logo_h = 50;
        std::string free_layout;
        std::string section_order = "title,subtitle,fields";
        std::string status_open = "\xF0\x9F\x91\xA5 Open to join";
        std::string status_full = "\xF0\x9F\x9A\xAB Full";
        std::string status_in_progress = "\xF0\x9F\x8E\xAE Playing";
        std::string status_ended = "\xF0\x9F\x8F\x81 Ended";
        std::string rank_separator = " - ";
        std::string host_prefix = "Host: ";
        bool player_show_codename = true;      // Cobra / Python / Viper / Dragon slot prefix (on by default)
        bool player_show_host_prefix = false;  // optional Host: prefix toggle
        bool player_show_cell = false;
        bool player_show_rank = false;
        bool player_show_full_rank = false;
        bool player_show_platform = false;  // off by default; can be enabled with custom/uploaded icons
        bool player_show_kd = false;
        bool player_show_accuracy = false;
        bool player_show_deltas = false;
        std::string icon_ps2 = "[PS2]";
        std::string icon_pcsx2 = "[PCSX2]";
        std::string icon_ps3 = "[PS3]";
        std::string icon_pc = "[PC]";
        std::string icon_linux = "[LINUX]";
        std::string icon_macos = "[MAC]";
        std::string icon_xbox = "[XBOX]";
        std::string icon_ps5 = "[PS5]";
        std::string icon_ps4 = "[PS4]";
        std::string icon_vita = "[VITA]";
        std::string icon_switch = "[NSW]";
        std::string icon_switch2 = "[NSW2]";
        std::string icon_img_ps2;
        std::string icon_img_pcsx2;
        std::string icon_img_ps3;
        std::string icon_img_pc;
        std::string icon_img_linux;
        std::string icon_img_macos;
        std::string icon_img_xbox;
        std::string icon_img_ps5;
        std::string icon_img_ps4;
        std::string icon_img_vita;
        std::string icon_img_switch;
        std::string icon_img_switch2;
        std::vector<DiscordPlatformEntry> extra_platforms;
        std::vector<DiscordCardField> fields;
        bool operator==(const DiscordCardConfig&) const = default;
    };
    DiscordCardConfig discord_card = default_discord_card_config();
    DiscordCardConfig uya_discord_card = default_uya_discord_card_config();
    std::map<std::string, DiscordCardConfig> module_discord_cards;
    static DiscordCardConfig default_discord_card_config();
    static DiscordCardConfig default_uya_discord_card_config();
    static DiscordCardConfig default_module_discord_card_config(std::string_view game_id);

    struct GameModuleConfig {
        std::string id;                   // e.g. "sfos", "sfdm", "socom2", "killzone", "tmho", "rcuya"
        std::string name;                 // e.g. "Syphon Filter: The Omega Strain"
        std::string platform_family = "PS2";
        std::string status = "online";    // "online" | "maintenance" | "disabled"
        std::string pool_mode = "local";  // "local" | "remote"
        std::string pool_endpoint;        // e.g. "10.0.1.12:10075"
        bool separate_users = true;       // isolate accounts to this game_id (except global staff)
        std::vector<std::int32_t> app_ids;
        std::string regions_label;
        std::string cover_url;
        std::string discord_webhook_url;  // comma-separated module webhook URL(s)
        std::string supported_fields;     // comma-separated Discord card field IDs supported by this game
        bool operator==(const GameModuleConfig&) const = default;
    };
    std::vector<GameModuleConfig> game_modules = default_game_modules();
    std::set<std::int32_t> disabled_sfos_regions;
    // Per-region SFOS server-delivered game fixes (region_id 1..7 -> set of fix IDs:
    // "tokyo_hazmat", "carthage3_swat", "ukraine_ivankov"). Enabled by default in Region 7 (EXPERIMENTAL).
    std::map<std::int32_t, std::set<std::string>> sfos_region_fixes = default_sfos_region_fixes();
    static std::map<std::int32_t, std::set<std::string>> default_sfos_region_fixes();
    // Per-region SFOS worker TCP ports (region_id 1..8 -> worker original_port, e.g. 7:10078).
    // When a region maps to a worker port != original_port, AccountLoginResponse and MgclAuthenticationResponse
    // hand the client's ConnectInfo off to that worker process and persist session state in handoff_path.
    std::map<std::int32_t, std::uint16_t> sfos_region_ports;
    // Per-region SFOS worker TCP ports for native port clients (region_id 1..7 -> worker port or port_public, e.g. 7:10084).
    std::map<std::int32_t, std::uint16_t> sfos_region_port_ports;
    std::string handoff_path = "omega_handoff.txt";
    std::string sfos_funtuna_elf_path = "FunTuna-Fork_Installer.ELF";
    static std::vector<GameModuleConfig> default_game_modules();
};

bool valid_discord_webhook_url(std::string_view url);
std::vector<std::string> parse_discord_webhook_list(std::string_view text);
std::string join_discord_webhook_list(const std::vector<std::string>& urls);
std::string discord_dns_content(std::string_view public_ip, bool is_uya);
std::string discord_sfos_image_payload(std::string_view dns_content, std::string_view bot_name, bool edit);
std::string_view default_discord_logo_data_uri();
std::string_view default_discord_field_label(std::string_view id);
std::string_view default_module_discord_field_label(std::string_view game_id, std::string_view id);
std::string format_discord_card_config(const ServerConfig::DiscordCardConfig& card);
bool parse_discord_card_config(std::string_view text, ServerConfig::DiscordCardConfig& out);
bool parse_module_discord_card_config(std::string_view game_id, std::string_view text,
                                      ServerConfig::DiscordCardConfig& out);
std::string format_game_modules_config(const std::vector<ServerConfig::GameModuleConfig>& modules);
bool parse_game_modules_config(std::string_view text, std::vector<ServerConfig::GameModuleConfig>& out);

// Parses the online ID string from a big-endian Sony NP Ticket v2.1 / v3.0 (including PPSSPP tickets with trailing
// zero padding). Returns std::nullopt when the ticket structure or online ID is invalid.
std::optional<std::string> parse_sfco_np_ticket_online_id(std::span<const std::uint8_t> ticket);

// Loads key=value lines (allow_cheats, server_name, admin_token, public_ip, port, max_players, mod_policy (132md4:
// any | cosmetic | none; 132md16: gameplay, the default), the 132on2d operations keys max_conns_per_ip, message_rate, message_burst, login_failures,
// login_window, login_lockout, registrations_per_hour, max_results, the 132on2h anti-abuse keys login_attempts_per_ip,
// login_attempts_per_account, chat_per_minute, chat_burst, chat_per_minute_ip, chat_flood_kick, flood_block_after,
// flood_window, flood_block, the 132on2e relay keys relay_port,
// relay_max_endpoints, relay_packet_rate, relay_byte_rate, relay_idle, the 132on2g chat_filter, and the extra keys
// accounts, log, bind, pbkdf2_iterations, policy_file, stats_file, backups, backup_interval, log_format and the
// 132on2g social_file, chat_filter_words, log_max_bytes, log_keep); '#' comments. Unknown keys and bad values throw.
// Returns the extra keys.
std::map<std::string, std::string> parse_server_config(std::string_view text, ServerConfig& cfg);

// The policy file (PORT-ONLY): "version=N", then sections "[usage]", "[privacy]", "[announcement]" (one section per
// announcement, in order), each followed by its text lines. '#' lines before the first section are comments.
void parse_policy_file(std::string_view text, ServerConfig& cfg);
std::string format_policy_file(const ServerConfig& cfg);

static constexpr std::int32_t kLocationId = 1;
static constexpr std::int32_t kLocationUsa = 1;
static constexpr std::int32_t kLocationEurope = 2;
static constexpr std::int32_t kLocationAsia = 3;
static constexpr std::int32_t kLocationUsaCheats = 4;
static constexpr std::int32_t kLocationEuropeCheats = 5;
static constexpr std::int32_t kLocationAsiaCheats = 6;
static constexpr std::int32_t kLocationExperimental = 7;
static constexpr std::int32_t kLocationFuntuna = 8;

struct ServerGame {
    std::uint32_t world_id = 0;
    std::uint32_t channel_id = 0;
    std::int32_t location_id = kLocationUsa;
    std::int32_t app_id = 0;
    std::string game_name;  // the GameName text (the create request's +0x30, "%32s\t%d\t%d\t%d\t%d")
    std::vector<std::uint8_t> create_tail;  // the create request's +0x70..+0x94 (opaque, echoed in GameInfo)
    std::uint32_t host_conn = 0;
    std::uint32_t host_account = 0;
    std::uint32_t host_ip = 0;  // host byte order
    std::uint16_t host_port = 0;
    std::vector<std::uint32_t> players;  // account ids, the host first
    std::array<std::uint32_t, 4> player_slots{};  // [0]=Cobra, [1]=Python, [2]=Viper, [3]=Dragon
    int min_players = 1;
    int max_players = 4;
    std::int32_t game_level = 0;
    std::int32_t skill_level = 0;
    std::int32_t rules_set = 0;
    std::array<std::int32_t, 8> generic_fields{};
    std::int32_t game_host_type = 0;
    std::int32_t attributes = 0;
    std::string spectator_password;
    std::int32_t world_status = kWorldStaging;
    bool in_progress = false;  // true once the host leaves the loadout screen and starts the mission
    // PORT-ONLY (132on2c, cap::GamePassword): the join password the host set (ext::GamePassword); empty: none. A
    // JoinGame whose GamePassword (+0x30) differs is refused with InvalidPassword (-978).
    std::string password;
    // Checkpoint 132on2d (ONLINE.md §3.6): the game's statistics. Each player who entered it, with the record at the
    // entry and the last one received in the game (AccountUpdateStats / PlayerReport), becomes the game's result
    // when it closes; the host's last WorldReport.
    std::uint64_t created = 0;
    std::uint64_t mission_started_at = 0;
    mutable std::uint64_t discord_runtime_updated_at = 0;
    bool reported = false;  // a PlayerReport or WorldReport arrived (the game was played; a result is kept)
    std::map<std::uint32_t, GameResultPlayer> results;
    std::optional<WorldReportFields> world_report;
    // 134on4 batch 3 (ONLINE.md §8.7): a game an original host created through MGCL (CreateGameOnMe): its MGCL
    // connection (joins are asked of it, its loss closes the game), the GameStats the host sent (+0x55), the
    // internal LAN NetAddress (+0x1b8..+0x1cf of CreateGameOnMe), and the host's RSA_KEY (+0x28..+0x67 of
    // MgclJoinGameResponse).
    std::uint32_t mgcl_conn = 0;
    std::vector<std::uint8_t> game_stats;
    std::string host_internal_ip;
    std::uint16_t host_internal_port = 0;
    bool host_cgnat = false;
    bool p2p_relayed = false;
    std::array<std::uint8_t, 0x40> host_rsa_key{};
    struct ChatLine {
        std::uint64_t when = 0;
        std::string sender;
        std::string text;
        std::string name_color;
        std::string text_color;
    };
    std::vector<ChatLine> chat_log;  // recent in-match HUD chat lines (capped at 25)
    struct OverlayLine {
        std::uint64_t sent_at = 0;
        std::array<float, 4> name_col{0.25f, 0.85f, 1.0f, 1.0f};
        std::array<float, 4> text_col{1.0f, 1.0f, 1.0f, 1.0f};
        std::string text;  // "<sender>: \x12<msg>"
    };
    std::vector<OverlayLine> overlay_lines;  // active bottom-left scrolling lines (newest first, max 4)
    bool from_worker = false;  // populated from an isolated module worker snapshot
};

struct ServerPlayer {
    std::uint32_t conn = 0;
    std::uint32_t account_id = 0;
    std::string name;
    Platform platform = Platform::Unknown;
    std::uint32_t world_id = 0;
    bool admin = false;
    bool moderator = false;
    ClientKind kind = ClientKind::Port;
    std::string os;
    std::string game_id = "sfos";
};

struct UyaMatchState {
    struct PlayerSlot {
        std::string name;
        std::string platform = "PS2";
        bool operator==(const PlayerSlot&) const = default;
    };
    std::uint32_t world_id = 0;
    std::string name;
    std::string region = "NTSC-U/C";
    std::string city = "Aquatos";
    std::string map = "Bakisi Isles";
    std::string mode = "Siege";
    std::string rules;
    std::string time_limit = "No limit";
    std::string score_limit = "No limit";
    std::string vehicles = "Enabled";
    std::string friendly_fire = "Off";
    std::string nodes = "On";
    std::string base_defenses = "On";
    std::string unlimited_ammo = "Off";
    std::string spawn_weapons = "Chargeboots";
    std::string weapons = "All 8 Enabled";
    std::string status = "open";  // "open", "full", "in_progress"
    std::string host = "-";
    std::uint64_t player_count = 1;
    std::uint64_t max_players = 8;
    bool password = false;
    std::uint64_t age_s = 0;
    std::vector<PlayerSlot> players;
};

class OmegaServer {
public:
    static constexpr std::int32_t kLocationId = 1;
    static constexpr std::int32_t kLocationUsa = 1;
    static constexpr std::int32_t kLocationEurope = 2;
    static constexpr std::int32_t kLocationAsia = 3;
    static constexpr std::int32_t kLocationUsaCheats = 4;
    static constexpr std::int32_t kLocationEuropeCheats = 5;
    static constexpr std::int32_t kLocationAsiaCheats = 6;
    static constexpr std::int32_t kLocationExperimental = 7;
    static constexpr std::int32_t kLocationFuntuna = 8;
    static const char* location_name(std::int32_t location_id);
    bool sfos_region_enabled(std::int32_t location_id) const;
    bool sfos_region_fix_enabled(std::int32_t location_id, std::string_view fix_id) const;
    std::set<std::string> sfos_region_fixes_for(std::int32_t location_id) const;
    std::string set_sfos_region_fix(std::int32_t location_id, std::string_view fix_id, bool enabled, std::string_view who);
    std::uint16_t sfos_region_worker_port(std::int32_t location_id) const;
    std::uint16_t sfos_region_worker_port(std::int32_t location_id, ClientKind kind) const;
    std::pair<std::size_t, std::size_t> sfos_region_worker_counts(std::int32_t location_id) const;
    std::string manage_sfos_region(std::int32_t location_id, std::string_view op, std::string_view who);

    using SendFn = std::function<void(std::uint32_t conn, std::vector<std::uint8_t> frame)>;
    using CloseFn = std::function<void(std::uint32_t conn)>;
    using LogFn = std::function<void(const std::string& line)>;
    using ClockFn = std::function<std::uint64_t()>;  // Unix seconds

    OmegaServer(AccountStore& accounts, ServerConfig config, SendFn send, CloseFn close, LogFn log, ClockFn clock);

    void on_connect(std::uint32_t conn, std::uint32_t peer_ip, ClientKind kind = ClientKind::Port);
    void on_frame(std::uint32_t conn, const Frame& frame);
    void on_disconnect(std::uint32_t conn);

    // One admin console line (the server's stdin, or ext::AdminCommand from an admin). Returns the output text.
    std::string admin_command(std::string_view line, std::string_view who);
    // PORT-ONLY: optional fixed DNAS helper bridge. An empty request reads its
    // cached status; status/start/stop/restart enqueue work outside this loop.
    void set_dnas_control(std::function<std::string(std::string_view)> control) { dnas_control_ = std::move(control); }
    std::string dnas_status() const { return dnas_control_ ? dnas_control_({}) : "unavailable"; }
    enum class DiscordAction { Create, Update, End, Test };
    using DiscordNotifyFn = std::function<std::string(std::uint32_t world_id, DiscordAction action,
                                                      const std::string& url, const std::string& payload_json)>;
    void set_discord_notify(DiscordNotifyFn notify) { discord_notify_ = std::move(notify); }
    // Where admin edits of the policy / announcements are saved (empty: not saved).
    void set_policy_file(std::string path, int backups = 0) { policy_file_ = std::move(path), policy_backups_ = backups; }
    // Checkpoint 132on2d: the statistics store (each account's record, the finished games). Memory only until
    // replaced; flush_stats() writes pending changes (the server saves at most every 30 seconds, and at the end).
    StatsStore& stats() { return stats_; }
    const StatsStore& stats_view() const { return stats_; }        // 134web1: read-only, for the web admin
    const AccountStore& accounts_view() const { return accounts_; }  // 134web1
    void flush_stats();
    void flush_player_data();
    void reconcile_shared_accounts();
    std::string delete_account(std::uint32_t id, std::string_view name, std::string_view who);
    void recover_deleted_accounts();

    std::vector<ServerPlayer> players() const;
    const std::map<std::uint32_t, ServerGame>& games() const { return games_; }

    // PORT-ONLY (134web1, ONLINE_DEPLOY.md §14): what the web admin page shows of each connection (logged in or
    // not), read on the server's own thread.
    struct AdminSessionView {
        std::uint32_t conn = 0;
        std::uint32_t account_id = 0;  // 0: not logged in
        std::string name;
        ClientKind kind = ClientKind::Port;
        bool helloed = false;
        Platform platform = Platform::Unknown;  // the hello's platform byte (ps2 for an original session)
        std::string os;                         // the hello's optional os text (134web1; empty: none sent)
        std::uint32_t build = 0;
        std::string platform_label;             // platform_label(): what the page shows
        std::uint32_t peer_ip = 0;
        std::uint64_t connected_at = 0;         // clock seconds
        std::uint32_t world_id = 0;
        std::int32_t location_id = 0;
        std::string region;
        std::uint32_t channel_id = 0;           // an original client's lobby channel (0: none)
        std::string channel_name;
        bool in_lobby = false;                  // a port session's lobby chat (in_channel)
        bool admin = false;
        bool moderator = false;
        std::string game_id = "sfos";
        std::string note;                       // the original client's RT connect: version, app id
    };
    std::vector<AdminSessionView> admin_sessions() const;
    std::string game_id_for_app(std::int32_t app_id) const;
    const ServerConfig::GameModuleConfig* find_game_module(std::string_view game_id) const;
    const std::string& sfos_discord_webhook() const;
    std::vector<std::string> discord_webhooks_for_module(std::string_view game_id) const;
    std::string module_discord_webhook_text(std::string_view game_id) const;
    const ServerConfig::DiscordCardConfig& discord_card_for_module(std::string_view game_id) const;
    ServerConfig::DiscordCardConfig& discord_card_for_module_mutable(std::string_view game_id);
    struct ServerChannel {
        std::uint32_t id = 0;
        std::string name, password;
        std::int32_t app_id = 0, max_players = 0;
        std::uint32_t generic_field_1 = 0, generic_field_2 = 0, generic_field_3 = 0, generic_field_4 = 0;
        std::int32_t generic_field_level = 0;
        bool from_worker = false;
    };
    const std::map<std::uint32_t, ServerChannel>& channels_view() const { return channels_; }
    std::size_t channel_member_count(std::uint32_t id) const;
    UyaMatchState uya_match_from_game(const ServerGame& g) const;
    std::vector<UyaMatchState> uya_live_matches() const;
    void set_uya_policy(std::string usage_policy, std::vector<std::string> announcements, std::string_view who);

    std::string build_uya_discord_game_payload(const UyaMatchState& g, bool ended, std::uint64_t duration_seconds = 0,
                                               std::string_view end_reason = {}, bool is_test = false) const;
    void sync_uya_discord_games(const std::vector<UyaMatchState>& live_games);

    // Live UmbrellaNet (Resident Evil Outbreak File #1 & File #2) snapshot mirrored into OpenMedius for
    // the Admin Portal, Player Portal, and Discord webhook notifications:
    struct OutbreakInventorySlotView {
        std::uint8_t slot_index = 0;
        std::int32_t item_id = -1;
        std::string item_name;
        std::string item_category = "empty";
        std::int16_t count = -1;
        std::int16_t uses_observed = 0;
        bool equipped = false;
        bool is_pack_slot = false;
        bool operator==(const OutbreakInventorySlotView&) const = default;
    };
    struct OutbreakTelemetryView {
        bool active = false;
        std::uint8_t slot_index = 0;
        std::int16_t character_id = -1;
        std::uint8_t costume = 0;
        std::uint8_t npc_model = 0;
        std::string character_name;
        std::uint16_t room_id = 0;
        std::string room_name = "Waiting Room";
        float pos_x = 0.0f;
        float pos_y = 0.0f;
        float pos_z = 0.0f;
        std::int16_t hp = 0;
        std::int16_t max_hp = 0;
        std::uint32_t status_flags = 0;
        std::string condition = "Unknown";
        bool bleeding = false;
        bool poisoned = false;
        bool dying = false;
        bool down = false;
        bool dead = false;
        bool zombified = false;
        std::uint8_t virus_stage = 0;
        std::uint8_t virus_min_pct = 0;
        std::uint8_t virus_max_pct = 49;
        std::uint8_t action = 0;
        std::uint8_t hand_slot = 0;
        std::int32_t equipped_item_id = -1;
        std::string equipped_weapon = "Unarmed";
        std::string equipped_category = "unarmed";
        std::int16_t equipped_ammo = -1;
        std::int32_t personal_item_id = -1;
        std::string personal_item_name;
        std::string personal_item_icon = "personal_none";
        std::string personal_item_note;
        bool has_backpack = false;
        std::vector<OutbreakInventorySlotView> items;
        std::vector<OutbreakInventorySlotView> pack_items;
        bool operator==(const OutbreakTelemetryView&) const = default;
    };
    struct OutbreakPlayerView {
        std::uint32_t user_id = 0;
        std::string username;
        std::string nickname;
        std::string jp_handle_id;
        std::string region;
        std::string transport;
        std::uint32_t channel_oid = 0;
        std::uint32_t room_oid = 0;
        std::string channel_name;
        std::string room_name;
        std::string scenario_name;
        std::uint32_t peer_ip = 0;
        std::uint64_t connected_s = 0;
        bool in_game = false;
        OutbreakTelemetryView telemetry;
    };
    struct OutbreakRoomMemberView {
        std::uint32_t user_id = 0;
        std::uint8_t slot_index = 0;
        std::string username;
        std::string nickname;
        std::string region;
        std::string transport;
        std::int16_t character_id = -1;
        std::int16_t character_kind = 0;
        bool is_host = false;
        bool in_game_connected = false;
        bool disconnected = false;
        std::string depart_reason;
        std::uint64_t departed_elapsed_s = 0;
        std::uint64_t died_elapsed_s = 0;
        OutbreakTelemetryView telemetry;
        bool operator==(const OutbreakRoomMemberView&) const = default;
    };
    struct OutbreakRoomView {
        std::uint32_t room_oid = 0;
        std::string game_id;  // "reobf1" or "reobf2"
        std::uint16_t plaza_id = 0;
        std::uint16_t area_id = 0;
        std::uint16_t slot_id = 0;
        std::string name;
        std::string town_name;
        std::string area_name;
        std::string scenario_name;
        std::string host_region;
        std::string host_name;
        std::uint32_t cur_players = 0;
        std::uint32_t launched_players = 0;
        std::uint32_t max_players = 4;
        std::uint16_t scenario_id = 0;
        std::uint8_t difficulty = 0;
        bool has_password = false;
        bool friendly_fire = false;
        bool nightmare = false;
        bool infinity = false;
        bool in_game = false;
        std::uint64_t age_s = 0;
        std::uint64_t wait_limit_s = 1800;
        std::uint64_t match_elapsed_s = 0;
        std::vector<OutbreakRoomMemberView> members;
        std::vector<OutbreakRoomMemberView> departed_members;
    };
    std::string build_outbreak_discord_game_payload(std::string_view game_id, const OutbreakRoomView& g, bool ended,
                                                    std::uint64_t duration_seconds = 0,
                                                    std::string_view end_reason = {}, bool is_test = false) const;
    struct OutbreakModuleView {
        std::string module_id;
        bool enabled = false;
        std::size_t online_players = 0;
        std::size_t open_rooms = 0;
        std::size_t active_matches = 0;
        std::vector<OutbreakPlayerView> players;
        std::vector<OutbreakRoomView> rooms;
    };
    struct OutbreakSnapshot {
        bool running = false;
        std::size_t registered_accounts = 0;
        OutbreakModuleView reobf1{"reobf1", false, 0, 0, 0, {}, {}};
        OutbreakModuleView reobf2{"reobf2", false, 0, 0, 0, {}, {}};
    };
    void set_outbreak_snapshot(OutbreakSnapshot snap) { outbreak_snapshot_ = std::move(snap); }
    const OutbreakSnapshot& outbreak_snapshot() const { return outbreak_snapshot_; }

    using OutbreakMotdHook = std::function<void(std::string_view f1_motd, std::string_view f2_motd)>;
    void set_outbreak_motd_hook(OutbreakMotdHook hook) { outbreak_motd_hook_ = std::move(hook); }
    bool set_outbreak_motd(std::string_view game_id, std::string_view motd);
    bool register_or_verify_outbreak_account(std::string_view name, std::string_view password, bool is_register);

    // Process-isolated per-module worker runtime metadata, binary snapshot export/import, and lifecycle hooks:
    struct ModuleWorkerInfo {
        bool supervised = false;
        std::string state = "in_process";  // "in_process" | "running" | "starting" | "stopped" | "crashed"
        std::uint32_t pid = 0;
        std::uint64_t started_at = 0;
        std::uint32_t restarts = 0;
        std::string binary_path;
        std::string memory;
    };
    struct WorkerSnapshotData {
        std::string module_id;
        ModuleWorkerInfo info;
        std::vector<AdminSessionView> sessions;
        std::vector<ServerGame> games;
        std::vector<std::pair<ServerChannel, std::size_t>> channels;
        std::optional<OutbreakModuleView> outbreak;
    };
    std::vector<std::uint8_t> export_worker_snapshot(std::string_view module_id, const ModuleWorkerInfo& info) const;
    static std::optional<WorkerSnapshotData> import_worker_snapshot(std::span<const std::uint8_t> bytes);
    void set_worker_snapshots(const std::map<std::string, WorkerSnapshotData>& snapshots,
                              const std::map<std::string, ModuleWorkerInfo>& all_infos);
    const std::map<std::string, ModuleWorkerInfo>& worker_infos() const { return worker_infos_; }
    using ModuleControlHook =
        std::function<std::optional<std::string>(std::string_view op, std::string_view game_id, std::string_view arg)>;
    void set_module_control_hook(ModuleControlHook hook) { module_control_hook_ = std::move(hook); }
    void reload_policy_from_disk();
    void reload_psp_stats(bool prefer_memory_on_tie = false) const;

    bool set_account_staff_role(std::string_view name, std::string_view role, std::string_view game,
                                std::string_view who, std::string& error,
                                std::string_view target_game = {});
    bool set_account_staff_role(std::uint32_t account_id, std::string_view role, std::string_view game,
                                std::string_view who, std::string& error);
    ServerConfig::GameModuleConfig* find_game_module_mutable(std::string_view game_id);
    std::size_t close_games_for_module(std::string_view game_id, const char* why);
    // Called after decoding the RT connect and before sending an accept or passing up any Medius frames.
    bool accept_original_client(std::uint32_t conn, std::int32_t app_id, std::string note,
                                std::string_view connect_session_key = {});
    void set_conn_sfco_rsa_public_key(std::uint32_t conn, const std::array<std::uint8_t, 64>& modulus);
    void on_psp_dme_disconnect(std::uint32_t world_id, std::string_view session_key, bool any_left);
    // Parses an NP Ticket v2.1/v3.0, auto-creates or resolves the OpenMedius Combat Ops account (reserving IDs 10..12),
    // and enforces or binds the console's 16-byte OpenPSID. Returns 0 on success or a negative Medius status code.
    std::int32_t authenticate_sfco_ticket(std::span<const std::uint8_t> ticket,
                                          std::optional<std::array<std::uint8_t, 16>> open_psid,
                                          std::uint32_t peer_ip, std::uint32_t* account_id_out = nullptr,
                                          std::string* name_out = nullptr);
    // Validates a classic Medius username/password pair for PSP Syphon Filter SVO loginEncryptedURI.
    std::int32_t authenticate_psp_credentials(std::string_view game_id, std::string_view username,
                                              std::string_view password, std::uint32_t peer_ip,
                                              std::uint32_t* account_id_out = nullptr,
                                              std::string* name_out = nullptr);
    std::int32_t authenticate_sfls_credentials(std::string_view username, std::string_view password,
                                               std::uint32_t peer_ip, std::uint32_t* account_id_out = nullptr,
                                               std::string* name_out = nullptr);
    std::uint64_t started_at() const { return started_at_; }
    std::uint64_t stop_due() const { return stop_.due; }  // with lifecycle_pending() != None
    // PORT-ONLY (134web1): the web admin's sign-in. An empty `name` checks `password` against admin_token (the
    // failed-login throttle under the name "<admin token>" per address, as ext::AdminCommand's `token`); else the
    // account `name` must exist, have that password and be an admin or moderator (the login rate buckets
    // login_attempts_per_ip / login_attempts_per_account and the failed-login throttle of the account login, keyed
    // name@address; the PBKDF2 work through the hash runner). `done` runs on the server's thread, maybe later; never
    // after this server is destroyed (the caller drops what is pending then).
    struct AdminSignIn {
        bool ok = false;
        bool mfa_required = false;
        std::string who;    // the account name, or "token" (the audit name)
        std::string role;   // "admin", "moderator", or "game_moderator"
        std::set<std::string> mod_games;
        std::string error;  // why not (generic for a wrong name or password)
    };
    void admin_sign_in(std::uint32_t ip, const std::string& name, const std::string& password,
                       std::function<void(AdminSignIn)> done, const std::string& totp_code = {});
    // The public player portal uses the same AccountStore and password runner as
    // the original client's account messages. These calls neither create a
    // game connection nor mark the account present in the lobby.
    struct PlayerSignIn {
        bool ok = false;
        bool mfa_required = false;
        std::uint32_t account_id = 0;
        std::string name, game_id, error;
        bool throttled = false;
    };
    using PlayerSignInDone = std::function<void(PlayerSignIn)>;
    void player_sign_in(std::uint32_t ip, const std::string& name, const std::string& password,
                        PlayerSignInDone done, const std::string& totp_code = {},
                        std::string_view game_id = {});
    void player_register(std::uint32_t ip, const std::string& name, const std::string& password,
                         std::uint32_t accepted_policy, PlayerSignInDone done,
                         std::string_view game_id = {});
    void player_reset_password_mfa(std::uint32_t ip, const std::string& name, const std::string& totp_code,
                                   const std::string& new_password, PlayerSignInDone done,
                                   std::string_view game_id = {});
    bool account_enable_mfa(std::uint32_t account_id, std::string_view base32_secret, std::string_view totp_code,
                            std::string* error = nullptr);
    bool account_disable_mfa(std::uint32_t account_id, std::string_view totp_code, std::string* error = nullptr);
    bool send_match_chat(std::uint32_t world_id, std::string_view sender, std::string_view text,
                         std::string* error = nullptr, std::string_view name_color = {},
                         std::string_view text_color = {});
    std::size_t channel_count() const { return channels_.size(); }  // 134on4: the original clients' lobby channels
    const ServerConfig& config() const { return config_; }
    // PORT-ONLY: the cheat permission a player gets: allow_cheats, but never in a world with an original (PS2)
    // player (ONLINE.md §8.3).
    bool cheats_allowed_for(std::uint32_t conn) const;
    // PORT-ONLY (132md4): the last mod report a port session sent (null: none yet, or an original session), and the
    // console's `mods` text (the policy, then one line per connection).
    const ModReport* mod_report(std::uint32_t conn) const;
    std::string mods_status() const;
    // PORT-ONLY (132on2e, online_relay.hpp): the in-level UDP relay (null: off). A port session with cap::Relay gets
    // an endpoint and its ext::RelayTicket at login, and a joiner gets the host's ext::RelayPeer before its
    // JoinGameResponse; the endpoint closes with the login. The relay forwards only within one world (world_of).
    void set_relay(RelayCore* relay, std::uint16_t udp_port);
    std::uint32_t world_of(std::uint32_t conn) const;
    RelayLimits relay_limits() const;

    // Transparent server-side CGNAT UDP relay for original PS2 / PCSX2 (SCE-RT rt_p2p / rt_udp) matches:
    void on_nat_probe(std::uint32_t ip, std::uint16_t port);
    void set_p2p_relay_bind_ip(std::uint32_t bind_ip) { p2p_relay_.set_bind_ip(bind_ip); }
    std::size_t poll_p2p_relay() { return p2p_relay_.poll(); }
    const P2pMatchRelay& p2p_relay() const { return p2p_relay_; }
    P2pMatchRelay& p2p_relay() { return p2p_relay_; }
    bool is_account_cgnat(std::uint32_t account_id) const { return cgnat_accounts_.contains(account_id); }

    // Checkpoint 132on2g: the contacts, invitations and recent players (saved at each change when it has a file), and
    // the chat filter's word list.
    SocialStore& social() { return social_; }
    const SocialStore& social_view() const { return social_; }
    SfcoMissionStore& sfco_missions() { return sfco_missions_; }
    const SfcoMissionStore& sfco_missions_view() const { return sfco_missions_; }
    SfcoMissionStore& sfls_missions() { return sfls_missions_; }
    const SfcoMissionStore& sfls_missions_view() const { return sfls_missions_; }
    void set_psp_stats_file(std::filesystem::path p) { psp_stats_file_ = std::move(p); }
    std::string account_game_scope(std::string_view game_id) const;
    std::string active_psp_game_for_account(std::uint32_t account_id) const;
    std::string active_psp_game_for_ip(std::uint32_t peer_ip) const;
    struct SfcoLiveSummary {
        std::int32_t players_online = 0;
        std::int32_t players_in_game = 0;
        std::int32_t active_games = 0;
    };
    SfcoLiveSummary sfco_live_summary(std::string_view game_id = "sfco") const;

    struct PspPlayerStatsView {
        std::uint32_t account_id = 0;
        std::string name;
        std::string game_id;
        std::string status = "offline";
        std::string codename;
        std::string cell_tag;
        std::uint32_t cell_id = 0;
        std::string cell_name;
        std::uint32_t level = 0;
        std::uint64_t games = 0;
        std::uint64_t wins = 0;
        std::uint64_t losses = 0;
        std::uint64_t ties = 0;
        std::uint64_t kills = 0;
        std::uint64_t deaths = 0;
        std::uint64_t headshots = 0;
        std::uint64_t suicides = 0;
        std::uint64_t revives = 0;
        std::uint64_t heals = 0;
        std::uint64_t team_kills = 0;
        std::uint64_t objectives = 0;
        std::array<std::uint64_t, 11> weapon_kills{};
        std::uint64_t updated = 0;
        bool has_profile = false;
    };
    struct PspCellStatsView {
        std::uint32_t cell_id = 0;
        std::string game_id;
        std::string name;
        std::string tag;
        std::uint32_t leader_id = 0;
        std::string leader_name;
        std::size_t member_count = 0;
        std::uint64_t wins = 0;
        std::uint64_t losses = 0;
        std::uint64_t discos = 0;
        std::uint64_t sabotage_plays = 0, sabotage_wins = 0;
        std::uint64_t retrieval_plays = 0, retrieval_wins = 0;
        std::uint64_t tdm_plays = 0, tdm_wins = 0;
    };
    void record_psp_finish_game(std::string_view game_id, std::uint32_t cookie_account_id,
                                const std::map<std::string, std::string>& form);
    std::optional<PspPlayerStatsView> psp_player_stats(std::uint32_t account_id,
                                                       std::string_view game_id = {}) const;
    std::vector<PspPlayerStatsView> psp_player_leaderboard(std::string_view game_id, std::size_t limit = 50) const;
    PspCellStatsView psp_cell_stats(std::uint32_t cell_id, std::string_view game_id = {}) const;
    std::vector<PspCellStatsView> psp_cell_leaderboard(std::string_view game_id, std::size_t limit = 50) const;
    ChatFilter& chat_filter() { return chat_filter_; }

    // Checkpoint 132on2g: the graceful stop. The admin `shutdown [seconds|now|cancel] [reason]` / `restart [seconds]
    // [reason]` (or request_stop, for a signal or a service stop) schedules it; tick() warns the players (at 60, 30,
    // 10 and 5 seconds left: ext::Notice Shutdown to a port session with cap::Notices, else a private ChatFwd from
    // "omega_server", the original wire, which NETMESS shows); lifecycle_due() says when it is time, and
    // shutdown_sessions() then closes every game (keeping its result), logs everybody out, closes the connections
    // and saves the stores. The caller (omega_server_main) stops, or rebuilds the server for a restart.
    enum class Lifecycle { None, Shutdown, Restart };
    void request_stop(Lifecycle kind, std::uint64_t seconds, std::string reason);
    void tick(bool maintain_player_data = true);
    Lifecycle lifecycle_due() const;
    Lifecycle lifecycle_pending() const { return stop_.kind; }
    const std::string& stop_reason() const { return stop_.reason; }
    void shutdown_sessions(const std::string& reason);
    std::size_t connection_count() const { return conns_.size(); }

    // PORT-ONLY (checkpoint 132on2h, ONLINE_DEPLOY.md §12): the main loop's work per iteration (its time outside the
    // poll's wait) and the frames it handled, kept for `status` (the last kTickSamples iterations: p50 / p99 / max),
    // and a text about the process (CPU time, memory) the caller supplies for `status`.
    static constexpr std::size_t kTickSamples = 4096;
    void note_tick(std::uint64_t busy_us, std::size_t frames);
    struct TickSummary {
        std::uint64_t ticks = 0, frames = 0;  // since the start
        std::size_t samples = 0;
        double p50_ms = 0, p99_ms = 0, max_ms = 0;
    };
    TickSummary tick_summary() const;
    void set_process_info(std::function<std::string()> f) { process_info_ = std::move(f); }
    // 132on2h: the anti-abuse counters since the start (the `status` / `limits` commands).
    struct AbuseCounters {
        std::uint64_t login_refused = 0, chat_dropped = 0, chat_kicks = 0, flood_disconnects = 0, blocked_connects = 0,
                      blocks = 0;
    };
    const AbuseCounters& abuse_counters() const { return abuse_; }

    // PORT-ONLY (checkpoint 132on2h, ONLINE_DEPLOY.md §12): where the password work (PBKDF2, AccountStore::HashParams)
    // runs. The runner calls work() anywhere (a worker thread: it touches nothing of the server) and later done(result)
    // on the server's own thread (omega_server_main's loop drains them). None set (the tests): both at once, inline.
    // One password operation per connection at a time; the request's answer waits for its done().
    using PasswordWork = std::function<std::vector<std::uint8_t>()>;
    using PasswordDone = std::function<void(std::vector<std::uint8_t>)>;
    using HashRunner = std::function<void(PasswordWork, PasswordDone)>;
    void set_hash_runner(HashRunner r) { hash_runner_ = std::move(r); }
    std::size_t password_jobs_pending() const { return hash_pending_; }

private:
    std::set<std::uint32_t> cleaned_deletions_;
    std::uint64_t deletion_retry_at_ = 0;
    struct LobbyWorldFilter {
        std::uint32_t mask1 = 0xFFFFFFFFu, mask2 = 0xFFFFFFFFu, mask3 = 0xFFFFFFFFu, mask4 = 0xFFFFFFFFu;
        std::int32_t filter_type = 0;  // 0 = mask, 1 = equals
        std::int32_t mask_level = 0;
        bool active = false;
    };
    struct Conn {
        std::uint32_t id = 0;
        std::uint32_t peer_ip = 0;
        ClientKind kind = ClientKind::Port;
        bool helloed = false;
        HelloInfo hello;
        std::string session_key;
        std::uint32_t account_id = 0;
        std::string name;
        bool admin = false;
        bool moderator = false;
        bool in_channel = false;
        std::vector<std::uint8_t> sfco_profile;
        std::array<std::uint8_t, 16> sfco_open_psid{};
        bool has_sfco_open_psid = false;
        std::array<std::uint8_t, 64> sfco_rsa_public_key{};
        struct SfcoGameFilter {
            bool active = false;
            std::int32_t field = 0;
            std::uint32_t mask = 0xFFFFFFFFu;
            std::int32_t op = 0;
            std::int32_t value = 0;
        } sfco_game_filter;
        std::map<std::int32_t, SfcoGameFilter> sfco_game_filters;
        std::int32_t next_sfco_filter_id = 1;
        std::uint32_t world_id = 0;
        std::int32_t location_id = 0;
        std::int32_t app_id = 0;
        std::string game_id = "sfos";
        LobbyWorldFilter lobby_filter{};
        std::uint32_t policy_seen = 0;  // the policy version this session fetched (0x004456d0) before its login
        int cheats_sent = -1;           // the last allow_cheats sent (ext::Welcome / CheatPolicy)
        std::optional<ModReport> mod_report;  // PORT-ONLY (132md4): the last ext::ModReport (cap::Mods)
        // PORT-ONLY operations (132on2d): the frame budget (message_rate / message_burst) and a pending close.
        double tokens = -1;
        std::uint64_t tokens_at = 0;
        bool closing = false;
        // 132on2g: the contact invitations already delivered to this login (each goes once, by 259 or 262), and the
        // player's own chat filter choice (ext::ChatFilter; none: the server's chat_filter).
        std::vector<std::uint32_t> invitations_delivered;
        std::optional<bool> chat_filter;
        // 132on2h: the player's chat budget (chat_per_minute / chat_burst) and the times of its dropped messages.
        double chat_tokens = -1;
        std::uint64_t chat_at = 0;
        std::vector<std::uint64_t> chat_drops;
        bool hashing = false;  // 132on2h: a registration / login waits for its password work
        // 133on1: SetLocalizationParams (163): the CharacterEncoding / Language the RT system messages carry.
        std::uint8_t encoding = 0, language = 0;
        // 134on4: the session ran the original wire's SessionBegin (3); its 27 is then GetMyIP (ONLINE.md §8.5).
        bool medius_session = false;
        std::string mgcl_key;  // 134on4 batch 3: the MGCL session this connection speaks for (a game host's)
        std::uint64_t connected_at = 0;  // 134web1: clock seconds at on_connect (the web admin's "connected since")
        std::string note;                // the original client's RT connect
        bool banned_login = false;       // original client allowed to finish login so GuiCommandCenter shows CheatDetection
        std::uint64_t ban_until = 0;
        std::string ban_reason;
        std::uint64_t ban_kick_until = 0;  // delayed socket close after sending <SFO_CheatDetection>
        std::vector<std::string> pending_hud_messages;  // queued for cInfoBar 0x1e poke after 0x1d g_Hud read
        std::uint8_t hud_slot = 0;                      // rotating cInfoBar slot 0..7
        bool hw_probed = false;
        bool hw_dcache_coherent = false;
        bool psp_modinfo_checked = false;
        bool psp_stock_load_addr = true;
        bool psp_adrenaline_hint = false;
        std::uint32_t applied_fixes_mask = 0;
        std::uint32_t loaded_caves_mask = 0;
        std::uint32_t chat_kbd_init_world = 0;
        struct SfcoActiveUpload {
            std::string filename;
            std::uint32_t owner_id = 0;
            std::uint32_t group_id = 0;
            std::uint16_t owner_perm = 0x777;
            std::uint16_t group_perm = 0;
            std::uint16_t global_perm = 0;
            std::uint32_t expected_size = 0;
            std::vector<std::uint8_t> data;
        };
        std::map<std::string, SfcoActiveUpload> sfco_uploads;
        Platform platform() const { return kind == ClientKind::Original ? Platform::Ps2 : hello.platform; }
        // The session speaks the original lobby flow: a PS2, or a native port that ran the real SessionBegin (3).
        // The older port client starts with message 27 and keeps its own meanings of 27 and 253.
        bool retail_flow() const { return kind == ClientKind::Original || medius_session; }
        bool has(std::uint32_t c) const { return kind == ClientKind::Port && helloed && (hello.caps & c) == c; }
    };

    void send(std::uint32_t conn, std::uint16_t type, std::span<const std::uint8_t> body);
    // PORT-ONLY extensions go only to a port session that announced `capability` (never to an original session).
    void send_ext(const Conn& c, std::uint32_t capability, std::uint16_t type, std::span<const std::uint8_t> body);
    void send_notice(const Conn& c, std::uint32_t code, std::string_view text);
    void queue_hud_message(std::uint32_t conn_id, std::string_view text,
                           std::string_view sender = {}, std::string_view body = {},
                           std::string_view name_color = {}, std::string_view text_color = {});
    void push_ps2_chat_overlay(Conn& c, std::int32_t app_id,
                               const std::vector<ServerGame::OverlayLine>& lines);
    void send_ps2_hardware_probe(Conn& c);
    void send_psp_hardware_probe(Conn& c);
    void send_memory_poke_u32(std::uint32_t conn_id, std::uint32_t addr, std::uint32_t val, bool also_uncached = false);
    void send_memory_poke_words(std::uint32_t conn_id, std::uint32_t base_addr, std::span<const std::uint32_t> words);
    void send_memory_poke_bytes(std::uint32_t conn_id, std::uint32_t base_addr, std::span<const std::uint8_t> bytes);
    bool stream_ps2_elf_and_exec(Conn& c, std::span<const std::uint8_t> req);
    void apply_sfos_region_fixes(Conn& c, bool force_hooks = false);
    void log(const std::string& line);
    std::vector<std::uint8_t> response(std::span<const std::uint8_t> request, std::size_t size) const;
    void save_policy();
    void push_cheat_policy();

    void on_session_begin(Conn& c, std::span<const std::uint8_t> req);
    // 134on4 (ONLINE.md §8.5): the original wire's connect and region list.
    void on_medius_session_begin(Conn& c, std::span<const std::uint8_t> req);
    void on_sfco_frame(Conn& c, const Frame& frame);
    void on_sfco_create_game(Conn& c, std::span<const std::uint8_t> req);
    void on_get_my_ip(Conn& c, std::span<const std::uint8_t> req);
    void on_session_end(Conn& c, std::span<const std::uint8_t> req);
    void on_update_user_state(Conn& c, std::span<const std::uint8_t> req);
    void on_get_locations(Conn& c, std::span<const std::uint8_t> req);
    void on_pick_location(Conn& c, std::span<const std::uint8_t> req);
    void on_create_channel(Conn& c, std::span<const std::uint8_t> req);
    void on_find_world_by_name(Conn& c, std::span<const std::uint8_t> req);
    void on_join_channel(Conn& c, std::span<const std::uint8_t> req);
    void on_channel_info(Conn& c, std::span<const std::uint8_t> req);
    void on_set_game_list_filter(Conn& c, std::span<const std::uint8_t> req);
    void on_registration(Conn& c, std::span<const std::uint8_t> req);
    void finish_registration(Conn& c, const std::string& name, const AccountStore::HashParams& params,
                             std::span<const std::uint8_t> digest, std::vector<std::uint8_t> r);
    void on_login(Conn& c, std::span<const std::uint8_t> req);
    void finish_login(Conn& c, const std::string& name, const std::string& password, std::span<const std::uint8_t> digest,
                      std::vector<std::uint8_t> r);
    // Runs the password work through hash_runner_ and `then` on the connection when it is still there.
    void run_password_work(Conn& c, PasswordWork work, std::function<void(Conn&, std::vector<std::uint8_t>)> then);
    void on_logout(Conn& c, std::span<const std::uint8_t> req);
    void on_policy(Conn& c, std::span<const std::uint8_t> req);
    void on_announcements(Conn& c, std::span<const std::uint8_t> req);
    void on_update_stats(Conn& c, std::span<const std::uint8_t> req);
    void on_get_stats(Conn& c, std::span<const std::uint8_t> req);
    void on_player_report(Conn& c, std::span<const std::uint8_t> req);
    void on_world_report(Conn& c, std::span<const std::uint8_t> req);
    void on_cheat_query(Conn& c, std::span<const std::uint8_t> req);
    void keep_stats(Conn& c, std::span<const std::uint8_t> blob, const char* source);
    void enter_world_stats(ServerGame& g, const Conn& c);
    void mark_stats_dirty();
    std::string stats_command(const std::vector<std::string>& w);
    // PORT-ONLY operations (132on2d): false (and the connection closing) past message_rate / message_burst.
    bool within_rate(Conn& c);
    // The failed-login throttle: seconds left on a lock of this name / address (0: none).
    std::uint64_t login_locked(const std::string& name, std::uint32_t ip, std::uint64_t now);
    void login_failed(const std::string& name, std::uint32_t ip, std::uint64_t now);
    void on_create_game(Conn& c, std::span<const std::uint8_t> req);
    // 134on4 batch 3: a join of an MGCL-hosted game is first asked of the host (MGCL JoinGame); host_confirmed is set
    // when its answer came back.
    void on_join_game(Conn& c, std::span<const std::uint8_t> req, bool host_confirmed = false);
    void on_mgcl(Conn& c, const Frame& frame);
    struct MgclSession {
        std::int32_t location = 0, app_id = 0;
        std::string host_addr;       // the AuthenticationRequest's address text (+0x20)
        std::uint16_t host_port = 0;  // and port (+0x30, MGCLGetServerPort)
        std::uint32_t conn = 0;      // the connection that last spoke with this key
    };
    std::map<std::string, MgclSession> mgcl_;
    struct PendingJoin {
        std::uint32_t joiner = 0, world = 0;
        std::vector<std::uint8_t> request;
    };
    std::map<std::string, PendingJoin> pending_joins_;
    std::uint32_t next_join_token_ = 1;
    // PORT-ONLY (132md4): true when config_.mod_policy refuses this create / join; the refusal is already answered.
    bool refused_by_mod_policy(Conn& c, std::span<const std::uint8_t> req, bool create);
    void on_game_list(Conn& c, std::span<const std::uint8_t> req);
    void on_game_info(Conn& c, std::span<const std::uint8_t> req, bool ext_game_info = false);
    void on_chat(Conn& c, std::span<const std::uint8_t> req);
    void on_text_filter(Conn& c, std::span<const std::uint8_t> req);
    void on_player_list(Conn& c, std::span<const std::uint8_t> req);
    void on_ext(Conn& c, const Frame& frame);
    // 132on2g: the contact list (ONLINE.md §3.7).
    void on_buddy_list(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_invitations(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_add(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_answer(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_remove(Conn& c, std::span<const std::uint8_t> req);
    void on_account_get_id(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_create(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_disband(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get_by_name(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_members(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_invite(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_invitations(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_answer(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_remove(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get_mine(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get_message(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_set_message(Conn& c, std::span<const std::uint8_t> req);
    void forward_invitation(Conn& to, std::uint32_t from);
    void save_social();
    // 132on2h (the load test's hot spot): the busy paths (account creation, a policy acceptance at login, a game
    // join's recent players) mark the store dirty; tick() writes it at most once per clock second, and the
    // shutdown at once (the atomic writes keep the files whole; a crash loses at most the last second's changes).
    void flush_stores(bool now_anyway);
    bool accounts_dirty_ = false;
    bool social_dirty_ = false;
    std::uint64_t stores_flushed_at_ = 0;
    void send_recent_players(Conn& c);
    bool filter_for(const Conn& c) const;
    // A server line to one session: ext::Notice `code` when it has cap::Notices, else a private ChatFwd from
    // "omega_server" (account id 0; the original wire, NETMESS type 9 outside the room).
    void server_message(const Conn& c, std::uint32_t code, const std::string& text);
    // 133on1 (ONLINE.md §3.7): an RT system message (rt::SystemMessage) with an SFOLobby event tag to an account's
    // session, when it is logged in (the original server's events; their fields follow 0x00445f90's parse).
    void system_event(std::uint32_t account, std::uint8_t code, const std::vector<std::string>& fields);
    void send_system_message(const Conn& c, std::uint8_t severity, const std::string& text);
    void on_set_localization(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get_all_messages(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_delete_message(Conn& c, std::span<const std::uint8_t> req);

    // Native UYA (10684 / 10683) Medius 1.50 handlers:
    void ensure_default_uya_channels();
    void on_set_lobby_world_filter(Conn& c, std::span<const std::uint8_t> req, std::uint16_t resp_type);
    void on_channel_list_extra_info(Conn& c, std::span<const std::uint8_t> req);
    void on_channel_list(Conn& c, std::span<const std::uint8_t> req);
    void on_create_game_uya(Conn& c, std::span<const std::uint8_t> req);
    void on_game_list_extra_info(Conn& c, std::span<const std::uint8_t> req);
    void on_game_world_player_list(Conn& c, std::span<const std::uint8_t> req);
    void on_lobby_world_player_list(Conn& c, std::span<const std::uint8_t> req);
    void on_end_game_report(Conn& c, std::span<const std::uint8_t> req);
    void on_player_info(Conn& c, std::span<const std::uint8_t> req);
    void on_find_player(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_add_direct(Conn& c, std::span<const std::uint8_t> req);
    void on_buddy_list_basic(Conn& c, std::span<const std::uint8_t> req);
    void on_ignore_list(Conn& c, std::span<const std::uint8_t> req);
    void on_ignore_add(Conn& c, std::span<const std::uint8_t> req);
    void on_ignore_remove(Conn& c, std::span<const std::uint8_t> req);
    void on_clear_game_list_filter(Conn& c, std::span<const std::uint8_t> req);
    void on_get_game_list_filter(Conn& c, std::span<const std::uint8_t> req);
    void on_get_world_security_level(Conn& c, std::span<const std::uint8_t> req);
    void on_chat_toggle(Conn& c, std::span<const std::uint8_t> req);
    void on_binary_message(Conn& c, std::span<const std::uint8_t> req);
    void on_generic_chat_message(Conn& c, std::span<const std::uint8_t> req);
    void on_generic_chat_set_filter(Conn& c, std::span<const std::uint8_t> req);
    void on_update_ladder_stats_wide(Conn& c, std::span<const std::uint8_t> req);
    void on_get_ladder_stats_wide(Conn& c, std::span<const std::uint8_t> req);
    void on_ladder_list_extra_info(Conn& c, std::span<const std::uint8_t> req);
    void on_ladder_position_extra_info(Conn& c, std::span<const std::uint8_t> req);
    void on_get_total_rankings(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_ladder_list(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_ladder_position(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_transfer_leadership(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_update_stats(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_modify_message(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_invitations_sent(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_revoke_invitation(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_request_challenge(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_get_challenges(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_respond_challenge(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_revoke_challenge(Conn& c, std::span<const std::uint8_t> req);
    void on_clan_challenge_history(Conn& c, std::span<const std::uint8_t> req);
    void on_account_delete(Conn& c, std::span<const std::uint8_t> req);
    void on_file_op(Conn& c, std::uint16_t resp_type, std::span<const std::uint8_t> req);

    void log_out(Conn& c, const char* why);
    void leave_world(Conn& c);
    void close_world(std::uint32_t world_id, const char* why);
    void broadcast_roster();
    void flush_roster();
    bool roster_dirty_ = false;
    Conn* conn_of_account(std::uint32_t account_id);
    const Conn* conn_of_account(std::uint32_t account_id) const;
    Conn* conn_of_name(std::string_view name, std::string_view game_scope = {});
    const Account* resolve_admin_account(std::string_view spec) const;
    void kick_conn(Conn& c, std::string_view reason);
    void ban_kick_conn(Conn& c, std::uint64_t ban_until, std::string_view ban_reason, std::uint64_t now);

    AccountStore& accounts_;
    ServerConfig config_;
    OutbreakSnapshot outbreak_snapshot_;
    OutbreakMotdHook outbreak_motd_hook_;
    SendFn send_;
    CloseFn close_;
    LogFn log_;
    ClockFn clock_;
    std::map<std::uint32_t, Conn> conns_;
    // 133on1: an original session's login kept for its move to the MLS connection (0044ce60): by SessionKey, the
    // account and the time it lapses. A new original connection whose request carries that SessionKey (+0x15) takes
    // the login over.
    struct Resumable {
        std::uint32_t account = 0;
        std::uint64_t until = 0;
        bool banned_login = false;
        std::uint64_t ban_until = 0;
        std::string ban_reason;
        std::int32_t app_id = 0;
        ClientKind kind = ClientKind::Original;
        std::uint32_t peer_ip = 0;
        std::uint32_t policy_seen = 0;
    };
    std::map<std::string, Resumable> resumable_;
    struct HandoffLogin {
        std::uint32_t account = 0;
        std::int32_t location_id = 0;
        std::int32_t app_id = 0;
        std::uint64_t until = 0;
        bool banned_login = false;
        std::uint64_t ban_until = 0;
        std::string hw_os;
        std::string ban_reason;
        std::uint32_t channel_id = 0;
        std::string channel_name;
        ClientKind kind = ClientKind::Original;
    };
    struct HandoffMgcl {
        std::int32_t location = 0;
        std::int32_t app_id = 0;
        std::uint16_t host_port = 0;
        std::uint64_t until = 0;
        std::string host_addr;
    };
    std::map<std::string, HandoffLogin> handoff_logins_;
    std::map<std::string, HandoffMgcl> handoff_mgcl_;
    std::set<std::string> consumed_handoffs_;
    void save_handoff_login(const Conn& c);
    void save_handoff_mgcl(std::string_view key, const MgclSession& s);
    void write_handoff_file(std::uint64_t now);
    void load_handoff_sessions(std::uint64_t now);
    void sync_worker_region_state(std::uint64_t now);
    std::uint64_t worker_state_synced_at_ = 0;
    bool resume_original(Conn& c, std::span<const std::uint8_t> body, std::size_t key_offset = kSessionKeyOffset);
    std::map<std::uint32_t, ServerGame> games_;
    std::uint32_t next_world_ = 1;
    // 134on4 batch 2 (ONLINE.md §8.6): the original client's lobby channels (MediusCreateChannel / FindWorldByName /
    // JoinChannel / GetChannelInfo). PORT-ONLY storage: a channel lives while the server runs. The channel an
    // account joined is kept per account, since the client changes its connection after each JoinChannel.
    std::map<std::uint32_t, ServerChannel> channels_;
    std::map<std::uint32_t, std::uint32_t> account_channel_;
    std::map<std::uint32_t, std::int32_t> account_location_;
    std::map<std::uint32_t, LobbyWorldFilter> account_lobby_filter_;
    std::map<std::uint32_t, std::string> account_hw_os_;
    mutable std::map<std::uint32_t, std::vector<std::uint8_t>> account_sfco_profile_;
    std::map<std::uint32_t, std::array<std::uint8_t, 64>> account_sfco_rsa_public_key_;
    std::map<std::uint32_t, std::uint32_t> account_sfos_fixes_mask_;
    std::map<std::uint32_t, std::uint32_t> account_sfos_caves_mask_;
    std::uint32_t next_channel_ = 1;
    static constexpr std::size_t kMaxChannels = 512;
    std::uint32_t channel_of(const Conn& c) const;
    std::int32_t location_of(const Conn& c) const;
    std::size_t channel_members(std::uint32_t id);
    // MediusNoResult in this SDK (SFOLobby_FindChannel 0x00451ed0 tests 1; SFOLobby_Callback_GetLocations 0x00446ea0
    // the same value). The port's status::NoResult (10) is what its game list sends; any nonzero skips a row there.
    static constexpr std::int32_t kMediusNoResult = 1;
    std::string policy_file_;
    int policy_backups_ = 0;
    StatsStore stats_;
    bool stats_dirty_ = false;
    std::uint64_t stats_saved_at_ = 0;
    struct Failures {
        int count = 0;
        std::uint64_t first = 0;
        std::uint64_t locked_until = 0;
    };
    std::map<std::string, Failures> login_failures_;   // "name@ip" and "@ip"
    std::map<std::uint32_t, std::vector<std::uint64_t>> registrations_;  // address -> the last hour's
    // 132on2h anti-abuse: token buckets (per minute) of login attempts by address and by account name, and of chat by
    // address; each address's flood disconnects and its block.
    struct Bucket {
        double tokens = -1;
        std::uint64_t at = 0;
    };
    static bool take_token(Bucket& b, int per_minute, int burst, std::uint64_t now);
    static bool bucket_full(const Bucket& b, int per_minute, int burst, std::uint64_t now);
    std::map<std::uint32_t, Bucket> login_by_ip_;
    std::map<std::string, Bucket> login_by_name_;
    std::map<std::uint32_t, Bucket> chat_by_ip_;
    struct Floods {
        std::vector<std::uint64_t> times;
        std::uint64_t blocked_until = 0;
    };
    std::map<std::uint32_t, Floods> floods_;
    AbuseCounters abuse_;
    std::uint64_t maintained_at_ = 0;
    // True when the login / registration may go on; else refused (logged; a port session gets a notice).
    bool login_attempt_allowed(Conn& c, const std::string& name, bool registration, std::uint64_t now);
    bool chat_allowed(Conn& c, std::uint64_t now);
    void flood_disconnect(Conn& c, const std::string& why, std::uint64_t now);
    std::uint64_t blocked_for(std::uint32_t ip, std::uint64_t now) const;
    void maintain(std::uint64_t now);
    std::string limits_text(std::uint64_t now) const;
    std::vector<std::uint32_t> tick_busy_;  // ring of kTickSamples (microseconds)
    std::size_t tick_next_ = 0;
    std::uint64_t ticks_ = 0, tick_frames_ = 0;
    std::function<std::string()> process_info_;
    std::function<std::string(std::string_view)> dnas_control_;
    DiscordNotifyFn discord_notify_;
    void notify_discord_game_created(const ServerGame& g);
    void notify_discord_game_updated(const ServerGame& g);
    void notify_discord_game_ended(const ServerGame& g, std::uint64_t duration_seconds, std::string_view why);
    std::string build_discord_game_payload(const ServerGame& g, bool ended, std::uint64_t duration_seconds = 0,
                                           std::string_view end_reason = {}, bool is_test = false) const;
    std::map<std::uint32_t, UyaMatchState> uya_tracked_games_;
    std::uint64_t uya_discord_polled_at_ = 0;
    void poll_uya_discord_games(std::uint64_t now);
    std::map<std::uint32_t, OutbreakRoomView> outbreak_tracked_rooms_;
    std::map<std::uint32_t, std::uint64_t> outbreak_discord_last_push_;
    std::uint64_t outbreak_discord_polled_at_ = 0;
    void poll_outbreak_discord_games(std::uint64_t now);
    void poll_sfos_discord_runtime(std::uint64_t now);
    HashRunner hash_runner_;
    std::size_t hash_pending_ = 0;
    std::uint64_t hash_jobs_ = 0;
    RelayCore* relay_ = nullptr;
    std::uint16_t relay_port_ = 0;
    std::uint64_t relay_now_ms() const;
    struct NatObservation {
        std::uint16_t first_port = 0;
        std::uint16_t last_port = 0;
        std::uint64_t updated_at = 0;
        bool port_rotated = false;
    };
    std::map<std::uint32_t, NatObservation> nat_observations_;
    std::map<std::uint32_t, std::uint64_t> last_p2p_join_at_;
    std::set<std::uint32_t> cgnat_accounts_;
    P2pMatchRelay p2p_relay_;
    bool detect_cgnat(std::uint32_t peer_ip, std::uint32_t account_id, std::string_view req_ext_ip,
                      std::uint16_t req_ext_port, std::string_view req_int_ip, std::uint16_t req_int_port);
    std::uint64_t started_at_ = 0;  // 132on2f: clock_() at construction (the `status` command's uptime)
    std::string status_text(std::uint64_t now) const;
    SocialStore social_;
    SfcoMissionStore sfco_missions_;
    SfcoMissionStore sfls_missions_;
    std::filesystem::path psp_stats_file_;
    struct SfcoCloudFile {
        std::uint32_t file_id = 0;
        std::uint32_t owner_id = 0;
        std::uint32_t group_id = 0;
        std::uint32_t created_at = 0;
        std::uint16_t owner_perm = 0x777;
        std::uint16_t group_perm = 0;
        std::uint16_t global_perm = 0;
        std::array<std::uint8_t, 16> checksum{};
        std::string filename;
        std::vector<std::uint8_t> data;
    };
    mutable std::map<std::tuple<std::string, std::uint32_t, std::string>, SfcoCloudFile> sfco_files_;
    mutable std::uint32_t next_sfco_file_id_ = 1;
    mutable bool sfco_files_loaded_ = false;
    void ensure_sfco_files_loaded();
    void save_sfco_files(std::string_view writer_game_id = {}) const;
    void sync_sfdm_stats_file(std::uint32_t account_id, std::span<const std::uint8_t> data);

    struct PspPlayerStatsRecord {
        std::string game_id;
        std::uint32_t account_id = 0;
        bool has_profile = false;
        std::array<std::uint8_t, 256> profile{};
        std::uint32_t svo_level = 0;
        std::uint64_t svo_wins = 0, svo_ties = 0, svo_losses = 0;
        std::uint64_t svo_kills = 0, svo_deaths = 0, svo_headshots = 0;
        std::uint64_t svo_suicides = 0, svo_revives = 0, svo_heals = 0, svo_team_kills = 0;
        std::array<std::uint64_t, 11> svo_weapon_kills{};
        std::uint64_t updated = 0;
    };
    struct PspCellWarRecord {
        std::string game_id;
        std::uint32_t cell_id = 0;
        std::uint64_t wins = 0, losses = 0, discos = 0;
        std::uint64_t sabotage_plays = 0, sabotage_wins = 0;
        std::uint64_t retrieval_plays = 0, retrieval_wins = 0;
        std::uint64_t tdm_plays = 0, tdm_wins = 0;
    };
    mutable std::map<std::pair<std::string, std::uint32_t>, PspPlayerStatsRecord> psp_player_stats_;
    mutable std::map<std::pair<std::string, std::uint32_t>, PspCellWarRecord> psp_cell_stats_;
    mutable std::vector<std::tuple<std::string, std::int32_t, std::uint32_t>> psp_seen_player_games_;
    mutable std::vector<std::tuple<std::string, std::int32_t, std::uint32_t>> psp_seen_cell_games_;
    mutable std::filesystem::path psp_stats_loaded_from_;
    void ensure_psp_stats_loaded() const;
    void save_psp_stats() const;
    void record_psp_profile_blob(std::string_view game_id, std::uint32_t account_id,
                                 std::span<const std::uint8_t> blob);
    ChatFilter chat_filter_;
    struct Stop {
        Lifecycle kind = Lifecycle::None;
        std::uint64_t due = 0;  // clock_() seconds
        std::string reason;
        std::uint64_t last_warned = ~0ull;  // the seconds-left mark last warned at
    } stop_;
    std::uint32_t allocate_world_id();
    std::map<std::string, ModuleWorkerInfo> worker_infos_;
    std::vector<AdminSessionView> worker_sessions_;
    std::map<std::uint32_t, std::size_t> worker_channel_counts_;
    ModuleControlHook module_control_hook_;
    std::string stop_command(const std::vector<std::string>& w, std::string_view line, bool restart);
    std::string social_command(const std::vector<std::string>& w);
};

// "30m" / "2h" / "7d" / "2w" / "1y" / "3600" (seconds) / "perm" / "indefinite"; nullopt when malformed.
std::optional<std::uint64_t> parse_ban_duration(std::string_view text);
std::string format_ban_message(std::uint64_t ban_until, std::uint64_t now, std::string_view reason);
std::string ipv4_text(std::uint32_t ip);
// 132on2e: a private / loopback / link-local / carrier-grade NAT (100.64.0.0/10) address (no UPnP forward applies).
bool is_private_ipv4(std::uint32_t ip);
std::optional<std::uint32_t> parse_ipv4_literal(std::string_view s);

}  // namespace omega::online
