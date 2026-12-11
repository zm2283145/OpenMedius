# OpenMedius

**OpenMedius** is a free, open-source C++20 implementation of the Sony **Medius / SCE-RT ( RealTime )** online multiplayer server stack for the PlayStation 2 (and cross-platform native ports).

It is built from the ground up as a fast, self-hostable, fully open-source alternative to closed-source revival servers such as **PSRewired**.

---

## Origins & Reverse-Engineering From *Syphon Filter: The Omega Strain*

Every protocol layer in **OpenMedius** was reverse-engineered and verified directly against the **100% matching decompilation of *Syphon Filter: The Omega Strain*** (`SCUS_972.64` NTSC-U/C, `SCES_520.33` PAL, and `SCKA_200.32` NTSC-J/Korea) and its embedded networking libraries:

- **`libmedius` & `librt` (`0x002FA000..0x0030A000` & `0x00468000..0x00472000`)**:
  - Exact packet framing (`RT_MSG_CLIENT_APP_SINGLE`, `RT_MSG_SERVER_APP`, `RT_MSG_CLIENT_CONNECT_TCP`, `RT_MSG_CLIENT_CRYPTKEY_PUBLIC`, `RT_MSG_SERVER_CRYPTKEY_PEER`, `RT_MSG_SERVER_CRYPTKEY_GAME`, `RT_MSG_SERVER_SYSTEM_MESSAGE`).
  - Full 512-bit RSA key exchange + 40-bit RC4 + CRC/context integrity cipher (`online_rt_crypto.cpp`) matching the retail PS2 client byte-for-byte.
  - Live EE memory introspection (`0x1d` `RT_MSG_SERVER_CHEAT_QUERY`, `0x00300528`) and live EE memory patching (`0x1e` `RT_MSG_SERVER_MEMORY_POKE`, `0x00300918`).
- **`SFOLobby` (`0x00442000..0x00453000`)**:
  - Complete Medius Authentication Server (`MAS`) and Medius Lobby Server (`MLS`) state machines: `MediusSessionBegin`, `PickLocation`, `AccountRegistration`, `AccountLogin`, `GetPolicy`, `GetAnnouncements`, `FindWorldByName`, `CreateChannel`, `JoinChannel`, `ChannelInfo`, `PlayerList`, `ChatMessage`, `TextFilter`, Contacts/Buddy lists (`214`/`258`/`261`), Agency Cells/Clans (`84`–`125`), and 252-byte binary `AccountUpdateStats` / `GetAccountStats` records.
- **`SFOMGCL` (`0x00444000..0x00445000`)**:
  - Medius Game Client Library (`MGCL`) host-side registration (`ServerSessionBegin`, `ServerAuthentication`, `ServerReport`, `CreateGameOnMe`, `JoinGameRequest` / `JoinGameResponse`, `EndGameOnMe`) and NAT/UDP endpoint resolution so a retail PS2, PCSX2, or PS3 console can host peer-to-peer missions cleanly.
- **`DME` (`0x00453000..0x00468000`)**:
  - In-level packet routing, UDP relay fallback (`10.254.x.x` virtual IPv4 addresses), UPnP/PCP/NAT-PMP port mapping, and cross-play bridging between original PS2 consoles and native PC/console ports.

---

## What OpenMedius Currently Supports

### 1. *Syphon Filter: The Omega Strain* (Retail PS2, Emulators, PS3 & Native Ports)
- **All 3 Retail PS2 Disc Regions**:
  - **NTSC-U/C** (`SCUS-97264`, `ApplicationID = 10411`)
  - **PAL** (`SCES-52033`, `ApplicationID = 10414`)
  - **NTSC-J / Korea** (`SCKA-20032`, `ApplicationID = 10794`)
- **Cross-Platform Native Port Support**:
  - Connects both original SCE-RT PS2 clients (TCP `:10075` + UDP `:10077`) and native Port clients (TCP `:10080` + UDP Relay `:10076`) in the same lobbies, channels, Agency Cells, and co-op missions.
- **Automatic Hardware Detection (Real PS2 vs. PCSX2/PS5SX2 vs. PS3)**:
  - Uses `0x1d`/`0x1e` to probe R5900 D-Cache coherency (`0x01FF82E0` cached vs. `0x21FF82E0` uncached mirror) and the 14-byte Boot ROM `ROMVER` string (`0x1FC7FF52`) on login to automatically distinguish **Real PS2 Hardware**, **PCSX2 / PS5SX2 / XBSX2 / AetherSX2**, and **PS3 Backwards Compatibility** (`0210`).
- **Live In-Game & Loadout Scrolling Colored HUD Chat (`0x1e`)**:
  - Pokes a tiny 81-instruction MIPS overlay routine into unused top-of-RAM (`0x01FF8000`) and hooks `GuiCanvas::Render` so players on unmodified retail PS2 discs see a 4-line scrolling colored chat box (`Server : ` in red, `Admin : ` in red, `<Username> : ` in blue) on both the **Equipment Loadout screen** and **In-Game**.
- **Loadout Full vs. Match In-Progress Detection (`0x1d`)**:
  - Probes the host's mission admission flags (`D_005723F8..D_00572400`) when a 4/4 lobby reports `kWorldClosed`, accurately distinguishing a **Full lobby still in Loadout (`🟡 🚫 Full`)** from a **Launched mission (`🟡 🎮 In Progress`)**.

### 2. *Ratchet & Clank: Up Your Arsenal* (Retail NTSC-U/C & PAL via Shared Medius Gateway)
- **Both Retail PS2 Disc Regions on One Shared Public Listener**:
  - **NTSC-U/C** (`SCUS-97353`, `ApplicationID = 10684`)
  - **PAL** (`SCES-52456`, `ApplicationID = 10683`)
  - Shares TCP `:10075` with *Syphon Filter: The Omega Strain* by classifying the encrypted SCE-RT connect packet by `ApplicationID`, keeping Omega Strain on the native implementation while forwarding UYA sessions over an HMAC-authenticated loopback handoff to an isolated Horizon backend (`:10078` MLS + `:10073` DME).
- **Automatic PS2 vs. PCSX2 vs. PS3 Hardware Detection (`0x1d`/`0x1e`)**:
  - Reuses the 5-step R5900 D-Cache coherency (`0x01FF82E0` cached vs. `0x21FF82E0` uncached mirror) and Boot ROM `ROMVER` (`0x1FC7FF52`) probe on UYA MLS login to identify **PS2**, **PCSX2**, and **PS3** clients in the Admin Dashboard and on Discord Match Cards.
- **Retail UYA Bug Fixes & Decoded Match / City Telemetry**:
  - Eliminates retail UYA's `"A network error has occurred"` (`0x3C`) pop-ups after login, on the announcement screen, and on the 15-second lobby timer when a player is not in a clan (`MediusPlayerInfoRequest` with `AccountID = -1`).
  - Restores full **City Selection** (`40..44`: `Aquatos`, `Metropolis`, `Marcadia`, `Tyhrranosis`, `Veldin`) with `ChannelType.Lobby` and `MediusSetLobbyWorldFilter` matching.
  - Decodes UYA's 29-setting `GenericField3` / `PlayerSkillLevel` bitfields (`Bakisi Isles` through `Marcadia Palace`, `Siege` / `Capture the Flag` / `Deathmatch` / `Team Deathmatch`, enabled weapons, vehicles, friendly fire, nodes, base defenses, time/frag/cap limits, and custom lobby rooms) and tracks **Open to join (Staging)**, **Full (Staging)**, **In Progress (Active Match)**, and **Ended** match states.

### 3. Built-In Web Admin Dashboard & Multi-Webhook Discord Card Studio (`:10081`)

The Control Room starts with a card per game module (**Syphon Filter: The Omega Strain**, **Ratchet & Clank: Up Your Arsenal**, and additional native modules). Both **Omega Strain** and **Up Your Arsenal** provide full module workspaces: **Connected players** (with hardware probe platform badges, IP address, current city/lobby/match location, in-game messaging, kick, and stale-session reset), **Matches & rooms** (open matches and active city/custom lobby channels), **Configuration**, **Policies & announcements** (per-game EULA, privacy policy, and login announcements), and **Discord**. Each game module maintains its **own independent list of multiple Discord webhook URLs** and its **own Card Layout Studio configuration**—modules never share webhooks, and adding multiple webhooks broadcasts and live-updates every hosted match across multiple Discord servers simultaneously. The Users tab lists current native modules in the Game scope and Role dropdowns so single-game moderators can manage their assigned game without global staff access. Live broadcasts and shared-process shutdown and restart are under **Server operations**.
- Embedded loopback HTTP dashboard. For remote access, use an SSH tunnel or a restricted HTTPS reverse proxy:
  - **Per-Module Interactive Discord Live Match Card Studio (SFOS & UYA)**:
    - Add, test, and remove **multiple Discord webhook URLs per game module** to post live-updating match cards to multiple Discord servers at once.
    - Horizontal multi-column option panels and field checkboxes above a **full-width Live Discord Card Preview**.
    - Game-tailored options and fields: SFOS exposes its 26 mission/agent/rank/cell/stat fields and slot codenames (`Cobra`, `Python`, `Viper`, `Dragon`), while UYA exposes its 23 map/mode/city/weapon/vehicle/node/rule fields, `Inline Clan [Tag]`, and `PS2` / `PCSX2` / `PS3` platform icons without SFOS-only options.
    - Differentiates **Open to join** (in Loadout/Staging), **Full** (in Loadout/Staging before launch), **In Progress** (active mission/match), and **Ended**.
    - Drag and swap fields in a 3-column grid, or uncheck **Grid Lock** to free-place any element (`Title`, `Mission`/`Map`, `Fields`, `Logo`, `Cover Art`) anywhere on the card, plus drag-to-resize handles on Cover Art and Logo.
  - **Live Moderation & Operations**:
    - Kick, temporary/indefinite Ban, Password Reset, TOTP Authenticator App MFA, Live In-Game/Lobby Broadcasts, Per-Match HUD Chat, UYA player messaging/kicks/room closing, and DNAS service status/restart controls.

### 4. Built-In Web Player Portal (`:10082`)

The player hub separates native game portals from UYA. With the private Horizon account service enabled, register and sign into UYA on the web using the same account as either console region. UYA and native accounts remain in separate stores.
- Self-service player portal where agents can:
  - Register an account, manage Authenticator MFA, or reset their password.
  - View live active matches, online roster, global leaderboards, and recent mission results.
  - Send live messages directly into their current match's PS2 HUD chat from a phone or browser.

---

## Architecture

OpenMedius ships as one executable with separate listeners. You can put the public player site and the admin site on separate HTTPS hosts without running separate copies of the game backend.

![OpenMedius architecture: one host can serve all traffic, or separate hosts can serve the public and admin sites and forward API requests over private tunnels while game clients connect directly.](docs/architecture.svg)

| Component | What it does |
|---|---|
| **Game backend** | Accepts game client TCP connections, handles Medius sign-in, lobbies, and matches, and provides optional UDP NAT and relay services. This process owns live game state. Player data defaults to local files; [PostgreSQL](docs/POSTGRESQL.md) supports exclusive storage or shared persistent data for Omega Strain nodes. Policy stays local. |
| **Game modules** | The registry in [`src/games/`](src/games/) maps client Application IDs to game modules. A node can host multiple modules and take one offline for maintenance without stopping the others. Modules can gate player access by game, and each module maintains its own independent list of Discord webhook URLs and its own Discord Card Layout Studio configuration (supporting live match cards for both *Syphon Filter: The Omega Strain* and *Ratchet & Clank: Up Your Arsenal*). |
| **Player frontend** | The embedded portal and its API run on loopback HTTP port `10082` by default. The games hub links to game-specific views. The public HTTPS endpoint can live on the game host or on a separate frontend host. |
| **Admin dashboard** | The embedded dashboard and its API use a different loopback listener, port `10081` by default. Keep its remote HTTPS endpoint separate from the public site and restricted to operators. Actions and Discord settings apply to the backend instance the dashboard is connected to. |

---

## Project Vision & Roadmap (Multi-Game Medius Server)

While **OpenMedius** began with *Syphon Filter: The Omega Strain*, the underlying Sony Medius 1.x / 2.x / 3.x and SCE-RT protocol stack was shared across dozens of PlayStation 2 and PlayStation Portable titles. Our long-term goal is to expand **OpenMedius** into a universal, open-source multi-game Medius server supporting:

- *SOCOM: U.S. Navy SEALs* (`I`, `II`, `III`, *Combined Assault*)
- *Ratchet & Clank: Up Your Arsenal* & *Ratchet: Deadlocked*
- *Jak X: Combat Racing*
- *Killzone*
- *Hardware: Online Arena*
- *Twisted Metal: Black ONLINE* & *Twisted Metal: Head-On*
- *ATV Offroad Fury 2 / 3 / 4*
- *Formula One* / *WRC* / * Syphon Filter: Dark Mirror & Logan's Shadow*

*Up Your Arsenal* is registered as NTSC-U (`10684`) and PAL (`10683`). By default, the original-client listener refuses both IDs rather than running the Omega Strain protocol. Marking the module online does not enable retail support. An opt-in gateway sends both UYA IDs to an isolated Horizon backend while keeping Omega Strain on its native path. See the [UYA deployment guide](tools/deploy/uya/README.md) for staging configuration and retail verification before cutover.

For transport testing only, run `omega_server uya-transport-probe --bind TEST_IP --original-port 10075 --original-rt-key FILE`. Keep `TEST_IP` on a separate, access-restricted endpoint. The probe tries the legacy UYA transport bootstrap for those two IDs, logs only the class and ID of the first Medius request, and stops before sign-in. It does not open the normal game, admin, or player listeners, and it does not use player data. Optional DNS settings can serve test aliases through `--config FILE`; do not point production DNS at the probe.

Use the same arguments with `shared-transport-probe` to exercise both transport dialects on one test TCP socket. The probe stops before sign-in and is separate from the opt-in gateway.

### How to Add Support for Another Medius Title
1. **Register the Title's `ApplicationID`s**:
   - Add a module under [`src/games/`](src/games/) with the title's regional Application IDs, then add it to [`game_modules_registry.hpp`](src/games/game_modules_registry.hpp).
2. **Define the Game's `GameName` / `WorldReport` Metadata Decoder**:
   - Medius titles pack mission/map, mode, and filter indices into the `GameName` string or `GameStats` blob. Add a title profile decoder alongside `parse_game_name_fields()` in `online_protocol.cpp`.
3. **Define the Game's `AccountUpdateStats` / Ladder Schema**:
   - Each title defines its own byte layout inside the Medius `AccountUpdateStats` (`17`) and `GetAccountStatsResponse` (`50`) payload. Add a per-`ApplicationID` stats codec in `online_stats.cpp`.
4. **(Optional) Add `0x1d`/`0x1e` Memory Hooks**:
   - Because `RT_MSG_SERVER_CHEAT_QUERY` (`0x1d`) and `RT_MSG_SERVER_MEMORY_POKE` (`0x1e`) are built into Sony's `librt` client library across Medius titles, you can use the same hardware detection and in-game HUD overlay techniques in other PS2 Medius games.

---

## Building OpenMedius

**OpenMedius** uses standard C++20. The default build requires only system sockets and threads (`ws2_32`/`iphlpapi` on Windows, `-pthread` on Linux/macOS). The optional [PostgreSQL build](docs/POSTGRESQL.md) requires `libpq`.

### Linux / macOS / WSL
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

### Windows (Visual Studio / MSVC)
```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

This produces:
- `build/omega_server` (and `build/openmedius`) — the standalone server executable.
- `build/openmedius_tests` — the self-contained unit and integration test suite.

---

## Running & Configuring the Server

OpenMedius does not require Azure or any other cloud provider. Run it on a LAN machine, bare metal, a VM, or a container on a supported platform. You supply the addresses, firewall rules, DNS, and TLS certificates your deployment needs. The Azure scripts in `tools/deploy/azure/` are optional examples, not runtime dependencies.

### Quick Start (Local Development)
```bash
./build/omega_server --role all --web-admin --player-web
```

Open the player portal at `http://127.0.0.1:10082/` and the admin dashboard at `http://127.0.0.1:10081/`. Configure an admin account or a local `admin_token` before signing in. The defaults are for local use; use the production example below to add retail-client listeners and accept remote game connections.

### Deployment Layouts

| Layout | Where the services run |
|---|---|
| **One server** | One `omega_server` process (`server_role=all`, `player_web=1`, `web_admin=1`) runs the game backend and both web listeners. For remote access, terminate HTTPS with a reverse proxy on the same host, or use an SSH tunnel for the admin dashboard. |
| **Two servers: web and games** | Host both exported sites on one HTTPS web host. Each site forwards its `/api/` requests to its matching listener on the game backend. |
| **Separate public, admin, and game hosts** | Host the exported sites on separate HTTPS hosts, with the admin site restricted to operators. Only the game backend runs `omega_server`. Game clients connect directly to the game host, not through the web hosts. |
| **Multiple Omega Strain servers** | Run instances with separate data directories and endpoints. Give each backend its own player/admin URLs if needed. Optionally [share a PostgreSQL database](docs/POSTGRESQL.md#share-player-data-across-omega-strain-servers) for accounts, roles, stats, and social data. Live matches and settings remain local to each instance. |

### Set Up Separate Web Hosts

1. On the game host, use the configuration below. The game backend still owns login sessions, live matches, and admin actions. Each `*_api_only` setting disables the corresponding embedded page without disabling its API. Leave that setting at `0` (the default) for any site you want to keep embedded.

   ```ini
   server_role=all
   web_admin=1
   web_bind=127.0.0.1
   web_api_only=1
   player_web=1
   player_web_bind=127.0.0.1
   player_web_api_only=1
   ```

2. From the same OpenMedius release as the backend, export the sites you want to host separately. Run these commands from the build machine with new or empty output directories:

   ```bash
   ./build/omega_server export-web player build/web-release/player
   ./build/omega_server export-web admin build/web-release/admin
   ```

3. Copy each site's `index.html`, `site.css`, and `site.js` together into its own read-only web root. No game data, credentials, or OpenMedius process belongs on the web hosts. Use the [player](tools/deploy/nginx/openmedius-player.conf) and [admin](tools/deploy/nginx/openmedius-admin.conf) nginx templates (nginx 1.19.3 or later). Replace the example hostname everywhere in each template, set your TLS certificate and web root, and add your operator IP addresses or private VPN CIDRs to the admin allowlist. Check with `nginx -t` before reloading. The templates use IPv4 listeners because the backend validates forwarded IPv4 addresses.
4. Forward each API over a private encrypted connection. For example, on the player host run `ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:10082:127.0.0.1:10082 forward-user@game-host`; use `10081` on the admin host. Supervise these forwards in production and restrict each forwarding account to its assigned backend port. Do not expose the backend HTTP listeners to the internet.

Both sites use same-origin `/api/` URLs. The HTTPS proxies validate the browser-facing Host and Origin before rewriting them for the loopback listeners and retain the backend's CSRF and session checks. The regular proxy-only setup is also supported if you prefer the game backend to serve both pages; see the [admin](tools/deploy/azure/WEB_ADMIN_AZURE.md) and [player](tools/deploy/azure/install-web-players.sh) examples.

**Current limits:** Use `export-web`, not `--role web`, for standalone web hosts. `--role web` runs its own local backend without game listeners, and `--role game` disables the player listener. The module **Server Pool** setting records an endpoint for display; it does not route connections or balance traffic. Do not point multiple processes at the same writable data directory. Shared live state, a unified cross-node dashboard, and automatic pooling are not implemented.

### Production Configuration (`omega_server.cfg`)
Save the configuration as `omega_server.cfg` in the server's data directory and replace `YOUR_PUBLIC_IPV4`. See [`tools/deploy/omega_server.example.cfg`](tools/deploy/omega_server.example.cfg) for the full template. This example enables retail PS2 and native-port clients:
```ini
server_name=OpenMedius Server
server_role=all
public_ip=YOUR_PUBLIC_IPV4
bind=0.0.0.0
port=10080
relay_port=10076
original_port=10075
nat_port=10077
original_rt_key=omega_rt_key.txt
web_admin=1
web_bind=127.0.0.1
web_port=10081
player_web=1
player_web_bind=127.0.0.1
player_web_port=10082
```

In this example, allow TCP `10075` (retail) and `10080` (native port), and UDP `10077` (NAT) and `10076` (relay), only as needed. If the game host is behind a router, forward the applicable game ports and set `public_ip` to an address players can reach. DNS and DNAS, if used, have separate setup instructions in the [deployment guide](docs/ONLINE_DEPLOY.md).

Validate your configuration and data files before starting:
```bash
./build/omega_server check --data-dir /var/lib/omega_server --config omega_server.cfg
./build/omega_server --data-dir /var/lib/omega_server --config omega_server.cfg
```

### Docker & Cloud Deployment
- **Docker**: `docker build -f tools/deploy/Dockerfile -t openmedius .`
- **Systemd Service**: [`tools/deploy/omega_server.service`](tools/deploy/omega_server.service)
- **DNAS Emulation**: [`tools/deploy/dnas/`](tools/deploy/dnas/) and [`tools/deploy/dnas-go/`](tools/deploy/dnas-go/)
- **Full Deployment & Protocol Documentation**:
  - [`docs/ONLINE.md`](docs/ONLINE.md) — Complete Medius / SCE-RT protocol specification and packet layouts.
  - [`docs/ONLINE_DEPLOY.md`](docs/ONLINE_DEPLOY.md) — Production Linux, TLS reverse-proxy, DNAS, and systemd deployment guide.
  - [`docs/ORIGINAL_P2P_WIRE.md`](docs/ORIGINAL_P2P_WIRE.md) — In-level DME / P2P wire format specification.

---

## License

**OpenMedius** is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for full terms.
