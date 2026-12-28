# OpenMedius

**OpenMedius** is a free, open-source C++20 online multiplayer server suite for PlayStation 2 Medius games and cross-platform native ports.

It is built as a fast, self-hostable, fully open-source alternative to closed-source revival servers.

---

## Supported Games & Features

### 1. *Syphon Filter: The Omega Strain*
- **All Retail Regions Supported**: Works with unmodified **NTSC-U/C**, **PAL**, and **NTSC-J / Korea** PlayStation 2 discs.
- **Cross-Play Ready**: Connects original PS2 consoles, emulators, backwards-compatible PS3s, and native PC/console ports in the same lobbies, Agency Cells, and co-op missions.
- **Automatic Platform Detection**: Automatically identifies whether a player is connecting from real **PS2 hardware**, **PCSX2**, **PS3**, or a **native port**.
- **In-Game & Loadout HUD Chat**: Sends live server notices, admin broadcasts, and player chat messages directly onto the PS2 screen during both equipment loadout and active missions.
- **Full Social & Stats Support**: Complete support for accounts, rankings, mission statistics, leaderboards, friend/contact lists, and Agency Cells.

### 2. *Ratchet & Clank: Up Your Arsenal*
- **100% Native C++ Implementation (No External Horizon Server Required)**: Runs completely inside `omega_server` (native Medius authentication, lobby, clans, leaderboards, and native DME TCP + Aux UDP match relay), making it ready for both original PS2 consoles and future native PC/console ports.
- **NTSC-U/C & PAL Support**: Hosts both North American (`10684`) and European (`10683`) releases on the same public server address alongside *The Omega Strain*.
- **Full Lobby, City & Match Support**: Supports city selection (**Aquatos**, **Metropolis**, **Marcadia**, **Tyhrranosis**, **Veldin**), custom and clan rooms, buddy/ignore lists, clans, leaderboards, and all multiplayer modes (**Siege**, **Capture the Flag**, **Deathmatch**, **Team Deathmatch**) across all 10 maps.
- **Automatic Platform Detection**: Uses the same hardware detection as *The Omega Strain* to show whether players are on **PS2**, **PCSX2**, **PS3**, or a **native port**.
- **Accurate Match Status**: Tracks lobbies from **Open to join (Staging)** to **Full (Staging)**, **In Progress**, and **Ended**.

---

## Web Portals & Discord Integration

### Player Portal (`:10082`)
- **Game Selection Hub**: Browse supported games, check live player and room counts, and open each game's dedicated portal.
- **Separate Accounts Per Game**: Each game maintains its own independent account and profile. Sign in or create an account using a single clean tabbed interface.
- **Live Game Dashboard**: Once signed in, view your account status, active matches and rules, lobby rooms/cities, online players, and game announcements.

### Admin Control Room (`:10081`)
- **Per-Game Workspaces**: Manage each game independently with tabs for **Connected players**, **Matches & rooms**, **Configuration**, **Policies & announcements**, and **Discord**.
- **Live Moderation**: View each player's platform (`PS2`, `PCSX2`, `PS3`, or native port), IP address, and current lobby or match; send in-game messages, kick or ban players, close rooms, and edit game EULAs and login announcements without restarting the server.
- **Scoped Moderators**: Assign moderators to a single game so they can manage that game's players and rooms without global server access.
- **Multi-Webhook Discord Match Cards & Layout Studio**:
  - **Independent Per-Game Webhooks**: Each game module has its own separate Discord configuration and never shares webhooks with other games.
  - **Multiple Discord Servers**: Add as many Discord webhook URLs as you want per game—every hosted match automatically posts and live-updates across all configured Discord servers simultaneously.
  - **Visual Card Layout Studio**: Customize your Discord match cards in the browser with a full-width live preview, checkboxes for every supported game field, drag-and-drop field ordering, resizable cover art and logos, and custom platform icons—no server rebuild required.

---

## Architecture Overview

OpenMedius runs as a single lightweight server binary (`omega_server`) with separate listeners for game traffic, the public player portal, and the operator admin dashboard.

![OpenMedius architecture: one host can serve all traffic, or separate hosts can serve the public and admin sites and forward API requests over private tunnels while game clients connect directly.](docs/architecture.svg)

| Component | Purpose |
|---|---|
| **Game Server** | Handles player sign-in, lobbies, cities/channels, match hosting, stats, and optional UDP NAT/relay services. Player data can be stored in local files or [PostgreSQL](docs/POSTGRESQL.md). |
| **Game Modules** | Each game module (`sfos`, `rcuya`, etc.) has its own status (`Online`, `Maintenance`, `Disabled`), separate player accounts, policies/announcements, and its own multi-webhook Discord Card Studio. |
| **Player Portal (`:10082`)** | Self-service web portal for creating per-game accounts, viewing active matches and lobbies, and checking online players. |
| **Admin Dashboard (`:10081`)** | Operator control room for live player moderation, room management, policy editing, and the Discord Card Layout Studio. |

---

## Future Roadmap

Our goal is to support every PlayStation 2 and PSP Medius title natively inside `omega_server` (so each game can also support native PC/console ports and cross-play), including:

- *SOCOM: U.S. Navy SEALs* (`I`, `II`, `III`, *Combined Assault*)
- *Ratchet: Deadlocked*
- *Jak X: Combat Racing*
- *Killzone*
- *Hardware: Online Arena*
- *Twisted Metal: Black ONLINE* & *Twisted Metal: Head-On*
- *ATV Offroad Fury 2 / 3 / 4*
- *Syphon Filter: Dark Mirror* & *Logan's Shadow*

**Dark Mirror (PSP / PS Vita / PPSSPP).** The `sfdm` module serves retail *Syphon Filter: Dark Mirror* (`20214`, `UCUS-98641`) with strict per-game account isolation (`separate_users=true`), SCE-RT 2.11 / Medius 2.11 lobby + DME 2.11.70 TCP (`0x15`) + Aux UDP (`0x16`/`0x19`) match relay, Agency Cells, Buddy/Ignore lists, Career Ladder stats, Cloud Saves, and its own SVML Community & Leaderboard portal (`/SFO2PSP_SVML/` on TCP `10070`):
- **DNS hostnames:** `syphonfilterdm-prod.pdonline.scea.com` (`10075` MAS -> `10071` MLS), `syphonfilterdm-prod.svo.pdonline.scea.com` (`10070` SVO HTTP), and `blob114.scea.com`.
- **Operator-generated 512-bit RSA key (`--sfdm-rt-key` / `sfdm_rt_key=`):** Because Dark Mirror's MAS runs unencrypted (`HasServerKey == 0`) and dynamically hands out the server's 64-byte RSA modulus in `ConnectInfo`, no proprietary disc key is required. Generate `/var/lib/omega_server/omega_sfdm_key.txt` on the server with any 512-bit RSA key pair (`e = 17`):
  ```bash
  python3 -c 'import secrets,math; e=17
  def pr(b):
   while True:
    p=secrets.randbits(b)|(1<<(b-1))|1
    if math.gcd(p-1,e)==1 and all(pow(a,p-1,p)==1 for a in (2,3,5,7,11,13,17,19,23)): return p
  p,q=pr(256),pr(256); n=p*q; d=pow(e,-1,(p-1)*(q-1))
  print(f"app_id=20214\nn=0x{n:0128x}\nd=0x{d:0128x}")' > /var/lib/omega_server/omega_sfdm_key.txt
  chmod 600 /var/lib/omega_server/omega_sfdm_key.txt
  ```

**Logan's Shadow (PSP / PS Vita / PPSSPP).** The `sfls` module serves US (`21514`, `UCUS-98606`) and QA (`21513`) with isolated per-game accounts, Medius 3.02 / SCE-RT 3.02 (`--sfls-rt-key` / `--sfls-rt-elf`), DME TCP + Aux UDP match relay, SVO Community & Official Maps (`/SPYWARSGPS_SVML/`), and post-match ScorePost leaderboards.

**Combat Ops (PSP / PS Vita).** The `sfco` module serves US (`21064`, `NPUG-80114`) and EU (`21074`, `NPEG-00004`) on a shared Medius channel, roster, chat, and match list (coexisting alongside PS2 *Omega Strain* on `original_port=10075` via `--sfco-port 10071` / `sfco_port=10071`):
- **Runtime SCE-RT & SSL 3.0 keys (`--sfco-rt-elf` / `--sfco-rt-key`):** Extracts the 512-bit RSA `(n, d)` key pairs and X.509 DER certificates at runtime from local decrypted `EBOOT.elf` binaries or compact operator key files (`n=0x...`, `d=0x...`, optional `cert=0x...`, `app_id=...`) without storing game keys in the repository, selecting the matching region key from `ClientHello` (`0x24`).
- **NP Ticket v2.1 `TicketLogin` (`0x58`) & `OpenPSID` (`0x0A`):** Auto-provisions OpenMedius accounts (reserving IDs `10`–`12`) for both PSN and PPSSPP v2.1 tickets and binds each account to its console `OpenPSID` digest.
- **SVO & Custom Missions (`--sfco-http-port 10070`, `--sfco-https-port 10072`):** Serves the SVML start page (with non-fatal `SVO_STATE` fallback), RFC 6101 SSL 3.0 (`RC4-MD5`) `TicketLoginURI`, and `Mission*URI` custom mission upload, download, browse, vote, and report endpoints backed by `SfcoMissionStore`.
- **DME Match Relay (`--sfco-dme-port 10073`):** Relays RT 3.02 TCP (`0x15`) + Aux UDP (`0x16`/`0x19`) match traffic across US and EU clients.
- **Mission Moderation:** Operators can `list`, `hide`/`unhide`, `feature`, `delete`, `export`, and `import` Combat Ops missions via the Web Admin portal (`/api/sfco/missions`) and `omega_server admin "sfco_missions ..."`.

### Combat Ops: isolated Windows pre-login test

In PowerShell, from the directory containing `omega_server.exe`, replace the example
address with the PC's private LAN IPv4 address from `ipconfig`:

```powershell
.\omega_server.exe sfco-prelogin --bind 192.168.1.23 --run-seconds 600
```

This mode uses only TCP 10071 (Medius) and 10070 (HTTP) on that address. It ignores
deployment files, opens no DNS or admin service, and prints stages without packet contents
or identifiers. Ctrl+C stops it early. To check HTTP independently, use a second window:

```powershell
curl.exe --noproxy "*" -i "http://192.168.1.23:10070/SPYWARSGPS_SVML/?"
```

Expect `text/svml`, `BROWSER_INIT` and `SVML sent`. The advertised `homeURI` returns
an empty SVML document without restarting the browser. This checks the page, not the Vita.
Stock **Infrastructure** play may require platform sign-in and a ticket before any TCP
connection. The game's regional lobby hostname must already resolve to the PC and both
ports must be reachable. Sharing Wi-Fi alone is not enough. No client settings are changed.

Without a matching trusted RT key, expect at most `TCP connected`, `hello started` and
`stopped: transport key not configured`. The game gets its page URL only after secure
transport and universe discovery. Stop at policy; this mode cannot authenticate accounts
or serve HTTPS login. To test the later stages with synthetic fixtures only, stop the
listener and run `python tests\sfco_prelogin_test.py <path-to-omega_server.exe>` from
the repository root with both loopback ports free.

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
uya_dme_port=10073
uya_dme_udp_base=50000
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
