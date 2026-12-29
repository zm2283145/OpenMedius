# OpenMedius

**OpenMedius** (`omega_server`) is an open-source C++20 online multiplayer server for PlayStation 2 and PlayStation Portable games. It serves unmodified retail discs and digital releases on original consoles, PS Vita, backwards-compatible PS3, PCSX2, and PPSSPP, alongside native PC and console ports.

---

## Supported Games

Every supported game has its own isolated player accounts, cells or clans, rankings, and moderation workspace. Registering a username in one game never claims or shares that name in another game.

| Game | Module ID | Platforms | Regions & App IDs | What Works |
|---|---|---|---|---|
| *Syphon Filter: The Omega Strain* | `sfos` | PS2, PCSX2, PS3, Native Port | NTSC-U/C (`10411`), PAL (`10414`), NTSC-J / Korea | Lobbies, co-op matchmaking, UDP P2P/relay, Agency Cells, contacts, rankings, leaderboards, in-game & loadout HUD chat |
| *Syphon Filter: Dark Mirror* | `sfdm` | PSP, PS Vita, PPSSPP | NTSC-U/C (`20214`, `UCUS-98641`) | Lobbies, DME TCP + Aux UDP match relay, Agency Cells, buddy/ignore lists, career ladder stats, cloud saves, SVML Community & Leaderboards |
| *Syphon Filter: Logan's Shadow* | `sfls` | PSP, PS Vita, PPSSPP | NTSC-U/C (`21514`, `UCUS-98606`) | Lobbies, DME TCP + Aux UDP match relay, official maps, Agency Cells, buddy/ignore lists, SVML Community & post-match leaderboards |
| *Syphon Filter: Combat Ops* | `sfco` | PSP, PS Vita, PPSSPP | US (`21064`, `NPUG-80114`) & EU (`21074`, `NPEG-00004`) | Cross-region US/EU lobbies & DME match relay, custom mission sharing/voting & moderation, Agency Cells, buddy/ignore lists, SVML Community & Leaderboards |
| *Ratchet & Clank: Up Your Arsenal* | `rcuya` | PS2, PCSX2, PS3 | NTSC-U/C (`10684`) & PAL (`10683`) | All 5 cities, custom & clan rooms, native DME TCP + Aux UDP match relay across all modes and maps, clans, buddy/ignore lists, leaderboards |
| *Resident Evil Outbreak* & *Outbreak File #2* | `reobf1`, `reobf2` | PS2, PCSX2, PS3 | NTSC-U/C, PAL, NTSC-J *(with `UmbrellaNet`)* | SNAP & HTTP authentication, regional lobbies, scenario rooms, player rankings |

---

## Key Capabilities

### Process-Isolated Game Modules (`worker_isolation=1`)
When `worker_isolation=1` (or `--supervisor`) is enabled, one front-door supervisor process holds the shared public ports and routes each incoming connection to a dedicated OS worker process per game while preserving the player's real IPv4 address:

- **Zero-disruption maintenance**: Start, restart, stop, or switch a single game module into maintenance mode from the Web Admin dashboard or CLI (`omega_server admin "gamemodule restart sfdm"`) without dropping active matches in any other game.
- **Single-game binary hot-swaps**: Place an updated executable at `<bin_dir>/modules/<game_id>/omega_server` and restart only that module. All other running game workers keep their existing binary and open connections.
- **Add modules live**: Register and launch new Medius game modules at runtime with `gamemodule add <id> <app_ids> <title>`.

### Player Web Portal (`:10082`)
- **Game hub & live status**: Check online player counts, active rooms, and match rules per game.
- **Per-game accounts & leaderboards**: Create an account for a specific game, manage your profile, and browse per-game player and cell/clan rankings (`/api/leaderboard?game=sfos|rcuya|sfco|sfls|sfdm`).

### Admin Control Room (`:10081`)
- **Live moderation**: View connected players, detected hardware (`PS2`, `PCSX2`, `PS3`, `PSP`, `PS Vita`, `PPSSPP`, or native port), IP addresses, and active rooms. Send in-game notices, kick or ban players, drain or close rooms, and edit EULAs and login announcements live.
- **Module worker controls**: Monitor each module's OS process state, PID, restarts, and binary path, with one-click **Start**, **Restart**, **Shutdown**, **Maintenance**, **Online**, and **Drain rooms** controls.
- **Scoped moderators**: Grant moderators access to one game module without giving them global server privileges.
- **Discord Match Card Studio**: Configure independent Discord webhook lists per game and customize match cards visually in the browser (live preview, selectable fields, drag-and-drop ordering, artwork sizing, and platform icons).

### Flexible Storage & Runtime Keys
- **Atomic files or PostgreSQL**: Run out of the box with atomic text stores, or build with `-DOPENMEDIUS_POSTGRES=ON` (`postgres_shared=1`) to store accounts, stats, and social data in [PostgreSQL](docs/POSTGRESQL.md).
- **Operator-supplied runtime keys**: Console RSA keys and SSL 3.0 certificates are loaded at runtime from local files outside the repository (`original_rt_key`, `sfco_rt_key` / `sfco_rt_elf`, `sfls_rt_key` / `sfls_rt_elf`, `sfdm_rt_key`). No proprietary keys, certificates, or game assets are stored in source control.

---

## Architecture & Default Ports

![OpenMedius architecture: one host can serve all traffic, or separate hosts can serve the public and admin sites and forward API requests over private tunnels while game clients connect directly.](docs/architecture.svg)

| Port | Protocol | Service |
|---|---|---|
| `10075` | TCP | Shared SCE-RT authentication (MAS) & PS2 lobby (MLS) |
| `10075` | UDP | SCE-RT NAT address resolution service (`nat_port=0` shares `original_port`) |
| `10071` | TCP | PSP Medius lobby (MLS) for *Dark Mirror*, *Logan's Shadow*, and *Combat Ops* |
| `10070` / `10072` | TCP | PSP SVO HTTP (`10070`) & SSL 3.0 HTTPS (`10072`) community, stats, and mission portals |
| `10073` / `50000+` | TCP / UDP | *Ratchet & Clank: Up Your Arsenal* DME TCP (`10073`) & Aux UDP (`50000+`) |
| `10074` / `50100+` | TCP / UDP | PSP DME TCP (`10074`) & per-module Aux UDP slices (`50100–50299`) |
| `10076` / `40000+` | UDP | *The Omega Strain* port relay (`10076`) & retail P2P UDP relay (`40000+`) |
| `10080` | TCP | Native port framing & local `omega_server admin` CLI |
| `10081` / `10082` | TCP | Loopback Admin Control Room (`10081`) & Player Web Portal (`10082`) |

---

## Building OpenMedius

OpenMedius uses standard C++20 and requires only system sockets and threads (`ws2_32` / `iphlpapi` on Windows, `-pthread` on Linux and macOS). PostgreSQL support (`-DOPENMEDIUS_POSTGRES=ON`) requires `libpq`. If a sibling `../UmbrellaNet` checkout is present at configure time, CMake automatically links *Resident Evil Outbreak* (`OPENMEDIUS_UMBRELLANET=1`) support.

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

Build outputs:
- `omega_server` (and `openmedius`) — server, admin CLI, configuration checker, and static web exporter.
- `openmedius_tests` — self-contained unit and integration test suite.

---

## Quick Start & Configuration

OpenMedius runs on a LAN machine, bare metal, a VM, or a container. You supply the network addresses, firewall rules, DNS records, and TLS certificates your setup needs.

### Local Development
```bash
./build/omega_server --role all --web-admin --player-web
```
Open the Player Portal at `http://127.0.0.1:10082/` and the Admin Control Room at `http://127.0.0.1:10081/`. Set an admin account or `admin_token` before signing in.

### Production Configuration (`omega_server.cfg`)
Save `omega_server.cfg` in your server data directory and replace `YOUR_PUBLIC_IPV4`. See [`tools/deploy/omega_server.example.cfg`](tools/deploy/omega_server.example.cfg) for all options:

```ini
server_name=OpenMedius Server
server_role=all
worker_isolation=1
public_ip=YOUR_PUBLIC_IPV4
bind=0.0.0.0

# Core PS2 & Native Port listeners
port=10080
original_port=10075
nat_port=0
relay_port=10076
uya_dme_port=10073
uya_dme_udp_base=50000

# PSP Syphon Filter listeners (Dark Mirror, Logan's Shadow, Combat Ops)
sfco_port=10071
sfco_http_port=10070
sfdm_http_port=10070
sfco_https_port=10072
sfco_dme_port=10074
sfco_dme_udp_base=50100

# Operator-supplied runtime keys (never committed to git)
original_rt_key=omega_rt_key.txt
sfco_rt_key=omega_sfco_us_key.txt
sfco_rt_key=omega_sfco_eu_key.txt
sfls_rt_key=omega_sfls_us_key.txt
sfdm_rt_key=omega_sfdm_key.txt

# Loopback Web Admin & Player Portal (expose publicly through an HTTPS reverse proxy)
web_admin=1
web_bind=127.0.0.1
web_port=10081
player_web=1
player_web_bind=127.0.0.1
player_web_port=10082
```

Validate your configuration before starting:
```bash
./build/omega_server check --data-dir /var/lib/omega_server --config omega_server.cfg
./build/omega_server --data-dir /var/lib/omega_server --config omega_server.cfg
```

### Managing Game Module Workers
From the server host, manage individual game workers without interrupting other games:
```bash
./build/omega_server admin --data-dir /var/lib/omega_server "gamemodule list"
./build/omega_server admin --data-dir /var/lib/omega_server "gamemodule restart sfdm"
./build/omega_server admin --data-dir /var/lib/omega_server "gamemodule status sfls maintenance"
./build/omega_server admin --data-dir /var/lib/omega_server "gamemodule stop rcuya"
./build/omega_server admin --data-dir /var/lib/omega_server "gamemodule start rcuya"
```

---

## PSP *Syphon Filter* Setup Notes

### *Syphon Filter: Dark Mirror* (`sfdm`)
- **DNS hostnames**: Point `syphonfilterdm-prod.pdonline.scea.com`, `syphonfilterdm-prod.svo.pdonline.scea.com`, and `blob114.scea.com` to your server's public IPv4 address.
- **Runtime RSA key (`sfdm_rt_key`)**: Dark Mirror's initial authentication connection runs unencrypted and receives the server's 64-byte RSA public modulus on login, so no disc-extracted key is needed. Generate a fresh 512-bit RSA key pair (`e = 17`) on the server:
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

### *Syphon Filter: Logan's Shadow* (`sfls`) & *Combat Ops* (`sfco`)
- **Runtime keys & certificates**: Supply local runtime key files (`sfco_rt_key`, `sfls_rt_key`) or local decrypted binaries (`sfco_rt_elf`, `sfls_rt_elf`) on the server host so `omega_server` can load the required regional transport keys and certificates at startup.
- **Missions & moderation**: *Logan's Shadow* serves official multiplayer map packages through `sfls_missions_file`, while *Combat Ops* stores player-created missions in `sfco_missions_file` with live moderation (`list`, `hide`/`unhide`, `feature`, `delete`, `export`, `import`) in Web Admin and via `omega_server admin "sfco_missions ..."`.
- **Isolated LAN pre-login check (*Combat Ops*)**: To verify local DNS and HTTP SVML connectivity from Windows before full deployment, run:
  ```powershell
  .\omega_server.exe sfco-prelogin --bind 192.168.1.23 --run-seconds 600
  curl.exe --noproxy "*" -i "http://192.168.1.23:10070/SPYWARSGPS_SVML/?"
  ```
  Expect `text/svml` and `BROWSER_INIT`. This diagnostic mode checks only pre-login connectivity and opens no database or admin listeners.

---

## Separate Web Host Deployment

You can host the Player Portal and Admin Control Room on separate HTTPS web servers while keeping `omega_server` and all player data on the game host:

1. Keep the backend HTTP listeners on loopback in `omega_server.cfg`:
   ```ini
   web_admin=1
   web_bind=127.0.0.1
   web_api_only=1
   player_web=1
   player_web_bind=127.0.0.1
   player_web_api_only=1
   ```
2. Export the static web bundles from the matching `omega_server` build:
   ```bash
   ./build/omega_server export-web player build/web-release/player
   ./build/omega_server export-web admin build/web-release/admin
   ```
3. Serve each bundle (`index.html`, `site.css`, `site.js`) with the nginx templates in [`tools/deploy/nginx/openmedius-player.conf`](tools/deploy/nginx/openmedius-player.conf) and [`tools/deploy/nginx/openmedius-admin.conf`](tools/deploy/nginx/openmedius-admin.conf), and forward `/api/` over an encrypted tunnel (`ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:10082:127.0.0.1:10082 forward-user@game-host`, and `10081` for admin). Do not expose the backend loopback HTTP ports directly to the internet.

---

## Documentation & Deployment Tools

- [`docs/ONLINE.md`](docs/ONLINE.md) — Medius and SCE-RT protocol reference.
- [`docs/ONLINE_DEPLOY.md`](docs/ONLINE_DEPLOY.md) — Linux production setup, TLS reverse-proxy configuration, DNAS setup, and systemd guide.
- [`docs/POSTGRESQL.md`](docs/POSTGRESQL.md) — Shared PostgreSQL schema, configuration, and migration guide.
- [`docs/ORIGINAL_P2P_WIRE.md`](docs/ORIGINAL_P2P_WIRE.md) — In-level DME and P2P wire format reference.
- [`tools/deploy/Dockerfile`](tools/deploy/Dockerfile) & [`tools/deploy/omega_server.service`](tools/deploy/omega_server.service) — Container and systemd service definitions.
- [`tools/deploy/dnas/`](tools/deploy/dnas/) & [`tools/deploy/dnas-go/`](tools/deploy/dnas-go/) — Optional PS2 DNAS helpers.

---

## Planned Titles

Additional PlayStation 2 and PSP Medius titles planned for native `omega_server` modules:
- *SOCOM: U.S. Navy SEALs* (`I`, `II`, `III`, *Combined Assault*)
- *Ratchet: Deadlocked*
- *Jak X: Combat Racing*
- *Killzone*
- *Hardware: Online Arena*
- *Twisted Metal: Black ONLINE* & *Twisted Metal: Head-On*
- *ATV Offroad Fury 2 / 3 / 4*

---

## License

**OpenMedius** is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for full terms.
