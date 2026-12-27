# Online play: the original client stack, the protocol and omega_server

Checkpoint 132on1 (Copilot, 2026-10-20). The user asked for online play with a server side. The front end keeps three modes: **Offline**, **Online** and **LAN** ([LAN_PLAY.md](LAN_PLAY.md) Decision).
- **Online** keeps its original label and flow and talks to a server: `omega_server`, a port-only program in this repo.
- **LAN** stays peer to peer with no server.
- Both share the in-level net core ([NET_INLEVEL.md](NET_INLEVEL.md)). Online replaces only the session and the discovery: Medius on omega_server instead of the LAN broadcast lobby.

Legend:
- **[D]**: decoded statically from the disassembly (local\on1\ holds the scans: `mcl_table.txt`, `mcl_sizes.txt`, `acct.txt`, `pol_fns.txt`, `oc_show.txt`, `sfolobby_survey.txt`; they are not in the repo).
- **[G]**: covered by EE goldens.
- **[P]**: PORT-ONLY.
- **[U]**: unverified (from general knowledge of the SCE-RT / Medius SDK, not from this executable).

## 1. Summary

- **Medius lobby library (MCL).** The game links Sony's Medius Client Library, with the API functions at `0x00466a28..0x0046e0f0`. On top of it sits 989's SFOLobby layer: `SFOLobby_Account.cc`, `_Servers.cc`, `_Support.cc`, `_Mission.cc`, ... at `0x00442510..0x00453xxx`. The GUI screens call SFOLobby.
- **Message mechanics.** Every MCL request is a fixed C struct. It starts with MessageID[21] and SessionKey[17] and is sent through the SCE-RT socket layer (`Net_SendLocked 0x002ea0a0`). Every response comes back to a callback slot as a fixed C struct.
- **Wire layout.** §3 lists the messages the client really uses: their ids, sizes, field offsets and status codes.
- **omega_server [P].** It speaks those same struct bodies over a port-only TCP framing (§5). It adds port-only extensions that only a port client that asked for them receives (§5.3, §8):
  - platform badges;
  - notices;
  - the cheat policy;
  - admin commands;
  - the host endpoint.
- **Policy and announcements.** The client shows the usage policy, then the privacy policy, then the announcements before account login, all through the original ONLINECN widgets (§4). omega_server serves editable placeholder texts and records which policy version each account accepted (§6.3).
- **Game sessions.** A game's in-level traffic is peer to peer between the host and the joiners. The original's JoinGame response hands the joiner the host's address (ConnectInfo, §3.8), and the game's net connect `0x0042a960` then takes over. omega_server hands over the host address the same way. (132on2e) For port clients only, it can also relay the in-level datagrams when the direct path fails (§6.11), and the port's host maps its game port on the home router with UPnP (§6.12).

## 2. The client side by address [D]

### 2.1 From ONOFFSEL to ACNTLOGN

| Step | Address | What it does |
|---|---|---|
| Online button | `002a01c0` (ONOFFSEL event) | goes to ONLINECN (GuiOnlineConnect, `0x0029f2a0`) in online mode |
| ONLINECN first update | `0029d390` | the wait popup; calls the online start |
| Online start | `002ca710` | network start: IOP modules, `sceLibnetInitialize`, the eznet config (`00442c20`), then the next step `00453c70`. Native port: **throws at `00453c70`** (unhosted). |
| Universe / server config | `00443260` | parses the server settings: `MAS_IP`, `MAS_PORT`, `MAS_DNS`, `MUIS_IP`, `MUIS_PORT`, `MUIS_DNS`, `MUIS_SKIP`, `MAX_CHAT`, `DEFAULT_LOBBY_NAME`, `DISABLE_SECURITY`, `DISABLE_PAGED_GAMELISTS`, ... |
| Tuning | `004434a0` | `SFOLOBBY_*` intervals and limits (list refresh, page size, timeouts) |
| Connect | `00442970` / `00442b50` | MUIS / MAS connect (`00442d80` → `0046b1e0`, the universe request) |
| DNAS | (ONLINECN `dnas_logo`) | error `ERROR_DNAS_FAILED` (6). Not decoded further; omega_server has no DNAS (§6.6). |
| Session begin | `0044c620` → `0046af60` | SessionBegin (27 → 28, callback `00446d00`) |
| Policy lists | `002ca350` | allocates the announcement and policy lists, then requests them in this order: announcements `00445570`, usage policy `004456d0`, privacy policy `004456c0` |
| Policy pages | `0029d020` / `0029e3cc` | the pages (§4) |
| Next | `0029dfc0` | `oc_next`: to ACNTLOGN (GuiAccountLogin) |

### 2.2 ACNTLOGN and the login flow

| Function | Address | Request |
|---|---|---|
| Login flow | `00445a40` | calls the login. On `-997` (already logged in) it logs out and logs in again. On `-991` it fails with error 1. |
| Login | `00445420` → `00469260` | AccountLogin 7 → 8, callback `004475e0` |
| Registration | `00445b90` → `00469458` | AccountRegistration 9 → 10, callback `00447270` |
| Logout | `004452f0` → `00469318` | AccountLogout 21 → 22, callback `004474c0` |

The callbacks map status codes to SFOLobby errors. The names below are from the error table at `errnames` (64 entries):

| Status | Meaning | Error |
|---|---|---|
| `-999` | account exists | `0x3d ACCOUNT_ALREADY_EXISTS` |
| `-998` | account not found | `0x3b ACCOUNT_NOT_FOUND` |
| `-997` | already logged in | `0x3c ACCOUNT_LOGGEDIN`, after the relog |
| `-978` | bad password | `0x3a INCORRECTPASSWORD` |
| `-989` | player not privileged | `1 GENERAL` |

### 2.3 CMDCENTR, MSNSETUP and JOINMIS

- After login, the navigator `0033c320` takes op 1 to CMDCENTR. JOINMIS is op 2 ([LAN_PLAY.md](LAN_PLAY.md) §3.3 – 3.5).
- **Statistics.** AccountUpdateStats `004505e0` → `004695c8` (17 → 18). 132on1 read 17 as a channel join; 132on2d corrected it (§3.6).
- **Game list.** `00450510` / `00450bec` → `00469dc8` (41 → 42, callbacks `0044fa70` / `00447790`).
- **Create game (MSNSETUP).** `004524c0` → `00469b58` (registered as 253, answered by 34, callback `00446f80`).
- **Game info.** `0044e0b4` / `0044ed6c` → `0046a0e8` (51 → 52).
- **Join (JOINMIS).** `0044e430` → `00469c10` (35 → 36, callback `0044e280`). The ConnectInfo from the response goes to `0042a960`, the game's net connect (the DME side, ln5's).
- **Chat.** `00451050` → `0046a378` (59, no callback). The incoming chat is ChatFwd 60.

The other MCL calls are listed in local\on1\mcl_table.txt but not served yet:
- buddy / clan: `0046b000`, `0046b0a0`, `0046bc30` – `0046bf50`, `0046c170` – `0046c7a0`;
- the other stats calls `0046a228` – `0046a5f0` (ladders and rankings): nothing in the game calls them (§3.6);
- the universe: `0046b1e0`, `0046b280`.

AGENTCEL (`00296204`) uses them and is now hosted. ONLIPREF (`002962a0`) and NETMESS (`0041f960`) are ported since 132on2c (§9.7, §9.8), CONTACTS (`00296278`) since 132on2h (§9.14); NETMESS's message list (session `+1c`) holds cell/contact invitations and private ChatFwd messages from outside the room.

## 3. The protocol as the client sees it [D]

### 3.1 Common rules

- Little endian.
- **Request:** MessageID[21] at `+0x00`, SessionKey[17] at `+0x15`.
- **Response:** MessageID[21] at `+0x00` (echoed), StatusCode at `+0x18`.
- **Wire type:** the message type is the registration index in `0x0046e790` (`NetMsg_RegisterTypeCore 0x00305998`, 270 registrations). It is not the "Medius id" of other titles: CreateGame registers as 253 but is answered by 34.
- **Callbacks:** each API stores its caller's callback in a slot (`0x00497cf4..0x00497e1c`). The handler calls it with the response struct.

### 3.2 Messages used by the online path

| Message | Request id / size | Response id / size | Fields (offset: meaning) |
|---|---|---|---|
| SessionBegin (the port's; 134on4: registration 27 / 28 is **GetMyIP**, the original's SessionBegin is 3 / 4, §8.5) | 27 / `0x26` | 28 / `0x30` | resp `+0x15` SessionKey (the original: its IP text), `+0x2c` status |
| AccountLogin | 7 / `0x66` | 8 / `0xc4` | req `+0x26` name[32], `+0x46` password[32]; resp `+0x18` status, `+0x1c` account id, `+0x28` ConnectInfo |
| AccountRegistration | 9 / `0x6c` | 10 / `0x20` | req `+0x2c` name[32], `+0x4c` password[32]; resp `+0x18` status, `+0x1c` account id |
| AccountLogout | 21 / `0x26` | 22 / `0x1c` | resp `+0x18` status |
| AccountGetID (132on2h) | 23 / `0x46` | 24 / `0x20` | API `0046b140`, caller `00451370` (CONTACTS' invite by name); req `+0x26` AccountName[32]; resp `+0x18` AccountID, `+0x1c` status (callback `00446e00` copies the `0x20` bytes to the lobby's `+a68`); omega_server: `-998` AccountNotFound for an unknown name, `-991` WMError before the login |
| AccountUpdateStats (132on2d) | 17 / `0x126` | 18 / `0x1c` | req MessageID `"1"`, `+0x26` Stats[256] (the record, §3.6); resp `+0x18` status |
| GetAccountStats (132on2d) | 49 / `0x2c` | 50 / `0x148` | req `+0x28` account id; resp `+0x18` status, `+0x1c` name[32], `+0x48` Stats[256] |
| PlayerReport (132on2d) | 1 / `0x118` | none | SessionKey `+0x00`, WorldID `+0x14`, Stats[256] `+0x18` (no MessageID) |
| WorldReport (132on2d) | 0 / `0x180` | none | SessionKey `+0x00`, WorldID `+0x14`, PlayerCount `+0x18`, GameName[64] `+0x1c`, GameStats `+0x5c`, Min / MaxPlayers `+0x15c` / `+0x160`, GameLevel, SkillLevel, RulesSet, GenericField1–3 `+0x170`, WorldStatus `+0x17c` |
| CreateGame | 253 / `0x94` | 34 / `0x20` | req `+0x30` GameName[64] (§3.4), `+0x70..0x94` the rule words; resp `+0x18` status, `+0x1c` world id |
| GameList | 41 / `0x30` | 42 / `0x70` per row | resp `+0x18` status (`10` NoResult skips the row), `+0x1c` world id, GameName text, `+0x6c` EndOfList |
| GameInfo | 51 / `0x2c` | 52 / `0x18c` | world status 1 open / 3 closed (`0044e430`) |
| JoinGame | 35 / `0xc4` | 36 / `0xbc` | req `+0x28` world id, `+0x30` GamePassword[32] (the original leaves it zero; 132on2c: omega_server compares it, §5.3), `+0x50` host type 2 (peer to peer); resp `+0x18` status (`-978` the game password), `+0x1c` host type, `+0x20` ConnectInfo |
| ChatMessage | 59 / `0x70` | (60 / `0x80` ChatFwd) | req `+0x28` type (1 private), `+0x2c` target account, `+0x30` text[64]; ChatFwd `+0x18` sender id, `+0x1c` sender name[32], `+0x3c` type, `+0x40` text[64] (`0046cef8` / `00447c70`) |
| TextFilter (132on2c) | 152 / `0x6c` | 153 / `0x5c` | `00451050` sends it before ChatMessage: req `+0x2c` text[64]; resp `+0x15` text[64], `+0x58` status. `00447bb0` adds the echo to the sender's own room chat |
| PlayerList (132on2c) | 220 / `0x1c` | 221 / `0xd0` per row | `004516e0` about once a second in the room; resp `+0x18` status, `+0x1c` account id, `+0x20` name[32], `+0x40` player status (`00447a30`: 3 in a game → kind 1, 2 in the chat world → kind 2, the kind the Chat button needs at `002ac470`), `+0xcc` EndOfList |
| GetPolicy | 71 / `0x2c` | 72 / `0x120` | req MessageID `"USAGE"` / `"PRIVACY"`, `+0x28` type; resp `+0x1c` text[256], `+0x11c` EndOfText byte |
| GetAnnouncements | 75 / `0x2c` | 77 / `0x40c` | resp `+0x1c` announcement id, `+0x20` text[1000], `+0x408` EndOfList |

**Long texts.** Policy and announcement texts longer than one response arrive as several responses with the same MessageID. The client appends them until EndOfText / EndOfList.

### 3.3 ConnectInfo

The login and join responses carry a ConnectInfo:
- a world id at `+0x34` (relative);
- a SessionKey at `+0x78`;
- an AccessKey at `+0x89`;
- two server addresses, the second at `+0x1c` (relative).

On join, `0042a960` connects to the address in that block. That address is the host's game endpoint, so the joiner's game talks to the host directly.

### 3.4 The game list's GameName text

`00447790` scans GameName with `"%32s\t%d\t%d\t%d\t%d"`:
- **The name.** Spaces are turned into `0xff` for the scan and back, so the wire has spaces.
- **The four numbers.** The client checks `1 <= a <= 4`, `0 <= b < lobby+0x58` and `0 <= c <= 5`. These are the mission and rule numbers MSNSETUP wrote.

### 3.5 Status codes

The codes the client tests: `0` success, `10` NoResult, `-999` exists, `-998` not found, `-997` logged in, `-991` WM error, `-989` not privileged, `-985` request denied (full / closed), `-978` invalid password, `-977` game not found.

### 3.6 The agent statistics (132on2d) [D] [G]

**What the original had.** It had one statistics record per agent (the "stats blob", 0xfc bytes), sent to the lobby server and read back from it.
- Nothing in the executable asks for rankings or ladders: the MCL's other stats calls (`0046a228` – `0046a5f0`) have no caller.
- The online "stats" are therefore this record. It is shown in two places:
  - JOINMIS' rank column (`002ab0f8`);
  - the agent info screen AGNTINFO (`0033e410` → `0033e460` → `00450c60`).

**The record, `002cbd40` [G].** Built from the selected agent (`001314f0(004ffb50, -1)`). EE goldens: `tests/stats_record_goldens.hpp` (62 cases, `tools/ee/gen_stats_record.py`); the port is `src/main/AgentData/stats_record.*`.

| Offset | Size | Field |
|---|---|---|
| `+00` | 1 | version `0x0b`. A record whose byte 0 differs is cleared first; `00450880` caches only version `0x0b` records |
| `+01` | 1 | the rank row (`*(agent+b50)+4`, 0 for none): JOINMIS' rank column |
| `+02` / `+03` | 1, 1 | `cvt.w.s(100 * stat c / stat b)` (aim-view accuracy) and `100 * stat a / stat 9` (accuracy) |
| `+04` .. `+0c` | 2 each | the statistics `d`, `1`, `4`, `6`, `7` (`00333ee0` indices) |
| `+10` .. `+20` | 4 each | the statistics `9` (shots), `a` (hits), `2`, `0` (kills), `8` (deaths) |
| `+24` | 4 | bit i for each of the first 24 rating rows (`00333600`) whose flag is set; bit 24 + i for the first 8 rows of award list 0 (`003334c0`) |
| `+28` .. `+e7` | 0xc0 | the agent's compact appearance (agent `+9a8`) |
| `+e8` | 4 | the agent's agency cell (clan) id, -1 for none: session `+2484`, set by GetMyClans' callback `00448b70` (132on2i; 132on2d's name "the lobby world" was wrong). AGNTINFO's `00360610` reads it back to name the cell |
| `+ec` | 4 | the game's host account |
| `+f0` | 4 | the world joined (the create writes `*004976d8`) |
| `+f4` | 4 | the client's own IPv4 address (`00443020`) |
| `+f8` | 1 | the game's filter (5 outside a game) |
| `+f9` | 1 | the game's mission |

The upload sites write the tail (`+e8` .. `+f9`) after `002cbd40`:
- The login's tail `0044ce60` and the game's end `0044e340` write `+e8` / `+f4`, zero `+ec` / `+f0` / `+f9`, and set `+f8` = 5.
- The join and the create write `+ec` / `+f0` / `+f8` / `+f9` over the record as it stands.

**When it is sent.** `004505e0` (AccountUpdateStats) sends it, and `00452f30` (the session's callback `+2554`) runs `002cbd40` with a reason:

| Site | Address | Reason | What happens |
|---|---|---|---|
| Login | `00445a40` → `00445420`, `0044ca30`, `0044ce60` | 0 | GetAccountStats of the own account. The answer's record (else `00585e90`) is rebuilt, given the lobby tail and uploaded. `004459d0` (the account check) calls only `00445420`, with no upload |
| Create | `0044e960` | 1 | the CreateGame (`00444460`), then the record into `00585e90`: `+ec` own id, `+f0` `*004976d8` (the world, still 0: the CreateGame response sets it later), `+f8` the filter, `+f9` the mission; then the upload |
| Join | `0044e430` | 2 | the game info `0044e060`, then `0044f290`: `+f0` the world; `+ec` / `+f8` / `+f9` from the game row's name (§3.4). The upload comes *before* the JoinGame request |
| Game end | `0044e340`, from World_Teardown's network branch `0013493c` | 3 | state 10 → 9, the record rebuilt with the lobby tail and uploaded, then `0042b1f0` leaves the game |
| Agent edit | `0033fa80` (Square, `0033fc80` .. `0033fce4`) | – | with the network manager up (`004294c0`), `00585e90` copied, rebuilt (`002cbd40`) and uploaded after the appearance is stored (`00334000`). Port (132on2e): `GuiHost::lobby_agent_edited` → `OnlineLobbyHost::agent_edited` (§9.10) |
| Lobby refresh | `00451b30`, states 4 – 7 | – | every `*00497830` = `0x9c40` ms (40 s): GetAccountStats of the own account; the answer (else `00585e90`) with `+e8` set is uploaded and cached |

**In the level.** In state 10, `004536b0` runs `0044e330` = `004446e0(1)`, using the clocks `005842d4` / `005842d8` (both start at 0, so the first reports go out at the level's first frame):
- every 15 s (`0x3a98`) a **PlayerReport** of `00585e90` with the world id;
- from the host (`00584240`), also a **WorldReport** (`00444944`):
  - PlayerCount: the DME's count `002ebec8`;
  - GameName: the created game's name;
  - GameStats: the 0x18 bytes at `00585e70`, which hold the creator's account, mission, world, filter, the game's seconds (`+10`) and the address (`+14`);
  - WorldStatus: 1 while `0042b770` says the game takes players, else 3. GenericField1 is the same.

**Reading back.** GetAccountStats (`00451200`: MessageID `"1"`; `0044df20`: `sprintf("%d", id)`) fills the cache (session `+fc`, `00450880`). `00450cf0(session, id, buf)` answers a record that is younger than `*00497848` = 30000 ms.
- **JOINMIS' rank column** (`002ab0f8`, list cell column 2):
  1. it needs `004294c0`;
  2. `rank = buf[1]` must be `>= 0` and `< *(00532b50+4)`;
  3. the text is `Loc_GetTextById(ranks[rank] + 0x20)`;
  4. a null text, or no record, gives "---" (`0048bc30`).
- **AGNTINFO** (`0033e450`) fetches another player's record (`0044df20`) and draws it. Ported in 132on2i (§3.7.2, §9.15): JOINMIS' and CONTACTS' AGENT INFO with a row chosen.

**In the port.** `OnlineLobbyHost` (§9.9) runs every site (the agent edit since 132on2e, §9.10). Its rank column reads the cache through `GuiHost::lobby_player_rank` → `FrontendLobby::player_rank`, so the own row shows its rank while the record is fresh.

### 3.7 Contacts ("buddies"), chat and what the original lacks (132on2g) [D]

**What the original has.** `SFOLobby_Contact.cc` (the source name at `004c0ed0`) is a Medius buddy list, which the game calls contacts: the screens `GuiNetContacts` (CONTACTS) and `GuiNetAgencyCell` (AGENTCEL, `SFOLobby_Cell.cc` at `004c0d10`, the clan side), the INI keys `SFOLOBBY_BUDDY_REFRESH_INTERVAL` / `SFOLOBBY_BUDDY_STATS_REFRESH_INTERVAL`, and the errors `ERROR_CONTACTINVITE_OFFLINE` / `_NONLOBBY` / `_DECLINED` and `ERROR_JOINGAME_FILTER_CONTACT`. The lobby chat is ChatMessage / ChatFwd with the server-side TextFilter (§3.2, 132on2c).

**What it lacks.** No recent-players list and no client-side profanity filter: the executable has no string for either, and no message beyond the ones below. The only filtering is the server's TextFilter answer (§3.2), which the original server could change. omega_server's recent players and its chat-filter choice are therefore PORT-ONLY (§6.15).

**The contact messages** (the registration indices of §3.1; the bodies are what the callbacks read):

| Message | Request id / size | Response id / size | Caller / callback; fields |
|---|---|---|---|
| GetBuddyList_ExtraInfo | 214 / `0x15` | 215 / `0xd0` per contact | `0044d860` (called by `0044d670`, `0044d700` every refresh interval, `0044db60`, `0044ddc0`, `0044df80`; clears the session's list `+c28`), callback `00446830`. Resp `+18` status, `+1c` AccountID, `+20` AccountName[32], `+40` player status (3 in a game: the entry gets kind 1 and the game id `+48` through `0044f0c0`; 2: kind 2; else 3), `+cc` EndOfList. The list is the session's `+e0` |
| GetBuddyInvitations | 261 / `0x15` | 262 / `0x48` per invitation | `0044d780`, once per login (the flag session `+228`; called by the lobby tick `00442700` and the room's open `004518f0`), callback `00446740`. Resp `+18` status, `+1c` the inviter's AccountID, `+20` its AccountName, `+44` EndOfList (sets `+22c`). Each becomes a lobby message (NETMESS, the session's list `+1c`) of type 1, `+8` the id, `+c` the name |
| AddToBuddyListConfirmation | 258 / `0x30` | 68 / `0x40` | `0044db60`, from GuiAgentInfo's "add" (`0033c7c0`): `+15` SessionKey, `+28` the invitee's AccountID, `+2c` AddType 1; callback `004466b0` (sets `+230`); resp `+18` status |
| AddToBuddyListFwdConfirmation | (unsolicited) | 259 / `0x40` | the invitee's handler `00446640` (the unsolicited table `00468630` at `00452e38`): `+18` the inviter's AccountID, `+1c` its AccountName, `+3c` AddType; a lobby message of type 1, like 262's |
| AddToBuddyListFwdConfirmationResponse | 260 / `0x38` | none | NETMESS' answer `00450f30(session, i, accept)` for a type-1 message → `00446560`: `+18` 2 when accepted, else `-985`; `+1c` SessionKey, `+30` the inviter's AccountID, `+34` AddType 1. (Type 0, a cell invitation, goes to `00449360`, request 102) |
| RemoveFromBuddyList | 65 / `0x2c` | 66 / `0x1c` | `0044d9c0` (the GUI's `002adab0`): `+15` SessionKey, `+28` AccountID; callback `004466f0` (`+238` done, `+240` = status 0) |

**Message 163 and the event tags (133on1) [D].** 132on1 joined two different things. They are separate in the matched decomp:

- **Message 163 is MediusSetLocalizationParams** (API `0046beb0`, registration slot `005987ac`; answer 164, handler
  `0046dbc8`, `0x1c` bytes). It is the last step of the connect, `SFOLobby_Authenticate` `0044d510` → `0044d3d0`:
  `+15` SessionKey, `+28` CharacterEncoding 2, `+2c` Language (the session's `+26a4`, 1 from `SFOLobby_Init`
  `00453c70`). The callback `00445f40` only copies the answer to the session's `+334` and sets `+188`. `0044d3d0`
  waits for it (`SFOLobby_Poll` with `*00497890`): no answer is error 2, a status `+18` other than 0 is error 1, and
  either fails the connect. omega_server answers 164 with status 0 and keeps the two values for the session's system
  messages; the port's `OnlineLobby::start` sends it after SessionBegin as the original does.
- **The event tags are the SCE-RT system message.** `SFOLobby_InitializeMediusBare` passes
  `SFOLobby_Callback_SystemMessage` `00445f90` to `NetInitialize` (`+14`). The RT client's message 28
  (`rt_msg_client_process_system_message` `00300450`) reads four bytes (Severity, Encoding, Language, EndOfMessage)
  and hands the rest as the text to `MsgClientSystemMessageCallback` `002e6640` → `00445f90`. The text is parsed by
  `ParseSystemMessage` `00446340` against the table `004976e0` (eight `{u8 id, char* tag}` rows, strings
  `004c0b90..004c0c60`), in this order: `<SFO_ServerMessage>` 0, `<SFO_ClanDisband>` 2, `<SFO_ClanKick>` 1,
  `<SFO_ClanConfirmation>` 4, `<SFO_BuddyConfirmation>` 6, `<SFO_BuddyRemove>` 8, `<SFO_CheatDetection>` 9,
  `<SFO_ClanResign>` 3. After the tag, the fields are split at the separator `*004978f8` (9, a tab), at most four,
  each trimmed of bytes `<= ' '`. A text without a tag is code 0 with the whole text as its only field.
- **What `00445f90` does with it.** A text of `0x200` bytes or more is dropped. Code 9, and code 0 with Severity 100,
  go to the session's `+38` list (`0x20c`-byte records: Severity, Encoding, Language, the text or the single
  CheatDetection field, the length, the code). Nothing in the executable reads `+38` except `SFOLobby_Init`'s clear.
  Otherwise texts of `0x80` bytes or more are dropped, and the rest become NETMESS messages (session `+1c`; `+c` s0
  [0x20], `+2c` s1):

| Tag | Fields | NETMESS type | s1 (`+2c`) | s0 (`+c`, the sender column) | Text (00346fb0) |
|---|---|---|---|---|---|
| none / `<SFO_ServerMessage>` | at least 1 | 10 | field 0 (`0x80`) | – (the system name) | the text itself |
| `<SFO_ClanKick>` | exactly 2 | 2 | field 0: the cell | field 1 | LOBBY_STR `0x2f` |
| `<SFO_ClanDisband>` | exactly 2 | 6 | field 0: the cell | field 1 | LOBBY_STR `0x7f` |
| `<SFO_ClanResign>` | exactly 2 | 11 | field 0 | field 1 | LOBBY_STR `0x87` |
| `<SFO_ClanConfirmation>` | exactly 3 | 4 if field 2 is `ACCEPT` (case-insensitive), else 5 | field 0 | field 1 | LOBBY_STR `0x31` / `0x32` |
| `<SFO_BuddyConfirmation>` | exactly 2 | 7 if field 1 is `ACCEPT`, else 8 | – | field 0 | LOBBY_STR `0x33` / `0x34` |
| `<SFO_BuddyRemove>` | exactly 1 | 3 | – | field 0 | LOBBY_STR `0x30` |

  s1 is copied with `strncpy(…, 0x20)` except for type 10 (`0x80`); s0 likewise with `0x20`, so a 32-byte s0 has no
  terminator and reads on into s1 (the port models this).
- **Field 0 of a kick or disband is the cell's name.** AGENTCEL's poll `002af040` (vt `+60`) looks at each type 2 / 6
  message not yet marked (`+4`), marks it, and when its `+2c` equals the open screen's `+174` (case-insensitive) it
  clears `+78` and pops `(2, "", LOBBY_STR 0x2f / 0x7f with $1 = +c and $2 = +2c, this, 0x17)`. `+174` is set by the
  activate `002afa80` from the lobby's `+e8c`, the cell name (it is also copied to the agent's `+8bc`). The reply
  `0x17` returns to the command centre. Field 1 (the sender column) is therefore the other agent.
- **The disc's texts (133on1, `GAMEDATA/COMMON/STRINGS.DAT`)** settle who that agent is ($1 = s0, $2 = s1):
  LOBBY_STR 45 "Agent ($1) has invited you to join the Agency Cell [$2]. Accepting will remove you from any current
  Agency Cell.", 46 "You are invited to join Agent ($1)'s contact list.", 47 (`0x2f`) "Agent ($1) has removed you from
  the Agency Cell [$2].", 48 "You have been removed from the contact list of Agent ($1).", 49 / 50 "Agent ($1)
  accepted / declined your invitation to join the Agency Cell [$2].", 51 / 52 "Agent ($1) accepted / declined your
  contact list invite.", 127 (`0x7f`) "Agent ($1) has disbanded the Agency Cell [$2].", 135 (`0x87`) "Agent ($1) has
  resigned from the Agency Cell [$2]."; the NETMESS column texts NetMessage0..11: "Join Agency Cell request", "Add to
  contact list request", "Removed from Agency Cell", "Removed from contact list", "Accepted / Declined Agency Cell
  invite", "Agency Cell disbanded", "Accepted / Declined contact list add", "Private chat message", "[Lobby System
  Message]", "Resigned from Agency Cell". So the original server sent the agent who acted, as omega_server does: the
  leader for a kick and a disband, the member for a resignation, the invitee for a confirmation, the remover for a
  contact removal. LOBBY_STR 45's "[$2]" is the invitation's message, which `SFOLobby_CellInviteAgent` `0044ac10`
  fills with the cell's name (session `+e8c`); the port's invitation now sends it too.
- **The invitation itself has no event.** `CheckMyClanInvitations` (100) is polled: `SFOLobby_CellUpdateClanInvitations`
  `004498c0` from the mission, lobby and contacts screens' intel and `SFOLobby_CellScreenIntel` `0044b180` from
  AGENTCEL's, every `*004977e8` = 20000 ms on the shared clock `+2584`, so in the lobby states 4 – 7
  (`SFOLobby_Intel` `004536b0` runs one intel per frame). The callback `004482e0` ignores status 1, makes other
  non-zero statuses error 1, and adds a type-0 message (`+8` the row's `+1c`, `+c` the leader's name `+f4`, `+2c` the
  first `0x20` bytes of the invitation's text `+28`) unless a type-0 message's `+8` already equals the row's `+f0`, or
  `+f0` is negative or the own account (`+eac`). The duplicate test compares ClanInvitationID with LeaderAccountID;
  omega_server therefore sends the leader's account as the ClanInvitationID (a leader leads one cell, so the pair
  invitee / leader names the invitation) and resolves RespondToClanInvitation (102) by it.

**In the port.** omega_server serves the six buddy messages and the agency-cell requests 84–126 and 218 on their
original fixed layouts, SetLocalizationParams, and the RT system message (frame type `0x101c`, `rt::SystemMessage`:
the four RT bytes then the text; original content, so an original-kind session receives it too). Events:
ClanConfirmation to the leader when an invitation is answered, ClanKick to a removed member, ClanResign to the leader,
ClanDisband to every other member, BuddyConfirmation to a contact inviter (this replaces 132on2g's PORT-ONLY notice),
BuddyRemove to the removed contact, and the server's own lines (`broadcast`, the flood and shutdown notices) as
`<SFO_ServerMessage>` to sessions without `cap::Notices`, cut below `0x80` bytes (132on2g sent them as a private
ChatFwd from "omega_server"). An event for an account that is not online is not kept: its effect shows in the next
GetMyClans / member list. `OnlineLobbyHost` sends 261 once per login, turns 262 rows and 259 frames into NETMESS type-1
messages and answers them with 260; it polls 100 every 20 s in the states 4 – 7 through `004482e0`'s rules (132on2i's
unsolicited 101 is gone), and runs `00445f90` over each system message (`online: system message '…' (0x00445f90):
lobby message N`). CONTACTS, AGNTINFO and AGENTCEL are hosted (§3.7.2, §9.15).

#### 3.7.1 The lobby's game cache (session `+118`, 132on2i) [D] [G]

The original keeps a cache of the games it has heard about, so that a contact's row can show (and join) the contact's game outside the game room:

- **Filling.** `00446ae0` (GameInfo's callback for MessageID `"1"`) and `00446b40` (the join's own GameInfo) call `0044edc0(session, world +3c, players +30, max +24, status +184, GameStats +34)`. World 0 is not cached. An entry with the same players, max, status and first 0x18 GameStats bytes is left alone (its time too); otherwise it is updated, or appended (`0044f470`), with the time. Then `0044eff0` applies it to every registered list: the records whose world (`+48`) matches get `+30` the world status, `+34` players, `+38` max players, `+3c` the game's seconds (GameStats `+10`), `+40` the mission, `+44` the filter, and the list is marked changed (`0044f280(list, 1)`).
- **Reading.** `0044f0c0(session, world)` finds an entry; `00446830` (the contact list's callback) gives a contact in a game (status 3) its cached fields the same way.
- **Asking.** The contacts' tick `0044de60` runs `0044ebd0` over the contact list `+e0`. At most every `*00497860` ms (SFOLOBBY_GAMEINFO_INTEL_INTERVAL, 5000), each record in a game whose player cache entry (`00450a00`) holds a world (the record's `+f0`) gets a GameInfo (MessageID `"1"`) when that world's cache entry is missing or older than `*00497878` (SFOLOBBY_GAMEINFO_REFRESH_INTERVAL, 5000).
- **The original's gap.** A host's cached record has `+f0` = 0: the create uploads the record before the world exists (§3.6). So a contact who **hosts** a game is never asked. **PORT-ONLY:** with no cached world, the port asks the contact row's own world (the entry's `+48`). This adds nothing to the wire (it is the same GameInfo request a PS2 sends) and is logged `(0044ebd0, PORT-ONLY world from the contact row)`.
- **Cleared** at the connect (`0044d528`: `0044f7e0(session + 118)`).
- **The join from CONTACTS.** The list's `+b5` is set by CONTACTS (`002aded4`), so `0033e7f0` uses the game name (`+134`). Without the prompt flag it joins. With the flag, if the game's name begins with another agent's name (its first tab field, 1..15 characters), it asks first: popup kind 4, LOBBY_STR `0x89` / `0x8a` with `$1` the name, reply `0x1e`, then the join of the record kept in `+110` without the flag. JOINMIS never sets `+b5`.
- **omega_server** answers GameInfo with GameStats `+c` (the filter) and `+10` (the game's seconds, from the host's last WorldReport) so that the cached row is complete.

#### 3.7.2 AGNTINFO and AGENTCEL (132on2i) [D] [G for AGENTCEL's entry]

- **AGNTINFO** (GuiAgentInfo) in mode 1 (another player's agent, from JOINMIS' / CONTACTS' AGENT INFO: `0033e410` → `00360610`): the record comes from `00450c60` (the record cache `00450cf0`, younger than 30 s, else GetAccountStats; the error popup is `(2, "", LOBBY_STR 0x67)`). The compact appearance `+28` is expanded (`00406ec0`) and drawn as in the personnel files. Two buttons are shown:
  - "01" (contact invitation): enabled when the agent is not a contact (`0044d670`). It runs the add `0033c7c0` (258, §3.7).
  - "02" (agency cell invitation): enabled only when the own agent leads a cell the other agent is not in (`0044a0d0`). It runs `0033c9e0` → `0044ac10`.
  Triangle closes it.
- **AGENTCEL** (GuiNetAgencyCell, vtable `004ddd40`, ctor `002aff20`, init `002afdc0` over the lobby screen `0033f250` with `+84` 3; widgets `resign_cell` `+164`, `invite_agent` `+168`, `set_message` `+16c`, the `agency_message` text `+160`). The command centre's online panel → "agency cell" (`00296204`) runs the navigator's op 3. The navigator makes the screen and asks `0044a230` (a cell member?). A non-member's screen is released, and `00296204` asks (popup kind 5, LOBBY_STR `0x5c`, reply `0x1a`). The yes (`0029597c`) and the failure's retry (reply `0x1c`, `00295bd4`) open the cell-name keyboard (LOBBY_STR `0x5d`, reply `0x1b`). The name (`002959f0`) is created by CreateClan `0044af60` under a wait popup (LOBBY_STR `0x7e`, `$2` the name). Success runs op 3 again. On failure the popup `(5, LOBBY_STR 0x5e, text, this, 0x1c)` is shown, where the text by error is: `0x1c` → `0x62`, 3 → `0x61`, `0x1a` → `0x60`, `0x1b` → `0x5f`, else `0x63`.
- **The clans themselves** are now served. The persistent server supports the retail requests used by the game:
  Create/Disband, GetClanByID/Name, GetMyClans, GetClanMemberList_ExtraInfo, invite/check/answer, remove/resign and
  get/send message. The client caches the current cell, members and message; statistics `+e8` is the cell ID or -1.
  AGNTINFO's "02" is enabled for a leader targeting a non-member.
- **The member screen** hosts wake `002afa80`, sleep `002afa20`, event `002af310`, the per-frame message
  `002af2a0` and (133on1) the poll `002af040`: member rows and online state, the agency message, leader-only
  invitation/message/removal, resignation and leader disband.
- **Continuous refresh (133on1) [D].** While AGENTCEL holds the lobby state 7, `SFOLobby_CellScreenIntel` `0044b180`
  (not busy, `+2409` clear) runs `SFOLobby_AudioOnFrame`, then `SFOLobby_CellGetInfo` every `*00497800` = 10000 ms
  (clock `+2588`), the member list and the cell message every 10000 ms (clock `+258c`; outside state 7 the member list
  alone every `*00497818` = 30000 ms), CheckMyClanInvitations every 20000 ms (clock `+2584`), then `00451b30` (the
  record refresh), the ping and game-info intel and the contacts' update. The screen redraws from those lists every
  frame: `002af2a0` sets `agency_message` from `SFOLobby_CellGetMessage`, and the member rows come from the lobby's
  list. The port's `OnlineLobbyHost::service` runs the 10-second cell refresh in state 7 (`online: agency cell refresh
  (0044b180): …`) and the 20-second invitation poll; `lb_update` already re-reads members and the message every
  frame. A kick or disband of the open cell pops `0x2f` / `0x7f` and leaves the screen through `002af040`.
- **Natural acceptance.** Two real clients pass create, message update, invite/accept, two-member refresh, resign,
  reinvite, removal and disband through AGENTCEL/NETMESS. The runner also captures the active two-member store,
  restarts omega_server, and proves a fresh client reopens the persisted members and message before continuing through
  the normal online game. AGENTCEL owns lobby state 7 while open so invite-by-name can legally call AccountGetID.

## 4. Usage policy, privacy policy and announcements (the "TOS" and "MOTD") [D]

The user remembered a MOTD and a TOS around DNAS or login. The executable answers this exactly.

### 4.1 Order

The order is: after DNAS and SessionBegin, **before** account login.
1. `002ca350` allocates three lists and requests:
   - the announcements (`00445570` → `0046ab38`, 75 → 77, callback `004472c0`);
   - the usage policy (`004456d0` → `0046a8f8`, MessageID `"USAGE"`, 71 → 72, callback `004473c0`);
   - the privacy policy (`004456c0`, the same API with `"PRIVACY"`).
2. ONLINECN shows them on its own widgets (`policy_grp`, `announce_grp`, [LAN_PLAY.md](LAN_PLAY.md) §3.2), in this order:
   1. the usage policy page (state 8, title PolicyTitle1, Accept / Decline);
   2. the privacy policy page (state 9, PolicyTitle2, Accept / Decline);
   3. one page per announcement id (state `0xa`, OK).
3. Then `0029dfc0` goes to ACNTLOGN.
4. **Settings announcements.** An announcement whose text begins `"{SFOLOBBY_SETTINGS}"` is not shown. It goes to `00443bf0`, a settings parser that is not decoded. omega_server never sends one.

### 4.2 Accept and Decline

- **Accept** moves to the next page.
- **Decline** opens the LOBBY_STR `0xe` quit popup. Yes goes to `0029de70`, which shuts the connection down and returns to **ONOFFSEL**. No stays on the page.

### 4.3 Native port today

- **132on2:** `gui_online_connect.cpp` models every path of §4.1 – §4.2, including the text pages. Its EE goldens are the `--132on2` cases of `tools/ee/gen_gui_runtime.py`, in `tests/gui_runtime_goldens_132on2.hpp`.
- The game's own screens run them against omega_server (§9.1).
- Then ACNTLOGN (`GuiAccountLogin`) opens; 132on2b ports it (§9.2).

## 5. omega_server: wire and framing [P]

### 5.1 Framing

- One TCP stream per client.
- Frame: `[u32 length of type+pad+body][u16 type][u16 0][body]`, little endian.
- Bodies are limited to 64 KiB.
- Default port **10075**, the original's `MAS_PORT` (§8.3). The LAN game's in-level port is 47525 (PORT-ONLY, [NET_INLEVEL.md](NET_INLEVEL.md)); an online game's host uses the original's DME peer port **3658** (132on2e, §6.12), else one the system picks. The optional relay is a UDP port of its own (`relay_port`, §6.11).
- Type `< 0x1000`: a Medius message id (§3) with the original struct as its body, bit for bit.
- Type `>= 0xF000`: a port-only extension (§5.3).
- **Why port-only.** This framing replaces the SCE-RT socket layer and its encryption (§8.3), which the PC client does not run. It lives only in `online_protocol.*` / `online_tcp.*`, so an original-wire layer can sit beside it (§8).

### 5.2 Hello and capabilities

The first frame of a port client is **Hello** (`0xF001`):
- magic `"OGM1"`;
- protocol version 1;
- platform (§7);
- build;
- the capabilities it wants;
- (134web1, optional) `os`: a string after the capabilities, the client build's system (`windows`, `linux`, `vita`,
  `ps5`; §7.1). Clients before 134web1 end the body after the capabilities (15 bytes), and servers before 134web1 never
  required the body to end there, so both mixes keep working.

**The mod fingerprint.** The field the client reports at login is **`mod_fingerprint`**. It is not in Hello: the
lobby sends it in the **ModReport** right after Hello (`F060`, §6.9, with `mod_class`, counts and a summary), so the
Hello keeps its 132on1 layout (15 bytes). 132on2c first left a trailing Hello string under this name as the hook for
132md4; it was dropped when 132md4's ModReport landed, and the server now keeps the report per session (§6.9). A later
rule that compares fingerprints (for example, games list or join only between equal ones) belongs in
`OmegaServer::on_game_list` / `on_join_game` next to the mod policy check, for port sessions only: an Original (PS2)
session sends no Hello and no ModReport.

The server answers **Welcome** (`0xF002`):
- protocol;
- the negotiated capabilities (requested ∩ supported);
- `allow_cheats`;
- the server name.

A session that sends Medius messages without a Hello is served exactly like an original client: the Medius messages only, no extensions.

### 5.3 Extensions

| Type | Direction | Capability | Content |
|---|---|---|---|
| `F010` Roster | s → c | Roster (1) | every logged-in player: name, platform, world |
| `F020` / `F021` Admin | c ↔ s | Admin (8) | one console line and its output (§6.2) |
| `F030` Notice | s → c | Notices (2) | banned (with reason / expiry), kicked, broadcast, cheats disabled, game closed, info |
| `F040` CheatPolicy | s → c | CheatPolicy (4) | `allow_cheats` for this player's current game (§6.5) |
| `F050` HostEndpoint / `F051` LeaveGame | c → s | HostEndpoint (16) | the host's in-level UDP port (132on2e: and, optionally, the UPnP forward's external port and address, §6.12); left / closed |
| `F052` GamePassword (132on2c) | c → s | GamePassword (32) | the host's world id and its join password. Only the world's host with the capability can set it. A JoinGame whose GamePassword (`+0x30`) differs is refused with `-978` (InvalidPassword); the original never sends one, so a PS2 session is refused like a port client without the password |
| `F060` ModReport | c → s | Mods (64) | the client's mods: `mod_class`, `mod_fingerprint`, counts, summary (§6.9) |
| `F070` RelayTicket (132on2e) | s → c | Relay (128) | after the login, while the server's relay is on: the relay's UDP port, the session's virtual address and its 16-byte token (§6.11) |
| `F071` RelayPeer (132on2e) | s → c | Relay (128) | before a JoinGame's response: the world and its host's virtual address and port, so the joiner can fall back to the relay |
| `F080` RecentPlayers / `F081` RecentPlayersList (132on2g) | c → s / s → c | Social (256) | the request (empty), and the list: u16 count, then per player u32 account, str name, u8 platform, u8 online, u32 seconds since the game (§6.15) |
| `F082` ChatFilter (132on2g) | c → s | Social (256) | u8 1 / 0: this player's own chat filter choice (§6.15) |

The `F030` Notice codes gained `7` Shutdown in 132on2g: the server stops or restarts soon, or the stop was cancelled (§6.14). A session without the Notices capability (a PS2 session) gets the same text as a private ChatFwd from "omega_server" instead, which the original shows as a lobby message.

## 6. omega_server: design [P]

### 6.1 Code

| File | Contents |
|---|---|
| `src/port/online/online_hash.*` | SHA-256, HMAC, PBKDF2-HMAC-SHA-256, salts |
| `src/port/online/online_protocol.*` | ids, sizes, offsets, status codes, framing, extension codecs, platforms, capabilities, ClientKind |
| `src/port/online/online_accounts.*` | the account store |
| `src/port/online/online_server.*` | the transport-free core: sessions, lobby, games, chat, policy, admin, log |
| `src/port/online/online_tcp.*` | the Winsock / BSD sockets loop |
| `src/port/online/online_client.*` | the client transport and request builders (used by the demo, the tests and the coming client port) |
| `src/port/online/online_mod_report.*` | the mod report codec, `mod_policy` and its refusal text (§6.9); `OmegaServer` applies it |
| `src/port/online/online_files.*` | the stores' atomic, durable writes, their backups and recovery, the rotating log (§6.10, §6.14) |
| `src/port/online/online_social.*` | the contacts, invitations and recent players store, and the chat filter (§3.7, §6.15) |
| `src/port/app/omega_server_main.cpp` | the executable |

- The core is portable C++20. Only `online_tcp.cpp` touches sockets, with `#ifdef _WIN32` for Winsock, so it builds on Linux for a hosted server.
- CMake targets: `omega_online` (library) and `omega_server`.

### 6.2 Accounts, sign-up and login

- **Store.** Accounts live in a tab-separated text file (`--accounts`, default `omega_accounts.txt`).
- **Passwords.** A password is never stored. The file holds a random 16-byte salt and a PBKDF2-HMAC-SHA-256 digest, compared in constant time. (132on2d) The default is 120000 iterations (`pbkdf2_iterations`, at least 1000; 132on1 used 20000). Each account keeps its own count, and a digest below the server's count is redone at its next successful login (logged "password digest upgraded"). An unknown name is hashed against a dummy digest, so the answer's time does not tell which names exist. The review: §6.10.
- **Sign-up.** AccountRegistration (9) creates the account. An existing name answers `-999`, which the client shows as ACCOUNT_ALREADY_EXISTS.
- **Login.** AccountLogin (7) checks, in order:
  1. an unknown name: `-998`;
  2. the password: `-978`;
  3. the ban: `-989` plus a Notice with the reason and the remaining time, sent only to port clients;
  4. the policy version (§6.4): `-989` plus an Info notice;
  5. a second login of the same account: the stale session is dropped and the answer is `-997`, so the client's own relogin in `00445a40` succeeds.
- **On success** the response carries the account id and a ConnectInfo with a fresh session key.

### 6.3 Administration and moderation

**Console.** The server's console reads commands from stdin. Remote admin uses the `F020` extension in one of two ways:
- by an account flagged admin;
- with `token <tok> <command>`, the token from the config `admin_token`.

`omega_server admin HOST[:PORT] (--token T | --user U --password P) <command>` runs one command remotely.

**Commands:**

| Command | Effect |
|---|---|
| `help` | list |
| `players` | online players: name, account id, platform (ps2 for original sessions), world, admin flag |
| `games` | open games and their players |
| `accounts` | all accounts, bans, admin flags, accepted policy version |
| `ban <name> <30m\|2h\|7d\|seconds\|perm> [reason]` | ban (`perm` = permanent), kicks the session with a Notice; the next login gets `-989` |
| `unban <name>` | lift a ban |
| `kick <name> [reason]` | disconnect a player |
| `close <world>` | close a game; its players get a GameClosed notice |
| `broadcast <text>` | a Notice to every port client |
| `cheats on\|off` | the `allow_cheats` setting (§6.5) |
| `mods` | the `mod_policy` and each connection's mod report (§6.9) |
| `admin <name> on\|off` | the admin flag |
| `password <name> <new>` | reset a password |
| `create <name> <password>` | create an account |
| `policy`, `policy usage\|privacy <text>`, `policy privacy clear` | show / set the policy texts (`\n` escapes); setting a text bumps the version |
| `announce list\|add <text>\|del <n>\|clear`, `motd <text>` | the announcements (MOTD) |

**Log.** Every connection, login, refusal, game, join, chat line, ban, kick and admin command (`admin <who>: <line>`) goes to the server log (`--log`, default `omega_server.log`), timestamped.

### 6.4 Policy and announcement texts

- **File.** `--policy` (default `omega_policy.txt`, written with port-made placeholder text on first run). It contains:
  - `version=N`;
  - `[usage]`, `[privacy]` and one `[announcement]` section per announcement;
  - `#` comments before the first section.
- **Editing.** Admins edit the texts with the console commands above or in the file.
- **Versions.** Each account records the policy version it accepted.
- **Fetch before login.** The client fetches the policy before logging in, so the server marks a session that fetched the current USAGE text and records that version on its next successful login.
- **Re-acceptance.** When the version moves past an account's accepted version, a login without fetching the current policy is refused with `-989` and an Info notice. The original client always fetches the policy before login (§4.1), so an original client simply sees the new text again and accepts it.
- **Texts.** All texts are port-written placeholders, with no original Sony / 989 text.
- **Chunking.** Texts longer than one response are chunked as in §3.2.

### 6.5 Cheats online (`allow_cheats`)

**Setting.** `allow_cheats` is a server setting: config `allow_cheats=1`, on for development, plus the console command `cheats on|off`. The server sends it to port clients in Welcome and in CheatPolicy whenever it changes for that player's game. Disabling it later needs no client change.

**Per player.** A cheat applies only to the player who enabled it. The port's cheats live in the local client's state (port_cheats). The online client applies them only to its own local character and never sends a cheat flag to other players.
- **Per player by construction:** god mode, infinite health, infinite ammo, no reload and unlock-style menu cheats. They change the local player's own actor or inventory, which only that player's machine simulates.
- **Need care in shared state:** anything that changes NPCs, objectives, the mission timer, world physics or other players' actors, for example one-hit kills on shared NPCs or freezing enemies. In a network game those objects belong to the host's DME world ([NET_INLEVEL.md](NET_INLEVEL.md)). Such cheats must stay off online, or be applied only to damage this player deals.

**Mixed games.** A game with an original PS2 player gets `allow_cheats` = 0 (§8.2).

### 6.6 DNAS (PORT-ONLY bypass)

DNAS no longer exists. The port's client skips the DNAS check, a clearly labelled PORT-ONLY bypass at the call site, and omega_server has no DNAS component. 134on5: for an unpatched disc on a real PS2, omega_server's DNS responder points the DNAS names at a separately run DNAS replacement (§8.7).

### 6.7 Games, the host hand-off and chat

**Create game.** CreateGame makes a world:
- id;
- name;
- the GameName rule numbers;
- max players 4;
- the host session.

**Host endpoint.** The host reports its in-level UDP port with HostEndpoint. (132on2d) The port's online game hosted its LAN session on a port the system picked, so two games on one machine, or a LAN game left running beside, never collided on 47525. (132on2e) It now opens the original's fixed DME peer port **3658** (`online_game_port`), so a player can forward it on the router, and falls back to a system-picked port only when 3658 is taken (logged); there is no discovery port. HostEndpoint carries the actual port and, when the host's router mapped it with UPnP, the external port (§6.12).

**Game list and join.**
- GameList returns one row per open world (EndOfList on the last).
- JoinGame checks that the world exists (`-977`) and is not full or closed (`-985`). It then answers host type 2 and a ConnectInfo whose address is the host's address and port.
- **Relay.** The game's net core connects peer to peer, as the original's host type 2 says. (132on2e) For port clients the server can relay the in-level datagrams when the direct path fails (§6.11); a PS2-kind session is never offered it.

**Game close.** When the host leaves, the game closes and its players get a GameClosed notice.

**Chat.** Lobby chat goes to every player in the channel. Game chat goes to the players of the same world, and a whisper goes to the target and the sender. All of it is logged.

**JOINMIS' room (132on2c).** omega_server has no rooms; the game room is the lobby.
- **Player list.** PlayerList (220) answers every logged-in player, one row each, with Medius player status 2 (in the lobby) or 3 (in a game) (§3.2).
- **Chat.** The room's chat is the lobby chat. The sender gets no ChatFwd of its own line: its echo is the TextFilter response (`00447bb0`), which returns the text unchanged (omega_server filters nothing).
- **Game password** (PORT-ONLY, §5.3 `F052`). The creator's password is the setting `online_game_password` (or `--online-game-password`), at most 31 characters. The joiner types it on the keyboard JOINMIS opens after a `-978` refusal (§9.5).

### 6.8 Running it

```
omega_server [--config F] [--bind 127.0.0.1] [--port 10075] [--accounts F] [--policy F] [--log F] [--stats F]
             [--log-format text|json] [--no-console] [--run-seconds N] [--mod-policy gameplay|any|cosmetic|none] [--relay-port N]
omega_server admin HOST[:PORT] (--token T | --user U --password P) <command...>
omega_server demo HOST[:PORT]
omega_server login HOST[:PORT] NAME PASSWORD [--original]
```

- **Bind address.** The default bind is 127.0.0.1. Bind 0.0.0.0 for a LAN or hosted server.
- **Config file** (`--config`, `key=value`): `server_name`, `allow_cheats`, `admin_token`, `max_players`, `port`, `bind`, `public_ip` (the server address written into the login reply's ConnectInfo), `accounts`, `policy_file`, `log`, `pbkdf2_iterations`, `mod_policy` (§6.9); (132on2d, §6.10) `stats_file`, `max_results`, `backups`, `backup_interval`, `log_format`, `max_conns_per_ip`, `message_rate`, `message_burst`, `login_failures`, `login_window`, `login_lockout`, `registrations_per_hour`; (132on2e, §6.11) `relay_port`, `relay_max_endpoints`, `relay_packet_rate`, `relay_byte_rate`, `relay_idle`. The command line wins over the file.
- **Deploying.** Hosting it on a Windows or Linux machine (ports, firewall, a service, the console, MOTD / TOS editing, backups): [ONLINE_DEPLOY.md](ONLINE_DEPLOY.md).
- **Demo.** The demo is the loopback acceptance script (§10).
- **Client settings.** The client's server address is the port setting `online_server=127.0.0.1:10075` in `port_settings.txt`, and `online_platform_badges=1` shows the badges. (132on2c) `online_game_password=<text>` protects the games this agent creates (§6.7).

### 6.9 Mods online (`mod_policy`, 132md4)

The port loads mods ([MODDING.md](MODDING.md)). A server can refuse games from modded clients.

**The report.** After Hello the port's lobby sends one **ModReport** (`F060`, client → server) with:

| Field | Wire | Meaning |
|---|---|---|
| `mod_class` | u8 | `0` none, `1` cosmetic, `2` gameplay: the worst entry of the enabled mods |
| `mod_fingerprint` | str | SHA-256 (64 lower-case hex) of the enabled mods' files in resolution order; empty with no mods |
| `mods` | u32 | the number of enabled mods |
| `cosmetic_entries`, `gameplay_entries` | u32, u32 | the counts of override entries by class |
| `summary` | str | `folder version, ...`, at most 200 bytes |
| `gameplay_fingerprint` | str | (132md16, a trailing field) SHA-256 of the gameplay entries alone: each gameplay `files\` override with its bytes' hash and each `data_overrides=` field with its value; empty with none. A report without it (an older build) has an unknown gameplay set when its class is gameplay |

- **Classes.** Textures, models, sounds and the `files\` images of textures, fonts and audio (`.TDX`, `.FNT`, `.VAG`,
  `.VPK`) are cosmetic. Every other `files\` override (scripts, populations, skeletons, `.HOG` archives, anything
  else) is gameplay. The client computes the class (`mods::online_report`, `src/port/mods/mod_fingerprint.*`).
- **The fingerprint.** It hashes `mod <FOLDER>` and then every file of each enabled mod (relative path and its
  SHA-256), in resolution order, so two players with the same mods report the same value. The server logs it; a
  future ranked mode can compare it.
- **Field names.** `mod_class` and `mod_fingerprint` are the names in the code, the log and this table; a later
  account or game record should use them.

**The policy.** The server setting `mod_policy` (config `mod_policy=`, or `--mod-policy`; default `gameplay` since
132md16, `any` before):

| `mod_policy` | Allows |
|---|---|
| `gameplay` | (the default, 132md16) creating freely; joining when the joiner's gameplay fingerprint is the game creator's (cosmetic mods may differ). A port client without a report and an original PS2 session count as having no gameplay mods; an older build's gameplay-class report (no gameplay fingerprint) is refused. Refusal notice: `your gameplay mods differ from the host's (yours 22222222, the host's 11111111)` |
| `any` | everything (nothing is checked) |
| `cosmetic` | no mods and cosmetic mods; refuses gameplay mods and port clients that sent no report |
| `none` | only clients that report no mods |

- **Where it applies.** Only CreateGame and JoinGame are checked; login, the lobby and chat are not. A refused
  request is answered `-985` (RequestDenied) with its MessageID, plus an Info notice to port clients: `Refused by
  the server's mod policy: ...`. The log says `mods: create|join refused for conn N (mod_policy=X): ...`, and each
  report is logged as `conn N mods <class>, ...`.
- **Original PS2 sessions** (no Hello) are never refused by `any` / `cosmetic` / `none`: they cannot have port mods.
  Under `gameplay` they count as having none, so they cannot join a game whose creator runs gameplay mods.
- **Console.** `mods` prints the policy and each connection's report.
- **It is self-declared.** The report is what the client says. It is not anti-cheat: a changed client can lie.
  And "cosmetic" is not "fair": a texture can hide or reveal things. A strict server uses `mod_policy=none`.
- **Old servers** that do not know `F060` log `unknown extension 0xf060` and go on.

**In the server (PORT-ONLY).** 132md4 first put the check in a `ModGate` in front of `OmegaServer`; 132on2c folded it
into `OmegaServer` and dropped the gate:
- `ext::ModReport` (`F060`) and `cap::Mods` (64) are in `online_protocol.hpp`, and `cap::All` includes `Mods`, so the
  Welcome advertises it (`caps 127`).
- `on_ext` takes `F060` only from a port session that negotiated `Mods`, and keeps it on the connection
  (`Conn::mod_report`, `OmegaServer::mod_report(conn)`); an Original session's `F060` is dropped unread. A bad body
  logs `conn N: bad mod report, ignored` and keeps the earlier report. A disconnect forgets it.
- `on_create_game` / `on_join_game` call `refused_by_mod_policy` first, before any world logic (the notice goes
  through `send_notice`, so only to a session with `Notices`).
- `ServerConfig::mod_policy` is parsed by `parse_server_config` (a bad value throws); `--mod-policy` sets it.
- `mods` is an ordinary `admin_command` (`mods_status()`), so an admin client can run it too; each line ends with the
  account name once the session is logged in.

### 6.10 Statistics, storage and operations (132on2d) [P]

**Statistics (the original's messages, §3.6).**
- **AccountUpdateStats (17).** Keeps the record per account and answers success. It is refused (WM error) before a login.
- **GetAccountStats (49).** Answers the account's name and its record, or zero bytes when it has none (`-998` for an unknown id).
- **PlayerReport (1) and WorldReport (0).** Both keep the record too. A WorldReport from the world's host is stored with the game; it is logged when its status or player count changes. Its WorldStatus 3 closes the game to joins, as the game list's status.
- **Validation.** A record whose byte 0 is not version `0x0b` is ignored (logged).
- **Game results.** The server notes each player's record when they enter a game (create / join). When a game closes (the host leaves, an admin's `close`) and something was reported in it, it stores the result:
  - the game, its host and its seconds;
  - each player's entry and final record.
  - It is logged as `result: game N 'name', S s, P player(s)`, then one line per player with the change (for example `+5 shots`).
- **PS2 sessions.** All of this is the original message set, so a PS2 session uses it unchanged.

**Storage (PORT-ONLY).**
- **The files.** Three text files:
  - the accounts (`accounts`, default `omega_accounts.txt`);
  - the statistics (`stats_file` / `--stats`, default `omega_stats.txt`: `stats` and `result` lines, the records in hex; the newest `max_results` results, default 200);
  - the policy and announcements (`policy_file`).
- **Atomic writes.** Each is written whole to `FILE.tmp` and renamed over the old file (`online_files.*`), so a crash leaves either the old or the new file, never half of one.
- **When.** The accounts are written at every change. The statistics are written at most every 30 s and at the stop (SIGINT, SIGTERM, the console's `quit`).
- **Backups.** Before a replace, the old file becomes `FILE.bak.1`, the older ones move up, and `FILE.bak.N` past `backups` (default 5, 0 – 100) is dropped.
  - The accounts and statistics take a backup at most every `backup_interval` (default 3600 s; `30m`, `2h`, `1d`).
  - The policy file takes one at every edit.

**Limits (PORT-ONLY; 0 turns one off).** A refusal is logged as `limit: ...`. The console's `limits` lists the settings and the current locks; `limits clear` lifts the locks.

| Key | Default | Effect |
|---|---|---|
| `max_conns_per_ip` | 16 | further connections from one address are closed at once |
| `message_rate` / `message_burst` | 100 / 1000 | a token bucket per connection (frames per second, burst); a connection over it is closed |
| `login_failures`, `login_window`, `login_lockout` | 5, 600 s, 300 s | `login_failures` failed logins for one name from one address (or 4× as many from one address) within the window lock it for the lockout. A locked login is refused before any hashing, with `-989` and an Info notice "Too many failed logins" (port clients) |
| `registrations_per_hour` | 20 | new accounts per address per hour; more are refused (`-991`, an Info notice) |
| (admin token) | as the logins | a wrong `token` in an admin command counts as a failed login of the name `<admin token>` from that address, so `login_failures` wrong tokens lock token admin from there for `login_lockout`. The token is compared in constant time, and a refused one is logged as `token <hidden>` |

**Password hashing review.**
- **Kept.** PBKDF2-HMAC-SHA-256 with a 16-byte random salt per account (`std::random_device`: the system's random source with MSVC and libstdc++), a 32-byte digest and a constant-time compare.
- **Changed.**
  - 120000 iterations by default (OWASP's 2023 figure for this hash is 600000; 120000 keeps a login's cost low on a small host and can be raised with `pbkdf2_iterations`);
  - the upgrade at login;
  - the dummy hash for unknown names (§6.2).
  - The account file keeps no password and is written atomically.
- **The open risk is the wire.** The port framing (§5.1) is not encrypted, so the password in AccountLogin (`+0x46` [32]) and AccountRegistration (`+0x4c` [32]) crosses in clear text, as it would in the original's Medius bodies without the SCE-RT encryption.
  - Until the transport gets TLS, a hosted server should be reached through a VPN or an encrypted tunnel, or kept to a trusted LAN.
  - Players should not reuse a password there ([ONLINE_DEPLOY.md](ONLINE_DEPLOY.md)).
  - Passwords are at most 31 characters (the field); the game's keyboard allows 15.

**Logs.** One line per event, to the console and the `log` file. `log_format=json` (`--log-format json`) writes each as one JSON object instead: `{"ts":"2026-…Z","level":"info|warn","event":"login","msg":"…"}`.
- `event` is the line's first word (`login`, `logout`, `account`, `game`, `join`, `chat`, `stats`, `result`, `limit`, `admin`, `policy`, `mods`, `conn`, …).
- `warn` marks the limits, the refusals and the denials.

### 6.11 The in-level UDP relay (132on2e) [P]

**Why.** The original's in-level traffic goes peer to peer from each joiner to the host's address (§3.3, host type 2). Two players behind home routers (NAT) cannot reach each other that way unless the host's port is forwarded (§6.12). The relay lets them play without a VPN: omega_server forwards the game's datagrams between the players of one world.

**Where it sits.** Below the LAN in-level path ([NET_INLEVEL.md](NET_INLEVEL.md), owned by the net agents): the game's `LanTransport` datagrams go unchanged inside a relay datagram. The game's socket factory wraps the online game's UDP socket in a `RelaySocket` (`src/port/app/online_relay_socket.*`): a send to a relay virtual address goes to the relay, and a relayed datagram is delivered as coming from the sender's virtual address, so the net core sees an ordinary peer. Nothing in `src/main/DME` or `lan_net_core.*` changes.

**Who gets it.** Only a port session that announced `cap::Relay` (bit 7) in its Hello, after its login, and only while the server's relay is on (`relay_port` ≠ 0). A PS2-kind session (`ClientKind::Original`) never gets a ticket, an endpoint, a RelayPeer or any relay datagram: `send_ext` gates every extension on the session kind and capabilities (`test_relay_server` checks it).

**Addressing.** Each endpoint gets a virtual IPv4 address in the RFC 2544 benchmark range `198.18.0.0/15` (never a real Internet host) and the fixed virtual port 47525. The ticket (`F070`) carries the relay's UDP port, the virtual address and a 16-byte random token over the session's authenticated TCP connection. The joiner learns the host's virtual address from `F071` RelayPeer, sent just before its JoinGame response.

**Wire** (`src/port/online/online_relay.*`, little endian). Every datagram starts with the magic `"ORL1"`, a kind byte, a flags byte (0) and a u16 code:

| Kind | Direction | Body |
|---|---|---|
| 1 Register | c → s | token: binds the token to the datagram's source address (sent again every 5 s, which also keeps the router's mapping open) |
| 2 Registered | s → c | the endpoint's virtual address |
| 3 Data | c → s | token, destination virtual address, payload (≤ 1400 bytes) |
| 4 DataFrom | s → c | source virtual address, payload |
| 5 Refused | s → c | code 1: an unknown token (its Register only; a Data with an unknown token is dropped silently) |

**Forwarding rules (`RelayCore`).**
- A Data is forwarded only between two endpoints of the **same world** (the TCP session's current game), so the relay cannot reach players outside the game.
- The rate is checked before anything else, so refused datagrams cost the sender: `relay_packet_rate` datagrams and `relay_byte_rate` payload bytes per second per endpoint (a one-second burst).
- An endpoint silent for `relay_idle` seconds must Register again before it receives; `relay_max_endpoints` caps the endpoints (more logins get no ticket).
- The endpoint closes with the TCP session (logout, kick, ban), logged with its counts.

**The connection order (the joiner, `online_relay`).**
1. `auto` (the default): the direct LAN join to the address omega_server hands over (the host's external endpoint when it is mapped, §6.12). When that join has no answer (the transport's join timeout) or cannot start, the join goes through the relay to the host's virtual address.
2. `force`: through the relay at once (the evidence run, §9.10).
3. `off`: never; the capability is not announced.

The host needs nothing: its socket is a `RelaySocket` too and answers the joiner's virtual address through the relay. The log says which path was taken: `online: in-level path: direct to the host` or `online: in-level path: through omega_server's relay (port-only)`, and the counters at the game's end (`online: relay counters: ...`).

**Server settings** (config keys, the command line `--relay-port`): `relay_port` (default 0: off), `relay_max_endpoints` 64, `relay_packet_rate` 200, `relay_byte_rate` 262144, `relay_idle` 60 s. The status is logged every 10 s while traffic changes (`relay: N endpoint(s) ...; X datagram(s) received, R register(s), F forwarded (B bytes); dropped: ...`), and the console's `relay` prints it with one line per endpoint. Deployment: [ONLINE_DEPLOY.md](ONLINE_DEPLOY.md) §2.3.

**Cost.** Every relayed datagram crosses the server twice (in and out). Before 132ln5h3, the evidence run's two players sent 3933 datagrams of 190715 payload bytes in about 45 s: about 44 datagrams and 2 KB per second per player. That traffic came mostly from LanDme's PORT-ONLY per-frame position channel 0x03. ln5h3 retired that channel in favour of the original's locomotion message (sent every 250 ms, and only when the player moved; NET_INLEVEL §4.14). The same run after the rebase forwarded 203 datagrams of 15777 bytes in about 40 s, with the scripted players mostly standing still. The earlier figure remains a safe upper bound for planning, so a small host carries many games.

### 6.12 The original's peer port, the host's game port and UPnP (132on2e)

**The original [D]** (scan of `SCUS_972.64`; the full table is in the 132on2e report):
- **The in-level peer UDP port is 3658 (`0x0E4A`)**, fixed, on the host and on the joiners. The DME init defaults put it in the init parameter `+0xc` (`002e9480`: `002e94b0` / `002e94b8`); the game's DME init `0042af00` passes the defaults unchanged (`0042af4c` / `0042af58`); `002df5d0` / `002df5e0` store it in the library's `u16 0x0058c0b0`.
- The socket opener `002df708` reads it (`002df738`) and opens rt_p2p (`00302698` → `00306e10` → the RT UDP socket init `0030af68`, which binds the port and reads it back). The host's create (`002e0c40` / `002e0dc0`, from `002ea788` ← `0042aab0`) and the joiner's P2P connect (`002e0760` / `002e08d4`) both call it. DME.cc also writes `0xe4a` directly (`00429710`) and so does the BOOT_AS_SERVER path (`00168d14`).
- The local NetAddressList at `0x00588070` holds an External (type 1) and an Internal (type 2) entry, both with port 3658 (`002df598` .. `002df600`). The joiner's P2P connect reads the two NetAddresses of the host (`002e0a48` .. `002e0aac`); a zero port becomes 3658.
- 3659 (`002e00d0`: the port + 1) is the DME's client-server connect port [I: only on the DME-server path]. 10075 (`002fd8f0`) is SCE-RT's message default, the MAS port.
- A port override global `u16 0x0058d178` (read at `002e6b84`, set by `002e6590` / `002e65d0` with no direct caller) is likely the external port [I].
- **No INI key** names a DME, peer or UDP port (the parser `00443260`'s keys are in §8.3; the `SFOLOBBY_*` tuning keys at `0x4c0720` .. `0x4c0af0` hold none either).
- **NAT.** No STUN or NAT-type code: the only NAT string is the UPnP action `GetNATRSIPStatus` (`0x4b0b40`). SCE-RT's **UPnP IGD client** is linked (`rt_upnp version: 1.01.0007` at `0x4af8b0`; the AddPortMapping UDP body `0x4b01b0`, sent by `0030e7c8`; pumped `0030d8b0` ← `0030ed28` ← `0030860c` in the rt_udp update `003085d8`). Whether retail turns it on is not decoded [U].
- **47525 / 47524 are PORT-ONLY** (the ELF has no `0xB9A5` immediate or data word): the LAN game's port and discovery port of [LAN_PLAY.md](LAN_PLAY.md).

**The port's host (PORT-ONLY behaviour on the original's port).**
- **`online_game_port`** (default 3658): the UDP port the online game's host opens. When it is taken (another game or program), the host logs it and uses a port the system picks; 0 always lets the system pick. The joiners' sockets are ephemeral, as before.
- **`online_upnp`** (default 1): when the game is hosted, a background thread asks the home router to forward that UDP port with UPnP IGD (`src/port/online/online_upnp.*`, the port's own implementation of UPnP Device Architecture 1.0, no third-party code): SSDP M-SEARCH for an InternetGatewayDevice, its description for the WANIPConnection / WANPPPConnection control URL, SOAP `AddPortMapping` (UDP, the same external port, else the next three; lease 0), `GetExternalIPAddress`. The mapping is removed (`DeletePortMapping`) when the game is left and at exit. A loopback socket (one machine) skips it. Each result is logged (`online: UPnP: ...`).
- **HostEndpoint** then carries the external port and address. The server hands the joiners the external port only when it sees the host at a public address (a host on the server's own network keeps its local port), and warns when the router's external address differs from the one it sees (a second NAT, for example carrier-grade NAT: the relay is the way then).
- **Since 132on2f** UPnP is the first of three methods (PCP and NAT-PMP follow it when it fails), and the player sees the path on screen: §6.13.

### 6.13 PCP and NAT-PMP, and the connection-path notice (132on2f) [P]

**The original [D].** `SCUS_972.64` holds no NAT-PMP or PCP client: it has no `NAT-PMP`, `natpmp`, `PCP` or `STUN` string. SCE-RT's `rt_upnp` (`rt_upnp version: 1.01.0007` at file offset `0x3af9b3`, address `0x4af8b0`) is its only port-mapping client (§6.12). Both methods below are PORT-ONLY.

**The chain** (`src/port/online/online_portmap.*`, the port's own code, no third-party library). When a game is hosted on a non-loopback socket, a background thread tries, in order:
1. **UPnP IGD** (§6.12).
2. **PCP** (RFC 6887): a 60-byte MAP request for UDP to the default gateway's port 5351 (the gateway from the IPv4 default route: Windows `GetBestRoute`, Linux `/proc/net/route`). It carries the client's address as an IPv4-mapped IPv6 address, a random 12-byte nonce, the game port as internal and suggested external port, and a lifetime of 7200 s. Retransmissions follow RFC 6886's 250 ms doubling, 4 sends.
3. **NAT-PMP** (RFC 6886): a gateway that speaks only NAT-PMP answers the PCP request with a version-0 "unsupported version" reply, which moves the chain on at once. Then come the NAT-PMP UDP map request (opcode 1) and the external-address request (opcode 0).

**Lifetime and removal.**
- PCP and NAT-PMP mappings are renewed at half the granted lifetime. The renewal is the same request again; PCP reuses the nonce.
- When the game is left or the program exits, they are deleted with lifetime 0. A mapping still in flight is deleted once it completes.
- UPnP's lease 0 needs no renewal.

**What is logged:**
- each step: `online: port mapping: PCP: asking the gateway G:5351 to map UDP 3658`, `... PCP: the gateway speaks only NAT-PMP ...`;
- the result: `online: port mapping: NAT-PMP: the gateway G forwards UDP 203.0.113.7:3658 to 192.168.1.20:3658 (lifetime 7200 s, renewed at half)`, or `online: port mapping failed (UPnP: ...; PCP: ...; NAT-PMP: ...); joiners outside this network need a manual port forward of UDP 3658 (the port-forward guide) or the relay`;
- the renewals and the removal.

`online_upnp=1` (default) turns the whole chain on; `0` turns it off. HostEndpoint carries the external port and address of whichever method mapped (§6.12's rule on the server side is unchanged).

**The connection-path notice (PORT-ONLY).**
- The player sees one line, shown through the original's text paths.
  - On the front end, it is the port's notice overlay (the LAN join notices' path, 480 frames).
  - In the level, it is the HUD ticker `00242b00`, re-posted at the level's first frame.
- The lines are:
  - `Connection: direct to the host` / `Connection: relay through omega_server` (the joiner, at the JoinGame acceptance);
  - `Connection: UPnP|PCP|NAT-PMP mapped ext port N` (the host, once mapped);
  - `Connection: port mapping failed - see the port-forward guide (UDP N)` (the host, also when a renewal fails);
  - `Connection: hosting on UDP N (port mapping off - see the port-forward guide)` / `(loopback - no port mapping)`.
- **Gating.** Only a port session that the server welcomed with `cap::HostEndpoint` gets a notice, i.e. one that sent the hello (§5.2). An original-kind session (no hello, as a PS2 sends) maps its port the same way but never shows or logs a notice. The notice is drawn locally: no new message goes to the server, so nothing new reaches a PS2-kind peer.
- **Test hook.** `--online-portmap-test pcp|natpmp|refuse|silent` (play only) gives the host an in-process fake PCP / NAT-PMP gateway on 127.0.0.1 (UPnP off). The loopback test can then run the chain.

**omega_server's health line.** The admin and console command `status` prints the server's name, its uptime, the connections (port / original), the players (logged in / in a game / admins), the games and their players, the accounts (banned), the failed-login locks, the statistics (records, results, unsaved), and the relay (UDP port, endpoints out of the maximum, datagrams received / forwarded / bytes / dropped) or `relay: off`. See [ONLINE_DEPLOY.md](ONLINE_DEPLOY.md) §6.

### 6.14 Durable stores, shutdown / restart and free ports (132on2g) [P]

**Crash safety** (`online_files.*`). Every store (accounts, statistics, policy, social) is written to `FILE.tmp`, which is flushed to the disk (`_commit` / `fsync`), then renamed over the file write-through (`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`; on POSIX `rename` and an `fsync` of the folder). A crash or power cut therefore leaves the old or the new file, and a completed save survives. At start, `load_or_recover` loads each store; a store that does not parse is moved aside to `FILE.corrupt-<unix time>` and the backups `FILE.bak.1` … are tried in turn, newest first. When none loads, the bad file is put back and the server refuses to start rather than start empty. A leftover `FILE.tmp` (a write cut short) is reported and removed. Every step is logged (`store FILE: ...`). The accounts and the social store are saved at each change; the statistics at most 30 s apart and at every stop.

**The log** (`RotatingLog`) rotates at `log_max_bytes` (default 10 MiB): `LOG` → `LOG.1` → … `LOG.<log_keep>` (default 5), the oldest dropped. The file is opened shared, so an operator can read it while the server writes.

**Shutdown and restart.** The console and admin commands `shutdown [now|SECONDS|30s|2m] [reason]`, `restart [...]` and `shutdown cancel` / `restart cancel`. The default delay is 60 s.
- Every logged-in player is warned at once and again at 60, 30, 10 and 5 s left (Notice `7` Shutdown, or a private ChatFwd for a session without notices, §5.3). A cancel is announced the same way.
- When it is due: each open game is closed with its result kept (§6.10), every player gets the final notice and is logged out, the statistics and the social store are saved, and the connections are closed (`lifecycle: N connection(s) closed`).
- **Shutdown** then ends the process (exit code 0). **Restart** is in-process: the sockets stay bound, the config file's keys, the stores and the policy are read again, and the log says `(restart N)`. A change of `bind`, `port` or `relay_port` needs a process restart.
- Ctrl+C, SIGTERM, a Windows service stop, the console's `quit`, `--run-seconds` and the end of `--parent-pid`'s process are a `shutdown now`.

**Free ports and the parent watch** (for tests and supervisors). `--port 0` and `--relay-port any` take ports the system picks; the log's `listening on IP:PORT` and `relay: UDP port IP:PORT` lines name them. `--parent-pid N` stops the server (a shutdown now) when process N ends. The test scripts use all three through `tools/online_server_common.ps1` (`Start-OmegaServer` / `Stop-OmegaServer`), so a run never collides with a server that is still listening on 10075 / 10077 and never leaves one behind. Each script ends its server with a graceful `shutdown now` through an admin token made for that run only, and fails if the server is still running.

**Running as a service.** `--service` (Windows: under the Service Control Manager), `--data-dir DIR` (the working folder), the systemd unit and the Dockerfile in `tools/deploy/`: [ONLINE_DEPLOY.md](ONLINE_DEPLOY.md) §5.

### 6.15 Contacts, recent players and the chat filter (132on2g)

**Contacts [D wire, P server].** The six contact messages of §3.7 on the original wire, the same for PS2 and port sessions:
- **214** lists the requester's contacts, each with its status: 0 offline, 2 in the lobby (lobby world 1, the server's name), 3 in a game (its world id and game name).
- **258** invites an account. The invitation is stored (at most 50 pending per invitee) and forwarded at once as **259** when the invitee is online; else the invitee's next **261** lists it. 68 answers Success, or AccountNotFound for an unknown or own account. Two agents that are already contacts get Success and nothing else.
- **261** lists the pending invitations not yet delivered in this login (NoResult with EndOfList when none).
- **260** answers one. Accepted (`+18 >= 0`): both become each other's contacts (at most 100 each). Declined: the invitation is dropped. PORT-ONLY: an inviter with the Notices capability is told the outcome (`X accepted your contact invitation`); an original inviter sees it in its next contact list.
- **65** removes a contact (one-sided): Success, or NoResult when it was not a contact.

**Recent players (PORT-ONLY, `cap::Social`).** Each JoinGame records every pair of players now in the game (both ways, with the time and the world), newest first, at most 20 per account. `F080` asks for them, and `F081` answers with each player's name, platform badge (when online), online flag and seconds since the game. `OnlineLobbyHost` asks once per login and logs them (`online: recent players (port-only): N[: names]`). Showing them on a screen waits for the CONTACTS screen's port (§9.12).

**The chat filter.** Masks listed words in lobby and game chat with `*`.
- Words: a built-in list of common English profanity stems (a word *starting* with one is masked, so "fucking" goes but "Scunthorpe" stays; a few short words are masked only whole, so "cockpit" stays). `chat_filter_words=FILE` replaces the list (a first line `+` keeps the built-in one too).
- `chat_filter=0|1` (default 1) is the server's default; the console's `filter on|off|test TEXT` changes it live or tries a text.
- Applied per **receiver**: each ChatFwd is masked for the players whose filter is on. The sender's own echo goes through TextFilter (§3.2), masked when the sender's filter is on. Both bodies keep the original layout, so the filter is the original server's TextFilter role and a PS2 session simply gets the server's default.
- PORT-ONLY: a port player's own choice (`online_chat_filter=0|1` in the port's settings, sent as `F082` after the login) overrides the server's default for that player. Unset, the server's default applies.

**The store.** `social_file=` (`--social`, default `omega_social.txt`), tab-separated lines `contact owner other`, `invite from to when`, `recent owner other when world`, written like the other stores (§6.14). The console's `contacts NAME` and `recent NAME` list one account's entries; `status` adds a `social:` line.

**PS2 sessions.** They get the contact messages (original wire, original sizes) and the filtered chat text, and never `F081`, `F030` or any other extension: `test_ps2_kind_gets_only_original_messages` and the 132on2g server tests check it (§9.12).

### 6.16 Anti-abuse and the server under load (132on2h) [P]

PORT-ONLY server policy; nothing on the wire changes. The keys, their defaults and the operator's view are in
[ONLINE_DEPLOY.md](ONLINE_DEPLOY.md) §4, §6 and §9; the load test in §12 there.

**Rate limits** (token buckets that refill continuously, kept per address and per account name, forgotten once
full again):
- **Login attempts.** `login_attempts_per_ip` (logins and sign-ups from one address per minute) and
  `login_attempts_per_account` (logins of one name from any address per minute). Over either, the request is
  answered PlayerNotPrivileged (the status ACNTLOGN's callback already handles as a refusal) before any password
  work, with a notice for a port client. The failed-login lockout of §6.10 still counts wrong passwords.
- **Chat.** `chat_per_minute` / `chat_burst` per player and `chat_per_minute_ip` per address. A line over the limit
  is not forwarded. The sender is told by a server line: an `ext::Notice` for a port client with `cap::Notices`,
  else a private ChatFwd from "omega_server" (account id 0), the original wire NETMESS shows (§9.8). So a PS2-kind
  session gets only original messages here too.
- **Flood disconnect.** `chat_flood_kick` dropped lines within a minute disconnect the player (a kick notice or
  ChatFwd first). That, and a connection closed by `message_rate` / `message_burst` (§6.10), is a flood disconnect.
  `flood_block_after` flood disconnects from one address within `flood_window` block it for `flood_block`: its new
  connections are closed on arrival and logged.

**Logging and operation.** Every refusal, drop, kick and block is an `abuse:` log line (`warn` level in JSON). The
console's `limits` shows the limits, locks, blocks and counters; `limits clear` resets them. `status` adds
`abuse:`, `tick:` (the loop's work per pass), `process:` (CPU and memory) and `password work` lines.

**The server under load.** `omega_server load` (a headless simulator of N port and original-kind clients) found four
hot spots, all fixed (ONLINE_DEPLOY.md §12): PBKDF2 on the server loop (now on `password_threads` workers, the answer
sent when the digest is ready, a second login of the connection meanwhile refused with PlayerNotPrivileged); the
PBKDF2's own cost (the HMAC pads hashed once; the same digests); a store write per sign-up and join (now at most
once a second and at shutdown; a crash can lose the last second's sign-ups, never corrupt a file); and the roster
broadcast per login (now once per loop pass). The socket wait is WSAPoll / poll (no FD_SETSIZE cap of 64 on Windows)
with a SOMAXCONN backlog.

## 7. Cross-platform badges [P]

The client reports its platform in Hello:

| Platform | Badge |
|---|---|
| pc | PC |
| vita | VITA |
| ps4 | PS4 |
| ps5 | PS5 |
| switch | NSW |
| ps2 | PS2 |
| unknown | ? |

- **Who sees them.** The server stores the platform per session and sends it with each player in the Roster (lobby and in-game player lists) and with chat senders. Only sessions with the Roster capability receive them. The Medius bodies (PlayerList, ChatFwd, GameList) always carry the plain name.
- **Drawing.** The client draws the short text badge in the game's GUI font next to a player name wherever the original shows player names online: the JOINMIS rows, the lobby and game player lists, chat. These are port-made text badges, not platform logos. (132on2c) `OnlineLobbyHost::shown_name` adds "[PC] " to the names JOINMIS shows (the game rows' host name, the room's player list, the chat senders) from the Roster, only when the badge fits the original's field (the game name's `%32s`, the chat window's 15); else the name stays plain.
- **The network roster (134p5n3, PORT-ONLY).** With the setting on, the in-level roster GuiEquipmentSetup (EQSETUP, `002a2f00`) also shows the tag before each agent name ("[PS5] zach"), on port clients only: `GuiHost::es_platform_tag(i)` (default: none) -> play_main -> `FrontendApp::online_platform_tag` -> `OnlineLobbyHost::platform_tag`, which matches the agent name (the account name the login used) against the lobby's Roster, ASCII case ignored; this client's own name takes its own platform. The tag goes into the same name text through the game's own `0041beb0` text path; the widgets and the rank / status columns are unchanged. Nothing new is sent to anyone (the Roster is the lobby's, already received); a PS2 never receives anything for it. LAN games, a name the Roster does not hold, or the setting off show the original's name alone.
- **Hiding.** `online_platform_badges=0` hides them; off is the default (134ui1). 134p5n3: the Port Settings page's MEDIA page has a PLATFORM TAGS row for it (read at the next start).
- **Today.** Only PC exists. The server unit test covers mixed platforms.

### 7.1 What the server can know of a player's platform (134web1) [D] [P]

The web admin page (ONLINE_DEPLOY.md §14) shows a platform per connection. It shows only what the server is told.

**Original sessions (the SCE-RT listener, §8.4).** The original login data was
checked against the decoded code; none of it tells a real PS2 from PCSX2:
- the RT connect (`0x002fea88`): the client version 1.8.132 (`rt_msg_client_get_client_version 0x003017f8`, a
  library constant), the target, the software id 10411 (`KM_GetSoftwareID`, the AppID word at `00497e50`), a 64-byte
  signature (zeros without a key) and the connect data. Those are constants of the disc;
- with security on, the RSA pair is made per session (`KM_GenerateRSAKeyPair`), so it is random, not a console id;
- DNAS, the only console-bound proof the original had, is off on the tested path (`useDnas` 0, §8.3), and
  `SFOLobby_Authenticate 0x0044d510` then signs the placeholder password `"*******…"` itself;
- the Medius messages carry the session's own data (the MessageID, ConnectionClass 1, the account name and password the
  player typed, the localization, GetMyIP's request);
- the network adapter's MAC address is an Ethernet field: it never reaches a TCP server.

The hardware probe uses RT `MemoryPoke` (`0x1e`) and `CheatQuery` (`0x1d`) on two deterministic hardware behaviors:
- **`VIF0_MARK` (`0x10003830`):** mapped uncached/writable in user mode (`TLB[3] Lo1`). On real PS2 silicon,
  `VIF0_MARK` is a 16-bit register (`MARK[15:0]`) whose upper 16 bits (`16..31`) are hardwired to `0`; on PCSX2,
  `vifWrite32<0>` stores all 32 bits into `eeHw[0x3830]` and `vifRead32<0>` returns all 32 bits (`0x50430000`).
  Because `0x10003830` is uncached hardware register space, it is unaffected by `FlushCache(0)` or D-Cache eviction.
- **`ROMDIR` (`0x1FC02700`) -> `ROMVER`:** locates the `ROMVER` entry inside `rom0:` and reads its 14-byte version
  string (`0210...` on PS3 backwards-compatibility firmware). A fresh login does not inherit a previous device label.
Differences that exist below the application data are not used: in PCSX2's "Sockets"
network mode the host system opens the TCP connection itself, while a real PS2 (and PCSX2's pcap / TAP mode) uses the
console's own TCP/IP stack, so a TCP fingerprint (TTL, window, options) could hint at an emulator [U]. That is a guess
about a stack, not something the game says, and the server does not do it.

**Port sessions: the Hello.** The platform byte has been in the Hello since 132on1, but `this_platform()` tested
`OMEGA_PLATFORM_VITA` / `OMEGA_PLATFORM_PS5`, which no toolchain defines. The Vita build defines `__vita__` and the PS5
build `OMEGA_PS5`, so every target reported `pc`. 134web1:
- `this_platform()` now tests `__vita__` and `OMEGA_PS5`;
- the Hello carries the optional `os` string (§5.2) from `this_platform_os()`: `windows` (`_WIN32`), `linux`
  (`__linux__`), `macos`, `vita` (`__vita__`), `ps5` (`OMEGA_PS5`). `OnlineClient::hello` fills it, so every target
  sends its own value from its own build; each platform stays its own native target, and only this string differs.

| Hello | The page shows |
|---|---|
| none (an original session) | PS2 (hardware), PCSX2, PS3 (BC), or Original disc (platform unknown) |
| a port client before 134web1 (no `os`; its `pc` byte cannot be trusted) or no Hello | port (unknown) |
| `os` windows / linux / macos | PC (Windows) / PC (Linux) / PC (macOS) |
| `os` vita | PS Vita |
| `os` ps5 | PS5 |

The `os` string is at most 16 characters of `[A-Za-z0-9._-]`; anything else is dropped (the Hello still counts). The
Roster's badge (above) still uses the platform byte. Tests: `test_hello_platform_field` (an older Hello decodes with no
`os`, the new one round trips, an older server reads the same first 15 bytes, a malformed `os` is dropped) and the
JSON test (the labels of a Windows client, an older client, a Vita client and an original session).

## 8. PS2 (and PCSX2) clients

### 8.1 Client kind and negotiation

- **Client kind.** Every server session has a kind:
  - **Port:** the port's framing with a Hello;
  - **Original:** the PS2 game on hardware or PCSX2, through the original-wire layer of §8.3.
- **Capabilities.** Port extensions are negotiated: the port client announces its capabilities in Hello. The server sends an extension only when the session is Port, said Hello and announced that capability (`Conn::has`).
- **Original sessions** receive exactly the original message set and formats:
  - no Roster, badges, Notice, CheatPolicy or HostEndpoint;
  - no added fields in any Medius body.
  - Port clients see them as platform **ps2** with the PS2 badge.
- **Test.** `online_server_tests.cpp` proves an Original session receives no extension frame across login, lobby, games, chat, bans and broadcasts.
- **Test (132on2c), `test_ps2_kind_gets_only_original_messages`.** A port PC host, an Original (PS2) session and a port Vita session play the whole lobby: the host protects its game (GamePassword) and runs an admin command; the PS2 session tries every port-only request (Hello, AdminCommand, GamePassword, HostEndpoint: each ignored, nothing kicked, the password unchanged), then chats both ways (and is whispered), filters text, lists players and games, reads the game info and is refused the join with `-978`; the console broadcasts, turns cheats off and changes the policy. Every frame the PS2 session gets is a message the original registers (`< 0xF000`), at exactly its original body size, with no platform badge text, and its player names and chat senders are the plain names. Meanwhile the port clients do get the Roster with the PS2 badge, the notices, the admin reply and the cheat policy.

### 8.2 Mixed games (the simplest faithful rule)

- A game may mix PS2 and port players.
- While any Original-kind player is in it, the game runs under the original rules:
  - `allow_cheats` is pushed as 0 to its port players;
  - port-only gameplay extras are off (CPU partners are offline only anyway).
- When the PS2 player leaves, the setting returns to the server value.
- No game is hidden from PS2 lists, so PS2 players see every game the original would show.

### 8.3 What a real PS2 / PCSX2 needs to reach omega_server [U unless an address is given]

**What the disc says [D] (132on2d).** `SFO_GAME.INI` (the disc's root), section `[SFO LOBBY SETTINGS]`:
- `MAS_DNS=syphonfilter-prod.pdonline.scea.com`, under the comment "; Final Production server(s) - KEY(10411)";
- `MAS_PORT=10075`, the port omega_server listens on by default;
- `MUIS_SKIP=1`: no universe server, so the client goes straight to the MAS;
- `DEFAULT_LOBBY_NAME=MediusLobby`, `MAX_CHAT=8`, `LOBBY_DISABLE_HEADSETS=1`.

The executable holds no host name of its own. Its AppID word at `00497e50` is 10411 (`0x28ab`), the INI comment's KEY. DNAS is the IRX `cdrom0:\IRX\DNAS280.IMG;1`, the "Pre DNAS" / "Post DNAS" steps, `ERROR_DNAS_FAILED` and the DNASLOGO screen. The network layer is SCE-RT (`rt_msg_client.c`, `rt_udp.c`, `rt_p2p.c`, `DmeMessage.c`, 2004 headers).

**The plan, in order (documented, not built; PCSX2 is not driven).**

1. **DNAS.** The original refuses to go online without passing DNAS, and Sony's DNAS servers are gone. Options:
   - a patched ELF that skips the DNAS step in ONLINECN (the `dnas_logo` state; the error is `ERROR_DNAS_FAILED` 6), the same place the port's labelled bypass sits (§6.6);
   - a PCSX2 patch (pnach) that does the same;
   - the replacement DNAS answers some community servers use.
2. **Server address.**
   - The game reads `MAS_IP` / `MAS_PORT` / `MAS_DNS` and `MUIS_IP` / `MUIS_PORT` / `MUIS_DNS` / `MUIS_SKIP` from its settings (`00443260`); the disc's INI sets the values above.
   - **A DNS redirect** is enough, since the INI names the server: the PS2's network configuration (or PCSX2's DEV9 DNS / hosts override) uses a resolver that answers `syphonfilter-prod.pdonline.scea.com` with the omega_server host's address. The port stays 10075.
   - The other route is a patched INI on a rebuilt disc image, with `MAS_IP=` (its use by `00443260` is [D]; the precedence of IP over DNS is [U]).
   - `MUIS_SKIP=1` already skips the universe server, so no MUIS answer is needed [D: the key and its value; its effect is not decoded].
3. **`public_ip`.** The login reply's ConnectInfo carries the server address (§3.3) and the original moves to it (the MAS → MLS move, `0044ce60`). omega_server writes `public_ip` there, so it must be an address the PS2 reaches (not 127.0.0.1).
4. **The original wire.**
   - The PS2 talks SCE-RT: the RT connect handshake, then RT-framed Medius messages, encrypted. In the SDK, RSA for the key exchange and RC4 for the stream [U].
   - The game's own key material is in the executable around the SCE-RT layer (`Net_SendLocked 0x002ea0a0` and the connect code); it is not extracted yet.
   - The server side is reproducible: community Medius servers exist for other titles [U].
   - In omega_server it becomes a second transport, an original-wire layer: SCE-RT decode → the same core with `ClientKind::Original`. The core is ready for it (§8.1).
   - **The port.** The port framing (§5.1) also listens on 10075. Either the original-wire layer gets its own port and the DNS-redirected PS2 is pointed at it (the INI's `MAS_PORT` cannot change without a rebuilt image), or the listener tells the two apart by the first bytes (an SCE-RT connect against the port's `[u32 length][u16 0xF001]` Hello) [U]. The simplest deployment runs the port framing on another port (`--port`) and leaves 10075 to the PS2 layer.
5. **Ids.** The wire ids may differ from the registration indices of §3 (the registration index is local to this executable). The original-wire layer maps them.
6. **Title / application id.** The AppID 10411 at `00497e50` [D: the word; its use in the connect is not decoded] and the region (SCUS-97264, NTSC-U). The server checks nothing here today.
7. **Statistics.** A PS2's AccountUpdateStats, PlayerReport and WorldReport are the original messages (§3.6, §6.10); the server keeps them like a port client's.
8. **In-level traffic.** The PS2's DME connects peer to peer to the host address the server hands over, on the original's port 3658 (§6.12). A PS2 joining a PC host needs the PC's net core to speak the original DME wire (ln5's layer). The relay (§6.11) is port-only: a PS2 has no relay socket and is never offered it, so a PS2 behind NAT needs the host's 3658 forwarded (UPnP or by hand).

**Status:** research only. The PC client is the priority. Optional later evidence: a hidden PCSX2 run reaching the login.

**133on1 additions [D].**
- **DNAS off without a Sony binary.** ONLINECN's network start `0029daf0` calls `SFOLobby_StartNetwork(net, arg, 1)`
  (`jal 0044bab0` at `0029dc10`, delay slot `0029dc14` = `24060001`, `li a2, 1`). The third argument is `useDnas`:
  with 0, `SFOLobby_StartNetwork` skips `SFOLobby_ConfigVerifyDNAS` `0044b7a0`, and `SFOLobby_Authenticate`
  `0044d510` signs the placeholder password itself (`MediusDnasSignature` with `"*******…"`). A PCSX2 patch file for
  SCUS-97264 therefore needs one word: `patch=1,EE,0029dc14,word,24060000`. Nothing of DNAS (no DNAS280.IMG, no keys)
  is needed or distributed; the line is the user's to add to their own PCSX2 `patches` folder.
- **The RT encryption.** The INI key `DISABLE_SECURITY` (`SFOLobby_ParseConfigFile` `00443bf0`, session `+23d6`)
  makes `SFOLobby_InitializeMediusBare` `00452cd0` skip `KM_GenerateRSAKeyPair` and pass no key buffer to `NetInitialize`
  (`req.f8 = +23d6 ? 0 : &keys`). The disc's INI does not set it, so a retail client encrypts; a second patch of the
  flag's load (or the server's RSA / RC4 side) is needed. The flag's effect inside the RT connect is not decoded.
- **What the original client speaks first.** The connect order is MAS connect (`0044d200`), SessionBegin, the session
  key, the DNAS signature, GetMyIP (`0044c620`), then SetLocalizationParams (163, §3.7) and the policies. The clan,
  contact and server events arrive as RT message 28 (§3.7), which omega_server can now send.
- **The attempt.** PCSX2 2.8.2 (portable, BIOS `scph39001`) and the ISO are available. The run was not made in 133on1:
  omega_server still has no SCE-RT transport (the RT connect handshake, the RT framing of the Medius messages with
  their wire class / type ids, and the RSA / RC4 exchange), so the original client could not pass the TCP connect, and
  reaching ONLINECN needs pad input, which the existing PCSX2 tools (`local/pine/drive.py`) send by focusing the
  emulator window with `SendInput`: that takes over the user's desktop, which the run rules forbid. The next steps, in
  order: (1) a PINE-driven pad (write the game's pad buffer each frame) so a hidden or minimised PCSX2 can be driven;
  (2) a raw TCP capture on 10075 behind the DEV9 hosts override `syphonfilter-prod.pdonline.scea.com` → the server, to
  record the RT connect bytes; (3) the RT transport in omega_server as the `ClientKind::Original` front, starting with
  `DISABLE_SECURITY` patched on; (4) the clan / contact / chat flows of §3.7 against it.

### 8.4 The original-client listener and the PCSX2 test (133on1) [D] [P]

**The SCE-RT layer, from the matched decomp** (`src/port/online/online_rt.*`, PORT-ONLY server side of an original
wire):
- **Framing.** `[u8 type][u16 length LE][payload]` (`rt_msg_client_set_header` `003009c8`, `rt_msg_set_u2byte`
  `00301988`). Type bit 7 = encrypted: a u32 hash, then `KM_Decrypt` (`rt_msg_client_process_message` `002ff4d8`).
- **Client connect** (`rt_msg_client_update_comm_wait` `002fdc60`). With an encryption key the client first sends
  type `0x12`, its 64-byte public key (`002fe8d8`); without one, type `0x00` (TCP) built by `002fea88`: u8 1, u8 8,
  u8 `0x84` (`rt_msg_client_get_client_version` `003017f8`), u16 the target, u32 `KM_GetSoftwareID`, 64 signature
  bytes (zeros without a key), the connect data.
- **Server answers** (`002ff868`, `002ffd70`). Type 7 accept: b0 (non-zero), b1 (>= 7: `rt_msg_client_is_server_compatible`
  `003017b0`), b2, u16 the client's index (`KM_SetLocalClientID`), u16 n, 16 key bytes; type 6 reject (b0 b1 b2, a
  reason byte, n, key); type 26 complete (u16) puts the connection in state 8, where app messages flow.
- **App messages.** Client to server: type `0x0b` (`rt_msg_client_isend_target` `002fd180`, target 0xffff; types 3 / 2
  carry a u16 target first). Server to client: type 10 (`00300068`). Payload: u8 channel, u8 sub-type, struct
  (`NetSendMessageByTCP` `002de280`, `NetISendMessage` `002de398`). The Medius library sends
  `NetSendMessage(0x40, connection, 0xffff, 1, index, size, struct)`: channel 1 and the registration index of §3.1
  (`rt_parse_register` `00305998` numbers the registrations per class), so the ids of §3 are the wire sub-types.
- **Open points [U].** NetISendMessage refuses a sub-type of 0x100 or more, yet the registrations go past 255 (258–262
  for the contacts): how those are sent is not decoded, and the listener does not send them. Payloads of 0x1ff bytes
  or more are split by the client into 0x1ea-byte chunks with a 0x14-byte header; the receive side of that is not
  decoded, so the listener sends GetAnnouncementsResponse (0x40c) whole. The RT echo the client expects within
  35 s in state 8 (`rt_msg_client_update_connection` `002fdae8`) is not decoded; the client's own traffic (the
  room's PlayerList each second) keeps the connection alive in the lobby.
- **The server.** `omega_server --original-port N` (or `original_port=` in the config; `any` / 0 picks a port) opens a
  second TCP listener. Each connection is an RtSession: the connect is accepted (7, then 26), each Medius request goes
  to the same OmegaServer core as a `ClientKind::Original` session (no extension ever reaches it, §8.1), and each
  answer is re-wrapped as type 10; the system messages of §3.7 go as type 28. Every RT message in and out is logged
  (`rt conn N -> ...`, `<- Medius ...`). An original login's ConnectInfo names the original port, and the move to the
  MLS connection (`0044ce60`) is resumed by its SessionKey: a new original connection whose request carries the key
  of a login closed in the last 120 s takes that login over.
- **Encryption.** The listener has none. The retail INI does not set `DISABLE_SECURITY`; the patch file below sets it,
  so the client has no key and connects with type 0. A client that sends type `0x12` is told so in the log and closed.
- **Tests.** The core test `test_original_wire` (the connect split across reads, accept / complete, app types 0x0b
  and 3, an encrypted message dropped, the key message refused, the server-side wrapping, the over-255 id, a fuzz of
  the session, the MAS -> MLS resume and the original port in the ConnectInfo). A loopback smoke
  (`out/133on1/batch2`): a socket client sends the connect and SessionBegin and receives 7, 26 and
  SessionBeginResponse (status 0, a session key) through `--original-port`.

**PCSX2 (prepared, not driven).** `tools/run_pcsx2_original.ps1` uses only the repository's own portable copy
`local\pcsx2` (never another installation): it installs `tools/pcsx2/SCUS-97264_D5605611.pnach` (DNAS off:
`0029dc14` = `24060000`; DISABLE_SECURITY on: `00444a4c`, `00452d44`, `00452d64`, `00452ee8` = `24020001`), turns
patches on and cheats off, enables DEV9 with the Sockets backend, PCSX2's DHCP and internal DNS with the host override
`syphonfilter-prod.pdonline.scea.com` -> the server address, gives PINE its own slot (28137), starts omega_server
(`--original-port 10075`, the port framing on 10080, `public_ip` = the address) and boots the ISO. A minimised boot
logged `Found 1 game patches in ...\SCUS-97264_D5605611.pnach`, `5 game patches are active`, DEV9 open. The game
was not driven: pad input needs a focused window (forbidden here), and no input recording or savestate reaches
ONLINECN; PINE reads and writes memory only.

**Steps for a person at the PC** (omega_server logs everything in `local\pcsx2_original_<time>\server.log`):
1. Build (`tools\build_native.ps1 -Configuration Release`), then run
   `powershell -ExecutionPolicy Bypass -File tools\run_pcsx2_original.ps1` (add `-Address <this PC's LAN IP>` if
   PCSX2's Sockets backend does not reach 127.0.0.137). PCSX2 opens with the disc.
2. In PCSX2, Settings -> Network & HDD: check that Ethernet is on (Sockets), DNS 1 is Internal and the Hosts list
   has `syphonfilter-prod.pdonline.scea.com` -> the address. Settings -> Game Properties -> Patches shows the
   omega_server patch file active.
3. In the game: title -> a saved or new agent -> ONLINE. If the memory card has no PS2 network configuration, the game
   offers its network setup (the disc's NETGUI): create one with "Network Adaptor (Ethernet)", automatic (DHCP)
   address and automatic DNS, and save it. The DNAS logo step is skipped by the patch.
4. Expected next: the usage policy, privacy policy and announcements pages (the server's texts), then ACNTLOGN:
   create an account and log in, CMDCENTR online, JOINMIS (the room, chat), CONTACTS, AGENTCEL (create a cell),
   MSNSETUP (create a game). Each step is a `rt conn ... -> Medius <id>` / `<- Medius <id>` pair in the log.
5. Close PCSX2: the script stops omega_server and prints an RT summary. Send `server.log` (and PCSX2's
   `local\pcsx2\logs\emulog.txt`) back: the first unanswered or failing message names the next gap.
- If the log shows `type 0x12` (the RSA key) the patch file was not applied; if it shows no `rt conn` at all, the
  DNS override did not reach the server (check `EthLogDNS` in emulog.txt).

### 8.5 The first PCSX2 run and the original connect / region list (134on4) [D] [P]

**What happened (coordinator's run, 2026-11-01, `--original-port`).** The retail disc reached omega_server: the RT connect
(client version 1.8.132, target 1, software id 10411) was accepted (7, 26), then the client sent one app message,
`0b 1e 00 | 01 03 | 31 00 .. 01 00 00 00`, which the server logged as "unhandled Medius id 3", sent RT type 5 (`a5`)
every 15 s, and after the reply timeout closed with RT type 1; the game showed "Failed to Get Region List".

**Message ids on the original wire [D].** `RegisterPackets 0x0046e790` calls `rt_parse_register 0x00305998` 270 times,
each with a class: 253 entries of class 1, then 17 of class 4. `rt_parse_register` numbers the entries **per class**
(`D_004912F4[type]++`), and each API sends `NetSendMessage(0x40, conn, 0xffff, class, index, size, struct)`, which
`NetSendMessageByTCP 0x002de280` writes as `[u8 class][u8 index][struct]`. So:
- §3's ids are the global registration ordinal. For class 1 (0..252) that ordinal **is** the wire sub-type (§8.4's
  statement holds there). A class-4 entry k goes as channel 4, sub-type k; the port names it 253 + k
  (`mid::kClass4Base`): CreateChannel 253 = (4, 0), the contacts 258..262 = (4, 5..9), DnasSignature 263 = (4, 10).
  `online_rt.cpp` maps both ways; §8.4's "ids over 255 are not sent" is resolved.
- **Id 3 is SessionBegin** (`MediusSessionBegin 0x00469000`, slot `0x005984f0` = registration 3; request 0x1c bytes:
  MessageID "1", ConnectionClass 1 at `+0x18`, `SFOLobby_SessionBeginRequest 0x0044cbe0`). Its response is 4
  (`0x0046c8b0`, 0x30 bytes): status `+0x18` (the request fails unless 0), SessionKey[17] `+0x1c`, kept for
  `MediusGetMySessionKey` and put in every later request.
- **§3.2's "SessionBegin 27 / 28" is GetMyIP** (`MediusGetMyIP 0x0046af60`, slot `0x00598660` = registration 27;
  `SFOLobby_GetMyIP 0x0044c620`; `SFOLobby_Callback_GetMyIP 0x00446d00` copies the response's `+0x15` text to
  `myIp +0x2429` when status `+0x2c` is 0, and `SFOLobby_GetMyIP` fails on an empty address). The port's own client
  keeps using 27 as its session start (PORT-ONLY, unchanged); an original session that ran the real SessionBegin gets
  27 answered as GetMyIP with the address the server sees.
- **JoinGame:** `MediusJoinGame 0x00469c10` sends slot `0x0059857c` = registration **243**
  (`JoinGameRequestHandler`, registered late), not 35 (`JoinGameRequestHandler0`); the response is 36. omega_server
  serves both ids. CreateGame (253) is `MediusCreateChannel` (class 4 entry 0, 0x94 bytes, response 34
  CreateChannelResponse), as §3.2 already has it.

**"Failed to Get Region List" [D].** ONLINECN's `GuiOnlineConnect_DnasRetry 0x0029d390` calls
`SFOLobby_ConnectUniverse 0x00442b50` = `SFOLobby_Authenticate 0x0044d510`, then `SFOLobby_ServerMuisGetRegionList
0x00442d80`; either failing is that message. In order:

| Step | Request (id, size) | Answer (id, size): fields |
|---|---|---|
| MAS connect | RT 0 (73 bytes) | RT 7, RT 26 |
| SessionBegin | 3, 0x1c | 4, 0x30: status +18, SessionKey +1c |
| DnasSignature | class 4 entry 10 (263), 0x50 | none (the client does not wait) |
| GetMyIP | 27, 0x26 (SessionKey +15) | 28, 0x30: address text +15, status +2c |
| SetLocalizationParams | 163, 0x30 (+28 encoding 2, +2c language) | 164, 0x1c: status +18 |
| GetLocations ("region list") | 140, 0x26 | 141, 0x64 per row: LocationID +18, LocationName[64] +1c, status +5c (row kept when 0; the request fails when the last row's is negative), EndOfList +60 |
| PickLocation (`SFOLobby_RegionSelect 0x00442840`) | 142, 0x2c (LocationID +28) | 143, 0x1c: status +18 (only waited for) |
| announcements, usage / privacy policy | 75 / 71 (§3.2) | 77 / 72 |
| AccountRegistration / AccountLogin | 9 / 7 | 10 / 8 (ConnectInfo §3.3) |
| MLS move (`0x0044ce60`) | new RT connect, then UpdateUserState 73, 0x18 (SessionKey **+0**, state 1 +14) | none |
| GetAgentDetails etc. | PlayerInfo 49, GetMyClans 124, AccountUpdateStats 17, GetClanMemberList_ExtraInfo 218 | 50, 125, 18, 219 |

After the list, `GuiOnlineConnect_DnasRetry` picks the agent's saved lobby (`Find_D390`: the profile's LocationID
and name) or shows the lobby screen to pick one (with `directAuth`, `SFOLobby_ServerSelect` does nothing).
omega_server lists one lobby, LocationID 1 named `server_name` (PORT-ONLY content).

**The RT keep-alive [D].** In state 8 `rt_msg_client_update_send 0x002fddf0` queues RT type 5 with the byte `0xa5`
every channel `+0x30` ms (15 s) and counts it (`+0x3c`); the client's type-5 handler (`rt_msg_client_process_message
0x002ff4d8`, jump table `0x004af4f0`, entry 5 -> `0x002ff760`) only decrements that count. `rt_msg_client_update_connection
0x002fdae8` fails the connection (0x19) when nothing at all was received for 35 s (the receive timer restarts on
every received byte, `0x00300d68`). omega_server answers each type 5 with type 5 and the same byte. RT type 1 from
the client is its disconnect; the session closes.

**The MAS -> MLS move, live [P].** The MLS connection's first request (UpdateUserState) carries the key at `+0`, and
the MAS socket may still be open when it arrives: a login moves to the new connection by the key whether the old one
is open or closed (§8.4's 120 s rule still covers the closed case).

**omega_server (134on4).** `on_medius_session_begin`, `on_get_my_ip`, `on_session_end` (5 -> 6), `on_update_user_state`,
`on_get_locations`, `on_pick_location`, the DnasSignature post logged (PORT-ONLY: not checked), 243 as JoinGame; the
RT layer's class-4 mapping, the echo and the disconnect. Test `test_original_connect_flow` builds every request of
the table above as bytes from the decomp's layouts, starting from the exact bytes of the PCSX2 log.

**Next gap [D, not served].** The lobby rooms are Medius channels: `SFOLobby_JoinMissionChannel 0x00452b40` runs
FindWorldByName (55, 0x6c: room name +0x26, +0x68 = 1; answer 56 into `+0x1b3c`, EndOfList `+0x1bc8`, "not found" when
`+0x1b54` is 1), else CreateChannel (253 = class 4 entry 0, 0x94; answer 34) and JoinChannel (37, 0x4c: channel id
+0x28; answer 38: status `+0x9c8`, a ConnectInfo `+0x9cc`, 0x9c bytes), then **another connection move** (MediusDisconnect,
MediusConnect to that ConnectInfo, UpdateUserState 1) and ChannelInfo (53, 0x2c -> 54, 0x64). omega_server answers
253 as the port's game create (§9.4) and has no FindWorldByName / JoinChannel / ChannelInfo for an original client
yet: the next PCSX2 log will show it at CMDCENTR / JOINMIS.

### 8.6 The lobby channels and what follows (134on4 batch 2) [D] [P]

**The second PCSX2 run (main 3e0ae841).** Everything through the login and the MLS move worked (policies, the 1 KB
announcement sent whole, account creation, 49 / 124 / 17, 261 / 100). Then "Failed to login: Unable to login to the
lobby at this time": FindWorldByName 55 was unhandled, the original's 253 was taken as the port's game create, and
JoinChannel 37 was unhandled.

**The lobby is a Medius channel [D].** After the MLS move `func_00442750` (lobby state 9 -> 4) runs, with
D_00585F90 rooms per lobby, `func_004526d0(lobby, "MediusLobby_%d")` (the lobby name `+0x23b5` from DEFAULT_LOBBY_NAME
and the LocationID `+0x1f38`; `"%s_%d"` at `0x004c0598`):
1. FindWorldByName (55, 0x6c: MessageID "", SessionKey `+0x15`, the name `+0x26`, `+0x68` = 1). Each 0x90 answer
   (56, handler `0x0046ce78`) goes to `func_00452a70`: a row with status `+0x18` 0 has its WorldName `+0x48`
   "<prefix>_<n>:" filed by n into the room table with its world id `+0x44`; EndOfList `+0x8c` ends the wait.
2. The first free room number: CreateChannel `"MediusLobby_1_0:"` (253 = class 4 entry 0, 0x94: ApplicationID
   `+0x28`, MaxPlayers `+0x2c`, LobbyName `+0x30`, LobbyPassword `+0x70`; answer 34 CreateChannelResponse, 0x20:
   status `+0x18` must be 0, the new world id `+0x1c`), else the room's id.
3. JoinChannel (37, 0x4c: the world id `+0x28`, LobbyPassword `+0x2c`; retried D_00497910 times). The answer (38,
   0xb8) gives status `+0x18` (must be 0) and a ConnectInfo `+0x1c`. **Then the client moves again**: MediusDisconnect,
   MediusConnect to that ConnectInfo, UpdateUserState 1 (73), and ChannelInfo (53, 0x2c: the id `+0x28`; 54, 0x64:
   LobbyName `+0x1c`, ActivePlayerCount `+0x5c`, MaxPlayers `+0x60`).
- The same three calls make the mission rooms (`SFOLobby_CheckMissionLobby 0x00442510`: `"%s_%d"` with
  `func_004526d0`, or `"%s_%d_0:"` with `SFOLobby_JoinMissionChannel 0x00452b40` = SFOLobby_FindChannel (exact name;
  "found" unless the last row's status is 1), CreateChannel / JoinChannel, or `SFOLobby_HandleOverflowJoinChannel
  0x00451be0`, which takes the next "_n:" room while ChannelInfo shows MaxPlayers - Active <= 0) and the agency-cell
  room (`func_0044b420`).
- **MediusNoResult is 1 in this SDK**: SFOLobby_FindChannel tests the last row's status against 1, and
  SFOLobby_Callback_GetLocations compiles to the same test. (The port's game list uses 10; any nonzero skips a row
  there.)
- The room's PlayerList (220) carries the channel id at `+0x18` (lobby `+0x1eac`, set by SFOLobby_JoinChannel).
- `SFOLobby_FilterGameListByMyMission 0x0044e1a0` sends two SetGameListFilter (78, 0x34: field `+0x28`, comparison
  `+0x2c`, value `+0x30`; field 4 == the mission, field 7 == 1) and waits for neither; the answer is 79 (0x1c).

**omega_server for original sessions [P].** CreateChannel creates a channel (the port client's 253 is still its
game create, PORT-ONLY); FindWorldByName matches the exact name or "<name>_<digits>:" (PORT-ONLY rule: the server's
own match is not in the client); JoinChannel answers the ConnectInfo (public_ip, the original port, the channel id,
the SessionKey) and remembers the channel per account, so the move (resumed by the SessionKey) keeps it; ChannelInfo
counts the live members; a full channel (MaxPlayers) is refused (-985) so HandleOverflowJoinChannel goes on;
SetGameListFilter is answered and every game is still sent. Room chat (59, type 0) from an original stays in its
channel, and its PlayerList lists its channel; port sessions have no channels and sit in every channel (PORT-ONLY
mixing rule). Test `test_original_channels` (every request as bytes from the layouts above).

**The next gap: games are hosted through MGCL [D, not served].** The game never calls MediusCreateGame (244). A host
(MSNSETUP) starts `SFOMGCL_Startup 0x004441d0`: `SFOMGCL_Connect_MAS 0x004449c0` opens another RT connection to the
MAS and speaks the MGCL messages, class 3 (`MGCLInitialize 0x002cf648` registers 22 entries with NetRegisterMessage):
0 ServerReport (0x20), 1 ServerAuthenticationRequest (0x4c), 2 its response, 3 ServerSessionBeginRequest (0x38:
"kind" `+0`, the LocationID `+0x18`, ApplicationID `+0x1c`, mode 2 `+0x20`), 4 its response, 5 / 6 SessionEnd,
7 / 8 CreateGame (server -> host / 0x1c), 9 / 10 JoinGame (server -> host / 0x68), 11 / 12 EndGame (/ 0x16), 13 / 14
WorldStatus (/ 0x28), 15 CreateGameOnMeRequest (0x1d4, `SFOMGCL_CreateGameOnSelf 0x00444460`: name `+0x15`, the 0x18
GameStats `+0x55`, a text `+0x155`, ten rule words `+0x178..+0x19c`, `+0x1d0` 1), 16 its response, 17 / 18
EndGameOnMe (0x1c), 19 WorldReportOnMe (0x1a8), 20 / 21 MoveGameWorldOnMe (0x50). The authentication response gives
the MLS ConnectInfo (D_005842dc), the host reconnects there, sends ServerReport, then CreateGameOnMe. A joiner's
JoinGame (243) is forwarded to the host as MGCL JoinGame (9), whose answer (10) gives the access the joiner's 36
carries. None of this is served yet: a PS2 can list and join a port host's game (41 / 51 / 243 -> 36), but cannot
host one. The class-3 registration order still needs checking against NetRegisterMessage (the WorldStatus pair
registers `D_0048c3b4` twice).

### 8.7 MGCL: the original client hosts a game (134on4 batch 3) [D] [P]

**Wire [D].** `MGCLInitialize 0x002cf648` describes 22 structs field by field (NetMessageField) and registers them
with NetRegisterMessage, whose `NetIRegisterMessage 0x002ed528` calls `rt_parse_register 0x00305998` with class 3:
so the MGCL messages go as channel 3 and their index (the port: `mid::kMgclBase` 0x300 + index). The sizes the APIs
send equal the C struct sizes (padding included), so the field descriptions do not repack on this little-endian
wire [D for the sizes; the marshalling itself is not decoded]. Entries 13 and 14 both store into `D_0048c3b4`;
`D_0048c3b8` (WorldStatusResponse) is never registered and stays 0.

| Entry | Direction | Size | Fields |
|---|---|---|---|
| 0 ServerReport | host | 0x20 | MGCL SessionKey +0, MaxWorlds +12, MaxPlayersPerWorld +14, ActiveWorldCount +16, TotalActivePlayers +18 (u16), AlertLevel +1c |
| 1 ServerAuthenticationRequest | host | 0x4c | MessageID, TrustLevel +18, NetAddress +1c (type 1, IP text +20, MGCLGetServerPort +30) |
| 2 ServerAuthenticationResponse | server | 0xb4 | Confirmation +15 (0 = success), NetConnectionInfo +18 (copied to D_005842dc for the reconnect) |
| 3 ServerSessionBeginRequest | host | 0x38 | MessageID "1", LocationID +18 (lobby +1f38), ApplicationID +1c, ServerType 2 +20, version +24, port +34 |
| 4 ServerSessionBeginResponse | server | 0xb4 | Confirmation +15, NetConnectionInfo +18; its first NetAddress (+1c) is the NAT service (type 3, 134on7), its SessionKey (+90) the MGCL key (`Callback_MGCLServerSessionBegin 0x00445260`) |
| 5 / 6 ServerSessionEnd | host / server | 0x15 / 0x16 | MessageID / Confirmation +15 |
| 9 ServerJoinGameRequest | server | 0xb4 | MessageID, the joiner's NetConnectionInfo +18 (`Callback_ServerJoinGame 0x004451b0`) |
| 10 ServerJoinGameResponse | host | 0x68 | the MessageID, Confirmation +15 (0 when the game has room, `func_003a6bb0`), AccessKey +16 (empty) |
| 11 / 12 ServerEndGame | server / host | / 0x16 | `Callback_ServerEndGame 0x00445130` |
| 15 ServerCreateGameOnMeRequest | host | 0x1d4 | MessageID, GameName[64] +15, GameStats[256] +55, GamePassword[32] +155, ApplicationID +178, MaxClients +17c, MinClients +180, GameLevel +184, ... GameHostType +19c, address list +1a0, WorldID +1d0 |
| 16 its response | server | 0x1c | Confirmation +15, MediusWorldID +18 (`Callback_MGCLCreateGameOnMeRequest 0x004446a0` -> D_004976d8) |
| 17 / 18 ServerEndGameOnMe | host / server | 0x1c / 0x16 | the world +18 / Confirmation +15 |
| 19 ServerWorldReportOnMe | host | 0x1a8 | GameName +15, GameStats +55, GamePassword +155, 12 words +178..+1a4 [U order] |

**Flow [D].** `SFOLobby_CreateGame 0x0044e960`: `SFOMGCL_Startup 0x004441d0` -> `SFOMGCL_Connect_MAS 0x004449c0`
(a new RT connection to the MAS: SessionBegin 3 -> 4, Authentication 1 -> 2, MGCLDisconnect) -> a connect to the
authentication's ConnectInfo, ServerReport 0 -> `cDME_ConnectToGame(0)` (the host's game listens) ->
`SFOMGCL_CreateGameOnSelf 0x00444460` with the name `"%s\t%d\t%d\t%d\t%d"` (account name, players, mission, rules,
account id; the §3.4 form) and the GameStats 00585e70 -> 15 -> 16. The host's lobby connection then sends
AccountUpdateStats, WorldReport (0) and PlayerReport (1) every 15 s; the MGCL connection a ServerReport every 15 s.
A joiner's JoinGame (243) is asked of the host as entry 9; its entry 10 decides the joiner's 36.

**omega_server [P].** Each MGCL session has its own key. The reconnect binds through the ServerReport's key.
CreateGameOnMe creates a game (listed by 41, described by 51 with the host's own GameStats). Its host account is
the name's account id, or else an original login from the same address (PORT-ONLY link: MGCL carries no account).
The host address is the address the server sees, with the authentication's port. A join of such a game is
forwarded to the host, and its answer (accept, or -985) is the joiner's 36. EndGameOnMe or the loss of the MGCL
connection closes the game. A login that moves to a new connection takes its game along. Test
`test_original_mgcl_host`.

**The NAT service (134on7) [D] [P].** The PCSX2 host of 2026-11-01 sent 771 (SessionBegin), got 772, and then sent
nothing more on that connection; the game showed "Failed to create mission". The cause is in the decomp:
- `GlobalMediusTypeServerSessionBeginCallback 0x002cef90` (the library callback before `0x00445260`) keeps the
  answer's SessionKey (+90) and its **first NetAddress** (+1c: type, IP text, port) as the NAT service address
  (`MGCLSetNATServiceAddress`).
- For ServerType 1 or 2 (the game sends 2), `MGCLAuthenticationSend 0x002cf078` does not send entry 1 directly. It
  queues it, sets processing state 4, and calls `NetResolveAddr 0x002ea960` on that NAT address.
- `NetIResolveAddr 0x002e0f90` returns 0x17 unless the address type is **3** (NetAddressTypeNATService,
  `NetISetNATServiceAddr 0x002e0f00`). omega_server wrote type 1, so `MGCLAuthenticationSend` returned -5,
  `SFOMGCL_Connect_MAS` failed, and `SFOMGCL_Startup` returned -12. These error returns skip `MGCLDisconnect`, so the
  RT connection stays open and keeps sending echoes, as the log shows.
- With type 3: `rt_udp_resolve_address 0x00307328` starts rt_upnp. It runs its UPnP router steps first, and its
  state 8 always ends in `func_0030EA40`. That function sends 4 bytes from the game's UDP socket to the NAT address,
  with byte 2 = 0xe4 (the other bytes are left unset). `process_nat_resolution_timeslice 0x0030d610` resends every
  800 ms, up to 5 times, and accepts only a 6-byte datagram from the same address text and port: the client's IPv4
  address (network order) and its UDP port (big-endian).
- `p2p_resolve_cb` -> `MGCLResolveAddrCallback 0x002ce8b0` stores the resolved address list.
  `MGCLCheckRequestQueue 0x002cead8` (in `MGCLUpdate`) then sends the queued entry 1 with that list at +1c.
- After the resolve, `process_heartbeat_timeslice 0x0030d830` sends 4 bytes every 5 s with byte 3 = 0xd4.

omega_server [P]: a UDP NAT service (`nat_service_answer`, online_rt.hpp) opens next to the original listener, by
default on the original port's number (`nat_port=` / `--nat-port N|any|off`). The SessionBegin answer's first
NetAddress is {3, public_ip, nat_port}; the second is still the server. The `public_ip` must be the dotted address
the PS2 sees as the reply's source. The firewall must let in UDP on that port.

The two lobby requests from the same run were also checked against the decomp, and both answers are right:
- 220 -> 221 is PlayerList for the channel (+18 = 2, TORONTO1). `SFOLobby_Callback_GetLobbyPlayerNames_ExtraInfo
  0x00447a30` reads status +18, the id +1c, the name +20, the player status +40 and EndOfList +cc.
- 214 -> 215 is GetBuddyList_ExtraInfo. With no contacts the answer is NoResult (10) with EndOfList, which
  `SFOLobby_Callback_GetBuddyList 0x00446830` takes as an empty list.

**The joiner's NAT step and its net connect (134on8) [D] [P].** In the PCSX2 pair of 2026-11-01 copy B saw A's
Carthage game in JOINMIS, but JOIN GAME showed "Failed to join mission! / Could not connect to game (a)" and no
JoinGame reached omega_server. B sent GameInfo (51 -> 52) twice, then AccountUpdateStats (17 -> 18), then nothing.
The decomp explains each step:
- `GuiMenuScreen_JoinGame 0x0033e5b0` checks the row's mission against the front end's level, then calls
  `SFOLobby_GetGameInfo 0x0044e060`. That is the first 51. The answer must have status 0, GameStats +38 equal to the
  row's mission (+40, the name's 3rd field) and GameStats +34 equal to the row's id (+0, the 5th field). omega_server's
  52 passes all three.
- `SFOLobby_JoinGame 0x0044e430` sends GetGameInfo again (the second 51). It then checks the pool entry that
  `SFOLobby_RefreshGameData` filled from the 52 (world status 1, the game type's agent checks). Next it uploads the
  player info with `SFOLobby_UpdateStats 0x004505e0` (the 17). Last it calls `MediusJoinGame 0x00469c10` with
  JoinType **2** (+0x50).
- For JoinType 2, `MediusJoinGame` does not send the request at once. It queues it (type 0x2c) and resolves the
  joiner's address at the lobby's NAT service: `MediusGetNatServiceAddress 0x00467d90`, then `NetResolveAddr`.
  `NetIResolveAddr 0x002e0f90` refuses (0x17) unless that address has type 3. The address is the one
  `MediusUniqueCallbackAccountLoginResponseHandler 0x0046c9a0` kept from the **login** answer: the second NetAddress
  of its ConnectInfo (+0x44, `MediusSetNatServiceAddress 0x00467d18`). `NetConnect_ClientServerTCP 0x002e0210` also
  keeps it for the MLS move when its type is 3.
- omega_server wrote type 1 (the server again) there, so `MediusJoinGame` returned -2 before sending anything.
  `SFOLobby_SetError(1)` then gave the default text 0x68.
- When the resolve succeeds, `MediusResolveAddrCallback 0x00467f38` stores the joiner's address list.
  `MediusCheckRequestQueue 0x00468308` then sends the queued 0xc4-byte JoinGame (243) with that list at **+0x94**. If
  the resolve fails, the client waits out its timeout and gets text 0x6a.
- The JoinGame answer (36) gives the host's ConnectInfo at +0x20. `SFOLobby_Callback_JoinGame 0x0044e280` copies it,
  and `Net_StartSessionSingleTry 0x0042a960` passes it on to `Net_ConnectGame 0x0042ab00` (0x9c bytes).
  `NetIConnect 0x002e0118` dispatches on its Type: 1, 3 and 4 go to client-server TCP, 2 to
  `NetConnect_PeerToPeerUDP 0x002e0760`. That function needs Type 2. It takes the address typed 2 (internal) and the
  one typed 1 (external), and a zero port becomes the DME port 3658 (`D_0058C0B0`).

omega_server [P]: for an original session with a NAT service configured, the login answer's second NetAddress is
{3, public_ip, nat_port}, the same UDP service the MGCL host uses. For an original joiner, the JoinGame answer's
ConnectInfo has Type 2, with {1, host, port} and {2, host, port}. The host is the address the server saw, and the
port is the one the host's ServerAuthentication named, which is its NAT-resolved UDP port. The port's own client reads
only the second address's text and port, so its answers are unchanged. Tests: the login and JoinGame bytes in
`test_original_mgcl_host`.

### 8.8 Two original clients: the PCSX2 pair, the host / join path, the gating (134on6) [D] [P]

**The pair (PORT-ONLY tooling).** `tools/run_pcsx2_original_pair.ps1` runs two PCSX2 copies against one omega_server.
- Copy A is `local\pcsx2`. Copy B is `local\pcsx2_b`, made from A on the first run: the program files, PCSX2.ini, the
  configured BIOS file and A's memory cards (`-RefreshCards` copies the cards again).
- Each copy gets the patch file, the same hosts redirect and its own PINE slot (A 28137, B 28138).
- Each copy also gets its own host adapter (`-AAdapter`, default Auto; `-BAdapter`, default the other up IPv4 adapter).
  The reasons:
  - PCSX2's Sockets backend gives the PS2 the adapter's address.
  - It builds the DEV9 MAC from its 00:04:1F:82 prefix and the adapter MAC's last two bytes.
  - The disc binds the fixed peer port 3658 on the host and on the joiner (§6.12). Two copies on one adapter would
    share a MAC and collide on that port.
- The window titles are kept as "PCSX2 A - host" / "PCSX2 B - join". `-List` prints the adapters.
- The shared ini step is `tools/pcsx2_original_common.ps1`.

**CMDCENTR [D].**
- **Tab navigation.** `GuiCommandCenter_onInput 0x00295640` handles L1 (pad 4) and R1 (8) through
  `GuiCommandCenter_MoveButtonFocus 0x00294f50`. L1 steps the button index by +1 and R1 by -1, wrapping over 24
  buttons and skipping hidden ones.
- **The 24 buttons.** `GuiCommandCenter_onAdd 0x00297c10`:
  - 0..16 are `level%d`, the missions of `D_0048C160` (TORONTO1 .. UKRAINE);
  - 17..19 are `extra1..3`, always locked;
  - 20 is `unlock`;
  - 21 is `online`, group 2: agency_cell, contacts, online_prefs;
  - 22 is `personnel`;
  - 23 is `training`.
- **Starting focus.** `GuiCommandCenter_GetDefaultButton 0x002952c0` picks `personnel` (22) when TORONTO1 is the only
  unlocked mission.
- **The mission panel.** Cross on a mission opens group 1: play_mission, zeus_files, join_mission.
  - Online, `play_mission` (labelled CreateGame) takes the navigator's op 6 to MSNSETUP.
  - `join_mission` takes op 2 to JOINMIS, but only for a mission 0..16 whose online index (`MissionSelectData` +0xc0)
    is valid. Both are in `GuiCommandCenter_onMessage 0x002958b0`.

**MSNSETUP and JOINMIS [D].**
- `GuiMissionSetup_onInput 0x002a12f0`:
  - Left / Right cycle the focused `num_agents` (2..4) or `join_filter` (0..2, `FilterType%d`);
  - Square (or Cross on `begin_mission`) runs `GuiMissionSetup_CreateMission`;
  - Triangle goes back.
- JOINMIS (`GuiNetJoinMission_Activate 0x002a9030`) opens on the game list.

**The path a fresh agent follows** (also checked by the port's goldens and `run_online_two_instances.ps1`).
- **Host:** in CMDCENTR, L1 L1 (Personnel, Training, TORONTO1), Cross (the panel), Cross (play_mission), Square
  (begin).
- **Join:** L1 L1, Cross, Up (join_mission), Cross (JOINMIS), Cross (the list), Cross (the host's row).

**Gating [D]. Rank is not checked.**
- **The command centre.** `GuiCommandCenter_ValidateMissions 0x00297020` unlocks a mission online only when both hold:
  - its byte in `D_004ACC70` is set. The 9 online missions are TORONTO1, TORONTO2, TORONTO3, BELARUS1, BELARUS2,
    YEMEN2, TOKYO, MYANMAR and UKRAINE.
  - `HasBonusLevel` is true for it, that is, the single-player awards have unlocked it. Retail sets `D_004FFBB5` = 1 in
    `cMachine_InitINI`; only the debug argument `-r` clears it.
- Training and the extras are locked online.
- **JOINMIS' list.** `GuiMissionList_CanSelectAgent 0x002ac470` shows a game only when all of these hold:
  - the game's mission is the selected one;
  - the joiner has unlocked it;
  - the game is not full;
  - its filter admits the joiner (1: contacts, 2: agency cell).

**The server [P].** `test_original_two_clients` covers two original sessions in one lobby channel:
- the channel create and join;
- the player list from both sides;
- chat both ways;
- A's MGCL session, its reconnect and CreateGameOnMe;
- B's GameList and JoinGame 243, forwarded as MGCL JoinGame 9, accepted by 10, answered with 36;
- a concurrent third join with its own token, refused only to its sender.

### 8.9 An unpatched disc on a real PS2: DNS, DNAS and the RT security (134on5) [D] [P]

The question is how the ORIGINAL, unmodified disc on real PS2 hardware can reach omega_server with no GameShark /
CodeBreaker / pnach patch. Today's PCSX2 path patches two things: DNAS off (`0029dc14`) and DISABLE_SECURITY (no
RSA / RC4). The DNS redirect needs no patch. The status of each item:

| Item | Without a patch | Status |
|---|---|---|
| Server name (MAS_DNS) | the PS2's manual DNS points at omega_server's DNS responder | implemented (`--dns 53`) |
| DNAS | a separately run DNAS replacement (DNASrep / clank-dnas) that replays the captured answer | documented; omega_server has no DNAS of its own |
| RT security (RSA + RC) | omega_server serves the encrypted client with the operator's private key for the disc's public key | implemented (`original_rt_key=`) |

**1. DNS (PORT-ONLY, `online_dns.hpp`).** `--dns PORT` (config `dns_port=`, default off) opens a UDP DNS responder:
- `syphonfilter-prod.pdonline.scea.com` (the disc's `MAS_DNS`, §8.3) answers with `dns_ip=` (default `public_ip`);
- `gate1.us/eu/jp.dnas.playstation.org` (and DNASrep's misspelt "playstaion" aliases) answer with `dns_dnas_ip=`,
  the DNAS replacement's address (unset: these names are not answered);
- `dns_names=name[=ip],...` adds names (`*.suffix` for a whole domain);
- every other name goes to `dns_upstream=IP[:port]` and its answer back to the PS2; without an upstream it is
  refused (REFUSED), so the PS2 never receives a wrong address.

A records only; another query type for one of our names gets an empty NOERROR. The log line is `dns <ip>: <name> (type
N) answered|refused`. Port 53 needs root on Linux (or `CAP_NET_BIND_SERVICE`); on Windows the firewall must allow UDP
53. The PS2 side is in ONLINE_DEPLOY.md §10.

**2. DNAS.** The disc's DNAS step is `SFOLobby_StartNetwork 0044bab0` with `useDnas` = 1 (ONLINECN `0029dc10`) ->
`SFOLobby_ConfigVerifyDNAS 0044b7a0`, which uses Sony's DNAS IRX on the disc (`cdrom0:\IRX\DNAS280.IMG`). The
protocol, from the public replacement servers (not from the disc, which the decomp does not cover inside Sony's IRX):
- the PS2 opens HTTPS to `gate1.<region>.dnas.playstation.org:443` (`gate1.us` for SCUS-97264) and POSTs to
  `/<region>-gw/v2.5_i-connect` (the authentication) or `v2.5_others`, as HTTP/1.0 (user agent "open sesame
  asdfjkl"; the servers force an HTTP/1.0 answer);
- the server's certificate is signed by a self-made CA that carries the name "VeriSign, Inc. / Class 3 Public
  Primary Certification Authority", and the PS2 accepts it: the replacement servers depend on this, and they need an
  old OpenSSL (1.0.2) for the PS2's SSL hello;
- the answer to `i-connect` is a per-title packet captured from Sony's servers before they closed in April 2016 (the
  "DNAS forever" captures). It is keyed by 8 bytes of the query at `+0x2c` (the title's id) and the query type. The
  server re-encrypts two parts of it: `+0xc8` (0x20 bytes) with triple-DES keys taken from SHA-1 of the query
  (`+0x34`, 0x100 bytes and `+0x48`, 0xec bytes), and `+0x28` (0x120 bytes) with a fixed envelope key, both in a
  chained 8-byte block mode;
- DNASrep lists "Syphon Filter The Omega Strain" as supported for the US and EU discs.

So a recorded answer is enough, and an open answer is not possible. DNASrep's notes (`more/`) show that the answer
carries an RSA-1024 PKCS#1 block signed with Sony's private key, which the client checks with a 1024-bit public key
(e = 65537) from the exchange. They found it 'existentially unforgeable'. So a title that was never captured cannot
be authenticated, while a captured one replays for every console. **What omega_server does: nothing of DNAS itself.** The DNS responder points the DNAS names at a
separately run DNAS replacement (`dns_dnas_ip=`); ONLINE_DEPLOY.md §10 gives the exact steps. Reasons, decided with the
coordinator (134on5):
- the answer is Sony's captured data, which must not be shipped with the port: each operator gets it themselves,
  with the replacement server;
- a native responder would need our own SSLv3 / TLS 1.0 server (RSA-1024, RC4 / 3DES, MD5 / SHA-1, the SSLv2-format
  hello, an X.509 chain with the VeriSign name), several days of work that cannot be tested without a real PS2.
  This is left as a possible follow-up.

[U] Two things are unverified without a PS2: whether the PS2 checks the certificate's validity dates (DNASrep's
certificates expired on 2026-04-16; if the DNAS step fails on that, make new ones with the same names), and which
captured packet name SCUS-97264's query matches (the replacement's access log shows it).

**3. The RT security [D].** The retail INI does not set DISABLE_SECURITY, so the client encrypts. From the matched
decomp (online_rt_crypto.hpp has the details):
- `SFOMGCL_Connect_MAS 00444a4c` puts `KM_GetMediusPublicKey 00352c30`'s 64 bytes (`D_00492BF0`, a little-endian
  512-bit modulus, e = 17, `dat_00490848`) in the connect parameters;
- `SFOLobby_InitializeMediusBare 00452cd0` generates the client's own RSA pair (`KM_GenerateRSAKeyPair`);
- the client's first RT message is type 0x12 with its public key, encrypted to the disc's key (`KM_Encrypt
  002f9780`, context 7);
- the server answers 0x13 with a 64-byte RC key, RSA-encrypted to the client's key
  (`rt_msg_client_process_crypt_key_peer 00300248` -> `KM_AddSymmetricKey`);
- from then on both sides use the RC cipher (`RCSaltyInitialize` / `RCEncrypt` / `RCDecrypt` `002f3728..002f38b8`,
  context 3).

Every encrypted message is `[type | 0x80][u16 data length][u32 hash][data]`. The hash is the first four bytes of
SHA-1, with the context in its top three bits. The length excludes the hash (`rt_msg_client_process_recv_buf
002ff308`).

**The key family.** The disc's modulus is the SCE-RT SDK's default Medius key, the one the open-source Horizon Medius
server uses as its `DefaultKey` (MIT; `Server.Medius/Config/ServerSettings.cs` in
https://github.com/Horizon-Private-Server/horizon-server). Horizon also publishes the private exponent, and the
pair was verified (`pow(pow(m,17,N),d,N) == m`; N equal to the disc's 64 bytes read little endian). No factoring is
needed. For the record, factoring a 512-bit modulus with CADO-NFS is a few core-days, which was not run. Other titles
(for example Ratchet & Clank: Up Your Arsenal) carry their own per-title keys, which the revival projects publish the
same way (uya-medius-encryption, MIT).

**What omega_server does (PORT-ONLY server side, `online_rt_crypto.*`, our own C++ from the decomp).** With
`original_rt_key=FILE` (or `--original-rt-key FILE`), RtSession:
- decrypts the 0x92 key message with the operator's private key and checks its hash (with KM_RSAAdjust's +N retry);
- sends 0x93 with a fresh random RC key (kept below the client's modulus) encrypted to the client;
- then decrypts every context-3 message and encrypts its own (`original_rt_encrypt_replies=0` sends them plain,
  which the client also takes);
- drops a message whose hash fails, and closes on a key message that is not encrypted to the configured key.

The key is not in the repository (neither the private exponent nor any key bytes from the disc). The operator writes
it in a file (`n=` / `d=` lines, decimal or 0x-hex, or Horizon's JSON shape). At start the server checks that the
pair inverts (`pow(pow(m,17,n),d,n)`), and with `original_rt_elf=` (the operator's own `SCUS_972.64`) that `n` is
the disc's key at `0x00492bf0`. It refuses to start otherwise. `omega_server check` reports the same. Without a key
the old behaviour stays: an encrypting client is closed with the reason, and the DISABLE_SECURITY patch path works
unchanged.

**Tests.** `test_original_security` uses freshly generated 512-bit test pairs, not the disc's key, and covers:
- SHA-1;
- the RC cipher against a vector computed with Horizon's independent implementation;
- the key file shapes and refusals;
- the ELF read;
- the whole exchange (0x92 -> 0x93 opened with the client's test key, the encrypted connect split inside the hash,
  encrypted 0x0b and 0x83 with its plain target, the encrypted echo and Medius answer);
- plain replies, a tampered message, the wrong key, no key, and a fuzz.

`test_dns_responder` covers the answers, NODATA, REFUSED, forward, wildcard, the forwarder's id rewriting and expiry,
and a fuzz.

**Sources.**
- DNASrep (AGPL-3.0): https://github.com/corbin-zip/DNASrep
- clank-dnas (MIT): https://github.com/hashsploit/clank-dnas
- OpenDNAS (MIT, archived): https://github.com/hashsploit/OpenDNAS
- Horizon (MIT): https://github.com/Horizon-Private-Server/horizon-server
- uya-medius-encryption (MIT): https://github.com/Dnawrkshp/uya-medius-encryption
- clank (MIT; lists SFOS as PARTIAL): https://github.com/hashsploit/clank

No code from these was copied. The protocol facts above come from reading them.

**Next.** The coordinator's PCSX2 run with the pnach's DISABLE_SECURITY lines removed (DNAS patch kept), `--original-rt-key`
set: the log must show `rt: type 0x12 (decrypted, context 7)`, `sent its RC key (type 0x93)`, then the connect
`(decrypted, context 3)` and the usual Medius flow. Then a real PS2 with `--dns` and a DNAS replacement.

## 9. Status and next steps

- **Delivered (132on1):** the decode (§2 – §4), omega_server (§5 – §8) with its unit tests and the loopback demo, the client transport `OnlineClient`, and the port settings.

### 9.1 The game's own screens on omega_server (132on2, stage A)

**What runs.** The front end drives omega_server from ONOFFSEL **Online** through ONLINECN, using the game's own code:
1. the lobby start;
2. the configuration row;
3. the DNAS step, bypassed;
4. MUIS and the universe;
5. the policy fetch;
6. the usage and privacy pages (Accept);
7. one page per announcement id (OK).

Stage A stopped at ACNTLOGN's factory (`0041f960`); stage B goes on (§9.2).

**Screen code.**
- `gui_online_connect.cpp` is the ONLINECN port:
  - `0029ed40` wake, `0029e1a0` update, `0029e440` event;
  - `0029d120` configuration list, `0029daf0` connect, `0029d390` MUIS;
  - the policy fetch, `0029cbb0` pages and `0029dfc0` next.
- It calls the lobby only through the `GuiHost` `lobby_*` virtuals (the SFOLobby call sites).
- Its EE goldens are the `--132on2` cases.
- MSNSETUP and JOINMIS poll the lobby (`net_poll`) where the original does.

**Lobby host.**
- The front end's `FrontendLobby` (in `frontend_session.hpp`) answers those calls.
- On PC, `OnlineLobbyHost` (`src/port/app/online_lobby_host.*`, PORT-ONLY) implements it over `online::OnlineLobby` (`src/port/online/online_lobby.*`): the session, Hello, SessionBegin, GetPolicy and GetAnnouncements, over `OnlineClient`.

**PORT-ONLY substitutions** (each labelled in `online_lobby_host.hpp`):
- **Configuration list.** It has one row, "omega_server HOST:PORT", instead of the card's PS2 eznet configurations.
- **DNAS bypass.** The connect succeeds with no DNAS event, so `0029daf0` goes straight to MUIS.
- **MUIS.** It lists one server named like the original default, "SYPHONFILTER ONLINE QA" (`0048c138`), with one universe as the default. ONLINECN's way in skips ONLIPREF (`lobby_region_choice` false); ONLIPREF itself (§9.7) lists that universe.

**Enabling it.**
- On the command line: `omega_play --frontend --online-server HOST:PORT`.
- In the settings: the `online_server` key in `port_settings.txt` (§6.8).
- Without either, the online path is the original's with no lobby, unchanged.
- The front end prints a line for each lobby step ("Front end: online: ...").

**Hosted for the online path.**
- **Music stop.** `002c9aa0` is ported as `GameSoundManager::stop_music_streams` (`001c7d80`): each music slot's stream is stopped (`003a8040`) and cleared, then one `003a85e0`.
- **Font width.** The front end's font width (`0036aa50`) uses the disc fonts (`gui_font_width`), for the policy text wrap.

**Evidence script.** `tools/run_online_screens.ps1 [-Out DIR] [-Port N] [-Memcard F]`:
- Starts omega_server hidden on 127.0.0.1, then the game hidden with a front-end script.
- Prints `ONLINE SCREENS RESULT ok` when the game and server logs show each step (since 132on2b, through ACNTLOGN to CMDCENTR, §9.2; since 132on2c also ONLIPREF from ACNTLOGN's Circle, a refused login, and NETMESS from CMDCENTR's START, §9.7 / §9.8).
- **Script notes.** ONOFFSEL focuses Offline first, and each policy page focuses DECLINE first. Two announcement rows with different ids take two OKs.

**Next (later stages), in order:**
1. ACNTLOGN / ACNTNEW (`GuiAccountLogin`: vtable `004dd120`, `0x288c70` – `0x28b2c0`; login `00445a40` / `00445420`; register `00445b90`), done in 132on2b (§9.2);
2. CMDCENTR online (the navigator's op 1 after login), done in 132on2b (§9.3);
3. MSNSETUP `004524c0` with the lobby's mission check `00442510` (throw `0x33c620`), done in 132on2b (§9.4);
4. JOINMIS `00450510` / `004515f0` / `00450590` / `0044e430` → `0042a960`, done in 132on2b (§9.5);
5. the hand-off to the LAN in-level path, with two hidden instances, done in 132on2b (§9.6).

### 9.2 ACNTLOGN: account sign-up and login (132on2b)

**What runs.** After the announcements, `0029dfc0` opens ACNTLOGN. One screen, `GuiAccountLogin`, does both jobs:
- **Two modes.** The login mode is the default. The sign-up mode is set by `00288de0` (`+ad` = 1). ONLINECN's end picks it when the agent has no password (agent `+8cc` empty), unless the setting `LOBBY_DISABLE_REGISTER` is `1` (`002ca070`). The same mode is set by the "create one?" Yes after a failed login (error `0x3b`).
- **ACNTNEW.GUI** is on the disc but is never loaded by the executable.
- **Rows.** `username` / `password` open GuiKeyboard (`0028a230` / `0028a180`, max 15 characters). The user name keyboard first shows a warning (LOBBY_STR `0x29` / `0x2a`).
- **Square or the login button.** In sign-up mode it registers (`00288e90` → `00445b90`). In login mode it logs in (`00289440` → `00445a40`).
- **Errors.**
  - On a login failure, `0x3a` wrong password, `0x3b` no account (the "create one?" question), `0x3c` already logged in, and anything else, each have their own popup.
  - On a sign-up failure, `0x3d` account exists, in which case `004459d0` checks the password and, if it matches, logs in. `3` is the vulgarity filter.
- **After success.** The account's password goes into the agent (`+8cc`, 15 characters). Then:
  - if the account name differs from the agent's, the agent is renamed (`00441c20`);
  - otherwise, if the agent is new or the password changed, it is saved (`00441a10` mode 1).
- **End.** `002891d0`. After a sign-up it goes back to the login mode. After a login, `00442750` joins the main lobby channel, then CMDCENTR opens (`+10` = 1, pushed hidden, then shown with event `0x10`).
- **Circle** keeps the texts and goes to ONLIPREF (op 5, app `+268` = 7: §9.7); back, `0028a4b0` restores them in the login mode. **Triangle** asks to log out (yes `0x1e`: back to ONOFFSEL).

**Port.**
- **Screen.** `src/main/guiManager/gui_account_login.cpp`, with the `acl_*` functions named by address.
- **Session calls.** Each goes through the `GuiHost` virtuals `lobby_login` / `lobby_register` / `lobby_check_account` / `lobby_enter` / `lobby_error`.
- **Implementation.** `OnlineLobbyHost` implements them over `OnlineLobby` (AccountLogin 7 → 8, AccountRegistration 9 → 10, ChannelJoin 17 → 18).
- **Goldens.** The EE goldens are the `--132on2b` cases of `tools/ee/gen_gui_runtime.py` (`tests/gui_runtime_goldens_132on2b.hpp`, 24 cases). They cover login, sign-up, every error popup, the keyboards and their warning, Circle, Triangle and the pads.

**PORT-ONLY substitutions** (labelled in `online_lobby_host.hpp`):
- **Registration text filter.** `00443100` (Medius TextFilter) is skipped, because omega_server has no TextFilter service.
- **Server move.** The login's MAS → MLS move (`0044ce60`) is not made, because omega_server is both servers.

**USB keyboard (test only).** A front-end script line `keys TEXT` (PORT-ONLY test step) types TEXT, then Enter, as sceUsbKb reports. The game reads them on its own USB keyboard path (`004153f0`), so GuiKeyboard takes them as typed keys. Outside a script, the PC queue is empty and the pad drives GuiKeyboard as before.

**Evidence.** `tools/run_online_screens.ps1` signs up a new account "a" with the agent's name:
1. (132on2c) Circle: ONLIPREF, the region popup, the universe picked, Square (the agent saved), back in the login mode;
2. the password is typed; Login is refused (no account: `0x3b`), and its question's Yes sets the sign-up mode;
3. Register;
4. OK (the agent is saved to the card copy with its password);
5. Login, then the lobby channel;
6. CMDCENTR in its online mode (Region row, START Messages).

The server log shows `account created: a` and `login: a (id 1, pc)`.

**Plug-in point.** Each MCL API address (§3.2) is a call site where the port's MCL stands in: it sends the request struct the original fills through `OnlineClient` and calls the original callback with the response struct, as ln5's LanDme stands in for the DME API.

### 9.3 CMDCENTR in online mode (132on2b, stage B2)

**What runs.** With a DME session (`004294c0`), GuiCommandCenter (vtable `004dd4f0`) is the online hub:
- **Activate `002973b0`.** Unless the lobby state (session `+255c`) is 4 (main channel; ACNTLOGN's end joined it), `00442750` joins the channel. On failure the popup `(2, LOBBY_STR20, LOBBY_STR134, this, 0x19)` opens; its OK is the quit's reply. `+78` = 1 marks the screen online.
- **Update.** `0033cca0` polls the lobby each frame. A server notice ends the session (unhosted, `0x33cd08`). The START button (`+7c`) gets "onActivate" (`004b9b58`) while the session has unread messages (`+20`) and "onWake" (`004b9b68`) when they are read; its `+10` records which.
- **START.** `0033cef0`: with `+78`, a START press (pad mask `0x800`, port 0) stores the screen in `00532fd0` and takes the navigator's op 9, GuiNetMessages / NETMESS (§9.8).
- **Quit (Triangle, Yes).** `002c8090` hands the lobby's records to the agent, then `002ca640` leaves the lobby (logout and session end), back to ONOFFSEL.
- **Play.** The navigator's op 6 asks `00442510(session, app +248)` for the mission channel; a refusal releases MSNSETUP and shows LOBBY_STR91.

**Port.**
- `gui_runtime.cpp` (`cc_activate` / `cc_input` / `cc_update` / `cc_event`) and `gui_online_connect.cpp` (`net_poll` / `net_navigate`) through the `GuiHost` virtuals `lobby_state` / `lobby_enter` / `lobby_mission` / `lobby_messages`.
- `OnlineLobbyHost`: `state()` is 9 after login, 4 after the channel join, 0 without a session.
- **Goldens.** The `--132on2c` cases of `tools/ee/gen_gui_runtime.py` (`tests/gui_runtime_goldens_132on2c.hpp`, 6 cases; `Runner.install_ccs` hooks `00442750` / `00442510` and the lobby state): wake, wake in the channel, the failed join and its popup, the unread poll, the quit, the refused mission.

**PORT-ONLY substitutions** (labelled in `online_lobby_host.hpp`):
- **Mission channel.** `00442510`'s channel (`004518f0` with the mission's channel) is not a server request: `OnlineLobbyHost::mission` answers 1 for a logged-in session and a mission 0..8 (omega_server has one channel).
- **Records.** omega_server sends no stored messages, so `002c8090` sees no records; the agent's message count (`0052fe80`) is still cleared and the agent marked for saving when it was nonzero, as in the original.

**Evidence.** `tools/run_online_screens.ps1` reaches CMDCENTR online with no unhosted throw (the decor's onWake from `0033cca0` drawn).

### 9.4 MSNSETUP: create a game (132on2b, stage B3)

**What runs.** GuiMissionSetup with a DME session (`004294c0`):
- **Activate `002a1780`.** In the main channel (state 4, as CMDCENTR leaves it) `004426b0` leaves the channel (state 9); otherwise, unless in the room (5), `004518f0` opens the game room, and a failure shows the popup `(2, "", LOBBY_STR 0x5a, this, 0xb)`. So MSNSETUP opened from CMDCENTR does not enter the room.
- **Deactivate `002a1700`.** `00451610` leaves the room.
- **Begin `002a0f60`.** The wait popup (LOBBY_STR 0x16), the network start `001698c0` / `00165bc0`, the result bytes `005064a8` / `b0` / `b8` cleared, then the create `0044e960(session, app +248, +180, +185)`. 1 sets the host role `005721c0` = 1. 0 with error 0x31 is the failure path. Otherwise it loops on `002cc260` and the lobby update `004536b0` until the callback (event 0x1e) arrives, then `002a0dc0` (created: app state 3, the multiplayer path) or `002a0e80` (failed: the callback's text key, `0042b1f0` when a3 is set).
- **The create `0044e960`** does not test the lobby state. Its check `004441d0` is the Medius connection's. It builds the game name `"%s\t%d\t%d\t%d\t%d"` (account name `+243d`, agents, mission, filter, account id `+2480`) and sends CreateGame.

**Port.** `gui_mission_setup.cpp` through the `GuiHost` `lobby_*` calls (each unhosted at its address by default); `OnlineLobbyHost` keeps the lobby state (9 / 4 / 5 / 6 / 10). A successful CreateGameResponse sets state 10 and queues the callback `{1, 0}`; any other queues `{0, F_TO_CREATEGAME}`. EE goldens: the 16 `msets_*` cases of `--132on2d` (`tests/gui_runtime_goldens_132on2d.hpp`).

**PORT-ONLY substitutions** (labelled in `online_lobby_host.hpp`):
- The game room is the lobby state 5 only (omega_server has no rooms); the main channel's leave sends nothing.
- The check `004441d0` stands as: logged in, not in a game (state 6 / 10), no LAN game open or joining; failing it is error 0x31.
- The in-level game is the port's LAN game (`lan::LanSession`, research/LAN_PLAY.md). The create hosts it (no beacons) before CreateGame and, on success, sends omega_server its UDP port (`ext::HostEndpoint`, port clients only). A failed LAN host is error 0x32 with the failure callback.

### 9.5 JOINMIS: join a game (132on2b, stage B4)

**What runs.** GuiNetJoinMission with a DME session:
- **Activate `002a9030`.** In the channel (4) `004426b0` leaves it; in state 9 `004518f0`'s list set-up `0044f880`; the room opens (failure: the popup with LOBBY_STR 0x5a); then the games list kind `004515f0(1)`. **Deactivate `002a8fd0`:** `00451610`.
- **The game list `00447790`.** Each GameList row (`+1c` world, `+20` name, `+60` status, `+68` players) is parsed from the game name and copied into the list `+e4` at EndOfList.
- **The join `0033e5b0`.** The wait popup (LOBBY_STR 0x15); the game info `0044e060` (none, another mission or another owner → 0x68); the network start; `+2560` = `+255c`; the join `0044e430` (its refusals map to LOBBY_STR 0x76 / 0x6d / 0x6c / 0x6b / 0x6e / 0x6a, else 0x68); then a 60 s wait on `002cc260`, `004536b0` and `00429d30` until the callback `00532ff0`. Joined: app state 3 (the multiplayer path). A timeout or a failed callback: its popup, `0042b1f0`, `0044e340`, `+255c` restored from `+2560`.
- **`002abd50` / `002ac470`.** The own account id is the session's `+2480`; the paging and friend / clan filters answer 0 (omega_server has none).

**Port.** `gui_net_join_mission.cpp`; `OnlineLobbyHost` requests GameList about once a second while in the room with list kind 1. The join sends JoinGame; its response's ConnectInfo (the host's address and LAN port) starts the LAN join (`LanSession::join_at`) in place of the DME connect `0042a960`, and the callback is the LAN join's result (JOIN_ACK: done; JOIN_NAK: `F_TO_JOINGAME`; no answer: `F_TO_CONNECT`). EE goldens: the 27 `jms_*` cases of `--132on2d` (43 in all).

**PORT-ONLY substitutions:** the list serial (`Lobby::port_list_serial`) stands in for the EndOfList callback; leaving a game sends `ext::LeaveGame`.

**The room's player list and chat (132on2c).**
- **The player list.** `004516e0` asks PlayerList (220) about once a second in the room (state 5). `00447a30` copies each completed list into `+c8` (status 3 → kind 1 "in game", 2 → kind 2, 0 / 1 unlisted). omega_server answers with every logged-in player (§6.7). `002abd50` / `002ac470` show the rows; the Chat button (`agent_chat`, action 0) needs a row of kind 2 that is not the agent itself, else popup `0x11`.
- **The chat prompt `0033ee40` (vt `+6c`).** The keyboard (`0032b4f0`, LOBBY_STR `0x64`, 0x40 characters), whose reply sends `00451050(session, text, target)`: TextFilter (152), then ChatMessage (59) when the target is not the agent (a failed send: popup LOBBY_STR `0x65`).
- **The chat window.** `00447bb0` (the TextFilter echo: the agent's own line) and `00447c70` (ChatFwd: another's) append 0x68-byte records to `+ac`; `0033de68` draws them into the chat window `002aec90` ("%c%s%c: %s\n", or "(%c%s%c): %s\n" for a whisper). The list `004518f0` sets up holds the session's `+1ea4` records (MAX_CHAT: 8 from the constructor `00453eb8`, the universe key `MAX_CHAT` when ≥ 2, at least 5 by `0044f880`); a full list drops its oldest (`0044f470` → `0044f2e0`). The port: `GuiHost::lobby_max_chat()` (8).
- **Goldens.** The 11 `jmc_*` cases of `--132on2e` (39 in all): no players, the player list, a send (with and without a row picked), a failed send, an empty line, a cancel, the chat displayed, a burst past the list (5 kept with the harness's zeroed session, 8 with MAX_CHAT 8) and no room.

**The game password (PORT-ONLY, 132on2c, §5.3).** The original's games have none: `0044e960` leaves CreateGame's password empty and `0044e430` sends JoinGame's GamePassword (`+0x30`) zero. Its only password prompt, `0033e870` (another host's game, LOBBY_STR `0x89` / `0x8a`), needs the list's `+b5`, which JOINMIS never sets, so it stays unhosted.
- **The creator.** `OnlineLobbyHost` sends `ext::GamePassword` after a successful CreateGame when `online_game_password` (or `--online-game-password`) is set, to port servers with the capability only.
- **The joiner.** A JoinGameResponse of `-978` fails the join's callback; in place of its popup, JOINMIS opens the keyboard (`0032b4f0`, the game text "password" as the title, 31 characters, the PORT-ONLY a3 `0x13a0`). Its OK stores the password (`GuiHost::lobby_set_join_password`, JoinGame `+0x30`) and joins the same row again; Cancel leaves it. A wrong password is refused the same way, so the keyboard opens again.

**Not ported (unhosted at their addresses):** the agent info (`0x33e450`) and the another-host prompt `0033e870`.

### 9.6 Two game instances play online (132on2b, stage B5)

**What runs.** `tools/run_online_two_instances.ps1 [-Out DIR] [-Port N] [-HostFrames N] [-JoinFrames N]` starts omega_server and two hidden full plays (`--frontend --online-server 127.0.0.1:PORT --lan-address 127.0.0.1`), each with its own card folder and log:
1. **Host (A).** The card's agent "a": ONOFFSEL Online → ONLINECN → policies → announcements → ACNTLOGN sign-up and login → CMDCENTR online → TORONTO1's play_mission (CREATE GAME) → MSNSETUP begin: CreateGame, the LAN game hosted, HostEndpoint → the level load in a network game (host role 1) → LanNetCore (132ln5e / 132ln5f) → the level.
2. **Joiner (B)** (132on2c: started with A, ordered by the sync files below). NEW AGENT (a female agent named on GuiKeyboard, saved to slot 2), so a second account → the same online screens and sign-up → CMDCENTR online → join_mission (above play_mission) → JOINMIS: the list shows A's game → join_game → the row → JoinGame → the LAN join at the address omega_server hands over → JOIN_ACK → the level load in a network game (host role 0) → LanNetCore.
3. **The LAN in-level path takes over.** Both pass the start barrier `0042b0c0`, and each places the other console's character (`002c6b70`).

It prints `ONLINE TWO INSTANCES RESULT ok` when the three logs show each step and both games exit 0.

**Fixes this needed (132on2b).**
- **The wait thread's lobby update.** The navigator's wait thread (`002c84b0`, first pass in `002c82f0`) polls `004536b0` when a DME session exists; `FrontendLobby::update()` serves it (it threw `unreachable 0x2c86f0` before).
- **The create's state.** The port's check had required the room (state 5); MSNSETUP opened from the channel only leaves it (state 9), as above.
- **The transport.** `OnlineLobbyHost::service()` now reads the socket each pass (`OnlineClient::pump(0)`); before, only frames already queued were seen, so the CreateGame response never arrived.
- **`--lan-address`** (PORT-ONLY, 132ln5f) also binds the online game's LAN socket to that address (no firewall change on one machine).

**The room, chat and the game password (132on2c).** Both games now start together and meet in JOINMIS' room first. The front-end script's PORT-ONLY `touch FILE` / `waitfile FILE` steps (sync files under `OUT\sync`; the script writes `game_listed.txt` once the server log shows the host's game) order them:
1. The joiner's agent is named "Lian" on GuiKeyboard with the script's `keys` step. GuiKeyboard's input (`0032ba10`) ignores the USB report's shift and uses its own, which Caps Lock (`0x39`) toggles, so `keys` presses Caps Lock around each run of capitals (before 132on2c, the walk across the on-screen keys typed "`12").
2. Each sees the other in the room's player list ("[PC] a", "[PC] Lian"), then the host chats ("Hello from a"), the joiner sees it and replies ("Hi a this is Lian"), and the host sees the reply.
3. The host goes back (join_game, Triangle) to CMDCENTR and creates the TORONTO1 game with `--online-game-password omega`.
4. The joiner joins it from join_game once the game is in its own list: the PORT-ONLY `waitgames 1` step holds until the lobby's game list (refreshed about once a second in real time) has a row, since the hidden front end runs unpaced and a frame count after `game_listed.txt` lost that race once. Then: refused for the game password (`-978`), the keyboard: "wrong1" (refused again), then "omega" (accepted) → the LAN join and the level, as above.
The checks add the player lists, the chat lines both ways (in the games' logs and the server's), the protected game, exactly two `-978` refusals and the join with a password. The host's agent "a" is the memory card's (until 132on2d, §9.9: the host now makes a NEW AGENT "Teresa" like the joiner, so the evidence shows two real account names).

### 9.9 The agent statistics in and after the game (132on2d)

**What runs.** `OnlineLobbyHost` sends the record (§3.6) at each original site:
- **Login** (`lobby_login`, after the AccountLogin; `lobby_check_account`, `004459d0`, sends none): GetAccountStats of the own account, then the record rebuilt by `002cbd40` (reason 0) through the builder `FrontendApp` gives it (the selected agent), with the lobby tail, and AccountUpdateStats.
- **Create.** Right after the CreateGame is sent: reason 1, `+ec` own id, `+f0` the world (0, as in the original: the response comes later), `+f8` / `+f9` the filter and mission. The 0x18-byte GameStats (`00585e70`) is kept for the WorldReport.
- **Join.** Before the JoinGame: reason 2, `+f0` / `+ec` / `+f8` / `+f9` from the row (§3.4).
- **In the level.** `FrontendApp::online_level_frame`, called by `play_main` each frame of a network level after the LAN remotes are placed (state 10), sends a PlayerReport every 15 s and, for the host, a WorldReport (the LAN session's player count; WorldStatus 1 while the LAN game takes joins, else 3). The first pair goes out at the level's first frame, as the original's zeroed clocks do.
- **The game's end.** `FrontendApp::online_level_end`, at the network level's teardown (World_Teardown's network branch `0013493c`), runs `0044e340`: state 10 → 9, reason 3 with the lobby tail, AccountUpdateStats, then the leave (`ext::LeaveGame` for port servers).
- **Lobby refresh.** In states 4 – 7, every 40 s (`0x9c40`): GetAccountStats, `+e8` set, AccountUpdateStats, cached.
- **JOINMIS' rank column** (`002ab0f8`, column 2) now reads `GuiHost::lobby_player_rank` (`00450cf0` against the cache, younger than 30 s): the row's rank text, else "---".

**PORT-ONLY substitutions** (labelled in `online_lobby_host.hpp`):
- `+e8` (the lobby world) and `+f4` (the client's own address `00443020`) are 0: omega_server has no lobby worlds, and the address is not needed by it.
- The refresh clock restarts at the login (its store was not found).
- AGNTINFO (`0033e450`) is not reached by the ported screens. The agent edit's upload (`0033fa80`) is since 132on2e (§9.10).

**The two-instance evidence** (`tools/run_online_two_instances.ps1`, §9.6, now with `--stats`):
- **Names.** The host makes a NEW AGENT "Teresa" and the joiner "Lian", so the server log shows `login: Teresa (id N, pc)` and `login: Lian (id M, pc)`. The game name is `Teresa<TAB>4<TAB>0<TAB>0<TAB>` and Teresa's account id (§3.4).
- **Records.** Both send AccountUpdateStats at login (`stats: Teresa AccountUpdateStats: first record -> rank …`), the create or each join attempt (`game entry: host account …`), and PlayerReports in the level.
- **WorldReport.** The host's counts both players (`world report: 2 player(s)`).
- **Shots.** The joiner fires a few shots: its front-end script's `fire.txt` holds R1 (lock) and presses Square (fire).
- **The game's end.** The joiner's level ends at `-JoinFrames` 1800 (the frame limit): the teardown's upload and the leave. Then the host's level ends and its leave closes the game.
- **The result.** omega_server logs `result: game 1 'Teresa<TAB>4<TAB>0<TAB>0<TAB>2', 133 s, 2 player(s)` (the time varies per run) and, for Lian, `+5 shots -> rank 0, accuracy 0% (5 shots, 0 hits) …`. The store (`stats.txt`) holds both records and the result.
- **Checks.** The script checks the records, the WorldReport's two players, the joiner's shots in the result and the stored file.

**Fix this needed.** The online game's LAN session used the fixed port 47525, so a LAN game left running on the same machine made the host fail ("the LAN game could not be hosted"). It now uses a port the system picks (§6.7).

**Closed (132on2e): the in-level relay.** omega_server handed over the host's address and relayed nothing, so a joiner had to reach the host's UDP port directly (one LAN or a VPN, not two home routers). 132on2e adds the relay (§6.11) and the host's fixed, forwardable port with UPnP (§6.12); see §9.10.

### 9.7 ONLIPREF: the agent's universe (132on2c)

**What runs.** GuiOnlineOptions (vtable `004ddaf0`, ctor `002aa110` over the net screen `0033d580`, `+84` = 5), ONLIPREF.GUI. The navigator's op 5 opens it from ONLINECN's MUIS step (`0029d390`, app `+268` = 0), ACNTLOGN's Circle (`+268` = 7) and JOINMIS' `online_prefs` (`+268` = 2). Its end goes back through the navigator's op app `+268`.
- **Activate `002a9ba0`.** In the main channel (state 4) `004426b0` leaves it. The universe list request `00442f40` and its rows `00442d80` fill `config_list`; a failure, or no row, shows LOBBY_STR `0x72` whose OK (`0x1e`) ends the screen. The agent's universe (`+9a0` id, `+95c` name) marks its row; with none, LOBBY_STR `0x6f` ("Please select a region"), `value_region` reads NotSet and the agent's universe is cleared.
- **Input `002a98d0`.** Cross on a row picks it (event `0x13`). Square (or Triangle with no universe yet) applies a new pick `002a9a20`: `00442840` selects it (refused: LOBBY_STR `0x70`), the agent stores it, and the agent is saved (`00441a10` mode 1); the save's end (vt `+5c`, `002a96a0`) goes back. Square or Triangle with nothing new goes back at once, unless no universe is set (LOBBY_STR `0x73` / `0x74`). A refused navigation shows LOBBY_STR `0x71` and sets `+268` = 1.
- **Deactivate `002a9b50`.** `00442e90` ends the list.

**Port.** `src/main/guiManager/gui_online_options.cpp` (`opt_*`), through the `GuiHost` calls `lobby_universes_begin` / `lobby_universe_list` / `lobby_universe_select` / `lobby_universes_end`. `OnlineLobbyHost` lists omega_server as its one universe (§9.1).

**CMDCENTR's Region and the skipped screen (134p5n3).** ONLINECN's MUIS step opens ONLIPREF when app `+265` is set (the agent's `+9a0` is -1: it never chose a universe) or no default universe exists. The port's `OnlineLobbyHost::region_choice` (PORT-ONLY, false: one universe, nothing to choose) used to skip the screen in both cases, so an agent made on the port never ran its Apply `002a9a20` and its `+95c` stayed empty: CMDCENTR's "Region:" (`value_region`, `0041beb0(t, agent + 95c, 0)`) was blank (seen on the PS5's new agent "zach" until PICK REGION; the PC's agents had chosen in ONLIPREF earlier). Now an agent with `+9a0` = -1 always gets the original's ONLIPREF ("Please select a region", LOBBY_STR `0x6f`) and its Apply, as on the PS2 / PCSX2, even with one universe; the PORT-ONLY skip remains only for the no-default case. The front end logs `recorded 00129360 agent +95c (...)` on every `+95c` write (also the PS5 trace). The scripted runners answer it as on PCSX2: OK, Cross on the universe row, Square (run_online_two_instances.ps1 for its new agents, run_online_screens.ps1), and check the logged name.

### 9.8 NETMESS: the lobby's messages (132on2c)

**What runs.** GuiNetMessages (vtable `004deb10`, ctor `00347a40` over the net screen, `+84` = 9) with its list GuiNetMessageArray (vtable `004deb80`, ctor `00348fc0` over GuiArrayWidget), NETMESS.GUI. START on a net screen whose `+78` is set (`0033cef0`: CMDCENTR, JOINMIS) stores the screen's `+84` in `00532fd0` and takes the navigator's op 9.
- **Wake `003477d0` / activate `003476b0`.** The three buttons hidden, `nomessage` shown, the agent's name and rank; `+78` set.
- **The list.** The session's message list (`+1c`: count `+4`, changed `+18`) sizes the box; its update rebuilds the rows when the changed flag is set. The selection (event `0x14`) shows one message (`00451010` → `00346fb0`): an invitation (type 0 / 1) gets Decline / Accept, any other OK; the text is the type's LOBBY_STR (jump table `004ba380`), "[from] - text" for type 9, the text itself for type 10.
- **Answers.** Decline / OK / Accept call `00450f30(session, row, accept)` and set the changed flag.
- **Triangle** goes back through the navigator's op `00532fd0`, else CMDCENTR (op 1). The log-out question's yes (`0x19`) leaves the lobby for ONOFFSEL.

**Port.** `src/main/guiManager/gui_net_messages.cpp` (`nm_*`, `nma_*`), through `GuiHost::lobby_message_count` / `lobby_message` / `lobby_message_answer` / `lobby_messages_changed` / `lobby_messages_set_changed`. `OnlineLobbyHost` keeps the list. omega_server sends no offline messages; it fills the list with a private chat line that arrives outside the room (type 9, as `00447c70`'s) and, since 132on2g, the contact invitations (type 1, §3.7); an answer drops the message. The rows' draw is ported in 132on2h (§9.14).

**Goldens (both screens).** The 28 cases of `--132on2e` (`tests/gui_runtime_goldens_132on2e.hpp`, "Front-end GUI online options and network messages (132on2c)"): ONLIPREF from ONLINECN (the wake, no universe, the Triangle / Square picks, a refused pick, the pads, the failed list) and from CMDCENTR (in the channel, the same and another universe, no match, the begin failure, an empty list); NETMESS from CMDCENTR's START (the wake, back, the pads, the log-out, the unread flag, and with messages: the wake, the pads, accept, decline, a pick). `Runner.install_on` stands in the session's message list (`lmsg`) and the universe list (`unilist`); `install_ccs` hooks the channel leave `004426b0`.

**Fixes this needed.** `SaveAgentFlow::open` read its key text before the title (MSVC evaluates call arguments right to left); the EE looks the title up first.

**Evidence.** `tools/run_online_screens.ps1` (§9.1, §9.2) visits both: ONLIPREF from ACNTLOGN's Circle (the region popup, a pick, the save) and NETMESS from CMDCENTR's START, back with Triangle.

### 9.10 The relay, the original's port, UPnP and the agent edit (132on2e)

**What runs.**
- **The relay** (§6.11): omega_server's `--relay-port`; the client's `online_relay=auto|off|force` (`--online-relay`). `OnlineLobbyHost` keeps the ticket, registers the game socket with the relay when a game is hosted or joined (`online: relay: Register from local port ...`, `registered as 198.18.0.N`) and clears it at the leave.
- **The game port** (§6.12): `online_game_port=3658` (`--online-game-port`), the busy fallback logged.
- **UPnP** (§6.12): `online_upnp=1` (`--online-upnp 0|1`), the mapping on host start, its removal at the leave and exit, HostEndpoint resent with the external port once mapped.
- **The agent edit's upload** (§3.6): CMDCENTR's personnel → modify_agent (AGENTMOD) → Square stores the appearance (`00334000`), then, logged in, the record is rebuilt and uploaded (`online: stats uploaded (agent edit, status 0)`) before the save flow (`00441a10`). Offline it does nothing, as the original's `004294c0` check.

**Evidence.**
- **Unit tests** (`tests/online_server_tests.cpp`): `test_relay_codec` (every kind, the bad magic, short and oversized datagrams), `test_relay_core` (register, same-world forwarding, another world dropped, unknown tokens refused / dropped, the rate limit costing the sender, idle endpoints, max endpoints, close), `test_relay_server` (the ticket after login for a port client with `cap::Relay` only, none for a PS2-kind session or without the capability, RelayPeer before the JoinGame response, the external port rule), `test_relay_socket` (`RelaySocket` over a real loopback relay: virtual addresses in and out), `test_upnp` (the parsers, and a scripted IGD: SSDP, the description, AddPortMapping with a taken port (718: the next one), GetExternalIPAddress, DeletePortMapping, every port taken, and no router at all), the settings, and `test_online_lobby_host` (the ticket on the link, the agent edit's upload, the leave clearing the link).
- **Two instances, direct** (`tools/run_online_two_instances.ps1`): the host opens 3658 (`game port 3658`, UPnP skipped on the loopback socket), the joiner logs `LAN JOIN_REQ to 127.0.0.1:3658 (direct)` (with `, the relay if it has no answer` added when the server runs a relay) and `in-level path: direct to the host`.
- **Two instances, forced through the relay** (`-Relay`: the server gets `--relay-port`, both games `--online-relay force`): both get tickets, the joiner logs `in-level path: through omega_server's relay (port-only)`, the server logs both endpoints, the first datagram each way and the forwarded count (before 132ln5h3: 3933 datagrams, 190715 bytes; after its rebase, with the original's move-only locomotion: 203 datagrams, 15777 bytes; 0 dropped in both), and the level runs to the stored game result as in §9.9. The script prints `ONLINE TWO INSTANCES RELAY RESULT ok`.
- **The online screens** (`tools/run_online_screens.ps1`): CMDCENTR → personnel → modify_agent → Square, checked by `online: stats uploaded (agent edit, status 0)`.

**Follow-ups.**
- ~~NAT-PMP / PCP mapping beside UPnP IGD.~~ Done in 132on2f (§6.13, §9.11).
- ~~A lobby or HUD notice of the in-level path.~~ Done in 132on2f (§6.13, §9.11).
- How the original's host address reached the MLS (MGCL, not decoded), whether retail runs rt_upnp, and what sets `0x0058d178`.
- The original-wire (SCE-RT) layer for PS2 clients (§8.3); a PS2 never uses the relay.

### 9.11 PCP / NAT-PMP, the connection-path notice and the server's status (132on2f)

**What runs.**
- **The mapping chain** (§6.13): UPnP, then PCP, then NAT-PMP, on host start. PCP and NAT-PMP mappings are renewed at half their lifetime, and the leave and the exit delete them.
- **The notice** (§6.13): the front end's notice overlay and the HUD ticker in the level, only for a welcomed port session.
- **`status`** (omega_server's console and admin command): the health line.

**Evidence.**
- **Unit tests** (`tests/online_server_tests.cpp`):
  - `test_portmap`:
    - the NAT-PMP and PCP codecs, byte by byte, and a NAT-PMP gateway's version-0 reply to PCP;
    - against `FakePortMapGateway`: PCP mapped (a taken port gives the next one, the external address, the lifetime), renewed and deleted;
    - a NAT-PMP-only gateway: PCP refused with version 0, then NAT-PMP mapped with its external address, renewed and deleted;
    - refused (both reasons joined) and silent (no answer, one send each, a failed renewal);
    - every method off.
  - `test_portmap_notices`: two `OnlineLobbyHost`s host against a real `OmegaServer` over TCP and a fake PCP gateway.
    - The port client (hello) logs and returns `Connection: PCP mapped ext port N`.
    - The original-kind session (no hello) maps its port too but gets and logs no notice.
  - `test_admin_status`: the uptime (`1d 01:01:01`), the connections by kind, the players in a game, the games, the banned accounts and the relay off / on.
- **Two instances, a fake gateway** (`tools/run_online_two_instances.ps1 -PortMapTest natpmp|pcp|refuse`):
  - The host's chain runs on 127.0.0.1: `PCP: the gateway speaks only NAT-PMP`, then `NAT-PMP: the gateway 127.0.0.1:P forwards UDP 203.0.113.7:3658 to 127.0.0.1:3658 (lifetime 7200 s, renewed at half)`.
  - HostEndpoint gets the external port and the server keeps the local port for a private host address (`not the router's forward 3658`).
  - The forward is removed at the game's end.
  - The HUD notice is `Connection: NAT-PMP mapped ext port 3658`, and the HUD ticker shows it (`shows slot 1 "Connection: ..."`).
  - The joiner shows `Connection: direct to the host` on the front end and in the level.
  - `refuse` shows `Connection: port mapping failed - see the port-forward guide (UDP 3658)`.
  - The default run checks the loopback skip and its notice; `-Relay` checks the joiner's `Connection: relay through omega_server`.
- **Windows PowerShell 5.1 from a path with spaces:** see the 132on2f report.

**Follow-ups.**
- IPv6 PCP (a PCP server on an IPv6 gateway), and PCP's ANNOUNCE / epoch tracking. The mapping is renewed at half its lifetime regardless, which covers a gateway reboot within one renewal period.
- The notice's text is English only (the port's notices have no localisation table yet).

### 9.12 Contacts, recent players, the chat filter and the server's operation (132on2g)

**What runs.**
- **Free ports and clean-up** (§6.14): every test script starts its own `omega_server` on a system-picked port
  (`--port 0`, `--relay-port any`) with `--parent-pid`, stops it with a per-run admin token, and fails if a server is
  left running.
- **Durable stores and log rotation** (§6.14): atomic, flushed writes; recovery from the backups at start; the log
  rotates at `log_max_bytes`.
- **Shutdown and restart** (§6.14): `shutdown` / `restart` with warnings, `cancel`, SIGTERM and the Windows service's
  Stop; the deployment files in `tools/deploy/` (ONLINE_DEPLOY.md §5).
- **Contacts** (§3.7, §6.15): the original's buddy messages on the PS2 wire (214/215, 261/262, 258/68, 259, 260, 65/66),
  for every client kind, kept in the social store.
- **Recent players and the chat filter** (§6.15): the PORT-ONLY recent-players list (`F081`) for port clients that
  announce `cap::Social`; the server's chat filter, with a port player's own choice (`online_chat_filter`, `F082`), and
  the original's TextFilter (152 → 153).

**Evidence.**
- **Unit tests** (`tests/online_server_tests.cpp`):
  - `test_buddies`: invitations online (259 forwarded, 260 accepted, contacts both ways, the inviter's notice) and
    offline (kept once, listed by 261 at the next login, declined); the refusals (oneself, an unknown name: -998);
    215's rows with the contact's online state and world; 66's removal one-sided; 215 before a login; the admin
    `contacts`; the store's reload.
  - `test_recent_players_and_chat_filter`: a PS2-kind session gets the filtered chat and no extension; a port player
    who chose no filter gets the plain text; TextFilter masks; `filter off` / `filter test`; the recent players both
    ways after a join (the port host gets `F081` with the PS2 player's platform, the PS2 session gets nothing, a port
    session without `cap::Social` gets no list); the admin `recent`.
  - `test_lifecycle`: `shutdown 60` with its notice (and the PS2 session's private chat from `omega_server`), the
    30 s mark, `status`, `cancel`; `restart now` closing the game and every connection; `shutdown soon` read as 60 s.
  - `test_durable_files`: the atomic write and its backup; recovery from `.bak.1` with the bad file kept as
    `.corrupt-T`; no parsable backup refused; the log's rotation (three times, two kept), `log_max_bytes=0`, and the
    open log readable by another reader.
- **Scripts.** `run_online_loopback.ps1`, `run_online_screens.ps1` and `run_online_two_instances.ps1` (default,
  `-Relay`, `-PortMapTest natpmp|pcp|refuse`) on free ports, each ending with the server's graceful shutdown in its
  log. The two-instance run also checks the recent players: both games send 261, get the port-only list, and the
  social store holds `recent` both ways.
- **Deployment.** The example config smoke-started and stopped cleanly (exit 0); `--service` outside the SCM refuses
  with error 1063.

**Not tested here [U].** The Linux build, the systemd unit and the Docker image (no Linux compiler or Docker on the
agent's machine); installing the Windows service (needs an elevated shell).

**Follow-ups.**
- The recent-players list (`F081`) is received and logged by the port's lobby but not shown on a screen yet.
- Message 163's clan event tags are not decoded; live port invitation delivery currently uses unsolicited 101.
- A Linux and Docker build in CI.

### 9.13 Anti-abuse and the load test (132on2h)

**What runs.**
- **Anti-abuse** (§6.16): login-attempt limits per address and per account, chat limits per player and per address
  with a flood kick, address blocks after repeated flood disconnects, `abuse:` log lines, `limits` / `limits clear`,
  and the `status` lines. All configurable, 0 turns each off.
- **Load** (§6.16, ONLINE_DEPLOY.md §12): `omega_server load` with 64 and then 128 concurrent clients (every 8th
  original-kind) through sign-up, login, the lobby and chat, create / join, relay traffic and leave. The four hot spots
  it found are fixed.

**Evidence.**
- **Unit tests** (`tests/online_server_tests.cpp`):
  - `test_anti_abuse`: the keys' defaults and parsing; the per-address limit (sign-ups count) with its refill and
    `limits clear`; the per-account limit across addresses and the pruning; a chat flood dropped, told and kicked; an
    original sender told by a private ChatFwd from "omega_server" and no extension; flood disconnects blocking the
    address, its expiry and pruning, `limits clear` lifting a block.
  - `test_password_workers`: with a deferred password runner, the sign-up and login answers wait for the work; a
    second request of the connection meanwhile is refused; a connection gone meanwhile gets no answer and is not
    logged in; two sign-ups of one name at once give Success and AccountAlreadyExists; `status` counts the jobs.
  - The PBKDF2 / HMAC known-answer vectors still pass after the PBKDF2 rewrite; the TCP loopback tests run the
    server's `tick()` as omega_server does (the coalesced roster).
- **Script.** `tools/run_online_load.ps1`: `LOAD RESULT ok` with 64 and 128 clients (every relay datagram echoed,
  0 extension frames to original-kind clients) and the abuse scenario (all five `abuse:` log patterns), its servers
  shut down and checked gone.

**Follow-ups.**
- The store writes still run on the loop (about 15 ms once a second under a sign-up burst); a writer thread would
  remove that.
- The admin `password` / `create` commands and the one-time digest upgrade still hash on the loop.

### 9.14 CONTACTS and NETMESS' rows (132on2h, stage 2) [D] [G]

**What runs.**
- **CONTACTS** (GuiNetContacts, vtable `004ddc20`, `002adfc0` over the lobby screen `0033f480` with `+84` 4): the
  command centre's online panel → "contacts" (`00296278`, the navigator's op 4). Its activate `002ade60` leaves the
  main channel and opens the contacts (`0044df80`: GetBuddyList_ExtraInfo 214, the list in `+c8`); its deactivate
  `002ade00` closes them (`0044dd20`) and the lobby channel is joined again. The event `002adab0`:
  - **Invite** (`invite_contact`): the name keyboard (`0032b4f0`, reply `0xc`); its OK runs AccountGetID (23 / 24,
    `00451370`, §3.2), then the add `0033c7c0` → `0044db60` under a wait popup (LOBBY_STR57): the own agent (error
    `0x25`), a contact already (`0x1e`), an unknown name (`0x1d`) or another failure (`0x2a`) pick the error text, else
    AddToBuddyListConfirmation (258) and the popup "invitation sent" (LOBBY_STR58).
  - **Remove** (`remove_contact`): the prompt (popup kind 5, reply `0xd`), then RemoveFromBuddyList (65) under a wait
    popup and its result's popup.
  - **The list** (GuiMissionList over `+c8`, the same `002ac470` filter as JOINMIS): JOIN GAME lists only contacts in
    a joinable game, CHAT (and the other buttons) the contacts online; the columns follow the focused button
    (`0033d8e0`).
- **NETMESS' rows** (GuiNetMessageArray, vtable `004deb80`): the row draw `00347b40` (the selection bar, the same
  instructions as GuiMissionList's `002ab2a0`) and the cell draw `00348530` (column 0 the type's icon, 1 the sender or
  the system name, 3 the type's `NetMessage%d` text; the type's colours). A type-1 message (a contact invitation) shows
  Decline / Accept; Accept answers 260 (§3.7).
- **The decorator event `onWake`** (`004ba378`, NETMESS' buttons) is hosted (it was the joiner's crash).

**Goldens and tests.**
- The 30 `--132on2h` goldens (`tests/gui_runtime_goldens_132on2h.hpp`, test "Front-end GUI online contacts (132on2h)"):
  CONTACTS' build, activate / deactivate, the lists, the invite (its four errors and the success) and the remove.
- "NETMESS message rows and cells 00347b40 / 00348530 (132on2h)": the rows and cells drawn for messages of types 1, 9
  and 10.
- The server test covers AccountGetID (known and unknown names).

**Evidence.** `tools/run_online_two_instances.ps1` (§9.6): after the room's chat the host opens CONTACTS, invites
"Lian" by name (AccountGetID, 258, the "sent" popup); the joiner opens NETMESS from JOINMIS (START), sees the
invitation's row and accepts it (260); the host's reopened CONTACTS lists Lian (online). Eleven checks cover the
logs and the server. With `-Capture`, every front-end screen is kept as a BMP, and the script's `capture NAME` step
(PORT-ONLY test) keeps CONTACTS with Lian listed.

**Not ported (follow-ups).**
- ~~Joining a contact's game from CONTACTS~~: done in 132on2i (§3.7.1, §9.15).
- ~~AGNTINFO and AGENTCEL~~: both are hosted, including persistent cells and the member/message screen (§3.7.2).
- The admin broadcast reaches port clients as notice 3, not as a NETMESS row (a PS2 session gets the private ChatFwd,
  which NETMESS lists as type 9).

### 9.15 The join from CONTACTS, AGNTINFO and agency cells (132on2i) [D] [G]

**What runs.**
- **The game cache** (§3.7.1): `OnlineLobbyHost` keeps the session's `+118`. While CONTACTS is open (state 6) the
  contacts' tick asks GameInfo for each contact in a game (`online: contact NAME's game W: GameInfo sent (0044ebd0
  ...)`). The responses are cached (`online: game cache (contacts): world W, P/M player(s), mission, creator,
  status`), and the changed entries are applied to the open lists (`GuiHost::lobby_game_cache_take`). The join's own
  GameInfo is cached too (`online: game cache (join): ...`).
- **CONTACTS' JOIN GAME** lists a contact in a game once the cache holds it. Cross on the row joins (`0033e7f0` with
  `+b5`), with the another-agent prompt when the game's name names another agent.
- **AGNTINFO** mode 1 (§3.7.2): the record (`online: agent ID's record (GetAccountStats): ...` or `from the cache`),
  the appearance and the two buttons; "01" sends the contact invitation (258).
- **AGENTCEL** (§3.7.2): the online panel asks a non-member to create a cell. CreateClan now persists it and reopens
  the hosted member screen. Members, status and message are loaded; leaders can invite, set the message and remove,
  while members can resign and leaders can disband. Cell invitations appear as NETMESS type 0 and accept/decline
  through the original response request.

**Goldens and tests.**
- The 34 `--132on2i` goldens (`tests/gui_runtime_goldens_132on2i.hpp`, test "Front-end GUI online contacts' game join
  over the game cache (132on2i)"):
  - 19 cover the cache, CONTACTS' lists and the join (with and without the prompt, its yes / no, the join's failure);
  - 15 cover the agency-cell entry: the question, no AGENTCEL resource, its no and yes (pad and event), CreateClan's
    success, each error text, the retry, an empty name and Triangle. Tree 42 is an AGENTCEL tree.
  - a focused hosted continuation uses tree 42 with live member services and verifies member loading, the agency
    message and the set-message keyboard.
- AGNTINFO mode 1 has no EE golden: the screen's 3D agent (`00406ec0` / Skl_Load) needs the level's model data, which
  the GUI harness does not load. The native "Online server" test covers its host side (`OnlineLobbyHost::agent_stats`
  for a known and an unknown account, `is_contact`, live cell creation/open/message/destruction). The server test
  covers persistence, invitations and answers, member lists, authorization, removal and disband.
- The "Online server" test also covers GameInfo's GameStats `+c` and the contacts' GameInfo (MessageID `"1"`).
- `tools/run_online_two_instances.ps1 -AgencyCells -EmptyCard -NoRetry` passes with two natural clients. Teresa and
  Lian create fresh profiles, register and log in; Teresa accepts the retail creation prompt, creates `OmegaCell`
  through CreateClan 84/85, opens the hosted AGENTCEL member screen, and persists matching `cell` and `cell_member`
  rows. The run continues through contacts, chat, password-protected game creation/join, direct LAN play, a
  two-player WorldReport and results. This live path found and fixed a missing `GuiNetAgencyCell` base draw/save
  dispatch that the scripted GUI continuation did not exercise.
- `tools/run_online_two_instances.ps1 -AgencyCellLifecycle -EmptyCard -NoRetry` passes the complete natural lifecycle:
  message update, invite/accept, two-member views, resignation, reinvite/accept, member removal and disband. It then
  starts a fresh server from the captured active store; Teresa opens the persisted two-member cell with its updated
  message, and both clients complete the contacts/game/results flow. The command reports both
  `ONLINE TWO INSTANCES CELL RESTART RESULT ok` and `ONLINE TWO INSTANCES CELL LIFECYCLE RESULT ok`.

**Evidence.**
- `tools/run_online_two_instances.ps1 -ContactJoin`: the joiner joins the host's game from CONTACTS instead of
  JOINMIS. It checks CONTACTS, the contact row in a game (status 3), the GameInfo, the cached game and the join.
- The script is **retry-safe**. A run that fails for a transient reason (a game process exiting non-zero, such as
  the in-level stop of `research/INLEVEL_VU_RSQRT_003ade70.md`, fixed since by 132ms5d; a timeout; the host's game never created) is kept
  as `<out>-attempt<N>-failed` and run again with a fresh omega_server on new free ports. `-Retries N` sets the
  number of retries (default 2) and `-NoRetry` runs one attempt. The last RESULT line names the failed attempts.

### 9.16 Headset and voice (133on1) [D]

**What the original does.**
- **The lobby.** `SFOLobby_AudioStartup` `00454050` (`cHeadSet_JoinChannel(connection, 0)`), `SFOLobby_AudioOnFrame`
  `00453fe0` (`cHeadSet_NextFrame(1)`, run by AGENTCEL's intel `0044b180`) and `SFOLobby_AudioShutdown` `00453fb0`
  (`cHeadSet_LeaveChannel`)
  each do nothing while the session's `+23d5` is set. `+23d5` is the INI key `LOBBY_DISABLE_HEADSETS`, and the disc's
  `SFO_GAME.INI` sets it to 1: **the retail game never opens a lobby voice channel.**
- **The level.** `Libs/SFOLib/Source/HeadSet.cc` (`004373a0..00438adc`): `cHeadSet_DetectAndSetupUSB` `004384c0`
  (the USB headset through LGAUD.IRX), the record / play callbacks `00437f90` / `00438240`, `cHeadSet_NextFrame`
  `00438770` and the DME object class `HeadsetSemaphore` (`004378a0`, owner `00437600`: one talker at a time). The
  stream is NetStreamMedia (`002ec7d0..00315a28`: channels, per-connection enable, the record callback). The HUD's
  `headset_playing` / `label_talking` (`0045d960`, hosted since 132hud5) show who talks. `slider_voices` in the options
  is the voice-over (dialogue) volume, not a chat setting.
- **The port.** The headset library's init `003241c8` returns -1 (no headset: NET_INLEVEL.md, LAN_PLAY.md), so
  `0x00582b90` stays 0, `00438770` sends nothing, `00437bf0` returns at once and the HUD's talking label stays clear,
  exactly what a PS2 without a headset shows. No option is added or removed.

**Decision.** No PORT-ONLY voice replacement in 133on1. A faithful one would need a capture / playback device layer
per platform (PC, Vita, PS5), a codec standing in for NellyMoser, the NetStreamMedia channel model and a relay path for
NAT, all for a feature the shipped configuration switched off in the lobby and that only a USB headset enabled in the
level. The options stay the original's; the in-level headset path stays the original code with its device absent.
If it is taken up later, the boundary is `003241c8` (device present) and NetStreamMedia's record / play callbacks,
with the stream carried on the LAN / relay socket as a labelled PORT-ONLY channel.

### 9.16b A full mission through omega_server (133on1)

`tools/run_online_two_instances.ps1 -FullMission -EmptyCard -NoRetry -Address 127.0.0.137` plays TORONTO1 after the
online create / join with `run_lan_natural_end.ps1`'s assisted host route (the authored pilot's eight-row prefix,
`--pilot`, god mode from frame 11500, `--weapon-models`), the joiner idle, `--lan-end-results --debrief-advance 30
--gui-overlay` on both, and checks MissionDone -> RequestLevelEnd, the success ENDLEVEL sent / applied, the SCORES
debrief, the debrief's end, the front-end return and `online: the level ended (completed)` with the game-end
statistics and the server's result. The original has no ladders or rankings (no caller of those MCL calls, §3.6).
- First run: the host stopped at frame 3652 on the unhosted multiplayer branch of cHuman_PlayQuip `0018c770`; now
  hosted (the speaker's slot from the local player's network key; NPCs 0).
- Second run: everything through the level (online create / join, direct LAN path, both characters, PlayerReports,
  the two-player WorldReport) passes; the host's pilot then stalls at frame ~4400 (`goto 2 50 1.0 1500` timed out
  58 m from its target at (47.5, 13.7, 0.9)), so the mission end is not reached. The same assisted route is known to
  diverge in a LAN world (run_lan_natural_end.ps1's header); this is a gameplay / pilot gap, not an online one.

### 9.17 The online flow against the original client: what is served (133on1) [D]

The SFOLobby code calls 59 MCL functions. The ones the port's screens reach are served on their original layouts
(§3.2, §3.7). The rest, with their callers and the port's state:

| MCL call (registration) | Caller | Port |
|---|---|---|
| SetLocalizationParams (163 / 164) | `0044d3d0` (connect) | **served (133on1)**, sent by the port's connect |
| RT system message (RT 28) | `00445f90` | **served (133on1)**: clan / contact / server events |
| GetAllClanMessages (126 / 127), DeleteClanMessage (114 / 115) | `SFOLobby_CellSetMessage` `0044a420` | **served (133on1)**; the port's set-message runs the original's get-all / delete / send order |
| GetClanInvitationsSent (122 / 123), RevokeClanInvitation (104 / 105) | `00449510`, `00449660` (no screen caller found) | not served (no caller reached) |
| SessionEnd (5 / 6) | `SFOLobby_AccountLogOut` `00445850`, `0044ca90` | not served: the port closes the TCP session (port-only boundary) |
| GetMyIP (27 / 28 by this count) | `0044c620` | not served: the port reads its own address (record `+f4`, PORT-ONLY) |
| UpdateClientState, MediusConnect / Disconnect (MLS / MAS) | `0044c940`, `0044ce60`, `0044d200` | not served: one omega_server stands for MAS and MLS (PORT-ONLY boundary) |
| GetUniverseInformation, GetLocations / PickLocation | `0044cd20`, `00442d80` / `00442840` | not served: `MUIS_SKIP=1` on the disc; ONLIPREF lists omega_server (§9.7) |
| CreateChannel / JoinChannel / GetChannelInfo / FindWorldByName (the lobby channel) | `004524c0`, `00452050`, `00451d70`, `00451ed0` / `004526d0` | the game world is served (CreateGame 253 / JoinGame 35); the chat channel is the port's state 4 (PORT-ONLY, §9.3) |
| SetGameListFilter (78 / 79) | `SFOLobby_FilterGameListByMyMission` `0044e1a0` | not served: omega_server sends every game and the client filters by the name fields (§3.4) |
| BuddyGetPermission | `0044db60` | the port goes straight to 258 (§3.7) |
| GetPlayerInfo | `00451200`, `0044ddc0` | served as GetAccountStats (49 / 50, the record) |

The screens: ONOFFSEL, ONLINECN, ACNTLOGN, CMDCENTR (online), ONLIPREF, MSNSETUP, JOINMIS, NETMESS, CONTACTS, AGNTINFO
and AGENTCEL are hosted. The online-specific gaps left are the PCSX2 / original-wire transport (§8.3), DNAS (bypassed,
§6.6) and voice (§9.16, decided).

### 9.18 The full AgentData before the statistics: a headless joiner and the roster (134p5n3) [D]

2026-11-02: the first cross-platform game (PS5 host on the original wire, PC joiner) stopped the PS5 about 3 s after the joiner arrived, with `agent profile 00336140: a +b50 that is no rank row`. The host sat on its roster GuiEquipmentSetup; the PC joiner ran with the headless `--loadout` (no roster screen).
- **The original.** A network level start always opens the roster; `002a2f00` sends the full AgentData (`0012eee0(G, 0, 0)`) at its first sight of each player, the local one included, and the world's statistics packets (`00133420`'s tail, every three seconds) come only after the loadout. The receiver's full update (`003314f0` .. the refill `00335e50`) writes `+b50`, the rank row's address; a statistics packet (`00330e40`) writes only the statistics words and raises `+b70`. The roster draws the name and rank of a player whose record has `+b70` (`00185c70`), and `00336110` formats `"S_%s"` with `*+b50`; on a record no full update reached (`+b50` = 0 after `003361e0`), the original loads from EE address 0 (not portable; never reached when every sender goes through the roster).
- **The port.** The headless `--loadout` (a PORT-ONLY test convenience: the screen's Accept without the screen) skipped the roster and its sends, so the joiner sent statistics only. play_main now runs the roster's first-sight sends for such a run (once for the local player, once per remote human placed later), before that frame's statistics packet. `00336140` names the `+b50` = 0 case.
- **Evidence.** `run_online_two_instances.ps1 -HostRoster` (the host stays on the roster, the joiner joins with `--loadout` and plays): the previous build stops the host with the same message; the fixed one applies the joiner's full update first ("LAN AgentData full from client 1") and the roster shows its rank.
- **Other stops two agents with real statistics can reach** (checked): `profile_rank_row` (`0045fb40`, the debrief) has the same `+b50` precondition and is covered by the same send; the refill's own throws (`+d4` exponent 255, a time word of 2^24 or more, an unlock bit past `+b4f`) take the sender's values, which the sender's own refill already accepted; the AgentData receive's level count must match the receiving registry (same disc).

## 10. Evidence

- **Unit tests.** `tests/online_server_tests.cpp` (in omega_core_tests, "Online server") covers:
  - hashes against known vectors;
  - codecs;
  - accounts and the file round trip;
  - login and moderation (ban with expiry, refusal path, unban, kick);
  - games, chat and mixed platforms;
  - the original-kind session receiving no extensions;
  - the mixed-game cheat policy;
  - policy versions and re-acceptance, announcements;
  - a TCP loopback.
- **Demo.** `omega_server demo 127.0.0.1:10075` against a running server:
  - a client is shown the usage policy and declines (it leaves for ONOFFSEL);
  - the host is shown the usage and privacy policies, accepts them, gets the announcement, creates an account (and is refused a duplicate and a wrong password), logs in, joins the lobby and creates a game;
  - the joiner signs up, logs in, sees the game in the list with the host's PC badge, joins and gets the host's address, then chats;
  - both see the cheat policy.
- **The game's screens (132on2).**
  - `tools/run_online_screens.ps1` gives `ONLINE SCREENS RESULT ok` (§9.1).
  - The "Online server" test also covers `OnlineLobbyHost` against a real TCP server (`test_online_lobby_host`).
  - The ONLINECN goldens: test "Front-end GUI online connect with a lobby session (132on2)".
- **Mods online (132md4, folded by 132on2c).** `tests/mod_online_tests.cpp`: the report codec, the classes, the
  fingerprint, the three policies, `OmegaServer`'s refusals and notices (and a PS2-kind session's `F060` ignored,
  never refused), and a TCP loopback with the port's lobby sending its report to the server (§6.9).
- **132on2b.** The `--132on2b` / `--132on2c` / `--132on2d` goldens (ACNTLOGN, CMDCENTR, MSNSETUP and JOINMIS); `tools/run_online_screens.ps1` through CMDCENTR online; `tools/run_online_two_instances.ps1` gives `ONLINE TWO INSTANCES RESULT ok` (§9.6).
- **132on2c.** The 39 `--132on2e` goldens (ONLIPREF, NETMESS, JOINMIS' room chat and player list); the server tests `test_game_password`, `test_ps2_kind_gets_only_original_messages` (§8.1); the two-instance run with chat and a password-protected join (§9.6).
- **132on2d.** The record `002cbd40`'s 62 EE goldens (`tests/stats_record_goldens.hpp`, test "Online statistics record 002cbd40 against the EE (132on2d)"); the server tests `test_stats_and_results` (the four messages, the store's round trip, the result, the backup) and `test_operations_limits` (the throttle, the rate limit, the connections per address, the registrations, the digest upgrade, the atomic writes); the two-instance run with the stored result (§9.9).
- **132on2e.** The relay, UPnP and settings tests, the two-instance runs direct and forced through the relay, and the agent edit's upload on the online screens (§9.10).
- **132on2f.** `test_portmap`, `test_portmap_notices` and `test_admin_status`, and the two-instance runs with `-PortMapTest natpmp`, `pcp` and `refuse` beside the default and relay runs (§9.11).
- **132on2g.** `test_buddies`, `test_recent_players_and_chat_filter`, `test_lifecycle` and `test_durable_files`; the
  loopback, screens and two-instance runs (default, relay, the three port-map runs) on free ports with a graceful stop and
  the recent players checked; the example config's smoke start (§9.12).
- **133on1.** `test_system_messages` (ParseSystemMessage / 0x00445f90 cases, the RT body, SetLocalizationParams and
  the server message as an RT system message), `test_agency_cells` (the polled invitation keyed by the leader, the
  ClanConfirmation / ClanKick / ClanResign / ClanDisband events, GetAllClanMessages / DeleteClanMessage),
  `test_buddies` (BuddyConfirmation / BuddyRemove), `test_protocol_fuzz`, and
  `tools/run_online_two_instances.ps1 -AgencyCellLifecycle -EmptyCard -NoRetry -Address 127.0.0.137` (the events seen
  by both clients as NETMESS rows, the kick read and dismissed, the 20 s invitation poll).
- **132on2h.** `test_anti_abuse`, `test_password_workers` and `tools/run_online_load.ps1` (64 and 128 clients,
  §9.13); the 30 `--132on2h` CONTACTS goldens, the NETMESS rows test and the two-instance run's contacts flow (§9.14).
