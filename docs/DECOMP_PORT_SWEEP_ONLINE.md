# Decomp sweep: the LAN / online functions (checkpoints 132fx5, 133on2)

Source: the review inventory's class F "multiplayer / online only" (319 functions, 49 of them in the
`unported.txt` list), the decomp's matched C (`src/lib/medius/*`, `src/main/backpack/*`; the decomp is now being
moved to the original file names, so find functions by address or by the prototype name) and its asm where it is
unmatched. Names are the prototype names from `132sym1`'s mapping (retail address -> name).

## The boundary (PORT-ONLY, unchanged)

The original's online service (Medius lobby, DNAS, the RT message client `rt_msg_client_*`, NetStreamMedia voice)
is replaced by the port's own layer: `LanSession` / `LanTransport` (LAN), `omega_server` (online, ONLINE.md) and
`LanDme`, which answers the game's DME API calls by their original addresses (NET_INLEVEL.md section 3). What
stays original is everything the game computes on its side of the DME API and the DME library tables the port runs
natively (`src/main/DME/dme_library.cpp`). The world join `NetIConnect 002e0118` (002e0210 / 002e0760: the socket,
`002e51f0`'s world, +0x428..+0x44c, the member list) is the line: LanDme's barrier makes world 0 itself
(PORT-ONLY, labelled in `lan_dme.cpp`).

## Batch 1: LanDme against the decomp's DME C (`src/port/net/lan_dme.*`)

Compared: NetJoin2 002e15e0 (the level start barrier), ArbitrateJoinPacketHandler 002e8228, ElectSessionMaster
002e8730, AcceptClientIntoGame 002e8c50, NetCompleteJoin 002e5d68, NetClientJoins 002db720,
NetIGetMyClientIndex 002dd178, the API wrappers 002ea508..002ecf08.

| Item | Original | Port before | Now |
| --- | --- | --- | --- |
| [x] API gate | every wrapper: 0x11 before the init (`0x0048c4d7`), 0x2b while not running | only 002ea0a0, 002eb7a0, 002ec6a0, 002ec738, 002ecf08 | also 002ebaf8, 002ebba0, 002ebc48, 002ebce0, 002eabf0, 002eac88, 002ec4f8, 002ec580, 002eb9a8 |
| [x] NetGetMyClientIndex 002ebaf8 | 002dd178: *out = 0x100; 0x11 without `0x0048c458`; world >= 4: 0x17; world lookup; world +0x400 | the transport's index; world 1..3: 0x17 | as the original; world 1..3 give 0x100 and 0; PORT-ONLY: world 0 before the barrier made it gives the transport's index |
| [x] START_READY counts | 002e15e0's message is 4 bytes `{3, client, (u8)+0x14, (u8)+0x18}`: the game's 500 arrives as 0xf4 and the host's 002e8c50 reserves 244 handles | the full u16 | the low bytes |
| [x] 002e8228 member state | member +0x14 = the message's byte 0 whatever it was | only from 0 | always 3 |
| [x] Session master +0x404 | NetSetSessionMasterClientIndex 002e5550: 0x100 at the world join, the host itself at 002e8730 / 002e15e0 alone | never written (0 from the zeroed allocation) | 0x100 at the barrier's world, the local client at the host's or the alone start. A joiner keeps 0x100, so its SendClientDataStreams 002e4228 returns at once as in the original |
| [x] NetClientJoins 002db720 | the joined client's record (002db270 if none), +0 = `0x0058806c`, member +0x29 = 1, 002db470, the callback, 002db550 | member +0x29 only | the record steps added (the joiner now has the host's record) |
| [x] NetCompleteJoin 002e5d68 | `0x0048c440` = 1, then the callback; the callback words `0x0058df88` / `0x0048c478` cleared after the call | LanDme's own flags only | the memory words too |
| [x] NetISendMyClientUpdate 002db550 | the local record to the peers (message *0x00598410, received by 002e6c30 -> 002db8e8) | not done | exact 0x24-byte payload after each joined callback; 002e6c78 updates the sender's five halfwords and the 14 bytes that fit at +0x16 |
| [x] 002e8c50's second message | *0x00598424 with the join order (002e8e40: max member +0x24 + 1), and three pings 002e1d50 | not done | join order allocated and propagated to every peer; the transport's clock sync still stands in for the three pings |
| [ ] Session clock | 002ddb08 returns `0x0058806c` (kept by the update 002e4a30) | the live estimate (local clock + the JOIN_ACK offset) | unchanged (the update writes the same estimate to `0x0058806c`; within a frame they agree) |

Evidence: the decomp's `medius_2E15E0.c`, `medius_2E80D0.c`, `medius_2E85B8.c`, `medius_2E8A00.c`,
`medius_2E5D68.c`, `medius_2DB388.c`, `medius_2DD030.c`, `medius_2E5420.c`, `medius_2EA508.c` (all matched).
Tests: `lan_inlevel_tests.cpp` checks +0x404 on both games, `0x0048c440`, the cleared callback word, both peers'
record fields and names, join orders 1 / 2 on both member lists, and 002ebaf8 for worlds 0, 2 and 4.

## DME data streams: unreachable, documented (not ported)

SendClientDataStreams 002e4228 (UNMATCHED), NetGetDataStreamPacket 002e3f20, SendCloseDataStream 002e4078,
DmeFree 002dd328 and rt_circ_buf_* (destroy 002f5348, free 002f53b8, normalize 002f56f8, get_used 002f5818) are
reached only for a second-space slot in state 2. A slot gets there only through NetIOpenDataStream 002e2878, whose
one caller is the wrapper NetOpenDataStream 002eb150, and a scan of the ELF (jal / j targets and aligned data words)
finds no reference to 002eb150, NetRegisterDataStream 002ea380, NetAddToDataStream 002eb260, NetEndDataStream 002eb318,
NetGetDataStream 002eb6f8 or NetDataStreamBytesFree 002ec018. The other rt_circ_buf callers are the RT message client
(00300bd8 / 00300d68) and NetStreamMedia (002fd3dc ..), both behind the PORT-ONLY boundary. `dme_library.cpp`'s
002e4228 keeps its throw, now citing this.

## Batch 2: the backpack in a network game (`src/main/backpack/*`)

Before: each multiplayer block threw (or would, the play's backpack host never sets `multiplayer`).

| Item | Address | Now |
| --- | --- | --- |
| [x] NewBackpack 00257640 | the id's top byte = local client + 1; +308 = local; +10 = +c; +14 = 0 off the session host (`*005721c0`); NetMap_BindReceiver 003fb650(+10, owner, bp) with the owner the local client on the session host, else 002ebba0's | native; the bind is an event |
| [x] GarbageCollect 00257a40 / 00257b7c | the eviction's two loops only take the local client's backpacks (+308) | native |
| [x] Remove 00254770 | the local client's own drop sends InventoryMsg *005061b0 {+20 4, +24 1, +28 bp, +2c -1} (Event_Send 003c9420(msg, bp, 0)) | native; the send is an event |
| [x] HandleMessage 00254600 (002546d0) | another client's backpack: InventoryMsg {+20 4, +24 2, +28 bp, +2c picker} to its owner (cNetObj::SendMessage 003fb020(+c, msg, -1, +308)) | native; an event |
| [x] cPickupMenu::AcceptChoices 00251920 (002524a8) | the drop message InventoryMsg {+20 4, +24 0, +28 the menu's backpack, +2c local} sent to the actor | native call to the host's `network_inventory_message` (the single-player hosts throw naming 002524a8) |
| [x] The LAN bridge | the events above to LanNetCore (003fb650 is native there; InventoryMsg's net registration) and `BackpackObjectHost::multiplayer` / `local_index` / `hosting` / `session_host` set in a LAN play | LanNetCore binding plus reliable PORT-ONLY channel 0x03; CombatPlay applies cNetBackpackMsg types 0–5, directed pickup replies and menu sends |

Evidence: the decomp's matched `func_00257640.c`, `func_00254770.c`, `func_00257A40.c`, `backpack_2542E0.c`
(cBackpack_v01) and the asm of 00251920. Tests: `tests/backpack_network_goldens.hpp` from
`tools/ee/gen_backpack_network.py` (the EE interpreter with `*005721c8` = 1: constructor, cap / eviction, destroy;
the 002ebaf8 / 002ebba0 call counts and `*00494178` compared), run by `test_backpack_network`. The LAN in-level
test checks the bridge's type / owner / object / target / origin bytes; the combat-play test checks remote create
and bind, destroy, request, ownership update, directed pickup, already-in-use and the local-client picker index.
Remote full IDs map to separately allocated mission-script object IDs, avoiding low-24-bit collisions between peers.
The mission-script host test registers two peers' identical low-24-bit counters, verifies distinct local receivers,
idempotent retransmission, and successful inventory-message receiver lookup through both full IDs.

## Restore review and validation (2026-10-27)

The two batches and the generated address-index update were restored without commits on current main
03d46abb. The generated index was regenerated against the retail ELF after the restore (9,269 addresses).
A fresh review against the matched DME and backpack C listed above found no behavioural correction to make;
only stale header summaries that still called the newly hosted multiplayer messages unported were corrected.

- Release `omega_core_tests`: 680 passed lines; the LAN discovery/transport/session, two-game in-level handshake,
  online server, DME library, weapon backpack, backpack object and `backpack network 00257640 / 00254770`
  groups all passed. The 31 disc-backed groups were skipped because this isolated worktree has no local ISO data.
- `gen_backpack_network.py`: 360 rows regenerated from `SCUS_972.64`, content-identical to
  `tests/backpack_network_goldens.hpp` after line-ending normalization.
- `function_index.py --check`, `reorg_source.py --check` and `check_repository.py`: passed (22 index parts,
  980 source-layout files, 2,801 repository files checked).

## LAN bridge continuation and validation

- `omega_play` and `omega_core_tests` build in Release after the application wiring.
- The complete core run passes all 680 groups (31 disc-backed checks skip because this isolated worktree has no
  ISO beside it). The LAN in-level group now covers the client-record, join-order and backpack transport fields;
  the combat throw/play group covers cNetBackpackMsg types 0–5 and caught/fixed the multiplayer picker still using
  single-player client index 0.
- The 360 backpack network goldens regenerated from the verified executable in the read-only main checkout and
  match `tests/backpack_network_goldens.hpp` after line-ending normalization.
- `function_index.py --check`, `reorg_source.py --check`, `check_repository.py` and `git diff --check` pass:
  22 address-index parts, 980 source-layout files and 2,801 repository files.
- The verified ISO, derived tuning inputs and stored baselines from the read-only main checkout were temporarily
  hardlinked into the isolated worktree and removed afterward. All eight Release play regressions matched:
  `quick_turn` 203 frames, `ledge_climb` 160, `jump_grab` 300, `ladder` 441, `running_jump` 180, `keypad` 361,
  `combat_shot` 245 and `combat_npc` 245. No GitHub Actions result was used.

## Remaining class-F `unported.txt` entries after the current-main sweep

The archived inventory predates the 132ln5h series. Current main already hosts the NPC create / movement /
ownership / health / damage / death paths, the NPCInfo and GenInfo entry APIs, terrain activation, the character
action message, NetObj send / owner lookup, and the relevant Activate / Deactivate paths (NET_INLEVEL.md
sections 4.14–4.28). The backpack rows and the DME join rows are completed above.

Concrete remaining boundaries:

- **Live session-host migration remains deliberately disabled.** The original election 002dbbf8 chooses the state-4
  member with the lowest positive member +0x24; those values are faithful. The PORT-ONLY safety model is now executable
  in `lan_migration.*`: committed membership generations, host-authenticated endpoint/capability descriptors, the same
  join-order election, monotonic epochs, majority leases/votes, stale-epoch and split-brain rejection, fail-closed
  two-player loss, pending-join abort and reconnect validation all have deterministic tests.
  `lan_dme_commit.*` now supplies the separately tested data-plane primitive: bounded monotonic logical events,
  out-of-order buffering and duplicate suppression, receipts only from an explicit application commit, per-sender
  applied boundaries, chained event and caller state digests, exact-checkpoint epoch advance, retained suffix replay,
  backpressure and sticky receipt timeout. Three-peer simulations cover loss before commit and after receipt, reordered
  duplicates, joining-state mismatch and split-brain epoch rejection.

  It is deliberately not wired to live traffic. The current star has no surviving peer stream, event/checkpoint wire
  framing or authenticated dissemination. More importantly, the safe commit point is after `play_main.cpp` drains all
  four remote queues, not inside `LanDme::update()`, and no complete authoritative digest/snapshot yet covers
  objective/script progression, inventory, damage/death and ownership. Some consumers currently log and drop missing
  targets, so they also need an explicit applied/failed result. Until that exact play-side hook and state provider exist,
  host loss keeps the disconnect path. Running 002dbbf8 alone remains unsafe.
- **Remote-NPC aim/fire is hosted from the retail assembly.** `asm/1D48F0.s` supplies the complete unmatched
  002d48f0 / 002d4b30 bodies: target-eye and network-point aim actions, the near-point row-1 × 20 adjustment,
  burst count / pause / cooldown, queued fire/reload, target look and clear-look ordering. Focused pure tests cover
  burst initialization/consumption/cooldown and all no-fire point choices; the complete 680-group core run passes.
  The unmatched portions of 00153870 / 001b1710 remain separate evidence boundaries.
- **Data streams remain unreachable in the shipping call graph**, as documented above. Their only live callers
  are the RT message client and NetStreamMedia, both beyond the boundary.
- **Medius lobby, DNAS, RT message client and voice remain intentionally PORT-ONLY replacements.** The corresponding
  cDME connect, headset/NellyMoser, SFOLobby list/agent refresh and online-menu rows are not candidates for copying
  into LanDme; `LanSession`, `omega_server` and the native front-end models are the maintained implementations.

## 134lt6: particle messages, spawned-actor multiplayer branches, the HANDOFF 133lt2 / 133lt1 rows (2026-11-01)

Base main 33e20de0. Compared with `decomp-latest` (matched C unless noted).

| Item | Original | Port before | Now |
| --- | --- | --- | --- |
| [x] cGameParticle Enable 001c5710 / Disable 001c5680 (`GameParticle_5.c` / `_6.c`, `event_toggle_send.h`) | with g_IsMultiplayer: a stack cEnableMsg / cDisableMsg (003c9e30, vtable 004e0880 / 004e0860, +1c = 0x40, +24 = -1, byte +20 the constructor's 5) to 003ff930(msg, +10) / 003ff650(msg, +10, -1); then +2c. 00394590's switch-off calls Disable too | `kMultiplayer` was a constant 0, so LAN play never sent; a non-zero value threw naming 001c572c / 001c569c | `ParticleAsset::set_network` (the sender) and `LanNetCore::send_particle_toggle`; the play networks the PLR: placements, the NIE kind-2 assets (+10 = 0, as 001c5950 leaves it) and the Shatter assets in LAN play |
| [x] 001c59d0's network tail (`GameParticle_7.c`) | a joiner clears +14; 003fb650(+10, the local client on the host / 002ebba0's host client on a joiner, the object) | not done (no particle object was in the NetMap) | `LanNetCore::register_particle` (PORT-ONLY block: vtable +28 / +2c stand-ins, +c / +10 the key, +14 1 / 0, +2c 1), called for every placement at 001350e0 beside the generators (PORT-ONLY order) |
| [x] NetEnable 001c5650 / NetDisable 001c5660, from 003ff8b0 / 003ff5d0 | +2c = 1 / 0, nothing sent; 003fbb10 finds only registered objects | - | `ParticleAsset::net_set_on` through the play's particle receiver; an unregistered key (an NIE asset's 0) is found by no receiver |
| [x] 001ae450's multiplayer branch 001ae478 (`human_95.c`) | g_IsMultiplayer and +58 set: a live actor (+2d && +2c && !+2e) clears +2d around the detach; the detach is 003ccf30(actor) when +31fc, then +31fc = 0 | threw | `run_spawned_actor_ai` |
| [x] 001b7b00's identity 001b8030 (`human_126.c`) | the pair set: +c \|= (client + 1) << 24, client = 0x00494178 (002ebaf8(&it, *0x005721a8) while -1) with g_IsMultiplayer, else 0 | threw | `run_spawned_actor_ctor` (the play's own spawn path already tagged the key, 132ln5h12) |
| [x] cNetNPC_Deactivate 002d4460's branch without +150 (`NetNPC_13.c`) | IsLocal (+44): cNPCInfoObject ctor 00436c00, GetOwner 00434440(&actor +c) (answer unused), 0042d910(actor) when +141 bit 7, dtor 00436ba0 | threw (a four-peer joiner stopped on it) | `NpcRemoteLink::local_release` -> `LanNetCore::npc_remote_release_002d4460`; 0042d910's find misses because nothing inserts into 0x00582700 (0042d790 unported), a populated map throws |
| [x] 00257040 (`backpack_11.c`), 001b2e90's last call for a departed client | g_IsMultiplayer: every listed backpack with +2f3 0 and +308 == client gets +308 = 0 | a PORT-ONLY no-op in `LanNetCore::call` | `backpack_release_client` / `CombatPlaySession::release_client_backpacks`; LanNetCore marks the RemoteLeft (`backpacks_00257040`) and the play applies it |

Tests: `tests/lan_inlevel_tests.cpp` (two cores over the loopback transport: both insert a placement with the host's client, +14 1 / 0, the host's Disable then Enable reach the joiner's NetDisable / NetEnable, the joiner's Disable reaches the host, no echo, an unregistered key reaches nobody, `ParticleAsset` sends from Enable / Disable and never from NetEnable / NetDisable), `tests/spawned_actor_ai_tests.cpp` (the detach with and without a live actor, +31fc clear, no +58, solo), `tests/spawned_actor_ctor_tests.cpp` (slot 2, slot -1 with 002ebaf8, multiplayer set by a callback), `tests/backpack_object_tests.cpp` (00257040).

Not modelled: the particle object's +14 = 0 on a joiner is written to the NetMap block only; the port's placements do not gate script messages on it.

### The HANDOFF 133lt2 / 133lt1 rows of the 133on2 appendix

133on2's appendix (its batch 3 patch, not on main at this base) gives 68 rows to 133lt2 and 18 to 133lt1. Their sites were
re-found in this clone with 133on2's `sweep.py`. This table supersedes their Disposition column. JUSTIFIED: a non-network
site the class-F heuristic caught, or a data / wiring guard of a path that is already ported. OPEN: a real network site that is
still unported, with the next step.

| EE addr | Original name | Was | Disposition | Reason |
|---|---|---|---|---|
| `0010dca8` | EnableIntc | HANDOFF 133lt2 | JUSTIFIED | non-network: the TIM0 install guard in `lan_net_core.cpp` (00429430 installs only TIM0); OS call caught by the heuristic |
| `00121b60` | abort | HANDOFF 133lt2 | JUSTIFIED | non-network: std::map length_error guards (`dme_game.cpp`), unreachable below 2^28 entries |
| `00127dd0` | rand | HANDOFF 133lt2 | JUSTIFIED | non-network: game-RNG host wiring guards (camera, damage, particles, scripts, remote NPC); the play always supplies it |
| `00133ed0` | cSkeleton::GetBoneToWorldMatrix(unsigned int) const | HANDOFF 133lt2 | JUSTIFIED | non-network: skeleton matrix wiring guards (camera, combat, throw, solo actor) |
| `001350e0` | cGameSystem::Init() | HANDOFF 133lt2 | JUSTIFIED | non-network: localization guard of the name slot; the network level setup itself is hosted (PlayNetLevel, 132ln5h11) |
| `001535d0` | cGobjController_IsNetNPC | HANDOFF 133lt2 | JUSTIFIED | non-network: the site is the solo dead-landing guard (0019e978); 001535d0 itself is answered natively in the LanNetCore vtables |
| `00153870` | cNPC::Follow(const cMessage&) | HANDOFF 133lt2 | OPEN | real: cNetNPC_NextFrame 002d5160, +214 bit 0 (follow the cNetHuman target with 00153870) throws in `npc_remote.cpp`. Next: call the mode-9 follow (`npc_follow.cpp`) with the target from NpcRemoteLink::link |
| `0015c170` | cNode::GetNodeMatrix() const | HANDOFF 133lt2 | JUSTIFIED | non-network: solo object-action / buddy-climb push guards and the generator self-target guard |
| `0015f9b0` | cPathNavigator::Request(int, int, const cVector*) | HANDOFF 133lt2 | OPEN | real: cNetNPC_Activate 002d40a0 bit 1 (`self->bf1`: cPathNavigator_Request(+1b0, +208, +20c or -1 with +1f0)) throws. Next: port 0015f9b0 for the path follower (no port exists yet) |
| `00165950` | cMachine::InitFonts() | HANDOFF 133lt2 | JUSTIFIED | non-network: lobby-state video data guards |
| `00171880` | cBuddyHotbox::HandleInteract(cGOBJ*) | HANDOFF 133lt2 | JUSTIFIED | non-network: hotbox type guard (single-player HotboxMsg action 3); hotboxes belong to 133lt4 |
| `00186bf0` | cHuman::Die(int, cGOBJ*, int, WDB::eWpnDamageType, const cVector*) | HANDOFF 133lt2 | JUSTIFIED | guards: the death replication is ported (A8); "no LAN key" is a data guard (every networked human has a key); the rest are solo actor guards |
| `0018c770` | cHuman::PlayQuip(int) | HANDOFF 133lt1 | DONE (main) | multiplayer PlayQuip ported by 133on1 (6ef39a64); the remaining sites are host guards and the leave path stand-in (001b2e90 quip 3, a sound with no state) |
| `0018d2c0` | cHuman::HandleInteraction(const nMSGLIB::cCharActionMsg&) | HANDOFF 133lt2 | JUSTIFIED | non-network: buddy-climb motion guard |
| `001ae450` | cHuman::CreateGobjController(cHuman::eCharacterType, const cNPC::cGene | HANDOFF 133lt2 | DONE 134lt6 | 001ae478: multiplayer controller detach (003ccf30, +2d around it) in `spawned_actor_ai.cpp`; tests/spawned_actor_ai_tests.cpp |
| `001b1710` | cHuman::NextFrame(float) | HANDOFF 133lt2 | OPEN | real but unreached: +0x3269 set takes 001b2650 (the human's other update) in `LanNetCore::human_update_001b1710`. Next: decode +3269 (set by 001b2650's callers) and port 001b2650's network part |
| `001b4f40` | cHuman::NetActivate() | HANDOFF 133lt2 | JUSTIFIED | PORT-ONLY stand-in, documented at the site (the play's activation for virtual +20) |
| `001b5190` | cHuman::Deactivate(cGOBJ::eNetActivate) | HANDOFF 133lt2 | JUSTIFIED | non-network: solo deactivation effect-slot guard |
| `001b7b00` | cHuman::cHuman(cMatrix, int, const char*, int, int*, cHuman::eCharacte | HANDOFF 133lt2 | DONE 134lt6 | 001b8030: multiplayer identity (+c |= (0x00494178 + 1) << 24, 002ebaf8 when -1) in `spawned_actor_ctor.cpp`; tests/spawned_actor_ctor_tests.cpp |
| `001bc4b0` | HandleMoveMessage<1>__6cHumanFRCQ27nMSGLIB20cMoveMsg_Template<1>_b | HANDOFF 133lt2 | JUSTIFIED | PORT-ONLY test teleport / co-op partner guards |
| `001c5680` | cGameParticle::Disable(int) | HANDOFF 133lt2 | DONE 134lt6 | cDisableMsg send (event_toggle_send.h) and NetDisable 001c5660 receive; particle placements in the NetMap (001c59d0); lan_inlevel_tests two-core proof |
| `001c5710` | cGameParticle::Enable(int) | HANDOFF 133lt2 | DONE 134lt6 | cEnableMsg send and NetEnable 001c5650 receive (as 001c5680) |
| `001c6890` | nGameSound::StopMusic(char*, cGOBJ*) | HANDOFF 133lt1 | DONE (main) | A2 (133lt1): SoundIopHost::send_player_music overrides the default; the remaining throws are data guards (no player) |
| `001c6a00` | nGameSound::PlayMusic(char*, cGOBJ*) | HANDOFF 133lt1 | DONE (main) | as 001c6890 |
| `001cae20` | nHumanIk::cHumanIkRoutine::PlayUpperBodyAnimation(const cString16N<3>& | HANDOFF 133lt2 | JUSTIFIED | non-network: reload one-shot host guard |
| `0020e350` | nMSGGAME::cEndLevelMsg::NetEndLevelCallback(int, int, int, void*) | HANDOFF 133lt1 | JUSTIFIED | guards of the ported ENDLEVEL message (truncated packet, missing HOST_LEFTGAME string) |
| `0020e4c0` | nMSGGAME::cEndLevelMsg::Pack(int, unsigned int*, int, int, int, unsign | HANDOFF 133lt1 | JUSTIFIED | guard of the ported ENDLEVEL registration |
| `0020e8b0` | nMSGGAME::cStopSoundMsg::NetStopSoundMsgCallback(int, int, int, void*) | HANDOFF 133lt1 | JUSTIFIED | guards of the ported player sound messages (A2) |
| `0020e950` | nMSGGAME::cStopSoundMsg::InitNet() | HANDOFF 133lt1 | JUSTIFIED | guard of the ported player sound registration |
| `0020edd0` | cPlaySoundMsg_NetPlaySoundMsgCallback | HANDOFF 133lt1 | JUSTIFIED | as 0020e8b0 |
| `0020ee70` | cPlaySoundMsg_InitNet_void | HANDOFF 133lt1 | JUSTIFIED | as 0020e950 |
| `00216230` | cInteractGOBJ::HandleBuddyClimb(const cGOBJTriggerEventMsg*) | HANDOFF 133lt2 | JUSTIFIED | non-network: InteractGOBJ pairing guards |
| `0021d370` | nMSGGAME::cGeneratorMessage::Pack(int, unsigned int*, int, int, int, u | HANDOFF 133lt2 | JUSTIFIED | ported (132ln5h13); the site is a comment |
| `0021d4d0` | nMSGGAME::cSpawnedNPCMsg::Pack(int, unsigned int*, int, int, int, unsi | HANDOFF 133lt2 | JUSTIFIED | SpawnedNPCMsg / DespawnedNPCMsg are queued locally by the generator (QueueMessage kind 0) and never sent; the kind-0..2 receive guard is a data guard |
| `0021d6c0` | nMSGGAME::cGeneratorMessageBase::GeneratorMessageBaseCallback(int, int | HANDOFF 133lt2 | JUSTIFIED | ported (132ln5h13); the site is a comment |
| `0021e620` | cGenerator::Spawn(const cGOBJ*, int) | HANDOFF 133lt2 | JUSTIFIED | allocation-failure guard (null actor) |
| `0021edf0` | cGenerator::NextFrame(float) | HANDOFF 133lt2 | JUSTIFIED | data guard: 0022234c sets the stamp 004f56b8 in every network game before NextFrame |
| `00220d00` | cGenerator::NetDisable(int) | HANDOFF 133lt2 | JUSTIFIED | receiver-wiring guard of the ported remote disable (132ln5h11) |
| `00220e60` | cGenerator::NetEnable(int) | HANDOFF 133lt2 | JUSTIFIED | as 00220d00 |
| `00221610` | cGenerator::HandleMessage(const cMessage&) | HANDOFF 133lt2 | JUSTIFIED | guards: only generators receive these messages (their senders are generators') |
| `00222410` | nMSGGAME::cGeneratorMessage::Clone() const | HANDOFF 133lt2 | JUSTIFIED | ported (132ln5h13); comment |
| `0023a250` | cNIEventOBJ::GetBBox() const | HANDOFF 133lt2 | JUSTIFIED | non-network: NIE asset bounds guard |
| `00245560` | cHud::StartGlobalTimer(float, const char*) | HANDOFF 133lt1 | JUSTIFIED | guards of the ported cNetTimerMsg (A1) |
| `00245750` | (anonymous:hud_cc)::nScript472::UnpackCallback(cSystem*) | HANDOFF 133lt1 | JUSTIFIED | as 00245560 |
| `00249460` | cPlayerControls::NetDisableManualAim(cHuman&) | HANDOFF 133lt2 | DONE (main) | 133lt1 (444cdf91): the aim exit; no site left |
| `00257040` | func_00257040 | HANDOFF 133lt1 | DONE 134lt6 | backpack_release_client: 001b2e90's release of a departed client's backpacks (+308 = 0); tests/backpack_object_tests.cpp |
| `00267860` | Global_SetPersonalTimer | HANDOFF 133lt1 | JUSTIFIED | guard of the ported cNetLocalTimerMsg registration (A9) |
| `002679f0` | cNetLocalTimerMsg_NetReceive | HANDOFF 133lt1 | JUSTIFIED | data guard: only a labelled sender sets the localization key and no port script native sends one |
| `0026d940` | cMap::AddCallouts() | HANDOFF 133lt1 | JUSTIFIED | HUD wiring guards (the overlay text layout; agent slots) |
| `00281680` | cNetBackpackMsg::UnpackAndProcess(cSystem*) | HANDOFF 133lt2 | JUSTIFIED | wiring guard of the ported remote backpack constructor (132fx5) |
| `00281c80` | cNetMsg::PutString(char*) | HANDOFF 133lt2 | JUSTIFIED | data guard (16-byte name without NUL) |
| `002c6b70` | netCreatePlayer::HandleNetPlayerCreate(netCreatePlayer*, int) | HANDOFF 133lt2 | JUSTIFIED | data guards of the ported remote agent creation |
| `003361e0` | cAgentData::Reset() | HANDOFF 133lt2 | JUSTIFIED | data guard (name field) |
| `00392900` | cSKM_GOBJ::NetActivate() | HANDOFF 133lt2 | JUSTIFIED | PORT-ONLY stand-in, documented (+5c(1) activation) |
| `003c9350` | QueueMessage(const cMessage&, cSystem*, int, int) | HANDOFF 133lt2 | PORTED (134lt5) | the ground-relative locomotion: 003e5a48 (send: the inverse of the ground GOB's +50 node matrix, 00133200; position and plane relative, id +14, 2.14 plane x / y, +26 0xffff) and 003e4520 (receive, character_4.c: decode, 0040c540 lookup, the receiver's node matrix, +58 the object) native in `dme_game.cpp`; EE goldens `003e57b0 ground node` / `003e4430 ground` (64 cases). PORT-ONLY stand-ins: 0013e020's record names the play's floor-contact GOB, 0040c540 answers a GOB mirror with this console's matrix |
| `003c9c20` | cMessage::Name() const | HANDOFF 133lt2 | JUSTIFIED | data guard (generator messages only reach generators) |
| `003ca0e0` | std::__list_deleter<(anonymous:message_cc)::tQueuedMessage, cAllocator | HANDOFF 133lt2 | JUSTIFIED | as 003c9c20 |
| `003cb230` | cSystem::ActualScheduleDelete(float) | HANDOFF 133lt2 | JUSTIFIED | data guard (cvt.w.s range) and the leave path stand-in (the play hides the figure) |
| `003ccb00` | cGOBJ::ReceiveDamage(float, cGOBJ*, WDB::eHitLocation, WDB::eWpnDamage | HANDOFF 133lt2 | JUSTIFIED | data guard: 004081e0, the only network caller, passes t0 0, quiet 1, t2 0 |
| `003cd260` | cGOBJ::GetCenterOfMass() const | HANDOFF 133lt2 | JUSTIFIED | non-network guards |
| `003ce790` | cGOBJ::Deactivate(cGOBJ::eNetActivate) | HANDOFF 133lt2 | JUSTIFIED | data guard: backpacks have no +58 component |
| `003ce850` | cGOBJ::GetClosestPlayer(float*) | HANDOFF 133lt2 | JUSTIFIED | data guards (non-finite distance, four player slots) |
| `003ce980` | cGOBJ::Activate(cGOBJ::eNetActivate) | HANDOFF 133lt2 | JUSTIFIED | as 003ce790 |
| `003e4430` | nMSGLIB::cCharActionMsg_DestinationParams::NetCharActionDestinationPar | HANDOFF 133lt2 | PORTED (134lt5) | as 003c9350 (the same site) |
| `003e57b0` | nMSGLIB::cCharActionMsg_DestinationParams::Pack(int, unsigned int*, in | HANDOFF 133lt2 | PORTED (134lt5) | as 003c9350 (003e5a48) |
| `003fb020` | cNetObj::SendMessage(int, cMessage&, int, int) | HANDOFF 133lt2 | JUSTIFIED | ported; comments |
| `003fb340` | cNetObj::GetOwner(unsigned int) | HANDOFF 133lt2 | JUSTIFIED | PORT-ONLY stand-in, documented |
| `003fbb10` | cNetObj::GetNetSystem(int) | HANDOFF 133lt2 | PORTED (134lt5) | as 003c9350 (the same site) |
| `003fbcd0` | cNetObj::Clear() | HANDOFF 133lt1 | JUSTIFIED | guard: a retained resume keeps the host role |
| `003ff5d0` | nMSGLIB::cDisableMsg::DisableCallback(int, int, int, void*) | HANDOFF 133lt2 | JUSTIFIED | receiver-wiring guards (generators; 134lt6 particles) |
| `003ff8b0` | nMSGLIB::cEnableMsg::EnableCallback(int, int, int, void*) | HANDOFF 133lt2 | JUSTIFIED | as 003ff5d0 |
| `004081e0` | nMSGLIB::cDamageMsg::DamageCallback(int, int, int, void*) | HANDOFF 133lt2 | JUSTIFIED | as 003ccb00 |
| `0040bf10` | nGobjManager::GetPlayer() | HANDOFF 133lt2 | JUSTIFIED | data guards (no local player) |
| `0040c240` | nGobjManager::GetNextId(nGobjManager::eLevelConstant) | HANDOFF 133lt2 | JUSTIFIED | data guards (category exhausted, objective arena) |
| `0040c540` | nGobjManager::LookupGOBJ(const cObjectId&) | HANDOFF 133lt2 | JUSTIFIED | object lookup wiring guards |
| `00428ef0` | cActivateMsg::ActivateCallback(int, int, int, void*) | HANDOFF 133lt2 | JUSTIFIED | data guards: the only cActivateMsg sender is the objective (Objective.c), already ported; the ownership-transfer form is its guard |
| `00429190` | cDeactivateMsg::DeactivateCallback(int, int, int, void*) | HANDOFF 133lt2 | OPEN | real: cDeactivateMsg also comes from the NPC radius deactivation (npc_39.c) and cNetObjectMgr (NetObjectMgr_4.c), which the port does not send yet; their receive is the non-objective guard. Next: with the terrain activation maps (0042d790) |
| `0042a770` | cDME::StartUpdateThread() | HANDOFF 133lt1 | JUSTIFIED | guards (finite tick; comment) |
| `0042b1a0` | cDME::GetTime(bool) | HANDOFF 133lt1 | JUSTIFIED | guard: the network clock is never asked in solo play |
| `0042d790` | cNetObjectMgr::TerrainActivation(cGOBJ*) | HANDOFF 133lt2 | DONE 134lt6 | 002d5160's lost contact: actor +60(1), `done` (no cNPC_UpdateMovement), then 0042d790 (`NpcRemoteLink::terrain_activation`). A generator-spawned NPC (+7c = +3598) returns at once. An authored NPC gets its TransferReference in 0x00582700 (`terrain_activation_insert_0042d790`, insert_one); its cNetNPC controller manages the transfer (+5c), so no notice is sent (the notice path throws). 0042eb20 (native) reactivates it through the controller's +94 (002d2ab0: the play's node-terrain answer, `NpcAiController::remote_node_in_active_terrain`) and the block's +20 (001b4f40, PORT-ONLY stand-in: the play's activation). Tests: lan_inlevel_tests |
| `0042d910` | cNetObjectMgr::RemoveFromTerrainActivation(cGOBJ*) | HANDOFF 133lt2 | DONE 134lt6 | cNetNPC_Deactivate 002d4460 without +150 on the console whose +44 answers: NPCInfoObject GetOwner 00434440 and 0042d910 (a miss: the port never inserts into 0x00582700; a populated map throws) in `LanNetCore::npc_remote_release_002d4460`; found by the 4-peer run (join2 stopped on the old throw); lan_inlevel_tests |
| `0042e6d0` | cNetObjectMgr::Reset() | HANDOFF 133lt2 | JUSTIFIED | data guard: nothing in the port inserts into the transfer-object / short-value / pending maps it resets |
| `00434600` | cNPCInfoObject::SetOwner(cObjectId&, int) | HANDOFF 133lt2 | DONE (main) | npc_info_set_owner_00434600 (stale header comment corrected) |
| `00435f30` | cNPCInfoObject::Add(cObjectId&, int) | HANDOFF 133lt2 | DONE (main) | npc_info_add_00435f30 (stale header comment corrected) |
| `00437180` | std::__tree<std::pair<cNPCInfoObject::tNPCInfo* const, bool>, std::map | HANDOFF 133lt2 | JUSTIFIED | as 00121b60 (length_error) |
| `0043b6f0` | std::__tree<std::pair<tGenInfo* const, bool>, std::map<tGenInfo*, bool | HANDOFF 133lt2 | JUSTIFIED | as 00121b60 (length_error) |

### AI sounds in LAN play (133gp1's open point)

What the original does:
- **The AI sound messages are not replicated.** cAISoundSystemGOBJMessage, cAISoundSystemGOBJPositionMessage and cAISoundSystemGobjToGobjMessage (vtables 004d92c0 / 004d9850 / 004d9870) have the base header-only serialiser Event_PackHeader at +0x10 and no InitNet registration.
- **Only local NPCs hear area sounds.** cAISoundSystem_HandleMessage 0016adb0 (`ai_11.c`) walks the think list. A remote NPC is on that list (cNetNPC_Activate 002d40a0 adds it), but the loop skips it, because its IsNPC (+0x58, cNetNPC_IsNPC 002d2aa0) returns 0. The other console's NPCs therefore do not react to sounds here. The owning console reacts to the sounds made on it. This matches what 133gp1 sees, so it is not a gap.
- **Directed sounds do reach a remote NPC.** These are type 2 kind 7 (gobj to gobj). They go to an object whose IsNPC or IsNetNPC (+0x5c, 002d2b20 returns 1) answers, through Hear +0xd0. For a remote NPC that is cNetNPC_Sound 002d4680:
  - it calls cNetNPCMsgs_SendMessage(+0x30, 0x3b, 8, kind, the source's +c, 0, 0) to the owner;
  - it does this only while +0x154 <= 0, then sets +0x154 = 2.0.
- **Ported in 134lt6 batch 2.**
  - The cNetNPCMsgs channel: the send 002d7290 (`LanNetCore::send_npc_message`), the clone 002d6250, the serialiser 002d7100 and the receive 002d7190, which queues {key, type, a, b, c}.
  - The play runs DoNPCMethod 002d63e0's type 0x3b on the owner: Hear(0.0, cause, the source). The remote controller's directed Hear is cNetNPC_Sound (`NpcAiController::remote_sound_002d4680`, +154). Other types throw naming 002d63e0.
  - Tests: `lan_inlevel_tests` (pack, clone, receive). No two-process proof yet: no route makes a type-2 kind-7 sound.

## 134lt7: the remaining 134lt6 LAN NPC rows (2026-11-01)

Base main 57c8e9af. Compared with `decomp-latest` (matched C unless noted). This table supersedes the 134lt6 rows of
00429190, 00153870, 0015f9b0, 001b1710 and 001b4f40.

| Item | Original | Port before | Now |
| --- | --- | --- | --- |
| [x] cNPC_DeactivateGlobal 00157510 (`npc_39.c`), the network part | after SetEnabled(-1, 0) and the body's +60(1): 0042d910(body); when the body's +7c answers 0 (cHuman: the generator-spawned +3598 clear, so an authored NPC; 134lt6 called it "non-local") for every client i != local with 0x0055c780[i] == 2: cDeactivateMsg (0x00572198, vtable 004e0e80) through 00429200 = 003fb020(+c, msg, -1, i), then cNetTerrainActivation (0x00582760, vtable 004e0f00, +24 -1, +28 1) through 003fb020(+c, msg, -1, i) | single player only (DeactivateForAllPlayers ran the solo part) | `LanNetCore::npc_deactivate_global_00157510`; the play calls it after the controller's part (`ActorWorldScriptNpcs::set_deactivate_global_net`) |
| [x] cNetTerrainActivation Pack 00431ea0 / receive 00431d60 (`NetTerrainActivation.c`, `NetSetGobjMsg.c`) | 12 bytes: header, short +8 = +24, short +a = byte +28, +1c = 0x40, type *0x00582758; receive: 0040c540(+4), short +a 0: 0042d790, else 0042d910; returns 0xc | not hosted | dispatch cases 0x431ea0 / 0x431d60 (`receive_terrain_activation_00431d60`); an object that is not an NPC block throws naming 00431d60. The +a = 0 form's sender (cNPC_Activate_void 00157df0's peer loop, `npc_49.c`) is not ported yet |
| [x] cRemoveFromTerrainActivation 0042d910 (`NetObjectMgr_3.c`) | find +c in 0x00582700, free the reference (line 0x1a7), erase the node | a miss only; a populated map threw | `remove_from_terrain_activation_0042d910` (dme_game.cpp), also used by 002d4460's release |
| [x] cDeactivateMsg receive 00429190 for an NPC block | 003fbb10(+4) -> the object's +0x24 = cHuman_NetDeactivate 001b4970 (`human_116.c`): cMan_UnDead, cTargetManager_RemoveGobj, cSKM_GOBJ_NetDeactivate, cNPCInfoObject_Deactivate(+c), the collision routine's release | the non-objective guard threw | the block's vtable +0x24 is 0x1b4970: the NPC info part on the block (`npc_net_deactivate_001b4970`), the key queued; the play's part is the actor's deactivation without the effect slots (as the generator prelogic's +24, the same 001b4970) |
| [x] cHuman_NetActivate 001b4f40 (`human_119.c`) on an NPC block | Ready returns; InitializationToDoUponActivation; a controller neither the player's (+54) nor remote (+88 2) is replaced by a new cNetNPC (002d6030, 001ae450(a, 4, 0, it)); cSKM_GOBJ_NetActivate, the bound / centre-of-mass setup, cTargetManager_AddGobj; 003fb650(+10, 003fb340(+c) or the local index, a); +3268 = 1; cNPCInfoObject_SetActive(+c) | PORT-ONLY stand-in (the play's activation, +2d = 1) | `LanNetCore::npc_net_activate_001b4f40` (vtable +0x20 = 0x1b4f40): the controller part, 003fb650, +3268, 004341f0 run natively; the play's part (`NpcTerrainHosts::net_activate(c, remote_built)`) takes the remote mode when a cNetNPC was built and activates the actor (PORT-ONLY boundary: 001b5560 / 00392900 / 001af460 / 001af190 / 0022c650 are the play's actor activation) |
| [x] the follow: cNPC_Follow 001488f0 (owner) / cNetNPC_Follow 002d2d50 (remote) / cNetNPC_NetFollow 002d2ca0 / 002d5160 +214 bit 0 | 001488f0: in a network game with virtual +88 == 1 (an AI controller) cNetNPCMsgs 0x32 len 4 (every peer) {target +c or -1, a, b} before the follow. 002d2d50: the follow only when NpcAuth_IsLocal (the host role), then 0x32 len 8 (the owner) {target +c (no null test), a, b}. DoNPCMethod 002d63e0: only the second switch (a cNetNPC, IsNPC 0) has 0x32: 002d2ca0(npc, 0040c540(a), b, c): a target runs 001488f0 on the cNetNPC (+88 2: no send), then 00153870 with the AI message 004ee550 event 0 (+28 -1), then +214 bit 0 = 1; none clears bit 0. 002d5160 with bit 0: +1ee = 1, 0040c540(+f4) (unused), 00153870 with event 2 | the remote mode threw on bit 0; no send | `ActorWorldScriptNpcs::set_follow_net` (the send, the authority), the play's DoNPCMethod 0x32 (`NpcAiController::remote_follow_002d2ca0`), and the bit-0 tick in `remote_update`. The owner's first switch has no 0x32, so a remote script's Follow (002d2d50) does not reach the owner's AI, as in the original |
| [x] cPathNavigator_Request(int, int, const cVector*) 0015f9b0 (`path_13.c`), from cNetNPC_Activate 002d40a0 bit 1 | 0015efb0(manager, +70, start, -1, +5c, destination, region, point, +74); region = the destination node's +7c only with a point and a destination node. 002d40a0: +20c >= 0: (+208, +20c, 0); else (+208, -1, &+1f0); then bit 1 = 0 | threw | `npc_route_request_15f9b0` (npc_route.cpp) and the call in `remote_activate` (NpcRemoteState +20c / +1f0). Bit 1's setters (cNetNPC_MoveToNode etc.) are not ported, so it is not reached in play yet |
| [x] 001b1710's +3269 branch | 001b1730: +3269 set branches to 001b2650, the epilogue: the update returns at once. +3269 is the revive's gate: Actor_Revive 001898f0 sets it (00189d3c), Actor_FireRespawnTimer 001ba130 clears it (001ba228) | threw (unreached: nothing mirrored +3269) | `human_update_001b1710` returns; the play mirrors its player's gate (`set_local_logic_gate_3269`, PORT-ONLY mirror like the other local-player fields) |

Tests: `lan_inlevel_tests.cpp` (0042d910 hit through 002d4460; 001b4f40 once, +3268, 003fb650's entry, Ready, an AI
controller replaced by a cNetNPC; DeactivateGlobal from the host: nothing for a generator-spawned NPC, then one
cDeactivateMsg and one cNetTerrainActivation(1) to the joiner, whose 001b4970 runs and whose terrain reference is
released, no echo; the +3269 gate), `npc_route_tests.cpp` (0015f9b0's three forms against 0015efb0),
`npc_remote_tests.cpp` (002d2ca0: outside the remote mode, no target, a target's 001488f0 fields and the enter's lookup).

Still open:
- **cNetObjectMgr_AddDeactivate 0042da30 / AddActivate 0042e180 and the transfer-object map 0x005826a0.** Their callers are
  cNPC_Activate_int 00157940 (from 00157800 in a network game), npc_57.c's 0014a440 (cNPC_CriticalNextFrame) and the
  transfer timers 0042cf30. That is the NPC ownership transfer (cNetTransferMsg 004e0f20, TransferRequest, the transfer
  timers 0x00582720); none of it is ported, so 0x005826a0 stays empty and 0042e6d0 still refuses a populated map.
- **cNPC_Activate_void 00157df0's peer loop** (cNetTerrainActivation with +28 0 and +24 the local index) is not sent.
- **No two-process proof** of these paths: no recorded route makes a script call DeactivateForAllPlayers or Follow, or a
  remote authored NPC lose contact, in LAN play.

## 134lt8: the transfer-object path, cNetNPCMsgs on the wire, the join-first ownership (2026-11-01)

Base main adcc747a. Compared with `decomp-latest` (matched C) and the retail disassembly (`tools\ee\ee_disasm.py`). This
table supersedes the "Still open" items of the 134lt7 section that it covers.

| Item | Original | Port before | Now |
| --- | --- | --- | --- |
| [x] cNetObjectMgr_AddActivate 0042e180 (`NetObjectMgr_6.c`) | Needs the controller (+58) and its virtual +44. An object missing from 0x005826a0 gets an entry (0036b180(4), "NetObjectMgr.cc" 0x004bfb00 line 0xa6) holding a TransferReference {object, +c} (line 0xa8), inserted by insert_one_pairR_2 (node 0x14 bytes, 0x004bfb78 line 0x5c). With peer >= 0: owner = 00434440, else 00434380; 003fb4b0(+10, peer). An owner other than peer: cNetTransferMsg (0x00582770, vtable 004e0f20, +1c 0x40, +24 id, +28 peer) by 003fb020(id, msg, 0, owner) and 0042d1b0 when that owner is another console, else 0042d360(&+c, (short)peer). Otherwise the activate notice (0x00582680, vtable 004e0ea0, +1c 0x40, +20 8 / 1, +2c the +10) by 003c9420(.., object, 1). For another console's peer, an object owned elsewhere (003fb340) that is not live and whose controller is absent or not in mode 2 (+88) gets the release notice (0x00582730, vtable 004d9300, +20 1, +24 2) by 003c9420(.., 0) | not ported (the map stayed empty) | `net_object_add_activate_0042e180` (dme_game.cpp), LanNetCore dispatch 0x42e180. No play caller yet (cNPC_Activate_int 00157940 / 0014a440 are not ported) |
| [x] cNetObjectMgr_AddDeactivate 0042da30 (`NetObjectMgr_4.c`) | only for an object in 0x005826a0; the three branches of the header comment (`dme_game.hpp`) | 0042cf30's expired timers called it through the dispatch, which threw | `net_object_add_deactivate_0042da30`, dispatch 0x42da30; 0x42d910 and 00429200 (= 003fb020(id, msg, -1, peer)) are dispatched for it |
| [x] NetObjectMgr_AddTransferTimer 0042d1b0 (`NetObjectMgr.c`) | printf 00127358("Adding transfer timer for %.8X"); find in 0x00582720; absent: insert_one_pairR_4 {id, clock + 45000} (node 0x004bfb48 line 0x5c); present: the deadline renewed. Clock: 0x00572538 - 0.0625 * float(0x00572538) | not ported | `net_transfer_timer_add_0042d1b0`, dispatch 0x42d1b0 |
| [x] cNetObjectMgr_Reset 0042e6d0, the 0x005826a0 part | each entry's reference (line 0x61), the entry (0x62), clear_void_2 (node file 0x004bfbb8, line 0x64) | threw on a populated map | ported; 0x005826c0 / 0x005826e0 still throw when populated |
| [x] QueueMessage 003c9420 for cNetNPCMsgs (vtable 004de4d0) | the generic router: kind 4 to every client, kind 8 to the owner (003fb340), with the local copy by the kind's rules | LanNetCore's dispatch took any vtable outside its list as a remote human's action (PORT-ONLY RemoteAction), so 002d7290's messages (0x3b sound forward, 0x32 follow) never left the console. 134lt6's test covered only the serialiser and the receive | routed through `actor_message_send_003c9420` like the other replicated messages; `lan_inlevel_tests` now sends one end to end |

Golden tests (`tools\ee\gen_dme_game.py`, interpreter of the retail code): 64 cases of 0042e180, 64 of 0042da30, 24 of
0042d1b0 and one of 0042e6d0 with a populated 0x005826a0 (the callees named in `FN_NARGS` are hooked only in those
cases). All 4188 earlier cases are unchanged.

Join-first ownership: see NET_INLEVEL.md, "Generator ownership when the joiner enters first (134lt8)". With host-run
hotboxes (133lt4) a lone joiner in generator 142522's zone gives no owner, so the join-first combat phase cannot make
the host kill a joiner-owned NPC there. The runner reports the count.

Still open:
- TransferRequest 0042d360 (the controller's create_message +90 / apply_message +9c, the pending map 0x005826e0)
  and the callers cNPC_Activate_int 00157940 / 0014a440. Until these exist, 0042e180
  and 0042da30 run only from the transfer timers and the tests.
- [x] (batch 2) cNPC_Activate_void 00157df0's peer loop (`npc_49.c`): for an NPC whose body +7c answers 0, a
  cNetTerrainActivation {+24 the local index, +28 0} to every other loaded client (0x0055c780 == 2) by 003fb020(+c, msg, -1, j).
  Now `LanNetCore::npc_activate_peers_00157df0`, called at its place in the AI's activation
  (`NpcAiActivationHost::network_peers`, after the first-activation block and before +159 = 0) through NetworkHooks
  `activated`. `lan_inlevel_tests`: the joiner's 00431d60 runs 0042d790 for it. **Not set in play yet.** In a
  two-process run (`local\lan_npc_combat_lt8d`) the host's activation of authored 0x20814 reached the joiner at its
  frame 81, before 002c6690 had bound that NPC's block. The joiner's 00431d60 found a GOBJ that is not an NPC block and
  threw. The receive needs the joiner's authored GOBJs as NPC blocks from the level start (as in the original, where the
  object always exists) before the play sets the hook.
- [x] (batch 2) cNetTransferMsg_TransferMsgCallback 004320f0 (`NetTransferMsg.c`): dispatched (16 bytes, +8 id, short +c peer,
  the receive guard set when clear and cleared at the end, TransferRequest 0042d360 in a level). 0042d360 still throws.

## 133on2 sweep (2026-11-01, base de45a908, decomp-latest)

The 132fx5 batches (LanDme against the DME C, the multiplayer backpack blocks and their LAN bridge) are on main
(sections above); nothing from `local/agent_archive/132fx5_online` had to be re-applied. The review inventory was
re-run against current main and `decomp-latest` with the archived tools (`sweep.py` / `classify.py`, paths updated,
the prototype `mapping.json`; `matcher/unported.txt` is no longer available, so only port sites count): **337**
class-F functions (was 319), 1,367 functions in all. Every row has a disposition in the appendix below.

| Disposition | Rows | Meaning |
| --- | --- | --- |
| DONE 133on2 | 1 | ported in this sweep (001992b0 with its receive 00199500) |
| DONE (main) | 24 | already ported on main (LanDme 132fx5, player network-block records, the 00134110 popups) |
| JUSTIFIED | 203 | GuiHost defaults (205 of 205 overridden by FrontendSession / the play host, checked by script), front-end data guards, DME data streams (unreachable) |
| BOUNDARY | 12 | PORT-ONLY service boundary: headset / NellyMoser voice, Medius start |
| HANDOFF 133lt2 | 68 | in-level object replication, or a non-network site the class-F text heuristic caught |
| HANDOFF 133lt1 | 18 | audio / quips (A2), timers (A1 / A9), level end and summary loop |
| HANDOFF 133on1 | 4 | session connect, WorldReport status, message throttle |
| DONE 134eq1 | 6 | EQSETUP GuiEquipmentSetup and the EQMODIFY network paths (below) |
| DONE 134dg1 | 0 | the disguise paths 002a30d8 / 002c0560 of those screens, with 00391020 and 00407830 (below) |
| DONE | 2 | in-game HUD messages, 134on3 batch 4 (quick chat, batch 5, has no inventory row) |

### Batch 3: the goggles replication (`src/main/human/actor_goggles.*`, LAN bridge)

| Item | Original (decomp matched C) | Port before | Now |
| --- | --- | --- | --- |
| [x] cHuman_RequestEquipGoggles 001992b0 (`human_59.c`) | accepted, `g_IsMultiplayer` and a2 clear: cEquipGogglesMsg (name 004eee80, vtable 004da8b0, +24 = on, +20 = 4, +1c = 0x40) to `QueueMessage` 003c9420(msg, human, 0); then +33e6 = on | threw (and both play callers passed networked = false, so LAN games never replicated) | `ActorGogglesResult::replicate` / `value`; `CombatPlaySession::switch_goggles` sends through `CombatPlayConfig::net_goggles` (set in LAN play); the player's flashlight toggle and the script EquipGoggles host both use it |
| [x] 003c9420 kind 4 (`message_2.c`) | `kind & 4`: `cNetObj_SendMessage(netid, clone, -1, -1)` (every peer); no local delivery (kind & 1/8/2/0x20 clear) | - | `LanNetCore::send_goggles(key, value)`: generic category-2 envelope, recipient -1, mode 0x40, the human's NetMap key |
| [x] cEquipGogglesMsg_Pack 001b97b0 / _v05 001b97e0 (`human_129.c`) | body = one byte; type = *004eee88 | - | 13-byte packet {clock << 2, key, len 1, ID 2, byte}; ID 2 read from the retail savestate (`eeMemory.bin`, 0x004eee88 = 2, the same dump that gives 6 / 16 / 19) and written at core start like the others |
| [x] cEquipGogglesMsg_NetReceive 00199500 (`human_61.c`) | one byte; `if (object) 001992b0(object, byte != 0, 1)` | `unhosted` (unsupported inner ID) | `receive_generic_message` queues {origin, key, byte} (length 1, else unhosted naming 00199500); play resolves the key (`lan_actor_of_key`; none: nothing, as the null object) and runs `receive_goggles_network` = 001992b0(actor, byte != 0, 1): a2 set, no echo |

Evidence and tests: `tests/equip_goggles_tests.cpp` now checks, on the 314 interpreter rows of
`tools/ee/gen_equip_goggles.py`, that `replicate` equals the original's post and that the posted message has vtable
004da8b0, +20 4, +1c 0x40, target the actor, a2 0 and +24 the value (it previously only expected a throw).
`tests/lan_inlevel_tests.cpp` sends cEquipGogglesMsg both ways between two cores (inner ID 2 on both, one DME
message each, sender key and byte delivered, no echo), rejects a 2-byte body naming 00199500, and adds the two calls
to the load-pump guard list (23).

### Already ported, verified against the decomp

- **00134110 session-end popups** (`game_33.c`): mode 1 pushes popup type 2 with title `GetString(005721e0)` when
  the inline text 005721f0 is set (else "QuitTitle") and text the inline string or `GetString(005721e0)`; mode 2
  "QuitTitle" / "HOST_LEFTGAME". `GuiRuntime::debrief_session_end_popup` matches line for line (including the
  repeated lookup) and play passes `LanNetCore::quit_notice()`. The inventory row is the port's 20000-frame guard.
  The loop's `cMachine_NetUpdate(GetMachine())` per frame is the summary loop: listed for 133lt1 (audit A7 notes).
- **Lobby / game list / messages / stats / agency cell screens**: all 205 `GuiHost` defaults that throw are
  overridden (`FrontendSession`, forwarding to `OnlineLobbyHost` or the LAN services; the play host for the
  in-level ones). The defaults only run with no lobby service, where the original's online start is not reached.

### Batch 4 (134on3): in-game HUD messages (NetLabelMsg / NetCalloutMsg)

In LAN play only the host runs `init::StartLevel`, so the joiner depends on these messages for what the host's
scripts show.

| Item | Original (decomp matched C) | Now |
| --- | --- | --- |
| [x] NetLabelMsg send | `NetLabelMsg.c` Pack 002d2920 (DME message *0051f090 registered by 002d2850; 0x18 bytes: header, +8 kind, +c object, +10 / +14 003fdb40 indices, +1c 0x40); cNetObj_SendMessage 003fb020(0, msg, 0, recipient) with +20 = 4 or the constructor's 5 (003c9e30), so 003fad50(type, 0x18, packet, recipient, 0x40) | `LanNetCore::send_label`; the senders below hand the keys to the play, which turns them into indices with `Localization::lookup` (003fdb40: common pool, then common count + mission row) |
| [x] kind 2, PDA quip | Script_AddPDAQuip_2 001c63b0 / Script_AddPDAQuip 001c6500 / nGameSound_AddPDAQuip 001c6200 (`gameSound*.c`): the HUD record and notice, then, networked and not silent, kind 2 with object 0 to every peer (the text sent is the one shown, "PDAMsg" for an empty text) | `HudObject::add_pda_quip` returns the message instead of throwing 001c6444; `MissionScriptHost` sends it when `NetHudServices` is set (LAN play) |
| [x] kind 0, display label | cObjectiveMan_SetDisplayLabel 00227a90 (`Objective.c`): networked, a GOBJ's owner alone shows the notice and the message goes to that owner; without a GOBJ the notice and the message to every peer | the same; the GOBJ owner is the local player (this client) or a LAN remote human (its peer); any other GOBJ throws naming 00227a90 |
| [x] kind 1, HUD objective | nHudTargets_AddHudObjective 002750e0 (`hudTargets_15.c`): a label that resolves non-empty sends kind 1 (object = the GOBJ +c marker, key1 the cue) before 00273570 | the same, before `ObjectiveNatives::add_hud_objective` |
| [x] NetLabelMsg receive | 002d2650 (guarded by 005721d0, returns 0x18): 003fdae0 tags (-1: NULL); kind 0 00227a90(manager, tag, 0, quiet 1); kind 1 0040c540(object) then 002750e0(GOBJ, tag0, tag1, 1); kind 2 001c6200(tag0, tag1, silent 1) | `LanNetCore::receive_label` (DME callback 0x2d2650), `Localization::tag` (003fdae0), `MissionScriptHost::receive_net_hud` |
| [x] NetCalloutMsg | `NetCalloutMsg.c` Pack 002c53a0 (*0051ee40, 0x20 bytes); senders cHud_SetCalloutLabel 00242e40 (`hud_10.c`, clear 0, with the label key) and cHud_ClearCallout 00242b40 (`hud_8.c`, clear 1) with their send argument; receive 002c50e0 (`NetAimWeapon_3.c`): 00242e40(..., 0) or 00242b40(..., 0) | `send_callout` / `receive_callout` (0x2c50e0); the script natives SetCalloutLabel / ClearCallout send in LAN play; ClearCallout's +2c / +30 / +34 are stack bytes in the original, sent as 0, 0 and index -1 (PORT-ONLY determinism) |

Both peers agree on the index mapping because both load the same COMMON and mission STRINGS.DAT through
`Localization` (`agent_profile_view.*`'s `pool_key_text` is the same 003fdae0 over the common pool only).
Tests: `lan_inlevel_tests.cpp` (both messages between two cores, the load-pump guard), `localization_tests.cpp`
(003fdae0 and the lookup round trip), `hud_object_tests.cpp` (the multiplayer quip's message).

### DONE 134eq1: EQSETUP and the network loadout (online menus)

The original's level start (00168550, `loadout_state.cpp`) opens **GuiEquipmentSetup "eqsetup"** when 005721c8 is
set, waits on 00572400 and pops eqsetup / eqmodify before the start. Checkpoint 134eq1 ports it
(`src/main/guiManager/gui_equipment_setup.cpp`, `research/LAN_PLAY.md` "The network level start"):

| Item | Original (decomp matched C unless noted) | Now |
| --- | --- | --- |
| [x] The class | ctor 002a47e0 (unmatched: the disassembly), Init 002a3bf0, Wake 002a3bb0, onInput 002a1d20, onMessage 002a2170, onAdvanceTime 002a2f00, the start level 002a3a10, dtor 002a45a0, the group move 002a5470 | `WidgetClass::eqsetup`, `Widget::EquipSetup`, `GuiRuntime::eqs_*`; the statics 00506500..00506520 and the rewritten names 0048baa0 in `Globals` |
| [x] The figures | ES_ManRenderWrapper 002a5460 -> ManRender 002a2590 (the twin of 0035b390): four display actors, phases 0048bac0, the 'flor' placements | `PlayGuiOverlay::eqsetup_figures_draw` over the stats screen's figure path (players copied by 003927a0 as the stats screen's); flush 0x2a2590 |
| [x] The statuses | cHuman_GetStatus / SetStatus 00184c80 / 00184c60 (the cNetHuman block +32, a replicated field) and HasHeadset 00184ca0 (+33) | `LanNetCore::human_status` / `set_human_status` / `human_headset` on the network memory; the DME field flush carries them |
| [x] The start | cDME_SendPlayGame 00429b30, NetPlayGameMsg (dtor 00429ba0, clone 00431750, pack 00431900, receive 00431850), 0042b4e0, and 00168550's network tail | `dme_game.cpp` `play_game_*`, `level_info_pending_0042b4e0`; `GuiRuntime::eqs_level_start_tail`; 003fa940's re-send to a loaded client now reaches 00429b30 |
| [x] EQMODIFY's network paths | 002bcd48 / 002bce20 (back to eqsetup, 0012eee0), 002c0400 (the countdown, the first-seen sends), 002c0e2c ("waitingforhost"), +48 = 003fb8d0(*00506500) | `em_input` / `em_net_update` / `em_init` / `em_build` |
| [x] The overlay's 005721c8 / 005721c0 | set for the whole network game | set in LAN play (`o.rt.g.b_21c8`, `b_21c0` from the LAN memory) |

PORT-ONLY items: the push waits for the local player's network block (LanNetCore's first net_frame links it, so
002a47e0's SetStatus(1) lands); NetGetValidClientCount 002ebec8 and the client map's size (002a3ba0 of 0055c770) are
answered from the transport's clients and the 003fb8d0 stand-in; the lobby's +26a0 mark has no LAN object; the roster
sounds name no bank entry after 002a47e0's rewrite (logged, not played); 001b2e90 / 001b2d20 run in LanNetCore's
per-frame pass instead of from the screen. Proof: `tools/run_lan_eqsetup.ps1` (two UDP processes).

Batch 2 (134eq1b2):

| Item | Original (decomp matched C unless noted) | Now |
| --- | --- | --- |
| [x] The join admission | 0042b5d0 (Callback_ServerJoinGame 004451b0): refuses with 00572400 or 005723f8 set, NetGetValidClientCount at 00494180, or no level-info slot free; reserves the slot for 45000 ticks | `join_admission_0042b5d0` (`dme_game.cpp`), `LanNetCore::join_admission`, installed on the host's transport for the level (`LanTransport::set_join_admission`: a refusal is JOIN_NAK InProgress); its only caller in the original is 004451b0 (LAN_PLAY.md 12.1) |
| [x] The GUI camera record's C+0x100 | cXViewport_ctor 003755c0 (0); writers 00132e50, 0017a1e0, 0026ca70, 002bfa90 / 002a2590 / 0035b390, 0028d870 / 00341f00 / 00361e70 | `camera_record_half_angle_100` (level_lights), set at each; a level's first loadout / roster draw reads it (no longer 132ws6's unknown) |
| [x] The default figure | 002a47e0's +2c71 = 1 display actors in 0055d510[*00493a60] | slot 0 (the activated agent's look, 00292c54) drawn by `build_default_eqsetup_figure`; other slots throw |
| [x] The disguise | cMan_AddDisguise 00391020 from 002a30d8 / 002c0560 / cLoader_LoadSKMs 001c1e70 on levels with DISGUISE_ skeletons (MINSK, YEMEN1, YEMEN2) | ported by 134dg1 (below) |

### DONE 134dg1: the player disguise (single player and the roster)

| Item | Original (decomp matched C) | Now |
| --- | --- | --- |
| [x] The table | SKLHog::LoadSKLHog 00407830 (manUtils_11.c): *0055de94 and g_AgentPartCache +f8 / +108 | `sklhog_disguise_table` (`character_appearance.hpp`); `omega_play` builds it with the registry and prints it |
| [x] The rebuild | cMan::AddDisguise 00391020 (man_21.c): 00390940, 00406e00, 00406dc0, 00405940, 00403a20, 004027e0 / 00403940, 004046f0 / 00404d90, Mem_Free, 00390570, 0038c920 | `add_disguise_packing` plus `apply_player_disguise` (`play_main.cpp`): the part loads through the caches, the old look's releases, the rebuilt figure, hit model and (0038e100) attach slots |
| [x] The loader | cLoader::LoadSKMs 001c1e70 (Loader_16.c 170..178): every game, word [004067e0][peer byte - 1] | applied at the level load, before the first frame |
| [x] The single-player loadout screen | GuiEquipmentModify 002c1100 (0x002c11d8..0x002c1218, `!g_IsMultiplayer && *0055de94`): word [kind][0] | `em_build` -> `GuiHost::es_add_disguise`; the loadout figure copies the disguised model |
| [x] The roster | 002a2f00 at 002a30d8 (word [kind][k]) and 002c03c0 at 002c0560 (word [kind][i]) | `es_add_disguise` (they threw); the local player through `apply_player_disguise`; a remote human's figure wears its console's disguised packing (002c72a0) and must not change (a change throws, not hosted) |

The missions trigger nothing else: the visual disguise is the level's (MINSK, YEMEN1 and YEMEN2 hold `DISGUISE_*`
skeletons); the scripts' disguise logic (SetHasDisguise 001491f0, AIDisguiseTakenMsg, the `prague::disguiseDistance` /
`disguiseTime` variables, TeamDelEnemy) is AI state ported earlier. See CHARACTER_APPEARANCE.md section 14.

### Batch 5 (134on3): multiplayer quick chat (review2 presentation P6)

| Item | Original (decomp matched C) | Now |
| --- | --- | --- |
| [x] Opening | GuiGameCanvas_DispatchInput 004650c0: a plain D-pad Up press (0x1000) sets the canvas's +6c while 004651f0 allows it; 00464d20 times it (+70 = cDME_GetTime + 200 ms) and on the release before that calls cHud_ActivateQuickChat 00242740 -> 0045dd90 (002b1970: menu 0, the four labels) | LAN play (no CPU partner): the same tap test on the play clock; the pickup menu, the floor chooser and the paused world block it |
| [x] Menus | GuiQuickChat_onInput 002b1350 over 0048bd10 (five 20-byte rows read from the ELF: menu 0 the submenus 1..4, then the item rows 12/13/14/19, 5/6/4/7, 8/11/10/9, 15/16/17/18); labels "QC_MENU_%d" / "QC_ITEM_%d"; Triangle (0x10) closes | `quick_chat_menus` (`hud_script_state.hpp`) and the play's state machine; GAMEGUI's quickchat widget is hosted for a network game as GuiQuickChat and for a CPU partner as the PORT-ONLY partner menu (`PlayGuiOverlay(..., coop_hud, network_quickchat)`), so the partner menu is unchanged offline |
| [x] Item | the line sprintf("%s %s", 003fdb50("30_<item>_<client + 1>"), location text) to the ticker (003fa3f0(hud + 100, text, 00587c90, 1, 0)), then cNetQuickChatMsg {item, location} queued on the local player (+20 = 4: every peer) | `quick_chat_line`, `HudObject::ticker_add`, `LanNetCore::send_quick_chat` |
| [x] cNetQuickChatMsg | generic inner ID 27 (*0052ace0 = *0052ace8, the savestate's words), Pack 00323d40 (two words); receive 00323ad0: the key's object and its player client; a = -1 0012f5c0(G, index, b), else 002b1190(a, index + 1, b) | registration words written like cEquipGogglesMsg's; `take_quick_chats` and `MissionScriptHost::receive_net_hud` |
| [x] Locations | Global_SetLocation 002b0f00 (`GuiQuickChat_2.c`): LocalId of a player GOBJ (else return), 0012f5c0 under that index, networked cNetQuickChatMsg {-1, id} (+20 = 8: its owner, nothing when owned here) | `HudScriptState` keeps the four clients' ids; game::SetLocation sends for a remote human's GOBJ |

### For the other agents

- 133lt2: 00249460 NetDisableManualAim only clears the player block's manual-aim byte (+3584 slot +0 = 0;
  00249420 also calls it). `player_action_buttons.cpp`'s multiplayer exit still throws and the play input leaves
  `multiplayer` false; the native helper can be called like `net_record_aim_mode_00249420` once the audit's
  remote-state comparison is done. cGameParticle Enable / Disable 001c572c / 001c569c and the spawned actor's
  multiplayer branches 001ae478 / 001b8030 remain unhosted.
- 133lt1: 00134110's per-frame `cMachine_NetUpdate` in the summary loop (not modelled; the audit's A7 note).
- 133on1: `online_lobby_host.hpp` WorldReport status is a PORT-ONLY approximation of 003a6bc0.

### Appendix: the 337 class-F rows

| EE addr | Original name | Disposition | Reason |
|---|---|---|---|
| `0010cf60` | CreateThread | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0010dca8` | EnableIntc | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0010e010` | iWakeupThread | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `001161a0` | DIntr | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00121b60` | abort | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00127dd0` | rand | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0012eee0` | cGameSystem::SendAgentData(bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0012f0d0` | (anonymous:game_cc)::nScript3033::UnpackCallback(cSystem*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0012fa60` | cGameSystem::Restart(cGameSystem::eRestartState) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `001314f0` | cGameSystem::GetAgentData(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00132910` | cSkeleton::GetBoneToWorldTranslation(unsigned int) const | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00133420` | cGameSystem::NextFrame() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00133ed0` | cSkeleton::GetBoneToWorldMatrix(unsigned int) const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `001350e0` | cGameSystem::Init() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `001535d0` | cGobjController_IsNetNPC | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00153870` | cNPC::Follow(const cMessage&) | DONE 134lt7 | see the 134lt7 section |
| `00157ad0` | cNPC::Deactivate() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00158550` | cNPC::~cNPC() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00158740` | cNPC::cNPC(cGOBJ*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0015c170` | cNode::GetNodeMatrix() const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0015c2c0` | cNode::GetLoc() const | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0015e110` | cNodeRequest::AddNodesToEvaluate(int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0015ebc0` | cPathSystem::RequestNodeIndexFromGroup(cGOBJ&, const cNodePickerParame | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0015f9b0` | cPathNavigator::Request(int, int, const cVector*) | DONE 134lt7 | see the 134lt7 section |
| `0015fa70` | cPathNavigator::Request(const cVector&, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00162080` | cPathRequest::Update() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00163e20` | cPathSystem::GetRequestPending(const cGOBJ*, int) const | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00163fd0` | cPathSystem::IsRequestBeingProcessed(const cGOBJ&) const | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00165950` | cMachine::InitFonts() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00165bc0` | cMachine_InitDME | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `001693f0` | cMachine::NetInit() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `001698c0` | GetMachine() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0016a450` | cTeam::TeamDeleteCallback(int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00171880` | cBuddyHotbox::HandleInteract(cGOBJ*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00186bf0` | cHuman::Die(int, cGOBJ*, int, WDB::eWpnDamageType, const cVector*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00186f30` | cHuman::UpdateStats(cGOBJ*, WDB::eWpnDamageType, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00187230` | (anonymous:human_cc)::nScript14529::UnpackCallback(cSystem*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00189540` | cString::CStr() const | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0018c770` | cHuman::PlayQuip(int) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt1) |
| `0018d2c0` | cHuman::HandleInteraction(const nMSGLIB::cCharActionMsg&) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00199f30` | cHuman::Motion_NextFrame(float) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `001ae450` | cHuman::CreateGobjController(cHuman::eCharacterType, const cNPC::cGene | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt2) |
| `001b1710` | cHuman::NextFrame(float) | DONE 134lt7 | see the 134lt7 section |
| `001b4f40` | cHuman::NetActivate() | DONE 134lt7 | see the 134lt7 section |
| `001b5190` | cHuman::Deactivate(cGOBJ::eNetActivate) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `001b7b00` | cHuman::cHuman(cMatrix, int, const char*, int, int*, cHuman::eCharacte | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt2) |
| `001bc4b0` | HandleMoveMessage<1>__6cHumanFRCQ27nMSGLIB20cMoveMsg_Template<1>_b | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `001c5680` | cGameParticle::Disable(int) | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt2) |
| `001c5710` | cGameParticle::Enable(int) | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt2) |
| `001c63b0` | Script_AddPDAQuip_2 | DONE | NetLabelMsg / NetCalloutMsg sent and received in LAN play (134on3 batch 4) |
| `001c6890` | nGameSound::StopMusic(char*, cGOBJ*) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt1) |
| `001c6a00` | nGameSound::PlayMusic(char*, cGOBJ*) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt1) |
| `001c7d80` | SoundMgr_StopMusic | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `001c9710` | cGameSound::Unload() | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `001cae20` | nHumanIk::cHumanIkRoutine::PlayUpperBodyAnimation(const cString16N<3>& | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0020e350` | nMSGGAME::cEndLevelMsg::NetEndLevelCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0020e4c0` | nMSGGAME::cEndLevelMsg::Pack(int, unsigned int*, int, int, int, unsign | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0020e8b0` | nMSGGAME::cStopSoundMsg::NetStopSoundMsgCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0020e950` | nMSGGAME::cStopSoundMsg::InitNet() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0020edd0` | cPlaySoundMsg_NetPlaySoundMsgCallback | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0020ee70` | cPlaySoundMsg_InitNet_void | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `00216230` | cInteractGOBJ::HandleBuddyClimb(const cGOBJTriggerEventMsg*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021d370` | nMSGGAME::cGeneratorMessage::Pack(int, unsigned int*, int, int, int, u | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021d4d0` | nMSGGAME::cSpawnedNPCMsg::Pack(int, unsigned int*, int, int, int, unsi | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021d6c0` | nMSGGAME::cGeneratorMessageBase::GeneratorMessageBaseCallback(int, int | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021e0c0` | cGenerator::NetSpawn(const nMSGGAME::cNetGeneratorCreateMsg&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0021e620` | cGenerator::Spawn(const cGOBJ*, int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021edf0` | cGenerator::NextFrame(float) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0021f0a0` | cGenerator::CriticalNextFrame(float) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00220d00` | cGenerator::NetDisable(int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00220e60` | cGenerator::NetEnable(int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00221610` | cGenerator::HandleMessage(const cMessage&) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00222410` | nMSGGAME::cGeneratorMessage::Clone() const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00225cf0` | cObjectiveMan::HandleMessage(const cMessage&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00225fa0` | cObjectiveMan::Succeed(cObjective*, cGOBJ*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00228e10` | cObjective::HandleMessage(const cMessage&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00229000` | cObjective::Activate() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00229100` | cObjective::Deactivate() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00229900` | cObjective::cObjective(int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0022f5b0` | cGameGobjController::UpdateToHitProbability(cGOBJ*, int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0023a250` | cNIEventOBJ::GetBBox() const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0023a5a0` | cNIEventOBJ_ProcessNextFrame | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0023fed0` | cNIEventOBJ::GetCollisionModel() const | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00242b40` | cHud::ClearCallout(const cObjectId&, int, bool, bool) | DONE | NetLabelMsg / NetCalloutMsg sent and received in LAN play (134on3 batch 4) |
| `00245560` | cHud::StartGlobalTimer(float, const char*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `00245750` | (anonymous:hud_cc)::nScript472::UnpackCallback(cSystem*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `00247d60` | cPlayerControls::UpdateTarget(const cPlayerCamera&, cHuman*, bool, boo | DONE (main) | player network-block records wired (LanNetCore::record_*); throws only without the host |
| `002493c0` | cPlayerControls::NetSelectNextWeapon(cHuman&) | DONE (main) | player network-block records wired (LanNetCore::record_*); throws only without the host |
| `00249420` | cPlayerControls::NetAimWeapon(cHuman&, cObjectId&, bool) | DONE (main) | player network-block records wired (LanNetCore::record_*); throws only without the host |
| `00249460` | cPlayerControls::NetDisableManualAim(cHuman&) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt2) |
| `00249490` | cPlayerControls::NetSetManualTarget(const cHuman&, const cVector&) | DONE (main) | player network-block records wired (LanNetCore::record_*); throws only without the host |
| `002494e0` | cPlayerControls::NetSetTarget(cHuman&, unsigned int, cObjectId&, int) | DONE (main) | player network-block records wired (LanNetCore::record_*); throws only without the host |
| `00257040` | func_00257040 | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt1) |
| `00267860` | Global_SetPersonalTimer | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `002679f0` | cNetLocalTimerMsg_NetReceive | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0026bd60` | nRumbleManager::StopAll() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0026d940` | cMap::AddCallouts() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `00281680` | cNetBackpackMsg::UnpackAndProcess(cSystem*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00281c80` | cNetMsg::PutString(char*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `002822f0` | cNetMsg::Callback(int, int, int, void*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002824d0` | cNetMsg::RegisterMsg(void (*)(cSystem*)*, int*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002958b0` | GuiCommandCenter::onMessage(GuiWidget*, Gui::Message, int, int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002973b0` | GuiCommandCenter::StartLobbyScreen() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0029cbb0` | GuiOnlineConnect::ActivateWidgetGroup(GuiOnlineConnect::Group) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0029dfc0` | GuiOnlineConnect::ActivateNextMessageGroup() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0029e440` | GuiOnlineConnect::onMessage(GuiWidget*, Gui::Message, int, int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0029e8c0` | GuiOnlineConnect::onInput(InputEvent&) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0029ef90` | GuiOnlineConnect::onAdd() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0029f340` | (anonymous:GuiOnlineConnect_cc)::GetDNASErrorStrings(int, char*, char* | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002a01c0` | GuiOnlineOfflineSelect::onMessage(GuiWidget*, Gui::Message, int, int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002a0dc0` | GuiMissionSetup::SuccessLobbyConnect() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `002a9ba0` | GuiOnlineOptions::StartLobbyScreen() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `002abd50` | GuiMissionList::onWake() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002ac300` | GuiMissionList::onElementGainFocus(unsigned int, unsigned int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002ac470` | GuiMissionList::CanSelectAgent(const SFOLobby::AgentElem*) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002b1b30` | GuiQuickChat::onAdd() | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002b4e50` | sceMc2End | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002b4fa8` | sceMc2DeleteSocket | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002bcb50` | GuiEquipmentModify::onInput(InputEvent&) | DONE 134eq1 | EQSETUP GuiEquipmentSetup (002a1ce0..002a47e0) and the EQMODIFY network paths ported (see Online menus) |
| `002c03c0` | GuiEquipmentModify::onAdvanceTime(float) | DONE 134eq1 | EQSETUP GuiEquipmentSetup (002a1ce0..002a47e0) and the EQMODIFY network paths ported (see Online menus) |
| `002c4f20` | cAimWeapon::GetFireWeapon() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002c6b70` | netCreatePlayer::HandleNetPlayerCreate(netCreatePlayer*, int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `002c72a0` | netCreatePlayer::SendCreated(int, int, unsigned int, const cMatrix&, S | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002c8090` | FrontEnd_FlushMessages | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002c9aa0` | FrontEnd_StopMusic | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002ca640` | cGameFrontEnd_LobbyDestroy | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002ca6f0` | func_002CA6F0 | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002ca710` | cGameFrontEnd::LobbyCreate() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002caba0` | cGameFrontEnd::FindMessageBox(int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `002cc260` | cGameFrontEnd_LobbyCallback | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `002d1430` | std::__tree<std::pair<const int, _netSystemField>, std::map<int, _netS | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d1d50` | cNetHuman::NetHumanDeleteCallback(int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d40a0` | cNetNPC::Activate() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d4460` | cNetNPC::Deactivate() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d48f0` | cNetNPC::AimFire(cGOBJ&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d4b30` | cNetNPC::AimNoFire(cGOBJ&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d4e70` | cNetNPC::AimFireWeapon(cGOBJ*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d5160` | cNetNPC::NextFrame(float) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002d6030` | cNetNPC::cNetNPC(cTargetInfo*, cHuman*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `002db188` | NetIGetClient | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002db270` | NetCreateClient | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002db550` | NetISendMyClientUpdate | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002db688` | MyClientJoins | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002db720` | NetClientJoins | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002dddd0` | NetSetClientTargetActive | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002de398` | NetISendMessage | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002de880` | NetSendDmeMessage | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `002e0118` | NetIConnect | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e15e0` | NetJoin2 | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e3f20` | NetGetDataStreamPacket | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `002e4078` | SendCloseDataStream | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `002e4228` | SendClientDataStreams | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `002e51b8` | NetGetConnInfo | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e51f0` | NetCreateConnInfo | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e5360` | NetCreateClientInfo | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e5d68` | NetCompleteJoin | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e6c78` | ClientUpdatePacketHandler | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002e6f40` | AcceptClientPacketHandler | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002ea4f0` | NetRegisterMallocFreeCallbacks | BOUNDARY | Medius online start: replaced by omega_server (133on1) |
| `002eb650` | NetGetObject | BOUNDARY | headset voice teardown (NetStreamMedia): PORT-ONLY boundary |
| `002ebaf8` | NetGetMyClientIndex | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002ebba0` | NetGetPeerToPeerHostClientIndex | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `002ec460` | NetReleaseObjectPrivateOwnership | BOUNDARY | headset voice teardown (NetStreamMedia): PORT-ONLY boundary |
| `002ec878` | NetStreamMediaQuitChannel | BOUNDARY | headset voice teardown (NetStreamMedia): PORT-ONLY boundary |
| `002f5348` | rt_circ_buf_destroy | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `002f5818` | rt_circ_buf_get_used | JUSTIFIED | DME data streams: unreachable (no caller opens one; 132fx5 scan) |
| `00302260` | rt_mutex_lock | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `00305a48` | rt_parse_execute | DONE (main) | LanDme against the DME C (132fx5 batch 1 on main); remaining text is a data guard |
| `003254b0` | lgAudClose | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00325a28` | lgAudStopRecording | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00325bb8` | lgAudStopPlayback | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00330e40` | cAgentData::NetUnpackStats() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00332a10` | cAgentData::UnlockZeus(int, int, int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00333ee0` | cAgentData::GetStat(cAgentData::eScoreTypes) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00336110` | AgentData_GetRankText | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `003361e0` | cAgentData::Reset() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0033c320` | GuiLobbyScreen::PushLobbyScreen(int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0033cca0` | GuiLobbyScreen::ProcessNetworkMessages() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0033cef0` | GuiLobbyScreen::onInput(InputEvent&) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0033d0c0` | func_0033D0C0 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0033d6a0` | (anonymous:GuiLobbyScreen_cc)::FormatString(cString&, const char*, con | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0033d800` | func_0033D800 | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0033da00` | GuiMissionLobbyScreen::onInput(InputEvent&) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0033e5b0` | GuiMissionLobbyScreen::SelectAgentJoin(const SFOLobby::AgentElem*) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0033f250` | GuiMissionLobbyScreen::onAdd() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `00346fb0` | GuiNetMessages::MessageSelected(const SFOLobby::MessageElem*) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `003473e0` | GuiNetMessages::onInput(InputEvent&) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `003477d0` | GuiNetMessages::onWake() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `00347b40` | GuiNetMessageArray::onRowRender(unsigned int, const tRECT&) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `00348a00` | GuiNetMessageArray::onAdvanceTime(float) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00360610` | GuiAgentInfo_DisplayRemoteAgent | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `003698b0` | cTimer::GetMillisecondTime() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0036b130` | cMemMan::Deallocate(int, void*, const char*, int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0036b180` | cMemMan::Allocate(int, unsigned int, const char*, int) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0037e320` | XLib::Purge() | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `00392900` | cSKM_GOBJ::NetActivate() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003a6710` | SFOLibInit_LoadInetIRX(bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `003a6bc0` | func_003A6BC0 | HANDOFF 133on1 | session / WorldReport / throttle: omega_server and wire protocol scope |
| `003ad500` | cSkaRequestStream::AddRequest(const cSkaNode&, cSkaRequestStream::eIns | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `003c9350` | QueueMessage(const cMessage&, cSystem*, int, int) | PORTED | see the 134lt6 section (was HANDOFF 133lt2); 134lt5: the ground-relative locomotion |
| `003c9c20` | cMessage::Name() const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ca0e0` | std::__list_deleter<(anonymous:message_cc)::tQueuedMessage, cAllocator | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003cb230` | cSystem::ActualScheduleDelete(float) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ccb00` | cGOBJ::ReceiveDamage(float, cGOBJ*, WDB::eHitLocation, WDB::eWpnDamage | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003cd260` | cGOBJ::GetCenterOfMass() const | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ce790` | cGOBJ::Deactivate(cGOBJ::eNetActivate) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ce850` | cGOBJ::GetClosestPlayer(float*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ce980` | cGOBJ::Activate(cGOBJ::eNetActivate) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003e4430` | nMSGLIB::cCharActionMsg_DestinationParams::NetCharActionDestinationPar | PORTED | see the 134lt6 section (was HANDOFF 133lt2); 134lt5: the ground-relative locomotion |
| `003e4f70` | nMSGLIB::cCharActionMsg_Int::NetCharActionIntReq(int, int, int, void*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `003e57b0` | nMSGLIB::cCharActionMsg_DestinationParams::Pack(int, unsigned int*, in | PORTED | see the 134lt6 section (was HANDOFF 133lt2); 134lt5: the ground-relative locomotion |
| `003fa940` | cNetObj::SendLocalSystems(int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `003fad50` | cNetObj::SendMessage(int, int, unsigned char*, int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `003fb020` | cNetObj::SendMessage(int, cMessage&, int, int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003fb340` | cNetObj::GetOwner(unsigned int) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003fb650` | cNetObj::AddSystem(int, int, cSystem*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `003fb8d0` | cNetObj::GetPlayer(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `003fbb10` | cNetObj::GetNetSystem(int) | PORTED | see the 134lt6 section (was HANDOFF 133lt2); 134lt5: the ground-relative locomotion |
| `003fbcd0` | cNetObj::Clear() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `003fd2d0` | func_003FD2D0 | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `003ff5d0` | nMSGLIB::cDisableMsg::DisableCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `003ff8b0` | nMSGLIB::cEnableMsg::EnableCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00402840` | Monster::LoadMenSKLs(char*, char*) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004081e0` | nMSGLIB::cDamageMsg::DamageCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0040b790` | cBaseObjList::Add(cSystem*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0040bf10` | nGobjManager::GetPlayer() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0040c240` | nGobjManager::GetNextId(nGobjManager::eLevelConstant) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0040c540` | nGobjManager::LookupGOBJ(const cObjectId&) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00414790` | Gui::Manager() | DONE 134eq1 | EQSETUP / EQMODIFY network paths ported (see Online menus) |
| `004147a0` | Gui::Canvas() | DONE 134eq1 | EQSETUP / EQMODIFY network paths ported (see Online menus) |
| `00414ac0` | GuiCanvas::Transition(GuiWidget*, GuiWidget*) | DONE 134eq1 | EQSETUP / EQMODIFY network paths ported (see Online menus) |
| `00418a80` | GuiManager::OpenGui(const char*, const char*) | DONE 134eq1 | EQSETUP GuiEquipmentSetup (002a1ce0..002a47e0) and the EQMODIFY network paths ported (see Online menus) |
| `0041db80` | GuiWidget::FindChild(const char*) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `00428ef0` | cActivateMsg::ActivateCallback(int, int, int, void*) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00429190` | cDeactivateMsg::DeactivateCallback(int, int, int, void*) | OPEN (partial, 134lt7) | see the 134lt7 section: DeactivateGlobal's sends and the NPC receive done; AddDeactivate's transfer-object path open |
| `00429430` | cThreadMgr::Init() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `004294c0` | cDME::GetLobby() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00429500` | cDME::ActivateLobby(bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00429510` | cDME::CreateLobby() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004295e0` | cDME::ThrFunction(void*) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00429d30` | cDME::Update() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0042a770` | cDME::StartUpdateThread() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0042a870` | cDME::ConnectToGame(cDME::tServer*) | HANDOFF 133on1 | session / WorldReport / throttle: omega_server and wire protocol scope |
| `0042ab00` | cDME::ConnectAsClient(cDME::tServer*) | HANDOFF 133on1 | session / WorldReport / throttle: omega_server and wire protocol scope |
| `0042af00` | cDME::Init() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0042b1a0` | cDME::GetTime(bool) | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt1) |
| `0042b1f0` | Net_CleanupGame | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0042b320` | cDME::GetConnectionStatus(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0042bf90` | func_0042BF90 | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `0042c1d0` | cNellyMoser::nmsDestroy() | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `0042d790` | cNetObjectMgr::TerrainActivation(cGOBJ*) | OPEN (partial, 134lt6 batch 2) | see the 134lt6 section (was HANDOFF 133lt2) |
| `0042d910` | cNetObjectMgr::RemoveFromTerrainActivation(cGOBJ*) | DONE 134lt6 | see the 134lt6 section (was HANDOFF 133lt2) |
| `0042e6d0` | cNetObjectMgr::Reset() | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `004321d0` | cNPCInfoObject::NPCInfoDeleteCallback(int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00434440` | cNPCInfoObject::GetOwner(cObjectId&) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00434600` | cNPCInfoObject::SetOwner(cObjectId&, int) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt2) |
| `00435f30` | cNPCInfoObject::Add(cObjectId&, int) | DONE (main) | see the 134lt6 section (was HANDOFF 133lt2) |
| `00436c00` | cNPCInfoObject::cNPCInfoObject() | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `00437180` | std::__tree<std::pair<cNPCInfoObject::tNPCInfo* const, bool>, std::map | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `00437bf0` | cHeadSet::ShutdownAudio() | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00438770` | cHeadSet::NextFrame(bool) | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00438c20` | cGenInfoObject::GenInfoDeleteCallback(int, int) | JUSTIFIED | data guard (invalid input the original reads unchecked) |
| `0043b6f0` | std::__tree<std::pair<tGenInfo* const, bool>, std::map<tGenInfo*, bool | JUSTIFIED | see the 134lt6 section (was HANDOFF 133lt2) |
| `0043d760` | GuiMLTextWidget::ScrollDown(bool) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0043d820` | GuiMLTextWidget::ScrollUp(bool) | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0043e200` | GuiMLTextWidget::SetFont(const char*) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442510` | SFOLobby::MissionSelect(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004426b0` | SFOLobby::MissionScreenExit() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442750` | func_00442750 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442840` | SFOLobby_RegionSelect | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442970` | SFOLobby_ServerSelect | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442b50` | SFOLobby_ConnectUniverse | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442d80` | SFOLobby_ServerMuisGetRegionList | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442e90` | SFOLobby::ServerScreenExit() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00442f40` | SFOLobby_ServerScreenStart | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445420` | SFOLobby_AccountLoginRequest | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `00445570` | SFOLobby_GetAnnouncements | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004456c0` | SFOLobby::GetPrivacyPolicy() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004456d0` | SFOLobby::GetUsagePolicy() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445850` | SFOLobby_AccountLogOut | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445a40` | func_00445A40 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445b90` | SFOLobby_AccountCreate | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445dc0` | SFOLobby_AccountScreenExit | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00445e80` | SFOLobby_AccountScreenStart | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00446830` | SFOLobby_Callback_GetBuddyList | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00447790` | func_00447790 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00447a30` | SFOLobby_Callback_GetLobbyPlayerNames_ExtraInfo | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00447c70` | SFOLobby_Callback_LobbyChat | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00448b70` | SFOLobby_Callback_CellMemberGetMyCell | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00448d10` | SFOLobby_Callback_CellMemberInvite | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00448ff0` | func_00448FF0 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00449070` | func_00449070 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00449180` | func_00449180 | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00449360` | SFOLobby::CellRespondToInvitation(int, MediusClanInvitationsResponseSt | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00449510` | SFOLobby_CellGetSentInvites | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00449660` | SFOLobby_CellRevokeInvite | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044a070` | SFOLobby_CellGetName | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044a0d0` | SFOLobby::CellContainsAgent(int, bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044a1d0` | SFOLobby_CellIsPlayerCellLeader | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044a230` | SFOLobby_CellIsPlayerInCell | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044ac10` | SFOLobby::CellInviteAgent(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044af60` | SFOLobby_CellCreate | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044b970` | SFOLobby::ConfigLaunchNetGui(const char*, const char*) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0044bab0` | SFOLobby::ConfigSelect(int, bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044c3c0` | SFOLobby_ConfigScreenExit | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044c440` | SFOLobby::ConfigScreenStart(void (*)(SFOLobby::CallbackMsg, int)*, SFO | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044ce60` | SFOLobby_MediusConnectMLS | JUSTIFIED | front-end data guard (invalid / missing widget data the original reads unchecked) |
| `0044d670` | SFOLobby::ContactListContainsAgent(int, bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044d9c0` | SFOLobby::ContactRemoveAgent(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044db60` | SFOLobby::ContactInviteAgent(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044dd20` | SFOLobby::ContactScreenExit() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044df80` | SFOLobby::ContactScreenStart(void (*)(SFOLobby::CallbackMsg, int)*, SF | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044e060` | SFOLobby_GetGameInfo | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044e340` | SFOLobby_ExitGame | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044e430` | SFOLobby_JoinGame | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044e960` | SFOLobby_CreateGame | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044f280` | SFOLobbyList::SetUpdateFlag(bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0044f290` | SFOLobbyList::GetSlot(int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0044f880` | SFOLobbyList::AllocList(int, int, int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `0044fa00` | SFOLobbyList::SFOLobbyList() | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `00450590` | func_00450590 | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `00450880` | SFOLobby::RefreshAgentData(int, const char*, unsigned int, const SFOLo | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `00450c60` | SFOLobby::GetAgentInfo(int, SFOLobby::AgentStats&) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00450f30` | SFOLobby::MessageAck(int, bool) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00451010` | SFOLobby::MessageGet(int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00451050` | SFOLobby::SendChat(const char*, int) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00451200` | SFOLobby::GetAgentDetails(int) | JUSTIFIED | front end: native screen code; the remaining text names the Medius / DME service the PORT-ONLY lobby layer replaces |
| `00451370` | SFOLobby::GetAgentID(const char*) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004515f0` | SFOLobby::LobbySetDisplay(SFOLobby::LobbyDisplay) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00451610` | SFOLobby::LobbyScreenExit() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004518f0` | SFOLobby::LobbyScreenStart(void (*)(SFOLobby::CallbackMsg, int)*, SFOL | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00452fe0` | SFOLobby_GetDNASError | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00452ff0` | SFOLobby::GetErrorDetails(char*) | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `004536b0` | SFOLobby::Intel() | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `00453b00` | SFOLobby_Reset | JUSTIFIED | GuiHost default: overridden by FrontendSession / the play host (205 of 205 defaults overridden); online rows go to OnlineLobbyHost (omega_server) or the LAN services |
| `0045d960` | GuiGameScreen::onAdvanceTime(float) | BOUNDARY | headset / NellyMoser voice: PORT-ONLY boundary (not in the port) |
| `00472080` | cNetMsgThrottle::NextFrame() | HANDOFF 133on1 | session / WorldReport / throttle: omega_server and wire protocol scope |
