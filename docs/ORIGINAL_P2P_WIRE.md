# The original in-level wire: rt_udp, rt_p2p and the DME messages (checkpoint 134x1)

What a PS2 (hardware or PCSX2) puts on UDP between consoles in an online mission, read from the decomp's matched C
(`decomp-latest/src/lib/medius/*`, `src/lib/func_*`; names from `config/symbol_addrs.txt`). Everything is
little-endian (the EE is). [D] = read in matched C; [I] = inferred, not read. The port's codec is
`src/port/net/original_wire.*`, its transport `src/port/net/original_transport.*`, the capture tool
`omega_rt_probe` (`src/port/app/rt_probe_main.cpp`), the tests `tests/original_wire_tests.cpp`.

Why the port needs it: the port's in-level transport is LanTransport (LAN_PLAY.md option M: our JOIN_REQ /
JOIN_ACK and a 20-byte header). A PS2 speaks this stack instead, so port <-> PS2 in a mission needs it. Coordinator
finding (2026-11-02): lobby crossplay works, the PS2 hosts Carthage, omega_server answers the port's JoinGame with
the PS2's NAT-resolved address (10.1.1.146:6976), and the port's JOIN_REQ gets no answer.

## 1. The stack

```
game (NetObj, NetObjectMgr, cNet*Msg, DME.cc)            -- unchanged in the port
DME 1.32.0089 public API 0x002e9320..0x002ecf08            -- LanDme stands in today (NET_INLEVEL.md section 3)
DME internals: messages {class, id, body} lists            -- section 4
rt_p2p (peer table, mesh, internal messages, magic)        -- section 3
rt_udp 01.02.0052 (connections, reliability, heartbeat)    -- section 2
rt_comm / INET (one UDP socket, the DME port 3658)
```

The session: `NetConnect_PeerToPeerUDP 0x002e0760` (the joiner; `NetIConnect 0x002e0118` sends ConnectInfo Type 2
there) or `NetIHostPeerToPeer 0x002e0c40` (the host) creates the world (`NetCreateConnInfo 0x002e51f0`), sets the
p2p max peers (`rt_p2p_set_max_peers`, the parameters' +4) and calls `rt_p2p_connect 0x00303348` with the
ConnectInfo's address typed 2 (internal) and typed 1 (external); a zero port is `D_0058C0B0` = 3658. The joiner
then waits up to 30 s (`NetIGetLocalTime` + 30000) unless a callback was given (`cfg+0xa4`, which the game gives).

## 2. rt_udp

### 2.1 The header (rt_udp_setup_packet_header 0x00308a58, rt_udp_process_message 0x003095e8) [D]

| Off | Size | Field |
|---|---|---|
| 0 | 1 | flags: 0x01 unreliable, 0x02 sequenced, 0x04 reliable, 0x08 reset, 0x10 disconnect, 0x20 ack, 0x40 data / connect, 0x80 encrypted |
| 1 | 1 | channel: the rt_udp instance's index (`+0x48`); an index below 8 shares one socket (`rt_udp_create_shared_channel_data 0x0030af68`, table `D_00529860[8]`); `process_message` routes by `id & 0x7f`. The DME's instance: `rt_p2p_create 0x00302698` passes 0, so 0. |
| 2 | 2 | length of the payload |
| 4 | 4 | connection id: the connector's `randomNoneZero()` (`rt_udp_connect 0x003076e0`), copied by the acceptor (`rt_udp_process_new_connect 0x00309fd8`); both directions carry it |
| 8 | 4 | sequence: flags & 4 (the code tests `(f & 6) == 6 || f & 4`): the reliable counter `+0x7c`; flags & 2 alone: the sequenced counter `+0x78`; else 0. Each counter starts random nonzero and skips 0 on wrap. |

After the payload, an encrypted packet (0x80 with a length) carries a u32 hash (`rt_udp_send_messages 0x003091b8`
appends the seed; `process_message` strips the last 4 bytes). A datagram whose remaining length differs from the
length field is dropped (return 5). Max payload `0x59e` (`rt_udp_create 0x00306e10` default), datagram `0x5aa`.
`(first word & 0xffff8000) == 0x408000` (length 0x40, channel bit 7) is a peer key (RT security only).

### 2.2 Packet kinds (rt_udp_process_message 0x003095e8) [D]

With a known connection (`rt_udp_find_connection 0x0030a9d8`: same address text and port, and the same id; a
connection in state 8 / 9 with id 0 on either side is the fallback):

| Length | Flags | Handler |
|---|---|---|
| 0 | & 0x40 | `rt_udp_process_connect 0x00309e70` |
| 0 | & 0x10 | `rt_udp_process_disconnect 0x0030a218` |
| 0 | & 0x08 | `rt_udp_process_reset 0x0030a300` |
| 0 | else | `rt_udp_process_heartbeat 0x0030a368` (header must be exactly {0, channel, 0, id, 0}, state 12) |
| > 0 | & 0x20 | `rt_udp_process_acknowlege 0x0030a440` |
| > 0 | & 0x40 | `rt_udp_process_data 0x0030a5c8` (both bits may be set) |
| > 0 | 0 | `rt_udp_process_unconnected_data 0x0030a880` |

Without one: length 0 and 0x40 -> `process_new_connect` (ignored when the id is 0); length 0 otherwise -> a reset
back (`rt_udp_reset 0x0030aba8`), except a lone reset (0x08 without 0x10), which is ignored; data with flags 0 ->
unconnected data; anything else is dropped.

### 2.3 Connection states (the peer struct `+0x00`) [D]

| State | Meaning | Set by / leads to |
|---|---|---|
| 0 | free | |
| 1 | reset | process_reset, a bad connect; check -> event 7 |
| 2 | timed out | 30 s in 5 / 8 / 9 / 12; check -> event 6 |
| 3 | closed by the peer | a disconnect in state 12; check -> event 8 |
| 4 | disconnected | disconnect acked, or disconnect from a non-connected state; freed after 10 s |
| 5 | disconnecting | rt_udp_disconnect from 12 / 3 (sends 0x14) |
| 6 | error | check -> event 9, then 4 |
| 7 | incoming, not accepted | process_new_connect (the instance's auto-accept byte `+0x44` is 0); check -> event 2 every update |
| 8 | accepted | rt_udp_accept 0x00308278 (queues its own 0x44) |
| 9 | connecting | rt_udp_connect (queues a 0x44) |
| 11 | own connect acked | process_acknowlege; check -> 12 and event 4 |
| 12 | connected | data flows (`rt_udp_send` / `rt_udp_recv` need it) |

Events go to `rt_udp_event_cb 0x003039b8`: 0 read, 1 write, 2 connect, 3 accept, 4 connected, 5 resolve, 6 timeout,
7 reset, 8 closed, 9 error (`rt_udp_event_check 0x003085d8`).

### 2.4 The connect handshake [D]

1. Connector A: `rt_udp_connect`: state 9, id I = random, sequenced S2 and reliable S4 random; queues
   `{0x44, 0, 0, I, S4}` (the connect consumes S4). Retry base `+0x70` = 1000 ms.
2. B (no connection for A): `process_new_connect`: state 7, id I, `+0x84` (last reliable received) = S4, its own
   random counters; no acknowledgement yet (no auto-accept).
3. B's update: event 2 -> `rt_p2p_handle_connect_event 0x00303bb8` -> `rt_udp_accept`: state 8, queues
   `{0x44, 0, 0, I, T4}`.
4. A receives it: `process_connect`: state 9, `+0x84` = T4, sends an ack `{0x20, 0, 5, I, 0}{0x44, T4}`.
5. B's T4 is acked: state 11 -> 12, event 4 (connected).
6. A's connect is acked only when A resends it: the first resend waits retry base x 2 = 2000 ms; B, now in 8 / 12,
   answers it with an ack (`process_connect`), A goes 11 -> 12. So a join takes about two seconds.

`rt_udp_pre_accept 0x003083e8` is a passive connect: `rt_udp_connect`, then the id and the queued connect's id are
0. The peer's real connect then matches it through the id-0 fallback and `process_connect` adopts the id and
rewrites the queued header (rt_p2p uses this for the mesh, section 3.3).

### 2.5 Reliability [D]

- Send (`rt_udp_send 0x00307a20` -> `rt_udp_send_messages 0x003091b8`): only in state 12, payload 1..0x59e. Data
  packets are `flags | 0x40`. Sends are aggregated: a new send with the same low 3 flag bits is appended to a queued,
  not yet sent packet while the length fits (`rt_udp_append_data_to_packet 0x00308d18`); `send_messages` sends
  only when the aggregation interval (`+0x3c`, default 0x1e ms; the game sets 0x5a / 0x3c through
  `NetSetSendAggregationInterval 0x002e98c0`) passed since the last send, or an unreliable packet waits.
  So one datagram's payload can hold several upper-layer messages (section 4 parses a list for that reason).
- A sent reliable packet stays queued with a count (2 after the first send, +1 per resend) and is sent again when
  `retry base * count` ms passed; unreliable / sequenced packets are sent once.
- Ack (`rt_udp_send_ack 0x0030ac40`): `{0x20, channel, 5, id, 0}` + `{u8 the received flags, u32 its sequence}`,
  for every reliable data packet and every duplicate of one, for a connect in 8 / 9 / 11 / 12, for a disconnect.
  `process_acknowlege` removes the queued packet with exactly those flags and sequence; an acked connect -> 11, an
  acked disconnect -> 4.
- RTO (`rt_udp_calculate_rto 0x0030ae88`): the first reliable sequence sent while none is timed (`+0x64`) is timed
  from its first send (a resend cancels it); on its ack: first sample srtt = rtt, rttvar = rtt / 2; then
  rttvar = (3 rttvar + |srtt - rtt|) / 4, srtt = (7 srtt + rtt) / 8; rto = srtt + max(rttvar, 1), at most 500.
- Duplicates (`rt_udp_is_duplicate_packet 0x0030acd8`): reliable: `(int)(last - seq) >= 0` (last != 0) or already
  queued; sequenced: `(int)(+0x80 - seq) >= 0`, except a wrap case.
- Order (`rt_udp_recv 0x00307dd8`): a reliable packet is read only as last + 1 (last = 0 reads any; after
  0xffffffff `+0x84` becomes 0); unreliable ones are read in arrival order. Reads only in state 12.

### 2.6 Keep-alive, timeouts, disconnect [D]

- Heartbeat (`rt_udp_event_process 0x003084b8`): in state 12, after 5000 ms without a send, `{0, channel, 0, id, 0}`.
- Timeouts (`rt_udp_event_check`): 30000 ms since the last receive in 8 / 9 / 12 -> 2 (timeout); 30000 ms in 5 -> 2;
  state 4 is freed after 10000 ms.
- Disconnect (`rt_udp_disconnect 0x00307928`): from 12 / 3: state 5 and a reliable `{0x14, ch, 0, id, S4}`; the peer
  acks it and goes 12 -> 3 (closed). Reset `{0x08, ch, 0, id, 0}` (`rt_udp_send_reset 0x0030ab20`).

## 3. rt_p2p

### 3.1 The peer table (struct `UpnpEnt`, 0x28 bytes; rtudp_types.h) [D]

`+0` type, `+4` / `+8` the internal / external rt_udp connection (-1 none), `+0xc` / `+0xd` that connection
connected, `+0xe` / `+0xf` write / read pending, `+0x10` the peer receives broadcasts, `+0x11` its "complete" came
early, `+0x12` address text, `+0x22` port, `+0x24` key chain. Types: 1 connecting to the host, 2 connecting to a
peer, 3 a connected peer, 4 the connected host, 5 me while joining, 6 me connected, 7 me hosting
(`rt_p2p_get_my_peer_status 0x00304578` finds 5 / 6 / 7). `rt_p2p_host 0x003030b0` makes entry 0 type 7; a joiner's
entry 0 is the host (`rt_p2p_connect`: type 1).

### 3.2 Internal messages (rt_p2p_receive_messages 0x00304800, rt_p2p_process_internal_message 0x00304a98) [D]

A payload whose first u32 is `0xEFF0CDAB` is internal; its LENGTH selects the kind. All are sent with rt flags 7
(reliable) through `rt_p2p_isend 0x00305170` (the internal connection if connected, else the external one). Any
other payload goes to `p2p_incoming_data_cb 0x002e64e0` -> `ParseMessageList 0x002def08` (section 4).

| Length | Kind | Layout | Receiver |
|---|---|---|---|
| 0x70 | peer record | `rt_p2p_fill_new_peer_struct 0x003046c8`: +0 magic, +4 char[16] internal address, +0x14 char[16] external address, +0x24 u16 internal port, +0x26 u16 external port, +0x28 i32 peer index, +0x2c u8 the record is the sender's own, +0x2d u8 the record is the receiver's own, +0x2e pad, +0x30 64-byte public key | type 0 / 5: sender's own and index != 0 -> the host's entry moves to that index; type 0 and +0x2d -> that index is mine (type 5); else connect to the peer (type 0: `rt_udp_connect`; type 5: `rt_udp_pre_accept`), both addresses, type 2 (unless a backlog connection matches, `rt_p2p_find_backlog_connection 0x003055e8`). Type 6: pre_accept both. |
| 4 | complete | magic only (`rt_p2p_complete_connection 0x00304fc8`) | type 6 / 7: `fn1A4(idx, 0)` = `p2p_peer_update_cb 0x002e63f0` -> `RemoteClientConnects 0x002dd5b8`; else remember (+0x11) |
| 8 | broadcast flag | +4 u8 (`rt_p2p_send_my_broadcast_flag 0x00305230`, `rt_p2p_receive_broadcasts 0x00303858`) | +0x10 = it; `p2p_broadcast_update_cb 0x002e6600` (a client update when set and started) |
| 12 | peer disconnect | +4 i32 the peer (`rt_p2p_send_broadcast_disconnect 0x003054c8`) | `rt_p2p_generic_disconnect` of that peer |

Bytes after the meaningful ones (the flag's 5..7, the disconnect's 8..11) are stack padding in the original. Two
internal messages aggregated into one datagram (2.5) have a length no branch matches and are ignored by the original
[D: the code]; whether that happens in practice is [U]; the port never aggregates.

### 3.3 The join, as a sequence [D]

```
joiner J                                   host H (entry 0 type 7)
rt_p2p_connect: H's entry type 1
  rt_udp connect 0x44 ------------------->  state 7 -> event 2 -> handle_connect_event:
                                              lowest free index k: type 2, accept (0x44 back)
  ack H's connect <------------------------ 0x44
                                            H: connected (event 4) -> handle_connected_event:
                                              k: type 3; to J: the record of each other connected peer,
                                              J's own record with +0x2d, J's record to the other peers,
                                              the broadcast flag (H's +0x195)
  (records wait until J's connection is in state 12)
  ~2 s: J resends its connect, H acks it
J: connected -> handle_connected_event: H's entry type 4, the broadcast flag to H
J reads the records: its own (+0x2d) -> entry k type 5; each other peer P -> rt_udp_connect to P (type 2);
  P (type 6) got J's record from H -> pre_accept J (passive)
complete_connection: own 5, nobody in 1 / 2, someone in 3 / 4 -> own 6, p2p_connect_cb(k, count)
  (-> MyClientConnectsPeerToPeer 0x002dfae8: the world's +0x400 = k, client info k status 2),
  "complete" (len 4) to every connected peer ---> H, P (type 6 / 7): p2p_peer_update_cb(k, 0)
                                                    -> RemoteClientConnects(k): ClientConnects + UpdateClientStatus to J
```

The topology is a full mesh: each joiner connects to every peer the host lists. The host never sends "complete"
(its own type is 7, never 5), so a joiner learns the host at the DME level (the host's ClientConnects).

`rt_p2p_send 0x00303710` to peer -1 goes to every type 3 / 4 peer whose broadcast flag is set; the flag is 0 until
the DME start (`AcceptClientPacketHandler 0x002e6f40` / `MyClientJoins` -> `NetISetMyClientReceiveBroadcast(.., 1)`
`0x002e1470` -> `rt_p2p_receive_broadcasts`).

### 3.4 Disconnect and host change [D]

`rt_p2p_handle_timeout_event 0x003041b0` (and the reset / closed / error events [I: their handlers not read; the
port treats them alike]): a peer with its other connection still open drops only this one; otherwise
`rt_p2p_generic_disconnect 0x00305268`: me in 0 / 5 -> the whole join fails (`p2p_connect_cb(-2, 0, 6)`); else the
peer's connections are disconnected, `cb1A4(idx, 1)` (-> `RemoteClientDisconnectEvent`), a lost host (type 4) is
replaced by the first type-3 peer (-> 4) or by me (6 -> 7) (`rt_p2p_determine_new_host 0x00305420`,
`p2p_host_change_cb`), and the peer-disconnect message goes to every connected peer unless a connected peer lies
between the lost one and me (`rt_p2p_send_broadcast_disconnect`).

## 4. The DME layer

### 4.1 The message list (rt_parse_execute 0x00305a48) [D]

An application payload is `{u8 class, u8 id, body}...`. The class / id select the callback registered with
`rt_parse_register 0x00305998` (numbered per class from 0); the callback returns the bytes it consumed, which is the
only delimiter. Senders: `NetISendMessage 0x002de398` (the game's `NetSendMessage 0x002ea0a0` and the DME's
`NetSendDmeMessage 0x002de880`, class 0) builds `{class, id, struct}`; dest 0 / 0xffff go by UDP
(`NetSendMessageByUDP 0x002de100` -> `rt_p2p_send(peer, rt flags, ...)`, peer -1 = everyone), the rt flags from
`NetConvertTransportFlags 0x002e60c0` (send mode 0x10 -> 2, 0x40 -> 4, 0x80 -> 1). A body of 0x1ff bytes or more is
split into 0x1ea-byte chunks, each sent as class 0 id PacketFragment with a 0x14-byte header (`NetHdr`: u8 class,
u8 id, u16 chunk length, u16 count, u16 index, u8 random tag, 3 pad, i32 total, i32 offset) and send mode | 0x50.

### 4.2 Class 0, the DME's own messages (RegisterDMEmessages 0x002e8a00) [D]

| Id | Global | Handler | Body | Use |
|---|---|---|---|---|
| 0 | D_005983E8 | ServerVersion 0x002e6bc0 | 0x10 | version text |
| 1 | D_005983DC | Ping 0x002e7118 | 8 | timebase pings (`SendTimebaseCorrection 0x002e1d50`) |
| 2 | D_005983EC | PacketFragment 0x002e7328 | 0x14 + chunk | 4.1 |
| 3 | D_005983F0 | FieldUpdate 0x002e7b60 | 4 + per field (1 + size) | {u8 class index, u8 count, u16 object}, then {u8 field, bytes}; sizes from the class table `D_0058DF98` (stride 0x228) |
| 4 | D_005983F4 | NetObjectFullUpdate 0x002e76d0 | 0x24 + the class's field bytes | object create / full update |
| 5 | D_005983F8 | DataStreamEnd 0x002e80d0 | 1 | |
| 6-8 | | (none) | | numbers held by three empty registrations |
| 9 | D_005983FC | AcceptClient 0x002e6f40 | 8: i32 clock, u16 object base, u16 stream base | the session master admits a client (`AcceptClientIntoGame 0x002e8c50`); LanDme's START_GO |
| 10 | D_00598400 | DeleteNetObject 0x002e74c0 | 2: u16 object | |
| 11-13 | D_00598404 / D_005983E0 / D_00598408 | Request / Grant / Release ownership | 2 / 4 / 2 | |
| 14 | D_0059840C | DataStreamUpdate 0x002e7dc8 | variable | |
| 15 | D_00598410 | ClientUpdate 0x002e6c78 | 0x24: u8 client, 7 pad, u16 x5 (handle count, object base, object count, stream base, stream count), 4 pad, name | `NetISendMyClientUpdate 0x002db550`; LanDme's CLIENT_INFO / CLIENT_RECORD |
| 16 | D_00598414 | ClientConnects 0x002e6aa8 | 0x48: u8 slot, u8 client, 4-byte IPv4, 2 pad, 64-byte public key | `RemoteClientConnects 0x002dd5b8` |
| 17 | | (none) | | |
| 18 | D_00598418 | ClientLeaves 0x002e6c30 | 1 | |
| 19 / 20 | D_0059841C / D_005983D8 | RequestServers / ServerResponse | 4 / 8 | LAN server search (unused online) |
| 21 | D_005983E4 | ArbitrateJoin 0x002e8228 | 4: status 3, client, object count, stream count | the start request; LanDme's START_READY |
| 22 | D_00598420 | UpdateClientStatus 0x002e8338 | 0x10: u8 status, u8 client, u8 / u8 counts, i32 persistent objects, i32 migrate order, i32 world +0x448 | `SendMyClientStatus 0x002dca70` |
| 23 | D_00598424 | SMMigrateOrder 0x002e85b8 | 4 | the join order; LanDme's JOIN_ORDER |
| 24 | D_00598428 | StreamMediaClientInfo 0x002e86a8 | 0x1c | voice |

Every class-0 send uses mode 0x50 (rt flags 6, reliable). Client info status (`+0x14`): 2 connected, 3 start
requested, 4 started, 5 session master. Class 2 is the game (NET_INLEVEL.md section 4.1), class 3 MGCL.

### 4.3 After the p2p join [D]

- `RemoteClientConnects 0x002dd5b8` (on each "complete"): the peer's client info (+0x28 = 1, address, port); when
  the local world is connected (`+0x438` == 1) and not closing: ClientConnects to the peer, then
  `SendMyClientStatus` (UpdateClientStatus) to it.
- The level start (`NetJoin2 0x002e15e0`, NET_INLEVEL.md 2.5): ArbitrateJoin {3, me, counts} to each connected
  client; `UpdateClientStatusPacketHandler` answers a status-3 sender while itself in 3 with its own ArbitrateJoin and
  elects (`ElectSessionMaster 0x002e8730`); the session master (status 5) answers ArbitrateJoin / status 3 with
  `AcceptClientIntoGame`: AcceptClient {clock, bases}, SMMigrateOrder {order}, three timebase pings; the accepted
  client goes to 4, sends its status and ClientUpdate, and `NetISetMyClientReceiveBroadcast(1)`.

## 5. The port (checkpoint 134x1)

- `original_wire.*`: every layout above as encode / decode functions, the DME list split (class-0 fixed sizes, the
  fragment's length, an oracle for the rest), a one-line datagram decoder for logs.
- `OriginalTransport`: rt_udp (2.3 - 2.6) and rt_p2p (3.1 - 3.4) for both roles, LanTransport's surface; events
  on_connected / on_join / on_leave / on_recv at the original's callback points. Not done: RT security (the PCSX2
  patch turns it off; encrypted datagrams are dropped and counted), aggregation (each send one datagram), UPnP / NAT.
- `omega_rt_probe`: joins a PS2's game (or hosts), answers RemoteClientConnects' two messages and logs every
  datagram with a decode: the capture method for real console packets.

- Transport selection, the first half (134x1 batch 2): omega_server gives a PORT joiner of an MGCL-hosted game (an
  original host) the same ConnectInfo Type 2 the original joiners get (`on_join_game`; port hosts' joiners keep Type 1),
  and `online_lobby_host` reads it: Type 2 logs `the host ... is an original client (ConnectInfo Type 2 ...)` and
  fails the join at once with that reason instead of a LAN JOIN_REQ nobody answers. Test: `test_original_mgcl_host`.

**Done in 134x2 (section 7):** LanDme on this transport. Before it: LanDme frames game messages as
`{0x02, origin, class, id, data}` and replaces the DME's join / start messages (class 0 ids 9, 15, 21, 22, 23) with
its own control frames (`lan_dme.hpp`). In original-wire mode it must send `{class, id, data}` as is, send the
class-0 messages of 4.2 instead of the control frames (the mapping is one to one: START_READY = ArbitrateJoin,
START_GO = AcceptClient, CLIENT_INFO / CLIENT_RECORD = ClientUpdate, JOIN_ORDER = SMMigrateOrder, plus
ClientConnects / UpdateClientStatus at the p2p join), and intercept those ids in its receive loop (which is already
`rt_parse_execute`'s walk, so the game's own callbacks give the other messages' lengths).

## 6. Open points

- (134x2, read in the matched C, now [D]:) `rt_udp_deny 0x00308380` acts only on a connection in state 7: state 4
  and a reset (medius_308380.c); the p2p reset / closed / error handlers (`0x00304388`, `0x003043a8`, `0x003043c8`,
  medius_304388.c) each return `rt_p2p_generic_disconnect` at once (only the timeout handler keeps a peer whose other
  connection is open); OriginalTransport now does both.
- (134x2, [D]) The ClientConnects IPv4 is the dotted order: `NetIIpStringToBinary 0x002dd380` stores `atoi` of each
  dotted part in order (medius_2DD380.c).
- (134x2, [D]) `NetClientIndexToClientIndexPacket 0x002e6090` is `a0 & 255` (func_002E6090.c): the status / update /
  connects client byte is the client index's low byte.
- Whether the PS2 host aggregates internal messages in practice (3.2) needs the capture.
- (134x2: done, section 7.1.) A port host with PS2 joiners: omega_server hands a PS2 joiner the port host's HostEndpoint port; the port host must
  run OriginalTransport there (both kinds cannot share one session: LanTransport's 20-byte datagrams and rt_udp's
  12-byte connect are distinguishable by length, so a host socket could tell them apart, but a mixed session needs
  every peer on one wire). Proposed rule: a game with any original member runs the original wire for everyone; the
  server tells port joiners so with ConnectInfo Type 2 (the original's own field).

## 7. The original wire in the play (checkpoint 134x2)

### 7.1 One wire per game (the rule)

A game runs ONE in-level wire for every member; the wire is decided when the game is hosted:

| Game | Wire | Joiners get |
|---|---|---|
| LAN (discovery, `LanSession::host` / `join`) | LanTransport (port-only, LAN_PLAY.md option M) | the LAN JOIN_REQ path |
| online, hosted by an original client (PS2 / PCSX2, MGCL `CreateGameOnMe`) | original (rt_udp + rt_p2p) | ConnectInfo Type 2 (port and original joiners) |
| online, hosted by a port client that negotiated `cap::OriginalWire` | original | ConnectInfo Type 2 (port and original joiners) |
| online, hosted by a port client without it (an older client or server, `online_relay=force`, or `OMEGA_ONLINE_ORIGINAL_WIRE=0`) | LanTransport | Type 1 for port joiners (an original joiner still gets Type 2 and cannot join: the server logs it) |

So a PS2 can join a current port host at any time, and port <-> port online games run the original wire too (it is the
same code path the PS2 crossplay uses). The relay (`online_relay`, ONLINE.md 6.11) carries LanTransport only, so
`online_relay=force` leaves `cap::OriginalWire` out of the hello and the game falls back to LanTransport.

Code: `cap::OriginalWire` (online_protocol.hpp, bit 9, in `cap::All`); `OmegaServer::on_join_game` gives Type 2 when the
game's MGCL host is set or its port host has the capability; `OnlineLobbyHost::create` sets
`LanSession::set_original_wire` when the server negotiated the capability (log: `online: the game is hosted on the
original wire (rt_udp + rt_p2p, cap::OriginalWire) on UDP <port>: PS2 / PCSX2 clients can join`); a JoinGame answer
with Type 2 calls `LanSession::join_original(internal, external)` (rt_p2p_connect to the address typed 2 at +0x1c and
the one typed 1 at +4, a zero port 3658; log: `online: JoinGame accepted: the game runs on the original wire
(ConnectInfo Type 2): rt_p2p connect to <ip>:<port> (OriginalTransport, rt_udp + rt_p2p)`), then on the rt_p2p join
`joined game N (rt_p2p join complete, client index K, original)`. The level load logs `Front end: the in-level wire is
the original one (rt_udp + rt_p2p, OriginalLanTransport), client index K`.

### 7.2 The transport interface

`LanGameTransport` (lan_transport.hpp) is what LanSession, LanDme and LanNetCore hold: LanTransport and
`OriginalLanTransport` (original_transport.hpp) implement it. OriginalLanTransport is OriginalTransport plus the DME's
connect half that the original library runs whatever the game does: `RemoteClientConnects 0x002dd5b8` on a peer's p2p
"complete" and `ClientConnectsPacketHandler 0x002e6aa8` on a peer's ClientConnects send, once per peer,
ClientConnects {0, the local index, the local IPv4, zero key} + UpdateClientStatus {2, the local index, ...}. Without
it every later DME message from the port is refused by the original (0x002e8228 / 0x002e8338 want the sender's
client info +0x28 == 1). A port host's join admission (`set_accepting_joins`, the mod / in-progress admission) denies
new rt_udp connects (`OriginalTransportConfig::admit_peer`).

### 7.3 LanDme on the original wire

lan_dme.hpp's "original-wire mode" has the mapping (4.2 / 4.3): START_READY = ArbitrateJoin, START_GO = AcceptClient
+ SMMigrateOrder + three Ping requests, CLIENT_INFO = UpdateClientStatus, CLIENT_RECORD = ClientUpdate, JOIN_ORDER =
SMMigrateOrder to the accepted client (the others' orders travel in their statuses), each class-0 message to each
client separately with send mode 0x50; game messages as `{category, id, data}` with 002de398's PacketFragment split
at 0x1ff bytes and re-assembly on receipt; `NetISetMyClientReceiveBroadcast(1)` at the session master's start, the
alone start and AcceptClient; the receive walk is rt_parse_execute's (the DME's own ids answered by LanDme, the object
replication ids and the game's classes through the registry). The handlers follow the matched C: an ArbitrateJoin is
answered with the status and, on the session master, AcceptClientIntoGame; the first UpdateClientStatus while the
local client is in state 3 is answered with ArbitrateJoin and resets the sender to 0; a status 3 reaching the session
master accepts the sender; SMMigrateOrder stores the order and sends the status to everyone; AcceptClient's clock sets
the session clock (NetResetTime). PORT-ONLY: the backpack channel is class 5 id 0xba (no original registration).

Tests: `test_two_games_original_wire` (lan_inlevel_tests.cpp: two LanNetCore games on OriginalLanTransport over the
loopback network, the p2p join, the DME connect half, the barrier, records, join order, team data object, world data,
both characters, backpack, objective outcomes); `test_original_wire_port_host` (online_server_tests.cpp: Type 2 for a
capable port host's joiner, Type 1 otherwise); the "original peer-to-peer wire" group (codec, transport, the capture
replay when `OMEGA_ORIGINAL_CAPTURE` names a probe log).

### 7.4 Not yet

- Host migration on the original wire: OriginalTransport follows rt_p2p_determine_new_host, but LanDme still ends a
  client's session when client 0 is lost (as with LanTransport).
- A retained room (the next mission on the same transport) keeps the receive-broadcast flag set; the original leaves
  the world at the mission end and re-joins. Unverified with a PS2.
- PS2-side game messages the port has not registered (cNetBackpackMsg's generic table entry) still throw in the
  registry walk, as in LAN mode.
- The persistent object count in UpdateClientStatus is 0 [I] (NetGetMyPersistantObjectCount 0x002dcc08 not ported).

## 8. Between the connect and the level start (checkpoint 134x3)

The first real PCSX2 runs (2026-11-02, main `8c43e9a6`) stopped right after the DME connect half in both directions:
the PC joiner died in its level load on `unhosted(0x00440370)` (the PS2 host's `[2,62 b83c1500 00000000 00000000]`),
and the PS2 joiner sat on "Connecting to game server" because the PC host never sent that message.

### 8.1 What the original does [D: matched C]

- **Host:** MSNSETUP's begin goes straight to the level (state 3 -> 0xe, LAN_PLAY.md section 4 row 8), the barrier
  `0042a1b0` passes alone, and the level start's state 0x12 (`00168550`) opens the network roster GuiEquipmentSetup
  "eqsetup" (`005721c8` set) instead of GuiEquipmentModify. Joiners arrive while the host is in the level.
- **The DME connect** of a joiner calls the world's client-connected callback `DME_OnClientConnect 00429a90` (the
  create / connect parameters' +0x1c; RemoteClientConnects `0x002dd5b8`) on every member: `005723f0` + 1,
  `00572418[c]` = 0, and **on the host** (a client index other than 0) `00572424 + 4c` = `0x0ffffffe`. The host's next
  `00429d30` (every in-level frame from `00169390`, or the DME thread during a load) builds a cNetLevelInfoMsg
  (`003c9e30(msg, 0x005839a0)`, vtable `0x004e1180`, +0x1c 0x40, +0x24 = `*0x00494198` the level index),
  serialises it with **`NetLevelInfoMsg_Send 00440450`** (12 bytes: `003c9ca0`'s header word and key, +8 the level;
  type `*0x00583998`; printf "\n\n*** cNetLevelInfoMsg: sending\n" `0x004c0330`) and sends it reliably to that client
  (`002ea0a0(0x40, world, c, 2, type, 12, buf)`), then marks the slot -1.
- **Joiner:** JOINMIS's `0033e5b0` starts the session (`SFOLobby_JoinGame 0044e430` -> `Net_StartSessionSingleTry
  0042a960` -> the DME connect) and waits up to 60 s (`004536b0` + `00429d30` each pass) for the event 0x1e. The
  connect callback `DME_OnConnectResult 00429790` sends 0x1e only on failure (`F_TO_CONNECT`) or when the local client
  is the session's p2p host; **a joiner's 0x1e comes from `cNetLevelInfoMsg_NetReceive 00440370`** (type `*0x00583998`
  = 62, registered by `cNetMsg_InitNet 004402e0`): under the receive guard it compares the record's +8 with its own
  `*0x00494198` (JOINMIS's level block `002cc820`) and sends `GuiWidget_SendMessage(canvas, canvas, 0x1e, 1, 0)`, or
  `(.., 0, "F_TO_CONNECT" 0x004c0318)` for another level; returns 12. Then G+50 = 3 -> 0xe: the joiner loads the
  level, meets the host at the barrier (section 4.3) and shows EQUIPMENT SETUP (its own `00168550`) with the agents of
  the client map `003fb8d0`; READY / START are the cNetHuman status field +0x32 and NetPlayGameMsg (`00429b30` /
  `00431850`, 134eq1).
- So between "connected" and the level start the joiner waits for exactly one game message, the host's NetLevelInfoMsg;
  everything else (ClientConnects, UpdateClientStatus 2, the timebase Ping) is the DME library's own and changes no
  screen.

### 8.2 The port

- `00440450` and `00440370` are native (`dme_game.cpp`: `net_level_info_send_00440450`,
  `net_level_info_receive_00440370`, `net_level_info_message_00440370`); LanNetCore hosts both (`00440370` with
  `set_level_info_canvas`, unset: unhosted by address, since the network core has no GUI). The class-2 id is
  `orig::dme::kNetLevelInfoMsgId` = 62, checked against LanNetCore's registry (`*0x00583998`) by
  `test_two_games_original_wire`.
- **Host (original wire only):** LanDme calls `00429a90` at the client's DME connect (the first update that finds it
  on the transport; once until it leaves) instead of at the joined-the-game step (134eq1b2's LanTransport place, kept for
  LAN); LanNetCore no longer marks the queued slot sent on the original wire, so `dme_update_00429d30` sends the message
  through `00440450` and `002ea0a0`. frontend_app writes the GUI's `00494198` (`g.level_494198`, the level block's
  index) into the core's memory at the network level load (PORT-ONLY boundary: one global in the original) and logs
  `Front end: 00494198 = N`.
- **Joiner (original wire only):** OnlineLobbyHost no longer answers the join's wait at the rt_p2p join complete: it
  logs `waiting for the host's NetLevelInfoMsg` (state `Pending::JoinLevelInfo`) and takes the message out of the
  payloads OriginalLanTransport **holds** while the front end polls without a receiver (`take_held`; PORT-ONLY: the
  original's DME library dispatches at once whatever the GUI shows, the port's LanDme exists only from the level load on,
  so everything else stays held, in order, for the level's LanDme). Its level goes to the GUI (`GuiHost::lobby_level_info`,
  FrontendLobby `take_level_info`), and `0033e5b0`'s wait runs `00440370`'s choice with `g.level_494198`
  (`net_level_info_answer`): 0x1e (1, 0) -> the level load; (0, `0x004c0318` "F_TO_CONNECT") -> the original's error
  popup. PORT-ONLY: the event goes to the screen, as the port's lobby callbacks do, not through the canvas. A transport
  lost before the message is the connect failure's `F_TO_CONNECT`.
- LanTransport games (LAN, the relay) are unchanged: JOIN_ACK still answers the wait and the level info stays
  PORT-ONLY (the advertisement carries the level).
- **The roster:** the play shows EQUIPMENT SETUP in a network game when the loadout screen is on (`--gui-overlay
  --loadout-screen`, the shipping launcher's default). `--loadout default` (the headless runners and the 2026-11-02
  `pc_online.ps1`) accepts a loadout without any screen, which skipped the roster: that, not the network code, made the
  PC host "go straight into the level". The PCSX2 steps use `out\134x3\pc_online_x3.ps1` (the launcher's flags).

### 8.3 Not yet

- The in-level `00440370` (a NetLevelInfoMsg reaching a level core) throws: nothing sends one there (one per DME connect,
  taken by the join's wait).
- The PS2's acceptance of the port's object replication (the roster status field, NetPlayGameMsg) is tested port <->
  port only (`test_two_games_original_wire`); unverified with a PS2.

### 8.4 The roster for every client type (checkpoint 134x3b)

- **The order is the original's.** Host: MSNSETUP begin -> the level load (state 0xe) -> the level start's state 0x12
  (`00168550`) opens the roster GuiEquipmentSetup "eqsetup" (`GuiEquipmentModify.c`: its Accept and Back open
  `eqsetup` when `g_IsMultiplayer` is set, then `cGameSystem_SendAgentData(g_Game, 0, 0)`). Joiner: JOINMIS ->
  the DME connect -> the host's NetLevelInfoMsg (8.1) -> the level load -> its own state 0x12 roster. So a log
  "JOINMIS -> state 0xe STATE14" (no screen between them) is correct; the roster comes after the load, in the level.
  There is no equipment screen before the load on either side.
- **A network level without the roster is refused.** The port hosts the roster with the GUI runtime (`--gui-overlay`;
  `--loadout-screen` is then the default). A network level with neither `--gui-overlay` nor the headless `--loadout`
  skipped the roster the other players wait on (the 2026-11-02 PS5-host run: a PC joiner started without
  `--gui-overlay`), so play_main now throws `unhosted(0x00168550): a network level's roster GuiEquipmentSetup
  ("eqsetup") needs the GUI runtime ...` at the network level's hand-off.
- **The headless joiner READY.** The PORT-ONLY `--loadout` stand-in (134p5n3) sent the full AgentData but left the
  joiner's cNetHuman status +32 at 0, so a port host's roster showed `2:02000001/0` and could not START (the PS5-host
  run of 2026-11-02, `out\134x3b_inputs`; its later `2:-` was the PC process shutting down: the PS5 log's
  `Original wire: peer 1 left (closed)` after the PC log's orderly `Shutdown`). A headless joiner now sets status 2
  (EQS_WAITING, `00184c60` SetStatus(2)) once its human exists (`LAN roster status 2 (READY, EQS_WAITING) set for
  client N`); the host's own status (3) stays its screen's.
- **LAN mode** (LanTransport): the original has no LAN game (LAN PLAY is port-only, 132ln1). Its level start uses the
  same roster screen (`run_lan_eqsetup.ps1`); the advertisement carries the level, so no NetLevelInfoMsg is sent there.
- **Test:** `tools\run_online_two_instances.ps1 -Roster` runs the whole flow over omega_server on the original wire,
  both games on the roster (`lan_*_eqsetup.txt` inputs): the joiner's wait for the NetLevelInfoMsg, both rosters, the
  joiner's GuiEquipmentModify Accept and READY, the host's READY and START, NetPlayGameMsg, both levels started.
