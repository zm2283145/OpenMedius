#!/usr/bin/env python3
"""Verify an already overlaid Horizon checkout with .NET 10; no sockets are bound."""

import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from xml.sax.saxutils import escape


HARNESS = r'''
using DotNetty.Buffers;
using DotNetty.Transport.Channels;
using DotNetty.Transport.Channels.Embedded;
using RT.Common;
using RT.Cryptography;
using RT.Models;
using Server.Database;
using Server.Medius;
using Server.Medius.Models;
using Server.Pipeline.Attribute;
using Server.Pipeline.Tcp;
using Server.Plugins;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;

class Fixture : ClientObject
{
    public Fixture(int id, int app = 10684)
    {
        AccountId = id;
        AccountName = $"player{id}";
        ApplicationId = app;
        _loginTime = DateTime.UtcNow;
    }

    public void Age() => UtcLastMessageReceived = DateTime.UtcNow.AddSeconds(-31);
    public void EndGrace() => _keepAliveTime = DateTime.UtcNow.AddMinutes(-1);
    public void SetGame(Game game) => CurrentGame = game;
}

class Lobby : MLS
{
    public Task Request(ClientObject client, BaseMediusMessage message) =>
        ProcessMediusMessage(message, null, new ChannelData { ClientObject = client, ApplicationId = client.ApplicationId });
}

class Activation : ChannelHandlerAdapter
{
    public int Count;
    public EndPoint Address;

    public override void ChannelActive(IChannelHandlerContext context)
    {
        Count++;
        Address = Check.HandoffAddress(context.Channel);
        base.ChannelActive(context);
    }
}

class Check
{
    static readonly Type HandoffType = typeof(MAS).Assembly.GetType("Server.Medius.UyaHandoff", throwOnError: true);

    static void Require(bool expected, string message)
    {
        if (!expected)
            throw new Exception(message);
    }

    static object Session(ClientObject client, string method, params object[] args) =>
        typeof(ClientObject).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic).Invoke(client, args);

    static bool Attach(ClientObject client, EmbeddedChannel socket, bool handoff = false) =>
        (bool)Session(client, "OnMediusSocketConnected", socket, handoff);

    static bool Expire(ClientObject client) => (bool)Session(client, "TryExpireUyaSession");

    public static EndPoint HandoffAddress(IChannel channel) =>
        (EndPoint)HandoffType.GetMethod("RemoteAddress", BindingFlags.Static | BindingFlags.NonPublic)
            .Invoke(null, new object[] { channel });

    static (bool Valid, byte[] Secret) LoadHandoffSecret()
    {
        var args = new object[] { null };
        var valid = (bool)HandoffType.GetMethod("TryLoadSecret", BindingFlags.Static | BindingFlags.NonPublic).Invoke(null, args);
        return (valid, (byte[])args[0]);
    }

    static byte[] CheckSecretFile(string root)
    {
        const string variable = "OPENMEDIUS_UYA_HANDOFF_SECRET_FILE";
        Environment.SetEnvironmentVariable(variable, null);
        Require(LoadHandoffSecret() is (true, null), "Unconfigured handoff did not leave standalone mode enabled");
        var file = Path.Combine(root, "handoff-secret");
        Environment.SetEnvironmentVariable(variable, file);
        Require(LoadHandoffSecret() is (false, null), "Missing configured secret did not fail closed");
        File.WriteAllBytes(file, new byte[33]);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Require(LoadHandoffSecret() is (false, null), "Extra secret byte was accepted");
        File.WriteAllBytes(file, new byte[31]);
        Require(LoadHandoffSecret() is (false, null), "Truncated file was accepted");
        var secret = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(file, secret);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
            Require(LoadHandoffSecret() is (false, null), "Non-private secret was accepted");
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        }
        var loaded = LoadHandoffSecret();
        Require(loaded.Valid && loaded.Secret.SequenceEqual(secret), "Private 32-byte raw secret was not loaded unchanged");
        Environment.SetEnvironmentVariable(variable, null);
        return secret;
    }

    static (EmbeddedChannel Socket, Activation Active, byte[] Challenge) GatewaySocket(byte[] secret)
    {
        var handoff = (IChannelHandler)Activator.CreateInstance(HandoffType, BindingFlags.Instance | BindingFlags.NonPublic,
            null, new object[] { secret }, null);
        var activation = new Activation();
        var socket = new EmbeddedChannel(handoff,
            new ScertTcpFrameDecoder(ByteOrder.LittleEndian, 1024 * 16, 1, 2, 0, 0, false),
            new ScertDecoder(), activation);
        var outbound = socket.ReadOutbound<IByteBuffer>();
        Require(outbound != null && outbound.ReadableBytes == 16 && activation.Count == 0,
            "Receiver did not send just a raw challenge with downstream activation withheld");
        var challenge = new byte[16];
        outbound.ReadBytes(challenge);
        outbound.Release();
        return (socket, activation, challenge);
    }

    static byte[] Authenticate(byte[] secret, byte[] challenge, byte[] ip, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(16);
        var derive = "OpenMedius-UYA-Key-v1"u8.ToArray().Concat(challenge).Concat(nonce).ToArray();
        var pad = HMACSHA256.HashData(secret, derive.Append((byte)0).ToArray())
            .Concat(HMACSHA256.HashData(secret, derive.Append((byte)1).ToArray()));
        var client = ip.Concat(nonce).Concat(key.Zip(pad, (b, p) => (byte)(b ^ p))).ToArray();
        var transcript = "OpenMedius-UYA-Handoff-v1"u8.ToArray().Concat(challenge).Concat(client).ToArray();
        return client.Concat(HMACSHA256.HashData(secret, transcript)).ToArray();
    }

    static async Task CheckGateway(string root)
    {
        var secret = CheckSecretFile(root);
        ScertClientAttribute.DefaultRsaAuthKey = Server.Medius.Program.Settings.DefaultKey;
        var session = RandomNumberGenerator.GetBytes(64);
        var cipher = new CipherService(new PS2CipherFactory());
        cipher.GenerateCipher(CipherContext.RC_CLIENT_SESSION, session);
        var ip = new byte[] { 192, 0, 2, 19 };
        var connect = new RT_MSG_CLIENT_CONNECT_TCP { AppId = 10684, TargetWorldId = 7 }.Serialize(108, cipher).Single();

        var (live, active, challenge) = GatewaySocket(secret);
        var response = Authenticate(secret, challenge, ip, session);
        live.WriteInbound(Unpooled.WrappedBuffer(response[..1]));
        live.WriteInbound(Unpooled.WrappedBuffer(response[1..115]));
        Require(active.Count == 0 && live.ReadInbound<object>() == null, "Incomplete handoff reached SCERT");
        live.WriteInbound(Unpooled.WrappedBuffer(response[115..].Concat(connect[..2]).ToArray()));
        Require(active.Count == 1 && (active.Address as IPEndPoint)?.Address.Equals(new IPAddress(ip)) == true &&
            live.ReadInbound<object>() == null, "Authenticated activation did not install the IP before SCERT");
        live.WriteInbound(Unpooled.WrappedBuffer(connect[2..]));
        Require(live.ReadInbound<object>() is RT_MSG_CLIENT_CONNECT_TCP decoded &&
            decoded.AppId == 10684 && decoded.TargetWorldId == 7, "Split encrypted legacy connect failed to decode");
        var echo = new RT_MSG_CLIENT_ECHO { Value = 0x5C }.Serialize(108, cipher).Single();
        live.WriteInbound(Unpooled.WrappedBuffer(echo));
        Require(live.ReadInbound<object>() is RT_MSG_CLIENT_ECHO ping && ping.Value == 0x5C && active.Count == 1,
            "Ordinary encrypted SCERT did not continue after handoff");
        await live.CloseAsync();

        var (joined, joinedActive, joinedChallenge) = GatewaySocket(secret);
        var coalesced = Authenticate(secret, joinedChallenge, ip, session).Concat(connect).Concat(echo).ToArray();
        joined.WriteInbound(Unpooled.WrappedBuffer(coalesced));
        Require(joinedActive.Count == 1 && joined.ReadInbound<object>() is RT_MSG_CLIENT_CONNECT_TCP &&
            joined.ReadInbound<object>() is RT_MSG_CLIENT_ECHO, "Coalesced handoff and SCERT frames were lost");
        await joined.CloseAsync();

        var (replay, rejected, replayChallenge) = GatewaySocket(secret);
        Require(!challenge.SequenceEqual(replayChallenge), "Challenge was reused on a new socket");
        replay.WriteInbound(Unpooled.WrappedBuffer(response.Concat(connect).ToArray()));
        Require(!replay.Active && rejected.Count == 0 && replay.ReadInbound<object>() == null,
            "Replayed handoff reached SCERT");

        foreach (var offset in new[] { 0, 4, 20, 84 })
        {
            var (tampered, tamperedActive, tamperedChallenge) = GatewaySocket(secret);
            var forged = Authenticate(secret, tamperedChallenge, ip, session);
            forged[offset] ^= 1;
            tampered.WriteInbound(Unpooled.WrappedBuffer(forged.Concat(connect).ToArray()));
            Require(!tampered.Active && tamperedActive.Count == 0 && tampered.ReadInbound<object>() == null,
                "Modified IP, nonce, wrapped key or tag passed handoff authentication");
        }

        var (truncated, truncatedActive, truncatedChallenge) = GatewaySocket(secret);
        truncated.WriteInbound(Unpooled.WrappedBuffer(Authenticate(secret, truncatedChallenge, ip, session)[..115]));
        await truncated.CloseAsync();
        Require(truncatedActive.Count == 0 && truncated.ReadInbound<object>() == null, "Truncated handoff reached SCERT");

        var (silent, silentActive, _) = GatewaySocket(secret);
        await Task.Delay(TimeSpan.FromMilliseconds(5150));
        silent.RunScheduledPendingTasks();
        Require(!silent.Active && silentActive.Count == 0, "Silent gateway socket did not close at its deadline");
    }

    static BaseMediusMessage Read(ClientObject client)
    {
        Require(client.SendMessageQueue.TryDequeue(out var reply), "No roster reply was queued");
        return ((RT_MSG_SERVER_APP)reply).Message;
    }

    static async Task CheckGameRoster(MediusManager manager, Fixture requester, Fixture player)
    {
        var lobby = new Lobby();
        var game = new Game(player, new MediusCreateGameRequest { ApplicationID = player.ApplicationId }, null, null);
        manager.AddGame(game);
        game.AddPlayer(player);
        game.Clients.Add(new Game.GameClient { Client = new Fixture(99), InGame = true });

        var request = new MediusGameWorldPlayerListRequest
        {
            MessageID = new MessageId("game-roster"), MediusWorldID = game.Id
        };
        await lobby.Request(requester, request);
        Require(Read(requester) is MediusGameWorldPlayerListResponse empty && empty.PacketType == 0x30 &&
            empty.MessageID.Value == request.MessageID.Value && empty.StatusCode == MediusCallbackStatus.MediusNoResult &&
            empty.EndOfList && requester.SendMessageQueue.IsEmpty,
            "Selected game with no eligible players did not return one terminal NoResult");

        game.Clients[0].InGame = true;
        game.Clients.Add(new Game.GameClient { Client = requester, InGame = true });
        await lobby.Request(requester, request);
        var one = (MediusGameWorldPlayerListResponse)Read(requester);
        var two = (MediusGameWorldPlayerListResponse)Read(requester);
        Require(one.IsSuccess && one.AccountID == player.AccountId && one.AccountName == player.AccountName &&
            !one.EndOfList && two.IsSuccess && two.AccountID == requester.AccountId && two.EndOfList &&
            requester.SendMessageQueue.IsEmpty, "Nonempty game roster entries or terminal flag changed");

        request.MediusWorldID = -1;
        await lobby.Request(requester, request);
        Require(Read(requester) is MediusGameWorldPlayerListResponse missing &&
            missing.StatusCode == MediusCallbackStatus.MediusGameNotFound && requester.SendMessageQueue.IsEmpty,
            "Missing game no longer returns GameNotFound");

        await lobby.Request(requester, new MediusPlayerInfoRequest
        {
            MessageID = new MessageId("no-clan-leader"),
            AccountID = -1
        });
        Require(Read(requester) is MediusPlayerInfoResponse leaderInfo &&
            leaderInfo.StatusCode == MediusCallbackStatus.MediusSuccess &&
            leaderInfo.PlayerStatus == MediusPlayerStatus.MediusPlayerDisconnected &&
            requester.SendMessageQueue.IsEmpty,
            "Negative leader AccountID for clanless UYA player did not return Disconnected Success");

        var locations = await Server.Medius.Program.Database.GetLocations(10684);
        Require(locations.Length == 5 && locations[0].Id == 40 && locations[0].Name == "Aquatos" &&
            locations.All(l => l.Id >= 40 && l.Id < 100),
            "UYA locations were not in the retail 40..99 range");

        await lobby.Request(requester, new MediusCreateChannelRequest
        {
            MessageID = new MessageId("create-city"),
            ApplicationID = 10684,
            LobbyName = "CY00000000-00",
            MaxPlayers = 224,
            GenericField1 = 1,
            GenericField2 = 1,
            GenericFieldLevel = MediusWorldGenericFieldLevelType.MediusWorldGenericFieldLevel123
        });
        Require(Read(requester) is MediusCreateChannelResponse createdCity &&
            createdCity.StatusCode == MediusCallbackStatus.MediusSuccess && createdCity.MediusWorldID > 0,
            "UYA city channel creation failed");

        await lobby.Request(requester, new MediusSetLobbyWorldFilterRequest1
        {
            MessageID = new MessageId("filter-city0"),
            FilterMask1 = 1,
            FilterMask2 = 1,
            FilterMask3 = 0,
            FilterMask4 = 0,
            LobbyFilterType = MediusLobbyFilterType.MediusLobbyFilterEqualsFilter,
            FilterMaskLevel = MediusLobbyFilterMaskLevelType.MediusLobbyFilterMaskLevel123
        });
        Require(Read(requester) is MediusSetLobbyWorldFilterResponse1, "City filter response missing");

        await lobby.Request(requester, new MediusChannelList_ExtraInfoRequest
        {
            MessageID = new MessageId("list-city0"),
            PageID = 1,
            PageSize = 16
        });
        Require(Read(requester) is MediusChannelList_ExtraInfoResponse cityRow &&
            cityRow.StatusCode == MediusCallbackStatus.MediusSuccess &&
            cityRow.LobbyName == "CY00000000-00" && cityRow.EndOfList && requester.SendMessageQueue.IsEmpty,
            "Filtered UYA channel list did not return only the matching CY channel");

        await lobby.Request(requester, new MediusSetLobbyWorldFilterRequest1
        {
            MessageID = new MessageId("filter-city1"),
            FilterMask1 = 1,
            FilterMask2 = 2,
            FilterMask3 = 0,
            FilterMask4 = 0,
            LobbyFilterType = MediusLobbyFilterType.MediusLobbyFilterEqualsFilter,
            FilterMaskLevel = MediusLobbyFilterMaskLevelType.MediusLobbyFilterMaskLevel123
        });
        _ = Read(requester);
        await lobby.Request(requester, new MediusChannelList_ExtraInfoRequest
        {
            MessageID = new MessageId("list-city1"),
            PageID = 1,
            PageSize = 16
        });
        Require(Read(requester) is MediusChannelList_ExtraInfoResponse emptyCity &&
            emptyCity.StatusCode == MediusCallbackStatus.MediusNoResult && emptyCity.EndOfList,
            "Unpopulated UYA city filter returned a channel from another city or Default");
    }

    static void CheckHardwareProbe()
    {
        foreach (var (dcacheVal, romver, expectedOs, expectedLabel) in new[]
        {
            (0x50435358u, "0160AC20020207", "pcsx2", "PCSX2"),
            (0x00000000u, "0160AC20020207", "ps2", "PS2 (hardware)"),
            (0x00000000u, "0210AC20061101", "ps3", "PS3 (BC)")
        })
        {
            var probeClient = new Fixture(77, 10684);
            probeClient.BeginSession();
            var sock = new EmbeddedChannel();
            Require(Attach(probeClient, sock, false), "Hardware probe socket did not attach");
            Session(probeClient, "TryQueueUyaHardwareProbe", sock);
            Require(probeClient.SendMessageQueue.Count == 6, "Hardware probe did not queue all 6 SCERT probe frames");
            while (probeClient.SendMessageQueue.TryDequeue(out _)) { }
            Session(probeClient, "OnUyaCheatQuery", new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575030,
                Address = 0x01FF82E0u,
                Length = 4,
                Data = new byte[4]
            });
            Session(probeClient, "OnUyaCheatQuery", new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575031,
                Address = 0x01FF82E0u,
                Length = 4,
                Data = BitConverter.GetBytes(dcacheVal)
            });
            Session(probeClient, "OnUyaCheatQuery", new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575032,
                Address = 0x1FC7FF52u,
                Length = 14,
                Data = System.Text.Encoding.ASCII.GetBytes(romver)
            });
            var os = (string)typeof(ClientObject).GetProperty("UyaPlatformOs", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(probeClient);
            var label = (string)typeof(ClientObject).GetProperty("UyaPlatformLabel", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(probeClient);
            Require(os == expectedOs && label == expectedLabel, $"Hardware probe misclassified {romver}/{dcacheVal:X8} as {os} ({label})");
        }
    }

    static async Task Main(string[] args)
    {
        var root = args[0];
        await CheckGateway(root);
        var config = Path.Combine(root, "db.json");
        File.WriteAllText(config, """{"SimulatedMode":true,"UyaEulaBody":null}""");
        Server.Medius.Program.Database = new DbController(config, Path.Combine(root, "db"));
        Server.Medius.Program.Plugins = new PluginsManager(Path.Combine(root, "plugins"));
        var manager = Server.Medius.Program.Manager;
        await manager.OnDatabaseAuthenticated();

        var first = new Fixture(1);
        var mas = new EmbeddedChannel();
        var mls = new EmbeddedChannel();
        Require(Attach(first, mas), "MAS authentication socket did not attach");
        first.KeepAliveUntilNextConnection();
        Session(first, "OnMediusSocketDisconnected", mas);
        Require(!Expire(first), "Normal disconnected MAS handoff expired during grace");
        Require(Attach(first, mls, true), "MLS handoff failed for an authenticated live session");
        Session(first, "OnMediusSocketDisconnected", mas);
        Require(first.IsLoggedIn, "Delayed MAS close invalidated the active MLS socket");
        Require(!(bool)Session(first, "OnMediusSocketMessage", mas, new RT_MSG_CLIENT_ECHO()),
            "Superseded MAS socket can refresh or feed the MLS session");

        var second = new Fixture(2, 10683);
        Require(Attach(second, new EmbeddedChannel()), "Second-region socket did not attach");
        await CheckGameRoster(manager, first, second);
        CheckHardwareProbe();

        var stale = new Fixture(3);
        var staleSocket = new EmbeddedChannel();
        Require(Attach(stale, staleSocket), "Stale fixture socket did not attach");
        manager.AddClient(first);
        manager.AddClient(stale);
        await manager.Tick();
        stale.Age();
        var control = Path.Combine(root, "reset");
        File.WriteAllText(Path.Combine(control, "1.request"), "");
        File.WriteAllText(Path.Combine(control, "03.request"), "");
        File.WriteAllText(Path.Combine(control, "3.request"), "");
        await Task.Delay(1100);
        await manager.Tick();
        Require(first.IsLoggedIn && mls.Active, "Reset disconnected an active lobby client");
        Require(!staleSocket.Active && manager.GetClientByAccountId(3) == null &&
            manager.GetClientByAccessToken(stale.Token, 10684) == null && !Attach(stale, new EmbeddedChannel(), true),
            "Idle socket or old access token survived stale-session cleanup");
        Require(!File.Exists(Path.Combine(control, "1.request")) && !File.Exists(Path.Combine(control, "3.request")) &&
            File.Exists(Path.Combine(control, "03.request")), "Reset request naming or consumption changed");
        using (var snapshot = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "status.json"))))
        {
            var status = snapshot.RootElement;
            Require(status.GetProperty("connections").GetInt32() == 1 && status.GetProperty("active_matches").GetInt32() == 0 &&
                status.GetProperty("players")[0].GetProperty("state").GetString() == "active" &&
                status.GetProperty("players")[1].GetProperty("state").GetString() == "stale" &&
                !status.GetRawText().Contains(first.Token), "Status snapshot did not reflect the safe session state");
        }

        var old = new Fixture(4);
        var oldSocket = new EmbeddedChannel();
        Require(Attach(old, oldSocket), "Automatic expiry fixture did not attach");
        manager.AddClient(old);
        await manager.Tick();
        old.Age();
        var replacement = new Fixture(4);
        Require(Attach(replacement, new EmbeddedChannel()), "Retry socket did not attach");
        manager.AddClient(replacement);
        await manager.Tick();
        Require(!oldSocket.Active && manager.GetClientByAccountId(4) == replacement,
            "Automatic expiry did not release a stale session before registering the login retry");

        var relay = new DMEObject(new MediusServerSessionBeginRequest());
        var dmeSocket = new EmbeddedChannel();
        Require(Attach(relay, dmeSocket), "DME control socket did not attach");
        var game = new Game(second, new MediusCreateGameRequest { ApplicationID = 10683 }, null, relay);
        second.SetGame(game);
        game.AddPlayer(second);
        await game.OnMediusServerConnectNotification(new MediusServerConnectNotification
        {
            PlayerSessionKey = second.SessionKey, ConnectEventType = MGCL_EVENT_TYPE.MGCL_EVENT_CLIENT_CONNECT
        });
        second.Age();
        Require(second.IsLoggedIn && !Expire(second), "MLS silence expired a relay-connected match");
        await game.OnMediusServerConnectNotification(new MediusServerConnectNotification
        {
            PlayerSessionKey = second.SessionKey, ConnectEventType = MGCL_EVENT_TYPE.MGCL_EVENT_CLIENT_DISCONNECT
        });
        Require(dmeSocket.Active && !Expire(second), "Relay leave should preserve the short lobby-return grace");
        second.EndGrace();
        Require(dmeSocket.Active && Expire(second), "Open DME server socket protected a departed player");

        var db = Server.Medius.Program.Database;
        var menu = Path.Combine(root, "menu.json");
        Require((await db.GetUsagePolicy()).EulaBody.Contains("unofficial community"), "Null DB config lost the default EULA");
        File.WriteAllText(menu, """{"UyaEulaTitle":"Updated","UyaAnnouncementBody":"Updated body"}""");
        Require((await db.GetUsagePolicy()).EulaTitle == "Updated" &&
                (await db.GetLatestAnnouncements(10683))[0].AnnouncementBody == "Updated body" &&
                (await db.GetLatestAnnouncement(10684)).AnnouncementBody == "Updated body", "Live menu override was not applied");
        File.WriteAllText(menu, "invalid JSON");
        Require((await db.GetUsagePolicy()).EulaTitle == "OpenMedius UYA Test Terms",
            "Invalid override did not fall back to configured values");
        File.WriteAllText(menu, """{"UyaEulaTitle":"invalid\nline","UyaAnnouncementBody":"updated\nline"}""");
        Require((await db.GetUsagePolicy()).EulaTitle == "OpenMedius UYA Test Terms" &&
            (await db.GetLatestAnnouncement(10684)).AnnouncementBody == "updated\nline",
            "Menu fallback did not match the editor's title/body newline rules");
        Console.WriteLine("Pinned overlay gateway handoff, game roster, stale session, relay, reset, snapshot, and menu checks passed.");
    }
}
'''


def main(source: Path) -> None:
    project = source.resolve() / "Server.Medius" / "Server.Medius.csproj"
    scratch = Path(__file__).resolve().parents[3] / "local" / f"uya-overlay-test-{uuid.uuid4().hex}"
    scratch.mkdir(parents=True)
    try:
        (scratch / "reset").mkdir()
        (scratch / "Check.cs").write_text(HARNESS, encoding="utf-8")
        (scratch / "Check.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
            '<TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup>'
            f'<ProjectReference Include="{escape(str(project))}" /></ItemGroup></Project>',
            encoding="utf-8",
        )
        env = dict(os.environ, OPENMEDIUS_UYA_CONTROL_DIR=str(scratch))
        subprocess.run(["dotnet", "run", "--project", "Check.csproj", "--", str(scratch)],
                       cwd=scratch, env=env, check=True)
    finally:
        shutil.rmtree(scratch)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
