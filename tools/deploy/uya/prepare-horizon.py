#!/usr/bin/env python3
"""Apply the UYA-only overlay to a fresh, pinned Horizon checkout."""

import subprocess
import sys
from pathlib import Path


REVISION = "a262a795c84f40832721a5b2e95857a7064588d9"

TRACE_MESSAGES = """            if (TraceUyaMedius && (data.ApplicationId == 10683 || data.ApplicationId == 10684))
            {
                var app = message is RT_MSG_CLIENT_APP_TOSERVER request ? request.Message :
                          message is RT_MSG_SERVER_APP reply ? reply.Message : null;
                if (app != null)
                {
                    var direction = isIncoming ? "recv" : "send";
                    var result = app is IMediusResponse response ? (response.IsSuccess ? "ok" : "failed") : "-";
                    Logger.Info($"UYA_TRACE {GetType().Name} {direction} app={data.ApplicationId} {app.GetType().Name} class={(byte)app.PacketClass:X2} id={app.PacketType:X2} result={result}");
                }
            }

"""


UYA_SESSION = """using DotNetty.Transport.Channels;
using RT.Common;
using RT.Models;
using Server.Common;
using System;
using System.Net;
using System.Text;
using System.Threading;

namespace Server.Medius.Models
{
    public partial class ClientObject
    {
        private readonly object _uyaSessionLock = new object();
        private IChannel _uyaSocket;
        private IChannel _uyaProbedChannel;
        private IChannel _dmeSocket;
        private Game _uyaDmeGame;
        private bool _uyaExpired;
        private bool _uyaDcacheCoherent;
        private bool _uyaFilterActive;
        private uint _uyaFilterMask1;
        private uint _uyaFilterMask2;
        private uint _uyaFilterMask3;
        private uint _uyaFilterMask4;

        internal static bool IsUyaApp(int appId) => appId == 10683 || appId == 10684;
        internal bool IsUyaPlayer => IsUyaApp(ApplicationId) && !(this is DMEObject);
        internal string UyaPlatformOs { get; private set; } = "";
        internal string UyaRomver { get; private set; } = "";
        internal string UyaAddress { get; private set; } = "";
        internal string UyaPlatformLabel => UyaPlatformOs == "pcsx2" ? "PCSX2"
            : UyaPlatformOs == "ps3" ? "PS3 (BC)"
            : UyaPlatformOs == "ps2" ? "PS2 (hardware)"
            : "Original disc (platform unknown)";
        internal string UyaRegionLabel => ApplicationId == 10683 ? "PAL" : ApplicationId == 10684 ? "NTSC-U/C" : "Unknown";
        internal int UyaConnectedSeconds => _loginTime.HasValue
            ? (int)Math.Max(0, (Utils.GetHighPrecisionUtcTime() - _loginTime.Value).TotalSeconds)
            : 0;
        private bool HasUyaGameConnection => _uyaDmeGame != null && _uyaDmeGame == CurrentGame &&
            (_uyaDmeGame.DMEServer as ClientObject)?.HasDmeSocket == true;
        private bool HasDmeSocket => Volatile.Read(ref _dmeSocket)?.Active == true;
        private bool IsUyaSessionLive => !_uyaExpired && _hasActiveSession &&
            (KeepAlive || HasUyaGameConnection || (_uyaSocket?.Active == true && !Timedout));

        private bool IsUyaConnected
        {
            get { lock (_uyaSessionLock) return IsUyaSessionLive; }
        }

        internal bool IsUyaExpired
        {
            get { lock (_uyaSessionLock) return _uyaExpired; }
        }

        internal bool HasUyaMediusSocket
        {
            get { lock (_uyaSessionLock) return !_uyaExpired && _uyaSocket?.Active == true; }
        }

        internal int? ActiveUyaGameId
        {
            get { lock (_uyaSessionLock) return !_uyaExpired && _hasActiveSession && HasUyaGameConnection ? _uyaDmeGame.Id : (int?)null; }
        }

        internal bool OnMediusSocketConnected(IChannel channel, bool handoff = false)
        {
            if (!IsUyaPlayer)
            {
                if (this is DMEObject)
                    Volatile.Write(ref _dmeSocket, channel);
                OnConnected();
                return true;
            }

            lock (_uyaSessionLock)
            {
                if (!channel.Active || _uyaExpired || (handoff && !IsLoggedIn))
                    return false;

                _uyaSocket = channel;
                _keepAliveTime = null;
                UtcLastMessageReceived = Utils.GetHighPrecisionUtcTime();
                if (UyaHandoff.RemoteAddress(channel) is IPEndPoint ep && ep.Address != null)
                    UyaAddress = ep.Address.MapToIPv4().ToString();
                return true;
            }
        }

        internal void TryQueueUyaHardwareProbe(IChannel channel)
        {
            if (!IsUyaPlayer || channel == null || !channel.Active)
                return;
            lock (_uyaSessionLock)
            {
                if (_uyaExpired || !_hasActiveSession || _uyaSocket != channel ||
                    !string.IsNullOrEmpty(UyaPlatformOs) || _uyaProbedChannel == channel)
                    return;
                _uyaProbedChannel = channel;
            }
            // 1. Clear cached 0x01FF82E0 and uncached 0x21FF82E0:
            Queue(new RT_MSG_SERVER_MEMORY_POKE { Address = 0x01FF82E0u, Payload = new byte[4] });
            Queue(new RT_MSG_SERVER_MEMORY_POKE { Address = 0x21FF82E0u, Payload = new byte[4] });
            // 2. Read cached 0x01FF82E0 to pull cache line into R5900 D-Cache on real PS2:
            Queue(new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575030,
                Address = 0x01FF82E0u,
                Length = 4
            });
            // 3. Write "PCSX" (0x50435358) to uncached mirror 0x21FF82E0 (bypasses D-Cache on real PS2; writes eeMem->Main on PCSX2):
            Queue(new RT_MSG_SERVER_MEMORY_POKE { Address = 0x21FF82E0u, Payload = new byte[] { 0x58, 0x53, 0x43, 0x50 } });
            // 4. Read cached 0x01FF82E0 (returns 0x50435358 on PCSX2, 0x00000000 on real PS2 D-Cache):
            Queue(new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575031,
                Address = 0x01FF82E0u,
                Length = 4
            });
            // 5. Read 14-byte ROMVER string at 0x1FC7FF52 (0210 = PS3 backwards-compatibility BIOS):
            Queue(new RT_MSG_SERVER_CHEAT_QUERY
            {
                QueryType = CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY,
                SequenceId = 0x48575032,
                Address = 0x1FC7FF52u,
                Length = 14
            });
        }

        internal void OnUyaCheatQuery(RT_MSG_SERVER_CHEAT_QUERY query)
        {
            if (!IsUyaPlayer || query == null ||
                query.QueryType != CheatQueryType.DME_SERVER_CHEAT_QUERY_RAW_MEMORY || query.Data == null)
                return;
            if (query.SequenceId == 0x48575030 && query.Length == 4 && query.Data.Length >= 4)
                return;
            if (query.SequenceId == 0x48575031 && query.Length == 4 && query.Data.Length >= 4)
            {
                uint val = BitConverter.ToUInt32(query.Data, 0);
                lock (_uyaSessionLock)
                    _uyaDcacheCoherent = (val == 0x50435358u);
                return;
            }
            if (query.SequenceId == 0x48575032 && query.Length == 14 && query.Data.Length >= 14)
            {
                var sb = new StringBuilder(14);
                for (int i = 0; i < 14; ++i)
                {
                    byte ch = query.Data[i];
                    if (ch >= 0x20 && ch < 0x7f)
                        sb.Append((char)ch);
                }
                var romver = sb.ToString();
                var os = romver.StartsWith("0210", StringComparison.Ordinal) ? "ps3"
                       : _uyaDcacheCoherent ? "pcsx2"
                       : "ps2";
                lock (_uyaSessionLock)
                {
                    UyaRomver = romver;
                    UyaPlatformOs = os;
                }
            }
        }

        internal void SetUyaLobbyWorldFilter(uint mask1, uint mask2, uint mask3, uint mask4, MediusLobbyFilterType filterType)
        {
            lock (_uyaSessionLock)
            {
                bool isClear = filterType == MediusLobbyFilterType.MediusLobbyFilterEqualsLobby &&
                    mask1 == uint.MaxValue && mask2 == uint.MaxValue && mask3 == uint.MaxValue && mask4 == uint.MaxValue;
                _uyaFilterActive = !isClear && filterType == MediusLobbyFilterType.MediusLobbyFilterEqualsFilter;
                _uyaFilterMask1 = mask1;
                _uyaFilterMask2 = mask2;
                _uyaFilterMask3 = mask3;
                _uyaFilterMask4 = mask4;
            }
        }

        internal bool MatchesUyaChannelFilter(Channel channel)
        {
            if (channel == null || channel.GenericField1 == 0)
                return false;
            lock (_uyaSessionLock)
            {
                if (!_uyaFilterActive)
                    return true;
                return channel.GenericField1 == _uyaFilterMask1 &&
                       channel.GenericField2 == _uyaFilterMask2 &&
                       channel.GenericField3 == _uyaFilterMask3 &&
                       channel.GenericField4 == _uyaFilterMask4;
            }
        }

        internal void SendUyaSystemMessage(string text)
        {
            if (!IsUyaPlayer || string.IsNullOrWhiteSpace(text))
                return;
            Queue(new RT_MSG_SERVER_SYSTEM_MESSAGE
            {
                Severity = 200,
                EncodingType = 1,
                LanguageType = 2,
                EndOfMessage = true,
                Message = text
            });
        }

        internal bool ForceDisconnectUyaSession(string reason = null)
        {
            if (!IsUyaPlayer)
                return false;
            if (!string.IsNullOrWhiteSpace(reason))
                SendUyaSystemMessage(reason);
            IChannel socket;
            lock (_uyaSessionLock)
            {
                if (_uyaExpired)
                    return false;
                _uyaExpired = true;
                _hasActiveSession = false;
                socket = _uyaSocket;
                _uyaSocket = null;
            }
            if (socket != null)
                _ = socket.CloseAsync();
            return true;
        }

        internal bool OwnsMediusSocket(IChannel channel)
        {
            if (!IsUyaPlayer)
                return true;
            lock (_uyaSessionLock)
                return !_uyaExpired && _uyaSocket == channel;
        }

        internal bool OnMediusSocketMessage(IChannel channel, BaseScertMessage message)
        {
            if (!IsUyaPlayer)
            {
                OnRecv(message);
                return true;
            }

            lock (_uyaSessionLock)
            {
                if (_uyaExpired || !_hasActiveSession || _uyaSocket != channel)
                    return false;
                OnRecv(message);
                return true;
            }
        }

        internal void OnMediusSocketDisconnected(IChannel channel)
        {
            if (!IsUyaPlayer)
            {
                if (this is DMEObject)
                    Interlocked.CompareExchange(ref _dmeSocket, null, channel);
                OnDisconnected();
                return;
            }

            lock (_uyaSessionLock)
            {
                if (_uyaSocket == channel)
                    _uyaSocket = null;
            }
        }

        internal void OnUyaRelayConnected(Game game)
        {
            if (!IsUyaPlayer)
                return;
            lock (_uyaSessionLock)
            {
                if (!_uyaExpired && CurrentGame == game)
                    _uyaDmeGame = game;
            }
        }

        internal void OnUyaRelayLeaving()
        {
            if (!IsUyaPlayer)
                return;
            lock (_uyaSessionLock)
            {
                if (!_uyaExpired && _uyaDmeGame != null)
                    KeepAliveUntilNextConnection();
                _uyaDmeGame = null;
            }
        }

        internal bool TryExpireUyaSession()
        {
            if (!IsUyaPlayer)
                return false;

            IChannel socket;
            lock (_uyaSessionLock)
            {
                if (_uyaExpired || IsUyaSessionLive)
                    return false;

                _uyaExpired = true;
                socket = _uyaSocket;
                _uyaSocket = null;
            }

            if (socket != null)
                _ = socket.CloseAsync();
            return true;
        }
    }
}
"""


UYA_HANDOFF = """using DotNetty.Buffers;
using DotNetty.Codecs;
using DotNetty.Common.Concurrency;
using DotNetty.Common.Utilities;
using DotNetty.Transport.Channels;
using RT.Cryptography;
using Server.Pipeline.Attribute;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;

namespace Server.Medius
{
    internal sealed class UyaHandoff : ByteToMessageDecoder
    {
        private const int SecretLength = 32;
        private const int ChallengeLength = 16;
        private const int IpLength = 4;
        private const int NonceLength = 16;
        private const int KeyLength = 64;
        private const int TagLength = 32;
        private const int KeyOffset = IpLength + NonceLength;
        private const int ClientLength = KeyOffset + KeyLength;
        private const int ResponseLength = ClientLength + TagLength;
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
        private static ReadOnlySpan<byte> Domain => "OpenMedius-UYA-Handoff-v1"u8;
        private static ReadOnlySpan<byte> KeyDomain => "OpenMedius-UYA-Key-v1"u8;
        private static readonly AttributeKey<IPEndPoint> ClientAddress = AttributeKey<IPEndPoint>.ValueOf("UYA_HANDOFF_CLIENT");

        private readonly byte[] _secret;
        private byte[] _challenge;
        private long _started;
        private IScheduledTask _timeout;
        private bool _authenticated;
        private bool _closed;

        internal UyaHandoff(byte[] secret) => _secret = secret;

        internal static bool TryLoadSecret(out byte[] secret)
        {
            secret = null;
            var path = Environment.GetEnvironmentVariable("OPENMEDIUS_UYA_HANDOFF_SECRET_FILE");
            if (path == null)
                return true;

            var bytes = new byte[SecretLength];
            try
            {
                if (new FileInfo(path).Length != SecretLength)
                    return false;
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (!OperatingSystem.IsWindows() &&
                    (File.GetUnixFileMode(file.SafeFileHandle) & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite |
                        UnixFileMode.OtherExecute | UnixFileMode.GroupWrite)) != 0)
                    return false;
                file.ReadExactly(bytes);
                if (file.ReadByte() != -1)
                    return false;
                secret = bytes;
                return true;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                ex is ArgumentException || ex is NotSupportedException)
            {
                return false;
            }
            finally
            {
                if (secret == null)
                    CryptographicOperations.ZeroMemory(bytes);
            }
        }

        internal static bool IsAuthenticated(IChannel channel) => channel.HasAttribute(ClientAddress) &&
            channel.GetAttribute(ClientAddress).Get() != null;

        internal static EndPoint RemoteAddress(IChannel channel) =>
            IsAuthenticated(channel) ? channel.GetAttribute(ClientAddress).Get() : channel.RemoteAddress;

        public override void ChannelActive(IChannelHandlerContext context)
        {
            _started = Stopwatch.GetTimestamp();
            _challenge = RandomNumberGenerator.GetBytes(ChallengeLength);
            _timeout = context.Executor.Schedule(() => Reject(context), Timeout);
            // Write from this handler so the challenge never traverses a SCERT encoder.
            _ = context.WriteAndFlushAsync(Unpooled.WrappedBuffer(_challenge));
        }

        public override void ChannelInactive(IChannelHandlerContext context)
        {
            _closed = true;
            _timeout?.Cancel();
            base.ChannelInactive(context);
        }

        private void Reject(IChannelHandlerContext context)
        {
            if (_closed || _authenticated)
                return;
            _closed = true;
            _timeout?.Cancel();
            _ = context.CloseAsync();
        }

        private byte[] UnwrapKey(ReadOnlySpan<byte> response)
        {
            Span<byte> input = stackalloc byte[KeyDomain.Length + ChallengeLength + NonceLength + 1];
            Span<byte> pad = stackalloc byte[TagLength];
            KeyDomain.CopyTo(input);
            _challenge.CopyTo(input.Slice(KeyDomain.Length, ChallengeLength));
            response.Slice(IpLength, NonceLength).CopyTo(input.Slice(KeyDomain.Length + ChallengeLength, NonceLength));
            var key = new byte[KeyLength];
            for (byte block = 0; block < 2; block++)
            {
                input[^1] = block;
                HMACSHA256.HashData(_secret, input, pad);
                for (int i = 0; i < TagLength; i++)
                {
                    int offset = block * TagLength + i;
                    key[offset] = (byte)(response[KeyOffset + offset] ^ pad[i]);
                }
            }
            CryptographicOperations.ZeroMemory(pad);
            return key;
        }

        protected override void Decode(IChannelHandlerContext context, IByteBuffer input, List<object> output)
        {
            if (_closed || (!_authenticated && (_challenge == null || Stopwatch.GetElapsedTime(_started) >= Timeout)))
            {
                input.SkipBytes(input.ReadableBytes);
                Reject(context);
                return;
            }

            if (!_authenticated)
            {
                if (input.ReadableBytes < ResponseLength)
                    return;

                var response = new byte[ResponseLength];
                int handoffStart = input.ReaderIndex;
                input.ReadBytes(response);
                input.SetZero(handoffStart, ResponseLength);
                try
                {
                    Span<byte> transcript = stackalloc byte[Domain.Length + ChallengeLength + ClientLength];
                    Domain.CopyTo(transcript);
                    _challenge.CopyTo(transcript.Slice(Domain.Length, ChallengeLength));
                    response.AsSpan(0, ClientLength).CopyTo(transcript.Slice(Domain.Length + ChallengeLength));
                    Span<byte> expected = stackalloc byte[TagLength];
                    HMACSHA256.HashData(_secret, transcript, expected);
                    CryptographicOperations.ZeroMemory(transcript);
                    bool valid = CryptographicOperations.FixedTimeEquals(expected, response.AsSpan(ClientLength));
                    CryptographicOperations.ZeroMemory(expected);
                    if (!valid)
                    {
                        input.SkipBytes(input.ReadableBytes);
                        Reject(context);
                        return;
                    }

                    // Version 108 is the regular legacy post-key-exchange SCERT state.
                    var scert = new ScertClientAttribute();
                    scert.CipherService.GenerateCipher(CipherContext.RC_CLIENT_SESSION, UnwrapKey(response));
                    context.Channel.GetAttribute(Server.Pipeline.Constants.SCERT_CLIENT).Set(scert);
                    context.Channel.GetAttribute(ClientAddress).Set(new IPEndPoint(new IPAddress(response.AsSpan(0, IpLength)), 0));
                    _authenticated = true;
                    _timeout?.Cancel();
                    _challenge = null;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(response);
                }

                context.FireChannelActive();
            }

            if (input.IsReadable())
            {
                var bytes = input.Slice(input.ReaderIndex, input.ReadableBytes);
                bytes.Retain();
                input.SkipBytes(bytes.ReadableBytes);
                output.Add(bytes);
            }
        }
    }
}
"""

UYA_CONTROL_DIRECTORY = """using System;
using System.IO;

namespace Server.Common
{
    public static class UyaControlDirectory
    {
        public static string Root { get; } = GetAbsolutePath();

        private static string GetAbsolutePath()
        {
            var path = Environment.GetEnvironmentVariable("OPENMEDIUS_UYA_CONTROL_DIR");
            return !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) ? path : null;
        }
    }
}
"""

UYA_MENU = """using DotNetty.Common.Internal.Logging;
using Server.Common;
using Server.Database.Config;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;

namespace Server.Database
{
    internal static class UyaMenu
    {
        private static readonly IInternalLogger Logger = InternalLoggerFactory.GetInstance(typeof(UyaMenu));
        private static readonly DbSettings Defaults = new DbSettings();
        private static long _nextWarning;

        internal static (string Title, string Body) Announcement(DbSettings settings) =>
            Read(nameof(DbSettings.UyaAnnouncementTitle), nameof(DbSettings.UyaAnnouncementBody),
                settings.UyaAnnouncementTitle ?? Defaults.UyaAnnouncementTitle,
                settings.UyaAnnouncementBody ?? Defaults.UyaAnnouncementBody, 998, 2);

        internal static (string Title, string Body) Eula(DbSettings settings) =>
            Read(nameof(DbSettings.UyaEulaTitle), nameof(DbSettings.UyaEulaBody),
                settings.UyaEulaTitle ?? Defaults.UyaEulaTitle,
                settings.UyaEulaBody ?? Defaults.UyaEulaBody, 255, 1);

        private static (string Title, string Body) Read(string titleKey, string bodyKey, string title, string body,
            int maxLength, int separators)
        {
            if (UyaControlDirectory.Root == null)
                return (title, body);

            try
            {
                using var file = new FileStream(Path.Combine(UyaControlDirectory.Root, "menu.json"), FileMode.Open,
                    FileAccess.Read, FileShare.Read | FileShare.Delete);
                if (file.Length > 8192)
                {
                    WarnFallback();
                    return (title, body);
                }

                using var json = JsonDocument.Parse(file);
                if (json.RootElement.ValueKind != JsonValueKind.Object)
                {
                    WarnFallback();
                    return (title, body);
                }

                var newTitle = ReadString(json.RootElement, titleKey, multiline: false) ?? title;
                var newBody = ReadString(json.RootElement, bodyKey, multiline: true) ?? body;
                if (newTitle.Length + newBody.Length + (newTitle.Length == 0 ? 0 : separators) <= maxLength)
                    return (newTitle, newBody);
                WarnFallback();
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is JsonException)
            {
                WarnFallback();
            }

            return (title, body);
        }

        private static string ReadString(JsonElement json, string key, bool multiline)
        {
            if (!json.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null)
                return null;
            if (value.ValueKind == JsonValueKind.String)
            {
                var text = value.GetString();
                if (text.All(c => (c >= ' ' && c <= '~') || (multiline && c == '\\n')))
                    return text;
            }
            WarnFallback();
            return null;
        }

        private static void WarnFallback()
        {
            long now = Environment.TickCount64;
            long nextWarning = Volatile.Read(ref _nextWarning);
            if (now >= nextWarning && Interlocked.CompareExchange(ref _nextWarning, now + 60_000, nextWarning) == nextWarning)
                Logger.Warn("UYA menu override could not be fully applied; check menu.json. Configured values were used as fallback.");
        }
    }
}
"""

UYA_CONTROL = """using DotNetty.Common.Internal.Logging;
using RT.Common;
using Server.Common;
using Server.Medius.Models;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Server.Medius
{
    internal sealed class UyaControl
    {
        private static readonly IInternalLogger Logger = InternalLoggerFactory.GetInstance<UyaControl>();
        private long _nextPoll;

        private static readonly string[] MapNames =
        {
            "Unknown Map",
            "Bakisi Isles",
            "Hoven Gorge",
            "Outpost X12",
            "Korgon Outpost",
            "Metropolis",
            "Blackwater City",
            "Command Center",
            "Blackwater Docks",
            "Aquatos Sewers",
            "Marcadia Palace"
        };

        internal static string CityName(int locationId) => locationId switch
        {
            40 => "Aquatos",
            41 => "Metropolis",
            42 => "Marcadia",
            43 => "Tyhrranosis",
            44 => "Veldin",
            75 => "English",
            76 => "French",
            77 => "German",
            78 => "Spanish",
            79 => "Italian",
            99 => "Limbo",
            _ => $"City {locationId}"
        };

        internal static (string DisplayName, string Kind) FormatChannel(Channel ch)
        {
            var raw = ch?.Name ?? "";
            if (raw.StartsWith("CY", StringComparison.Ordinal) && raw.Length >= 13 && raw[10] == '-' &&
                int.TryParse(raw.AsSpan(2, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var cityIdx) &&
                int.TryParse(raw.AsSpan(11, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var roomIdx))
            {
                return ($"{CityName(40 + cityIdx)} #{roomIdx + 1}", "city");
            }
            if (raw.StartsWith("HR", StringComparison.Ordinal))
                return ("Limbo (Holding Room)", "limbo");
            if (raw.StartsWith("CR", StringComparison.Ordinal))
                return ($"Clan Room ({raw.Substring(2)})", "clan");
            if (raw.StartsWith("CC", StringComparison.Ordinal))
                return ($"Clan Challenge ({raw.Substring(2)})", "challenge");
            return (string.IsNullOrWhiteSpace(raw) ? $"Channel {ch?.Id ?? 0}" : raw, "custom");
        }

        internal static string CleanGameName(string raw)
        {
            if (string.IsNullOrEmpty(raw))
                return "UYA Match";
            var head = raw.Length > 18 ? raw.Substring(0, 18) : raw;
            var trimmed = head.TrimEnd(' ', '\\0');
            return string.IsNullOrEmpty(trimmed) ? raw.TrimEnd(' ', '\\0') : trimmed;
        }

        internal static readonly string[] WeaponNames =
        {
            "Gravity Bomb",
            "Blitz Cannon",
            "Flux Rifle",
            "Mini Rocket Tube",
            "Lava Gun",
            "Morph-O-Ray",
            "Mines",
            "Holoshield"
        };

        internal static string DecodeEnabledWeapons(int playerSkillLevel)
        {
            int mask = playerSkillLevel & 0xFF;
            if (mask == 0)
                return "All 8 Enabled";
            var enabled = new List<string>(8);
            for (int i = 0; i < WeaponNames.Length; i++)
            {
                if (((mask >> i) & 1) == 0)
                    enabled.Add(WeaponNames[i]);
            }
            return enabled.Count == 0 ? "None" : string.Join(", ", enabled);
        }

        internal static (string Map, string Mode, string Rules) DecodeGameSettings(Game g)
        {
            int gf3 = g.GenericField3;
            int mapIdx = (gf3 >> 3) & 0xF;
            string map = mapIdx >= 1 && mapIdx < MapNames.Length ? MapNames[mapIdx] : $"Map {mapIdx}";
            int modeIdx = (gf3 >> 11) & 0x3;
            bool teams = ((gf3 >> 18) & 1) != 0;
            string mode = modeIdx switch
            {
                0 => "Siege",
                1 => "Capture the Flag",
                2 => teams ? "Team Deathmatch" : "Deathmatch",
                _ => $"Mode {modeIdx}"
            };
            int timeMins = (gf3 & 0x7) * 5;
            int fragLimit = ((gf3 >> 19) & 0x7) * 5;
            int capLimit = (gf3 >> 23) & 0xF;
            bool vehicles = ((gf3 >> 13) & 1) == 0;
            bool friendlyFire = ((gf3 >> 14) & 1) != 0;
            bool nodes = ((gf3 >> 28) & 1) != 0;
            bool baseDefenses = ((gf3 >> 29) & 1) != 0;
            bool unlimitedAmmo = ((gf3 >> 31) & 1) != 0;
            var parts = new List<string>();
            if (g.RulesSet == 1) parts.Add("Clan");
            else if (g.RulesSet == 2) parts.Add("Clan Challenge");
            parts.Add(timeMins > 0 ? $"{timeMins} min" : "No time limit");
            if (modeIdx == 2 && fragLimit > 0) parts.Add($"{fragLimit} kills");
            else if (modeIdx == 1 && capLimit > 0) parts.Add($"{capLimit} caps");
            if (vehicles) parts.Add("Vehicles");
            if (friendlyFire) parts.Add("Friendly Fire");
            if (modeIdx == 0)
            {
                if (nodes) parts.Add("Nodes");
                if (baseDefenses) parts.Add("Base Defenses");
            }
            if (unlimitedAmmo) parts.Add("Unlimited Ammo");
            return (map, mode, string.Join(", ", parts));
        }

        internal bool PollDue()
        {
            var now = Environment.TickCount64;
            if (UyaControlDirectory.Root == null || now < _nextPoll)
                return false;
            _nextPoll = now + 1000;
            return true;
        }

        internal void Poll(IEnumerable<ClientObject> clients, IEnumerable<Channel> channels = null, IEnumerable<Game> games = null)
        {
            var root = UyaControlDirectory.Root;
            if (!Directory.Exists(root))
                return;
            var players = clients.Where(client => client.IsUyaPlayer && client.AccountId > 0).ToArray();
            var uyaChannels = (channels ?? Array.Empty<Channel>())
                .Where(c => c != null && ClientObject.IsUyaApp(c.ApplicationId) && c.GenericField1 != 0)
                .ToArray();
            var uyaGames = (games ?? Array.Empty<Game>())
                .Where(g => g != null && ClientObject.IsUyaApp(g.ApplicationId) &&
                            (g.WorldStatus == MediusWorldStatus.WorldStaging || g.WorldStatus == MediusWorldStatus.WorldActive))
                .ToArray();

            ConsumeRequests(Path.Combine(root, "reset"), players, uyaGames);
            PublishStatus(root, players, uyaChannels, uyaGames);
        }

        private static void ConsumeRequests(string directory, ClientObject[] players, Game[] games)
        {
            if (!Directory.Exists(directory))
                return;

            try
            {
                foreach (var request in Directory.EnumerateFiles(directory).Take(64))
                {
                    var ext = Path.GetExtension(request);
                    if (ext != ".request" && ext != ".kick" && ext != ".msg" && ext != ".close")
                        continue;
                    var name = Path.GetFileNameWithoutExtension(request);
                    if (!int.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
                        id <= 0 || name != id.ToString(CultureInfo.InvariantCulture))
                        continue;

                    try
                    {
                        var file = new FileInfo(request);
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                            continue;
                        if ((ext == ".request" || ext == ".close") && file.Length != 0)
                            continue;
                        if ((ext == ".kick" || ext == ".msg") && file.Length > 256)
                            continue;
                        string text = (ext == ".kick" || ext == ".msg") && file.Length > 0
                            ? File.ReadAllText(request, Encoding.UTF8).Trim()
                            : "";
                        File.Delete(request);

                        if (ext == ".request")
                        {
                            bool released = false;
                            foreach (var player in players.Where(player => player.AccountId == id))
                                released |= player.TryExpireUyaSession();
                            Logger.Info($"UYA reset account={id} result={(released ? "released" : "no stale session")}");
                        }
                        else if (ext == ".kick")
                        {
                            bool kicked = false;
                            foreach (var player in players.Where(player => player.AccountId == id))
                                kicked |= player.ForceDisconnectUyaSession(string.IsNullOrEmpty(text) ? "Disconnected by server administrator." : text);
                            Logger.Info($"UYA kick account={id} result={(kicked ? "kicked" : "not found")}");
                        }
                        else if (ext == ".msg" && !string.IsNullOrEmpty(text))
                        {
                            foreach (var player in players.Where(player => player.AccountId == id && player.IsLoggedIn))
                                player.SendUyaSystemMessage(text);
                            Logger.Info($"UYA message account={id}");
                        }
                        else if (ext == ".close")
                        {
                            var game = games.FirstOrDefault(g => g.Id == id);
                            if (game != null)
                            {
                                _ = game.SetWorldStatus(MediusWorldStatus.WorldClosed);
                                _ = game.EndGame();
                                Logger.Info($"UYA close game={id}");
                            }
                        }
                    }
                    catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                    {
                        Logger.Warn("UYA control request could not be consumed.");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Logger.Warn("UYA reset directory could not be read.");
            }
        }

        private static void PublishStatus(string directory, ClientObject[] players, Channel[] channels, Game[] games)
        {
            var now = Utils.GetHighPrecisionUtcTime();
            var activeChannels = channels.Where(c => c.PlayerCount > 0 || c.GameCount > 0).OrderBy(c => c.Id).Select(c =>
            {
                var (disp, kind) = FormatChannel(c);
                return new
                {
                    id = c.Id,
                    name = c.Name ?? "",
                    display_name = disp,
                    kind = kind,
                    player_count = c.PlayerCount,
                    max_players = c.MaxPlayers,
                    game_count = c.GameCount,
                    password = !string.IsNullOrEmpty(c.Password)
                };
            }).ToArray();

            var activeGames = games.OrderBy(g => g.Id).Select(g =>
            {
                var (map, mode, rules) = DecodeGameSettings(g);
                var cleanName = CleanGameName(g.GameName);
                int gf3 = g.GenericField3;
                int modeIdx = (gf3 >> 11) & 0x3;
                int timeMins = (gf3 & 0x7) * 5;
                int fragLimit = ((gf3 >> 19) & 0x7) * 5;
                int capLimit = (gf3 >> 23) & 0xF;
                string city = g.GenericField1 >= 40 && g.GenericField1 <= 99 ? CityName(g.GenericField1) : "Aquatos";
                string timeLimit = timeMins > 0 ? $"{timeMins} min" : "No limit";
                string scoreLimit = modeIdx == 2 ? (fragLimit > 0 ? $"{fragLimit} Kills" : "No limit")
                                  : modeIdx == 1 ? (capLimit > 0 ? $"{capLimit} Caps" : "No limit")
                                  : "Base Destroyed";
                string vehicles = ((gf3 >> 13) & 1) == 0 ? "Enabled" : "Disabled";
                string friendlyFire = ((gf3 >> 14) & 1) != 0 ? "On" : "Off";
                string nodes = ((gf3 >> 28) & 1) != 0 ? "On" : "Off";
                string baseDefenses = ((gf3 >> 29) & 1) != 0 ? "On" : "Off";
                string unlimitedAmmo = ((gf3 >> 31) & 1) != 0 ? "On" : "Off";
                string spawnWeapons = ((gf3 >> 30) & 1) != 0 ? "Chargeboots" : "Standard";
                string weapons = DecodeEnabledWeapons(g.PlayerSkillLevel);
                int count = Math.Max(g.PlayerCount, g.Clients.Count(c => c?.Client != null && c.Client.IsConnected));
                string status = g.WorldStatus == MediusWorldStatus.WorldActive ? "in_progress"
                              : (g.MaxPlayers > 0 && count >= g.MaxPlayers) ? "full"
                              : "open";
                return new
                {
                    world_id = g.Id,
                    name = cleanName,
                    region = g.ApplicationId == 10683 ? "PAL" : "NTSC-U/C",
                    city = city,
                    map = map,
                    mode = mode,
                    rules = rules,
                    time_limit = timeLimit,
                    score_limit = scoreLimit,
                    vehicles = vehicles,
                    friendly_fire = friendlyFire,
                    nodes = nodes,
                    base_defenses = baseDefenses,
                    unlimited_ammo = unlimitedAmmo,
                    spawn_weapons = spawnWeapons,
                    weapons = weapons,
                    status = status,
                    host = g.Host?.AccountName ?? "-",
                    host_address = g.Host?.UyaAddress ?? "",
                    player_count = count,
                    max_players = g.MaxPlayers,
                    password = !string.IsNullOrEmpty(g.GamePassword),
                    age_s = (int)Math.Max(0, (now - g.UtcTimeCreated).TotalSeconds),
                    players = g.Clients.Where(c => c?.Client != null && c.Client.IsConnected).Select(c => new
                    {
                        name = c.Client.AccountName ?? "",
                        platform = c.Client.UyaPlatformLabel
                    }).ToArray()
                };
            }).ToArray();

            int matchCount = Math.Max(
                activeGames.Length,
                players.Select(p => p.ActiveUyaGameId).Where(id => id.HasValue).Distinct().Count());

            var snapshot = new
            {
                players = players.GroupBy(p => p.AccountId).Select(group =>
                {
                    var primary = group.FirstOrDefault(p => p.IsLoggedIn) ?? group.First();
                    bool isActive = group.Any(p => p.IsLoggedIn);
                    string where = "Stale session";
                    string gameDisplay = "";
                    int worldId = 0;
                    if (isActive)
                    {
                        if (primary.CurrentGame != null)
                        {
                            worldId = primary.CurrentGame.Id;
                            var (map, mode, _) = DecodeGameSettings(primary.CurrentGame);
                            gameDisplay = $"{CleanGameName(primary.CurrentGame.GameName)} · {map} · {mode}";
                            where = primary.CurrentGame.WorldStatus == MediusWorldStatus.WorldActive
                                ? "In match"
                                : "Staging / Loadout";
                        }
                        else if (primary.CurrentChannel != null && primary.CurrentChannel.GenericField1 != 0)
                        {
                            var (chDisp, chKind) = FormatChannel(primary.CurrentChannel);
                            where = chKind == "city" ? $"City: {chDisp}" : chDisp;
                        }
                        else if (primary.HasUyaMediusSocket)
                        {
                            where = "Main Menu / City Select";
                        }
                        else
                        {
                            where = "Connecting / Menu";
                        }
                    }
                    return new
                    {
                        account_id = group.Key,
                        name = primary.AccountName ?? "",
                        state = isActive ? "active" : "stale",
                        platform = primary.UyaPlatformLabel,
                        os = primary.UyaPlatformOs,
                        romver = primary.UyaRomver,
                        kind = "original",
                        region = primary.UyaRegionLabel,
                        address = primary.UyaAddress,
                        where = where,
                        game = gameDisplay,
                        world_id = worldId,
                        channel_id = primary.CurrentChannel?.Id ?? 0,
                        connected_s = primary.UyaConnectedSeconds
                    };
                }).OrderBy(p => p.account_id).ToArray(),
                active_matches = matchCount,
                custom_rooms = activeChannels.Count(c => c.kind != "limbo"),
                connections = players.Count(p => p.HasUyaMediusSocket),
                channels = activeChannels,
                games = activeGames
            };
            var temporary = Path.Combine(directory, $"status.{Guid.NewGuid():N}.tmp");
            try
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    JsonSerializer.Serialize(file, snapshot);
                File.Move(temporary, Path.Combine(directory, "status.json"), overwrite: true);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Logger.Warn("UYA status snapshot could not be published.");
                try { File.Delete(temporary); }
                catch (Exception cleanup) when (cleanup is IOException || cleanup is UnauthorizedAccessException) { }
            }
        }
    }
}
"""

UYA_WEB_ACCOUNTS = r"""using DotNetty.Common.Internal.Logging;
using RT.Common;
using Server.Common;
using Server.Database.Models;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace Server.Medius
{
    internal sealed class UyaWebAccounts
    {
        private static readonly IInternalLogger Logger = InternalLoggerFactory.GetInstance<UyaWebAccounts>();
        private const int Ntsc = 10684;
        private const int Pal = 10683;
        private const int MaxRequest = Constants.ACCOUNTNAME_MAXLEN + Constants.PASSWORD_MAXLEN + 1;
        private readonly List<(Socket Client, long Expires)> _clients = new();
        private Socket _listener;
        private bool _initialized;

        internal async Task Tick()
        {
            if (!_initialized)
            {
                _initialized = true;
                Start();
            }
            if (_listener == null)
                return;

            var now = Environment.TickCount64;
            while (_clients.Count < 8 && _listener.Poll(0, SelectMode.SelectRead))
            {
                try { _clients.Add((_listener.Accept(), now + 1500)); }
                catch (SocketException ex)
                {
                    Logger.Warn($"UYA web account accept failed: {ex.SocketErrorCode}");
                    break;
                }
            }
            for (var i = 0; i < _clients.Count;)
            {
                var (client, expires) = _clients[i];
                if (now < expires && !client.Poll(0, SelectMode.SelectRead))
                {
                    ++i;
                    continue;
                }
                _clients.RemoveAt(i);
                using (client)
                {
                    if (now >= expires)
                        continue;
                    try
                    {
                        var request = new byte[MaxRequest + 1];
                        var count = client.Receive(request);
                        if (count == 0)
                            continue;
                        var reply = count <= MaxRequest ? await Handle(Encoding.Latin1.GetString(request, 0, count)) : "invalid";
                        client.Send(Encoding.ASCII.GetBytes(reply));
                    }
                    catch (SocketException ex)
                    {
                        Logger.Warn($"UYA web account exchange failed: {ex.SocketErrorCode}");
                    }
                }
            }
        }

        private void Start()
        {
            if (!OperatingSystem.IsLinux() || !Program.Database.IsSimulated || UyaControlDirectory.Root == null)
                return;
            var directory = Path.Combine(UyaControlDirectory.Root, "auth");
            if (!Directory.Exists(directory))
                return;
            var path = Path.Combine(directory, "accounts.sock");
            Socket listener = null;
            try
            {
                File.Delete(path);
                listener = new Socket(AddressFamily.Unix, SocketType.Seqpacket, ProtocolType.Unspecified);
                listener.Blocking = false;
                listener.Bind(new UnixDomainSocketEndPoint(path));
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                    UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
                listener.Listen(8);
                _listener = listener;
            }
            catch (Exception ex) when (ex is SocketException || ex is IOException || ex is UnauthorizedAccessException)
            {
                listener?.Dispose();
                Logger.Warn("UYA web account socket could not be started.");
            }
        }

        private static bool Credential(string value, int max)
        {
            if (value.Length == 0 || value.Length >= max || value[0] == ' ' || value[^1] == ' ')
                return false;
            foreach (var c in value)
                if (c < ' ' || c > '~')
                    return false;
            return true;
        }

        private static async Task<string> Handle(string request)
        {
            var fields = request.Split('\n');
            if (fields.Length != 3 || (fields[0] != "R" && fields[0] != "L") ||
                !Credential(fields[1], Constants.ACCOUNTNAME_MAXLEN) || !Credential(fields[2], Constants.PASSWORD_MAXLEN))
                return "invalid";

            var name = fields[1];
            var hash = Utils.ComputeSHA256(fields[2]);
            var ntsc = Program.GetAppSettingsOrDefault(Ntsc);
            var pal = Program.GetAppSettingsOrDefault(Pal);
            var account = await Program.Database.GetAccountByName(name, Ntsc);
            if (fields[0] == "R")
            {
                if (ntsc.DisableAccountCreation || pal.DisableAccountCreation ||
                    ntsc.EnableAccountWhitelist || pal.EnableAccountWhitelist)
                    return "disabled";
                if (!Program.PassTextFilter(Ntsc, Config.TextFilterContext.ACCOUNT_NAME, name) ||
                    !Program.PassTextFilter(Pal, Config.TextFilterContext.ACCOUNT_NAME, name))
                    return "invalid";
                if (account != null)
                    return "taken";
                account = await Program.Database.CreateAccount(new CreateAccountDTO
                {
                    AccountName = name,
                    AccountPassword = hash,
                    MediusStats = Convert.ToBase64String(new byte[Constants.ACCOUNTSTATS_MAXLEN]),
                    AppId = Ntsc
                }, persistSimulated: true);
                return account != null ? "created" :
                    await Program.Database.GetAccountByName(name, Ntsc) != null ? "taken" : "unavailable";
            }

            if (account == null || account.IsBanned || account.ResetPasswordOnNextLogin ||
                (ntsc.EnableAccountWhitelist && !ntsc.AccountIdWhitelist.Contains(account.AccountId)) ||
                (pal.EnableAccountWhitelist && !pal.AccountIdWhitelist.Contains(account.AccountId)) ||
                !Credential(account.AccountName, Constants.ACCOUNTNAME_MAXLEN) || account.AccountPassword == null ||
                !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(hash),
                    Encoding.UTF8.GetBytes(account.AccountPassword)))
                return "denied";

            return FormattableString.Invariant($"ok\n{account.AccountId}\n{account.AccountName}");
        }
    }
}
"""


def main(source: Path) -> None:
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if revision != REVISION:
        raise SystemExit(f"Expected Horizon {REVISION}, found {revision}")

    edits = {
        "Server.Database/DbSimulated.cs": (
            (
                "                        File.WriteAllBytes(filepath, outStream.ToArray());",
                "                        var temporary = filepath + \".new\";\n"
                "                        using (var file = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))\n"
                "                        {\n"
                "                            file.Write(outStream.ToArray());\n"
                "                            file.Flush(flushToDisk: true);\n"
                "                        }\n"
                "                        File.Move(temporary, filepath, overwrite: true);",
            ),
        ),
        "Server.Database/DbController.cs": (
            ('Name = "All",', 'Name = "UYA",'),
            ("AppIds = Enumerable.Range(0, 100000).ToList()", "AppIds = new List<int> { 10683, 10684 }"),
            (
                "        public async Task<AccountDTO> GetAccountByName(string name, int appId)",
                "        private readonly object _simulatedAccountLock = new object();\n\n"
                "        private AccountDTO FindUyaAccount(string name, int appId) =>\n"
                "            _simulatedDb.Accounts.FirstOrDefault(x => (appId == 10683 || appId == 10684) &&\n"
                "                (x.AppId == 10683 || x.AppId == 10684) &&\n"
                "                string.Equals(x.AccountName, name, StringComparison.OrdinalIgnoreCase));\n\n"
                "        public async Task<AccountDTO> GetAccountByName(string name, int appId)",
            ),
            (
                "                    result = _simulatedDb.Accounts.FirstOrDefault(x => x.AppId == appId && x.AccountName.ToLower() == name.ToLower());",
                "                    lock (_simulatedAccountLock)\n"
                "                        result = FindUyaAccount(name, appId);",
            ),
            (
                "        public async Task<AccountDTO> CreateAccount(CreateAccountDTO createAccount)",
                "        public async Task<AccountDTO> CreateAccount(CreateAccountDTO createAccount, bool persistSimulated = false)",
            ),
            (
                """                    var checkExisting = await GetAccountByName(createAccount.AccountName, createAccount.AppId);
                    if (checkExisting == null)
                    {
                        _simulatedDb.Accounts.Add(result = new AccountDTO()
                        {
                            AccountId = _simulatedDb.AccountIdCounter++,
                            AccountName = createAccount.AccountName,
                            AccountPassword = createAccount.AccountPassword,
                            AccountWideStats = new int[Constants.LADDERSTATSWIDE_MAXLEN],
                            AccountCustomWideStats = new int[1000],
                            AppId = createAccount.AppId,
                            MachineId = createAccount.MachineId,
                            MediusStats = createAccount.MediusStats,
                            Friends = new AccountRelationDTO[0],
                            Ignored = new AccountRelationDTO[0],
                            IsBanned = false
                        });

                        SaveSimulated();
                    }
                    else
                    {
                        throw new Exception($"Account creation failed account name already exists!");
                    }""",
                "                    lock (_simulatedAccountLock)\n"
                "                    {\n"
                "                        if (FindUyaAccount(createAccount.AccountName, createAccount.AppId) != null)\n"
                "                            return null;\n"
                "                        _simulatedDb.Accounts.Add(result = new AccountDTO()\n"
                "                        {\n"
                "                            AccountId = _simulatedDb.AccountIdCounter++,\n"
                "                            AccountName = createAccount.AccountName,\n"
                "                            AccountPassword = createAccount.AccountPassword,\n"
                "                            AccountWideStats = new int[Constants.LADDERSTATSWIDE_MAXLEN],\n"
                "                            AccountCustomWideStats = new int[1000],\n"
                "                            AppId = createAccount.AppId,\n"
                "                            MachineId = createAccount.MachineId,\n"
                "                            MediusStats = createAccount.MediusStats,\n"
                "                            Friends = new AccountRelationDTO[0],\n"
                "                            Ignored = new AccountRelationDTO[0]\n"
                "                        });\n\n"
                "                        if (persistSimulated && !FlushSimulated())\n"
                "                        {\n"
                "                            _simulatedDb.Accounts.Remove(result);\n"
                "                            result = null;\n"
                "                        }\n"
                "                        else if (!persistSimulated)\n"
                "                            SaveSimulated();\n"
                "                    }",
            ),
            (
                "                if (!_simulatedDb.Save(_simulatedDbFilepath, _settings.SimulatedEncryptionKey))",
                "                if (!FlushSimulated())",
            ),
            (
                "        private void SaveSimulated()",
                "        private bool FlushSimulated()\n"
                "        {\n"
                "            lock (_simulatedAccountLock)\n"
                "                return !string.IsNullOrEmpty(_settings.SimulatedEncryptionKey) &&\n"
                "                    _simulatedDb.Save(_simulatedDbFilepath, _settings.SimulatedEncryptionKey);\n"
                "        }\n\n"
                "        private void SaveSimulated()",
            ),
            (
                "        public async Task<DimAnnouncements> GetLatestAnnouncement(int appId)\n"
                "        {\n"
                "            DimAnnouncements result = null;\n\n"
                "            try\n"
                "            {\n"
                "                if (_settings.SimulatedMode)\n"
                "                {",
                "        public async Task<DimAnnouncements> GetLatestAnnouncement(int appId)\n"
                "        {\n"
                "            DimAnnouncements result = null;\n\n"
                "            try\n"
                "            {\n"
                "                if (_settings.SimulatedMode)\n"
                "                {\n"
                "                    bool isUya = appId == 10683 || appId == 10684;\n"
                "                    var text = isUya ? UyaMenu.Announcement(_settings) : (\"Horizon Medius Server\", \"Source available on GitHub\");",
            ),
            (
                '                        AnnouncementTitle = "Horizon Medius Server",\n'
                '                        AnnouncementBody = "Source available on GitHub",',
                "                        Id = isUya ? 1 : 0,\n"
                "                        AnnouncementTitle = text.Item1,\n"
                "                        AnnouncementBody = text.Item2,",
            ),
            (
                "                    return new DimAnnouncements[]",
                "                    if (appId == 10683 || appId == 10684)\n"
                "                        return new[] { await GetLatestAnnouncement(appId) };\n\n"
                "                    return new DimAnnouncements[]",
            ),
            (
                "                    return new DimEula()\n"
                "                    {\n"
                '                        EulaTitle = "EULA",\n'
                '                        EulaBody = ""',
                "                    var text = UyaMenu.Eula(_settings);\n"
                "                    return new DimEula()\n"
                "                    {\n"
                "                        EulaTitle = text.Title,\n"
                "                        EulaBody = text.Body",
            ),
            (
                "                        new LocationDTO()\n"
                "                        {\n"
                "                            AppId = appId,\n"
                "                            Id = 0,\n"
                '                            Name = "Location 1"\n'
                "                        }",
                "                        new LocationDTO { AppId = appId, Id = 40, Name = \"Aquatos\" },\n"
                "                        new LocationDTO { AppId = appId, Id = 41, Name = \"Metropolis\" },\n"
                "                        new LocationDTO { AppId = appId, Id = 42, Name = \"Marcadia\" },\n"
                "                        new LocationDTO { AppId = appId, Id = 43, Name = \"Tyhrranosis\" },\n"
                "                        new LocationDTO { AppId = appId, Id = 44, Name = \"Veldin\" }",
            ),
        ),
        "Server.Database/Config/DbSettings.cs": (
            (
                "        public string SimulatedEncryptionKey { get; set; } = null;",
                "        public string SimulatedEncryptionKey { get; set; } = null;\n\n"
                '        public string UyaEulaTitle { get; set; } = "OpenMedius UYA Test Terms";\n'
                '        public string UyaEulaBody { get; set; } = "This is an unofficial community test server. '
                'Use a unique test password. Do not cheat, harass players, or disrupt matches. '
                'Test accounts and progress may be reset.";\n\n'
                '        public string UyaAnnouncementTitle { get; set; } = "Welcome to OpenMedius UYA";\n'
                '        public string UyaAnnouncementBody { get; set; } = "Two-player online matches are working in staging. '
                'Please report menu errors with the exact message and the screen where it appeared.";',
            ),
        ),
        "Server.Medius/Program.cs": (
            (
                "        static async Task TickAsync()",
                "        private static readonly UyaWebAccounts WebAccounts = new UyaWebAccounts();\n\n"
                "        static async Task TickAsync()",
            ),
            (
                "                await Task.WhenAll(Database.Tick(), AuthenticationServer.Tick(), LobbyServer.Tick(), ProxyServer.Tick());",
                "                await Task.WhenAll(Database.Tick(), AuthenticationServer.Tick(), LobbyServer.Tick(), ProxyServer.Tick());\n"
                "                await WebAccounts.Tick();",
            ),
        ),
        "Server.Medius/Config/AppSettings.cs": (
            ("EnableEncryption { get; private set; } = false;", "EnableEncryption { get; private set; } = true;"),
            ("CreateAccountOnNotFound { get; private set; } = false;", "CreateAccountOnNotFound { get; private set; } = true;"),
        ),
        "Server.Medius/Medius/MAS.cs": (
            (" with access token {data.ClientObject.Token}", ""),
            ("clientChannel.RemoteAddress", "UyaHandoff.RemoteAddress(clientChannel)", 5),
            (
                "                        if (!Program.Manager.IsAppIdSupported(clientConnectTcp.AppId))",
                "                        if (!Program.Manager.IsAppIdSupported(clientConnectTcp.AppId) ||\n"
                "                            (UyaHandoff.IsAuthenticated(clientChannel) && !ClientObject.IsUyaApp(clientConnectTcp.AppId)))",
            ),
            *(
                (
                    "data.ClientObject.OnConnected();\n\n"
                    "                            // Reply\n"
                    "                            data.ClientObject.Queue(new MediusSessionBeginResponse()\n"
                    "                            {\n"
                    f"                                MessageID = {request}.MessageID,",
                    "if (!data.ClientObject.OnMediusSocketConnected(clientChannel))\n"
                    "                                return;\n\n"
                    "                            // Reply\n"
                    "                            data.ClientObject.Queue(new MediusSessionBeginResponse()\n"
                    "                            {\n"
                    f"                                MessageID = {request}.MessageID,",
                )
                for request in ("extendedSessionBeginRequest", "sessionBeginRequest", "SessionBegin1Request")
            ),
        ),
        "Server.Medius/Medius/MLS.cs": (
            ("clientChannel.RemoteAddress", "UyaHandoff.RemoteAddress(clientChannel)", 5),
            (
                "                        if (!Program.Manager.IsAppIdSupported(clientConnectTcp.AppId))",
                "                        if (!Program.Manager.IsAppIdSupported(clientConnectTcp.AppId) ||\n"
                "                            (UyaHandoff.IsAuthenticated(clientChannel) && !ClientObject.IsUyaApp(clientConnectTcp.AppId)))",
            ),
            (
                "                                // Set last end of list\n"
                "                                if (playerList.Length > 0)\n"
                "                                    playerList[playerList.Length - 1].EndOfList = true;",
                "                                if (playerList.Length == 0 && data.ClientObject.IsUyaPlayer)\n"
                "                                {\n"
                "                                    data.ClientObject.Queue(new MediusGameWorldPlayerListResponse()\n"
                "                                    {\n"
                "                                        MessageID = gameWorldPlayerListRequest.MessageID,\n"
                "                                        StatusCode = MediusCallbackStatus.MediusNoResult,\n"
                "                                        EndOfList = true\n"
                "                                    });\n"
                "                                    break;\n"
                "                                }\n\n"
                "                                // Set last end of list\n"
                "                                if (playerList.Length > 0)\n"
                "                                    playerList[playerList.Length - 1].EndOfList = true;",
            ),
            (
                "                        if (data.ClientObject == null)\n"
                "                        {\n"
                '                            Logger.Error($"IGNORING CLIENT 1 {data} || {data.ClientObject}");',
                "                        if (data.ClientObject == null || !data.ClientObject.OnMediusSocketConnected(clientChannel, handoff: true))\n"
                "                        {\n"
                "                            data.ClientObject = null;\n"
                '                            Logger.Error($"IGNORING CLIENT 1 {data} || {data.ClientObject}");',
            ),
            (
                "                            data.ClientObject.OnConnected();\n\n"
                "                            // Update our client object to use existing one\n"
                "                            data.ClientObject.ApplicationId = clientConnectTcp.AppId;",
                "                            if (!data.ClientObject.IsUyaPlayer)\n"
                "                                data.ClientObject.ApplicationId = clientConnectTcp.AppId;",
            ),
            (
                "                        Queue(new RT_MSG_CLIENT_ECHO() { Value = clientEcho.Value }, clientChannel);",
                "                        Queue(new RT_MSG_CLIENT_ECHO() { Value = clientEcho.Value }, clientChannel);\n"
                "                        data.ClientObject.TryQueueUyaHardwareProbe(clientChannel);",
            ),
            (
                "                case RT_MSG_CLIENT_DISCONNECT _:",
                "                case RT_MSG_SERVER_CHEAT_QUERY cheatQuery:\n"
                "                    {\n"
                "                        data.ClientObject?.OnUyaCheatQuery(cheatQuery);\n"
                "                        break;\n"
                "                    }\n\n"
                "                case RT_MSG_CLIENT_DISCONNECT _:",
            ),
            (
                "                    case MediusPlayerInfoRequest playerInfoRequest:\n"
                "                        {\n"
                "                            // ERROR - Need a session\n"
                "                            if (data.ClientObject == null)\n"
                '                                throw new InvalidOperationException($"INVALID OPERATION: {clientChannel} sent {playerInfoRequest} without a session.");\n\n'
                "                            // ERROR -- Need to be logged in\n"
                "                            if (!data.ClientObject.IsLoggedIn)\n"
                '                                throw new InvalidOperationException($"INVALID OPERATION: {clientChannel} sent {playerInfoRequest} without a being logged in.");',
                "                    case MediusPlayerInfoRequest playerInfoRequest:\n"
                "                        {\n"
                "                            // ERROR - Need a session\n"
                "                            if (data.ClientObject == null)\n"
                '                                throw new InvalidOperationException($"INVALID OPERATION: {clientChannel} sent {playerInfoRequest} without a session.");\n\n'
                "                            // ERROR -- Need to be logged in\n"
                "                            if (!data.ClientObject.IsLoggedIn)\n"
                '                                throw new InvalidOperationException($"INVALID OPERATION: {clientChannel} sent {playerInfoRequest} without a being logged in.");\n\n'
                "                            if (playerInfoRequest.AccountID < 0 && data.ClientObject.IsUyaPlayer)\n"
                "                            {\n"
                "                                data.ClientObject.Queue(new MediusPlayerInfoResponse()\n"
                "                                {\n"
                "                                    MessageID = playerInfoRequest.MessageID,\n"
                "                                    StatusCode = MediusCallbackStatus.MediusSuccess,\n"
                '                                    AccountName = "",\n'
                "                                    ApplicationID = data.ApplicationId,\n"
                "                                    PlayerStatus = MediusPlayerStatus.MediusPlayerDisconnected,\n"
                "                                    ConnectionClass = MediusConnectionType.Ethernet,\n"
                "                                    Stats = new byte[Constants.ACCOUNTSTATS_MAXLEN]\n"
                "                                });\n"
                "                                break;\n"
                "                            }",
            ),
            (
                "                            data.ClientObject.Queue(new MediusSetLobbyWorldFilterResponse()",
                "                            data.ClientObject.SetUyaLobbyWorldFilter(setLobbyWorldFilterRequest.FilterMask1, setLobbyWorldFilterRequest.FilterMask2, setLobbyWorldFilterRequest.FilterMask3, setLobbyWorldFilterRequest.FilterMask4, setLobbyWorldFilterRequest.LobbyFilterType);\n"
                "                            data.ClientObject.Queue(new MediusSetLobbyWorldFilterResponse()",
            ),
            (
                "                            data.ClientObject.Queue(new MediusSetLobbyWorldFilterResponse1()",
                "                            data.ClientObject.SetUyaLobbyWorldFilter(setLobbyWorldFilterRequest.FilterMask1, setLobbyWorldFilterRequest.FilterMask2, setLobbyWorldFilterRequest.FilterMask3, setLobbyWorldFilterRequest.FilterMask4, setLobbyWorldFilterRequest.LobbyFilterType);\n"
                "                            data.ClientObject.Queue(new MediusSetLobbyWorldFilterResponse1()",
            ),
            (
                "                                    ActivePlayerCount = channel.PlayerCount,\n"
                "                                    MaxPlayers = channel.MaxPlayers\n"
                "                                });\n"
                "                            }\n"
                "                            break;",
                "                                    ActivePlayerCount = channel.PlayerCount,\n"
                "                                    MaxPlayers = channel.MaxPlayers\n"
                "                                });\n"
                "                            }\n"
                "                            data.ClientObject.TryQueueUyaHardwareProbe(clientChannel);\n"
                "                            break;",
            ),
            (
                "                            var channels = Program.Manager.GetChannelList(\n"
                "                                data.ClientObject.ApplicationId,\n"
                "                                channelList_ExtraInfoRequest1.PageID,\n"
                "                                channelList_ExtraInfoRequest1.PageSize,\n"
                "                                ChannelType.Lobby);",
                "                            var channels = Program.Manager.GetChannelList(\n"
                "                                data.ClientObject.ApplicationId,\n"
                "                                channelList_ExtraInfoRequest1.PageID,\n"
                "                                channelList_ExtraInfoRequest1.PageSize,\n"
                "                                ChannelType.Lobby,\n"
                "                                data.ClientObject);",
            ),
            (
                "                            var channels = Program.Manager.GetChannelList(\n"
                "                                data.ClientObject.ApplicationId,\n"
                "                                channelList_ExtraInfoRequest.PageID,\n"
                "                                channelList_ExtraInfoRequest.PageSize,\n"
                "                                ChannelType.Lobby);",
                "                            var channels = Program.Manager.GetChannelList(\n"
                "                                data.ClientObject.ApplicationId,\n"
                "                                channelList_ExtraInfoRequest.PageID,\n"
                "                                channelList_ExtraInfoRequest.PageSize,\n"
                "                                ChannelType.Lobby,\n"
                "                                data.ClientObject);",
            ),
            (
                "                                responses[responses.Count - 1].EndOfList = true;\n"
                "                                data.ClientObject.Queue(responses);\n"
                "                            }\n"
                "                            break;",
                "                                responses[responses.Count - 1].EndOfList = true;\n"
                "                                data.ClientObject.Queue(responses);\n"
                "                            }\n"
                "                            data.ClientObject.TryQueueUyaHardwareProbe(clientChannel);\n"
                "                            break;",
            ),
        ),
        "Server.Medius/Medius/Models/Channel.cs": (
            ("        public static int IdCounter = 0;", "        public static int IdCounter = 1;"),
            (
                "        public virtual bool ReadyToDestroy => Type == ChannelType.Game && (_removeChannel || ((Utils.GetHighPrecisionUtcTime() - _timeCreated).TotalSeconds > Program.GetAppSettingsOrDefault(ApplicationId).GameTimeoutSeconds) && GameCount == 0 && Clients.Count == 0);",
                "        public virtual bool ReadyToDestroy => (Type == ChannelType.Game && (_removeChannel || ((Utils.GetHighPrecisionUtcTime() - _timeCreated).TotalSeconds > Program.GetAppSettingsOrDefault(ApplicationId).GameTimeoutSeconds) && GameCount == 0 && Clients.Count == 0)) ||\n"
                "            (ClientObject.IsUyaApp(ApplicationId) && GenericField1 != 0 && GameCount == 0 && Clients.Count == 0 && (Utils.GetHighPrecisionUtcTime() - _timeCreated).TotalSeconds > Program.GetAppSettingsOrDefault(ApplicationId).GameTimeoutSeconds);",
            ),
            (
                "            GenericFieldLevel = request.GenericFieldLevel;\n"
                "        }",
                "            GenericFieldLevel = request.GenericFieldLevel;\n"
                "            if (ClientObject.IsUyaApp(ApplicationId))\n"
                "                Type = ChannelType.Lobby;\n"
                "        }",
            ),
        ),
        "Server.Medius/Medius/MediusManager.cs": (
            (
                "                                        (filters.Count() == 0 || filters.Any(y => y.IsMatch(x))))",
                "                                        (filters.Count() == 0 || filters.All(y => y.IsMatch(x))))",
            ),
            (
                "                        return quickLookup.ChannelIdToChannel.FirstOrDefault(x => x.Value.Name == channelName && appIdsInGroup.Contains(x.Value.ApplicationId)).Value;",
                "                        var found = quickLookup.ChannelIdToChannel.FirstOrDefault(x => x.Value.Name == channelName && appIdsInGroup.Contains(x.Value.ApplicationId)).Value;\n"
                "                        if (found != null)\n"
                "                            return found;",
            ),
            (
                "        public IEnumerable<Channel> GetChannelList(int appId, int pageIndex, int pageSize, ChannelType type)\n"
                "        {\n"
                "            var appIdsInGroup = GetAppIdsInGroup(appId);\n\n"
                "            return _lookupsByAppId\n"
                "                .Where(x => appIdsInGroup.Contains(x.Key))\n"
                "                .SelectMany(x => x.Value.ChannelIdToChannel.Select(x => x.Value))\n"
                "                .Where(x => x.Type == type)\n"
                "                .Skip((pageIndex - 1) * pageSize)\n"
                "                .Take(pageSize);\n"
                "        }",
                "        public IEnumerable<Channel> GetChannelList(int appId, int pageIndex, int pageSize, ChannelType type, ClientObject caller = null)\n"
                "        {\n"
                "            var appIdsInGroup = GetAppIdsInGroup(appId);\n\n"
                "            return _lookupsByAppId\n"
                "                .Where(x => appIdsInGroup.Contains(x.Key))\n"
                "                .SelectMany(x => x.Value.ChannelIdToChannel.Select(x => x.Value))\n"
                "                .Where(x => x.Type == type && (caller == null || !caller.IsUyaPlayer || caller.MatchesUyaChannelFilter(x)))\n"
                "                .Skip((pageIndex - 1) * pageSize)\n"
                "                .Take(pageSize);\n"
                "        }",
            ),
            (
                "        private ConcurrentQueue<ClientObject> _addQueue",
                "        private readonly UyaControl _uyaControl = new UyaControl();\n"
                "        private ConcurrentQueue<ClientObject> _addQueue",
            ),
            (
                "            await TickClients();",
                "            if (_uyaControl.PollDue())\n"
                "            {\n"
                "                var uyaLookups = _lookupsByAppId.Where(pair => ClientObject.IsUyaApp(pair.Key)).Select(pair => pair.Value).ToArray();\n"
                "                _uyaControl.Poll(\n"
                "                    uyaLookups.SelectMany(l => l.SessionKeyToClient.Values),\n"
                "                    uyaLookups.SelectMany(l => l.ChannelIdToChannel.Values),\n"
                "                    uyaLookups.SelectMany(l => l.GameIdToGame.Values));\n"
                "            }\n\n"
                "            await TickClients();",
            ),
            (
                "                    if (!clientKeyPair.Value.IsConnected)",
                "                    var client = clientKeyPair.Value;\n"
                "                    if (client.IsUyaPlayer ? (client.TryExpireUyaSession() || client.IsUyaExpired) : !client.IsConnected)",
            ),
            (
                "                    else if (clientKeyPair.Value.Timedout)",
                "                    else if (!client.IsUyaPlayer && client.Timedout)",
            ),
            (
                "        private async Task TickClients()\n"
                "        {\n"
                "            Queue<(int, string)> clientsToRemove = new Queue<(int, string)>();\n\n"
                "            while (_addQueue.TryDequeue(out var newClient))\n"
                "            {",
                "        private async Task AddPendingClients()\n"
                "        {\n"
                "            while (_addQueue.TryDequeue(out var newClient))\n"
                "            {\n"
                "                if (newClient.IsUyaPlayer && (newClient.TryExpireUyaSession() || newClient.IsUyaExpired))\n"
                "                {\n"
                "                    await newClient.Logout();\n"
                "                    newClient.EndSession();\n"
                "                    continue;\n"
                "                }\n",
            ),
            (
                "            foreach (var quickLookup in _lookupsByAppId)\n"
                "            {\n"
                "                foreach (var clientKeyPair in quickLookup.Value.SessionKeyToClient)",
                "        }\n\n"
                "        private async Task TickClients()\n"
                "        {\n"
                "            Queue<(int, string)> clientsToRemove = new Queue<(int, string)>();\n\n"
                "            foreach (var quickLookup in _lookupsByAppId)\n"
                "            {\n"
                "                foreach (var clientKeyPair in quickLookup.Value.SessionKeyToClient)",
            ),
            (
                "        }\n\n        private void TickDme()",
                "            await AddPendingClients();\n"
                "        }\n\n        private void TickDme()",
            ),
        ),
        "Server.Medius/Medius/MPS.cs": (
            ("data.ClientObject.OnConnected();", "data.ClientObject.OnMediusSocketConnected(clientChannel);"),
            (
                "                        Program.Manager.GetGameByDmeWorldId((data.ClientObject as DMEObject).SessionKey, (int)connectNotification.MediusWorldUID)?.OnMediusServerConnectNotification(connectNotification);",
                "                        var game = Program.Manager.GetGameByDmeWorldId((data.ClientObject as DMEObject).SessionKey, (int)connectNotification.MediusWorldUID);\n"
                "                        if (game != null && ClientObject.IsUyaApp(game.ApplicationId))\n"
                "                            await game.OnMediusServerConnectNotification(connectNotification);\n"
                "                        else\n"
                "                            _ = game?.OnMediusServerConnectNotification(connectNotification);",
            ),
        ),
        "Server.Medius/Medius/Models/ClientObject.cs": (
            ("public class ClientObject", "public partial class ClientObject"),
            (
                "public virtual bool IsConnected => KeepAlive",
                "public virtual bool IsConnected => IsUyaPlayer ? IsUyaConnected : KeepAlive",
            ),
            (
                "            CurrentGame.AddPlayer(this);",
                "            CurrentGame.AddPlayer(this);\n"
                "            if (IsUyaPlayer)\n"
                "                KeepAliveUntilNextConnection();",
            ),
            (
                "                await CurrentGame.RemovePlayer(this);",
                "                OnUyaRelayLeaving();\n"
                "                await CurrentGame.RemovePlayer(this);",
            ),
            (
                "            _keepAliveTime = Common.Utils.GetHighPrecisionUtcTime();",
                "            if (IsUyaPlayer)\n"
                "            {\n"
                "                lock (_uyaSessionLock)\n"
                "                {\n"
                "                    if (!_uyaExpired)\n"
                "                        _keepAliveTime = Common.Utils.GetHighPrecisionUtcTime();\n"
                "                }\n"
                "            }\n"
                "            else\n"
                "                _keepAliveTime = Common.Utils.GetHighPrecisionUtcTime();",
            ),
            (
                "            _hasActiveSession = false;",
                "            if (IsUyaPlayer)\n"
                "            {\n"
                "                lock (_uyaSessionLock)\n"
                "                    _hasActiveSession = false;\n"
                "            }\n"
                "            else\n"
                "                _hasActiveSession = false;",
            ),
        ),
        "Server.Medius/Medius/Models/Game.cs": (
            (
                "            player.InGame = true;",
                "            player.InGame = true;\n"
                "            player.Client.OnUyaRelayConnected(this);",
            ),
        ),
        "Server.Medius/Medius/BaseMediusComponent.cs": (
            (
                "        public virtual async void Start()\n        {\n",
                "        public virtual async void Start()\n        {\n"
                "            byte[] uyaHandoffSecret = null;\n"
                "            if ((this is MAS || this is MLS) && !UyaHandoff.TryLoadSecret(out uyaHandoffSecret))\n"
                "            {\n"
                '                Logger.Error("UYA gateway handoff secret file is invalid; refusing to bind this listener.");\n'
                "                return;\n"
                "            }\n\n",
            ),
            (
                "(channel.RemoteAddress as IPEndPoint).Address.MapToIPv4()",
                "(UyaHandoff.RemoteAddress(channel) as IPEndPoint).Address.MapToIPv4()",
            ),
            (
                "                        pipeline.AddLast(new WriteTimeoutHandler(60 * 15));",
                "                        if (uyaHandoffSecret != null)\n"
                "                            pipeline.AddLast(new UyaHandoff(uyaHandoffSecret));\n"
                "                        pipeline.AddLast(new WriteTimeoutHandler(60 * 15));",
            ),
            (
                "                    while (data.RecvQueue.TryDequeue(out var message))",
                "                    while ((!UyaHandoff.IsAuthenticated(clientChannel) || data.IsBanned == false) &&\n"
                "                        data.RecvQueue.TryDequeue(out var message))",
            ),
            (
                "                            data.RecvQueue.Enqueue(message);\n",
                "                            var client = data.ClientObject;\n"
                "                            if (client != null && !client.OnMediusSocketMessage(channel, message))\n"
                "                                return;\n"
                "                            data.RecvQueue.Enqueue(message);\n",
            ),
            ("                            data.ClientObject?.OnRecv(message);\n", ""),
            (
                "                    data.ClientObject?.OnDisconnected();",
                "                    data.ClientObject?.OnMediusSocketDisconnected(channel);",
            ),
            (
                "                if (d?.ClientObject?.IsLoggedIn == true)",
                "                if (d?.ClientObject?.IsLoggedIn == true && d.ClientObject.OwnsMediusSocket(channel))",
            ),
            (
                "                    // Ignore\n"
                "                    if (data.Ignore)",
                "                    var client = data.ClientObject;\n"
                "                    if (client?.IsUyaPlayer == true &&\n"
                "                        (!client.OwnsMediusSocket(clientChannel) || client.TryExpireUyaSession()))\n"
                "                    {\n"
                "                        data.Ignore = true;\n"
                "                        _ = clientChannel.CloseAsync();\n"
                "                        return;\n"
                "                    }\n\n"
                "                    // Ignore\n"
                "                    if (data.Ignore)",
            ),
            (
                "                            if (!await PassMessageToPlugins(clientChannel, data, message, true) && data.State != ClientState.DISCONNECTED)",
                "                            if (!await PassMessageToPlugins(clientChannel, data, message, true) && data.State != ClientState.DISCONNECTED &&\n"
                "                                (data.ClientObject?.OwnsMediusSocket(clientChannel) ?? true))",
            ),
            (
                "                        if (data.ClientObject != null)\n"
                "                        {\n"
                "                            // Echo",
                "                        if (data.ClientObject?.OwnsMediusSocket(clientChannel) == true)\n"
                "                        {\n"
                "                            // Echo",
            ),
            (
                "        protected async Task<bool> PassMessageToPlugins(",
                '        private static readonly bool TraceUyaMedius = Environment.GetEnvironmentVariable("OPENMEDIUS_UYA_TRACE") == "1";\n\n'
                "        protected async Task<bool> PassMessageToPlugins(",
            ),
            ("            var onMsg = new OnMessageArgs(isIncoming)", TRACE_MESSAGES + "            var onMsg = new OnMessageArgs(isIncoming)"),
        ),
        "RT.Models/Lobby/MediusAccountLoginRequest.cs": (
            ('$"SessionKey:{SessionKey} "', '"SessionKey:[redacted] "'),
            ('$"PASS:{Password}"', '"PASS:[redacted]"'),
        ),
        "RT.Models/Lobby/MediusAccountRegistrationRequest.cs": (
            ('$"SessionKey:{SessionKey} "', '"SessionKey:[redacted] "'),
            ('$"Password:{Password}"', '"Password:[redacted]"'),
        ),
        "RT.Models/RT/RT_MSG_CLIENT_CONNECT_TCP.cs": (
            ('$"SessionKey:{SessionKey}"', '"SessionKey:[redacted]"'),
            ('$"AccessToken:{AccessToken}"', '"AccessToken:[redacted]"'),
        ),
        "RT.Models/Misc/NetConnectionInfo.cs": (
            ('$"SessionKey:{SessionKey} "', '"SessionKey:[redacted] "'),
            ('$"AccessKey:{AccessKey}"', '"AccessKey:[redacted]"'),
        ),
    }

    generated = {
        "Server.Medius/Medius/Models/UyaSession.cs": UYA_SESSION,
        "Server.Medius/Medius/UyaHandoff.cs": UYA_HANDOFF,
        "Server.Common/UyaControlDirectory.cs": UYA_CONTROL_DIRECTORY,
        "Server.Database/UyaMenu.cs": UYA_MENU,
        "Server.Medius/Medius/UyaControl.cs": UYA_CONTROL,
        "Server.Medius/Medius/UyaWebAccounts.cs": UYA_WEB_ACCOUNTS,
    }
    prepared = {}
    for relative, replacements in edits.items():
        path = source / relative
        text = path.read_bytes().decode("utf-8")
        for old, new, *count in replacements:
            if "\r\n" in text:
                old = old.replace("\n", "\r\n")
                new = new.replace("\n", "\r\n")
            if text.count(old) != (count[0] if count else 1):
                raise SystemExit(f"Unexpected source shape in {relative}: {old}")
            text = text.replace(old, new)
        prepared[path] = text
    for relative, text in generated.items():
        path = source / relative
        if path.exists():
            raise SystemExit(f"Unexpected existing source file: {relative}")
        prepared[path] = text
    for path, text in prepared.items():
        path.write_bytes(text.encode("utf-8"))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
