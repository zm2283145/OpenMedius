// PORT-ONLY (checkpoint 134web1): the web admin's one page (online_web_admin.hpp, research/ONLINE_DEPLOY.md §14).
// Self-contained: the CSS and the script are inline (a per-response nonce in the Content-Security-Policy admits them),
// nothing is loaded from elsewhere. Every value from the server goes in with textContent (never as HTML).
#include "online_web_admin.hpp"

namespace omega::online {

namespace {

// Split in pieces: MSVC caps one string literal at 16 KB.
constexpr const char* kHead = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>omega_server admin</title>
<style nonce="{{NONCE}}">
:root{--bg:#f6f7f9;--panel:#fff;--ink:#1b1f24;--mute:#5d6673;--line:#dde1e6;--accent:#1f6feb;--warn:#b54708;--bad:#c4302b;--ok:#1a7f37;--chip:#eef1f5}
@media (prefers-color-scheme:dark){:root{--bg:#0f1216;--panel:#171b21;--ink:#e6e9ed;--mute:#98a2ae;--line:#2a313a;--accent:#4c8dff;--warn:#e3a008;--bad:#ff6b63;--ok:#3fb950;--chip:#222831}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--panel)}
header h1{font-size:16px;margin:0;font-weight:600}
header .tag{font-size:11px;color:var(--mute);border:1px solid var(--line);border-radius:4px;padding:1px 6px;margin-left:6px}
main{max-width:1280px;margin:0 auto;padding:16px;display:grid;gap:16px}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px;min-width:0}
section h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);margin:0 0 10px;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat{border:1px solid var(--line);border-radius:6px;padding:8px 10px}
.stat b{display:block;font-size:20px;font-weight:600;font-variant-numeric:tabular-nums}
.stat span{color:var(--mute);font-size:12px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
th{font-size:12px;color:var(--mute);font-weight:600}
td.wrap{white-space:normal}
.chip{display:inline-block;background:var(--chip);border-radius:4px;padding:0 6px;margin:1px 4px 1px 0;font-size:12px}
.chip.ps2{color:var(--warn)}
.mute{color:var(--mute)}
.empty{color:var(--mute);padding:8px 0}
button{font:inherit;border:1px solid var(--line);background:var(--chip);color:var(--ink);border-radius:5px;padding:3px 9px;cursor:pointer}
button:hover{border-color:var(--accent)}
button.danger{color:var(--bad)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
input,select{font:inherit;border:1px solid var(--line);background:var(--bg);color:var(--ink);border-radius:5px;padding:4px 8px;min-width:0}
textarea{font:inherit;border:1px solid var(--line);background:var(--bg);color:var(--ink);border-radius:5px;padding:6px 8px;width:100%;min-height:92px;resize:vertical}
form.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 8px}
form.row input[type=text]{flex:1 1 220px}
.banner{border-radius:6px;padding:8px 12px;background:var(--chip);border-left:4px solid var(--warn)}
.hidden{display:none!important}
#log{font:12px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px;height:320px;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:0}
#toast{position:fixed;right:16px;bottom:16px;max-width:min(520px,calc(100vw - 32px));background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--ok);border-radius:6px;padding:10px 12px;white-space:pre-wrap;box-shadow:0 4px 18px rgba(0,0,0,.18)}
#toast.bad{border-left-color:var(--bad)}
#login{max-width:380px;margin:12vh auto;padding:0 16px}
#login section{display:grid;gap:10px}
#login label{display:grid;gap:4px;font-size:12px;color:var(--mute)}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px}
@media (max-width:520px){.two{grid-template-columns:1fr}}
.dc-studio{display:grid;grid-template-columns:minmax(340px,1.15fr) minmax(340px,1fr);gap:16px;margin-top:12px;align-items:start}
@media (max-width:920px){.dc-studio{grid-template-columns:1fr}}
.dc-box{border:1px solid var(--line);border-radius:7px;padding:10px 12px;background:var(--bg);margin-bottom:10px}
.dc-box h3{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);margin:0 0 8px;display:flex;justify-content:space-between;align-items:center}
.dc-grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px}
.dc-grid2 label,.dc-lbl{display:grid;gap:3px;font-size:12px;color:var(--mute)}
.dc-checks{display:flex;flex-wrap:wrap;gap:6px 14px;margin:6px 0}
.dc-checks label{display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;user-select:none}
.dc-flist{display:grid;gap:5px;max-height:420px;overflow-y:auto;padding-right:4px}
.dc-frow{display:flex;align-items:center;gap:6px;padding:5px 8px;border:1px solid var(--line);border-radius:5px;background:var(--panel);cursor:grab}
.dc-frow.dragging,.dc-pfield.dragging,.dc-psec.dragging{opacity:.45;border-style:dashed}
.dc-frow.drag-over,.dc-pfield.drag-over,.dc-psec.drag-over{border-color:var(--accent);box-shadow:0 0 0 2px rgba(76,141,255,.35)}
.dc-handle{cursor:grab;color:var(--mute);font-size:15px;line-height:1;user-select:none;padding:0 2px}
.dc-frow input[type=text]{flex:1;min-width:90px;padding:2px 6px;font-size:12px}
.dc-frow .dc-fid{font-size:11px;color:var(--mute);min-width:78px}
.dc-plat-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:6px;margin-top:6px}
.dc-plat-item{display:flex;align-items:center;gap:6px;padding:5px 7px;border:1px solid var(--line);border-radius:5px;background:var(--panel);font-size:12px}
.dc-plat-item input[type=text]{width:92px;padding:2px 5px;font-size:12px}
.dc-plat-ico{width:20px;height:20px;border-radius:3px;object-fit:contain;background:#2b2d31;display:inline-grid;place-items:center;font-size:10px;color:#fff;flex-shrink:0}
.dc-prev-sticky{position:sticky;top:12px}
.dc-discord-chat{background:#313338;color:#dbdee1;border-radius:8px;padding:14px;font-family:"gg sans","Noto Sans","Helvetica Neue",Helvetica,Arial,sans-serif;box-shadow:inset 0 0 0 1px rgba(255,255,255,.06)}
.dc-msg-head{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.dc-bot-av{width:36px;height:36px;border-radius:50%;background:#5865f2;color:#fff;display:grid;place-items:center;font-weight:700;font-size:14px;flex-shrink:0}
.dc-bot-name{font-weight:600;color:#f2f3f5;font-size:15px}
.dc-app-tag{background:#5865f2;color:#fff;font-size:10px;font-weight:700;padding:1px 4px;border-radius:3px;margin-left:5px;vertical-align:middle}
.dc-msg-time{color:#949ba4;font-size:11px;margin-left:6px}
.dc-embed{background:#2b2d31;border-left:4px solid #2ecc71;border-radius:4px;padding:12px 14px;max-width:520px;margin-left:46px;position:relative}
.dc-embed-body{display:grid;grid-template-columns:1fr auto;gap:12px;align-items:start}
.dc-embed-main{min-width:0;display:grid;gap:8px}
.dc-psec{border:1px dashed transparent;border-radius:4px;padding:3px 4px;transition:border-color .12s;cursor:grab;position:relative}
.dc-psec:hover{border-color:rgba(255,255,255,.18)}
.dc-psec-tag{position:absolute;right:4px;top:2px;font-size:10px;color:#949ba4;opacity:0;pointer-events:none}
.dc-psec:hover .dc-psec-tag{opacity:1}
.dc-embed-title{color:#f2f3f5;font-weight:700;font-size:15px;line-height:1.3;word-break:break-word}
.dc-embed-desc{color:#dbdee1;font-size:13px;line-height:1.35;white-space:pre-wrap;word-break:break-word}
.dc-embed-fields{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 12px}
.dc-pfield{min-width:0;border:1px dashed transparent;border-radius:4px;padding:4px 5px;cursor:grab;position:relative;background:rgba(255,255,255,.015)}
.dc-pfield:hover{border-color:rgba(255,255,255,.24);background:rgba(255,255,255,.04)}
.dc-pfield.full{grid-column:1 / -1}
.dc-pf-head{display:flex;align-items:center;justify-content:space-between;gap:4px;margin-bottom:2px}
.dc-pf-name{color:#f2f3f5;font-weight:700;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dc-pf-tools{display:flex;gap:2px;opacity:0;transition:opacity .12s}
.dc-pfield:hover .dc-pf-tools{opacity:1}
.dc-pf-tools button{padding:0 4px;font-size:10px;line-height:1.3;background:#1e1f22;color:#dbdee1;border:1px solid #3f4147;border-radius:3px}
.dc-pf-val{color:#dbdee1;font-size:13px;line-height:1.35;white-space:pre-wrap;word-break:break-word}
.dc-thumb{width:80px;height:110px;border-radius:4px;overflow:visible;background:#1e1f22;border:1px dashed transparent;cursor:grab;display:grid;place-items:center;flex-shrink:0;position:relative}
.dc-thumb:hover{border-color:rgba(255,255,255,.35)}
.dc-thumb img,.dc-banner img{width:100%;height:100%;object-fit:cover;display:block;border-radius:4px;pointer-events:none}
.dc-banner{margin-top:8px;max-height:240px;border-radius:4px;overflow:visible;background:#1e1f22;border:1px dashed transparent;cursor:grab;position:relative}
.dc-resize-grip{position:absolute;right:-4px;bottom:-4px;width:14px;height:14px;background:#5865f2;color:#fff;border-radius:3px;font-size:9px;line-height:14px;text-align:center;cursor:nwse-resize;z-index:15;box-shadow:0 1px 4px rgba(0,0,0,.6);user-select:none}
.dc-free-pin{position:absolute;left:-5px;top:-5px;background:#5865f2;color:#fff;border-radius:3px;font-size:9px;padding:0 3px;line-height:13px;cursor:pointer;z-index:15;opacity:.85}
.dc-free-item{box-shadow:0 2px 8px rgba(0,0,0,.35);border-color:rgba(88,101,242,.45)!important;background:rgba(43,45,49,.92)!important}
.dc-embed-foot{color:#949ba4;font-size:11px;margin-top:8px;padding-top:4px}
.dc-inl-ico{width:15px;height:15px;vertical-align:-2px;margin-right:4px;border-radius:2px;object-fit:contain}
</style>
</head>
)HTML";

constexpr const char* kBody = R"HTML(<body>
<div id="login" class="hidden">
  <section>
    <h2>omega_server admin <span class="mute">(port-only)</span></h2>
    <form id="loginForm" class="row" autocomplete="off">
      <label>Admin / Moderator account (empty = admin token)<input id="lname" type="text" maxlength="31" autocomplete="username"></label>
      <label>Password or admin token<input id="lpass" type="password" maxlength="256" autocomplete="current-password" required></label>
      <label id="ltotpWrap">Authenticator 6-digit MFA code (if enabled)<input id="ltotp" type="text" inputmode="numeric" maxlength="8" autocomplete="one-time-code" placeholder="6-digit code (optional unless MFA is on)"></label>
      <button class="primary" type="submit">Sign in</button>
    </form>
    <div id="lerr" class="mute"></div>
  </section>
</div>
<div id="app" class="hidden">
<header>
  <div><h1 id="title">omega_server<span class="tag">PORT-ONLY admin</span></h1><div class="mute" id="subtitle"></div></div>
  <div><span class="mute" id="who"></span> <button id="mfaToggleBtn" type="button" class="hidden">MFA Security</button> <button id="logout" type="button">Sign out</button></div>
</header>
<main>
  <div id="pending" class="banner hidden"></div>
  <section id="secMfa" class="hidden">
    <h2>Authenticator App MFA (TOTP)</h2>
    <div id="mfaStatusText" class="mute"></div>
    <div id="mfaSetupArea" class="hidden">
      <div class="row"><button type="button" id="mfaGenBtn" class="primary">Generate Authenticator Key</button></div>
      <div id="mfaKeyBox" class="hidden">
        <div class="mute">Scan this QR code in Microsoft Authenticator, Google Authenticator, Authy, 1Password, or Bitwarden (or enter the setup key manually):</div>
        <p><svg viewBox="0 0 49 49" width="196" height="196" shape-rendering="crispEdges" role="img" aria-label="Authenticator QR code"><rect width="49" height="49" fill="#ffffff"/><path id="mfaQrPath" fill="#000000" d=""/></svg></p>
        <p><b id="mfaSecretDisplay"></b></p>
        <div class="mute" id="mfaUriDisplay"></div>
        <form class="row" id="fMfaEnable"><input type="text" id="mfaEnableCode" inputmode="numeric" maxlength="8" placeholder="6-digit code from app" required><button class="primary" type="submit">Verify &amp; Enable MFA</button></form>
      </div>
    </div>
    <form class="row hidden" id="fMfaDisable"><input type="text" id="mfaDisableCode" inputmode="numeric" maxlength="8" placeholder="Current 6-digit MFA code" required><button class="danger" type="submit">Disable MFA</button></form>
  </section>
  <section><h2>Server</h2><div class="stats" id="stats"></div><div class="mute" id="memory"></div></section>
  <section id="secGameModules">
    <h2>Game Modules, Server Pool &amp; Per-Game Maintenance</h2>
    <div class="mute">Manage each supported Medius game independently: put an individual game into Maintenance or Offline without taking down other games, separate user accounts per game, or route a game module to a dedicated server pool node.</div>
    <div class="scroll"><table id="gameModulesTable"></table></div>
    <form class="row" id="fAddGameModule" style="margin-top:8px">
      <input type="text" id="newModId" maxlength="20" placeholder="Module ID (e.g. socom3)" required style="max-width:150px">
      <input type="text" id="newModApps" maxlength="64" placeholder="AppIDs CSV (e.g. 20604)" required style="max-width:170px">
      <input type="text" id="newModTitle" maxlength="80" placeholder="Game Title (e.g. SOCOM 3: U.S. Navy SEALs)" required style="flex:1">
      <button class="primary" type="submit">+ Add Game Module</button>
    </form>
  </section>
  <section id="secDnas"><h2>DNAS service</h2><div id="dnasState" class="mute">unavailable</div><div class="row" id="dnasActions"><button type="button" data-dnas="status">Refresh</button> <button type="button" data-dnas="start">Start</button> <button type="button" data-dnas="stop" class="danger">Stop</button> <button type="button" data-dnas="restart" class="danger">Restart</button></div></section>
  <section id="secDiscord">
    <h2>Discord Live Match Card Webhook &amp; Layout Studio</h2>
    <div id="discordState" class="mute">Not configured. Paste a Discord channel webhook URL to post a live-updating match card whenever a mission is hosted, players join/leave, and when the mission ends.</div>
    <form class="row" id="fDiscord">
      <input type="text" id="discordUrl" maxlength="512" placeholder="Discord webhook URL (discord.com/api/webhooks/...)">
      <button class="primary" type="submit">Save Webhook</button>
      <button type="button" id="discordTestBtn">Send Test Card</button>
      <button type="button" id="discordClearBtn" class="danger">Disable</button>
      <button type="button" id="dcToggleStudioBtn">Hide Card Studio</button>
    </form>
)HTML";

constexpr const char* kBodyDiscord = R"HTML(
    <div id="dcStudio" class="dc-studio">
      <div>
        <div class="dc-box">
          <h3><span>1. Card Header, Game Titles &amp; Cover Art</span><span class="mute">Drag sections in preview</span></h3>
          <div class="dc-checks">
            <label><input type="checkbox" id="dcShowTitleRegion" checked> Show Game Region next to Title</label>
            <label><input type="checkbox" id="dcShowTitlePrefix"> Show Status Prefix in Title</label>
            <label><input type="checkbox" id="dcShowMissionSub" checked> Show Mission under Game Name</label>
            <label><input type="checkbox" id="dcShowTopLogo" checked> Show Top-Right Game Logo</label>
            <label><input type="checkbox" id="dcShowTimestamp" checked> Show Timestamp Footer</label>
            <label><input type="checkbox" id="dcShowRuntimeEnd" checked> Show Session Time when Mission Ends</label>
          </div>
          <div class="dc-grid2">
            <label>Webhook Bot Username (empty = Server Name)<input type="text" id="dcBotUser" maxlength="80" placeholder="Omega Server"></label>
            <label>Logo &amp; Cover Art Placement<select id="dcThumbMode"><option value="right_bottom">Right Side: Logo Top + Game Art Bottom-Right</option><option value="right_both">Right Side: Logo Top + Game Art Middle-Right</option><option value="right">Right Side: Game Art Only (Top-Right)</option><option value="logo_only">Right Side: Logo Only (Top-Right)</option><option value="logo_top_cover_bottom">Top-Right Logo + Bottom-Left Game Art</option><option value="bottom">Bottom Large Cover Art</option><option value="none">Hidden</option></select></label>
            <label>Mission Line Prefix (no space before colon, 1 after)<input type="text" id="dcMissionPrefix" maxlength="64" value="Mission: "></label>
            <label>Section Order (or drag in preview)<select id="dcSectionOrder"><option value="title,subtitle,fields">Game Title -> Mission -> Fields</option><option value="subtitle,title,fields">Mission -> Game Title -> Fields</option><option value="title,fields,subtitle">Game Title -> Fields -> Mission</option><option value="fields,title,subtitle">Fields -> Game Title -> Mission</option></select></label>
            <label style="grid-column:1/-1">Top-Right Game Logo (URL or Upload Image)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcLogoUrl" maxlength="12288" placeholder="Built-in SFOS Logo (paste URL or click Upload)" style="flex:1"><button type="button" id="dcLogoUpBtn">Upload</button><button type="button" id="dcLogoClrBtn">Default</button><input type="file" id="dcLogoFile" accept="image/*" class="hidden"></span></label>
            <label>NTSC-U/C Game Title<input type="text" id="dcTitleUs" maxlength="120"></label>
            <label>NTSC-U/C Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImageUs" maxlength="12288" placeholder="Cover image URL for NTSC-U/C" style="flex:1"><button type="button" id="dcImgUsUpBtn">Upload</button><input type="file" id="dcImgUsFile" accept="image/*" class="hidden"></span></label>
            <label>PAL Game Title<input type="text" id="dcTitlePal" maxlength="120"></label>
            <label>PAL Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImagePal" maxlength="12288" placeholder="Cover image URL for PAL" style="flex:1"><button type="button" id="dcImgPalUpBtn">Upload</button><input type="file" id="dcImgPalFile" accept="image/*" class="hidden"></span></label>
            <label>NTSC-J Game Title<input type="text" id="dcTitleJp" maxlength="120"></label>
            <label>NTSC-J Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImageJp" maxlength="12288" placeholder="Cover image URL for NTSC-J" style="flex:1"><button type="button" id="dcImgJpUpBtn">Upload</button><input type="file" id="dcImgJpFile" accept="image/*" class="hidden"></span></label>
          </div>
        </div>
        <div class="dc-box">
          <h3><span>2. Match Status Badges &amp; Icons</span><span class="mute">Loadout vs In-Match</span></h3>
          <div class="dc-grid2">
            <label>Open to Join (in Loadout)<input type="text" id="dcStatusOpen" maxlength="80"></label>
            <label>Full (in Loadout, not started)<input type="text" id="dcStatusFull" maxlength="80"></label>
            <label>In Progress (Mission started)<input type="text" id="dcStatusProg" maxlength="80"></label>
            <label>Mission Ended<input type="text" id="dcStatusEnded" maxlength="80"></label>
          </div>
        </div>
        <div class="dc-box">
          <h3><span>3. Host &amp; Player Formatting + Platform Icons</span></h3>
          <div class="dc-grid2">
            <label>Host Label Prefix in Grouped Roster<input type="text" id="dcHostPrefix" maxlength="32" value="Host: "></label>
            <label>Rank Separator (regular dash)<input type="text" id="dcRankSep" maxlength="16" value=" - "></label>
          </div>
          <div class="dc-checks">
            <label><input type="checkbox" id="dcPlCodename" checked> Slot Codenames (Cobra / Python / Viper / Dragon)</label>
            <label><input type="checkbox" id="dcPlHostPfx"> Show "Host:" Prefix on P1</label>
            <label><input type="checkbox" id="dcPlCell"> Inline Cell [Tag] on Player Line</label>
            <label><input type="checkbox" id="dcPlRank" checked> Rank Code (R1..T4)</label>
            <label><input type="checkbox" id="dcPlFullRank"> Full Rank Title (Field Agent..)</label>
            <label><input type="checkbox" id="dcPlPlat"> Show Platform Icon beside Host/Players (Off by default)</label>
            <label><input type="checkbox" id="dcPlKd"> Kills / Deaths (K/D)</label>
            <label><input type="checkbox" id="dcPlAcc"> Efficiency %</label>
            <label><input type="checkbox" id="dcPlDeltas"> Match Stat Deltas on End</label>
          </div>
          <div id="dcPlatIconsWrap">
            <div class="mute" style="font-size:11px;margin-top:4px">Platform Icons (paste a Discord Emoji Link / &lt;:name:id&gt; tag for Discord inline icons, or upload an image for preview):</div>
            <div id="dcPlatList" class="dc-plat-list"></div>
            <div class="row" style="margin-top:6px;gap:6px">
              <input type="text" id="dcNewPlatId" maxlength="24" placeholder="New Platform ID (e.g. steamdeck)" style="max-width:160px">
              <input type="text" id="dcNewPlatLabel" maxlength="32" placeholder="Display Name (e.g. Steam Deck)" style="max-width:170px">
              <input type="text" id="dcNewPlatIcon" maxlength="160" placeholder="Emoji Link / [TAG]" style="flex:1">
              <button type="button" id="dcAddPlatBtn">+ Add Platform</button>
            </div>
          </div>
        </div>
        <div class="dc-box">
          <h3><span>4. All Game &amp; Server Info Checkboxes</span><span class="mute">Check to show · Drag to reorder</span></h3>
          <div id="dcFieldList" class="dc-flist"></div>
        </div>
      </div>
      <div class="dc-prev-sticky">
        <div class="dc-box">
          <h3><span>Live Discord Card Preview</span><span id="dcDirtyBadge" class="chip">Saved</span></h3>
          <div class="row" style="margin-bottom:8px;flex-wrap:wrap">
            <label class="dc-lbl">Preview State<select id="dcPrevState"><option value="open">Open to join (1/4 Loadout)</option><option value="full">Full (4/4 Loadout)</option><option value="progress">In Progress (3/4 Active)</option><option value="ended">Mission Ended</option></select></label>
            <label class="dc-lbl">Game Version<select id="dcPrevRegion"><option value="us">NTSC-U/C</option><option value="pal">PAL</option><option value="jp">NTSC-J</option></select></label>
            <label class="dc-lbl">Mission<select id="dcPrevMission"><option value="0">Carthage 1</option><option value="1">Carthage 2</option><option value="2">Carthage 3</option><option value="3">Belarus 1</option><option value="4">Belarus 2</option><option value="10">Kyrgyzstan</option><option value="11">Yemen 1</option><option value="5">Yemen 2</option><option value="12">Minsk</option><option value="13">Chechnya</option><option value="14">Lorelei</option><option value="6">Tokyo</option><option value="7">Myanmar</option><option value="15">Zurich</option><option value="16">Montenegro</option><option value="8">Ukraine</option><option value="9">Italy</option><option value="17">Training Center</option></select></label>
            <label class="dc-lbl">Join Filter<select id="dcPrevFilter"><option value="0">None</option><option value="1">Contacts Only</option><option value="2">Cell Only (shows Agency Cell)</option></select></label>
          </div>
          <div class="row" style="margin-bottom:6px;flex-wrap:wrap;gap:10px;padding:6px 8px;background:var(--chip);border-radius:5px;border:1px solid var(--line)">
            <label style="display:flex;align-items:center;gap:5px;font-size:12px;font-weight:600;cursor:pointer" title="When checked, dragging snaps items to the 3-column grid. Uncheck to freely drag ANY item anywhere on the card. Turning Grid Lock back on keeps free-placed items where they are unless dragged again."><input type="checkbox" id="dcGridLock" checked> Grid Lock (Snap to Grid)</label>
            <label style="display:flex;align-items:center;gap:5px;font-size:12px;cursor:pointer" title="When unchecked (default), uses crisp live Discord text + dynamic Cover Art sizing. Check to render the entire card as an image so Mobile &amp; PC lock 3 columns identically."><input type="checkbox" id="dcRenderCardImg"> Render Card as Image (Mobile 3-Col Lock)</label>
            <button type="button" id="dcSnapAllBtn" style="padding:2px 7px;font-size:11px" title="Snap all free-placed items back into their grid slots">Snap All to Grid</button>
          </div>
          <div class="row" style="margin-bottom:8px;flex-wrap:wrap;gap:12px;font-size:11px">
            <label style="display:flex;align-items:center;gap:5px;flex:1;min-width:180px">Cover Art Size: <input type="range" id="dcCoverW" min="48" max="260" value="136" style="flex:1"> <span id="dcCoverWVal" class="mono">136x192px</span></label>
            <label style="display:flex;align-items:center;gap:5px;flex:1;min-width:170px">Logo Size: <input type="range" id="dcLogoW" min="48" max="220" value="104" style="flex:1"> <span id="dcLogoWVal" class="mono">104x50px</span></label>
          </div>
          <div class="mute" style="font-size:11px;margin-bottom:8px">Tip: Drag the blue <b>&#x25E2;</b> corner handle on the Cover Art or Logo to resize it. Uncheck <b>Grid Lock</b> to freely drag any item (Title, Mission, Fields, Logo, Cover Art) anywhere on the card.</div>
          <div class="dc-discord-chat">
            <div class="dc-msg-head">
              <div class="dc-bot-av">Ω</div>
              <div><span id="dcPrevBotName" class="dc-bot-name">Omega Server</span><span class="dc-app-tag">APP</span><span class="dc-msg-time">Today at 7:01 PM</span></div>
            </div>
            <div id="dcPrevEmbed" class="dc-embed">
              <div id="dcPrevEmbedBody" class="dc-embed-body">
                <div id="dcPrevMain" class="dc-embed-main"></div>
                <div id="dcPrevThumbWrap"></div>
              </div>
              <div id="dcPrevLowerBody" class="dc-embed-body hidden" style="margin-top:8px;padding-top:8px;border-top:1px solid #383a40">
                <div id="dcPrevLowerMain" class="dc-embed-main"></div>
                <div id="dcPrevLowerThumbWrap"></div>
              </div>
              <div id="dcPrevBannerWrap"></div>
              <div id="dcPrevFoot" class="dc-embed-foot"></div>
            </div>
          </div>
          <div class="row" style="margin-top:10px;justify-content:space-between">
            <div>
              <button type="button" id="dcSaveCardBtn" class="primary">Save Card Layout</button>
              <button type="button" id="dcResetCardBtn" class="danger">Reset to Default</button>
            </div>
            <button type="button" id="dcTestCardBtn2">Send Live Test Card</button>
          </div>
        </div>
      </div>
    </div>
  </section>
  <section>
    <h2>Actions</h2>
    <form class="row" id="fAnnounce"><input type="text" id="announceText" maxlength="200" placeholder="Announcement to every player"><button class="primary" type="submit">Announce</button></form>
    <form class="row" id="fBan"><input type="text" id="banName" maxlength="31" placeholder="Account name"><select id="banMode" title="Ban time mode"><option value="hms" selected>Hours / Min / Sec</option><option value="until">Date Picker</option><option value="indefinite">Indefinite</option></select><span id="banHms"><input type="number" id="banHours" min="0" max="99999" value="24" size="4" title="Hours">h <input type="number" id="banMins" min="0" max="59" value="0" size="2" title="Minutes">m <input type="number" id="banSecs" min="0" max="59" value="0" size="2" title="Seconds">s</span><span id="banUntilWrap" class="hidden"><input type="datetime-local" id="banUntil" step="1" title="Ban return date and time"></span><input type="text" id="banReason" maxlength="160" placeholder="Custom ban message (optional)"><button class="danger" type="submit">Ban</button><button class="danger" type="button" id="banIndefBtn">Indefinite</button></form>
    <form class="row" id="fStop"><select id="stopKind"><option value="shutdown">Shutdown</option><option value="restart">Restart</option></select><input type="text" id="stopSecs" maxlength="8" value="60" size="6" title="seconds, 5m or now"><input type="text" id="stopReason" maxlength="120" placeholder="Reason shown to players (optional)"><button class="danger" type="submit">Schedule</button><button type="button" id="cancelStop">Cancel pending</button></form>
  </section>
  <section id="secPolicy"><h2>Policy texts <span class="mute" id="policyVersion"></span></h2>
    <form id="fUsage"><label>Terms of Use<textarea id="usageEdit" maxlength="8192"></textarea></label><button type="submit">Save Terms of Use</button></form>
    <form id="fPrivacy"><label>Privacy policy (empty skips the page)<textarea id="privacyEdit" maxlength="8192"></textarea></label><button type="submit">Save privacy policy</button></form>
    <h2>Announcements</h2><div id="announcementList"></div>
    <form id="fAnnouncement"><label>Add announcement<textarea id="announcementNew" maxlength="2048"></textarea></label><button type="submit">Add</button> <button type="button" id="clearAnnouncements" class="danger">Clear all</button></form>
  </section>
  <section><h2>Players online</h2><div class="scroll"><table id="players"></table></div><div class="mute">Platform: an original-disc session (SCE-RT) shows as PS2; a real PS2 and PCSX2 send the same bytes, so the server cannot tell them apart. A port client older than 134web1 shows as port (unknown).</div></section>
  <section><h2>Accounts &amp; Staff Roles</h2>
    <form class="row" id="fCreateAcct"><input id="newAcctName" type="text" maxlength="31" placeholder="New account name" required><input id="newAcctPass" type="password" maxlength="64" placeholder="Password (no spaces)" required><select id="newAcctGame" title="Game Scope"><option value="sfos" selected>Game: Syphon Filter OS</option><option value="sfdm">Game: SF Dark Mirror</option><option value="socom2">Game: SOCOM II</option><option value="killzone">Game: Killzone</option><option value="tmho">Game: Twisted Metal HO</option><option value="rcuya">Game: Ratchet UYA</option><option value="all">All Games (Global)</option></select><select id="newAcctRole" title="Account role"><option value="player" selected>Player</option><option value="mod:sfos" class="optGameMod">Game Mod (SFOS)</option><option value="mod:socom2" class="optGameMod">Game Mod (SOCOM II)</option><option value="mod:killzone" class="optGameMod">Game Mod (Killzone)</option><option value="moderator" id="optRoleMod">Global Moderator (All Games)</option><option value="admin" id="optRoleAdmin">Global Admin (Full Server)</option></select><button class="primary" type="submit">Create account</button></form>
    <form class="row" id="accountSearch"><input id="accountQuery" type="text" maxlength="64" placeholder="Search account name"><button type="submit">Search</button></form>
    <div class="scroll"><table id="accountTable"></table></div>
    <div class="row"><button id="accountPrev" type="button">Previous</button> <span id="accountPage" class="mute"></span> <button id="accountNext" type="button">Next</button></div>
  </section>
  <section><h2>Open games</h2><div class="scroll"><table id="games"></table></div></section>
  <div class="two">
    <section><h2>Recent results</h2><div class="scroll"><table id="results"></table></div></section>
    <section><h2>Bans</h2><div class="scroll"><table id="bans"></table></div></section>
  </div>
  <section><h2>Log <span class="mute" id="logstate"></span></h2><pre id="log"></pre></section>
</main>
</div>
<div id="toast" class="hidden"></div>
)HTML";

constexpr const char* kScript = R"HTML(<script nonce="{{NONCE}}">
"use strict";
const $ = (id) => document.getElementById(id);
let csrf = null, myWho = "", myRole = "admin", myAcctId = 0, myMfa = false, pendingMfaSecret = "", logAfter = 0, timer = null, logTimer = null, accountPage = 0, accountQuery = "", accountPages = 0;
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined && text !== null) e.textContent = String(text); if (cls) e.className = cls; return e; }
function dur(s) { s = Number(s) || 0; const d = Math.floor(s / 86400), h = Math.floor(s / 3600) % 24, m = Math.floor(s / 60) % 60; return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "m " + (s % 60) + "s"; }
function when(t) { return t ? new Date(t * 1000).toLocaleString() : "-"; }
function fmtSecret(s) { return String(s || "").replace(/(.{4})/g, "$1 ").trim(); }
function toast(text, bad) { const t = $("toast"); t.textContent = text; t.className = bad ? "bad" : ""; clearTimeout(toast.h); toast.h = setTimeout(() => t.className = "hidden", 6000); }
async function api(path, form) {
  const opt = { credentials: "same-origin", headers: { "X-Omega-Admin": "1" } };
  if (form) { opt.method = "POST"; opt.headers["Content-Type"] = "application/x-www-form-urlencoded"; if (csrf) opt.headers["X-CSRF-Token"] = csrf; opt.body = new URLSearchParams(form).toString(); }
  let j = {};
  try { const r = await fetch(path, opt); try { j = await r.json(); } catch (e) {} j._status = r.status; } catch (e) { j = { _status: 0, error: "the server does not answer" }; }
  return j;
}
function updateMfaUi() {
  const canMfa = myAcctId > 0;
  $("mfaToggleBtn").classList.toggle("hidden", !canMfa);
  $("mfaToggleBtn").textContent = myMfa ? "MFA: Enabled" : "Setup MFA";
  $("mfaStatusText").textContent = myMfa
    ? "Authenticator App MFA is active on your account (" + myWho + ")."
    : "Protect your account (" + myWho + ") with a 6-digit TOTP Authenticator App (Google Authenticator, Microsoft Authenticator, Authy, 1Password).";
  $("mfaSetupArea").classList.toggle("hidden", myMfa);
  $("fMfaDisable").classList.toggle("hidden", !myMfa);
}
function showLogin(msg) { csrf = null; clearInterval(timer); clearInterval(logTimer); $("app").classList.add("hidden"); $("login").classList.remove("hidden"); $("lerr").textContent = msg || ""; }
function showApp(who, role, acctId, mfaEnabled) {
  myWho = who || "";
  myRole = role || "admin";
  myAcctId = Number(acctId) || 0;
  myMfa = Boolean(mfaEnabled);
  const isAdmin = myRole === "admin";
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("who").textContent = "signed in: " + myWho + " (" + myRole + ")";
  $("secGameModules").classList.toggle("hidden", !isAdmin);
  $("secDnas").classList.toggle("hidden", !isAdmin);
  $("secDiscord").classList.toggle("hidden", !isAdmin);
  $("fStop").classList.toggle("hidden", !isAdmin);
  $("secPolicy").classList.toggle("hidden", !isAdmin);
  $("optRoleMod").disabled = !isAdmin;
  $("optRoleAdmin").disabled = !isAdmin;
  for (const o of document.querySelectorAll(".optGameMod")) o.disabled = !isAdmin;
  if (!isAdmin) $("newAcctRole").value = "player";
  updateMfaUi();
  refresh(); loadAccounts(); pollLog(); timer = setInterval(refresh, 3000); logTimer = setInterval(pollLog, 2000);
}
async function act(form, question) {
  if (question && !confirm(question)) return;
  const j = await api("/api/action", form);
  if (j._status === 401) return showLogin("Your session ended. Sign in again.");
  toast(j.output || j.error || ("HTTP " + j._status), !j.ok);
  if (j.ok && form.action === "policy_announcement" && (form.operation === "del" || form.operation === "clear")) $("announcementList").replaceChildren();
  refresh();
  if (form.action === "ban" || form.action === "unban" || form.action === "delete_account" ||
      form.action === "create_account" || form.action === "set_password" || form.action === "set_role" ||
      form.action === "user_game" || form.action === "mod_game" || form.action === "clear_mfa") loadAccounts();
  return j;
}
function table(t, heads, rows, empty) {
  t.replaceChildren();
  if (!rows.length) { const tr = el("tr"); const td = el("td", empty, "empty"); td.colSpan = heads.length; tr.append(td); t.append(tr); return; }
  const h = el("tr"); for (const x of heads) h.append(el("th", x)); t.append(h);
  for (const r of rows) { const tr = el("tr"); for (const c of r) { const td = el("td"); if (c instanceof Node) td.append(c); else td.textContent = c === undefined || c === null ? "" : String(c); tr.append(td); } t.append(tr); }
}
function btn(text, cls, fn) { const b = el("button", text, cls); b.type = "button"; b.addEventListener("click", fn); return b; }
function group(...nodes) { const s = el("span"); for (const n of nodes) { s.append(n, " "); } return s; }
function chip(text) { return el("span", text, "chip" + (String(text).startsWith("PS2") ? " ps2" : "")); }
async function loadAccounts() {
  const requested = accountPage;
  const j = await api("/api/accounts?q=" + encodeURIComponent(accountQuery) + "&page=" + requested + "&limit=25");
  if (j._status === 401) return showLogin("Your session ended. Sign in again.");
  if (j._status !== 200 || requested !== accountPage || j.query !== accountQuery) {
    if (j._status !== 200) $("accountPage").textContent = j.error || ("HTTP " + j._status);
    return;
  }
  accountPages = Math.ceil(j.total / j.limit);
  if (accountPage > 0 && accountPage >= accountPages) { accountPage = Math.max(0, accountPages - 1); return loadAccounts(); }
  table($("accountTable"), ["ID", "Name", "Game / Role / MFA", "Created", "Status", "Reason", ""], j.accounts.map((a) => {
    const modGames = Array.isArray(a.mod_games) ? a.mod_games : [];
    const roleLabel = a.admin ? "global admin" : (a.moderator ? "global mod" : (modGames.length ? ("mod:" + modGames.join(",")) : "player"));
    const roleNodes = [chip("game:" + (a.game_id || "sfos")), chip(roleLabel)];
    if (a.mfa) roleNodes.push(chip("MFA"));
    const actions = [
      a.banned ? btn("Unban", "", () => act({ action: "unban", name: a.name }, "Unban " + a.name + "?")) :
        btn("Ban", "danger", () => { $("banName").value = a.name; $("banReason").focus(); }),
      btn("Set Password", "", () => {
        const pw = prompt("Enter new password for " + a.name + " (1..64 printable characters, no spaces):");
        if (pw) act({ action: "set_password", name: a.name, password: pw });
      })
    ];
    if (myRole === "admin") {
      actions.push(btn("Game Scope", "", () => {
        const g = prompt("Assign " + a.name + " to a game module ID (e.g. sfos, socom2, killzone, or all):", a.game_id || "sfos");
        if (g) act({ action: "user_game", name: a.name, game_id: g.trim() });
      }));
      actions.push(btn("Game Mod", "", () => {
        const g = prompt("Grant per-game Moderator access for " + a.name + " (enter game ID e.g. sfos, socom2, or none to clear):", modGames[0] || "sfos");
        if (g) act({ action: "mod_game", name: a.name, game_id: g.trim() });
      }));
      if (!a.moderator) actions.push(btn("Make Global Mod", "", () => act({ action: "set_role", name: a.name, role: "moderator" }, "Grant Global Moderator role (all games) to " + a.name + "?")));
      if (!a.admin) actions.push(btn("Make Admin", "", () => act({ action: "set_role", name: a.name, role: "admin" }, "Grant full Global Admin role to " + a.name + "?")));
      if (roleLabel !== "player") actions.push(btn("Make Player", "", () => act({ action: "set_role", name: a.name, role: "player" }, "Remove all staff roles from " + a.name + "?")));
      if (a.mfa) actions.push(btn("Clear MFA", "danger", () => act({ action: "clear_mfa", name: a.name }, "Clear Authenticator MFA for " + a.name + "?")));
      actions.push(btn("Delete", "danger", async (event) => {
        const typed = prompt("Delete account " + a.name + " and its stats? This clears contacts and Cell membership. If this account leads a Cell, that Cell is disbanded. Existing recovery backups are retained. Type the exact account name to confirm:");
        if (typed === null) return;
        if (typed !== a.name) { toast("Account name did not match. Nothing deleted.", true); return; }
        const button = event.currentTarget;
        button.disabled = true;
        try { await act({ action: "delete_account", name: a.name, account_id: String(a.id), confirm_name: typed }); }
        finally { button.disabled = false; }
      }));
    }
    return [
      a.id, a.name, group(...roleNodes), when(a.created),
      a.banned ? (a.ban_until === null ? "Banned permanently" : "Banned until " + when(a.ban_until)) : "Active",
      a.banned ? a.ban_reason : "",
      group(...actions)
    ];
  }), "No matching accounts.");
  $("accountPage").textContent = j.total + " matching account(s) | page " + (accountPage + 1) + " of " + Math.max(1, accountPages);
  $("accountPrev").disabled = accountPage === 0;
  $("accountNext").disabled = accountPage + 1 >= accountPages;
}
function syncEditor(area, value) {
  if (area.dataset.serverValue === undefined || area.value === area.dataset.serverValue) area.value = value;
  area.dataset.serverValue = value;
}
function renderPolicy(p) {
  $("policyVersion").textContent = "version " + p.version;
  syncEditor($("usageEdit"), p.usage); syncEditor($("privacyEdit"), p.privacy);
  if ($("discordUrl")) {
    syncEditor($("discordUrl"), p.discord_webhook || "");
    $("discordState").textContent = p.discord_webhook
      ? "Active - each hosted match opens one Discord embed card and updates it in place as players join/leave and when the mission ends."
      : "Not configured. Paste a Discord channel webhook URL to post a live-updating match card whenever a mission is hosted, players join/leave, and when the mission ends.";
  }
  if (p.discord_card) syncDiscordCard(p.discord_card);
  const list = $("announcementList");
  while (list.children.length > p.announcements.length) list.lastChild.remove();
  p.announcements.forEach((value, i) => {
    let row = list.children[i];
    if (!row) {
      row = el("div");
      const area = el("textarea"); area.maxLength = 2048;
      const save = btn("Save", "", () => act({ action: "policy_announcement", operation: "set", index: i + 1, value: area.value }));
      const remove = btn("Delete", "danger", () => act({ action: "policy_announcement", operation: "del", index: i + 1 }, "Delete announcement " + (i + 1) + "?"));
      row.append(el("div", "Announcement " + (i + 1), "mute"), area, save, " ", remove);
      list.append(row);
    }
    syncEditor(row.querySelector("textarea"), value);
  });
}
function render(s) {
  const v = s.server;
  $("title").firstChild.textContent = v.name + " ";
  $("subtitle").textContent = v.version + " | up " + dur(v.uptime_s) + " | mod_policy " + v.mod_policy + " | cheats " + (v.allow_cheats ? "on" : "off");
  const st = $("stats"); st.replaceChildren();
  const add = (n, l) => { const d = el("div", null, "stat"); d.append(el("b", n), el("span", l)); st.append(d); };
  add(v.logged_in, "players logged in"); add(v.connections.total, "connections (" + v.connections.port + " port, " + v.connections.original + " original)");
  add(v.games, "open games"); add(v.accounts, "accounts (" + v.banned + " banned)"); add(s.stats.results, "finished games kept"); add(v.tick.p99_ms.toFixed(2) + " ms", "loop work p99");
  $("memory").textContent = v.memory ? "process: " + v.memory : "";
  renderPolicy(s.policy);
  if ($("gameModulesTable") && Array.isArray(s.game_modules)) {
    table($("gameModulesTable"), ["Module", "Title & AppIDs", "Status", "Activity", "User Scope", "Server Pool", "Actions"],
      s.game_modules.map((gm) => [
        el("b", gm.id),
        group(el("span", gm.name), el("div", gm.regions_label || ("AppIDs: " + (gm.app_ids || []).join(", ")), "mute")),
        chip(gm.status),
        (gm.online_players || 0) + " players / " + (gm.active_matches || 0) + " rooms",
        gm.separate_users ? "Isolated Users" : "Shared Users",
        gm.pool_mode === "remote" ? ("Remote: " + (gm.pool_endpoint || "-")) : "Local Node",
        group(
          gm.status !== "online" ? btn("Set Online", "primary", () => act({ action: "game_module", operation: "set_status", game_id: gm.id, status: "online" })) : "",
          gm.status !== "maintenance" ? btn("Maintenance", "", () => act({ action: "game_module", operation: "set_status", game_id: gm.id, status: "maintenance" }, "Put " + gm.name + " into Maintenance mode (blocks new rooms while keeping other games online)?")) : "",
          gm.status !== "disabled" ? btn("Disable", "danger", () => act({ action: "game_module", operation: "set_status", game_id: gm.id, status: "disabled" }, "Disable " + gm.name + " and close its active rooms without affecting other games?")) : "",
          btn("Drain Rooms", "danger", () => act({ action: "game_module", operation: "drain", game_id: gm.id }, "Close all active rooms in " + gm.name + " only?")),
          btn(gm.separate_users ? "Share Users" : "Isolate Users", "", () => act({ action: "game_module", operation: "set_separate_users", game_id: gm.id, separate_users: gm.separate_users ? "0" : "1" })),
          btn("Pool Node", "", () => {
            const ep = prompt("Enter remote server pool IP:Port for " + gm.name + " (or leave empty for Local Node):", gm.pool_endpoint || "");
            if (ep === null) return;
            act({ action: "game_module", operation: "set_pool", game_id: gm.id, pool_mode: ep.trim() ? "remote" : "local", pool_endpoint: ep.trim() });
          }),
          btn("Discord URL", "", () => {
            const u = prompt("Optional dedicated Discord Webhook URL for " + gm.name + " (leave empty to use default server webhook):", gm.discord_webhook_url || "");
            if (u === null) return;
            act({ action: "game_module", operation: "set_webhook", game_id: gm.id, url: u.trim() });
          })
        )
      ]), "No game modules configured.");
  }
  $("dnasState").textContent = v.dnas || "unavailable";
  for (const b of $("dnasActions").querySelectorAll("button")) b.disabled = !v.dnas || v.dnas === "unavailable";
  const p = $("pending");
  if (v.pending) { p.textContent = "A " + v.pending.kind + " is scheduled in " + v.pending.seconds_left + " s" + (v.pending.reason ? ": " + v.pending.reason : "") + "."; p.classList.remove("hidden"); }
  else p.classList.add("hidden");
  table($("players"), ["Name", "Platform", "Kind", "Address", "Where", "Game", "Connected", ""],
    s.players.map((x) => [
      x.logged_in ? x.name + (x.admin ? " (admin)" : (x.moderator ? " (mod)" : "")) : el("span", "(not logged in)", "mute"),
      group(chip(x.platform), el("span", x.note || (x.os ? "build " + x.build : ""), "mute")),
      x.kind, x.address, (x.region ? x.region + " · " : "") + x.lobby, x.game_display || x.game || "", dur(x.connected_s) + " ago",
      x.logged_in ? group(
        btn("Message", "", () => { const t = prompt("Private message to " + x.name); if (t) act({ action: "message", name: x.name, text: t }); }),
        btn("Kick", "danger", () => { const r = prompt("Kick " + x.name + ": reason (optional)", ""); if (r !== null) act({ action: "kick", name: x.name, reason: r }); }),
        btn("Ban", "danger", () => { $("banName").value = x.name; $("banReason").focus(); })) : ""]),
    "Nobody is connected.");
  table($("games"), ["World", "Name", "Region / Mission / Filter", "Host", "Players", "Age", ""],
    s.games.map((g) => [g.world_id, g.name + (g.password ? " (password)" : ""),
      (g.region ? g.region + " · " : "") + (g.mission_name ? g.mission_name + " / " + (g.filter_name || "-") : (g.mission === null ? (g.name_fields ? "fields " + g.name_fields.join(" / ") : "-") : g.mission + " / " + g.filter)),
      g.host + " (" + g.host_address + ")" + (g.original_host ? " PS2 host" : ""),
      group(...g.players.map((q) => chip(q.name + ": " + q.platform)), el("span", g.players.length + "/" + g.max_players, "mute")),
      dur(g.age_s),
      group(
        btn("HUD Chat (Admin :)", "", () => { const t = prompt("Send Admin : message to game " + g.world_id + " (" + g.name + "):"); if (t) act({ action: "game_chat", world: g.world_id, sender: "Admin", text: t }); }),
        btn("Close", "danger", () => act({ action: "close", world: g.world_id }, "Close game " + g.world_id + " (" + g.name + ")? Its players go back to the lobby.")))]),
    "No open games.");
  table($("results"), ["Ended", "Game", "Host", "Length", "Players"],
    s.results.map((r) => { const c = el("div"); for (const q of r.players) { c.append(el("div", q.name + ": " + q.change)); } return [when(r.ended), (r.game_display || r.game_name) + " (" + r.why + ")", r.host, dur(r.seconds), c]; }),
    "No finished games yet.");
  table($("bans"), ["Account", "Until", "Reason", ""],
    s.bans.map((b) => [b.name, b.until === null ? "permanent" : when(b.until), b.reason, btn("Unban", "", () => act({ action: "unban", name: b.name }, "Unban " + b.name + "?"))]),
    "No bans.");
}
async function refresh() {
  const s = await api("/api/status");
  if (s._status === 401) return showLogin("Your session ended. Sign in again.");
  if (s._status !== 200) { $("subtitle").textContent = s.error || ("HTTP " + s._status); return; }
  render(s);
}
async function pollLog() {
  const j = await api("/api/log?after=" + logAfter);
  if (j._status !== 200) { $("logstate").textContent = "(not updating)"; return; }
  $("logstate").textContent = "";
  const box = $("log"), atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 4;
  for (const l of j.lines) { box.append(l.text + "\n"); logAfter = l.seq; }
  if (j.next > logAfter) logAfter = j.next;
  while (box.childNodes.length > 1500) box.removeChild(box.firstChild);
  if (atEnd) box.scrollTop = box.scrollHeight;
}
$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("lerr").textContent = "Signing in...";
  const j = await api("/api/login", { name: $("lname").value, password: $("lpass").value, totp: $("ltotp").value.trim() });
  if (j.ok) {
    $("lpass").value = "";
    $("ltotp").value = "";
    csrf = j.csrf;
    showApp(j.who, j.role, j.account_id, j.mfa_enabled);
  } else {
    if (!j.mfa_required) $("lpass").value = "";
    else $("ltotp").focus();
    $("lerr").textContent = j.error || ("HTTP " + j._status);
  }
});
$("mfaToggleBtn").addEventListener("click", () => {
  $("secMfa").classList.toggle("hidden");
});
$("mfaGenBtn").addEventListener("click", async () => {
  const j = await api("/api/action", { action: "mfa_setup" });
  if (!j.ok) { toast(j.output || j.error || "MFA setup failed", true); return; }
  pendingMfaSecret = j.output;
  $("mfaQrPath").setAttribute("d", j.qr_path || "");
  $("mfaSecretDisplay").textContent = fmtSecret(pendingMfaSecret);
  $("mfaUriDisplay").textContent = j.uri || ("otpauth://totp/OmegaStrain:" + encodeURIComponent(myWho) + "?secret=" + pendingMfaSecret + "&issuer=OmegaStrain");
  $("mfaKeyBox").classList.remove("hidden");
  $("mfaEnableCode").focus();
});
$("fMfaEnable").addEventListener("submit", async (e) => {
  e.preventDefault();
  const j = await act({ action: "mfa_enable", secret: pendingMfaSecret, code: $("mfaEnableCode").value.trim() });
  if (j && j.ok) {
    myMfa = true;
    pendingMfaSecret = "";
    $("mfaEnableCode").value = "";
    $("mfaKeyBox").classList.add("hidden");
    updateMfaUi();
    loadAccounts();
  }
});
$("fMfaDisable").addEventListener("submit", async (e) => {
  e.preventDefault();
  const j = await act({ action: "mfa_disable", code: $("mfaDisableCode").value.trim() }, "Disable Authenticator App MFA on your account?");
  if (j && j.ok) {
    myMfa = false;
    $("mfaDisableCode").value = "";
    updateMfaUi();
    loadAccounts();
  }
});
$("fCreateAcct").addEventListener("submit", async (e) => {
  e.preventDefault();
  const n = $("newAcctName").value.trim(), p = $("newAcctPass").value, r = $("newAcctRole").value, g = $("newAcctGame").value;
  if (!n || !p) return;
  const j = await act({ action: "create_account", name: n, password: p, role: r, game_id: g });
  if (j && j.ok) { $("newAcctName").value = ""; $("newAcctPass").value = ""; }
});
$("fAddGameModule").addEventListener("submit", async (e) => {
  e.preventDefault();
  const gid = $("newModId").value.trim(), apps = $("newModApps").value.trim(), title = $("newModTitle").value.trim();
  if (!gid || !apps || !title) return;
  const j = await act({ action: "game_module", operation: "add", game_id: gid, app_ids: apps, title });
  if (j && j.ok) { $("newModId").value = ""; $("newModApps").value = ""; $("newModTitle").value = ""; }
});
$("logout").addEventListener("click", async () => { await api("/api/logout", {}); showLogin("Signed out."); });
$("fAnnounce").addEventListener("submit", (e) => { e.preventDefault(); const t = $("announceText").value.trim(); if (t) act({ action: "announce", text: t }, "Send to every player: " + t); $("announceText").value = ""; });
$("banMode").addEventListener("change", () => {
  const m = $("banMode").value;
  $("banHms").classList.toggle("hidden", m !== "hms");
  $("banUntilWrap").classList.toggle("hidden", m !== "until");
});
$("banIndefBtn").addEventListener("click", () => {
  const n = $("banName").value.trim();
  if (n) act({ action: "ban", name: n, duration: "indefinite", reason: $("banReason").value }, "Ban " + n + " indefinitely?");
});
$("fBan").addEventListener("submit", (e) => {
  e.preventDefault();
  const n = $("banName").value.trim(), m = $("banMode").value, r = $("banReason").value;
  if (!n) return;
  if (m === "indefinite") {
    act({ action: "ban", name: n, duration: "indefinite", reason: r }, "Ban " + n + " indefinitely?");
  } else if (m === "until") {
    const t = Date.parse($("banUntil").value);
    if (!Number.isFinite(t)) { toast("Select a return date and time.", true); return; }
    act({ action: "ban", name: n, until: String(Math.floor(t / 1000)), reason: r }, "Ban " + n + " until " + $("banUntil").value + "?");
  } else {
    const h = $("banHours").value.trim() || "0", mi = $("banMins").value.trim() || "0", s = $("banSecs").value.trim() || "0";
    act({ action: "ban", name: n, hours: h, minutes: mi, seconds: s, reason: r }, "Ban " + n + " for " + h + "h " + mi + "m " + s + "s?");
  }
});
$("accountSearch").addEventListener("submit", (e) => { e.preventDefault(); accountQuery = $("accountQuery").value.trim(); accountPage = 0; loadAccounts(); });
$("accountPrev").addEventListener("click", () => { if (accountPage > 0) { --accountPage; loadAccounts(); } });
$("accountNext").addEventListener("click", () => { if (accountPage + 1 < accountPages) { ++accountPage; loadAccounts(); } });
$("fStop").addEventListener("submit", (e) => { e.preventDefault(); const k = $("stopKind").value; act({ action: k, seconds: $("stopSecs").value.trim(), reason: $("stopReason").value }, "Schedule a " + k + " in " + $("stopSecs").value + "? Players are warned."); });
$("cancelStop").addEventListener("click", () => act({ action: "cancel" }));
$("fUsage").addEventListener("submit", (e) => { e.preventDefault(); act({ action: "policy_text", part: "usage", value: $("usageEdit").value }, "Save new Terms of Use? The policy version will increase."); });
$("fPrivacy").addEventListener("submit", (e) => { e.preventDefault(); act({ action: "policy_text", part: "privacy", value: $("privacyEdit").value }, "Save privacy policy? The policy version will increase."); });
$("fAnnouncement").addEventListener("submit", async (e) => { e.preventDefault(); const j = await act({ action: "policy_announcement", operation: "add", value: $("announcementNew").value }); if (j && j.ok) $("announcementNew").value = ""; });
$("clearAnnouncements").addEventListener("click", () => act({ action: "policy_announcement", operation: "clear" }, "Remove all announcements?"));
$("fDiscord").addEventListener("submit", (e) => {
  e.preventDefault();
  const u = $("discordUrl").value.trim();
  if (!u) { toast("Enter a Discord webhook URL.", true); return; }
  act({ action: "discord", operation: "set", url: u });
});
$("discordTestBtn").addEventListener("click", () => act({ action: "discord", operation: "test" }));
$("discordClearBtn").addEventListener("click", async () => {
  const j = await act({ action: "discord", operation: "clear" }, "Disable Discord webhook notifications?");
  if (j && j.ok) $("discordUrl").value = "";
});
for (const b of $("dnasActions").querySelectorAll("button")) b.addEventListener("click", () => {
  const op = b.dataset.dnas;
  act({ action: "dnas", operation: op }, op === "status" ? null : op + " the DNAS service?");
});
)HTML";

constexpr const char* kScriptDiscord1 = R"HTML(
const DC_MISSIONS = {
  0: ["Carthage 1", "7:00", "Carthage, Michigan: Quarantine Zone", 1],
  1: ["Carthage 2", "5:00", "Carthage, Michigan: Warehouse District", 2],
  2: ["Carthage 3", "3:00", "Carthage, Michigan: Carthage Mall", 3],
  3: ["Belarus 1", "13:00", "Mazyr, Belarus: Krivorozhstal Mill", 5],
  4: ["Belarus 2", "7:00", "Mazyr, Belarus: Belaya Vezha", 6],
  5: ["Yemen 2", "15:00", "Sana'a, Yemen: Taherir Palace", 9],
  6: ["Tokyo", "9:00", "Tokyo, Japan: Murakawa Tower", 13],
  7: ["Myanmar", "8:00", "Taguang, Myanmar: Irawaddy Basin", 14],
  8: ["Ukraine", "15:00", "Kiev, Ukraine: Chechen Terrorist Base", 17],
  9: ["Italy", "7:00", "Pescara, Italy: St. Cetteo Square", 4],
  10: ["Kyrgyzstan", "13:00", "Tash, Kumyr, Kyrgystan: Saydahmat's Village", 7],
  11: ["Yemen 1", "18:00", "Sana'a, Yemen: Arms Bazaar", 8],
  12: ["Minsk", "20:00", "Minsk, Belarus: International University", 10],
  13: ["Chechnya", "12:00", "Samashki, Chechnya: Ivankov's Home", 11],
  14: ["Lorelei", "28:00", "North Atlantic: Lorelei Salvage Rig", 12],
  15: ["Zurich", "18:00", "Zurich, Switzerland: Niculescu Funds Tower", 15],
  16: ["Montenegro", "10:00", "Budva, Montenegro: Niculescu's Villa Estate", 16],
  17: ["Training Center", "None", "IPCA European Command: Training Center", 0]
};
const DC_PLATS = [
  ["ps2", "PS2"], ["pcsx2", "PCSX2"], ["ps3", "PS3"],
  ["pc", "PC"], ["linux", "Linux"], ["macos", "macOS"],
  ["xbox", "Xbox"], ["ps5", "PS5"], ["ps4", "PS4"],
  ["vita", "PS Vita"], ["switch", "Switch"], ["switch2", "Switch 2"]
];
let dcState = null, dcServerSpec = "", dcDirty = false, dcDragKind = "", dcDragIdx = -1;

function pctEnc(s) {
  const bytes = new TextEncoder().encode(String(s ?? ""));
  let out = "";
  for (const b of bytes) {
    const c = String.fromCharCode(b);
    if ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || c === "-" || c === "_" || c === ".") out += c;
    else out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
function dcBuildSpec(c) {
  if (!c) return "";
  let out = "";
  const kv = (k, v) => { out += k + "=" + pctEnc(v) + ";"; };
  const kb = (k, v) => { out += k + "=" + (v ? "1" : "0") + ";"; };
  kv("bot_username", c.bot_username);
  kv("title_us", c.title_us); kv("title_pal", c.title_pal); kv("title_jp", c.title_jp);
  kv("image_us", c.image_us); kv("image_pal", c.image_pal); kv("image_jp", c.image_jp);
  kv("logo_url", c.logo_url || "");
  kb("show_title_region", c.show_title_region);
  kb("show_title_status_prefix", c.show_title_status_prefix);
  kb("show_mission_subtitle", c.show_mission_subtitle);
  kb("show_top_logo", c.show_top_logo !== false);
  kv("mission_subtitle_prefix", c.mission_subtitle_prefix);
  kv("thumbnail_mode", c.thumbnail_mode);
  kb("show_timestamp", c.show_timestamp);
  kb("show_runtime_on_end", c.show_runtime_on_end);
  kb("grid_lock", c.grid_lock !== false);
  kb("render_card_image", Boolean(c.render_card_image));
  out += "cover_w=" + (Number(c.cover_w) || 136) + ";cover_h=" + (Number(c.cover_h) || 192)
       + ";logo_w=" + (Number(c.logo_w) || 104) + ";logo_h=" + (Number(c.logo_h) || 50) + ";";
  kv("free_layout", c.free_layout || "");
  kv("section_order", c.section_order);
  kv("status_open", c.status_open); kv("status_full", c.status_full);
  kv("status_in_progress", c.status_in_progress); kv("status_ended", c.status_ended);
  kv("rank_separator", c.rank_separator); kv("host_prefix", c.host_prefix);
  kb("player_show_codename", c.player_show_codename);
  kb("player_show_host_prefix", c.player_show_host_prefix);
  kb("player_show_cell", c.player_show_cell);
  kb("player_show_rank", c.player_show_rank);
  kb("player_show_full_rank", c.player_show_full_rank);
  kb("player_show_platform", c.player_show_platform);
  kb("player_show_kd", c.player_show_kd);
  kb("player_show_accuracy", c.player_show_accuracy);
  kb("player_show_deltas", c.player_show_deltas);
  for (const [k] of DC_PLATS) kv("icon_" + k, c["icon_" + k] || "");
  for (const [k] of DC_PLATS) kv("icon_img_" + k, c["icon_img_" + k] || "");
  for (const ep of (c.extra_platforms || [])) {
    if (!ep || !ep.id) continue;
    out += "plat=" + pctEnc(ep.id) + ":" + pctEnc(ep.label || ep.id) + ":" + pctEnc(ep.icon || "") + ":" + pctEnc(ep.icon_img || "") + ";";
  }
  for (const f of c.fields) {
    out += "field=" + pctEnc(f.id) + ":" + (f.enabled ? "1" : "0") + ":" + (f.inline ? "1" : "0") + ":" + pctEnc(f.label) + ";";
  }
  return out;
}
function dcMarkDirty() {
  if (!dcState) return;
  const cur = dcBuildSpec(dcState);
  dcDirty = (cur !== dcServerSpec);
  const b = $("dcDirtyBadge");
  b.textContent = dcDirty ? "Unsaved changes (previewing)" : "Saved on server";
  b.className = "chip" + (dcDirty ? " ps2" : "");
}
function dcReadInputs() {
  if (!dcState) return;
  dcState.show_title_region = $("dcShowTitleRegion").checked;
  dcState.show_title_status_prefix = $("dcShowTitlePrefix").checked;
  dcState.show_mission_subtitle = $("dcShowMissionSub").checked;
  dcState.show_top_logo = $("dcShowTopLogo").checked;
  dcState.show_timestamp = $("dcShowTimestamp").checked;
  dcState.show_runtime_on_end = $("dcShowRuntimeEnd").checked;
  dcState.grid_lock = $("dcGridLock").checked;
  dcState.render_card_image = $("dcRenderCardImg").checked;
  const cw = Math.max(48, Math.min(280, Number($("dcCoverW").value) || 136));
  if (cw !== dcState.cover_w) {
    dcState.cover_w = cw;
    dcState.cover_h = Math.round(cw * (192 / 136));
  }
  const lw = Math.max(48, Math.min(240, Number($("dcLogoW").value) || 104));
  if (lw !== dcState.logo_w) {
    dcState.logo_w = lw;
    dcState.logo_h = Math.round(lw * (50 / 104));
  }
  $("dcCoverWVal").textContent = (dcState.cover_w || 136) + "x" + (dcState.cover_h || 192) + "px";
  $("dcLogoWVal").textContent = (dcState.logo_w || 104) + "x" + (dcState.logo_h || 50) + "px";
  dcState.bot_username = $("dcBotUser").value;
  dcState.thumbnail_mode = $("dcThumbMode").value;
  dcState.mission_subtitle_prefix = $("dcMissionPrefix").value;
  dcState.section_order = $("dcSectionOrder").value;
  dcState.title_us = $("dcTitleUs").value || "Syphon Filter: The Omega Strain (NTSC-U/C)";
  dcState.title_pal = $("dcTitlePal").value || "Syphon Filter: The Omega Strain (PAL)";
  dcState.title_jp = $("dcTitleJp").value || "Syphon Filter: The Omega Virus (NTSC-J)";
  dcState.image_us = $("dcImageUs").value.trim();
  dcState.image_pal = $("dcImagePal").value.trim();
  dcState.image_jp = $("dcImageJp").value.trim();
  dcState.logo_url = $("dcLogoUrl").value.trim();
  dcState.status_open = $("dcStatusOpen").value || "Open to join";
  dcState.status_full = $("dcStatusFull").value || "Full";
  dcState.status_in_progress = $("dcStatusProg").value || "In Progress";
  dcState.status_ended = $("dcStatusEnded").value || "Ended";
  dcState.host_prefix = $("dcHostPrefix").value;
  dcState.rank_separator = $("dcRankSep").value;
  dcState.player_show_codename = $("dcPlCodename").checked;
  dcState.player_show_host_prefix = $("dcPlHostPfx").checked;
  dcState.player_show_cell = $("dcPlCell").checked;
  dcState.player_show_rank = $("dcPlRank").checked;
  dcState.player_show_full_rank = $("dcPlFullRank").checked;
  dcState.player_show_platform = $("dcPlPlat").checked;
  dcState.player_show_kd = $("dcPlKd").checked;
  dcState.player_show_accuracy = $("dcPlAcc").checked;
  dcState.player_show_deltas = $("dcPlDeltas").checked;
  dcMarkDirty();
  dcRenderPreview();
}
)HTML";

constexpr const char* kScriptDiscord2 = R"HTML(
function dcRenderPlatformConfig() {
  const box = $("dcPlatList");
  box.replaceChildren();
  const makeRow = (k, label, getIco, setIco, getImg, setImg, onDelete) => {
    const item = el("div", null, "dc-plat-item");
    const icoBox = el("span", null, "dc-plat-ico");
    const imgData = getImg();
    const tagVal = getIco();
    let previewUrl = (imgData && imgData.startsWith("data:image/")) ? imgData : "";
    if (!previewUrl && tagVal) {
      const em = tagVal.match(/<a?:[^:>]+:(\d{15,22})>/) || tagVal.match(/\/emojis\/(\d{15,22})/) || tagVal.match(/^(\d{15,22})$/);
      if (em) previewUrl = "https" + "://cdn.discordapp.com/emojis/" + em[1] + ".png";
    }
    if (previewUrl) {
      const im = el("img"); im.src = previewUrl; im.referrerPolicy = "no-referrer"; im.style.width = "18px"; im.style.height = "18px"; im.style.objectFit = "contain";
      icoBox.append(im);
    } else {
      icoBox.textContent = k.toUpperCase().slice(0, 4);
    }
    const nameSpan = el("strong", label);
    nameSpan.style.minWidth = "58px";
    nameSpan.title = "Platform ID: " + k;
    const inp = el("input");
    inp.type = "text"; inp.maxLength = 160; inp.value = tagVal || "";
    inp.title = "Discord emoji link/code (e.g. <:ps2:123>) or text badge";
    inp.addEventListener("input", () => { setIco(inp.value); dcMarkDirty(); dcRenderPreview(); });
    const fileInp = el("input");
    fileInp.type = "file"; fileInp.accept = "image/*"; fileInp.className = "hidden";
    const upBtn = btn("Icon", "", () => fileInp.click());
    upBtn.title = "Upload platform icon image";
    fileInp.addEventListener("change", () => {
      const f = fileInp.files && fileInp.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          const cv = document.createElement("canvas");
          cv.width = 20; cv.height = 20;
          const ctx = cv.getContext("2d");
          ctx.clearRect(0, 0, 20, 20);
          ctx.drawImage(img, 0, 0, 20, 20);
          setImg(cv.toDataURL("image/png"));
          dcRenderPlatformConfig();
          dcMarkDirty();
          dcRenderPreview();
        };
        img.src = String(reader.result || "");
      };
      reader.readAsDataURL(f);
    });
    item.append(icoBox, nameSpan, inp, upBtn, fileInp);
    if (imgData) {
      const clr = btn("x", "danger", () => { setImg(""); dcRenderPlatformConfig(); dcMarkDirty(); dcRenderPreview(); });
      clr.title = "Remove uploaded icon";
      item.append(clr);
    }
    if (onDelete) {
      const del = btn("Del", "danger", onDelete);
      del.title = "Delete custom platform (" + k + ")";
      item.append(del);
    }
    box.append(item);
  };
  for (const [k, label] of DC_PLATS) {
    makeRow(k, label, () => dcState["icon_" + k] || "", (v) => { dcState["icon_" + k] = v; },
            () => dcState["icon_img_" + k] || "", (v) => { dcState["icon_img_" + k] = v; }, null);
  }
  if (!Array.isArray(dcState.extra_platforms)) dcState.extra_platforms = [];
  dcState.extra_platforms.forEach((ep, idx) => {
    makeRow(ep.id, ep.label || ep.id, () => ep.icon || "", (v) => { ep.icon = v; },
            () => ep.icon_img || "", (v) => { ep.icon_img = v; },
            () => { dcState.extra_platforms.splice(idx, 1); dcRenderPlatformConfig(); dcMarkDirty(); dcRenderPreview(); });
  });
}
function dcMoveField(fromIdx, toIdx) {
  if (fromIdx === toIdx || fromIdx < 0 || toIdx < 0 || fromIdx >= dcState.fields.length || toIdx >= dcState.fields.length) return;
  const [moved] = dcState.fields.splice(fromIdx, 1);
  dcState.fields.splice(toIdx, 0, moved);
  dcRenderFieldList();
  dcMarkDirty();
  dcRenderPreview();
}
function dcSwapFields(aIdx, bIdx) {
  if (aIdx === bIdx || aIdx < 0 || bIdx < 0 || aIdx >= dcState.fields.length || bIdx >= dcState.fields.length) return;
  const tmp = dcState.fields[aIdx];
  dcState.fields[aIdx] = dcState.fields[bIdx];
  dcState.fields[bIdx] = tmp;
  dcRenderFieldList();
  dcMarkDirty();
  dcRenderPreview();
}
function dcRenderFieldList() {
  const list = $("dcFieldList");
  list.replaceChildren();
  dcState.fields.forEach((f, idx) => {
    const row = el("div", null, "dc-frow");
    row.draggable = true;
    row.addEventListener("dragstart", (e) => {
      dcDragKind = "field"; dcDragIdx = idx;
      row.classList.add("dragging");
      if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
    });
    row.addEventListener("dragend", () => row.classList.remove("dragging"));
    row.addEventListener("dragover", (e) => {
      if (dcDragKind !== "field") return;
      e.preventDefault();
      row.classList.add("drag-over");
    });
    row.addEventListener("dragleave", () => row.classList.remove("drag-over"));
    row.addEventListener("drop", (e) => {
      e.preventDefault();
      row.classList.remove("drag-over");
      if (dcDragKind === "field") dcMoveField(dcDragIdx, idx);
    });
    const handle = el("span", "\u283F", "dc-handle");
    handle.title = "Drag to reorder";
    const chk = el("input");
    chk.type = "checkbox"; chk.checked = Boolean(f.enabled);
    chk.addEventListener("change", () => { f.enabled = chk.checked; dcMarkDirty(); dcRenderPreview(); });
    const idTag = el("span", f.default_label || f.id, "dc-fid");
    const lbl = el("input");
    lbl.type = "text"; lbl.maxLength = 64; lbl.value = f.label || f.default_label || f.id;
    lbl.title = "Custom field header on Discord card";
    lbl.addEventListener("input", () => { f.label = lbl.value; dcMarkDirty(); dcRenderPreview(); });
    const inlBtn = btn(f.inline ? "1/3 Grid" : "Full Row", "", () => {
      f.inline = !f.inline;
      inlBtn.textContent = f.inline ? "1/3 Grid" : "Full Row";
      dcMarkDirty();
      dcRenderPreview();
    });
    inlBtn.title = "Toggle between 1/3 inline column and full-width row";
    row.append(handle, chk, idTag, lbl, inlBtn);
    list.append(row);
  });
}
)HTML";

constexpr const char* kScriptDiscord3 = R"HTML(
function dcAppendRichText(container, text) {
  const lines = String(text || "").split("\n");
  lines.forEach((line, li) => {
    if (li > 0) container.append(el("br"));
    let s = line;
    const allPlatEntries = DC_PLATS.map(([k]) => [dcState["icon_" + k], dcState["icon_img_" + k]])
      .concat((dcState.extra_platforms || []).map((ep) => [ep.icon, ep.icon_img]));
    for (const [tag, imgData] of allPlatEntries) {
      let icoSrc = (imgData && imgData.startsWith("data:image/")) ? imgData : "";
      if (!icoSrc && tag) {
        const em = tag.match(/<a?:[^:>]+:(\d{15,22})>/) || tag.match(/\/emojis\/(\d{15,22})/) || tag.match(/^(\d{15,22})$/);
        if (em) icoSrc = "https" + "://cdn.discordapp.com/emojis/" + em[1] + ".png";
      }
      if (dcState.player_show_platform && tag && icoSrc && s.includes(tag)) {
        const pos = s.indexOf(tag);
        const before = s.slice(0, pos);
        if (before) container.append(before);
        const im = el("img", null, "dc-inl-ico");
        im.src = icoSrc;
        im.referrerPolicy = "no-referrer";
        container.append(im);
        s = s.slice(pos + tag.length).replace(/^ /, "");
        break;
      }
    }
    const tokenRe = /(\*\*[^*]+\*\*|\*[^*]+\*)/g;
    let last = 0, m;
    while ((m = tokenRe.exec(s)) !== null) {
      if (m.index > last) container.append(s.slice(last, m.index));
      const tok = m[0];
      if (tok.startsWith("**")) container.append(el("strong", tok.slice(2, -2)));
      else container.append(el("em", tok.slice(1, -1)));
      last = tokenRe.lastIndex;
    }
    if (last < s.length) container.append(s.slice(last));
  });
}
function dcMakeFallbackBox(reg) {
  const d = el("div");
  d.style.cssText = "width:100%;height:100%;background:linear-gradient(145deg,#10261b,#1d4b31 55%,#0c1712);display:grid;place-items:center;text-align:center;padding:6px;color:#a8e4c5;font-weight:700;font-size:10px;line-height:1.2;user-select:none";
  d.append(el("div", "PlayStation 2"), el("div", "SYPHON FILTER"), el("div", reg === "jp" ? "OMEGA VIRUS" : "OMEGA STRAIN"), el("div", reg === "pal" ? "PAL" : (reg === "jp" ? "NTSC-J" : "NTSC-U/C")));
  return d;
}
function dcMakeCoverSvg(reg) {
  const url = reg === "pal" ? dcState.image_pal : (reg === "jp" ? dcState.image_jp : dcState.image_us);
  if (!url) return dcMakeFallbackBox(reg);
  const wrap = el("div");
  wrap.style.cssText = "width:100%;height:100%;display:grid;place-items:center;overflow:hidden;border-radius:4px";
  const im = el("img");
  im.src = url;
  im.referrerPolicy = "no-referrer";
  im.style.cssText = "width:100%;height:100%;object-fit:cover;display:block";
  im.onerror = () => { wrap.replaceChildren(dcMakeFallbackBox(reg)); };
  wrap.append(im);
  return wrap;
}
function dcMakeLogoEl() {
  const url = dcState.logo_url || dcState.default_logo || "";
  const wrap = el("div");
  wrap.style.cssText = "width:100%;height:100%;display:grid;place-items:center;overflow:hidden;border-radius:4px;background:#111214;padding:3px";
  if (!url) {
    wrap.append(el("div", "SYPHON FILTER: THE OMEGA STRAIN"));
    return wrap;
  }
  const im = el("img");
  im.src = url;
  im.referrerPolicy = "no-referrer";
  im.style.cssText = "width:100%;height:100%;object-fit:contain;display:block";
  wrap.append(im);
  return wrap;
}
function dcGetFreeMap() {
  const map = {};
  const raw = (dcState && dcState.free_layout) ? String(dcState.free_layout) : "";
  for (const part of raw.split("|")) {
    if (!part) continue;
    const seg = part.split(":");
    const id = seg[0], x = Number(seg[1]), y = Number(seg[2]), w = Number(seg[3]);
    if (id && Number.isFinite(x) && Number.isFinite(y)) {
      map[id] = { x: Math.round(x), y: Math.round(y), w: (Number.isFinite(w) && w > 20) ? Math.round(w) : 0 };
    }
  }
  return map;
}
function dcSetFreeMap(map) {
  const parts = [];
  for (const [id, pos] of Object.entries(map)) {
    if (pos && Number.isFinite(pos.x) && Number.isFinite(pos.y)) {
      parts.push(id + ":" + Math.round(pos.x) + ":" + Math.round(pos.y) + (pos.w ? (":" + Math.round(pos.w)) : ""));
    }
  }
  dcState.free_layout = parts.join("|");
}
function dcAttachResizeGrip(boxEl, rawKind) {
  const kind = (rawKind === "art_cover" || rawKind === "cover") ? "cover" : "logo";
  const grip = el("div", "\u25E2", "dc-resize-grip");
  grip.title = "Drag corner to resize (hold Shift for free aspect ratio)";
  grip.addEventListener("mousedown", (e) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX, startY = e.clientY;
    const startW = boxEl.offsetWidth || (kind === "cover" ? (dcState.cover_w || 136) : (dcState.logo_w || 104));
    const startH = boxEl.offsetHeight || (kind === "cover" ? (dcState.cover_h || 192) : (dcState.logo_h || 50));
    const aspect = startH / Math.max(1, startW);
    const onMove = (ev) => {
      const minW = 48, maxW = kind === "cover" ? 280 : 240;
      const nw = Math.max(minW, Math.min(maxW, Math.round(startW + (ev.clientX - startX))));
      const nh = ev.shiftKey ? Math.max(28, Math.min(360, Math.round(startH + (ev.clientY - startY)))) : Math.round(nw * aspect);
      boxEl.style.width = nw + "px";
      boxEl.style.height = nh + "px";
      if (kind === "cover") {
        dcState.cover_w = nw; dcState.cover_h = nh;
        $("dcCoverW").value = String(nw);
        $("dcCoverWVal").textContent = nw + "x" + nh + "px";
      } else {
        dcState.logo_w = nw; dcState.logo_h = nh;
        $("dcLogoW").value = String(nw);
        $("dcLogoWVal").textContent = nw + "x" + nh + "px";
      }
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      dcMarkDirty();
      dcRenderPreview();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });
  boxEl.append(grip);
}
function dcBindFreeItem(node, itemId, embed) {
  const freeMap = dcGetFreeMap();
  if (freeMap[itemId]) {
    const pin = el("span", "\uD83D\uDCCC", "dc-free-pin");
    pin.title = "Free-placed item (click pin or drag while Grid Lock is ON to snap back to grid)";
    pin.addEventListener("click", (e) => {
      e.stopPropagation();
      const m = dcGetFreeMap();
      delete m[itemId];
      dcSetFreeMap(m);
      dcMarkDirty();
      dcRenderPreview();
    });
    node.append(pin);
    node.classList.add("dc-free-item");
  }
  node.dataset.freeId = itemId;
  if (dcState.grid_lock === false) {
    node.draggable = false;
    node.style.cursor = "move";
    node.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest("button,input,select,.dc-resize-grip,.dc-free-pin")) return;
      e.preventDefault();
      e.stopPropagation();
      const embedRect = embed.getBoundingClientRect();
      const nodeRect = node.getBoundingClientRect();
      const startX = nodeRect.left - embedRect.left;
      const startY = nodeRect.top - embedRect.top;
      const curW = Math.round(nodeRect.width);
      let nx = Math.round(startX), ny = Math.round(startY), moved = false;
      node.style.position = "absolute";
      node.style.left = nx + "px";
      node.style.top = ny + "px";
      if (!itemId.startsWith("art_")) node.style.width = curW + "px";
      node.style.zIndex = "20";
      embed.append(node);
      const onMove = (ev) => {
        const dx = ev.clientX - e.clientX, dy = ev.clientY - e.clientY;
        if (Math.hypot(dx, dy) > 2) moved = true;
        nx = Math.max(4, Math.min(Math.max(60, embed.clientWidth - 36), Math.round(startX + dx)));
        ny = Math.max(4, Math.round(startY + dy));
        node.style.left = nx + "px";
        node.style.top = ny + "px";
        const reqH = ny + node.offsetHeight + 16;
        if (reqH > embed.offsetHeight) embed.style.minHeight = reqH + "px";
      };
      const onUp = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        if (moved) {
          const m = dcGetFreeMap();
          m[itemId] = { x: nx, y: ny, w: itemId.startsWith("art_") ? 0 : curW };
          dcSetFreeMap(m);
          dcMarkDirty();
        }
        dcRenderPreview();
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });
  } else {
    let snappedFromFree = false;
    node.addEventListener("dragstart", () => {
      const m = dcGetFreeMap();
      if (m[itemId]) {
        delete m[itemId];
        dcSetFreeMap(m);
        snappedFromFree = true;
        dcMarkDirty();
      }
    });
    node.addEventListener("dragend", () => {
      if (snappedFromFree) {
        snappedFromFree = false;
        dcRenderPreview();
      }
    });
  }
}
function dcRenderPreview() {
  if (!dcState) return;
  const st = $("dcPrevState").value;
  const reg = $("dcPrevRegion").value;
  const mIdx = Number($("dcPrevMission").value) || 0;
  const fltIdx = Number($("dcPrevFilter").value) || 0;
  const fltNames = ["None", "Contacts Only", "Cell Only"];
  const fltText = fltNames[fltIdx] || "None";
  const mInfo = DC_MISSIONS[mIdx] || ["Carthage 1", "7:00", "Carthage, Michigan: Quarantine Zone", 1];
  const mission = mInfo[0], parTime = mInfo[1], missionLoc = mInfo[2], missionNum = mInfo[3];
  const curPlayers = st === "open" ? 1 : (st === "full" ? 4 : (st === "progress" ? 3 : 2));
  const maxPlayers = 4;
  const ended = (st === "ended");
  $("dcPrevBotName").textContent = dcState.bot_username || "Omega Server";
  const embed = $("dcPrevEmbed");
  embed.style.borderLeftColor = ended ? "#95a5a6" : (st === "open" ? "#2ecc71" : "#e67e22");

  let baseTitle = reg === "pal" ? dcState.title_pal : (reg === "jp" ? dcState.title_jp : dcState.title_us);
  if (!dcState.show_title_region) baseTitle = baseTitle.replace(/\s*\([^)]*\)\s*$/, "");
  const statusBadge = ended ? dcState.status_ended : (st === "progress" ? dcState.status_in_progress : (st === "full" ? dcState.status_full : dcState.status_open));
  const statusPfx = ended ? "\uD83D\uDD34 " : (st === "progress" ? "\uD83D\uDFE1 " : (st === "full" ? "\uD83D\uDFE1 " : "\uD83D\uDFE2 "));
  const fullTitle = (dcState.show_title_status_prefix ? statusPfx : "") + baseTitle;

  let missionLine = "";
  if (dcState.show_mission_subtitle) {
    let pfx = dcState.mission_subtitle_prefix;
    if (pfx.includes("{num}")) pfx = missionNum > 0 ? pfx.replace("{num}", String(missionNum)) : pfx.replace("{num}", "").replace(/\s+/g, " ");
    missionLine = pfx + mission;
  }

  const slotCodenames = ["Cobra", "Python", "Viper", "Dragon"];
  const slotPfx = (sIdx) => {
    if (dcState.player_show_codename && dcState.player_show_host_prefix && sIdx === 0) {
      const hp = String(dcState.host_prefix || "Host").replace(/[:\s]+$/, "") || "Host";
      return slotCodenames[sIdx] + " (" + hp + "): ";
    }
    if (dcState.player_show_codename) return slotCodenames[sIdx] + ": ";
    if (dcState.player_show_host_prefix && sIdx === 0) return dcState.host_prefix || "Host: ";
    return "";
  };

  const fmtAgent = (sIdx, name, cell, rankCode, rankTitle, platKey, kd, acc, delta) => {
    let out = slotPfx(sIdx);
    if (dcState.player_show_platform) {
      const ico = dcState["icon_" + platKey] || "";
      if (ico) out += ico + " ";
    }
    out += "**" + name + "**";
    if (dcState.player_show_cell && cell) out += " [" + cell + "]";
    if (dcState.player_show_rank || dcState.player_show_full_rank) {
      let rp = "";
      if (dcState.player_show_rank) rp = rankCode;
      if (dcState.player_show_full_rank) rp += (rp ? dcState.rank_separator : "") + rankTitle;
      out += dcState.rank_separator + rp;
    }
    if (dcState.player_show_kd) out += " \u00B7 " + kd;
    if (dcState.player_show_accuracy) out += " \u00B7 " + acc;
    if (ended && dcState.player_show_deltas && delta) out += " (" + delta + ")";
    return out;
  };

  const sampleRoster = [
    fmtAgent(0, "Daniel", "IPCA", "T4", "Commander in Chief", "ps2", "142K/18D", "54%", "+12 kills, +45 shots"),
    fmtAgent(1, "Lian", "IPCA", "O3", "Intelligence Officer", "pc", "88K/14D", "49%", "+8 kills, +31 shots"),
    fmtAgent(2, "Gabe", "IPCA", "C6", "Intelligence Operations Commander", "ps5", "210K/22D", "61%", "+15 kills, +52 shots"),
    fmtAgent(3, "Teresa", "IPCA", "R3", "Intelligence Agent", "xbox", "34K/9D", "42%", "+5 kills, +19 shots")
  ].slice(0, curPlayers);

  const hostLine = sampleRoster[0];
  const groupedLines = sampleRoster.join("\n");
  const extraLines = sampleRoster.length > 1 ? sampleRoster.slice(1).join("\n") : "None";

  const builtFields = [];
  dcState.fields.forEach((f, idx) => {
    const showField = f.enabled || (f.id === "runtime" && ended && dcState.show_runtime_on_end);
    if (!showField) return;
    const name = f.label || f.default_label || f.id;
    const add = (n, v) => builtFields.push({ id: f.id, name: n, value: v, inline: f.inline, idx });
    if (f.id === "status") add(name, statusBadge);
    else if (f.id === "server_region") add(name, "USA");
    else if (f.id === "filter") add(name, fltText);
    else if (f.id === "par_time") add(name, parTime);
    else if (f.id === "max_agents") add(name, String(maxPlayers));
    else if (f.id === "platform") add(name, "PS2 / PCSX2 / PS3");
    else if (f.id === "agency_cell") { if (fltIdx === 2) add(name, "IPCA"); }
    else if (f.id === "roster") add(name + " (" + curPlayers + "/" + maxPlayers + ")", groupedLines);
    else if (f.id === "mission") add(name, mission);
    else if (f.id === "mission_location") add(name, missionLoc);
    else if (f.id === "game_region") add(name, reg === "pal" ? "PAL (SCES-52033)" : (reg === "jp" ? "NTSC-J (SCKA-20032)" : "NTSC-U/C (SCUS-97264)"));
    else if (f.id === "agents_count") add(name, curPlayers + " / " + maxPlayers);
    else if (f.id === "runtime") add(name, ended ? "3m 1s" : "4m 18s");
    else if (f.id === "host") add(name, hostLine);
    else if (f.id === "players_only") add(name + " (" + curPlayers + "/" + maxPlayers + ")", extraLines);
    else if (f.id === "room_name") add(name, "Daniel");
    else if (f.id === "world_id") add(name, "#1");
    else if (f.id === "password") add(name, "None (Open)");
    else if (f.id === "cheats") add(name, "Disabled");
    else if (f.id === "mod_policy") add(name, "Gameplay");
    else if (f.id === "end_reason") add(name, ended ? "Completed" : "Active");
    else if (f.id === "host_kd") add(name, "142 K / 18 D");
    else if (f.id === "host_accuracy") add(name, "Efficiency 54% | Marksmanship 62%");
    else if (f.id === "host_combat") add(name, "Headshots: 64 | Knife: 19 | Grenades: 12 | Non-Lethal: 28 | Collateral: 0");
    else if (f.id === "host_missions") add(name, "47 completed");
    else if (f.id === "match_deltas") add(name, "**Daniel**: +12 kills, +45 shots\n**Lian**: +8 kills, +31 shots");
  });

  const main = $("dcPrevMain");
  main.replaceChildren();
  const order = (dcState.section_order || "title,subtitle,fields").split(",");
  order.forEach((sec, sIdx) => {
    const secEl = el("div", null, "dc-psec");
    secEl.draggable = true;
    secEl.append(el("span", "\u283F drag section", "dc-psec-tag"));
    secEl.addEventListener("dragstart", (e) => {
      if (dcDragKind === "field") return;
      dcDragKind = "section"; dcDragIdx = sIdx;
      secEl.classList.add("dragging");
      if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
    });
    secEl.addEventListener("dragend", () => { secEl.classList.remove("dragging"); dcDragKind = ""; });
    secEl.addEventListener("dragover", (e) => {
      if (dcDragKind !== "section") return;
      e.preventDefault();
      secEl.classList.add("drag-over");
    });
    secEl.addEventListener("dragleave", () => secEl.classList.remove("drag-over"));
    secEl.addEventListener("drop", (e) => {
      if (dcDragKind !== "section") return;
      e.preventDefault();
      secEl.classList.remove("drag-over");
      const arr = order.slice();
      const [m] = arr.splice(dcDragIdx, 1);
      arr.splice(sIdx, 0, m);
      const joined = arr.join(",");
      dcState.section_order = joined;
      $("dcSectionOrder").value = joined;
      dcMarkDirty();
      dcRenderPreview();
    });
    if (sec === "title") {
      secEl.append(el("div", fullTitle, "dc-embed-title"));
      dcBindFreeItem(secEl, "sec_title", embed);
      main.append(secEl);
    } else if (sec === "subtitle") {
      if (missionLine) {
        const d = el("div", null, "dc-embed-desc");
        dcAppendRichText(d, missionLine);
        secEl.append(d);
        dcBindFreeItem(secEl, "sec_subtitle", embed);
        main.append(secEl);
      }
    } else if (sec === "fields") {
      const grid = el("div", null, "dc-embed-fields");
      let tmode = dcState.thumbnail_mode || "right_bottom";
      if (tmode === "split_logo" || tmode === "bottom_right") tmode = "right_bottom";
      const bottomFullFields = [];
      builtFields.forEach((bf) => {
        const card = el("div", null, "dc-pfield" + (bf.inline ? "" : " full"));
        card.draggable = (dcState.grid_lock !== false);
        card.addEventListener("dragstart", (e) => {
          if (dcState.grid_lock === false) { e.preventDefault(); return; }
          e.stopPropagation();
          dcDragKind = "field"; dcDragIdx = bf.idx;
          card.classList.add("dragging");
          if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
        });
        card.addEventListener("dragend", () => { card.classList.remove("dragging"); dcDragKind = ""; });
        card.addEventListener("dragover", (e) => {
          if (dcDragKind !== "field") return;
          e.preventDefault(); e.stopPropagation();
          card.classList.add("drag-over");
        });
        card.addEventListener("dragleave", () => card.classList.remove("drag-over"));
        card.addEventListener("drop", (e) => {
          if (dcDragKind !== "field") return;
          e.preventDefault(); e.stopPropagation();
          card.classList.remove("drag-over");
          const m = dcGetFreeMap();
          const srcF = dcState.fields[dcDragIdx];
          if (srcF && m["fld_" + srcF.id]) delete m["fld_" + srcF.id];
          if (m["fld_" + bf.id]) delete m["fld_" + bf.id];
          dcSetFreeMap(m);
          dcSwapFields(dcDragIdx, bf.idx);
        });
        const head = el("div", null, "dc-pf-head");
        const nm = el("span", bf.name, "dc-pf-name");
        nm.title = "Double-click to rename field";
        nm.addEventListener("dblclick", () => {
          const targetF = dcState.fields[bf.idx];
          if (!targetF) return;
          const next = prompt("Field header text:", targetF.label || targetF.default_label);
          if (next !== null) { targetF.label = next; dcRenderFieldList(); dcMarkDirty(); dcRenderPreview(); }
        });
        const tools = el("span", null, "dc-pf-tools");
        const wBtn = btn(bf.inline ? "Full" : "1/3", "", (ev) => {
          ev.stopPropagation();
          const targetF = dcState.fields[bf.idx];
          if (targetF) { targetF.inline = !targetF.inline; dcRenderFieldList(); dcMarkDirty(); dcRenderPreview(); }
        });
        const hBtn = btn("x", "", (ev) => {
          ev.stopPropagation();
          const targetF = dcState.fields[bf.idx];
          if (targetF) { targetF.enabled = false; dcRenderFieldList(); dcMarkDirty(); dcRenderPreview(); }
        });
        tools.append(wBtn, hBtn);
        head.append(nm, tools);
        const val = el("div", null, "dc-pf-val");
        dcAppendRichText(val, bf.value);
        card.append(head, val);
        dcBindFreeItem(card, "fld_" + bf.id, embed);
        if (!bf.inline && (tmode === "right_bottom" || tmode === "right_both")) {
          card.classList.remove("full");
          bottomFullFields.push(card);
        } else {
          grid.append(card);
        }
      });
      secEl.append(grid);
      if (bottomFullFields.length > 0) {
        const splitRow = el("div");
        splitRow.style.cssText = "display:grid;grid-template-columns:1fr auto;gap:12px;align-items:start;margin-top:8px";
        const leftCol = el("div");
        leftCol.style.cssText = "display:grid;gap:8px;min-width:0";
        bottomFullFields.forEach((c) => leftCol.append(c));
        const rightArtSlot = el("div");
        rightArtSlot.id = "dcPrevUnderSessionSlot";
        rightArtSlot.style.cssText = "display:flex;justify-content:flex-end;align-items:flex-start";
        splitRow.append(leftCol, rightArtSlot);
        secEl.append(splitRow);
      }
      main.append(secEl);
      $("dcPrevLowerBody").classList.add("hidden");
    }
  });
)HTML";

constexpr const char* kScriptDiscord4 = R"HTML(
  const thumbWrap = $("dcPrevThumbWrap"), bannerWrap = $("dcPrevBannerWrap");
  thumbWrap.replaceChildren(); bannerWrap.replaceChildren();
  thumbWrap.style.cssText = "display:flex;flex-direction:column;align-self:stretch;min-width:86px";
  let tmode = dcState.thumbnail_mode || "right_bottom";
  if (tmode === "split_logo" || tmode === "bottom_right") tmode = "right_bottom";
  const covW = Number(dcState.cover_w) || 136, covH = Number(dcState.cover_h) || 192;
  const logW = Number(dcState.logo_w) || 104, logH = Number(dcState.logo_h) || 50;
  const bindArtDrag = (node, itemId) => {
    node.draggable = (dcState.grid_lock !== false);
    node.style.cursor = (dcState.grid_lock === false) ? "move" : "grab";
    node.addEventListener("dragstart", (e) => {
      if (dcState.grid_lock === false) { e.preventDefault(); return; }
      e.stopPropagation();
      dcDragKind = "art";
      node.classList.add("dragging");
      if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
    });
    node.addEventListener("dragend", () => { node.classList.remove("dragging"); dcDragKind = ""; });
    dcBindFreeItem(node, itemId, embed);
  };
  const makeLogoBox = () => {
    const thLogo = el("div", null, "dc-thumb");
    thLogo.style.cssText = "width:" + logW + "px;height:" + logH + "px";
    thLogo.title = "Drag to move Logo, drag bottom-right corner handle to resize, or click [x] to hide";
    thLogo.append(dcMakeLogoEl());
    const hideBtn = btn("x", "", (ev) => {
      ev.stopPropagation();
      dcState.show_top_logo = false;
      $("dcShowTopLogo").checked = false;
      dcMarkDirty();
      dcRenderPreview();
    });
    hideBtn.title = "Hide Top-Right Game Logo";
    hideBtn.style.cssText = "position:absolute;right:2px;top:2px;padding:0 4px;font-size:9px;line-height:1.2;background:#1e1f22;color:#dbdee1;border:1px solid #3f4147;border-radius:3px;z-index:16";
    thLogo.append(hideBtn);
    dcAttachResizeGrip(thLogo, "logo");
    bindArtDrag(thLogo, "art_logo");
    return thLogo;
  };
  if (tmode === "right_bottom" || tmode === "right_both") {
    if (dcState.show_top_logo !== false) thumbWrap.append(makeLogoBox());
    const thCov = el("div", null, "dc-thumb");
    thCov.style.cssText = "width:" + covW + "px;height:" + covH + "px;border-radius:6px;box-shadow:0 4px 12px rgba(0,0,0,.35)";
    thCov.title = "Game Cover Art (under Session Time). Drag bottom-right corner handle to resize, or uncheck Grid Lock to place anywhere.";
    thCov.append(dcMakeCoverSvg(reg));
    dcAttachResizeGrip(thCov, "art_cover");
    bindArtDrag(thCov, "art_cover");
    const underSlot = $("dcPrevUnderSessionSlot");
    if (underSlot && tmode === "right_bottom") {
      underSlot.append(thCov);
    } else {
      const rowWrap = el("div");
      rowWrap.style.cssText = "display:flex;justify-content:flex-end;width:100%;margin-top:6px";
      rowWrap.append(thCov);
      bannerWrap.append(rowWrap);
    }
  } else if (tmode === "logo_top_cover_bottom" || tmode === "logo_only") {
    if (dcState.show_top_logo !== false) thumbWrap.append(makeLogoBox());
  } else if (tmode === "right") {
    const th = el("div", null, "dc-thumb");
    th.style.cssText = "width:" + covW + "px;height:" + covH + "px";
    th.append(dcMakeCoverSvg(reg));
    dcAttachResizeGrip(th, "cover");
    bindArtDrag(th, "art_cover");
    thumbWrap.append(th);
  }
  if (tmode === "logo_top_cover_bottom" || tmode === "bottom") {
    const bn = el("div", null, "dc-banner");
    bn.style.cssText = "width:" + covW + "px;height:" + covH + "px;margin-top:8px";
    bn.append(dcMakeCoverSvg(reg));
    dcAttachResizeGrip(bn, "cover");
    bindArtDrag(bn, "art_cover");
    bannerWrap.append(bn);
  }
  const foot = $("dcPrevFoot");
  foot.textContent = dcState.show_timestamp ? "Today at 7:01 PM" : "";
  foot.classList.toggle("hidden", !dcState.show_timestamp);

  // Apply saved free-hand positions (even when Grid Lock is turned back ON!):
  embed.style.minHeight = "";
  const freeMap = dcGetFreeMap();
  let maxFreeBottom = 0;
  for (const [fid, pos] of Object.entries(freeMap)) {
    const node = embed.querySelector('[data-free-id="' + fid + '"]');
    if (!node) continue;
    node.style.position = "absolute";
    node.style.left = pos.x + "px";
    node.style.top = pos.y + "px";
    if (pos.w && !fid.startsWith("art_")) node.style.width = pos.w + "px";
    node.style.zIndex = "10";
    embed.append(node);
    const bot = pos.y + (node.offsetHeight || 60) + 16;
    if (bot > maxFreeBottom) maxFreeBottom = bot;
  }
  if (maxFreeBottom > embed.offsetHeight) {
    embed.style.minHeight = maxFreeBottom + "px";
  }
}

function syncDiscordCard(dc) {
  if (dcDirty && dcState) return;
  dcState = JSON.parse(JSON.stringify(dc));
  if (dcState.thumbnail_mode === "split_logo" || dcState.thumbnail_mode === "bottom_right")
    dcState.thumbnail_mode = "right_bottom";
  if (dcState.show_top_logo === undefined) dcState.show_top_logo = true;
  if (dcState.grid_lock === undefined) dcState.grid_lock = true;
  if (dcState.render_card_image === undefined) dcState.render_card_image = false;
  dcState.cover_w = Number(dcState.cover_w) || 136;
  dcState.cover_h = Number(dcState.cover_h) || 192;
  dcState.logo_w = Number(dcState.logo_w) || 104;
  dcState.logo_h = Number(dcState.logo_h) || 50;
  dcState.free_layout = dcState.free_layout || "";
  dcServerSpec = dcBuildSpec(dcState);
  $("dcShowTitleRegion").checked = Boolean(dcState.show_title_region);
  $("dcShowTitlePrefix").checked = Boolean(dcState.show_title_status_prefix);
  $("dcShowMissionSub").checked = Boolean(dcState.show_mission_subtitle);
  $("dcShowTopLogo").checked = dcState.show_top_logo !== false;
  $("dcShowTimestamp").checked = Boolean(dcState.show_timestamp);
  $("dcShowRuntimeEnd").checked = Boolean(dcState.show_runtime_on_end);
  $("dcGridLock").checked = dcState.grid_lock !== false;
  $("dcRenderCardImg").checked = Boolean(dcState.render_card_image);
  $("dcCoverW").value = String(dcState.cover_w);
  $("dcCoverWVal").textContent = dcState.cover_w + "x" + dcState.cover_h + "px";
  $("dcLogoW").value = String(dcState.logo_w);
  $("dcLogoWVal").textContent = dcState.logo_w + "x" + dcState.logo_h + "px";
  $("dcBotUser").value = dcState.bot_username || "";
  $("dcThumbMode").value = dcState.thumbnail_mode || "right_bottom";
  $("dcMissionPrefix").value = dcState.mission_subtitle_prefix ?? "Mission: ";
  $("dcSectionOrder").value = dcState.section_order || "title,subtitle,fields";
  $("dcTitleUs").value = dcState.title_us || "";
  $("dcTitlePal").value = dcState.title_pal || "";
  $("dcTitleJp").value = dcState.title_jp || "";
  $("dcImageUs").value = dcState.image_us || "";
  $("dcImagePal").value = dcState.image_pal || "";
  $("dcImageJp").value = dcState.image_jp || "";
  $("dcLogoUrl").value = dcState.logo_url || "";
  $("dcStatusOpen").value = dcState.status_open || "";
  $("dcStatusFull").value = dcState.status_full || "";
  $("dcStatusProg").value = dcState.status_in_progress || "";
  $("dcStatusEnded").value = dcState.status_ended || "";
  $("dcHostPrefix").value = dcState.host_prefix ?? "Host: ";
  $("dcRankSep").value = dcState.rank_separator ?? " - ";
  $("dcPlCodename").checked = dcState.player_show_codename !== false;
  $("dcPlHostPfx").checked = Boolean(dcState.player_show_host_prefix);
  $("dcPlCell").checked = Boolean(dcState.player_show_cell);
  $("dcPlRank").checked = Boolean(dcState.player_show_rank);
  $("dcPlFullRank").checked = Boolean(dcState.player_show_full_rank);
  $("dcPlPlat").checked = Boolean(dcState.player_show_platform);
  $("dcPlKd").checked = Boolean(dcState.player_show_kd);
  $("dcPlAcc").checked = Boolean(dcState.player_show_accuracy);
  $("dcPlDeltas").checked = Boolean(dcState.player_show_deltas);
  dcRenderPlatformConfig();
  dcRenderFieldList();
  dcMarkDirty();
  dcRenderPreview();
}

function dcBindImgUpload(btnId, fileId, targetInputId, w, h, mime) {
  $(btnId).addEventListener("click", () => $(fileId).click());
  $(fileId).addEventListener("change", () => {
    const f = $(fileId).files && $(fileId).files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const cv = document.createElement("canvas");
        cv.width = w; cv.height = h;
        const ctx = cv.getContext("2d");
        ctx.clearRect(0, 0, w, h);
        ctx.drawImage(img, 0, 0, w, h);
        $(targetInputId).value = cv.toDataURL(mime, 0.78);
        dcReadInputs();
      };
      img.src = String(reader.result || "");
    };
    reader.readAsDataURL(f);
  });
}
dcBindImgUpload("dcLogoUpBtn", "dcLogoFile", "dcLogoUrl", 140, 56, "image/png");
$("dcLogoClrBtn").addEventListener("click", () => { $("dcLogoUrl").value = ""; dcReadInputs(); });
$("dcAddPlatBtn").addEventListener("click", () => {
  if (!dcState) return;
  const rawId = $("dcNewPlatId").value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const label = $("dcNewPlatLabel").value.trim() || rawId.toUpperCase();
  const icon = $("dcNewPlatIcon").value.trim() || ("[" + rawId.toUpperCase() + "]");
  if (!rawId) { toast("Enter a Platform ID (letters/numbers, e.g. steamdeck).", true); return; }
  if (DC_PLATS.some(([k]) => k === rawId) || (dcState.extra_platforms || []).some((ep) => ep.id === rawId)) {
    toast("Platform ID '" + rawId + "' already exists.", true); return;
  }
  if (!Array.isArray(dcState.extra_platforms)) dcState.extra_platforms = [];
  dcState.extra_platforms.push({ id: rawId, label, icon, icon_img: "" });
  $("dcNewPlatId").value = ""; $("dcNewPlatLabel").value = ""; $("dcNewPlatIcon").value = "";
  dcRenderPlatformConfig();
  dcMarkDirty();
  dcRenderPreview();
});
dcBindImgUpload("dcImgUsUpBtn", "dcImgUsFile", "dcImageUs", 84, 118, "image/jpeg");
dcBindImgUpload("dcImgPalUpBtn", "dcImgPalFile", "dcImagePal", 84, 118, "image/jpeg");
dcBindImgUpload("dcImgJpUpBtn", "dcImgJpFile", "dcImageJp", 84, 118, "image/jpeg");

for (const id of ["dcShowTitleRegion","dcShowTitlePrefix","dcShowMissionSub","dcShowTopLogo","dcShowTimestamp","dcShowRuntimeEnd",
                  "dcGridLock","dcRenderCardImg","dcCoverW","dcLogoW",
                  "dcBotUser","dcThumbMode","dcMissionPrefix","dcSectionOrder","dcTitleUs","dcTitlePal","dcTitleJp",
                  "dcImageUs","dcImagePal","dcImageJp","dcLogoUrl","dcStatusOpen","dcStatusFull","dcStatusProg","dcStatusEnded",
                  "dcHostPrefix","dcRankSep","dcPlCodename","dcPlHostPfx","dcPlCell","dcPlRank","dcPlFullRank","dcPlPlat","dcPlKd","dcPlAcc","dcPlDeltas"]) {
  $(id).addEventListener("input", dcReadInputs);
  $(id).addEventListener("change", dcReadInputs);
}
$("dcSnapAllBtn").addEventListener("click", () => {
  if (!dcState) return;
  dcState.free_layout = "";
  dcMarkDirty();
  dcRenderPreview();
});
for (const id of ["dcPrevState","dcPrevRegion","dcPrevMission","dcPrevFilter"]) {
  $(id).addEventListener("change", dcRenderPreview);
}
$("dcToggleStudioBtn").addEventListener("click", () => {
  const hidden = $("dcStudio").classList.toggle("hidden");
  $("dcToggleStudioBtn").textContent = hidden ? "Open Card Studio" : "Hide Card Studio";
});
$("dcSaveCardBtn").addEventListener("click", async () => {
  if (!dcState) return;
  dcReadInputs();
  const spec = dcBuildSpec(dcState);
  dcDirty = false;
  const j = await act({ action: "discord", operation: "set_card", spec });
  if (!j || !j.ok) dcDirty = true;
  dcMarkDirty();
});
$("dcResetCardBtn").addEventListener("click", async () => {
  dcDirty = false;
  await act({ action: "discord", operation: "reset_card" }, "Reset Discord card layout and fields to default?");
});
$("dcTestCardBtn2").addEventListener("click", async () => {
  if (!dcState) return;
  dcReadInputs();
  const spec = dcBuildSpec(dcState);
  dcDirty = false;
  await act({
    action: "discord",
    operation: "test",
    spec,
    preview_state: $("dcPrevState").value,
    preview_region: $("dcPrevRegion").value,
    preview_mission: $("dcPrevMission").value,
    preview_filter: $("dcPrevFilter").value
  });
});
(async () => { const j = await api("/api/session"); if (j.signed_in) { csrf = j.csrf; showApp(j.who, j.role, j.account_id, j.mfa_enabled); } else showLogin(j._status === 200 ? "" : (j.error || "")); })();
</script>
</body>
</html>
)HTML";

}  // namespace

std::string WebAdmin::page(std::string_view nonce) {
    std::string out = std::string(kHead) + kBody + kBodyDiscord + kScript + kScriptDiscord1 + kScriptDiscord2 + kScriptDiscord3 + kScriptDiscord4;
    const std::string mark = "{{NONCE}}";
    for (std::size_t pos = out.find(mark); pos != std::string::npos; pos = out.find(mark, pos + nonce.size()))
        out.replace(pos, mark.size(), nonce);
    return out;
}

}  // namespace omega::online
