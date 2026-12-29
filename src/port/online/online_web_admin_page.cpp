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
<title>OpenMedius | Control Room</title>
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
.module-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:10px;margin:10px 0}
.module-card{border:1px solid var(--line);border-radius:8px;padding:12px;min-width:0}
.module-card h3{margin:0 0 4px;font-size:15px}
.module-card p{margin:6px 0;overflow-wrap:anywhere}
.module-card button{margin:2px 0}
.module-card label{display:block;margin:6px 0}
.module-card input{width:100%}
#nativeModuleCards{display:contents}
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
.dc-studio{display:grid;grid-template-columns:1fr;gap:14px;margin-top:12px;align-items:start}
.dc-opts-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:12px;align-items:start}
.dc-box{border:1px solid var(--line);border-radius:7px;padding:10px 12px;background:var(--bg);margin-bottom:10px}
.dc-opts-grid .dc-box{margin-bottom:0}
.dc-box h3{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);margin:0 0 8px;display:flex;justify-content:space-between;align-items:center}
.dc-grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px}
.dc-grid2 label,.dc-lbl{display:grid;gap:3px;font-size:12px;color:var(--mute)}
.dc-checks{display:flex;flex-wrap:wrap;gap:6px 14px;margin:6px 0}
.dc-checks label{display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;user-select:none}
.dc-flist{display:grid;grid-template-columns:repeat(auto-fill,minmax(285px,1fr));gap:6px}
.dc-frow{display:flex;align-items:center;gap:6px;padding:5px 8px;border:1px solid var(--line);border-radius:5px;background:var(--panel);cursor:grab}
.dc-frow.dragging,.dc-pfield.dragging,.dc-psec.dragging{opacity:.45;border-style:dashed}
.dc-frow.drag-over,.dc-pfield.drag-over,.dc-psec.drag-over{border-color:var(--accent);box-shadow:0 0 0 2px rgba(76,141,255,.35)}
.dc-handle{cursor:grab;color:var(--mute);font-size:15px;line-height:1;user-select:none;padding:0 2px}
.dc-frow input[type=text]{flex:1;min-width:80px;padding:2px 6px;font-size:12px}
.dc-frow .dc-fid{font-size:11px;color:var(--mute);min-width:70px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dc-plat-list{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:6px;margin-top:6px}
.dc-plat-item{display:flex;align-items:center;gap:6px;padding:5px 7px;border:1px solid var(--line);border-radius:5px;background:var(--panel);font-size:12px}
.dc-plat-item input[type=text]{width:92px;padding:2px 5px;font-size:12px}
.dc-plat-ico{width:20px;height:20px;border-radius:3px;object-fit:contain;background:#2b2d31;display:inline-grid;place-items:center;font-size:10px;color:#fff;flex-shrink:0}
.dc-prev-sticky{width:100%}
.dc-discord-chat{background:#313338;color:#dbdee1;border-radius:8px;padding:18px;font-family:"gg sans","Noto Sans","Helvetica Neue",Helvetica,Arial,sans-serif;box-shadow:inset 0 0 0 1px rgba(255,255,255,.06);overflow-x:auto}
.dc-msg-head{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.dc-bot-av{width:36px;height:36px;border-radius:50%;background:#5865f2;color:#fff;display:grid;place-items:center;font-weight:700;font-size:14px;flex-shrink:0}
.dc-bot-name{font-weight:600;color:#f2f3f5;font-size:15px}
.dc-app-tag{background:#5865f2;color:#fff;font-size:10px;font-weight:700;padding:1px 4px;border-radius:3px;margin-left:5px;vertical-align:middle}
.dc-msg-time{color:#949ba4;font-size:11px;margin-left:6px}
.dc-embed{background:#2b2d31;border-left:4px solid #2ecc71;border-radius:4px;padding:14px 16px;max-width:660px;width:100%;margin-left:46px;position:relative}
.dc-embed-body{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:stretch}
.dc-embed-main{min-width:0;display:flex;flex-direction:column;gap:8px}
.dc-psec{border:1px dashed transparent;border-radius:4px;padding:3px 4px;transition:border-color .12s;cursor:grab;position:relative}
.dc-psec:hover{border-color:rgba(255,255,255,.18)}
.dc-psec-tag{position:absolute;right:4px;top:2px;font-size:10px;color:#949ba4;opacity:0;pointer-events:none}
.dc-psec:hover .dc-psec-tag{opacity:1}
.dc-embed-title{color:#f2f3f5;font-weight:700;font-size:15px;line-height:1.3;white-space:nowrap}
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
.dc-discord-chat:has(.dc-sfos){background:#29292d;color:#efeff1}
.dc-dns{margin:0 0 8px 46px;max-width:660px;font-size:16px;user-select:text}
.dc-dns-block{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:4px;padding:6px 10px;border-radius:5px;background:#282939}
.dc-dns-block code{font-size:15px;user-select:all}
.dc-sfos{background:#000000;width:660px;padding:12px 16px 12px 14px}
.dc-sfos .dc-embed-title,.dc-sfos .dc-pf-name{color:#fbfbfb}
.dc-sfos .dc-embed-desc,.dc-sfos .dc-pf-val,.dc-sfos .dc-embed-foot{color:#efeff1}
.dc-sfos .dc-embed-body{gap:16px}
.dc-sfos #dcPrevTopTitle{display:flex;flex-direction:column;gap:6px}
.dc-sfos #dcPrevTopTitle:not(:empty){margin-bottom:8px}
.dc-sfos .dc-psec,.dc-sfos .dc-pfield{padding:0;border:0;background:transparent}
.dc-sfos .dc-psec:hover,.dc-sfos .dc-pfield:hover{outline:1px dashed #ffffff50}
.dc-sfos .dc-pf-tools{position:absolute;right:0;top:0;pointer-events:none}
.dc-sfos .dc-pfield:hover .dc-pf-tools{pointer-events:auto}
.dc-sfos .dc-embed-title{font-size:20px;line-height:28px;white-space:normal}
.dc-sfos .dc-embed-desc,.dc-sfos .dc-pf-val{font-size:17px;line-height:24px}
.dc-sfos .dc-pf-name{font-size:17px;line-height:21px}
.dc-sfos .dc-inl-ico{width:auto;max-width:48px;height:24px;vertical-align:-6px;border-radius:0}
.dc-sfos .dc-free-item{background:#000000!important}
.dc-sfos #dcPrevThumbWrap{padding-top:4px}
:root{color-scheme:dark;--bg:#0a101a;--panel:#121d2a;--ink:#edf4fc;--mute:#a9b9cb;--line:#2d4156;--accent:#85c9ff;--warn:#f4cf82;--bad:#ff9e99;--ok:#9ae4bb;--chip:#1b2c40}
body{background:radial-gradient(ellipse at 75% 0,#19324d,transparent 42rem),var(--bg)}
header{padding:18px max(20px,calc((100vw - 1240px)/2));background:#101926}
header h1{font-size:19px}.eyebrow{color:var(--accent);text-transform:uppercase;letter-spacing:.16em;font-size:11px;font-weight:750;margin:0 0 5px}
main{padding:22px 20px 48px}section{border-radius:12px;padding:16px}
button{padding:6px 11px}button.primary{color:#091929}button:disabled{opacity:.55;cursor:not-allowed}
:focus-visible{outline:2px solid var(--warn);outline-offset:3px}
.control-hero{padding:24px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(120deg,#172940,#101925)}
.control-hero h2{font-size:clamp(24px,4vw,38px);margin:0;line-height:1.12}.control-hero p:last-child{margin-bottom:0}
.portal-nav,.module-tabs{display:flex;gap:8px;flex-wrap:wrap}
.portal-nav button[aria-current=true],.module-tabs button[aria-current=true]{border-color:var(--accent);color:var(--accent)}
.module-grid{gap:14px}.module-card{padding:0;background:var(--bg);overflow:hidden;border-radius:10px}
.module-open{display:block;text-align:left;width:100%;border:0;border-radius:0;background:transparent;padding:16px;min-height:100%;margin:0!important}
.module-open:hover{background:var(--chip)}.module-open:focus-visible{outline-offset:-3px}
.module-card h3{font-size:17px;margin:7px 0}.module-card .module-open span{display:block}
.module-open .module-name{font-size:17px;font-weight:750;margin:7px 0}
.module-open .module-status{display:inline-block;color:var(--accent);font-size:11px;text-transform:uppercase;letter-spacing:.1em}
.module-open .module-metrics{margin:12px 0 8px;font-variant-numeric:tabular-nums}
.module-tabs{margin-top:14px}.module-actions{display:flex;flex-wrap:wrap;gap:8px}
#login section{padding:24px}#login form{display:grid;gap:12px}#login input{width:100%}
@media(max-width:520px){main{padding:14px 12px 32px}header,.control-hero{padding:16px}.dc-embed,.dc-dns{margin-left:0}.dc-grid2{grid-template-columns:1fr}}
</style>
</head>
)HTML";

constexpr const char* kBody = R"HTML(<body>
<div id="login" class="hidden">
  <section>
    <p class="eyebrow">OpenMedius</p><h1>Control Room</h1>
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
  <div><p class="eyebrow">OpenMedius / Control Room</p><h1 id="title">omega_server<span class="tag">Admin</span></h1><div class="mute" id="subtitle"></div></div>
  <div><span class="mute" id="who"></span> <button id="mfaToggleBtn" type="button" class="hidden">MFA Security</button> <button id="logout" type="button">Sign out</button></div>
</header>
<main>
  <div id="pending" class="banner hidden"></div>
  <nav class="portal-nav" aria-label="Control Room"><button id="navModules" type="button" aria-current="true">Game modules</button><button id="navServer" type="button">Server operations</button></nav>
  <div class="control-hero"><p id="viewLabel" class="eyebrow">Operations dashboard</p><h2 id="viewTitle" tabindex="-1">Game modules</h2><p id="viewCopy" class="mute">Select a game to manage its players, rooms, and supported settings.</p>
    <nav id="moduleTabs" class="module-tabs hidden" aria-label="Module workspace"></nav>
  </div>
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
  <section data-server><h2>Native OpenMedius server</h2><div class="stats" id="stats"></div><div class="mute" id="memory"></div></section>
  <section id="secGameModules" data-overview>
    <h2>Game modules</h2>
    <div class="module-grid"><div id="nativeModuleCards"></div>
      <article class="module-card"><button id="openUya" type="button" class="module-open">
        <span id="uyaCardStatus" class="module-status">Online (Native)</span><span class="module-name">Ratchet &amp; Clank: Up Your Arsenal</span>
        <span id="uyaCardCounts" class="module-metrics">Loading activity…</span><span class="mute">PlayStation 2 / Native C++ Medius &amp; DME</span>
      </button></article>
    </div>
    <form class="row" id="fAddGameModule" style="margin-top:8px">
      <input type="text" id="newModId" maxlength="20" placeholder="Module ID (e.g. socom3)" required style="max-width:150px">
      <input type="text" id="newModApps" maxlength="64" placeholder="AppIDs CSV (e.g. 20604)" required style="max-width:170px">
      <input type="text" id="newModTitle" maxlength="80" placeholder="Game Title (e.g. SOCOM 3: U.S. Navy SEALs)" required style="flex:1">
      <button class="primary" type="submit">+ Add Game Module</button>
    </form>
  </section>
  <section id="nativeModuleSettings" class="hidden"><h2>Module configuration</h2><div id="moduleConfig"></div></section>
  <section id="secSfosRegions" class="hidden">
    <h2>SFOS Server Regions &amp; Experimental Sandbox</h2>
    <p class="mute">Enable or disable individual SFOS regions in the in-game Region Select list, or restart/shut down a single region without interrupting players in other regions. Click <b>Manage Fixes…</b> on any region to open the Server Game Fixes window.</p>
    <div class="scroll"><table id="sfosRegionsTable"></table></div>
    <div id="sfosFixesModal" class="hidden" style="position:fixed;inset:0;background:rgba(0,0,0,0.72);z-index:9999;display:flex;align-items:center;justify-content:center;padding:16px">
      <div style="background:var(--panel,#161b22);border:1px solid var(--line,#30363d);border-radius:10px;max-width:720px;width:100%;max-height:86vh;display:flex;flex-direction:column;box-shadow:0 16px 48px rgba(0,0,0,0.6)">
        <div style="display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line,#30363d)">
          <div>
            <h3 id="sfosFixesModalTitle" style="margin:0;font-size:16px">Server Game Fixes</h3>
            <div class="mute" style="font-size:12px;margin-top:3px">Automatically matched to each player's disc build (NTSC-U/C, PAL, NTSC-J/KR), role (Host vs. Client), and active mission.</div>
          </div>
          <button type="button" id="sfosFixesModalClose">Close ✕</button>
        </div>
        <div style="display:flex;align-items:center;gap:8px;padding:10px 18px;border-bottom:1px solid var(--line,#30363d)">
          <input type="search" id="sfosFixesFilter" placeholder="Filter fixes by name, mission, or category…" style="flex:1;margin:0">
          <button type="button" id="sfosFixesEnableAll" class="primary">Enable All</button>
          <button type="button" id="sfosFixesDisableAll" class="danger">Disable All</button>
        </div>
        <div id="sfosFixesModalList" style="padding:14px 18px;overflow-y:auto;display:flex;flex-direction:column;gap:10px"></div>
      </div>
    </div>
  </section>
  <section id="secPolicy" class="hidden"><h2>Omega Strain policies <span class="mute" id="policyVersion"></span></h2>
    <form id="fUsage"><label>EULA / Terms of Use<textarea id="usageEdit" maxlength="8192"></textarea></label><button type="submit">Save EULA</button></form>
    <form id="fPrivacy"><label>Privacy policy (empty skips the page)<textarea id="privacyEdit" maxlength="8192"></textarea></label><button type="submit">Save privacy policy</button></form>
    <h2>Login announcements</h2><div id="announcementList"></div>
    <form id="fAnnouncement"><label>Add announcement<textarea id="announcementNew" maxlength="2048"></textarea></label><button type="submit">Add</button> <button type="button" id="clearAnnouncements" class="danger">Clear all</button></form>
  </section>
  <section id="secSfcoMissions" class="hidden">
    <h2>PSP Syphon Filter missions <span class="mute" id="sfcoMissionCount"></span></h2>
    <p class="mute">Moderate Combat Ops custom missions and Logan's Shadow official missions, curate Featured missions (Account 10 / SCE), and export or import JSON bundles and raw ENCB files.</p>
    <form class="row" id="fSfcoMissionSearch">
      <select id="sfcoMissionGame" title="Game module">
        <option value="sfco" selected>Combat Ops (sfco)</option>
        <option value="sfls">Logan's Shadow (sfls)</option>
      </select>
      <input id="sfcoMissionQuery" type="search" maxlength="64" placeholder="Search ID, name, author, or hash">
      <select id="sfcoMissionFilter" title="Mission filter">
        <option value="all" selected>All missions</option>
        <option value="visible">Visible to players</option>
        <option value="hidden">Hidden</option>
        <option value="flagged">Flagged / reported</option>
        <option value="featured">Featured (Account 10)</option>
      </select>
      <button type="submit">Filter</button>
      <button type="button" id="sfcoMissionRefresh">Refresh</button>
      <button type="button" id="sfcoMissionExportAll">Export all (.json)</button>
    </form>
    <div class="scroll"><table id="sfcoMissionsTable"></table></div>
    <h3>Import mission (.json bundle or raw .encb file)</h3>
    <form class="row" id="fSfcoMissionImport">
      <label>File (.json or .encb)<input id="sfcoImpFile" type="file" accept=".json,.encb,.bin,application/json,application/octet-stream" required></label>
      <label>Name (raw .encb)<input id="sfcoImpName" type="text" maxlength="31" placeholder="Mission name"></label>
      <label>Author<input id="sfcoImpAuthor" type="text" maxlength="15" placeholder="SCE"></label>
      <label>Owner ID<input id="sfcoImpOwner" type="number" min="1" max="2147483647" value="10" size="6" title="10 = Featured / SCE"></label>
      <label>Theme<input id="sfcoImpTheme" type="number" min="0" max="255" value="0" size="4"></label>
      <label>Mode<input id="sfcoImpMode" type="number" min="0" max="15" value="0" size="4"></label>
      <label>Terrain<input id="sfcoImpTerrain" type="number" min="0" max="255" value="1" size="4"></label>
      <label>Hash (optional)<input id="sfcoImpHash" type="text" maxlength="32" placeholder="Auto MD5 if blank"></label>
      <label><input id="sfcoImpFeatured" type="checkbox" checked> Featured (Account 10)</label>
      <label><input id="sfcoImpHidden" type="checkbox"> Start hidden</label>
      <button type="submit" class="primary">Import mission</button>
    </form>
  </section>
  <section id="uyaCard" class="hidden">
        <div id="uyaSummaryHeader">
          <h2>Ratchet &amp; Clank: Up Your Arsenal (Native OpenMedius)</h2>
          <p id="uyaState" class="mute">Native C++ Medius &amp; DME server active…</p>
          <p id="uyaCounts" aria-live="polite"></p>
          <div id="uyaWorkerActions" class="module-actions"></div>
        </div>
        <div id="uyaPlayersSection">
          <h3>Connected players</h3>
          <div class="scroll"><table id="uyaPlayers"></table></div>
          <p id="uyaResetHelp" class="mute hidden">Reset is only for a stale login. Horizon rechecks inactivity before acting; a queued request is not a completed reset.</p>
        </div>
        <div id="uyaMatchesSection" class="hidden">
          <h3>Open matches</h3>
          <div class="scroll"><table id="uyaGames"></table></div>
          <h3 style="margin-top:14px">Cities &amp; custom lobby rooms</h3>
          <div class="scroll"><table id="uyaChannels"></table></div>
        </div>
        <p id="uyaMenuUnavailable" class="mute hidden">Horizon menu settings are unavailable.</p>
        <div id="uyaEditor" class="hidden">
          <h3>UYA EULA and login announcement</h3>
          <p class="mute">Use printable ASCII and line breaks in bodies only. A nonempty title adds one separator byte for the EULA or two for the announcement.</p>
          <form id="fUyaEula"><label>EULA title<input id="uyaEulaTitle" maxlength="255"></label>
            <label>EULA body (255 bytes combined)<textarea id="uyaEulaBody" maxlength="255"></textarea></label>
            <button type="submit">Save UYA EULA</button></form>
          <form id="fUyaAnnouncement"><label>Announcement title<input id="uyaAnnouncementTitle" maxlength="998"></label>
            <label>Announcement body (998 bytes combined)<textarea id="uyaAnnouncementBody" maxlength="998"></textarea></label>
            <button type="submit">Save UYA announcement</button></form>
        </div>
  </section>
  <section id="secDnas" data-server data-admin><h2>DNAS service</h2><div id="dnasState" class="mute">unavailable</div><div class="row" id="dnasActions"><button type="button" data-dnas="status">Refresh</button> <button type="button" data-dnas="start">Start</button> <button type="button" data-dnas="stop" class="danger">Stop</button> <button type="button" id="dnasRestartBtn" data-dnas="restart" class="danger">Restart</button></div></section>
  <section id="secDiscord" class="hidden">
    <h2 id="discordTitle">Discord Match Cards &amp; Layout Studio</h2>
    <div id="discordState" class="mute">Not configured. Add one or more Discord channel webhook URLs to post live-updating match cards to multiple Discord servers whenever a match is hosted, players join/leave, the match starts, and when it ends.</div>
    <div id="discordWebhookList" style="display:grid;gap:6px;margin:8px 0"></div>
    <form class="row" id="fDiscord">
      <input type="text" id="discordUrl" maxlength="512" placeholder="Add Discord webhook URL (discord.com/api/webhooks/...)">
      <button class="primary" type="submit">+ Add Webhook</button>
      <button type="button" id="discordTestBtn">Send Test Card</button>
      <button type="button" id="discordClearBtn" class="danger">Clear All</button>
      <button type="button" id="dcToggleStudioBtn">Hide Card Studio</button>
    </form>
)HTML";

constexpr const char* kBodyDiscord = R"HTML(
    <div id="dcStudio" class="dc-studio">
      <div class="dc-opts-grid">
        <div class="dc-box">
          <h3><span>1. Card Header, Game Titles &amp; Cover Art</span><span class="mute">Drag sections in preview</span></h3>
          <div class="dc-checks">
            <label><input type="checkbox" id="dcShowTitleRegion" checked> Show Game Region next to Title</label>
            <label><input type="checkbox" id="dcShowTitlePrefix"> Show Status Prefix in Title</label>
            <label title="By default the border is green for open, amber for full or in progress, and gray for ended."><input type="checkbox" id="dcAlwaysGreenBorder"> Keep Left Border Green</label>
            <label><input type="checkbox" id="dcShowMissionSub" checked> <span id="dcLblMissionSub">Show Mission under Game Name</span></label>
            <label><input type="checkbox" id="dcShowTopLogo" checked> Show Top-Right Game Logo</label>
            <label><input type="checkbox" id="dcShowTimestamp" checked> Show Timestamp Footer</label>
            <label><input type="checkbox" id="dcShowRuntimeEnd" checked> <span id="dcLblRuntimeEnd">Show Session Duration when Mission Ends</span></label>
          </div>
          <div class="dc-grid2">
            <label>Webhook Bot Username (empty = Server Name)<input type="text" id="dcBotUser" maxlength="80" placeholder="Omega Server"></label>
            <label><span id="dcLblThumbMode">Cover Art Placement</span><select id="dcThumbMode"></select></label>
            <label><span id="dcLblMissionPrefix">Mission Line Prefix (no space before colon, 1 after)</span><input type="text" id="dcMissionPrefix" maxlength="64" value="Mission: "></label>
            <label>Section Order (or drag in preview)<select id="dcSectionOrder"><option value="title,subtitle,fields">Game Title -> Mission -> Fields</option><option value="subtitle,title,fields">Mission -> Game Title -> Fields</option><option value="title,fields,subtitle">Game Title -> Fields -> Mission</option><option value="fields,title,subtitle">Fields -> Game Title -> Mission</option></select></label>
            <label style="grid-column:1/-1">Top-Right Game Logo (URL or Upload Image)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcLogoUrl" maxlength="12288" placeholder="Paste logo URL or click Upload" style="flex:1"><button type="button" id="dcLogoUpBtn">Upload</button><button type="button" id="dcLogoClrBtn">Default</button><input type="file" id="dcLogoFile" accept="image/*" class="hidden"></span></label>
            <label>NTSC-U/C Game Title<input type="text" id="dcTitleUs" maxlength="120"></label>
            <label>NTSC-U/C Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImageUs" maxlength="12288" placeholder="Cover image URL for NTSC-U/C" style="flex:1"><button type="button" id="dcImgUsUpBtn">Upload</button><input type="file" id="dcImgUsFile" accept="image/*" class="hidden"></span></label>
            <label>PAL Game Title<input type="text" id="dcTitlePal" maxlength="120"></label>
            <label>PAL Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImagePal" maxlength="12288" placeholder="Cover image URL for PAL" style="flex:1"><button type="button" id="dcImgPalUpBtn">Upload</button><input type="file" id="dcImgPalFile" accept="image/*" class="hidden"></span></label>
            <label id="dcWrapTitleJp">NTSC-J Game Title<input type="text" id="dcTitleJp" maxlength="120"></label>
            <label id="dcWrapImageJp">NTSC-J Cover Image (URL or Upload)<span class="row" style="gap:4px;margin-top:2px"><input type="text" id="dcImageJp" maxlength="12288" placeholder="Cover image URL for NTSC-J" style="flex:1"><button type="button" id="dcImgJpUpBtn">Upload</button><input type="file" id="dcImgJpFile" accept="image/*" class="hidden"></span></label>
          </div>
        </div>
        <div style="display:grid;gap:12px">
          <div class="dc-box">
            <h3><span>2. Match Status Badges &amp; Icons</span><span id="dcLblStatusSub" class="mute">Loadout vs In-Match</span></h3>
            <div class="dc-grid2">
              <label><span id="dcLblStatusOpen">Open to Join (in Loadout)</span><input type="text" id="dcStatusOpen" maxlength="80"></label>
              <label><span id="dcLblStatusFull">Full (in Loadout, not started)</span><input type="text" id="dcStatusFull" maxlength="80"></label>
              <label><span id="dcLblStatusProg">Playing (Mission started)</span><input type="text" id="dcStatusProg" maxlength="80"></label>
              <label><span id="dcLblStatusEnded">Mission Ended</span><input type="text" id="dcStatusEnded" maxlength="80"></label>
            </div>
          </div>
          <div class="dc-box">
            <h3><span>3. Host &amp; Player Formatting + Platform Icons</span></h3>
            <div class="dc-grid2">
              <label>Host Label Prefix in Grouped Roster<input type="text" id="dcHostPrefix" maxlength="32" value="Host: "></label>
              <label id="dcWrapRankSep">Rank Separator (regular dash)<input type="text" id="dcRankSep" maxlength="16" value=" - "></label>
            </div>
            <div class="dc-checks">
              <label id="dcWrapPlCodename"><input type="checkbox" id="dcPlCodename" checked> Slot Codenames (Cobra / Python / Viper / Dragon)</label>
              <label><input type="checkbox" id="dcPlHostPfx"> Show "Host:" Prefix on P1</label>
              <label><input type="checkbox" id="dcPlCell"> <span id="dcLblPlCell">Inline Cell [Tag] on Player Line</span></label>
              <label id="dcWrapPlRank"><input type="checkbox" id="dcPlRank" checked> Rank Code (R1..T4)</label>
              <label id="dcWrapPlFullRank"><input type="checkbox" id="dcPlFullRank"> Full Rank Title (Field Agent..)</label>
              <label><input type="checkbox" id="dcPlPlat"> Show Platform Icon beside Host/Players</label>
              <label id="dcWrapPlKd"><input type="checkbox" id="dcPlKd"> Kills / Deaths (K/D)</label>
              <label id="dcWrapPlAcc"><input type="checkbox" id="dcPlAcc"> Efficiency %</label>
              <label id="dcWrapPlDeltas"><input type="checkbox" id="dcPlDeltas"> Match Stat Deltas on End</label>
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
        </div>
      </div>
      <div class="dc-box">
        <h3><span>4. All Game &amp; Server Info Checkboxes</span><span class="mute">Check to show · Drag to reorder · Toggle 1/3 Grid vs Full Row</span></h3>
        <div id="dcFieldList" class="dc-flist"></div>
      </div>
      <div class="dc-prev-sticky">
        <div class="dc-box">
          <h3><span>Live Discord Card Preview</span><span id="dcDirtyBadge" class="chip">Saved</span></h3>
          <div class="row" style="margin-bottom:8px;flex-wrap:wrap">
            <label class="dc-lbl">Preview State<select id="dcPrevState"><option value="open">Open to join (1/4 Loadout)</option><option value="full">Full (4/4 Loadout)</option><option value="progress">Playing (3/4 Active)</option><option value="ended">Mission Ended</option></select></label>
            <label class="dc-lbl">Game Version<select id="dcPrevRegion"><option value="us">NTSC-U/C</option><option value="pal">PAL</option><option value="jp">NTSC-J</option></select></label>
            <label class="dc-lbl"><span id="dcLblPrevMission">Mission</span><select id="dcPrevMission"><option value="0">Carthage 1</option><option value="1">Carthage 2</option><option value="2">Carthage 3</option><option value="3">Belarus 1</option><option value="4">Belarus 2</option><option value="10">Kyrgyzstan</option><option value="11">Yemen 1</option><option value="5">Yemen 2</option><option value="12">Minsk</option><option value="13">Chechnya</option><option value="14">Lorelei</option><option value="6">Tokyo</option><option value="7">Myanmar</option><option value="15">Zurich</option><option value="16">Montenegro</option><option value="8">Ukraine</option><option value="9">Italy</option><option value="17">Training Center</option></select></label>
            <label class="dc-lbl"><span id="dcLblPrevFilter">Join Filter</span><select id="dcPrevFilter"><option value="0">None</option><option value="1">Contacts Only</option><option value="2">Cell Only (shows Agency Cell)</option></select></label>
          </div>
          <div class="row" style="margin-bottom:6px;flex-wrap:wrap;gap:10px;padding:6px 8px;background:var(--chip);border-radius:5px;border:1px solid var(--line)">
            <label style="display:flex;align-items:center;gap:5px;font-size:12px;font-weight:600;cursor:pointer" title="When checked, dragging snaps items to the 3-column grid. Uncheck to freely drag ANY item anywhere on the card. Turning Grid Lock back on keeps free-placed items where they are unless dragged again."><input type="checkbox" id="dcGridLock" checked> Grid Lock (Snap to Grid)</label>
            <label style="display:flex;align-items:center;gap:5px;font-size:12px;cursor:pointer" title="Wide layouts always render as images. For other layouts, check to keep three columns on mobile and desktop."><input type="checkbox" id="dcRenderCardImg"> Render Card as Image (Mobile 3-Col Lock)</label>
            <button type="button" id="dcSnapAllBtn" style="padding:2px 7px;font-size:11px" title="Snap all free-placed items back into their grid slots">Snap All to Grid</button>
          </div>
          <div class="row" style="margin-bottom:8px;flex-wrap:wrap;gap:12px;font-size:11px">
            <label style="display:flex;align-items:center;gap:5px;flex:1;min-width:180px">Cover Art Size: <input type="range" id="dcCoverW" min="48" max="260" value="136" style="flex:1"> <span id="dcCoverWVal" class="mono">136x192px</span></label>
            <label style="display:flex;align-items:center;gap:5px;flex:1;min-width:170px">Logo Size: <input type="range" id="dcLogoW" min="48" max="220" value="104" style="flex:1"> <span id="dcLogoWVal" class="mono">104x50px</span></label>
          </div>
          <div class="mute" style="font-size:11px;margin-bottom:8px">Tip: Drag the blue <b>&#x25E2;</b> corner handle to resize artwork. Uncheck <b>Grid Lock</b> to drag items anywhere on the card.</div>
          <div class="dc-discord-chat">
            <div class="dc-msg-head">
              <div class="dc-bot-av">Ω</div>
              <div><span id="dcPrevBotName" class="dc-bot-name">Omega Server</span><span class="dc-app-tag">APP</span><span class="dc-msg-time">Today at 7:01 PM</span></div>
            </div>
            <div id="dcPrevDns" class="dc-dns hidden"><strong>DNS:</strong><div class="dc-dns-block"><code id="dcPrevIp"></code><button type="button" id="dcCopyIp">Copy IP</button></div></div>
            <div id="dcPrevEmbed" class="dc-embed">
              <div id="dcPrevTopTitle"></div>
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
)HTML";

constexpr const char* kBodyActions = R"HTML(
  <section id="nativeActions" data-server>
    <h2>Native server actions</h2><p class="mute">These actions affect the shared native process, not just one module.</p>
    <form class="row" id="fAnnounce"><input type="text" id="announceText" maxlength="200" placeholder="Message to currently connected players"><button class="primary" type="submit">Broadcast now</button></form>
    <form class="row" id="fBan"><input type="text" id="banName" maxlength="31" placeholder="Account name"><select id="banMode" title="Ban time mode"><option value="hms" selected>Hours / Min / Sec</option><option value="until">Date Picker</option><option value="indefinite">Indefinite</option></select><span id="banHms"><input type="number" id="banHours" min="0" max="99999" value="24" size="4" title="Hours">h <input type="number" id="banMins" min="0" max="59" value="0" size="2" title="Minutes">m <input type="number" id="banSecs" min="0" max="59" value="0" size="2" title="Seconds">s</span><span id="banUntilWrap" class="hidden"><input type="datetime-local" id="banUntil" step="1" title="Ban return date and time"></span><input type="text" id="banReason" maxlength="160" placeholder="Custom ban message (optional)"><button class="danger" type="submit">Ban</button><button class="danger" type="button" id="banIndefBtn">Indefinite</button></form>
    <form class="row" id="fStop"><select id="stopKind"><option value="shutdown">Shutdown</option><option value="restart">Restart</option></select><input type="text" id="stopSecs" maxlength="8" value="60" size="6" title="seconds, 5m or now"><input type="text" id="stopReason" maxlength="120" placeholder="Reason shown to players (optional)"><button class="danger" type="submit">Schedule</button><button type="button" id="cancelStop">Cancel pending</button></form>
  </section>
  <section id="nativePlayers"><h2>Native connected players</h2><div class="scroll"><table id="players"></table></div><div class="mute">Identified original-disc sessions are labeled PCSX2, PS2 (hardware), or PS3 (backwards compatible). If detection is unavailable, the client is shown as an original-disc session with an unknown platform.</div></section>
  <section id="nativeAccounts"><h2>Native accounts &amp; staff roles</h2>
    <p id="nativeAccountScope" class="mute">All native accounts</p>
    <form class="row" id="fCreateAcct"><input id="newAcctName" type="text" maxlength="31" placeholder="New account name" required><input id="newAcctPass" type="password" maxlength="64" placeholder="Password (no spaces)" required><label>Game scope<select id="newAcctGame" required><option value="sfos">Syphon Filter: The Omega Strain</option></select></label><label>Role<select id="newAcctRole" required><option value="player">Player</option></select></label><button class="primary" type="submit">Create account</button></form>
    <form class="row" id="accountSearch"><input id="accountQuery" type="text" maxlength="64" placeholder="Search account name"><button type="submit">Search</button></form>
    <div class="scroll"><table id="accountTable"></table></div>
    <div class="row"><button id="accountPrev" type="button">Previous</button> <span id="accountPage" class="mute"></span> <button id="accountNext" type="button">Next</button></div>
  </section>
  <section id="nativeMatches"><h2>Native open games</h2>
    <p id="nativeMatchScope" class="mute">All native games</p><p id="nativeMatchWarning" class="banner hidden" role="status">This server version cannot identify every room by module. Only confirmed rooms are shown here. Use Server operations for all rooms.</p>
    <div class="scroll"><table id="games"></table></div></section>
  <div class="two" data-server>
    <section><h2>Recent results</h2><div class="scroll"><table id="results"></table></div></section>
    <section><h2>Bans</h2><div class="scroll"><table id="bans"></table></div></section>
  </div>
  <section data-server><h2>Log <span class="mute" id="logstate"></span></h2><pre id="log"></pre></section>
</main>
</div>
<div id="toast" class="hidden"></div>
)HTML";

constexpr const char* kScript = R"HTML(<script nonce="{{NONCE}}">
"use strict";
const $ = (id) => document.getElementById(id);
let csrf = null, myWho = "", myRole = "admin", myAcctId = 0, myMfa = false, pendingMfaSecret = "", logAfter = 0, timer = null, logTimer = null, accountPage = 0, accountQuery = "", accountPages = 0;
let nativeAccountGame = "", nativeMatchGame = "", moduleList = [], currentModule = "", moduleTab = "players", serverView = false, lastStatus = null;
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
function showLogin(msg) {
  csrf = null; clearInterval(timer); clearInterval(logTimer); $("app").classList.add("hidden"); $("login").classList.remove("hidden"); $("lerr").textContent = msg || "";
  lastStatus = null; moduleList = [];
  delete $("newAcctGame").dataset.games;
  $("moduleConfig").replaceChildren(); delete $("moduleConfig").dataset.signature;
  for (const id of ["uyaEulaTitle", "uyaEulaBody", "uyaAnnouncementTitle", "uyaAnnouncementBody"]) {
    $(id).value = ""; delete $(id).dataset.serverValue;
  }
  $("uyaEditor").classList.add("hidden");
  $("uyaMenuUnavailable").classList.add("hidden");
  $("uyaPlayers").replaceChildren();
  $("uyaCounts").textContent = "";
  $("uyaResetHelp").classList.add("hidden");
  $("uyaState").textContent = "Checking Horizon integration…";
}
function showApp(who, role, acctId, mfaEnabled) {
  myWho = who || "";
  myRole = role || "admin";
  myAcctId = Number(acctId) || 0;
  myMfa = Boolean(mfaEnabled);
  const isAdmin = myRole === "admin";
  const isMod = myRole === "moderator";
  const scoped = myRole === "game_moderator";
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("who").textContent = "signed in: " + myWho + " (" + myRole + ")";
  $("navModules").classList.toggle("hidden", !isAdmin && !isMod && !scoped);
  $("navServer").classList.toggle("hidden", scoped);
  $("fStop").classList.toggle("hidden", !isAdmin);
  $("fCreateAcct").classList.toggle("hidden", scoped);
  setView("", "", !isAdmin && !isMod && !scoped);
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
  if (form.action === "sfco_mission") loadSfcoMissions();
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
function gameChoices() {
  return moduleList.map(g => [g.id, g.name]);
}
function scopeOptions() { return [...gameChoices(), ["all", "All native games"]]; }
function roleOptions() {
  return myRole !== "admin" ? [["player", "Player"]] : [
    ["player", "Player"], ...gameChoices().map(([id, label]) => ["mod:" + id, "Moderator: " + label]),
    ["moderator", "Global moderator"], ["admin", "Global admin"]
  ];
}
function fillOptions(select, choices, value) {
  const options = choices.map(([id, label]) => {
    const option = el("option", label); option.value = id; return option;
  });
  if (!choices.some(([id]) => id === value)) {
    const option = el("option", "Select an option"); option.value = ""; option.disabled = true;
    options.unshift(option);
    value = "";
  }
  select.replaceChildren(...options);
  select.value = value;
}
function accountSelect(label, choices, value, save) {
  const field = el("label", label);
  const select = el("select");
  fillOptions(select, choices, value);
  const button = btn("Save " + label.toLowerCase(), "", async () => {
    if (!select.value) return;
    button.disabled = true;
    try { await save(select.value); } finally { button.disabled = false; }
  });
  field.append(select);
  return group(field, button);
}
async function loadAccounts() {
  const requested = accountPage, game = nativeAccountGame;
  const j = await api("/api/accounts?q=" + encodeURIComponent(accountQuery) + "&game=" + encodeURIComponent(game) + "&page=" + requested + "&limit=25");
  if (j._status === 401) return showLogin("Your session ended. Sign in again.");
  if (j._status !== 200 || requested !== accountPage || game !== nativeAccountGame || j.query !== accountQuery) {
    if (j._status !== 200) $("accountPage").textContent = j.error || ("HTTP " + j._status);
    return;
  }
  if (game && j.game_id !== game) {
    table($("accountTable"), ["Accounts"], [], "This server version does not support scoped account lists. Open Server operations for all accounts.");
    $("accountPage").textContent = "";
    $("accountPrev").disabled = $("accountNext").disabled = true;
    return;
  }
  accountPages = Math.ceil(j.total / j.limit);
  if (accountPage > 0 && accountPage >= accountPages) { accountPage = Math.max(0, accountPages - 1); return loadAccounts(); }
  table($("accountTable"), ["ID", "Name", "Game / Role / MFA", "Created", "Status", "Reason", ""], j.accounts.map((a) => {
    const modGames = Array.isArray(a.mod_games) ? a.mod_games : [];
    const roleLabel = a.admin ? "global admin" : (a.moderator ? "global mod" : (modGames.length ? ("mod:" + modGames.join(",")) : "player"));
    const roleNodes = [chip("game:" + (a.game_id || "sfos")), chip(roleLabel)];
    if (a.mfa) roleNodes.push(chip("MFA"));
    const actions = myRole === "game_moderator" ? [] : [
      a.banned ? btn("Unban", "", () => act({ action: "unban", name: a.name, account_id: String(a.id) }, "Unban " + a.name + "?")) :
        btn("Ban", "danger", () => prepareBan(a.name + "@" + (a.game_id || "sfos"))),
      btn("Set Password", "", () => {
        const pw = prompt("Enter new password for " + a.name + " [" + (a.game_id || "sfos") + "] (1..64 printable characters, no spaces):");
        if (pw) act({ action: "set_password", name: a.name, account_id: String(a.id), password: pw });
      })
    ];
    if (myRole === "admin") {
      actions.push(accountSelect("Game scope", scopeOptions(), a.game_id || "sfos",
        game_id => act({action:"user_game", name:a.name, account_id:String(a.id), game_id})));
      const currentRole = a.admin ? "admin" : a.moderator ? "moderator" :
        modGames.length === 1 ? "mod:" + modGames[0] : modGames.length ? "" : "player";
      actions.push(accountSelect("Role", roleOptions(), currentRole, role =>
        act({action:"set_role", name:a.name, account_id:String(a.id), role}, role === "admin" || role === "moderator"
          ? "Grant " + role + " privileges across all native games to " + a.name + "?" : "")));
      if (a.mfa) actions.push(btn("Clear MFA", "danger", () => act({ action: "clear_mfa", name: a.name, account_id: String(a.id) }, "Clear Authenticator MFA for " + a.name + "?")));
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
)HTML";

constexpr const char* kScriptStatus = R"HTML(function renderPolicy(p) {
  $("policyVersion").textContent = "version " + p.version;
  syncEditor($("usageEdit"), p.usage); syncEditor($("privacyEdit"), p.privacy);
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
  lastStatus = s;
  const v = s.server;
  if (v?.public_ip) window.dcServerDnsIp = v.public_ip;
  if (v?.version) {
    if (window.omLastServerVersion && window.omLastServerVersion !== v.version) {
      window.location.reload();
      return;
    }
    window.omLastServerVersion = v.version;
  }
  $("title").firstChild.textContent = v.name + " ";
  $("subtitle").textContent = v.version;
  if (v.connections) {
    $("subtitle").textContent += " | up " + dur(v.uptime_s) + " | mod_policy " + v.mod_policy + " | cheats " + (v.allow_cheats ? "on" : "off");
    const st = $("stats"); st.replaceChildren();
    const add = (n, l) => { const d = el("div", null, "stat"); d.append(el("b", n), el("span", l)); st.append(d); };
    add(v.logged_in, "players logged in"); add(v.connections.total, "connections (" + v.connections.port + " port, " + v.connections.original + " original)");
    add(v.games, "open games"); add(v.accounts, "accounts (" + v.banned + " banned)"); add(s.stats.results, "finished games kept"); add(v.tick.p99_ms.toFixed(2) + " ms", "loop work p99");
    if (s.policy && s.policy.outbreak) {
      const ob = s.policy.outbreak;
      add(ob.running ? "Online" : "Off", "Outbreak (HTTP " + ob.http_port + ", app01 " + ob.app01_port + ", SNAP " + ob.snap_port + ", F1 " + ob.f1_lbs_port + "/" + ob.f1_gs_port + ", F2 " + ob.f2_lbs_port + "/" + ob.f2_gs_port + ")");
    }
    $("memory").textContent = v.memory ? "process: " + v.memory : "";
  }
  const modules = s.policy.game_modules || [];
  const nextGames = JSON.stringify(modules.map(g => [g.id, g.name]));
  if ($("newAcctGame").dataset.games !== nextGames) {
    $("newAcctGame").dataset.games = nextGames;
    moduleList = modules;
    fillOptions($("newAcctGame"), scopeOptions(), $("newAcctGame").value || "sfos");
    fillOptions($("newAcctRole"), roleOptions(), $("newAcctRole").value || "player");
    loadAccounts();
  }
  if (myRole === "admin" || myRole === "moderator" || myRole === "game_moderator") renderModules(modules);
  if (myRole === "admin") {
    renderUya(s.uya);
    renderPolicy(s.policy);
    const activeModId = currentModule || "sfos";
    const activeMod = modules.find(g => g.id === activeModId) || modules.find(g => g.id === "sfos");
    const discord = activeMod?.discord;
    const webhooks = Array.isArray(discord?.webhooks) ? discord.webhooks
      : (discord?.webhook ? discord.webhook.split(",").filter(Boolean) : (activeModId === "sfos" && s.policy.discord_webhook ? [s.policy.discord_webhook] : []));
    $("discordTitle").textContent = (activeMod?.name || "Game Module") + " Discord Match Cards & Layout Studio";
    $("discordState").textContent = webhooks.length > 0
      ? `Active (${webhooks.length} webhook${webhooks.length === 1 ? "" : "s"} configured) - each hosted ${activeMod?.name || activeModId} match posts and live-updates across all listed Discord servers.`
      : `Not configured for ${activeMod?.name || activeModId}. Add one or more Discord webhook URLs to post live match cards.`;
    const wList = $("discordWebhookList");
    wList.replaceChildren(...webhooks.map((u, idx) => {
      const row = el("div", null, "row");
      row.style.cssText = "padding:6px 10px;background:var(--chip);border:1px solid var(--line);border-radius:6px;justify-content:space-between";
      const left = group(el("span", "#" + (idx + 1), "chip"), el("span", u, "mono"));
      const rm = btn("Remove", "danger", () => act({ action: "discord", game_id: activeModId, operation: "remove", url: u }, "Remove this Discord webhook from " + (activeMod?.name || activeModId) + "?"));
      row.append(left, rm);
      return row;
    }));
    const card = discord?.card ?? (activeModId === "sfos" ? s.policy.discord_card : null);
    if (card) syncDiscordCard(card, activeModId);
    const SFOS_FIX_CATALOG = [
      {
        id: "audio_dialogue",
        title: "Audio: Dialogue Manager (Queued Voice Lines + Radio Log Fix)",
        category: "Global / Audio",
        role: "Host & Clients",
        scope: "Global (All Missions)",
        builds: "US · PAL · KR",
        desc: "Story and radio lines wait and play back-to-back instead of cutting each other off; pause-menu radio logs replay cut mission dialogue once closed; delays mission end until active/queued lines finish."
      },
      {
        id: "tokyo_hazmat",
        title: "Tokyo: Co-Op Hazmat Suit Visibility & Take-Off Sync",
        category: "Mission Fix",
        role: "Host & Clients",
        scope: "Mission: Tokyo",
        builds: "US · PAL · KR",
        desc: "Fixes 3rd & 4th player hazmat suit visibility and broadcasts network suit take-off across all connected players in Tokyo."
      },
      {
        id: "carthage3_swat",
        title: "Carthage 3: Officers 1–4 Movement & Spawn Fix",
        category: "Mission Fix",
        role: "Host Only",
        scope: "Mission: Carthage 3",
        builds: "US · PAL · KR",
        desc: "Patches TORONTO3 MALL.SO in host RAM so Officers 1 & 2 advance from unlocked doors to their destination nodes and trigger Officers 3 & 4."
      },
      {
        id: "ukraine_ivankov",
        title: "Ukraine: Restore Cut Boss Encounter",
        category: "Mission Fix",
        role: "Host & Clients",
        scope: "Mission: Ukraine",
        builds: "US · PAL · KR",
        desc: "Restores the cut boss encounter, animations, voice lines, HUD objectives, and elevator controls in Ukraine."
      }
    ];
    const renderFixesModal = () => {
      const modal = $("sfosFixesModal");
      if (!modal) return;
      const regions = s.sfos_regions || [];
      const reg = regions.find(x => x.id === window._openSfosFixesRid);
      if (!reg) {
        modal.classList.add("hidden");
        modal.style.display = "none";
        return;
      }
      modal.classList.remove("hidden");
      modal.style.display = "flex";
      $("sfosFixesModalTitle").textContent = "Server Game Fixes — Region #" + reg.id + ": " + reg.name;
      const q = ($("sfosFixesFilter")?.value || "").trim().toLowerCase();
      const list = $("sfosFixesModalList");
      list.replaceChildren();
      for (const fx of SFOS_FIX_CATALOG) {
        if (q && !(fx.title.toLowerCase().includes(q) || fx.desc.toLowerCase().includes(q) || fx.scope.toLowerCase().includes(q) || fx.role.toLowerCase().includes(q))) continue;
        const checked = !!(reg.fixes && reg.fixes[fx.id]);
        const cardEl = el("label");
        cardEl.style.display = "flex";
        cardEl.style.alignItems = "flex-start";
        cardEl.style.gap = "12px";
        cardEl.style.padding = "12px 14px";
        cardEl.style.borderRadius = "8px";
        cardEl.style.cursor = "pointer";
        cardEl.style.background = checked ? "rgba(46, 204, 113, 0.08)" : "rgba(255, 255, 255, 0.02)";
        cardEl.style.border = checked ? "1px solid #2ecc71" : "1px solid var(--line,#30363d)";
        const cb = el("input");
        cb.type = "checkbox";
        cb.checked = checked;
        cb.style.width = "18px";
        cb.style.height = "18px";
        cb.style.marginTop = "2px";
        cb.addEventListener("change", () => {
          act({ action: "sfos_region_fix", region_id: reg.id, fix_id: fx.id, enabled: cb.checked ? "1" : "0" });
        });
        const body = el("div");
        body.style.flex = "1";
        const topRow = el("div");
        topRow.style.display = "flex";
        topRow.style.flexWrap = "wrap";
        topRow.style.alignItems = "center";
        topRow.style.gap = "6px";
        topRow.append(el("strong", fx.title), chip(fx.scope), chip("Role: " + fx.role), chip(fx.builds));
        const descEl = el("div", fx.desc, "mute");
        descEl.style.fontSize = "12px";
        descEl.style.marginTop = "4px";
        body.append(topRow, descEl);
        cardEl.append(cb, body);
        list.append(cardEl);
      }
      $("sfosFixesEnableAll").onclick = async () => {
        for (const fx of SFOS_FIX_CATALOG) {
          if (!reg.fixes?.[fx.id]) await act({ action: "sfos_region_fix", region_id: reg.id, fix_id: fx.id, enabled: "1" });
        }
      };
      $("sfosFixesDisableAll").onclick = async () => {
        for (const fx of SFOS_FIX_CATALOG) {
          if (reg.fixes?.[fx.id]) await act({ action: "sfos_region_fix", region_id: reg.id, fix_id: fx.id, enabled: "0" });
        }
      };
    };
    if ($("sfosFixesModalClose") && !$("sfosFixesModalClose")._bound) {
      $("sfosFixesModalClose")._bound = true;
      $("sfosFixesModalClose").addEventListener("click", () => {
        window._openSfosFixesRid = null;
        renderFixesModal();
      });
      $("sfosFixesModal").addEventListener("click", (ev) => {
        if (ev.target === $("sfosFixesModal")) {
          window._openSfosFixesRid = null;
          renderFixesModal();
        }
      });
      $("sfosFixesFilter").addEventListener("input", () => renderFixesModal());
    }
    renderFixesModal();
    table($("sfosRegionsTable"), ["ID", "Region Name", "Status", "Players", "Active Matches", "Server Game Fixes", "Actions"],
      (s.sfos_regions || []).map((r) => {
        const activeCount = SFOS_FIX_CATALOG.filter(fx => r.fixes && r.fixes[fx.id]).length;
        const badge = chip(activeCount + " / " + SFOS_FIX_CATALOG.length + " Active");
        if (activeCount > 0) badge.style.borderColor = "#2ecc71";
        return [
          r.id,
          group(el("strong", r.name), ...(r.experimental ? [chip("Experimental Sandbox")] : []), ...(r.funtuna ? [chip("FunTuna / OpenTuna ELF Streamer")] : []), ...(r.worker_port ? [chip("Worker :" + r.worker_port)] : [])),
          chip(r.enabled ? "Online (Visible)" : "Disabled (Hidden)"),
          r.players || 0,
          r.games || 0,
          r.funtuna
            ? chip("Streams FunTuna-Fork_Installer.ELF on select")
            : group(
                badge,
                btn("Manage Fixes…", activeCount > 0 ? "primary" : "", () => {
                  window._openSfosFixesRid = r.id;
                  renderFixesModal();
                })
              ),
          group(
            r.enabled
              ? btn("Disable", "danger", () => act({ action: "sfos_region", region_id: r.id, operation: "disable" }, "Disable SFOS region '" + r.name + "' so it no longer appears to players and close active rooms in it?"))
              : btn("Enable", "primary", () => act({ action: "sfos_region", region_id: r.id, operation: "enable" })),
            btn("Restart Region", "", () => act({ action: "sfos_region", region_id: r.id, operation: "restart" }, "Restart SFOS region '" + r.name + "' (closes rooms and disconnects players in this region only)?")),
            btn("Shutdown Region", "danger", () => act({ action: "sfos_region", region_id: r.id, operation: "shutdown" }, "Shut down SFOS region '" + r.name + "' and hide it from players?"))
          )
        ];
      }),
      "No SFOS regions configured.");
  }
  $("dnasState").textContent = v.dnas || "unavailable";
  for (const b of $("dnasActions").querySelectorAll("button")) b.disabled = !v.dnas || v.dnas === "unavailable";
  const p = $("pending");
  if (v.pending) { p.textContent = "A " + v.pending.kind + " is scheduled in " + v.pending.seconds_left + " s" + (v.pending.reason ? ": " + v.pending.reason : "") + "."; p.classList.remove("hidden"); }
  else p.classList.add("hidden");
  table($("players"), ["Name", "Platform", "Kind", "Address", "Where", "Game", "Connected", ""],
    s.players.filter(x => !currentModule || x.game_id === currentModule).map((x) => [
      x.logged_in ? x.name + (x.admin ? " (admin)" : (x.moderator ? " (mod)" : "")) : el("span", "(not logged in)", "mute"),
      group(chip(x.platform), el("span", x.note || (x.os ? "build " + x.build : ""), "mute")),
      x.kind, x.address, (x.region ? x.region + " · " : "") + x.lobby, x.game_display || x.game || "", dur(x.connected_s) + " ago",
      x.logged_in ? group(
        btn("Message", "", () => { const t = prompt("Private message to " + x.name); if (t) act({ action: "message", name: x.name, text: t }); }),
        btn("Kick", "danger", () => { const r = prompt("Kick " + x.name + ": reason (optional)", ""); if (r !== null) act({ action: "kick", name: x.name, reason: r }); }),
        ...(myRole === "game_moderator" ? [] : [btn("Ban", "danger", () => prepareBan(x.name))])) : ""]),
    "Nobody is connected.");
  const matchModule = modules.find(gm => gm.id === nativeMatchGame);
  const scopedWorlds = !nativeMatchGame ? null : new Set(matchModule?.world_ids ??
    s.players.filter(p => p.game_id === nativeMatchGame && p.logged_in && p.world_id).map(p => p.world_id));
  if (scopedWorlds && !matchModule?.world_ids && matchModule?.active_matches === s.games.length) {
    for (const game of s.games) scopedWorlds.add(game.world_id);
  }
  $("nativeMatchWarning").classList.toggle("hidden", !scopedWorlds || !matchModule || scopedWorlds.size >= matchModule.active_matches);
  table($("games"), ["World", "Name", "Region / Mission / Filter", "Host", "Players", "Age", ""],
    s.games.filter(g => !scopedWorlds || scopedWorlds.has(g.world_id)).map((g) => [g.world_id, g.name + (g.password ? " (password)" : ""),
      (g.region ? g.region + " · " : "") + (g.mission_name ? g.mission_name + " / " + (g.filter_name || "-") : (g.mission === null ? (g.name_fields ? "fields " + g.name_fields.join(" / ") : "-") : g.mission + " / " + g.filter)),
      g.host + " (" + g.host_address + ")" + (g.original_host ? " PS2 host" : ""),
      group(...g.players.map((q) => chip(q.name + ": " + q.platform)), el("span", g.players.length + "/" + g.max_players, "mute")),
      dur(g.age_s),
      group(
        btn("HUD Chat (Admin :)", "", () => { const t = prompt("Send Admin : message to game " + g.world_id + " (" + g.name + "):"); if (t) act({ action: "game_chat", world: g.world_id, sender: "Admin", text: t }); }),
        btn("Close", "danger", () => act({ action: "close", world: g.world_id }, "Close game " + g.world_id + " (" + g.name + ")? Its players go back to the lobby.")))]),
    "No open games.");
  table($("results"), ["Ended", "Game", "Reason", "Host", "Length", "Players"],
    s.results.map((r) => { const c = el("div"); for (const q of r.players) { c.append(el("div", q.name + ": " + q.change)); } return [when(r.ended), r.game_display || r.game_name, chip(r.why || "Ended"), r.host, dur(r.seconds), c]; }),
    "No finished games yet.");
  table($("bans"), ["Account", "Until", "Reason", ""],
    s.bans.map((b) => [b.game_id ? (b.name + " [" + b.game_id + "]") : b.name, b.until === null ? "permanent" : when(b.until), b.reason, btn("Unban", "", () => act({ action: "unban", name: b.name, ...(b.id ? { account_id: String(b.id) } : {}) }, "Unban " + b.name + "?"))]),
    "No bans.");
}
async function refresh() {
  const s = await api("/api/status");
  if (s._status === 401) return showLogin("Your session ended. Sign in again.");
  if (s._status !== 200) {
    lastStatus = null;
    $("subtitle").textContent = s.error || ("HTTP " + s._status);
    if (myRole === "admin") renderUya(undefined);
    return;
  }
  render(s);
}
async function pollLog() {
  if (myRole === "game_moderator") return;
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
$("fUsage").addEventListener("submit", (e) => { e.preventDefault(); act({ action: "policy_text", part: "usage", value: $("usageEdit").value }, "Save the new EULA? The policy version will increase."); });
$("fPrivacy").addEventListener("submit", (e) => { e.preventDefault(); act({ action: "policy_text", part: "privacy", value: $("privacyEdit").value }, "Save privacy policy? The policy version will increase."); });
$("fAnnouncement").addEventListener("submit", async (e) => { e.preventDefault(); const j = await act({ action: "policy_announcement", operation: "add", value: $("announcementNew").value }); if (j && j.ok) $("announcementNew").value = ""; });
$("clearAnnouncements").addEventListener("click", () => act({ action: "policy_announcement", operation: "clear" }, "Remove all announcements?"));
$("fDiscord").addEventListener("submit", async (e) => {
  e.preventDefault();
  const u = $("discordUrl").value.trim();
  if (!u) { toast("Enter a Discord webhook URL.", true); return; }
  const gid = currentModule || "sfos";
  const j = await act({ action: "discord", game_id: gid, operation: "add", url: u });
  if (j && j.ok) $("discordUrl").value = "";
});
$("discordTestBtn").addEventListener("click", () => act({ action: "discord", game_id: currentModule || "sfos", operation: "test" }));
$("discordClearBtn").addEventListener("click", async () => {
  const gid = currentModule || "sfos";
  const j = await act({ action: "discord", game_id: gid, operation: "clear" }, "Clear all Discord webhooks for this game module?");
  if (j && j.ok) $("discordUrl").value = "";
});
for (const b of $("dnasActions").querySelectorAll("button")) b.addEventListener("click", () => {
  const op = b.dataset.dnas;
  act({ action: "dnas", operation: op }, op === "status" ? null : op + " the DNAS service?");
});
)HTML";

constexpr const char* kScriptModules = R"HTML(
function scopeAccounts(id, name) {
  if (nativeAccountGame === id) return;
  nativeAccountGame = id; accountPage = 0;
  $("nativeAccountScope").textContent = id ? "Native accounts assigned to " + name : "All native accounts";
  $("accountTable").replaceChildren();
  loadAccounts();
}
const moduleStatus = status => ({online:"Online", maintenance:"Maintenance", disabled:"Disabled"})[status] || "Unknown";
function setView(id, tab, server, focus = false) {
  const admin = myRole === "admin";
  const mod = myRole === "moderator";
  const scoped = myRole === "game_moderator";
  const gm = moduleList.find(m => m.id === id);
  const uya = id === "rcuya";
  currentModule = ((admin || mod || scoped) && gm) || (admin && uya) ? id : "";
  serverView = !scoped && (server || (!admin && !mod));
  moduleTab = tab || "players";
  const native = Boolean(currentModule && !uya);
  const hasModule = Boolean(currentModule);
  const sfosAdmin = admin && !serverView && currentModule === "sfos";
  const uyaAdmin = admin && !serverView && uya;
  const overview = !serverView && !currentModule;
  const name = uya ? "Ratchet & Clank: Up Your Arsenal" : gm?.name;
  $("navModules").setAttribute("aria-current", String(!serverView));
  $("navServer").setAttribute("aria-current", String(serverView));
  $("viewLabel").textContent = currentModule ? "Game module / " + currentModule : "Operations dashboard";
  $("viewTitle").textContent = currentModule ? name : serverView ? "Server operations" : "Game modules";
  $("viewCopy").textContent = native ? "Native OpenMedius / " + (gm.regions_label || gm.platform_family || "PlayStation")
    : currentModule ? "Native OpenMedius C++ Medius & DME / PS2, PCSX2 & PS3 hardware probe, cities, matches, policies, and Discord."
    : serverView ? "Shared services, all native activity, and global moderation."
    : "Select a game to manage its players, rooms, and supported settings.";
  document.querySelectorAll("[data-server]").forEach(panel => panel.classList.toggle("hidden", !serverView || (!admin && panel.hasAttribute("data-admin"))));
  $("secGameModules").classList.toggle("hidden", !overview);
  $("openUya").closest("article").classList.toggle("hidden", !admin);
  $("fAddGameModule").classList.toggle("hidden", !admin);
  $("uyaCard").classList.toggle("hidden", !(uyaAdmin && (moduleTab === "players" || moduleTab === "matches" || moduleTab === "policies")));
  $("uyaPlayersSection").classList.toggle("hidden", !(uyaAdmin && moduleTab === "players"));
  $("uyaMatchesSection").classList.toggle("hidden", !(uyaAdmin && moduleTab === "matches"));
  $("uyaEditor").classList.toggle("hidden", !(uyaAdmin && moduleTab === "policies"));
  $("nativePlayers").classList.toggle("hidden", !serverView && !(native && moduleTab === "players"));
  $("nativeAccounts").classList.toggle("hidden", !serverView && !(hasModule && moduleTab === "users"));
  $("nativeMatches").classList.toggle("hidden", !serverView && !(native && moduleTab === "matches"));
  $("nativeModuleSettings").classList.toggle("hidden", !(admin && hasModule && moduleTab === "settings"));
  $("secSfosRegions").classList.toggle("hidden", !(admin && currentModule === "sfos" && (moduleTab === "regions" || moduleTab === "players" || moduleTab === "matches" || moduleTab === "settings")));
  $("secPolicy").classList.toggle("hidden", !(sfosAdmin && moduleTab === "policies"));
  $("secSfcoMissions").classList.toggle("hidden", !(currentModule === "sfco" && moduleTab === "missions"));
  $("secDiscord").classList.toggle("hidden", !(admin && hasModule && moduleTab === "discord"));
  $("moduleTabs").classList.toggle("hidden", !hasModule);
  $("moduleTabs").replaceChildren(...(hasModule ? (uya ? [
    ["players", "Connected players"], ["users", "Users"], ["matches", "Matches & rooms"],
    ...(admin ? [["settings", "Configuration"], ["policies", "Policies & announcements"], ["discord", "Discord"]] : [])
  ] : [
    ["players", "Connected players"], ["users", "Users"], ["matches", "Matches"],
    ...(id === "sfco" ? [["missions", "Missions"]] : []),
    ...(admin && id === "sfos" ? [["regions", "Regions & Game Fixes"]] : []),
    ...(admin ? [["settings", "Configuration"]] : []),
    ...(sfosAdmin ? [["policies", "Policies & announcements"]] : []),
    ...(admin ? [["discord", "Discord"]] : [])
  ]).map(([key, label]) => {
    const b = btn(label, "", () => setView(id, key, false, true));
    b.setAttribute("aria-current", String(key === moduleTab));
    return b;
  }) : []));
  scopeAccounts(hasModule ? id : "", name);
  nativeMatchGame = native ? id : "";
  $("nativeMatchScope").textContent = native ? "Native matches in " + name : "All native games";
  if (hasModule && moduleTab === "users" && [...$("newAcctGame").options].some(o => o.value === id)) $("newAcctGame").value = id;
  if (currentModule === "sfco" && moduleTab === "missions") loadSfcoMissions();
  if (lastStatus) render(lastStatus);
  if (focus) $("viewTitle").focus();
}
function prepareBan(name) {
  setView("", "", true);
  $("banName").value = name;
  $("banReason").focus();
}
$("navModules").addEventListener("click", () => setView("", "", false, true));
$("navServer").addEventListener("click", () => setView("", "", true, true));
$("openUya").addEventListener("click", () => setView("rcuya", "", false, true));
function renderModules(modules) {
  moduleList = modules;
  const grid = $("nativeModuleCards");
  const native = modules.filter(m => m.id !== "rcuya");
  const ids = native.map(m => m.id).join(",");
  if (grid.dataset.ids !== ids) {
    grid.dataset.ids = ids;
    grid.replaceChildren(...native.map(gm => {
      const card = el("article", null, "module-card");
      const open = btn("", "module-open", () => setView(gm.id, "players", false, true));
      for (const cls of ["module-status", "module-name", "module-metrics", "mute"]) open.append(el("span", null, cls));
      card.append(open);
      return card;
    }));
  }
  native.forEach((gm, index) => {
    const open = grid.children[index].firstElementChild;
    const workerTag = gm.worker_supervised
      ? (gm.worker_state === "running" ? ` · PID ${gm.worker_pid}` : ` · Worker ${gm.worker_state}`)
      : "";
    [moduleStatus(gm.status) + workerTag, gm.name, `${gm.online_players ?? "—"} players · ${gm.authenticated_connections ?? "—"} authenticated connections · ${gm.active_matches ?? "—"} active matches`,
      gm.regions_label || gm.platform_family || gm.id].forEach((label, i) => { open.children[i].textContent = label; });
  });
  const gm = modules.find(m => m.id === currentModule);
  if (!gm || moduleTab !== "settings") return;
  const config = $("moduleConfig");
  const ob = lastStatus?.policy?.outbreak;
  const obMotd = gm.id === "reobf1" ? (ob?.f1_motd || "") : gm.id === "reobf2" ? (ob?.f2_motd || "") : "";
  const signature = JSON.stringify([moduleTab, gm.id, gm.name, gm.status, gm.separate_users, gm.pool_mode, gm.pool_endpoint,
    gm.worker_supervised, gm.worker_state, gm.worker_pid, gm.worker_restarts, gm.worker_binary, ob?.running, obMotd]);
  if (config.dataset.signature === signature) return;
  config.dataset.signature = signature;
  const moduleAction = (operation, options) => ({action:"game_module", operation, game_id:gm.id, ...options});
  const setStatus = (status, question) => act(moduleAction("set_status", {status}), question);
  const actions = el("div", null, "module-actions");
  const nowSec = lastStatus?.server?.now || 0;
  const workerDetail = gm.worker_supervised
    ? ("Worker: " + gm.worker_state +
       (gm.worker_pid ? ` (PID ${gm.worker_pid}` + (gm.worker_started_at && nowSec > gm.worker_started_at ? `, up ${dur(nowSec - gm.worker_started_at)}` : "") + ")" : "") +
       (gm.worker_restarts ? ` · ${gm.worker_restarts} restart${gm.worker_restarts === 1 ? "" : "s"}` : "") +
       (gm.worker_binary ? ` · ${gm.worker_binary}` : "") +
       (gm.worker_memory ? ` · ${gm.worker_memory}` : ""))
    : "Worker: in-process (standalone mode)";
  const helpNote = gm.worker_supervised
    ? "Isolated worker process: starting, restarting, shutting down, or placing this module in maintenance never interrupts any other running game."
    : "Disable closes only this module's rooms. Enable worker_isolation=1 in omega_server.cfg for per-module OS process isolation.";
  config.replaceChildren(
    el("p", moduleStatus(gm.status) + " · " + (gm.separate_users ? "Isolated users" : "Shared users") +
      " · " + (gm.pool_mode === "remote" ? "Pool: " + gm.pool_endpoint : "Local node"), "mute"),
    el("p", workerDetail, "mute"),
    el("p", helpNote, "mute"),
    actions);
  if (gm.worker_supervised) {
    if (gm.worker_state !== "running") {
      actions.append(btn("Start module", "primary", () => act(moduleAction("start"))));
    } else {
      actions.append(
        btn("Restart module", "primary", () => act(moduleAction("restart"), "Restart " + gm.name + " worker process? Other running games will not be affected.")),
        btn("Shutdown module", "danger", () => act(moduleAction("stop"), "Shut down " + gm.name + " worker process? Other running games will not be affected.")));
    }
  }
  if (gm.status !== "online") actions.append(btn("Set online", "primary", () => setStatus("online")));
  if (gm.status !== "maintenance") actions.append(btn("Maintenance", "", () => setStatus("maintenance", "Put " + gm.name + " into maintenance mode?")));
  if (gm.status !== "disabled") actions.append(btn("Disable module", "danger", () => setStatus("disabled", "Disable routing and close rooms for " + gm.name + "?")));
  actions.append(btn("Drain rooms", "danger", () => act(moduleAction("drain"), "Close all native rooms in " + gm.name + " only?")),
    btn(gm.separate_users ? "Share users" : "Isolate users", "", () => act(moduleAction("set_separate_users", {separate_users:gm.separate_users ? "0" : "1"}))),
    btn("Set pool node", "", () => {
      const ep = prompt("Pool endpoint for display (empty for local):", gm.pool_endpoint || "");
      if (ep !== null) act(moduleAction("set_pool", {pool_mode:ep.trim() ? "remote" : "local", pool_endpoint:ep.trim()}));
    }));
  if ((gm.id === "reobf1" || gm.id === "reobf2") && ob) {
    const httpsPart = ob.https_port ? ` · HTTPS :${ob.https_port}` : "";
    const portsLine = gm.id === "reobf1"
      ? `HTTP :${ob.http_port}${httpsPart} · app01 :${ob.app01_port} · SNAP UDP :${ob.snap_port} · JP cnLBS :${ob.f1_lbs_port} / GS :${ob.f1_gs_port}`
      : `HTTP :${ob.http_port}${httpsPart} · app01 :${ob.app01_port} · SNAP UDP :${ob.snap_port} · JP cnLBS :${ob.f2_lbs_port} / GS :${ob.f2_gs_port}`;
    config.append(el("p", `UmbrellaNet (${ob.running ? "Online" : "Offline"}): ${portsLine}`, "mute"));
    const motdForm = el("form");
    const motdLabel = el("label", "Outbreak MOTD (app01 TOP_INFOR.HTM markup: <BODY><LF=1><SIZE=3><COLOR=3><CENTER>...<END>)");
    const motdTa = document.createElement("textarea");
    motdTa.maxLength = 2048;
    motdTa.value = obMotd;
    motdLabel.append(motdTa);
    const saveBtn = btn("Save MOTD", "primary", null);
    saveBtn.type = "submit";
    motdForm.append(motdLabel, saveBtn);
    motdForm.addEventListener("submit", (e) => {
      e.preventDefault();
      act({ action: "outbreak_motd", game_id: gm.id, value: motdTa.value });
    });
    config.append(motdForm);
  }
}
const uyaPairs = [
  ["eula", "fUyaEula", "uyaEulaTitle", "uyaEulaBody", "UyaEulaTitle", "UyaEulaBody", 255],
  ["announcement", "fUyaAnnouncement", "uyaAnnouncementTitle", "uyaAnnouncementBody", "UyaAnnouncementTitle", "UyaAnnouncementBody", 998],
];
function renderUya(uya) {
  const snap = uya?.snapshot;
  const isNative = Boolean(uya?.native);
  $("uyaState").textContent = !uya ? "UYA module status unavailable"
    : !uya.configured ? "UYA web integration not configured"
    : isNative ? "Native C++ Medius & DME active (PS2 / PCSX2 / PS3 hardware probe enabled)"
    : snap ? "Activity snapshot active (live PS2 / PCSX2 / PS3 hardware probe enabled)"
    : "Activity snapshot unavailable or too old";
  const activePl = snap ? snap.players.filter(p => p.state === "active").length : 0;
  const customRooms = snap?.custom_rooms ?? 0;
  $("uyaCounts").textContent = snap
    ? `${activePl} active players · ${snap.connections} authenticated connections · ${snap.active_matches} active matches · ${customRooms} custom room${customRooms === 1 ? "" : "s"}`
    : "";
  const uyaMod = (lastStatus?.policy?.game_modules || []).find(m => m.id === "rcuya");
  const uyaWorkerTag = uyaMod?.worker_supervised
    ? (uyaMod.worker_state === "running" ? ` · PID ${uyaMod.worker_pid}` : ` · Worker ${uyaMod.worker_state}`)
    : "";
  $("uyaCardStatus").textContent = (!uya?.configured ? "Not connected" : uyaMod ? moduleStatus(uyaMod.status) : isNative ? "Online (Native)" : snap ? "Online" : "Activity unavailable") + uyaWorkerTag;
  const uyaActs = $("uyaWorkerActions");
  if (uyaActs && uyaMod) {
    const uyaSig = JSON.stringify([uyaMod.status, uyaMod.worker_supervised, uyaMod.worker_state, uyaMod.worker_pid]);
    if (uyaActs.dataset.sig !== uyaSig) {
      uyaActs.dataset.sig = uyaSig;
      uyaActs.replaceChildren();
      const ua = (operation, opts) => ({action:"game_module", operation, game_id:"rcuya", ...opts});
      if (uyaMod.worker_supervised) {
        if (uyaMod.worker_state !== "running") {
          uyaActs.append(btn("Start UYA worker", "primary", () => act(ua("start"))));
        } else {
          uyaActs.append(
            btn("Restart UYA worker", "primary", () => act(ua("restart"), "Restart UYA worker process? Other running games will not be affected.")),
            btn("Shutdown UYA worker", "danger", () => act(ua("stop"), "Shut down UYA worker process? Other running games will not be affected.")));
        }
      }
      if (uyaMod.status !== "online") uyaActs.append(btn("Set online", "primary", () => act(ua("set_status", {status:"online"}))));
      if (uyaMod.status !== "maintenance") uyaActs.append(btn("Maintenance", "", () => act(ua("set_status", {status:"maintenance"}), "Put Ratchet & Clank: UYA into maintenance mode?")));
      uyaActs.append(btn("Drain rooms", "danger", () => act(ua("drain"), "Close all active UYA rooms?")));
    }
  }
  $("uyaCardCounts").textContent = $("uyaCounts").textContent || "No live counts from this server";
  $("uyaMenuUnavailable").classList.toggle("hidden", !uya?.configured || Boolean(uya.menu));
  if (uya?.menu) for (const [, , title, body, titleKey, bodyKey] of uyaPairs) {
    syncEditor($(title), uya.menu[titleKey]); syncEditor($(body), uya.menu[bodyKey]);
  }
  $("uyaPlayers").replaceChildren();
  $("uyaGames").replaceChildren();
  $("uyaChannels").replaceChildren();
  $("uyaResetHelp").classList.toggle("hidden", !snap || isNative);
  $("uyaResetHelp").textContent = uya?.can_queue_reset
    ? "Reset is only for a stale login. Horizon rechecks inactivity before acting; a queued request is not a completed reset."
    : "The Horizon reset queue is unavailable.";
  if (snap) {
    table($("uyaPlayers"), ["Name", "Platform", "Kind", "Address", "Where", "Game", "Connected", ""], snap.players.map(p => [
      `${p.name} (#${p.account_id})${p.state === "stale" ? " [stale]" : ""}`,
      group(chip(p.platform || "PS2"), el("span", [p.region, p.romver ? "ROM " + p.romver : ""].filter(Boolean).join(" · "), "mute")),
      p.kind || "original",
      p.address || "-",
      p.where || (p.state === "stale" ? "Stale session" : "Lobby"),
      p.game || "",
      dur(p.connected_s || 0) + " ago",
      group(
        btn("Message", "", () => { const t = prompt("System message to " + p.name); if (t) act({ action: "uya_message", account_id: p.account_id, text: t }); }),
        btn("Kick", "danger", () => { const r = prompt("Kick " + p.name + ": reason (optional)", ""); if (r !== null) act({ action: "uya_kick", account_id: p.account_id, reason: r }); }),
        ...(p.reset_queued ? [el("span", "Reset queued", "mute")]
          : p.state === "stale" && uya.can_queue_reset ? [btn("Queue stale reset", "", event => {
            event.currentTarget.disabled = true;
            const button = event.currentTarget;
            act({ action: "uya_reset_stale", account_id: p.account_id }, "Queue a stale login reset for " + p.name + "?")
              .finally(() => { button.disabled = false; });
          })] : [])
      )
    ]), "No UYA players connected.");
    table($("uyaGames"), ["World", "Name", "Region / Map / Mode / Rules", "Status", "Host", "Players", "Age", ""], (snap.games || []).map(g => [
      g.world_id,
      g.name + (g.password ? " (password)" : ""),
      [g.region, g.city, g.map, g.mode, g.rules].filter(Boolean).join(" · "),
      chip(g.status === "in_progress" ? "Playing" : (g.status === "full" ? "Full (Staging)" : "Open to join")),
      g.host + (g.host_address ? " (" + g.host_address + ")" : ""),
      group(...(g.players || []).map(q => chip(q.name + ": " + q.platform)), el("span", (g.player_count || 0) + "/" + (g.max_players || 8), "mute")),
      dur(g.age_s || 0),
      btn("Close", "danger", () => act({ action: "uya_close_game", world_id: g.world_id }, "Close UYA match " + g.world_id + " (" + g.name + ")?"))
    ]), "No open UYA matches.");
    table($("uyaChannels"), ["ID", "City / Room Name", "Type", "Players", "Games", "Password"], (snap.channels || []).map(ch => [
      ch.id,
      ch.display_name || ch.name,
      chip(ch.kind || "city"),
      `${ch.player_count || 0} / ${ch.max_players || 64}`,
      ch.game_count || 0,
      ch.password ? "Required" : "Open"
    ]), "No active UYA lobby channels.");
  }
}
for (const [part, id, title, body, , , limit] of uyaPairs) $(id).addEventListener("submit", event => {
  event.preventDefault();
  const separator = !$(title).value ? 0 : part === "eula" ? 1 : 2;
  if ($(title).value.length + separator + $(body).value.length > limit) {
    toast("The title, separator and body must fit " + limit + " bytes.", true); return;
  }
  act({ action: "uya_menu", part, title: $(title).value, body: $(body).value });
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
const DC_UYA_MAPS = [
  "Bakisi Isles", "Hoven Gorge", "Outpost X12", "Korgon Outpost", "Metropolis",
  "Blackwater City", "Command Center", "Blackwater Docks", "Aquatos Sewers", "Marcadia Palace"
];
const DC_UYA_MODES = ["Siege", "Capture the Flag", "Deathmatch", "Team Deathmatch"];
const DC_OB1_SCENARIOS = [
  "Outbreak", "Below Freezing Point", "The Hive", "Hellfire", "Decisions, Decisions"
];
const DC_OB2_SCENARIOS = [
  "Wild Things", "Underbelly", "Flashback", "Desperate Times", "End of the Road",
  "Elimination 1", "Elimination 2", "Elimination 3", "Showdown 1", "Showdown 2", "Showdown 3"
];
const DC_OB_DIFFS = ["Easy", "Normal", "Hard", "Very Hard"];
const DC_PLATS = [
  ["ps2", "PS2"], ["pcsx2", "PCSX2"], ["ps3", "PS3"],
  ["pc", "PC"], ["linux", "Linux"], ["macos", "macOS"],
  ["xbox", "Xbox"], ["ps5", "PS5"], ["ps4", "PS4"],
  ["vita", "PS Vita"], ["switch", "Switch"], ["switch2", "Switch 2"]
];
let dcState = null, dcServerSpec = "", dcDirty = false, dcDragKind = "", dcDragIdx = -1, dcCurrentGame = "sfos";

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
  kb("always_green_border", c.always_green_border);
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
  dcState.always_green_border = $("dcAlwaysGreenBorder").checked;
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
  const isUya = dcCurrentGame === "rcuya";
  const isOb1 = dcCurrentGame === "reobf1";
  const isOb2 = dcCurrentGame === "reobf2";
  const isOb = isOb1 || isOb2;
  dcState.title_us = $("dcTitleUs").value || (isUya ? "Ratchet & Clank: Up Your Arsenal (NTSC-U/C)" : (isOb2 ? "Resident Evil Outbreak File #2 (NTSC-U/C)" : (isOb1 ? "Resident Evil Outbreak (NTSC-U/C)" : "Syphon Filter: The Omega Strain (NTSC-U/C)")));
  dcState.title_pal = $("dcTitlePal").value || (isUya ? "Ratchet & Clank 3 (PAL)" : (isOb2 ? "Resident Evil Outbreak File #2 (PAL)" : (isOb1 ? "Resident Evil Outbreak (PAL)" : "Syphon Filter: The Omega Strain (PAL)")));
  dcState.title_jp = $("dcTitleJp").value || (isUya ? "Ratchet & Clank: Up Your Arsenal (NTSC-J)" : (isOb2 ? "Biohazard Outbreak File 2 (NTSC-J)" : (isOb1 ? "Biohazard Outbreak (NTSC-J)" : "Syphon Filter: The Omega Virus (NTSC-J)")));
  dcState.image_us = $("dcImageUs").value.trim();
  dcState.image_pal = $("dcImagePal").value.trim();
  dcState.image_jp = $("dcImageJp").value.trim();
  dcState.logo_url = $("dcLogoUrl").value.trim();
  dcState.status_open = $("dcStatusOpen").value || "Open to join";
  dcState.status_full = $("dcStatusFull").value || "Full";
  dcState.status_in_progress = $("dcStatusProg").value || "Playing";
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
function dcPlatformIconUrl(tag, imgData) {
  const emoji = tag && (tag.match(/<a?:[^:>]+:(\d{15,22})>/) || tag.match(/\/emojis\/(\d{15,22})/) || tag.match(/^(\d{15,22})$/));
  // The card renderer resolves Discord emoji before considering uploaded text badges.
  if (emoji) return "https" + "://cdn.discordapp.com/emojis/" + emoji[1] + ".png";
  return imgData && imgData.startsWith("data:image/") ? imgData : "";
}
function dcRenderPlatformConfig() {
  const box = $("dcPlatList");
  box.replaceChildren();
  const makeRow = (k, label, getIco, setIco, getImg, setImg, onDelete) => {
    const item = el("div", null, "dc-plat-item");
    const icoBox = el("span", null, "dc-plat-ico");
    const imgData = getImg();
    const tagVal = getIco();
    const previewUrl = dcPlatformIconUrl(tagVal, imgData);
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
          const scale = Math.min(48 / img.naturalWidth, 20 / img.naturalHeight);
          cv.width = dcCurrentGame === "sfos" ? Math.max(1, Math.round(img.naturalWidth * scale)) : 20;
          cv.height = dcCurrentGame === "sfos" ? Math.max(1, Math.round(img.naturalHeight * scale)) : 20;
          const ctx = cv.getContext("2d");
          ctx.drawImage(img, 0, 0, cv.width, cv.height);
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
  const visiblePlats = (dcCurrentGame === "rcuya" || dcCurrentGame === "reobf1" || dcCurrentGame === "reobf2")
    ? DC_PLATS.filter(([k]) => k === "ps2" || k === "pcsx2" || k === "ps3")
    : DC_PLATS;
  for (const [k, label] of visiblePlats) {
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
function dcTrimPlatformIcon(im) {
  // Match the renderer's alpha crop before fitting the artwork into the player line.
  const canvas = el("canvas", null, "dc-inl-ico");
  const w = canvas.width = im.naturalWidth, h = canvas.height = im.naturalHeight;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(im, 0, 0);
  const pixels = ctx.getImageData(0, 0, w, h);
  let left = w, top = h, right = -1, bottom = -1;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      if (!pixels.data[4 * (y * w + x) + 3]) continue;
      left = Math.min(left, x); right = Math.max(right, x);
      top = Math.min(top, y); bottom = Math.max(bottom, y);
    }
  }
  if (right < 0 || (left === 0 && top === 0 && right === w - 1 && bottom === h - 1)) return;
  canvas.width = right - left + 1;
  canvas.height = bottom - top + 1;
  ctx.putImageData(pixels, -left, -top);
  im.replaceWith(canvas);
}
function dcAppendFormattedText(container, s) {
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
}
function dcAppendRichText(container, text) {
  const lines = String(text || "").split("\n");
  lines.forEach((line, li) => {
    if (li > 0) container.append(el("br"));
    let s = line;
    const allPlatEntries = DC_PLATS.map(([k]) => [dcState["icon_" + k], dcState["icon_img_" + k]])
      .concat((dcState.extra_platforms || []).map((ep) => [ep.icon, ep.icon_img]));
    for (const [tag, imgData] of allPlatEntries) {
      const icoSrc = dcPlatformIconUrl(tag, imgData);
      if (dcState.player_show_platform && tag && icoSrc && s.includes(tag)) {
        const pos = s.indexOf(tag);
        dcAppendFormattedText(container, s.slice(0, pos));
        const im = el("img", null, "dc-inl-ico");
        if (dcCurrentGame === "sfos") {
          im.crossOrigin = "anonymous";
          im.onload = () => dcTrimPlatformIcon(im);
        }
        im.referrerPolicy = "no-referrer";
        im.src = icoSrc;
        container.append(im);
        s = s.slice(pos + tag.length).replace(/^ /, "");
        break;
      }
    }
    if (s.includes("\uD83D\uDEAB")) {
      const pos = s.indexOf("\uD83D\uDEAB");
      dcAppendFormattedText(container, s.slice(0, pos));
      const im = el("img", null, "dc-inl-ico");
      im.src = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEgAAABICAYAAABV7bNHAAAQkklEQVR42u1ba5BcxXX+TnffO+/Z3VlWPIwxslM4llI84/wAwq78IIrAICHNKIaQoCqXqEqcYDuuSlVSyeykynngJMapCjFyUgRSIJhBssGULEM5u0uBg8s4YAgQXMSElyVW0uzuvOfe7j75cefuzqy0ZJ88kj2lP5Lu3Nv93e98/fXpc4H1WI/1WI/1WI/1WI/1WI9TBL3rI2Cm/Cjohc0lArKdfyxh0/NZLoyCQcT/rwDK5/NiHCMCACYKW/QiEKThMUiMj2NidMS804C9QwAxZYsQm7LgApHt/p9scToD+EMkkQbLmGGwA9Fk7VWkdY/de0P/VA/AzOKFEqiUIwuA3/cAZYssSzky4d93HKifrYTeQpaHAbqQ2WwE0C+kI0jKAE5jYIxniagMkq8Q42kmMS5Fa+K+7UM/X+je7yuA8nkWoYYM58fU6Rdeci1I3AhjPqHiyRQRwfoejPbAxgBsmSlgBDEIQpAQEkK5EI4Ltha61ZgmIb5PoLvve/rWh1Eo2FDDCoVeZr6nARrOj6lQX7IHZ35TCPFl6UQvABF0qwa2xoDBDAgCKBgF0Xz1BgMgsmBmEIiEkiqaALOF0d5T7Ou/Lu3qv38t2USrvSJlSxClHJmdpcmLlIrfJqOxK6z2YNqNYPAMAZoHBnPAHp4bFQWQnHQdCJaZyYkmBUkF7bW+3/ZqX3wwd8ZzAUiwwOoJOa0mOMEdibOl8u8LN/JXUjlRv1ExDCIiEr0TJQMwASSFVCCpEF7CbMFGwxoNABpgmg8sM1sC2EmkpfHaDTb6S8Wd/Xd0j2M1piVWS29AxMOj4zJ3cOYf3fTA1632on6jakBChuAw2IKtEcohJ9GnnES/BBGs9svGa72sW/VndLv+tGk3X7LGL5NUcBJ9yon3SVIOga1hsA3mTwJE0q/PGDY67iT6vpH71sztGB0lCMHIs3hvMKjzxn77n/870ugbPBBJpra1Z8oagJx948wMsJWRuJROFH6zcgyM7wH2UWPxjODaG5NDH6xMbCEdAv6TD7854CYTHwJwMZPYCsYn3ERqQLebsF7TBHTrvj9MpC+j2rXKt6Ff313KbvZXg0m0GpozOQTacGL6O5FU/9ZWpewTkdOttUI5ULEU/Eb1JRD+TkoU91+TPr6QZzqVhuw4UDvTEbwb4N9zYskPe/UZsDWWSIiutPOjfRnHq808xPqR64AsSlnYlYC0IhoOj0KWcmROO17+p0i6f2urcmI+OExSMkO8pZvVP56q1S8p7kjfvv+a9PFskeVwfkzlmUXAwo52gDjQHKY8sxjOj6lskeW3diaPFHekbqvUjl6kW7W8kMpT0YQA29mVi4ic1kzZd5N914A+9Y1SjszwOOS7wqBwWd113+QXopmhr7UqUz4Bzjw2GBVNSt1qPFraNXAlAOx9ip19l0Av+a0y0/A4ZJiGuQPTHyep7pRudLNfn9EgUl1X+25qwGlNH//8gd1Df78SC0DLA6coS7mc2Vkqn68c9ym2RrDRJy/fwYpk3US/0I3aAx977mu7CxgFMAoUCna5aR0Cde2dr/S7/YMlN5r4lFebngOJmYVSFiS1hb24tD39Qp5ZzN/mrFmKbcpmGcxEwO3SiThsfHQLMjPbOdoL4TemjZvq2/Xi+V+4FwViYBTI55eX3kQ8sYX0cH5MPbhn43T1taNXe83qmJPoU7PpRkRW+5BOJMK+9w8A8EKpRO+IBmWLLAtENntgJhdJ9l/mNyoaJGQoyCQVqUhcMNuutyVkq1r23WT/7tyBqf0oEOdXAlKnEpAtFuXhW85rQ5/Yodv1F2U0IWefS0L6jRnjJgeu2FU6kS3lciZbZLnWKUZgxt4fQ039rPysjMY/qtsNJiIR0NqF1V4ZRK848fQv+/VpMwteQC4dTWeUV5u+v7hz4LP5PNNKaz6hvuy89+j5KpH6IVvtsA7SnZmtisbJtBovDpQzF+7bu3TtE0vcY0kQ8YnXpj/jJPt+0bQbds4hs1XxJAH0Z/HqzK/qduPf3FRGsrW6a5VRIZOyB6b2Fwrg/ChoJUwq5cgMj7E6cP0Zz/rt+l84sbREl5k07YZ1En2bpgenrwo3zmsG0MjoSPBgbfYG+TRn+2UkLrxK+aV4bWbfXTed267Ujm71m9XHI+mMYu4CCeS0q1OddJsOQMLo3FZlOek2ApNnFhJDX/VqU68INyZCxz3nxsze7jmsOkD5fLAK7Dhw/Gwh5RW6Wafw9wRm6UTJgm+9a8/GVrYE5/CN51VaJ7xtfrP6eCSZUd1MAuC0Z5k0vb9QoJUxiYjHxyFKOWqC+VYViREF7hoAhG7WCBAj2eLxDxSIbH4Jz1n0heMjwbXKik868XSMrTYAEZhZOBHp1aeOCh4sAkylLPw8s3joc0PV1omfb/NbHSbZhZgUpBtWwKSJEQSb3/7Mfq82fVyoiAy2IERstXETfTGW4pPBXEbFGqTYeMjWkUDbZ8XOqGgCYHq4lKNatggBIi4Q2QCkjwUgnSLdADjtygkdphtCJi0HJCLOFiFKn6YZgA+paAIAzJw7J5DlLb1zWUWAJkZGTGfVu9BoDxz+lkBsLcD2ewDT5PPjs5M7JUipeUwisWrCPTkE6pRGDjPsbCmOAWF0GyC6EGDqzGUVAWImEPH190z3g3AOaw8EUCDUQvr1GS2UehogHkGvCC4KJJDTqpR1pFuTlpFuI+OdYhnbf9edUku4+7XaBzN/KFt8fQBEvNh7Lwqg/GjwJnzH38CgfmsNQEQMsFAuGDganZl6EwAKoyefNPSC5J1akzoWIDLLpKULd/js6ZZ+w1o7KaQDBhhExMaAiPqMiG3ontOqABQc6gFkaUAqV8BaRsjd4CRi8q49G1sh0045+FmQhqot8rZ5jeoTb2cBZtNtKUzqPPvR3zqzDmCSpALCxYwtC8cV0oqBYE6rCFB44smOSgmlgrcSlNkZJEAkqot5K7MgbR+qVutvBSAtYAEi3T5pKUzqgElELSLqED1QpsDTGnfNjCKxcQJAetOod9/1v6RBB6TDN55Xqdbf2uY1O0w6hQVwukBatAWYq1q7YAaHgDGIA8nUa7dZ1bbJxoBnh9HRaaLEQvqzKJBOkW7dFiC7aAsQVCPzQT06zmx7dptsDdjaVlCRWNxYxeLKG8HNfEeWrW6DMFuEJzYazLwhW/wPN9CAxelFgchmi0V5+MbzKtXXOyAtYAFmhXsUjLdLNw41cyrFjEE2Jjg+AjOEINa+FsqZBoKS1KoBVOg8Whn/Lba2RkKiw12y2gcRzvLM4FnBlmTxFYJSLmfyzOLwLV1MSp0s3KEFyB2cniuVnIJJoQaS5Q+SlBlrfAYFgiCEAghTKqqPLYXtYimrAzBxDMxvCOUEdgxEzMaoWNp13cj5ANNiV4eF0k03TxbuxVYBgu0QkxV8sRNLCTDCApoVjgOAXr1n22mVt1ttl61BQd0lZwD6iXAiIO6ULxkspAIstgLEk0PjS94mdIPULHu/rpsLW4A5M3myBdhwDAwQQ4itNO9EVigXYPsMAAyPj8tVF+nAxgPMeCyornasEJHQ7ToA/szVD70Zn9gyYharQwv5pJm3sQCthSwAM5VysFfd8+oAgX9Nt+oAwgoiB5t75sc6nnv1V7HAxgMUEY94jYrfZeOF9drGSfafHWu52wHi4bHlHbX0pNvrHQuQWowFAPbugwKIo25yt5scyFjtmaBOzkxCSb8+00Qs/q/BXEbtmpRc83kWhQLZbOnEuIqnrtDNqgVIAjAyEhemXX8ONnNxIMDLbyIITyC2/stP06nE6YfceOqydrWsiYTq8l46mh5U7dr0/aVnb7s+u3mUgNddiMSz0ol9RPtN7qy22omnpVevfPeBbOaqpZ5uLMkHhTUhFvRNIRTN2nhAmlbNusnM+YzjNwdl0OUf2PVYgNBMJhe2ALkLvnh/KUfGUuJ33VTmF4zXsKEV6aQ7CaJvAsD46LhYw6J9sHZlS69HQYnnpRs9V/ut4E0xMymHiUTV17WLD+4642fh+dlygephUvL0Q260wyQxxyQwGyfZL/36zGEwf1w4bsb6HmaL9pE46XbjPzPlzAVrXrQHiIfHIUu5c5pg/KWMxokYNlyL2XgsHLdPUfTevXews+n5bOhqsWJNqp16WwIi6dWmrIomtpJUg9b3ZvuKCLDSjRCYvrLvZvKHR8fX/NgHAFM+DzpyFmQ5U/6RE0teoFs109EigK1xkxnpNSul0nX9ue6T2BUz6es/TafOOf2QG0td5lXLPUdKAJueHiJm48RT0qtXf7g5m7k0BPwdOFklfmFzifbdTD5J3svWGBKKERbJSUivNqXdeDqbPTjzQPZvfhAr5XJmeIzVipl0y3mVqcnjV3nN2pNOol/2bpKpp92GpILxPV9IurlAZJd7srri5oWdpeN/FOsb/Epr5qS2F+2mMko3a09av3FjKXf6y7O/W1ZLClO2+LxTyv2SBwC5g5UfCaUu0e0m93SvBd7Vj6YzTuPEsT84+NkNf/uONy+Evx3Oj8mJwhadLZ14MJLOXDO/N4iZtRNLKau9aQLnjzz91O1hc+dwfkxt2DzCm57HqTvqZzvwgzGGE8wWX4sJd2AvgD9ka89go9Hbmmf9aN+g06pMFR/Yldk9PDamJrZs0e9aA1V+FPSDjxyNDSQTjzjx1KXt6nyQrBXSEU4sBd2q/dgy39YW3oMPbR+qnupeABCYv17AbjjEaa9dzQqmL6l4cpNu1dBZrbp3FH4knXH82szEW5WprSM3nesVsLKj7ZW34OVZoED22jtf6Y/0n/YdJ568vF0p+0Rw0HX0CrCV0aQUUkG36q+C8V1D5rCQsWfj5aNH7tqzsdVzzH3nK9ENmYGz4eMSInEliK9U0cTZcx2zJHo6SgATTWeUV6+Ot8rtax763FA1HBve7S7X0GFffceb8dhQ+u5IMrmzXZmyQUGYZE9nKoGFikgVjcMaDd2seQCOAnwMTDNMLMBIE8QgiM9y4mmHSEC3G7C6bRigORMYrl4kIukB8urV+9+aOXHTxJ6NrXBMeK+0AXcPKHtw+k+FdEaFlKSbdc0E0T0pBlti2KATWkpSTlD8Jxlsgq2FtQZWe50yILjTI3zSPVQsqazxrdX6T0o7+/98/ljec43k4WcB1903eYUTjX9VRRO/YtoNGK9lOuUs0fvcIP+C6lKw8Qz66hH+od6aIVswINyoVJEYdKvxJOv2l4u7Bp/IM4uVas6a9El3F9YKBbLD+TF18Dc2PGa9Q5d69drnLdv/cpL9UsVSsnOerwEOep6DQ2ERLNUkAZJEFDCOO73VYBP8hkjFUtJJ9ktY+7Ju1H7n/nv2XF7cNfjEcH5MFYjsan8uRWv3lc+ce/703UcSmVT8OoD2MPPlTjzlMDOs34bVfpBFHX0KGUREgoSEUA6EEwERQTdrHgOPM/OdTVU7+PA1H2h0O228/z6HCr4T6zZpN3y79VGfvREwb2FrLwJwJglKSScKhC3P1sL4LbDlKoAjJMTTIBpjcsdL26MvzTOra/rdGL1Tn11mSxDzHXTQM1gfkuRt8BUNCRv4J8NauywmDbuTQOJYjwte4F7/ZyKfZzE8xmopDZXZIsvhMVb5Vfr+4n30UW9QX8oD9EKpdyybsuBgRQJW8/Om9ViP9ViP9ViP9ViP9ViPVYn/ATowUD/UdpKmAAAAAElFTkSuQmCC";
      container.append(im);
      s = s.slice(pos + 2).replace(/^ /, "");
    }
    dcAppendFormattedText(container, s);
  });
}
function dcMakeFallbackBox(reg) {
  const d = el("div");
  const isUya = dcCurrentGame === "rcuya";
  const isOb1 = dcCurrentGame === "reobf1";
  const isOb2 = dcCurrentGame === "reobf2";
  const isOb = isOb1 || isOb2;
  d.style.cssText = isUya
    ? "width:100%;height:100%;background:linear-gradient(145deg,#331c08,#7a3e0d 55%,#1b0f05);display:grid;place-items:center;text-align:center;padding:6px;color:#ffd28a;font-weight:700;font-size:10px;line-height:1.2;user-select:none"
    : isOb
      ? "width:100%;height:100%;background:linear-gradient(145deg,#2a090d,#66121c 55%,#130608);display:grid;place-items:center;text-align:center;padding:6px;color:#f7c5cc;font-weight:700;font-size:10px;line-height:1.2;user-select:none"
      : "width:100%;height:100%;background:linear-gradient(145deg,#10261b,#1d4b31 55%,#0c1712);display:grid;place-items:center;text-align:center;padding:6px;color:#a8e4c5;font-weight:700;font-size:10px;line-height:1.2;user-select:none";
  if (isUya) {
    d.append(el("div", "PlayStation 2"), el("div", "RATCHET & CLANK"), el("div", reg === "pal" ? "RATCHET & CLANK 3" : "UP YOUR ARSENAL"), el("div", reg === "pal" ? "PAL" : "NTSC-U/C"));
  } else if (isOb) {
    d.append(el("div", "PlayStation 2"), el("div", reg === "jp" ? "BIOHAZARD" : "RESIDENT EVIL"), el("div", isOb2 ? "OUTBREAK FILE #2" : "OUTBREAK"), el("div", reg === "pal" ? "PAL" : (reg === "jp" ? "NTSC-J" : "NTSC-U/C")));
  } else {
    d.append(el("div", "PlayStation 2"), el("div", "SYPHON FILTER"), el("div", reg === "jp" ? "OMEGA VIRUS" : "OMEGA STRAIN"), el("div", reg === "pal" ? "PAL" : (reg === "jp" ? "NTSC-J" : "NTSC-U/C")));
  }
  return d;
}
function dcMakeCoverSvg(reg) {
  let url = reg === "pal" ? dcState.image_pal : (reg === "jp" ? dcState.image_jp : dcState.image_us);
  const rendered = dcState.render_card_image || ["right_bottom", "right_both"].includes(dcState.thumbnail_mode);
  if (dcCurrentGame === "sfos" && rendered && !(url || "").startsWith("data:image/")) {
    url = window.sfosCoverPreviews?.[reg] || url;
  }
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
    const fallbackTitle = dcCurrentGame === "rcuya" ? "RATCHET & CLANK: UP YOUR ARSENAL"
      : (dcCurrentGame === "reobf2" ? "RESIDENT EVIL OUTBREAK FILE #2"
      : (dcCurrentGame === "reobf1" ? "RESIDENT EVIL OUTBREAK" : "SYPHON FILTER: THE OMEGA STRAIN"));
    wrap.append(el("div", fallbackTitle));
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
)HTML";

constexpr const char* kScriptDiscordPreview = R"HTML(function dcRenderPreview() {
  if (!dcState) return;
  const isUya = dcCurrentGame === "rcuya";
  const isOb1 = dcCurrentGame === "reobf1";
  const isOb2 = dcCurrentGame === "reobf2";
  const isOb = isOb1 || isOb2;
  const isSfos = dcCurrentGame === "sfos";
  const st = $("dcPrevState").value;
  const reg = $("dcPrevRegion").value;
  const mIdx = Number($("dcPrevMission").value) || 0;
  const fltIdx = Number($("dcPrevFilter").value) || 0;
  const fltNames = ["None", "Contacts Only", "Cell Only"];
  const fltText = fltNames[fltIdx] || "None";
  const mInfo = DC_MISSIONS[mIdx] || ["Carthage 1", "7:00", "Carthage, Michigan: Quarantine Zone", 1];
  const obScens = isOb2 ? DC_OB2_SCENARIOS : DC_OB1_SCENARIOS;
  const mission = isUya ? (DC_UYA_MAPS[mIdx] || "Bakisi Isles")
                : (isOb ? (obScens[mIdx] || obScens[0]) : mInfo[0]);
  const parTime = mInfo[1], missionLoc = mInfo[2], missionNum = (isUya || isOb) ? (mIdx + 1) : mInfo[3];
  const uyaMode = DC_UYA_MODES[fltIdx] || "Siege";
  const obDiff = DC_OB_DIFFS[fltIdx] || "Normal";
  const curPlayers = isUya
    ? (st === "open" ? 2 : (st === "full" ? 8 : (st === "progress" ? 6 : 4)))
    : (st === "open" ? 1 : (st === "full" ? 4 : (st === "progress" ? 3 : 2)));
  const maxPlayers = isUya ? 8 : 4;
  const ended = (st === "ended");
  $("dcPrevBotName").textContent = dcState.bot_username || (isOb ? "UmbrellaNet" : "Omega Server");
  const embed = $("dcPrevEmbed");
  embed.classList.toggle("dc-sfos", isSfos);
  embed.querySelectorAll(":scope > [data-free-id]").forEach(node => node.remove());
  const fixedGreen = isSfos && dcState.always_green_border;
  embed.style.borderLeftColor = fixedGreen || st === "open" ? "#78b159" : (ended ? "#dd2e44" : (st === "full" ? "#55acee" : "#fdcb58"));

  let baseTitle = reg === "pal" ? dcState.title_pal : (reg === "jp" ? dcState.title_jp : dcState.title_us);
  if (!dcState.show_title_region) baseTitle = baseTitle.replace(/\s*\([^)]*\)\s*$/, "");
  const statusBadge = ended ? dcState.status_ended : (st === "progress" ? dcState.status_in_progress : (st === "full" ? dcState.status_full : dcState.status_open));
  const statusPfx = ended ? "\uD83D\uDD34 " : (st === "progress" ? "\uD83D\uDFE1 " : (st === "full" ? "\uD83D\uDD35 " : "\uD83D\uDFE2 "));
  const fullTitle = (dcState.show_title_status_prefix ? statusPfx : "") + baseTitle;

  let missionLine = "";
  if (dcState.show_mission_subtitle) {
    let pfx = dcState.mission_subtitle_prefix;
    if (pfx.includes("{num}")) pfx = missionNum > 0 ? pfx.replace("{num}", String(missionNum)) : pfx.replace("{num}", "").replace(/\s+/g, " ");
    if (!pfx.includes("**")) pfx = pfx.replace(/^\s*(.+?)\s*$/, "**$1** ");
    missionLine = pfx + mission;
  }

  const slotCodenames = ["Cobra", "Python", "Viper", "Dragon"];
  const slotPfx = (sIdx) => {
    if (isSfos && dcState.player_show_codename && dcState.player_show_host_prefix && sIdx === 0) {
      const hp = String(dcState.host_prefix || "Host").replace(/[:\s]+$/, "") || "Host";
      return "**" + slotCodenames[sIdx] + " (" + hp + "):** ";
    }
    if (isSfos && dcState.player_show_codename && sIdx < 4) return "**" + slotCodenames[sIdx] + ":** ";
    if (dcState.player_show_host_prefix && sIdx === 0) {
      const hp = String(dcState.host_prefix || "Host: ");
      return (isUya || isOb) ? hp : hp.replace(/^\s*(.+?)\s*$/, "**$1** ");
    }
    return "";
  };

  const fmtAgent = (sIdx, name, cell, rankCode, rankTitle, platKey, kd, acc, delta, charName) => {
    let out = slotPfx(sIdx);
    const ico = dcState.player_show_platform ? (dcState["icon_" + platKey] || "").trim() : "";
    if (ico && (isUya || isOb)) out += ico + " ";
    out += (isUya || isOb) ? ("**" + name + "**") : name;
    if (isOb && charName) out += " (" + charName + ")";
    if (!isOb && dcState.player_show_cell && cell) out += " [" + cell + "]";
    if (isSfos && (dcState.player_show_rank || dcState.player_show_full_rank)) {
      let rp = "";
      if (dcState.player_show_rank) rp = rankCode;
      if (dcState.player_show_full_rank) rp += (rp ? dcState.rank_separator : "") + rankTitle;
      out += dcState.rank_separator + rp;
    }
    if (isSfos && dcState.player_show_kd) out += " \u00B7 " + kd;
    if (isSfos && dcState.player_show_accuracy) out += " \u00B7 " + acc;
    if (isSfos && ended && dcState.player_show_deltas && delta) out += " (" + delta + ")";
    if (ico && isSfos) out += " " + ico;
    return out;
  };

  const sampleRoster = (isUya ? [
    fmtAgent(0, "Ratchet", "QForce", "", "", "ps2", "", "", "", ""),
    fmtAgent(1, "Clank", "QForce", "", "", "pcsx2", "", "", "", ""),
    fmtAgent(2, "Qwark", "QForce", "", "", "ps3", "", "", "", ""),
    fmtAgent(3, "Skidd", "Phoenix", "", "", "ps2", "", "", "", ""),
    fmtAgent(4, "Nefarious", "Biobliterator", "", "", "pcsx2", "", "", "", ""),
    fmtAgent(5, "Lawrence", "Biobliterator", "", "", "ps2", "", "", "", ""),
    fmtAgent(6, "Sasha", "Phoenix", "", "", "pcsx2", "", "", "", ""),
    fmtAgent(7, "Al", "Phoenix", "", "", "ps3", "", "", "", "")
  ] : isOb ? [
    "\u2605 " + fmtAgent(0, "Leon", "", "", "", "ps2", "", "", "", st === "open" ? "Kevin Ryman" : "Kevin Ryman \u00B7 J's BAR \u00B7 2300/2300 HP \u00B7 <50%"),
    fmtAgent(1, "Claire", "", "", "", "pcsx2", "", "", "", "Alyssa Ashcroft \u00B7 Staff Room \u00B7 1340/2000 HP \u00B7 50-79%"),
    fmtAgent(2, "Ada", "", "", "", "ps2", "", "", "", "Yoko Suzuki \u00B7 Rooftop \u00B7 1300/1300 HP \u00B7 <50%"),
    fmtAgent(3, "Marvin", "", "", "", "ps2", "", "", "", "Mark Wilkins \u00B7 Liquor Room \u00B7 2850/3000 HP \u00B7 <50%")
  ] : [
    fmtAgent(0, "Daniel", "", "T4", "Commander in Chief", "ps2", "142K/18D", "54%", "+12 kills, +45 shots", ""),
    fmtAgent(1, "Lian", "", "O3", "Intelligence Officer", "pc", "88K/14D", "49%", "+8 kills, +31 shots", ""),
    fmtAgent(2, "Gabe", "", "C6", "Intelligence Operations Commander", "ps5", "210K/22D", "61%", "+15 kills, +52 shots", ""),
    fmtAgent(3, "Teresa", "", "R3", "Intelligence Agent", "xbox", "34K/9D", "42%", "+5 kills, +19 shots", "")
  ]).slice(0, curPlayers);

  const hostLine = sampleRoster[0];
  const groupedLines = sampleRoster.join("\n");
  const extraLines = sampleRoster.length > 1 ? sampleRoster.slice(1).join("\n") : "None";
  const uyaScoreLimit = fltIdx === 1 ? "5 Caps" : (fltIdx >= 2 ? "25 Kills" : "Base Destroyed");

  const builtFields = [];
  dcState.fields.forEach((f, idx) => {
    const showField = f.enabled || (f.id === "runtime" && ended && dcState.show_runtime_on_end);
    if (!showField) return;
    const name = f.label || f.default_label || f.id;
    const add = (n, v) => builtFields.push({ id: f.id, name: n, value: v, inline: f.inline, idx });
    if (f.id === "status") add(name, statusBadge);
    else if (f.id === "town") add(name, isOb2 ? "FREE AREA 1" : "Down Town");
    else if (f.id === "area") add(name, "Area 1");
    else if (f.id === "scenario") add(name, mission);
    else if (f.id === "difficulty") add(name, obDiff);
    else if (f.id === "nightmare") add(name, "Off");
    else if (f.id === "infinity") add(name, "Off");
    else if (f.id === "game_mode") add(name, uyaMode);
    else if (f.id === "city") add(name, "Aquatos");
    else if (f.id === "server_region") add(name, isUya ? "Aquatos" : (isOb ? (reg === "jp" ? "JP (cnLBS)" : (reg === "pal" ? "PAL (SNAP)" : "USA (SNAP)")) : "USA"));
    else if (f.id === "filter") add(name, fltText);
    else if (f.id === "time_limit") add(name, "15 min");
    else if (f.id === "score_limit") add(name, uyaScoreLimit);
    else if (f.id === "vehicles") add(name, "Enabled");
    else if (f.id === "friendly_fire") add(name, "Off");
    else if (f.id === "nodes") add(name, "Nodes: On \u00B7 Base Defenses: On");
    else if (f.id === "weapons") add(name, "Gravity Bomb, Blitz Cannon, Flux Rifle, Mini Rocket Tube, Lava Gun, Morph-O-Ray, Mines, Holoshield");
    else if (f.id === "rules") add(name, "15 min, " + uyaScoreLimit + ", Vehicles");
    else if (f.id === "par_time") add(name, parTime);
    else if (f.id === "max_agents") add(name, String(maxPlayers));
    else if (f.id === "platform") add(name, "PS2 / PCSX2 / PS3");
    else if (f.id === "agency_cell") { if (fltIdx === 2) add(name, "\u2205 No cell"); }
    else if (f.id === "roster") add(name + " (" + curPlayers + "/" + maxPlayers + ")", groupedLines);
    else if (f.id === "mission") add(name, mission);
    else if (f.id === "mission_location") add(name, missionLoc);
    else if (f.id === "game_region") add(name, isUya ? (reg === "pal" ? "PAL (SCES-52456)" : "NTSC-U/C (SCUS-97353)") : (isOb2 ? (reg === "pal" ? "PAL (SLES-53319)" : (reg === "jp" ? "NTSC-J (SLPM-65692)" : "NTSC-U/C (SLUS-20984)")) : (isOb1 ? (reg === "pal" ? "PAL (SLES-51589)" : (reg === "jp" ? "NTSC-J (SLPM-65428)" : "NTSC-U/C (SLUS-20765)")) : (reg === "pal" ? "PAL (SCES-52033)" : (reg === "jp" ? "NTSC-J (SCKA-20032)" : "NTSC-U/C (SCUS-97264)")))));
    else if (f.id === "agents_count") add(name, curPlayers + " / " + maxPlayers);
    else if (f.id === "runtime") add(name, ended ? (isUya ? "8m 12s" : (isOb ? "12m 22s" : "3m 1s")) : (isOb ? (st === "progress" ? "Started 4 minutes ago (live)" : "Starts in 28 minutes (live)") : "4m 18s"));
    else if (f.id === "host") add(name, hostLine);
    else if (f.id === "players_only") add(name + " (" + curPlayers + "/" + maxPlayers + ")", extraLines);
    else if (f.id === "room_name") add(name, isUya ? "Ratchet" : (isOb ? "Leon's Room" : "Daniel"));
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

  const topTitle = $("dcPrevTopTitle"), main = $("dcPrevMain"), footKeep = $("dcPrevFoot");
  if (footKeep && footKeep.parentNode === main) embed.append(footKeep);
  topTitle.replaceChildren();
  main.replaceChildren();
)HTML";

constexpr const char* kScriptDiscordPreview2 = R"HTML(
  const order = (dcState.section_order || "title,subtitle,fields").split(",");
  order.forEach((sec, sIdx) => {
    const sectionParent = isSfos && sIdx < order.indexOf("fields") ? topTitle : main;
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
      sectionParent.append(secEl);
    } else if (sec === "subtitle") {
      if (missionLine) {
        const d = el("div", null, "dc-embed-desc");
        dcAppendRichText(d, missionLine);
        secEl.append(d);
        dcBindFreeItem(secEl, "sec_subtitle", embed);
        sectionParent.append(secEl);
      }
    } else if (sec === "fields") {
      const grid = el("div", null, "dc-embed-fields");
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
        grid.append(card);
      });
      secEl.append(grid);
      if (isOb) {
        const obGrid = el("div");
        obGrid.style.cssText = "margin-top:10px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px";
        const obSample = [
          { nm: "Leon \u2605", ch: "KEVIN \u00B7 NTSC-U/C", rm: st === "open" ? "Waiting Room" : "J's BAR", hp: "2300", pct: 100, col: "#16a34a", vir: st === "open" ? "0%" : "<50%", vcol: "#38bdf8", gear: ".45", pack: false },
          { nm: "Claire", ch: "ALYSSA \u00B7 NTSC-U/C", rm: "Staff Room", hp: "1340", pct: 67, col: "#d97706", vir: "50-79%", vcol: "#fbbf24", gear: "PICK", pack: false },
          { nm: "Ada", ch: "YOKO \u00B7 NTSC-J", rm: "Rooftop", hp: "1300", pct: 100, col: "#16a34a", vir: "<50%", vcol: "#38bdf8", gear: "BAG", pack: true },
          st === "progress"
            ? { nm: "Jim", ch: "JIM \u00B7 SNAP", departed: "Died \u00B7 03:14 in" }
            : { nm: "Marvin", ch: "MARK \u00B7 NTSC-U/C", rm: "Liquor Room", hp: "3000", pct: 100, col: "#16a34a", vir: "<50%", vcol: "#38bdf8", gear: "9MM", pack: false }
        ];
        for (let si = 0; si < 4; ++si) {
          const sc = el("div");
          const activeSeat = si < curPlayers || (st === "progress" && si === 3);
          if (!activeSeat) {
            sc.style.cssText = "border:1px dashed #273a80;border-radius:5px;padding:10px;background:rgba(6,10,36,.45);color:#6c82c4;font-size:11px;display:grid;place-items:center";
            sc.textContent = "Free seat";
          } else if (obSample[si].departed) {
            sc.style.cssText = "border:1px solid #2b3f8c;border-radius:5px;padding:7px;background:rgba(8,12,38,.72);opacity:.7;font-size:11px";
            sc.append(el("div", obSample[si].nm + " \u00B7 " + obSample[si].ch), el("div", obSample[si].departed));
          } else {
            const d = obSample[si];
            sc.style.cssText = "border:1px solid #2b3f8c;border-radius:5px;padding:7px;background:#091136;display:flex;flex-direction:column;gap:4px;font-size:11px";
            const top = el("div", d.nm + " \u00B7 " + d.ch);
            top.style.fontWeight = "700";
            const loc = el("div", d.rm);
            loc.style.cssText = "color:#7dd3fc;font-size:10px";
            const barRow = el("div");
            barRow.style.cssText = "display:flex;gap:4px;align-items:center";
            const bar = el("div");
            bar.style.cssText = "position:relative;flex:1;height:14px;background:#0b1230;border:1px solid #2e4392;border-radius:3px;overflow:hidden";
            const fill = el("div");
            fill.style.cssText = "height:100%;width:" + d.pct + "%;background:" + d.col;
            const hpt = el("div", d.hp);
            hpt.style.cssText = "position:absolute;inset:0;display:grid;place-items:center;font-size:9px;font-weight:800;color:#fff";
            bar.append(fill, hpt);
            const vp = el("span", d.vir);
            vp.style.cssText = "padding:0 4px;border-radius:3px;border:1px solid " + d.vcol + ";color:" + d.vcol + ";font-size:9px;font-weight:800";
            barRow.append(bar, vp);
            const inv = el("div", "[Slot 1] [Slot 2] [Slot 3] [Slot 4] | [" + d.gear + "]" + (d.pack ? " + [4-Slot Pack]" : ""));
            inv.style.cssText = "color:#93c5fd;font-size:9px";
            sc.append(top, loc, barRow, inv);
          }
          obGrid.append(sc);
        }
        secEl.append(obGrid);
      }
      main.append(secEl);
      $("dcPrevLowerBody").classList.add("hidden");
    }
  });
)HTML";

constexpr const char* kScriptDiscord4 = R"HTML(
  const thumbWrap = $("dcPrevThumbWrap"), bannerWrap = $("dcPrevBannerWrap");
  thumbWrap.replaceChildren(); bannerWrap.replaceChildren();
  thumbWrap.style.cssText = "display:flex;flex-direction:column;gap:8px;align-items:center;align-self:start";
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
  if (tmode === "right_bottom" || tmode === "right_both" || tmode === "right") {
    if (!isSfos && tmode !== "right" && dcState.show_top_logo !== false) thumbWrap.append(makeLogoBox());
    const thCov = el("div", null, "dc-thumb");
    thCov.style.cssText = "width:" + covW + "px;height:" + covH + "px;border-radius:6px;box-shadow:0 4px 12px rgba(0,0,0,.35)";
    thCov.title = "Drag the corner to resize cover art, or uncheck Grid Lock to place it anywhere.";
    thCov.append(dcMakeCoverSvg(reg));
    dcAttachResizeGrip(thCov, "art_cover");
    bindArtDrag(thCov, "art_cover");
    thumbWrap.append(thCov);
  } else if (tmode === "logo_top_cover_bottom" || tmode === "logo_only") {
    if (!isSfos && dcState.show_top_logo !== false) thumbWrap.append(makeLogoBox());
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
  foot.replaceChildren();
  const dnsIp = window.dcServerDnsIp || "127.0.0.1";
  $("dcPrevDns").classList.toggle("hidden", !isSfos);
  $("dcPrevIp").textContent = dnsIp;
  if (!isSfos) {
    const dnsRow = el("div");
    dnsRow.style.cssText = "color:#dbdee1;font-size:12px;margin-bottom:4px;user-select:text";
    const ipCode = el("code", dnsIp);
    ipCode.style.cssText = "background:#1e1f22;color:#f2f3f5;padding:1px 6px;border-radius:4px;font-size:12px;user-select:all;cursor:pointer;border:1px solid #3f4147";
    ipCode.title = "Click or highlight to copy server IP";
    ipCode.addEventListener("click", () => dcCopyDns(ipCode));
    dnsRow.append(el("strong", "DNS: "), ipCode);
    foot.append(dnsRow);
  }
  if (dcState.show_timestamp) {
    const now = new Date();
    const date = now.toLocaleDateString("en-US", {timeZone:"UTC", weekday:"short", month:"short", day:"numeric", year:"numeric"});
    const time = now.toLocaleTimeString("en-US", {timeZone:"UTC", hour:"numeric", minute:"2-digit", hour12:true});
    const timeRow = el("div");
    if (isSfos) {
      timeRow.append(el("strong", "Started: "), `${date} at ${time} UTC`);
    } else {
      timeRow.textContent = "Today at 7:01 PM";
    }
    timeRow.style.cssText = isSfos ? "font-size:14px;line-height:20px" : "font-size:11px";
    foot.append(timeRow);
  }
  foot.style.marginTop = "auto";
  foot.style.paddingTop = "8px";
  foot.classList.toggle("hidden", !foot.childElementCount);
  main.append(foot);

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

async function dcCopyDns(code) {
  try {
    await navigator.clipboard.writeText(code.textContent);
    toast("Copied DNS IP: " + code.textContent);
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren(code);
    toast("Clipboard unavailable. Copy the selected IP manually.", true);
  }
}
$("dcCopyIp").addEventListener("click", () => dcCopyDns($("dcPrevIp")));

function dcConfigurePreviewControls(gameId) {
  const isUya = gameId === "rcuya";
  const isOb1 = gameId === "reobf1";
  const isOb2 = gameId === "reobf2";
  const isOb = isOb1 || isOb2;
  const isSfos = gameId === "sfos";
  if ($("dcPrevMission").dataset.game === gameId) return;
  $("dcPrevMission").dataset.game = gameId;
  $("dcLblMissionSub").textContent = isUya ? "Show Map under Game Name" : (isOb ? "Show Scenario under Game Name" : "Show Mission under Game Name");
  $("dcLblRuntimeEnd").textContent = isUya ? "Show Match Time when Match Ends" : "Show Session Time when Match Ends";
  $("dcLblMissionPrefix").textContent = isUya ? "Map Line Prefix (no space before colon, 1 after)" : (isOb ? "Scenario Line Prefix (no space before colon, 1 after)" : "Mission Line Prefix (no space before colon, 1 after)");
  for (const id of ["dcShowTopLogo", "dcLogoUrl", "dcLogoW"])
    $(id).closest("label").classList.toggle("hidden", isSfos);
  $("dcAlwaysGreenBorder").closest("label").classList.toggle("hidden", !isSfos);
  $("dcLblThumbMode").textContent = isSfos ? "Cover Art Placement" : "Logo & Cover Art Placement";
  const placement = isSfos ? [
    ["right_bottom", "Beside first field row (wide image)"], ["right", "Right thumbnail (native embed)"]
  ] : [
    ["right_bottom", "Right Side: Logo Top + Game Art Bottom-Right"],
    ["right_both", "Right Side: Logo Top + Game Art Middle-Right"], ["right", "Right Side: Game Art Only (Top-Right)"],
    ["logo_only", "Right Side: Logo Only (Top-Right)"], ["logo_top_cover_bottom", "Top-Right Logo + Bottom-Left Game Art"]
  ];
  fillOptions($("dcThumbMode"), [...placement, ["bottom", "Bottom Large Cover Art"], ["none", "Hidden"]], "right_bottom");
  $("dcWrapTitleJp").classList.toggle("hidden", isUya);
  $("dcWrapImageJp").classList.toggle("hidden", isUya);
  $("dcLblStatusSub").textContent = isUya ? "Staging Lobby vs Active Match" : (isOb ? "Staging Room vs Active Match" : "Loadout vs In-Match");
  $("dcLblStatusOpen").textContent = isUya ? "Open to Join (in Staging Lobby)" : (isOb ? "Open to Join (in Room)" : "Open to Join (in Loadout)");
  $("dcLblStatusFull").textContent = isUya ? "Full (in Staging Lobby, not started)" : (isOb ? "Full (in Room, not started)" : "Full (in Loadout, not started)");
  $("dcLblStatusProg").textContent = isUya ? "Playing (Match started)" : (isOb ? "Playing (Scenario started)" : "Playing (Mission started)");
  $("dcLblStatusEnded").textContent = (isUya || isOb) ? "Match Ended" : "Mission Ended";
  $("dcWrapRankSep").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlCodename").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlRank").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlFullRank").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlKd").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlAcc").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlDeltas").classList.toggle("hidden", isUya || isOb);
  $("dcWrapPlCell").classList.toggle("hidden", isOb);
  $("dcLblPlCell").textContent = isUya ? "Inline Clan [Tag] on Player Line" : "Inline Cell [Tag] on Player Line";
  $("dcLblPrevMission").textContent = isUya ? "Map" : (isOb ? "Scenario" : "Mission");
  $("dcLblPrevFilter").textContent = isUya ? "Game Mode" : (isOb ? "Difficulty" : "Join Filter");
  const subName = isUya ? "Map" : (isOb ? "Scenario" : "Mission");
  fillOptions($("dcSectionOrder"), [
    ["title,subtitle,fields", `Game Title -> ${subName} -> Fields`],
    ["subtitle,title,fields", `${subName} -> Game Title -> Fields`],
    ["title,fields,subtitle", `Game Title -> Fields -> ${subName}`],
    ["fields,title,subtitle", `Fields -> Game Title -> ${subName}`]
  ], $("dcSectionOrder").value || "title,subtitle,fields");
  if (isUya) {
    fillOptions($("dcPrevState"), [
      ["open", "Open to join (2/8 Staging)"],
      ["full", "Full (8/8 Staging)"],
      ["progress", "Playing (6/8 Active)"],
      ["ended", "Match Ended"]
    ], $("dcPrevState").value || "open");
    fillOptions($("dcPrevRegion"), [
      ["us", "NTSC-U/C"],
      ["pal", "PAL"]
    ], $("dcPrevRegion").value === "jp" ? "us" : ($("dcPrevRegion").value || "us"));
    fillOptions($("dcPrevMission"), DC_UYA_MAPS.map((m, i) => [String(i), m]), "0");
    fillOptions($("dcPrevFilter"), DC_UYA_MODES.map((m, i) => [String(i), m]), "0");
  } else if (isOb) {
    fillOptions($("dcPrevState"), [
      ["open", "Open to join (1/4 Staging)"],
      ["full", "Full (4/4 Staging)"],
      ["progress", "Playing (3/4 Active)"],
      ["ended", "Match Ended"]
    ], $("dcPrevState").value || "open");
    fillOptions($("dcPrevRegion"), [
      ["us", "NTSC-U/C"],
      ["pal", "PAL"],
      ["jp", "NTSC-J"]
    ], $("dcPrevRegion").value || "us");
    const scens = isOb2 ? DC_OB2_SCENARIOS : DC_OB1_SCENARIOS;
    fillOptions($("dcPrevMission"), scens.map((m, i) => [String(i), m]), "0");
    fillOptions($("dcPrevFilter"), DC_OB_DIFFS.map((m, i) => [String(i), m]), "1");
  } else {
    fillOptions($("dcPrevState"), [
      ["open", "Open to join (1/4 Loadout)"],
      ["full", "Full (4/4 Loadout)"],
      ["progress", "Playing (3/4 Active)"],
      ["ended", "Mission Ended"]
    ], $("dcPrevState").value || "open");
    fillOptions($("dcPrevRegion"), [
      ["us", "NTSC-U/C"],
      ["pal", "PAL"],
      ["jp", "NTSC-J"]
    ], $("dcPrevRegion").value || "us");
    fillOptions($("dcPrevMission"), [
      ["0","Carthage 1"],["1","Carthage 2"],["2","Carthage 3"],["3","Belarus 1"],["4","Belarus 2"],
      ["10","Kyrgyzstan"],["11","Yemen 1"],["5","Yemen 2"],["12","Minsk"],["13","Chechnya"],
      ["14","Lorelei"],["6","Tokyo"],["7","Myanmar"],["15","Zurich"],["16","Montenegro"],
      ["8","Ukraine"],["9","Italy"],["17","Training Center"]
    ], "0");
    fillOptions($("dcPrevFilter"), [
      ["0","None"],["1","Contacts Only"],["2","Cell Only (shows Agency Cell)"]
    ], "0");
  }
}

function syncDiscordCard(dc, gameId = "sfos") {
  const switchedGame = dcCurrentGame !== gameId;
  if (dcDirty && dcState && !switchedGame) return;
  dcCurrentGame = gameId;
  dcDirty = false;
  dcConfigurePreviewControls(gameId);
  dcState = JSON.parse(JSON.stringify(dc));
  if (dcState.thumbnail_mode === "split_logo" || dcState.thumbnail_mode === "bottom_right")
    dcState.thumbnail_mode = "right_bottom";
  if (gameId === "sfos") {
    const legacyModes = {right_both: "right_bottom", logo_top_cover_bottom: "bottom", logo_only: "none"};
    dcState.thumbnail_mode = legacyModes[dcState.thumbnail_mode] || dcState.thumbnail_mode;
    dcState.show_top_logo = false;
  }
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
  $("dcAlwaysGreenBorder").checked = Boolean(dcState.always_green_border);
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

for (const id of ["dcShowTitleRegion","dcShowTitlePrefix","dcAlwaysGreenBorder","dcShowMissionSub","dcShowTopLogo","dcShowTimestamp","dcShowRuntimeEnd",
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
  const j = await act({ action: "discord", game_id: currentModule || "sfos", operation: "set_card", spec });
  if (!j || !j.ok) dcDirty = true;
  dcMarkDirty();
});
$("dcResetCardBtn").addEventListener("click", async () => {
  dcDirty = false;
  await act({ action: "discord", game_id: currentModule || "sfos", operation: "reset_card" }, "Reset Discord card layout and fields to default?");
});
$("dcTestCardBtn2").addEventListener("click", async () => {
  if (!dcState) return;
  dcReadInputs();
  const spec = dcBuildSpec(dcState);
  dcDirty = false;
  await act({
    action: "discord",
    game_id: currentModule || "sfos",
    operation: "test",
    spec,
    preview_state: $("dcPrevState").value,
    preview_region: $("dcPrevRegion").value,
    preview_mission: $("dcPrevMission").value,
    preview_filter: $("dcPrevFilter").value
  });
});
async function downloadSfcoExport(url, fallbackName) {
  try {
    const r = await fetch(url, { credentials: "same-origin", headers: { "X-Omega-Admin": "1" } });
    if (r.status === 401) return showLogin("Your session ended. Sign in again.");
    if (!r.ok) return toast("Export failed (HTTP " + r.status + ")", true);
    const blob = await r.blob();
    const disp = r.headers.get("Content-Disposition") || "";
    const match = /filename="([^"]+)"/.exec(disp);
    const a = el("a");
    a.href = URL.createObjectURL(blob);
    a.download = match ? match[1] : fallbackName;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  } catch (e) {
    toast("Export download failed.", true);
  }
}
async function loadSfcoMissions() {
  const mgame = $("sfcoMissionGame") ? $("sfcoMissionGame").value : "sfco";
  const q = $("sfcoMissionQuery").value.trim();
  const flt = $("sfcoMissionFilter").value;
  const j = await api("/api/sfco/missions?game=" + encodeURIComponent(mgame) + "&q=" + encodeURIComponent(q) + "&filter=" + encodeURIComponent(flt));
  if (j._status === 401) return showLogin("Your session ended. Sign in again.");
  if (j._status !== 200) {
    table($("sfcoMissionsTable"), ["Missions"], [], j.error || ("HTTP " + j._status));
    return;
  }
  $("sfcoMissionCount").textContent = "(" + (j.total ?? 0) + " " + mgame.toUpperCase() + ")";
  table($("sfcoMissionsTable"),
    ["ID", "Name / Hash", "Author / Owner", "Theme / Mode", "Rating / Reports", "Activity / Size", "Status", "Actions"],
    (j.missions || []).map((m) => {
      const nameCell = el("div");
      nameCell.append(el("b", m.name || "Untitled"), el("div", m.hash || "-", "mute"));
      const ownerCell = el("div");
      ownerCell.append(el("span", m.author || "-"), el("div", "Account #" + m.owner_account, "mute"));
      const modeCell = el("div", "Theme " + m.theme + " · Mode " + m.combat_type + " · Terrain " + m.terrain);
      const ratingCell = el("div");
      ratingCell.append(el("span", Number(m.average_rating || 0).toFixed(2) + " ★ (" + m.star_votes + ")"));
      if (m.inappropriate_reports > 0) ratingCell.append(" ", chip(m.inappropriate_reports + " report(s)"));
      const statsCell = el("div", m.downloads + " dl · " + m.plays + " plays · " + m.raw_size + " B");
      const statusCell = group(
        chip(m.hidden ? "Hidden" : "Visible"),
        ...(m.featured ? [chip("Featured")] : []),
        ...(m.is_inappropriate ? [chip("Inappropriate")] : [])
      );
      const actions = group(
        btn(m.hidden ? "Unhide" : "Hide", "", () => act({
          action: "sfco_mission", game: mgame, operation: m.hidden ? "unhide" : "hide", mission_id: m.id
        })),
        btn(m.featured ? "Unfeature" : "Feature", "", () => act({
          action: "sfco_mission", game: mgame, operation: "feature", mission_id: m.id, enabled: m.featured ? "0" : "1"
        })),
        btn(m.is_inappropriate ? "Clear flag" : "Flag inapp.", "", () => act({
          action: "sfco_mission", game: mgame, operation: "inappropriate", mission_id: m.id, enabled: m.is_inappropriate ? "0" : "1"
        })),
        btn("Export JSON", "", () => downloadSfcoExport("/api/sfco/missions/export?game=" + encodeURIComponent(mgame) + "&id=" + m.id, mgame + "_mission_" + m.id + ".json")),
        btn("Export ENCB", "", () => downloadSfcoExport("/api/sfco/missions/export?game=" + encodeURIComponent(mgame) + "&id=" + m.id + "&raw=1", mgame + "_mission_" + m.id + ".encb")),
        btn("Delete", "danger", () => act({
          action: "sfco_mission", game: mgame, operation: "delete", mission_id: m.id
        }, "Permanently delete " + mgame.toUpperCase() + " mission #" + m.id + " (" + m.name + ")?"))
      );
      return ["#" + m.id, nameCell, ownerCell, modeCell, ratingCell, statsCell, statusCell, actions];
    }),
    "No missions match the current filter.");
}
$("fSfcoMissionSearch").addEventListener("submit", (e) => { e.preventDefault(); loadSfcoMissions(); });
$("sfcoMissionGame").addEventListener("change", loadSfcoMissions);
$("sfcoMissionFilter").addEventListener("change", loadSfcoMissions);
$("sfcoMissionRefresh").addEventListener("click", loadSfcoMissions);
$("sfcoMissionExportAll").addEventListener("click", () => {
  const mgame = $("sfcoMissionGame") ? $("sfcoMissionGame").value : "sfco";
  downloadSfcoExport("/api/sfco/missions/export?game=" + encodeURIComponent(mgame), mgame + "_missions_export.json");
});
$("fSfcoMissionImport").addEventListener("submit", async (e) => {
  e.preventDefault();
  const mgame = $("sfcoMissionGame") ? $("sfcoMissionGame").value : "sfco";
  const file = $("sfcoImpFile").files && $("sfcoImpFile").files[0];
  if (!file) return toast("Choose a .json bundle or .encb mission file first.", true);
  const bytes = new Uint8Array(await file.arrayBuffer());
  const isJson = file.name.toLowerCase().endsWith(".json") || (bytes.length > 0 && bytes[0] === 0x7b);
  if (isJson) {
    const text = new TextDecoder("utf-8").decode(bytes);
    const form = { action: "sfco_mission", game: mgame, operation: "import_json", bundle: text };
    if ($("sfcoImpFeatured").checked) form.featured = "1";
    const j = await act(form);
    if (j && j.ok) $("sfcoImpFile").value = "";
    return;
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i += 4096) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 4096));
  }
  const fallbackTitle = file.name.replace(/\.[^.]+$/, "").slice(0, 31) || "Mission";
  const j = await act({
    action: "sfco_mission",
    game: mgame,
    operation: "import_raw",
    raw_base64: btoa(bin),
    mission_name: $("sfcoImpName").value.trim() || fallbackTitle,
    author: $("sfcoImpAuthor").value.trim(),
    owner_account: $("sfcoImpOwner").value.trim() || "10",
    theme: $("sfcoImpTheme").value || "0",
    combat_type: $("sfcoImpMode").value || "0",
    terrain: $("sfcoImpTerrain").value || "1",
    hash: $("sfcoImpHash").value.trim(),
    featured: $("sfcoImpFeatured").checked ? "1" : "0",
    hidden: $("sfcoImpHidden").checked ? "1" : "0"
  });
  if (j && j.ok) {
    $("sfcoImpFile").value = "";
    $("sfcoImpName").value = "";
    $("sfcoImpHash").value = "";
  }
});
(async () => { const j = await api("/api/session"); if (j.signed_in) { csrf = j.csrf; showApp(j.who, j.role, j.account_id, j.mfa_enabled); } else showLogin(j._status === 200 ? "" : (j.error || "")); })();
</script>
</body>
</html>
)HTML";

}  // namespace

std::string WebAdmin::page(std::string_view nonce) {
    std::string out = std::string(kHead) + kBody + kBodyDiscord + kBodyActions + kScript + kScriptStatus + kScriptModules +
                      kScriptDiscord1 + kScriptDiscord2 + kScriptDiscord3 + kScriptDiscordPreview + kScriptDiscordPreview2 + kScriptDiscord4;
    const std::string mark = "{{NONCE}}";
    for (std::size_t pos = out.find(mark); pos != std::string::npos; pos = out.find(mark, pos + nonce.size()))
        out.replace(pos, mark.size(), nonce);
    return out;
}

}  // namespace omega::online
