// PORT-ONLY: player portal. No original PS2 screen or network behavior is changed.
// The response CSP admits these inline blocks by a per-response nonce.
#include "online_web_players_page.hpp"

#include <stdexcept>

namespace omega::online {
namespace {

// Keep each literal below MSVC's 16 KB single-literal limit.
constexpr std::string_view head = R"PORTAL(<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0a101a"><title>OpenMedius | Player Portal</title>
<style nonce="{{NONCE}}">
:root{color-scheme:dark;--bg:#0b111a;--surface:#14202d;--raised:#1a2a38;--line:#334756;--ink:#f1f5f7;--muted:#b4c4ce;--accent:#6dd8bb;--focus:#f8d778;--bad:#ff9d92;--good:#a8e4c5}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(circle at 80% -5%,#1c3541,transparent 38%),var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
button,input{font:inherit}button{cursor:pointer}button:disabled{cursor:wait;opacity:.58}button:focus-visible,input:focus-visible,a:focus-visible{outline:3px solid var(--focus);outline-offset:3px}a{color:var(--accent)}
.shell{max-width:1120px;margin:auto;padding:0 20px}.mast{border-bottom:1px solid var(--line);background:#101a26ee}.mast .shell{display:flex;align-items:center;justify-content:space-between;gap:16px;padding-top:18px;padding-bottom:18px}.brand{display:flex;align-items:center;gap:14px}.mark{display:grid;place-items:center;width:42px;height:42px;border:1px solid var(--accent);color:var(--accent);font-weight:800;letter-spacing:-.1em;transform:rotate(45deg)}.mark span{transform:rotate(-45deg)}.eyebrow{margin:0;color:var(--accent);font-size:.7rem;letter-spacing:.2em;text-transform:uppercase;font-weight:700}h1{font-size:1.2rem;letter-spacing:.04em;margin:0}h2{font-size:1.15rem;margin:0 0 8px}h3{font-size:1rem;margin:0 0 6px}.muted{color:var(--muted)}.small{font-size:.85rem}.session{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
main{padding-top:28px;padding-bottom:60px}.intro{display:flex;justify-content:space-between;gap:24px;align-items:end;margin-bottom:20px}.intro h2{font-size:clamp(1.5rem,3vw,2.25rem);line-height:1.2}.intro p{margin:5px 0 0;color:var(--muted)}.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:22px;box-shadow:0 12px 32px #0002}.stack{display:grid;gap:18px}.cols{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px}.hidden{display:none!important}
.tabs{display:flex;gap:8px;margin-bottom:18px}.tabs button,.secondary{background:var(--raised);color:var(--ink);border:1px solid var(--line)}.tabs button[aria-selected=true]{border-color:var(--accent);color:var(--accent)}button{border-radius:7px;padding:9px 15px;border:1px solid var(--accent);background:var(--accent);color:#09211d;font-weight:700}.secondary:hover,.tabs button:hover{border-color:var(--accent)}form{display:grid;gap:14px}label{display:grid;gap:5px;font-weight:600}input{min-width:0;width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:7px;background:#0c1621;color:var(--ink)}input::placeholder{color:#9daebb}.hint{color:var(--muted);font-size:.85rem;margin:0}.check{display:flex;align-items:flex-start;gap:9px;font-weight:400}.check input{width:auto;margin-top:6px}.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.message{border-radius:7px;padding:10px 12px;margin:0}.message:empty{display:none}.message.error{color:var(--bad);background:#482820}.message.success{color:var(--good);background:#184334}
.metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:14px}.metric{border:1px solid var(--line);border-radius:8px;padding:12px;background:var(--raised)}.metric strong{display:block;font-size:1.4rem;font-variant-numeric:tabular-nums}.metric span{color:var(--muted);font-size:.8rem}.toolbar{display:flex;gap:8px;align-items:end;flex-wrap:wrap}.toolbar label{flex:1;min-width:180px}.toolbar button{height:44px}.results{display:grid;gap:8px;margin:14px 0}.result{border:1px solid var(--line);border-radius:8px;padding:12px;background:var(--raised)}.result button{padding:2px 0;border:0;background:transparent;color:var(--accent);text-align:left;font-size:1rem}.result-head{display:flex;gap:10px;justify-content:space-between;align-items:baseline}.badge{border:1px solid var(--line);border-radius:99px;padding:1px 8px;font-size:.72rem;color:var(--muted);white-space:nowrap}.badge.online{color:var(--good);border-color:#397a5b}.badge.in_game{color:var(--focus);border-color:#89743e}.paging{display:flex;justify-content:space-between;align-items:center;gap:8px}.empty{padding:22px;text-align:center;color:var(--muted);border:1px dashed var(--line);border-radius:8px}.members{margin:8px 0 0;padding-left:20px}.members li{margin:4px 0}.divider{border:0;border-top:1px solid var(--line);margin:18px 0}.policy-copy{white-space:pre-wrap;max-height:250px;overflow:auto;background:#0c1621;border:1px solid var(--line);border-radius:6px;padding:12px;color:var(--muted)}footer{border-top:1px solid var(--line);color:var(--muted);padding:20px 0;font-size:.82rem}
.game-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:16px;margin-top:14px}
.game-card{border:1px solid var(--line);border-radius:10px;padding:16px;background:var(--raised);display:flex;flex-direction:column;justify-content:space-between;gap:12px;transition:border-color .15s,transform .15s}
.game-card:hover{border-color:var(--accent);transform:translateY(-2px)}
.game-card-top{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}
.game-card-meta{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
:root{--bg:#0a101a;--surface:#121d2a;--raised:#17283d;--line:#2d4156;--ink:#edf4fc;--muted:#a9b9cb;--accent:#85c9ff}
body{background:radial-gradient(ellipse at 75% 0,#19324d,transparent 42rem),var(--bg)}
.mast{background:#101926}.mark{transform:none;border-radius:9px;letter-spacing:normal}.mark span{transform:none}
main.shell{padding-top:26px;padding-bottom:48px}
.intro{padding:clamp(20px,4vw,38px);border:1px solid var(--line);border-radius:14px;background:linear-gradient(120deg,#172940,#101925)}
.intro h2{font-size:clamp(1.7rem,5vw,3.2rem);max-width:26ch}
.game-grid{grid-template-columns:repeat(auto-fill,minmax(min(100%,290px),1fr))}
.game-card{display:block;padding:0;overflow:hidden;background:var(--bg);min-height:150px}.game-card:hover{transform:none}
.game-open{display:flex;flex-direction:column;gap:7px;text-align:left;align-items:flex-start;width:100%;height:100%;border:0;border-radius:0;padding:17px;background:transparent;color:var(--ink)}
.game-open:hover{background:var(--raised)}.game-open:focus-visible{outline-offset:-4px}
.game-open .game-title{font-size:1.06rem;font-weight:750}.game-open .muted{font-weight:400}.game-open .game-link{color:var(--accent);margin-top:auto;padding-top:6px}
.section-gap{margin-bottom:18px}.portal-focus{scroll-margin-top:12px}
@media(max-width:720px){.cols{grid-template-columns:1fr}.mast .shell,.intro{align-items:start;flex-direction:column}.panel{padding:17px}.session{width:100%}.toolbar button{width:100%}}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
</style></head><body>
<header class="mast"><div class="shell"><div class="brand"><div class="mark" aria-hidden="true"><span>OM</span></div><div><p class="eyebrow">PlayStation online network</p><h1>OpenMedius Player Portal</h1></div></div><div class="session"><button id="backToHubBtn" class="secondary hidden" type="button">All games</button><span id="sessionLabel" class="muted" aria-live="polite">Checking session…</span><button id="logout" class="secondary hidden" type="button">Sign out</button></div></div></header>
<main class="shell"><div class="intro"><div><p id="portalEyebrow" class="eyebrow">Multiplayer hub</p><h2 id="portalHeroTitle" class="portal-focus" tabindex="-1">Choose your game</h2><p id="portalHeroDesc">Find your game, see live activity, and open its player portal.</p></div></div>
<section id="gamesHubPanel" class="panel section-gap" aria-label="Games"><div class="result-head"><h2>Games</h2><span id="gamesHubCount" class="badge"></span></div><div id="gamesHubGrid" class="game-grid"></div></section>
<section id="liveServerPanel" class="panel section-gap" aria-label="Network status"><div class="result-head"><h2>Network activity</h2><span id="livePulse" class="badge">Checking</span></div><div id="liveServerMetrics" class="metric-grid"><div class="metric"><strong id="statOnlinePlayers">—</strong><span>Players online</span></div><div class="metric"><strong id="statActiveMatches">—</strong><span>Active rooms</span></div><div class="metric"><strong id="statInGamePlayers">—</strong><span>In game</span></div><div class="metric"><strong id="statCompletedMatches">—</strong><span>Completed matches</span></div></div></section>
<div id="gameSubPortal" class="hidden">
<section class="panel section-gap"><div class="result-head"><h2>Game information</h2><span id="subGameStatusBadge" class="badge">Unknown</span></div><p id="subGameRegions" class="small muted"></p><p id="subGameAccountNote" class="small muted">Each game has its own separate account and profile information.</p><div class="actions"><span id="subGamePoolInfo" class="small muted"></span></div></section>
<p id="globalMessage" class="message" role="status" aria-live="polite"></p>
<section id="auth" class="panel" aria-label="Account access"><div class="tabs" role="tablist" aria-label="Account access"><button id="loginTab" type="button" role="tab" aria-selected="true" aria-controls="loginPanel">Sign in</button><button id="registerTab" type="button" role="tab" aria-selected="false" aria-controls="registerPanel">Create account</button><button id="resetTab" type="button" role="tab" aria-selected="false" aria-controls="resetPanel">Reset password (MFA)</button></div>
<div id="loginPanel" role="tabpanel" aria-labelledby="loginTab"><form id="loginForm"><label><span id="loginNameLabel">Username</span><input name="name" autocomplete="username" required minlength="1" maxlength="31" pattern="[^\x00-\x1F\x7F-\xFF]+" title="1–31 printable ASCII characters; no leading or trailing space"></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="31"></label><label id="loginTotpWrap">Authenticator 6-digit MFA code (if enabled)<input id="loginTotp" name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="Optional unless MFA is enabled"></label><div class="actions"><button type="submit">Sign in</button></div><p id="loginMessage" class="message" role="status" aria-live="polite"></p></form></div>
<div id="registerPanel" class="hidden" role="tabpanel" aria-labelledby="registerTab"><form id="registerForm"><label><span id="registerNameLabel">Username</span><input name="name" autocomplete="username" required minlength="1" maxlength="31" pattern="[^\x00-\x1F\x7F-\xFF]+" title="1–31 printable ASCII characters; no leading or trailing space"></label><label>Password<input name="password" type="password" autocomplete="new-password" required maxlength="31"></label><p class="hint">Use a unique password. Account names and passwords are limited to 1–31 printable ASCII characters for console compatibility. Each game has its own separate account.</p><div id="policyPanel"><p class="hint">Review the current policy and announcements for this game before registering.</p><h3 id="usageTitle">Usage policy / EULA</h3><div id="usage" class="policy-copy"></div><div id="privacyWrap"><h3>Privacy policy</h3><div id="privacy" class="policy-copy"></div></div><h3 id="announcementTitle">Announcement</h3><div id="announcement" class="policy-copy"></div></div><label class="check"><input name="accept" type="checkbox" required> <span id="acceptPolicyLabel">I accept the policies for this game.</span></label><div class="actions"><button type="submit">Create account</button></div><p id="registerMessage" class="message" role="status" aria-live="polite"></p></form></div>
<div id="resetPanel" class="hidden" role="tabpanel" aria-labelledby="resetTab"><form id="resetForm"><p class="hint">If you enabled Authenticator App MFA on your account, enter your username, a current 6-digit code from your Authenticator app, and your new password.</p><label>Username<input name="name" autocomplete="username" required minlength="1" maxlength="31"></label><label>6-digit Authenticator MFA code<input name="totp" inputmode="numeric" autocomplete="one-time-code" required maxlength="8" placeholder="123456"></label><label>New password (1–31 characters, no spaces)<input name="password" type="password" autocomplete="new-password" required maxlength="31"></label><div class="actions"><button type="submit">Reset password</button></div><p id="resetMessage" class="message" role="status" aria-live="polite"></p></form></div></section>
<div id="dashboard" class="stack"><section id="myAccountSection" class="panel hidden" aria-labelledby="meTitle"><h2 id="meTitle">My account</h2><div id="me"></div><div id="myStats" class="metric-grid"></div><p id="myStatsHint" class="hint">Stats are reported by clients after completed missions. Some missions and older accounts may have no report.</p>
<div id="mfaPanel"><hr class="divider"><h3>Authenticator App MFA &amp; Password Recovery</h3><p id="mfaStatus" class="small muted"></p><div id="mfaSetupBox" class="hidden"><div class="actions"><button id="mfaStartBtn" class="secondary" type="button">Set up Authenticator App</button></div><div id="mfaEnrollStep" class="hidden"><p class="small muted">Scan this QR code in Microsoft Authenticator, Google Authenticator, Authy, 1Password, or Bitwarden (or enter the setup key manually):</p><p><svg viewBox="0 0 49 49" width="196" height="196" shape-rendering="crispEdges" role="img" aria-label="Authenticator QR code"><rect width="49" height="49" fill="#ffffff"/><path id="mfaQrPath" fill="#000000" d=""/></svg></p><p><strong id="mfaSecretText"></strong></p><p id="mfaUriText" class="small muted"></p><form id="mfaEnableForm" class="toolbar"><label>6-digit verification code<input id="mfaEnableCode" inputmode="numeric" maxlength="8" placeholder="123456" required></label><button type="submit">Enable MFA</button></form></div></div><form id="mfaDisableForm" class="toolbar hidden"><label>Current 6-digit MFA code<input id="mfaDisableCode" inputmode="numeric" maxlength="8" placeholder="123456" required></label><button class="secondary" type="submit">Disable MFA</button></form><p id="mfaMessage" class="message" role="status" aria-live="polite"></p></div></section>
<div class="cols"><section class="panel" aria-labelledby="liveGamesTitle"><div class="result-head"><h2 id="liveGamesTitle">Active Matches</h2><span id="liveGamesBadge" class="badge">0 active</span></div><div id="liveGamesList" class="results" aria-live="polite"></div></section>
<section class="panel" aria-labelledby="recentMissionsTitle"><div class="result-head"><h2 id="recentMissionsTitle">Recent Mission Reports</h2><span id="recentMissionsSub" class="small muted">Latest completed</span></div><div id="recentMissionsList" class="results" aria-live="polite"></div></section></div>
<div class="cols"><section class="panel" aria-labelledby="playersTitle"><h2 id="playersTitle">Find players</h2><form id="playersForm" class="toolbar" role="search"><label><span id="playersSearchLabel">Username</span><input id="playersQuery" name="q" type="search" maxlength="31" placeholder="Search players"></label><button type="submit">Search</button></form><div id="playersResults" class="results" aria-live="polite"></div><div id="playersPaging" class="paging"><button id="playersPrev" class="secondary" type="button">Previous</button><span id="playersPage" class="small muted"></span><button id="playersNext" class="secondary" type="button">Next</button></div></section>
<section class="panel" aria-labelledby="cellsTitle"><h2 id="cellsTitle">Find Cells</h2><form id="cellsForm" class="toolbar" role="search"><label>Cell name<input id="cellsQuery" name="q" type="search" maxlength="64" placeholder="Search Cells"></label><button type="submit">Search</button></form><div id="cellsResults" class="results" aria-live="polite"></div><div id="cellsPaging" class="paging"><button id="cellsPrev" class="secondary" type="button">Previous</button><span id="cellsPage" class="small muted"></span><button id="cellsNext" class="secondary" type="button">Next</button></div></section></div>
<section id="detailPanel" class="panel hidden" aria-labelledby="detailTitle"><div class="result-head"><h2 id="detailTitle">Player details</h2><button id="detailClose" class="secondary" type="button">Close</button></div><div id="detail"></div></section></div></div></main>
<footer><div class="shell">OpenMedius · Open-Source Multi-Game Medius &amp; SCE-RT Server Suite · Each game maintains its own separate account.</div></footer>
<script nonce="{{NONCE}}">
)PORTAL";

constexpr std::string_view script = R"PORTAL('use strict';
const $=id=>document.getElementById(id);
const state={csrf:'',policy:null,uyaMenu:null,uyaPolicy:'',uyaPlayers:[],publicPlayers:[],openPlayerId:0,mfaEnabled:false,pendingSecret:'',currentGame:'sfos',inHub:true,modules:[],players:{offset:0,q:'',total:0},cells:{offset:0,q:'',total:0},limit:25};
const SFOS_RANKS=['R1 - Field Agent','R2 - Investigative Agent','R3 - Intelligence Agent','O1 - Field Officer','O2 - Investigative Officer','O3 - Intelligence Officer','O4 - Field Research Specialist','S1 - Investigative Research Specialist','S2 - Intelligence Research Specialist','S3 - Field Analyst Specialist','S4 - Investigative Analyst Specialist','S5 - Intelligence Analyst Specialist','C1 - Field Supervisor','C2 - Investigative Supervisor','C3 - Intelligence Supervisor','C4 - Field Operations Commander','C5 - Investigative Operations Commander','C6 - Intelligence Operations Commander','T1 - Assistant Chief of Operations','T2 - Deputy Chief of Operations','T3 - Chief of Operations','T4 - Commander in Chief'];
function fmtSfosRank(rank,label){if(label)return label;if(rank===null||rank===undefined||rank==='')return '-';const idx=Number(rank);return Number.isFinite(idx)&&idx>=0&&idx<SFOS_RANKS.length?SFOS_RANKS[idx]:String(rank);}
function sortPlayersOnlineFirst(list){return [...(list||[])].sort((a,b)=>{const aOn=a.status==='online'||a.status==='in_game'?1:0,bOn=b.status==='online'||b.status==='in_game'?1:0;if(aOn!==bOn)return bOn-aOn;return String(a.name||'').localeCompare(String(b.name||''),undefined,{sensitivity:'base'});});}
const moduleStatus=status=>status==='online'?'Online':status==='maintenance'?'Maintenance':status==='disabled'?'Offline':'Status unknown';
function fmtSecret(s){return String(s||'').replace(/(.{4})/g,'$1 ').trim();}
function message(id,text,error=false){const el=$(id);el.textContent=text||'';el.className='message'+(text?(error?' error':' success'):'');}
function node(tag,klass,text){const el=document.createElement(tag);if(klass)el.className=klass;if(text!==undefined)el.textContent=String(text);return el;}
function clear(el){el.replaceChildren();}
function labelStatus(status){return status==='in_game'?'In game':status==='online'?'Online':'Offline';}
function statusBadge(status){return node('span','badge '+(status==='online'||status==='in_game'?status:''),labelStatus(status));}
function fmtDur(s){s=Number(s)||0;const m=Math.floor(s/60),sec=s%60;return m?`${m}m ${sec}s`:`${sec}s`;}
function renderGamesHub(mods){
 if(Array.isArray(mods))state.modules=mods;
 const grid=$('gamesHubGrid');if(!grid)return;
 const list=[...state.modules];
 if(!list.length)list.push({id:'sfos',name:'Syphon Filter: The Omega Strain',platform_family:'PS2 / Cross-play'});
 if(!list.some(m=>m.id==='rcuya'))list.push({id:'rcuya',name:'Ratchet & Clank: Up Your Arsenal',platform_family:'PS2',status:'online'});
 const signature=JSON.stringify(list);
 if(grid.dataset.signature===signature)return;
 grid.dataset.signature=signature;
 const focused=grid.contains(document.activeElement)?document.activeElement.dataset.game:'';
 clear(grid);
 $('gamesHubCount').textContent=list.length+' Game Module'+(list.length===1?'':'s');
 for(const m of list){
  const uya=m.id==='rcuya',card=node('article','game-card'),open=node('button','game-open');
  const effStatus=m.status||(uya?'online':'unknown');
  open.type='button';open.dataset.game=m.id;
  open.append(node('span','badge '+(effStatus==='online'?'online':effStatus==='maintenance'?'in_game':''),moduleStatus(effStatus)),
   node('span','game-title',uya?'Ratchet & Clank: Up Your Arsenal':m.name||m.id),
   node('span','small muted',m.regions_label||m.platform_family||'PlayStation'));
  if(Number.isFinite(m.online_players)&&Number.isFinite(m.active_matches)){
   open.append(node('span','small muted',`${m.online_players} online · ${m.active_matches} active rooms`));
  }
  open.append(node('span','game-link','Open player portal →'));
  open.addEventListener('click',()=>openGamePortal(m.id,true));
  card.append(open);grid.append(card);
  if(focused===m.id)open.focus();
 }
}
function syncPortalAuthState(){
 const uya=state.currentGame==='rcuya';
 const signedIntoThisGame=Boolean(state.account&&(state.account.game_id||'sfos')===state.currentGame);
 $('loginTotpWrap').classList.remove('hidden');
 $('resetTab').classList.remove('hidden');
 $('mfaPanel').classList.remove('hidden');
 $('cellsForm').classList.toggle('hidden',uya);
 $('cellsPaging').classList.toggle('hidden',uya);
 $('playersPaging').classList.toggle('hidden',uya);
 $('loginNameLabel').textContent=uya?'Username':'Agent name';
 $('registerNameLabel').textContent=uya?'Username':'Agent name';
 $('meTitle').textContent=uya?'My player':'My agent';
 $('myStatsHint').textContent=uya
  ?'Your account works across both NTSC-U/C and PAL regions for this game. Each game on OpenMedius maintains its own separate account.'
  :'Stats are reported by clients after completed missions. Each game on OpenMedius maintains its own separate account.';
 $('liveGamesTitle').textContent=uya?'Active Matches':'Active Missions';
 $('recentMissionsTitle').textContent=uya?'Cities & Lobby Rooms':'Recent Mission Reports';
 $('recentMissionsSub').textContent=uya?'Live lobby channels':'Latest completed';
 $('playersTitle').textContent='Players';
 $('playersSearchLabel').textContent=uya?'Username':'Agent name';
 $('cellsTitle').textContent=uya?'Announcements & EULA':'Find Cells';
 $('auth').classList.toggle('hidden',signedIntoThisGame);
 $('myAccountSection').classList.toggle('hidden',!signedIntoThisGame);
 $('dashboard').classList.remove('hidden');
}
function openGamePortal(gid,focus=false){
 state.currentGame=gid||'sfos';
 state.inHub=false;
 const uya=state.currentGame==='rcuya';
 const mod=state.modules.find(m=>m.id===state.currentGame)||{id:state.currentGame,name:uya?'Ratchet & Clank: Up Your Arsenal':'Syphon Filter: The Omega Strain'};
 $('gamesHubPanel').classList.add('hidden');
 $('backToHubBtn').classList.remove('hidden');
 $('gameSubPortal').classList.remove('hidden');
 $('liveServerPanel').classList.add('hidden');
 $('subGameRegions').textContent=mod.regions_label||(uya?'NTSC-U/C (10684) · PAL (10683)':'');
 const effStatus=mod.status||(uya?'online':'unknown');
 const stClass=effStatus==='online'?'online':(effStatus==='maintenance'?'in_game':'');
 $('subGameStatusBadge').className='badge '+stClass;
 $('subGameStatusBadge').textContent=moduleStatus(effStatus);
 $('subGamePoolInfo').textContent=mod.pool_mode==='remote'&&mod.pool_endpoint?'Listed pool endpoint: '+mod.pool_endpoint:'';
 $('portalEyebrow').textContent=(mod.platform_family||'PS2')+' // Game Portal';
 $('portalHeroTitle').textContent=uya?'Ratchet & Clank: Up Your Arsenal':(mod.name||mod.id);
 $('portalHeroDesc').textContent='Sign in or create an account for this game, view live matches, and check online players.';
 syncPortalAuthState();
 tab('login');
 if(uya)loadUyaMenu();
 loadDashboard();
 if(focus)$('portalHeroTitle').focus();
}
function showAllGamesHub(){
 state.inHub=true;
 $('gamesHubPanel').classList.remove('hidden');
 $('gameSubPortal').classList.add('hidden');
 $('liveServerPanel').classList.remove('hidden');
 $('backToHubBtn').classList.add('hidden');
 $('portalEyebrow').textContent='Multiplayer hub';
 $('portalHeroTitle').textContent='Choose your game';
 $('portalHeroDesc').textContent='Find your game, see live activity, and open its player portal.';
 $('portalHeroTitle').focus();
}
function renderServerCounts(srv,mods){if(mods)renderGamesHub(mods);$('livePulse').textContent=srv?'Reporting':'Unavailable';$('livePulse').className='badge'+(srv?' online':'');for(const [id,key] of [['statOnlinePlayers','online_players'],['statActiveMatches','active_matches'],['statInGamePlayers','in_game_players'],['statCompletedMatches','completed_matches']])$(id).textContent=String(srv?.[key]??'—');}
async function refreshAnonymousSession(){try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','X-Omega-Player':'1'}});if(r.ok){const data=await r.json();state.csrf=data.csrf||'';renderServerCounts(data.server,data.modules);}}catch{state.csrf='';}}
async function api(path,options={}){const headers={'Accept':'application/json','X-Omega-Player':'1',...(options.headers||{})};if(options.body!==undefined)headers['Content-Type']='application/x-www-form-urlencoded';if(options.method&&options.method!=='GET')headers['X-CSRF-Token']=state.csrf;
 let response;try{response=await fetch(path,{credentials:'same-origin',cache:'no-store',...options,body:options.body===undefined?undefined:new URLSearchParams(options.body),headers});}catch{throw new Error('Network unavailable. Try again.');}
 let data={};try{data=await response.json();}catch{if(response.ok)throw new Error('The server returned an unreadable response.');}
 if(response.status===401){showSignedOut();if(path!=='/api/session')await refreshAnonymousSession();throw new Error('Your session ended. Sign in again.');}
 if(!response.ok)throw new Error(typeof data.error==='string'?data.error:'Request failed ('+response.status+').');return data;}
async function loadUyaMenu(){
 try{
  const menu=await api('/api/uya/menu');
  state.uyaMenu=menu;
  state.uyaPolicy=menu.auth_available?menu.uya_policy:'';
  if(state.currentGame==='rcuya'){
   $('usageTitle').textContent=menu.UyaEulaTitle||'EULA';
   $('usage').textContent=menu.UyaEulaBody||'No EULA configured.';
   $('privacyWrap').classList.add('hidden');
   $('announcementTitle').textContent=menu.UyaAnnouncementTitle||'Announcement';
   $('announcement').textContent=menu.UyaAnnouncementBody||'No announcement.';
   $('acceptPolicyLabel').textContent='I accept the EULA for this game.';
   renderUyaNoticesCard();
  }
 }catch(e){
  if(state.currentGame==='rcuya')message('registerMessage',/^not found$/i.test(e.message)?'Game policy is not published on this endpoint yet.':e.message,true);
 }
}
function renderUyaNoticesCard(){
 if(state.currentGame!=='rcuya')return;
 const out=$('cellsResults');clear(out);
 if(!state.uyaMenu){out.append(node('div','empty','No announcements loaded.'));return;}
 const notice=node('div','result');
 notice.append(node('h3','',state.uyaMenu.UyaAnnouncementTitle||'Announcement'),node('p','small muted',state.uyaMenu.UyaAnnouncementBody||'No active announcement.'));
 const eula=node('div','result');
 eula.append(node('h3','',state.uyaMenu.UyaEulaTitle||'Terms of Use'),node('p','small muted',state.uyaMenu.UyaEulaBody||''));
 out.append(notice,eula);
}
function renderUyaOnlinePlayers(){
 if(state.currentGame!=='rcuya')return;
 const out=$('playersResults');clear(out);
 const q=(state.players.q||'').toLowerCase();
 const pub=(state.publicPlayers||[]).filter(p=>p.game_id==='rcuya');
 const onlineMap=new Map((state.uyaPlayers||[]).map(p=>[String(p.name||'').toLowerCase(),p]));
 const merged=pub.length?pub.map(p=>{const live=onlineMap.get(String(p.name||'').toLowerCase());return live?{...p,...live,status:live.status||'online'}:p;}):(state.uyaPlayers||[]);
 const rows=sortPlayersOnlineFirst(merged).filter(p=>!q||String(p.name||'').toLowerCase().includes(q));
 if(!rows.length){out.append(node('div','empty','No players found for this game.'));return;}
 for(const p of rows){
  const card=node('div','result'),top=node('div','result-head');
  top.append(node('strong','',p.name||'Player'),statusBadge(p.status||'offline'));
  const details=[p.platform,p.region,p.where,p.game?`Match: ${p.game}`:'',p.cell?.name?`Clan: ${p.cell.name}`:''].filter(Boolean).join(' · ');
  card.append(top,node('p','small muted',details||(p.status&&p.status!=='offline'?'In lobby':'Offline')));
  out.append(card);
 }
}
function busy(form,on){for(const el of form.elements)el.disabled=on;}
function renderMfa(){
 $('mfaStatus').textContent=state.mfaEnabled?'Authenticator App MFA is active on your account. You can use it when signing in on the web and to reset your password if forgotten.':'Enable an Authenticator App (Google Authenticator, Microsoft Authenticator, Authy, 1Password) to protect your web login and allow self-service password resets.';
 $('mfaSetupBox').classList.toggle('hidden',state.mfaEnabled);
 $('mfaDisableForm').classList.toggle('hidden',!state.mfaEnabled);
}
function showSignedOut(){state.account=null;state.csrf=state.csrf||'';$('logout').classList.add('hidden');$('sessionLabel').textContent='Not signed in';syncPortalAuthState();}
function showSignedIn(account){state.account=account;state.mfaEnabled=Boolean(account?.mfa_enabled);renderMfa();$('logout').classList.remove('hidden');$('sessionLabel').textContent='Signed in as '+(account?.name||'player');syncPortalAuthState();}
function tab(which){
 for(const [k,t,p] of [['login','loginTab','loginPanel'],['register','registerTab','registerPanel'],['reset','resetTab','resetPanel']]){
  $(t).setAttribute('aria-selected',String(which===k));
  $(p).classList.toggle('hidden',which!==k);
 }
 message('loginMessage','');message('registerMessage','');message('resetMessage','');
 if(which==='register'){if(state.currentGame==='rcuya')loadUyaMenu();else loadPolicy();}
}
async function loadPolicy(){
 $('usageTitle').textContent='Usage policy';
 $('privacyWrap').classList.remove('hidden');
 $('announcementTitle').textContent='Announcement';
 $('acceptPolicyLabel').textContent='I accept the usage and privacy policies.';
 if(state.policy){$('usage').textContent=state.policy.usage||'No usage policy provided.';$('privacy').textContent=state.policy.privacy||'No privacy policy provided.';$('announcement').textContent=state.policy.announcement||'No announcement.';return;}
 try{const p=await api('/api/policy');state.policy=p;$('usage').textContent=p.usage||'No usage policy provided.';$('privacy').textContent=p.privacy||'No privacy policy provided.';$('announcement').textContent=p.announcement||'No announcement.';}catch(e){message('registerMessage',e.message,true);}
}
function metric(parent,name,value){const box=node('div','metric');box.append(node('strong','',value??'-'),node('span','',name));parent.append(box);}
function stats(parent,s){if(!s){parent.append(node('p','muted','No stats reported yet.'));return;}const grid=node('div','metric-grid');for(const [k,v] of [['Rank',fmtSfosRank(s.rank,s.rank_label)],['Games',s.games],['Kills',s.kills],['Deaths',s.deaths],['Shots',s.shots],['Hits',s.hits],['Accuracy',s.accuracy],['Aim accuracy',s.aim_accuracy],['Ratings',s.ratings]])metric(grid,k,v);parent.append(grid);if(s.updated)parent.append(node('p','small muted','Last reported: '+s.updated));}
function playerLine(p){const card=node('div','result');const top=node('div','result-head');const button=node('button','',' '+(p.name||'Unnamed agent'));button.type='button';button.addEventListener('click',()=>openPlayer(p.id));top.append(button,statusBadge(p.status));card.append(top);const rnk=p.stats?fmtSfosRank(p.stats.rank,p.stats.rank_label):'';const sub=[rnk&&rnk!=='-'?rnk:'',p.cell?'Cell: '+p.cell.name:'No Cell'].filter(Boolean).join(' · ');card.append(node('p','small muted',sub||'No Cell'));return card;}
function cellLine(c){const card=node('div','result');card.append(node('h3','',c.name||'Unnamed Cell'));card.append(node('p','small muted','Leader: '+(c.leader?.name||'Unknown')));if(c.message)card.append(node('p','',c.message));const members=sortPlayersOnlineFirst(Array.isArray(c.members)?c.members:[]);card.append(node('p','small muted',members.length+' member'+(members.length===1?'':'s')));if(members.length){const list=node('ul','members');for(const m of members){const li=node('li');li.append(node('span','',m.name||'Unnamed agent'),' ',statusBadge(m.status));list.append(li);}card.append(list);}return card;}
async function loadMe(){
 const signedIntoThisGame=Boolean(state.account&&(state.account.game_id||'sfos')===state.currentGame);
 if(!signedIntoThisGame)return;
 const me=$('me'),box=$('myStats');
 if(state.currentGame==='rcuya'){
  const a=state.account||{};
  let uyaStats=null,clanName=null;
  try{const p=await api('/api/me');uyaStats=p.uya_stats||null;clanName=p.cell?.name||null;}catch{}
  clear(me);clear(box);
  me.append(node('strong','',a.name||'Player'),' ',statusBadge(a.status||'offline'));
  me.append(node('p','small muted',clanName?'Clan: '+clanName:(a.where||'Use these credentials when signing in from your console.')));
  for(const [k,v] of [['Account ID','#'+(a.id||'-')],['Status',labelStatus(a.status||'offline')],['Platform',a.platform||'PS2 / PCSX2 / PS3'],['Location',a.where||'Offline'],['Active Match',a.game||'None']])metric(box,k,v);
  if(uyaStats){
   for(const [k,v] of [['Games',uyaStats.games],['Wins',uyaStats.wins],['Losses',uyaStats.losses],['Kills',uyaStats.kills],['Deaths',uyaStats.deaths],['Nodes',uyaStats.nodes],['Base Dmg',uyaStats.base_dmg]])metric(box,k,v);
  }
  return;
 }
 const p=await api('/api/me');clear(me);me.append(node('strong','',p.name||'Unnamed agent'),' ',statusBadge(p.status));me.append(node('p','small muted',p.cell?'Cell: '+p.cell.name:'No Cell'));clear(box);if(p.stats)for(const [k,v] of [['Rank',fmtSfosRank(p.stats.rank,p.stats.rank_label)],['Games',p.stats.games],['Kills',p.stats.kills],['Deaths',p.stats.deaths],['Accuracy',p.stats.accuracy]])metric(box,k,v);else box.append(node('p','muted','No stats reported yet.'));
}
async function openPlayer(id,silent=false){if(!id||state.currentGame==='rcuya')return;state.openPlayerId=id;const panel=$('detailPanel');panel.classList.remove('hidden');const target=$('detail');if(!silent){clear(target);target.append(node('p','muted','Loading agent…'));panel.scrollIntoView({block:'start'});}try{const p=await api('/api/player?id='+encodeURIComponent(id));clear(target);const head=node('div','result-head');head.append(node('h3','',p.name||'Unnamed agent'),statusBadge(p.status));target.append(head,node('p','muted',p.cell?'Cell: '+p.cell.name:'No Cell'));stats(target,p.stats);}catch(e){if(!silent){clear(target);target.append(node('p','message error',e.message));}}}
function renderPublicPlayersFallback(){
 const s=state.players,out=$('playersResults'),page=$('playersPage');
 const q=(s.q||'').toLowerCase();
 const all=sortPlayersOnlineFirst((state.publicPlayers||[]).filter(p=>(p.game_id||'sfos')===state.currentGame&&(!q||String(p.name||'').toLowerCase().includes(q))));
 s.total=all.length;
 const rows=all.slice(s.offset,s.offset+state.limit);
 clear(out);
 if(!rows.length)out.append(node('div','empty','No players found.'));
 else for(const row of rows)out.append(playerLine(row));
 page.textContent=s.total?`${s.offset+1}–${Math.min(s.offset+rows.length,s.total)} of ${s.total}`:'0 results';
 $('playersPrev').disabled=s.offset===0;$('playersNext').disabled=s.offset+rows.length>=s.total;
}
async function loadList(kind,silent=false){
 if(state.currentGame==='rcuya'){if(kind==='players')renderUyaOnlinePlayers();else renderUyaNoticesCard();return;}
 const signedIntoThisGame=Boolean(state.account&&(state.account.game_id||'sfos')===state.currentGame);
 if(!signedIntoThisGame){
  if(kind==='players')renderPublicPlayersFallback();
  else{const out=$('cellsResults');clear(out);out.append(node('div','empty','Sign in to browse Agency Cells.'));$('cellsPage').textContent='';$('cellsPrev').disabled=true;$('cellsNext').disabled=true;}
  return;
 }
 const s=state[kind],out=$(kind+'Results'),page=$(kind+'Page');if(!silent){clear(out);out.append(node('p','muted','Loading…'));}const query=new URLSearchParams({offset:String(s.offset),limit:String(state.limit),q:s.q,game:state.currentGame});try{const data=await api('/api/'+kind+'?'+query);s.total=Number(data.total)||0;s.offset=Number(data.offset)||0;const rawRows=Array.isArray(data[kind])?data[kind]:[];const rows=kind==='players'?sortPlayersOnlineFirst(rawRows):rawRows;clear(out);if(!rows.length)out.append(node('div','empty',kind==='players'?'No players found.':'No Cells found.'));else for(const row of rows)out.append(kind==='players'?playerLine(row):cellLine(row));page.textContent=s.total?`${s.offset+1}–${Math.min(s.offset+rows.length,s.total)} of ${s.total}`:'0 results';$(kind+'Prev').disabled=s.offset===0;$(kind+'Next').disabled=s.offset+rows.length>=s.total;}catch(e){if(kind==='players'){renderPublicPlayersFallback();return;}if(!silent){clear(out);out.append(node('p','message error',e.message));page.textContent='';$(kind+'Prev').disabled=true;$(kind+'Next').disabled=true;}}
}
)PORTAL";

constexpr std::string_view activity_script = R"PORTAL(async function loadActivity(){
 const gamesOut=$('liveGamesList'),resOut=$('recentMissionsList');
 const module=state.currentGame;
 try{
  const data=await api('/api/activity');
  if(module!==state.currentGame)return;
  if(Array.isArray(data.public_players))state.publicPlayers=data.public_players;
  const games=(Array.isArray(data.games)?data.games:[]).filter(g=>g.game_id===module);
  $('liveGamesBadge').textContent=games.length+' active';
  $('liveGamesBadge').className='badge'+(games.length?' online':'');
  clear(gamesOut);
  if(!games.length)gamesOut.append(node('div','empty','No active missions in progress right now.'));
  else for(const g of games){
   const card=node('div','result'),head=node('div','result-head');
   head.append(node('h3','',`${g.mission||'Unknown Mission'}${g.password?' 🔒':''}`),node('span','badge '+(g.status==='open'?'online':'in_game'),`${g.status_label||'Active'} (${g.player_count||0}/${g.max_players||4})`));
   card.append(head,node('p','small muted',`Region: ${g.region||'USA'} · Access: ${g.filter||'Open to All'} · Host: ${g.host||'Unknown'} · Elapsed: ${fmtDur(g.age_s)}`));
   const players=Array.isArray(g.players)?g.players:[];
   if(players.length){
    const ul=node('ul','members');
    for(const p of players){
     const li=node('li');
     if(p.codename)li.append(node('strong','small',p.codename+': '));
     const btn=node('button','',p.name||'Player');btn.type='button';if(p.id)btn.addEventListener('click',()=>openPlayer(p.id));
     const meta=[];if(p.platform)meta.push(p.platform);if(p.rank_label||(p.rank!==null&&p.rank!==undefined))meta.push(fmtSfosRank(p.rank,p.rank_label));if(p.cell)meta.push('Cell: '+p.cell);if(p.kills!==null&&p.kills!==undefined)meta.push(`${p.kills}K / ${p.deaths||0}D`);
     li.append(btn,meta.length?node('span','small muted',' - '+meta.join(' · ')):'');
     ul.append(li);
    }
    card.append(ul);
   }
   const inThisLobby=Boolean(state.account&&module==='sfos'&&players.some(p=>Number(p.id)===Number(state.account.id)));
   if(inThisLobby){
    const chatRows=Array.isArray(g.chat)?g.chat:[];
    if(chatRows.length){
     const chatBox=node('div','policy-copy');chatBox.style.maxHeight='110px';chatBox.style.marginTop='8px';chatBox.style.fontSize='.82rem';
     for(const c of chatRows){
      const line=node('div','');
      const isRed=(c.sender==='Server'||c.sender==='Admin');
      const sn=node('strong','',(c.sender||'Agent')+' : ');
      sn.style.color=isRed?'#ff3333':'#3399ff';
      const tx=node('span','',c.text||'');
      line.append(sn,tx);chatBox.append(line);
     }
     card.append(chatBox);
    }
    const chatForm=node('form','toolbar');chatForm.style.marginTop='8px';
    const chatInp=node('input','');chatInp.type='text';chatInp.maxLength=100;chatInp.placeholder='Send message to your match lobby…';chatInp.required=true;
    const chatBtn=node('button','secondary','Send');chatBtn.type='submit';chatBtn.style.height='38px';
    chatForm.append(chatInp,chatBtn);
    chatForm.addEventListener('submit',async ev=>{
     ev.preventDefault();const txt=chatInp.value.trim();if(!txt)return;
     chatBtn.disabled=true;
     try{await api('/api/match-chat',{method:'POST',body:{world_id:String(g.world_id),text:txt}});chatInp.value='';await loadActivity();}
     catch(err){message('globalMessage',err.message,true);}
     finally{chatBtn.disabled=false;}
    });
    card.append(chatForm);
   }
   gamesOut.append(card);
  }
  clear(resOut);
  if(module==='rcuya'){
   state.uyaPlayers=Array.isArray(data.uya_players)?data.uya_players:[];
   renderUyaOnlinePlayers();
   renderUyaNoticesCard();
   const channels=Array.isArray(data.uya_channels)?data.uya_channels:[];
   if(!channels.length)resOut.append(node('div','empty','No active cities or custom lobby rooms right now.'));
   else for(const ch of channels){
    const card=node('div','result'),head=node('div','result-head');
    head.append(node('h3','',`${ch.display_name||ch.name||'Lobby'}${ch.password?' 🔒':''}`),node('span','badge online',`${ch.player_count||0}/${ch.max_players||64} players`));
    card.append(head,node('p','small muted',`Type: ${ch.kind||'city'} · Open matches: ${ch.game_count||0}`));
    resOut.append(card);
   }
  }else{
   const results=module==='sfos'&&Array.isArray(data.results)?data.results:[];
   if(!results.length)resOut.append(node('div','empty',module==='sfos'?'No completed missions recorded yet.':'Mission reports are not available for this game.'));
   else for(const r of results){
    const card=node('div','result'),head=node('div','result-head');
    const endedStr=r.ended?new Date(r.ended*1000).toLocaleString():'Recently';
    head.append(node('h3','',r.mission||'Mission'),node('span','badge',`Ended · ${fmtDur(r.seconds)}`));
    card.append(head,node('p','small muted',`Host: ${r.host||'Unknown'}${r.filter?' · '+r.filter:''} · ${endedStr}`));
    const players=Array.isArray(r.players)?r.players:[];
    if(players.length){
     const ul=node('ul','members');
     for(const p of players){
      const li=node('li');
      li.append(node('strong','',p.name||'Agent'),node('span','small muted',' - '+(p.summary||'completed')));
      ul.append(li);
     }
     card.append(ul);
    }
    resOut.append(card);
   }
   if(!(state.account&&(state.account.game_id||'sfos')===module))renderPublicPlayersFallback();
  }
 }catch(e){
  if(module!==state.currentGame)return;
  clear(gamesOut);gamesOut.append(node('p','message error',e.message));
 }
}
async function loadDashboard(silent=false){const jobs=[loadActivity(),loadList('players',silent),loadList('cells',silent)];if(state.account&&(state.account.game_id||'sfos')===state.currentGame)jobs.unshift(loadMe());if(silent&&state.openPlayerId&&!$('detailPanel').classList.contains('hidden'))jobs.push(openPlayer(state.openPlayerId,true));const results=await Promise.allSettled(jobs);if(!silent&&results[0]?.status==='rejected')message('globalMessage',results[0].reason.message,true);}
async function session(){try{const data=await api('/api/session');state.csrf=data.csrf||'';renderServerCounts(data.server,data.modules);if(data.authenticated){showSignedIn(data.account);if(state.inHub)openGamePortal(data.account?.game_id||'sfos');else await loadDashboard();}else{showSignedOut();if(!state.inHub)await loadDashboard(true);}}catch(e){showSignedOut();renderServerCounts();message('globalMessage',e.message,true);}}
setInterval(async()=>{try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','X-Omega-Player':'1'}});if(!r.ok){renderServerCounts();return;}const d=await r.json();renderServerCounts(d.server,d.modules);if(d.authenticated){state.account=d.account;syncPortalAuthState();}else if(state.account){showSignedOut();}if(!state.inHub)await loadDashboard(true);}catch{renderServerCounts();}},3000);
function formData(form){return new FormData(form);}
$('backToHubBtn').addEventListener('click',showAllGamesHub);
$('loginTab').addEventListener('click',()=>tab('login'));$('registerTab').addEventListener('click',()=>tab('register'));$('resetTab').addEventListener('click',()=>tab('reset'));
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||''),password=String(d.get('password')||''),totp=String(d.get('totp')||'').trim();if(!validAccount(name,password)){message('loginMessage','Use a printable ASCII name and a password of 1–31 characters.',true);return;}busy(f,true);message('loginMessage','');try{await api('/api/login',{method:'POST',body:{name,password,totp,game_id:state.currentGame}});f.reset();await session();}catch(x){message('loginMessage',x.message,true);}finally{busy(f,false);}});
$('registerForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||''),password=String(d.get('password')||'');if(!validAccount(name,password)){message('registerMessage','Use a printable ASCII name and a password of 1–31 characters.',true);return;}const uya=state.currentGame==='rcuya';if(uya&&!state.uyaPolicy){await loadUyaMenu();if(!state.uyaPolicy){message('registerMessage','Account registration for this game is currently unavailable.',true);return;}}if(!uya&&!state.policy){message('registerMessage','Wait for the current policy to load.',true);return;}busy(f,true);message('registerMessage','');try{const body=uya?{name,password,uya_policy:state.uyaPolicy,accept:'yes',game_id:'rcuya'}:{name,password,policy_version:state.policy.version,accept:'yes',game_id:state.currentGame};await api('/api/register',{method:'POST',body});f.reset();tab('login');$('loginForm').elements.name.value=name;message('loginMessage','Account created. Sign in to continue.');}catch(x){message('registerMessage',x.message,true);if(uya&&x.message.includes('current UYA EULA'))await loadUyaMenu();}finally{busy(f,false);}});
$('resetForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||'').trim(),totp=String(d.get('totp')||'').trim(),password=String(d.get('password')||'');if(!validAccount(name,password)||!totp){message('resetMessage','Enter your agent name, 6-digit MFA code, and a new password of 1–31 characters.',true);return;}busy(f,true);message('resetMessage','');try{await api('/api/reset-password-mfa',{method:'POST',body:{name,password,totp}});f.reset();tab('login');message('loginMessage','Password reset complete. Sign in with your new password.');}catch(x){message('resetMessage',x.message,true);}finally{busy(f,false);}});
$('mfaStartBtn').addEventListener('click',async()=>{message('mfaMessage','');try{const r=await api('/api/mfa',{method:'POST',body:{operation:'setup'}});state.pendingSecret=r.secret||'';$('mfaQrPath').setAttribute('d',r.qr_path||'');$('mfaSecretText').textContent=fmtSecret(state.pendingSecret);$('mfaUriText').textContent=r.uri||'';$('mfaEnrollStep').classList.remove('hidden');$('mfaEnableCode').focus();}catch(x){message('mfaMessage',x.message,true);}});
$('mfaEnableForm').addEventListener('submit',async e=>{e.preventDefault();message('mfaMessage','');try{await api('/api/mfa',{method:'POST',body:{operation:'enable',secret:state.pendingSecret,code:$('mfaEnableCode').value.trim()}});state.mfaEnabled=true;state.pendingSecret='';$('mfaEnableCode').value='';$('mfaEnrollStep').classList.add('hidden');renderMfa();message('mfaMessage','Authenticator App MFA enabled.');}catch(x){message('mfaMessage',x.message,true);}});
$('mfaDisableForm').addEventListener('submit',async e=>{e.preventDefault();message('mfaMessage','');try{await api('/api/mfa',{method:'POST',body:{operation:'disable',code:$('mfaDisableCode').value.trim()}});state.mfaEnabled=false;$('mfaDisableCode').value='';renderMfa();message('mfaMessage','Authenticator App MFA disabled.');}catch(x){message('mfaMessage',x.message,true);}});
function validAccount(name,password){return name.length>=1&&name.length<=31&&name===name.trim()&&/^[\x20-\x7e]+$/.test(name)&&password.length>=1&&password.length<=31;}
$('logout').addEventListener('click',async()=>{const b=$('logout');b.disabled=true;try{await api('/api/logout',{method:'POST',body:{}});await session();message('globalMessage','Signed out.');}catch(e){message('globalMessage',e.message,true);}finally{b.disabled=false;}});
for(const kind of ['players','cells']){$(kind+'Form').addEventListener('submit',e=>{e.preventDefault();state[kind].q=$(kind+'Query').value.trim();state[kind].offset=0;loadList(kind);});$(kind+'Prev').addEventListener('click',()=>{state[kind].offset=Math.max(0,state[kind].offset-state.limit);loadList(kind);});$(kind+'Next').addEventListener('click',()=>{state[kind].offset+=state.limit;loadList(kind);});}
$('detailClose').addEventListener('click',()=>{$('detailPanel').classList.add('hidden');$('detail').replaceChildren();});
renderGamesHub();
session();
</script></body></html>)PORTAL";

} // namespace

std::string player_portal_page(std::string_view nonce) {
    // A nonce is generated by the listener. Reject punctuation that could
    // break its quoted HTML attribute if a caller violates that contract.
    if (nonce.empty()) throw std::invalid_argument("player portal: empty CSP nonce");
    for (char c : nonce)
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '='))
            throw std::invalid_argument("player portal: invalid CSP nonce");
    std::string out;
    out.reserve(head.size() + script.size() + activity_script.size());
    out.append(head);
    out.append(script);
    out.append(activity_script);
    const std::string mark = "{{NONCE}}";
    for (std::size_t at = out.find(mark); at != std::string::npos; at = out.find(mark, at + nonce.size()))
        out.replace(at, mark.size(), nonce);
    return out;
}

} // namespace omega::online
