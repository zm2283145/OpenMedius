// PORT-ONLY: player portal. No original PS2 screen or network behavior is changed.
// The response CSP admits these inline blocks by a per-response nonce.
#include "online_web_players_page.hpp"

#include <stdexcept>

namespace omega::online {
namespace {

// Keep each literal below MSVC's 16 KB single-literal limit.
constexpr std::string_view head_css_base = R"PORTAL(<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0a101a"><title>OpenMedius | Player Portal</title>
<style nonce="{{NONCE}}">
:root{color-scheme:dark;--bg:#0b111a;--surface:#14202d;--raised:#1a2a38;--line:#334756;--ink:#f1f5f7;--muted:#b4c4ce;--accent:#6dd8bb;--focus:#f8d778;--bad:#ff9d92;--good:#a8e4c5}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(circle at 80% -5%,#1c3541,transparent 38%),var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
button,input{font:inherit}button{cursor:pointer}button:disabled{cursor:wait;opacity:.58}button:focus-visible,input:focus-visible,a:focus-visible{outline:3px solid var(--focus);outline-offset:3px}a{color:var(--accent)}
.shell{max-width:1120px;margin:auto;padding:0 20px}.shell.ob-wide{max-width:1460px}.mast{border-bottom:1px solid var(--line);background:#101a26ee}.mast .shell{display:flex;align-items:center;justify-content:space-between;gap:16px;padding-top:18px;padding-bottom:18px}.brand{display:flex;align-items:center;gap:14px}.mark{display:grid;place-items:center;width:42px;height:42px;border:1px solid var(--accent);color:var(--accent);font-weight:800;letter-spacing:-.1em;transform:rotate(45deg)}.mark span{transform:rotate(-45deg)}.eyebrow{margin:0;color:var(--accent);font-size:.7rem;letter-spacing:.2em;text-transform:uppercase;font-weight:700}h1{font-size:1.2rem;letter-spacing:.04em;margin:0}h2{font-size:1.15rem;margin:0 0 8px}h3{font-size:1rem;margin:0 0 6px}.muted{color:var(--muted)}.small{font-size:.85rem}.session{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
main{padding-top:28px;padding-bottom:60px}.intro{display:flex;justify-content:space-between;gap:24px;align-items:end;margin-bottom:20px}.intro h2{font-size:clamp(1.5rem,3vw,2.25rem);line-height:1.2}.intro p{margin:5px 0 0;color:var(--muted)}.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:22px;box-shadow:0 12px 32px #0002}.stack{display:grid;gap:18px}.cols{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px}.cols.single{grid-template-columns:1fr}.hidden{display:none!important}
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
)PORTAL";

constexpr std::string_view head_css_outbreak = R"PORTAL(
@keyframes crtScannerSweep{0%{transform:translateX(-120%)}100%{transform:translateX(260%)}}
@keyframes dangerPulse{0%,100%{box-shadow:inset 0 0 6px rgba(239,68,68,.25),0 0 0 1px rgba(239,68,68,.35)}50%{box-shadow:inset 0 0 14px rgba(239,68,68,.65),0 0 8px rgba(239,68,68,.5)}}
@keyframes ecgSweep{0%{stroke-dashoffset:120}100%{stroke-dashoffset:0}}
@keyframes roomAmberGlow{0%{box-shadow:inset 0 0 0 1px rgba(251,191,36,.55),0 0 22px rgba(217,124,36,.45);border-color:#f59e0b}100%{box-shadow:inset 0 0 0 1px rgba(217,124,36,.28),0 4px 16px rgba(122,72,21,.25);border-color:#d97c24}}
.ob-monitor{background-color:#050824;background-image:repeating-linear-gradient(0deg,rgba(255,255,255,.018) 0 1px,transparent 1px 3px),linear-gradient(rgba(45,66,150,.16) 1px,transparent 1px),linear-gradient(90deg,rgba(45,66,150,.16) 1px,transparent 1px),radial-gradient(circle at 50% 0%,#101d63 0%,#050824 68%);background-size:100% 3px,28px 28px,28px 28px,100% 100%;border:1px solid #2d4296;box-shadow:inset 0 0 0 1px rgba(85,111,209,.34),0 10px 30px rgba(0,0,0,.55);border-radius:10px;overflow:hidden;color:#e8eeff}
.ob-top-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:11px 16px;background:linear-gradient(180deg,#243884 0%,#101b52 55%,#0a1138 100%);border-bottom:1px solid #556fd1}
.ob-title-grp{display:flex;align-items:baseline;flex-wrap:wrap;gap:10px}
.ob-title-grp h2{margin:0;font-size:1.02rem;font-weight:800;letter-spacing:.05em;text-transform:uppercase;color:#f8fafc;text-shadow:0 0 14px rgba(147,197,253,.4)}
.ob-online-pill{padding:2px 10px;border-radius:999px;background:rgba(14,26,78,.9);border:1px solid #556fd1;font-size:.76rem;font-weight:800;color:#bae6fd}
.ob-ctrl-right{display:flex;flex-wrap:wrap;align-items:center;gap:10px;font-size:.78rem}
.ob-lay-lbl{color:#8ea4e0;font-weight:600}
.ob-btn-grp{display:inline-flex;border:1px solid #2d4296;border-radius:5px;overflow:hidden}
.ob-btn-grp button{border:0;border-right:1px solid #2d4296;border-radius:0;background:rgba(9,16,56,.88);color:#8ea4e0;padding:5px 10px;font-size:.75rem;font-weight:700}
.ob-btn-grp button:last-child{border-right:0}
.ob-btn-grp button.active{background:linear-gradient(180deg,#27429c 0%,#192b6e 100%);color:#fff}
.ob-live-ind{display:inline-flex;align-items:center;gap:8px;padding:4px 11px;border-radius:999px;background:rgba(6,26,24,.88);border:1px solid rgba(74,222,128,.48);color:#bbf7d0;font-size:.74rem;font-weight:700;font-variant-numeric:tabular-nums}
.ob-live-ecg{width:50px;height:16px;display:block;overflow:visible}
.ob-live-ecg .ecg-bg{fill:none;stroke:rgba(74,222,128,.22);stroke-width:1.5}
.ob-live-ecg .ecg-trace{fill:none;stroke:#4ade80;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:42 78;filter:drop-shadow(0 0 4px rgba(74,222,128,.85));animation:ecgSweep 1.75s linear infinite}
.ob-mod-body{padding:14px;display:grid;grid-template-columns:230px minmax(0,1fr);gap:14px}
.ob-mod-body.vertical{grid-template-columns:1fr}
.ob-games-cols{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.ob-mod-body.vertical .ob-games-cols{grid-template-columns:1fr}
.ob-lobby-panel{background:rgba(6,10,36,.74);border:1px solid #23367d;border-radius:6px;padding:9px}
.ob-lobby-group{margin-bottom:9px}.ob-lobby-group:last-child{margin-bottom:0}
.ob-lobby-hdr{font-size:.71rem;font-weight:800;text-transform:uppercase;letter-spacing:.05em;color:#93c5fd;padding-bottom:3px;margin-bottom:4px;border-bottom:1px solid rgba(67,97,201,.3)}
.ob-lobby-user{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:4px;font-size:.8rem;color:#e2e8f0}
.ob-lobby-left{display:flex;align-items:center;gap:7px;min-width:0}
.ob-lobby-left span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ob-lobby-avatar{width:24px;height:24px;flex:0 0 24px;border-radius:4px;background:rgba(20,34,96,.85);border:1px solid #354da8;display:flex;align-items:center;justify-content:center}
.ob-lobby-avatar svg{width:21px;height:21px;display:block}
.ob-lobby-user small{color:#7e96d6;font-size:.71rem;white-space:nowrap}
.crt-scan-hdr{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:space-between;padding:6px 11px;background:repeating-linear-gradient(0deg,rgba(16,185,129,.09) 0 1px,rgba(5,12,42,.92) 1px 3px),linear-gradient(90deg,#081827 0%,#0a2824 50%,#081827 100%);border:1px solid #1f5f5b;box-shadow:inset 0 0 0 1px rgba(74,222,128,.16);border-radius:4px;font-size:.75rem;font-weight:800;letter-spacing:.09em;text-transform:uppercase;color:#bbf7d0;margin-bottom:9px}
.crt-scan-hdr::after{content:"";position:absolute;top:0;bottom:0;left:0;width:42%;background:linear-gradient(90deg,transparent 0%,rgba(74,222,128,.18) 35%,rgba(134,239,172,.52) 50%,rgba(74,222,128,.18) 65%,transparent 100%);animation:crtScannerSweep 3.4s linear infinite;pointer-events:none}
.crt-scan-hdr>span:first-child{position:relative;z-index:1}
.crt-scan-hdr .cnt-pill{position:relative;z-index:1;padding:1px 7px;border-radius:3px;background:rgba(5,18,24,.85);border:1px solid rgba(74,222,128,.45);color:#86efac;font-size:.72rem}
.ob-empty{color:#6c82c4;font-size:.8rem;padding:10px 6px;font-style:italic;border:1px dashed rgba(67,97,201,.32);border-radius:5px;text-align:center}
.rooms-grid{display:flex;flex-direction:column;gap:12px}
.room-box{background:linear-gradient(180deg,rgba(11,20,68,.92) 0%,rgba(6,11,42,.96) 100%);border:1px solid #2d4296;box-shadow:inset 0 0 0 1px rgba(85,111,209,.28),0 4px 16px rgba(2,5,22,.65);border-radius:6px;padding:11px 12px;transition:border-color .4s ease,box-shadow .4s ease,background .4s ease}
.room-box.changed{background:radial-gradient(circle at 18% 0%,rgba(217,124,36,.30) 0%,rgba(122,72,21,.22) 42%,rgba(8,13,46,.96) 100%);border-color:#d97c24;animation:roomAmberGlow 2.4s ease-out forwards}
.room-top{display:flex;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;gap:10px;padding-bottom:9px;border-bottom:1px solid rgba(67,97,201,.42)}
.rm-title-line{display:flex;align-items:center;flex-wrap:wrap;gap:7px;font-size:.94rem;font-weight:800;color:#f1f5f9}
.rm-sub-line{margin-top:2px;display:flex;align-items:center;flex-wrap:wrap;gap:6px;font-size:.78rem;color:#9fb3e8}
.rm-meta-line2{margin-top:2px;font-size:.73rem;color:#7e96d6}
.room-meta{font-size:.72rem;color:#8ea4e0}
.diff-easy{color:#4ade80;font-weight:700}.diff-norm{color:#bae6fd;font-weight:700}.diff-hard{color:#fbbf24;font-weight:700}.diff-vhard{color:#f87171;font-weight:700}
.rm-right{text-align:right;display:flex;flex-direction:column;align-items:flex-end;gap:2px}
.rm-state-row{display:flex;align-items:center;gap:7px}
.rm-state-open{padding:1px 7px;border-radius:3px;font-size:.7rem;font-weight:800;letter-spacing:.06em;background:rgba(56,189,248,.16);border:1px solid rgba(56,189,248,.5);color:#7dd3fc}
.rm-state-playing{padding:1px 7px;border-radius:3px;font-size:.7rem;font-weight:800;letter-spacing:.06em;background:rgba(34,197,94,.18);border:1px solid rgba(74,222,128,.55);color:#86efac}
.rm-clock{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.84rem;font-weight:700;color:#e2e8f0;font-variant-numeric:tabular-nums}
.rm-conn-sub{font-size:.72rem;color:#fbbf24}
.survivors-grid{margin-top:10px;display:grid;grid-template-columns:repeat(auto-fit,minmax(244px,1fr));gap:9px}
.surv-card{background:linear-gradient(180deg,rgba(10,17,54,.95) 0%,rgba(6,10,34,.98) 100%);border:1px solid #2b3f8c;box-shadow:inset 0 0 0 1px rgba(85,111,209,.2);border-radius:6px;padding:9px 10px;display:flex;flex-direction:column;gap:7px}
.surv-card.departed{opacity:.62;background:rgba(8,12,38,.68);border-color:#1f2e66}
.surv-card.empty-slot{min-height:96px;background:rgba(6,10,36,.42);border:1px dashed #273a80;box-shadow:none;align-items:center;justify-content:center;flex-direction:row;gap:8px;color:#5168ab;font-size:.76rem;font-weight:600}
.surv-card.empty-slot svg{width:26px;height:26px;opacity:.55}
.sc-top{display:flex;align-items:center;gap:9px}
.sc-portrait{width:44px;height:44px;flex:0 0 44px;border-radius:6px;background:transparent;border:1px solid rgba(85,111,209,.38);display:flex;align-items:center;justify-content:center;overflow:hidden}
.sc-portrait svg{width:40px;height:40px;display:block}
.sc-ident{flex:1 1 auto;min-width:0}
.sc-name-row{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.sc-nick{font-weight:800;font-size:.86rem;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.host-star{color:#facc15;font-size:.88rem;line-height:1;text-shadow:0 0 6px rgba(250,204,21,.55)}
.sc-char{color:#cbd5e1;font-size:.73rem;font-weight:700;letter-spacing:.02em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sc-reg{color:#8ea4e0;font-weight:400}
.sc-loc{color:#7dd3fc;font-size:.74rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.sc-vitals{display:flex;align-items:center;gap:6px}
.sc-hp-bar{position:relative;flex:1 1 auto;height:19px;background:#0b1230;border:1px solid #2e4392;border-radius:4px;overflow:hidden}
.sc-hp-bar.pulse{animation:dangerPulse 1.35s ease-in-out infinite}
.sc-hp-svg{width:100%;height:100%;display:block}
.hp-fine{fill:#16a34a}.hp-caution{fill:#d97706}.hp-danger{fill:#dc2626}.hp-zombie{fill:#7e22ce}.hp-dead{fill:#475569}
.sc-hp-text{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:.73rem;font-weight:800;letter-spacing:.03em;color:#f8fafc;text-shadow:0 1px 3px rgba(0,0,0,.95);pointer-events:none;font-variant-numeric:tabular-nums}
.sc-virus-pill{flex:0 0 auto;display:inline-flex;align-items:center;gap:3px;height:19px;padding:0 6px;border-radius:4px;font-size:.7rem;font-weight:800;letter-spacing:.02em;border:1px solid transparent}
.v-s0{background:rgba(14,165,233,.16);color:#7dd3fc;border-color:rgba(56,189,248,.42)}
.v-s1{background:rgba(245,158,11,.18);color:#fcd34d;border-color:rgba(245,158,11,.45)}
.v-s2{background:rgba(249,115,22,.2);color:#fdba74;border-color:rgba(249,115,22,.5)}
.v-s3{background:rgba(239,68,68,.24);color:#fca5a5;border-color:rgba(239,68,68,.55)}
.v-zom{background:rgba(168,85,247,.26);color:#f3e8ff;border-color:rgba(168,85,247,.62)}
.sc-ailments{display:flex;flex-wrap:wrap;gap:4px}
.ob-badge{display:inline-flex;align-items:center;padding:1px 6px;border-radius:4px;font-size:.66rem;font-weight:800;letter-spacing:.03em;border:1px solid transparent}
.b-caution{background:rgba(245,158,11,.16);color:#fcd34d;border-color:rgba(245,158,11,.4)}
.b-danger{background:rgba(239,68,68,.18);color:#fca5a5;border-color:rgba(239,68,68,.45)}
.b-poison{background:rgba(168,85,247,.2);color:#e9d5ff;border-color:rgba(168,85,247,.45)}
.b-bleed{background:rgba(225,29,72,.22);color:#fecdd3;border-color:rgba(225,29,72,.5)}
.b-info{background:rgba(56,189,248,.14);color:#bae6fd;border-color:rgba(56,189,248,.35)}
.sc-depart-note{padding:4px 8px;border-radius:4px;background:rgba(15,23,62,.75);border:1px solid rgba(100,116,139,.35);color:#cbd5e1;font-size:.74rem;font-weight:700}
.sc-depart-note.died{background:rgba(127,29,29,.32);border-color:rgba(239,68,68,.45);color:#fca5a5}
.sc-inv-row{display:flex;align-items:center;gap:5px}
.sc-slots4{display:grid;grid-template-columns:repeat(4,38px);gap:4px}
.sc-slot{position:relative;width:38px;height:38px;border-radius:5px;background:#091032;border:1px solid #293e8a;display:flex;align-items:center;justify-content:center}
.sc-slot.empty{background:rgba(7,12,40,.45);border-style:dashed;border-color:#1f306e;padding:0}
.sc-slot.eq{border-color:#38bdf8;box-shadow:0 0 0 1px rgba(56,189,248,.4),inset 0 0 9px rgba(56,189,248,.18)}
.sc-slot.personal{background:radial-gradient(circle at 50% 30%,rgba(245,158,11,.16),#0a1236 75%);border-color:rgba(245,158,11,.5)}
.sc-slot svg{width:25px;height:25px;display:block}
.sc-cnt{position:absolute;right:2px;bottom:1px;padding:0 3px;border-radius:3px;background:rgba(4,7,26,.92);border:1px solid rgba(148,163,184,.35);font-size:.62rem;font-weight:800;line-height:1.2;color:#f1f5f9}
.sc-sep{width:1px;height:26px;background:#293e8a;margin:0 1px}
.sc-pack-row{display:flex;align-items:center;gap:5px;padding-top:4px;border-top:1px dashed rgba(67,97,201,.38)}
.sc-pack-tag{font-size:.63rem;font-weight:800;letter-spacing:.05em;color:#93c5fd;width:34px;text-transform:uppercase}
@media(max-width:1120px){.ob-mod-body,.ob-games-cols{grid-template-columns:1fr}}
@media(max-width:720px){.cols{grid-template-columns:1fr}.mast .shell,.intro{align-items:start;flex-direction:column}.panel{padding:17px}.session{width:100%}.toolbar button{width:100%}}
@media(max-width:600px){.survivors-grid{grid-template-columns:1fr}.sc-slots4{grid-template-columns:repeat(4,34px)}.sc-slot{width:34px;height:34px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}.crt-scan-hdr::after,.ob-live-ecg .ecg-trace,.sc-hp-bar.pulse,.room-box.changed{animation:none}}
</style></head><body>
)PORTAL";

constexpr std::string_view body_html = R"PORTAL(<header class="mast"><div id="mastShell" class="shell"><div class="brand"><div class="mark" aria-hidden="true"><span>OM</span></div><div><p class="eyebrow">PlayStation online network</p><h1>OpenMedius Player Portal</h1></div></div><div class="session"><button id="backToHubBtn" class="secondary hidden" type="button">All games</button><span id="sessionLabel" class="muted" aria-live="polite">Checking session…</span><button id="logout" class="secondary hidden" type="button">Sign out</button></div></div></header>
<main id="mainShell" class="shell"><div class="intro"><div><p id="portalEyebrow" class="eyebrow">Multiplayer hub</p><h2 id="portalHeroTitle" class="portal-focus" tabindex="-1">Choose your game</h2><p id="portalHeroDesc">Find your game, see live activity, and open its player portal.</p></div></div>
<section id="gamesHubPanel" class="panel section-gap" aria-label="Games"><div class="result-head"><h2>Games</h2><span id="gamesHubCount" class="badge"></span></div><div id="gamesHubGrid" class="game-grid"></div></section>
<section id="liveServerPanel" class="panel section-gap" aria-label="Network status"><div class="result-head"><h2>Network activity</h2><span id="livePulse" class="badge">Checking</span></div><div id="liveServerMetrics" class="metric-grid"><div class="metric"><strong id="statOnlinePlayers">—</strong><span>Players online</span></div><div class="metric"><strong id="statActiveMatches">—</strong><span>Active rooms</span></div><div class="metric"><strong id="statInGamePlayers">—</strong><span>In game</span></div><div class="metric"><strong id="statCompletedMatches">—</strong><span>Completed matches</span></div></div></section>
<section id="hubLeaderboardPanel" class="panel section-gap" aria-label="PSP Syphon Filter Leaderboards"><div class="result-head"><h2>PSP Syphon Filter Leaderboards</h2><div class="tabs" role="tablist" aria-label="PSP Leaderboard Game"><button id="hubLbSfdm" type="button" role="tab" aria-selected="false">Dark Mirror</button><button id="hubLbSfco" type="button" role="tab" aria-selected="true">Combat Ops</button><button id="hubLbSfls" type="button" role="tab" aria-selected="false">Logan's Shadow</button></div></div><div class="cols"><div id="hubLbPlayers" class="results" aria-live="polite"></div><div id="hubLbCells" class="results" aria-live="polite"></div></div></section>
<div id="gameSubPortal" class="hidden">
<section class="panel section-gap"><div class="result-head"><h2>Game information</h2><span id="subGameStatusBadge" class="badge">Unknown</span></div><p id="subGameRegions" class="small muted"></p><p id="subGameAccountNote" class="small muted">Each game has its own separate account and profile information.</p><div class="actions"><span id="subGamePoolInfo" class="small muted"></span></div></section>
<p id="globalMessage" class="message" role="status" aria-live="polite"></p>
<section id="outbreakMonitorSection" class="ob-monitor section-gap hidden" aria-label="Outbreak live status monitor">
<div class="ob-top-bar">
 <div class="ob-title-grp"><h2 id="obMonTitle">Resident Evil Outbreak</h2><span id="obMonOnlinePill" class="ob-online-pill">0 online</span></div>
 <div class="ob-ctrl-right">
  <span class="ob-lay-lbl">Layout:</span>
  <div class="ob-btn-grp"><button id="obBtnHoriz" class="active" type="button">Horizontal</button><button id="obBtnVert" type="button">Vertical</button></div>
  <div class="ob-live-ind">
   <svg class="ob-live-ecg" viewBox="0 0 58 18" aria-hidden="true"><polyline class="ecg-bg" points="0,10 14,10 18,4 22,15 26,2 30,13 34,10 58,10"/><polyline class="ecg-trace" points="0,10 14,10 18,4 22,15 26,2 30,13 34,10 58,10"/></svg>
   <span id="obLiveStamp">LIVE · connecting...</span>
  </div>
 </div>
</div>
<div id="obModBody" class="ob-mod-body">
 <aside class="ob-lobby-panel">
  <div class="crt-scan-hdr"><span>In Lobby</span><span id="obCntLobby" class="cnt-pill">0</span></div>
  <div id="obLobbyList"></div>
 </aside>
 <div class="ob-games-cols">
  <div>
   <div class="crt-scan-hdr"><span>Open Games</span><span id="obCntOpen" class="cnt-pill">0</span></div>
   <div id="obOpenList"></div>
  </div>
  <div>
   <div class="crt-scan-hdr"><span>In Progress</span><span id="obCntProg" class="cnt-pill">0</span></div>
   <div id="obProgList"></div>
  </div>
 </div>
</div>
</section>
<section id="auth" class="panel" aria-label="Account access"><div class="tabs" role="tablist" aria-label="Account access"><button id="loginTab" type="button" role="tab" aria-selected="true" aria-controls="loginPanel">Sign in</button><button id="registerTab" type="button" role="tab" aria-selected="false" aria-controls="registerPanel">Create account</button><button id="resetTab" type="button" role="tab" aria-selected="false" aria-controls="resetPanel">Reset password (MFA)</button></div>
<div id="loginPanel" role="tabpanel" aria-labelledby="loginTab"><form id="loginForm"><label><span id="loginNameLabel">Username</span><input name="name" autocomplete="username" required minlength="1" maxlength="31" pattern="[^\x00-\x1F\x7F-\xFF]+" title="1–31 printable ASCII characters; no leading or trailing space"></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="31"></label><label id="loginTotpWrap">Authenticator 6-digit MFA code (if enabled)<input id="loginTotp" name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="Optional unless MFA is enabled"></label><div class="actions"><button type="submit">Sign in</button></div><p id="loginMessage" class="message" role="status" aria-live="polite"></p></form></div>
<div id="registerPanel" class="hidden" role="tabpanel" aria-labelledby="registerTab"><form id="registerForm"><label><span id="registerNameLabel">Username</span><input name="name" autocomplete="username" required minlength="1" maxlength="31" pattern="[^\x00-\x1F\x7F-\xFF]+" title="1–31 printable ASCII characters; no leading or trailing space"></label><label>Password<input name="password" type="password" autocomplete="new-password" required maxlength="31"></label><p class="hint">Use a unique password. Account names and passwords are limited to 1–31 printable ASCII characters for console compatibility. Each game has its own separate account.</p><div id="policyPanel"><p class="hint">Review the current policy and announcements for this game before registering.</p><h3 id="usageTitle">Usage policy / EULA</h3><div id="usage" class="policy-copy"></div><div id="privacyWrap"><h3>Privacy policy</h3><div id="privacy" class="policy-copy"></div></div><h3 id="announcementTitle">Announcement</h3><div id="announcement" class="policy-copy"></div></div><label class="check"><input name="accept" type="checkbox" required> <span id="acceptPolicyLabel">I accept the policies for this game.</span></label><div class="actions"><button type="submit">Create account</button></div><p id="registerMessage" class="message" role="status" aria-live="polite"></p></form></div>
<div id="resetPanel" class="hidden" role="tabpanel" aria-labelledby="resetTab"><form id="resetForm"><p class="hint">If you enabled Authenticator App MFA on your account, enter your username, a current 6-digit code from your Authenticator app, and your new password.</p><label>Username<input name="name" autocomplete="username" required minlength="1" maxlength="31"></label><label>6-digit Authenticator MFA code<input name="totp" inputmode="numeric" autocomplete="one-time-code" required maxlength="8" placeholder="123456"></label><label>New password (1–31 characters, no spaces)<input name="password" type="password" autocomplete="new-password" required maxlength="31"></label><div class="actions"><button type="submit">Reset password</button></div><p id="resetMessage" class="message" role="status" aria-live="polite"></p></form></div></section>
<div id="dashboard" class="stack"><section id="myAccountSection" class="panel hidden" aria-labelledby="meTitle"><h2 id="meTitle">My account</h2><div id="me"></div><div id="myStats" class="metric-grid"></div><p id="myStatsHint" class="hint">Stats are reported by clients after completed missions. Some missions and older accounts may have no report.</p>
<div id="mfaPanel"><hr class="divider"><h3>Authenticator App MFA &amp; Password Recovery</h3><p id="mfaStatus" class="small muted"></p><div id="mfaSetupBox" class="hidden"><div class="actions"><button id="mfaStartBtn" class="secondary" type="button">Set up Authenticator App</button></div><div id="mfaEnrollStep" class="hidden"><p class="small muted">Scan this QR code in Microsoft Authenticator, Google Authenticator, Authy, 1Password, or Bitwarden (or enter the setup key manually):</p><p><svg viewBox="0 0 49 49" width="196" height="196" shape-rendering="crispEdges" role="img" aria-label="Authenticator QR code"><rect width="49" height="49" fill="#ffffff"/><path id="mfaQrPath" fill="#000000" d=""/></svg></p><p><strong id="mfaSecretText"></strong></p><p id="mfaUriText" class="small muted"></p><form id="mfaEnableForm" class="toolbar"><label>6-digit verification code<input id="mfaEnableCode" inputmode="numeric" maxlength="8" placeholder="123456" required></label><button type="submit">Enable MFA</button></form></div></div><form id="mfaDisableForm" class="toolbar hidden"><label>Current 6-digit MFA code<input id="mfaDisableCode" inputmode="numeric" maxlength="8" placeholder="123456" required></label><button class="secondary" type="submit">Disable MFA</button></form><p id="mfaMessage" class="message" role="status" aria-live="polite"></p></div></section>
<div id="liveMatchesCols" class="cols"><section id="liveGamesSection" class="panel" aria-labelledby="liveGamesTitle"><div class="result-head"><h2 id="liveGamesTitle">Active Matches</h2><span id="liveGamesBadge" class="badge">0 active</span></div><div id="liveGamesList" class="results" aria-live="polite"></div></section>
<section class="panel" aria-labelledby="recentMissionsTitle"><div class="result-head"><h2 id="recentMissionsTitle">Recent Mission Reports</h2><span id="recentMissionsSub" class="small muted">Latest completed</span></div><div id="recentMissionsList" class="results" aria-live="polite"></div></section></div>
<div class="cols"><section class="panel" aria-labelledby="playersTitle"><h2 id="playersTitle">Find players</h2><form id="playersForm" class="toolbar" role="search"><label><span id="playersSearchLabel">Username</span><input id="playersQuery" name="q" type="search" maxlength="31" placeholder="Search players"></label><button type="submit">Search</button></form><div id="playersResults" class="results" aria-live="polite"></div><div id="playersPaging" class="paging"><button id="playersPrev" class="secondary" type="button">Previous</button><span id="playersPage" class="small muted"></span><button id="playersNext" class="secondary" type="button">Next</button></div></section>
<section class="panel" aria-labelledby="cellsTitle"><h2 id="cellsTitle">Find Cells</h2><form id="cellsForm" class="toolbar" role="search"><label>Cell name<input id="cellsQuery" name="q" type="search" maxlength="64" placeholder="Search Cells"></label><button type="submit">Search</button></form><div id="cellsResults" class="results" aria-live="polite"></div><div id="cellsPaging" class="paging"><button id="cellsPrev" class="secondary" type="button">Previous</button><span id="cellsPage" class="small muted"></span><button id="cellsNext" class="secondary" type="button">Next</button></div></section></div>
<section id="detailPanel" class="panel hidden" aria-labelledby="detailTitle"><div class="result-head"><h2 id="detailTitle">Player details</h2><button id="detailClose" class="secondary" type="button">Close</button></div><div id="detail"></div></section></div></div></main>
<footer><div class="shell">OpenMedius · Open-Source Multi-Game Medius &amp; SCE-RT Server Suite · Each game maintains its own separate account.</div></footer>
<script nonce="{{NONCE}}">
)PORTAL";

constexpr std::string_view script = R"PORTAL('use strict';
const $=id=>document.getElementById(id);
const state={csrf:'',policy:null,uyaMenu:null,uyaPolicy:'',uyaPlayers:[],outbreakPlayers:[],outbreakRooms:[],obLayout:localStorage.getItem('om_ob_layout')||'horizontal',publicPlayers:[],hubLbGame:'sfco',pspLb:{sfco:null,sfls:null,sfdm:null},openPlayerId:0,mfaEnabled:false,pendingSecret:'',currentGame:'sfos',inHub:true,modules:[],players:{offset:0,q:'',total:0},cells:{offset:0,q:'',total:0},limit:25};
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
 const ob=state.currentGame==='reobf1'||state.currentGame==='reobf2';
 const psp=state.currentGame==='sfco'||state.currentGame==='sfls'||state.currentGame==='sfdm';
 const signedIntoThisGame=Boolean(state.account&&(state.account.game_id||'sfos')===state.currentGame);
 $('loginTotpWrap').classList.remove('hidden');
 $('resetTab').classList.remove('hidden');
 $('mfaPanel').classList.remove('hidden');
 $('cellsForm').classList.toggle('hidden',uya||ob);
 $('cellsPaging').classList.toggle('hidden',uya||ob);
 $('playersPaging').classList.toggle('hidden',uya||ob);
 $('outbreakMonitorSection').classList.toggle('hidden',!ob||state.inHub);
 $('liveGamesSection').classList.toggle('hidden',ob);
 $('liveMatchesCols').classList.toggle('single',ob);
 $('mainShell').classList.toggle('ob-wide',ob&&!state.inHub);
 $('mastShell').classList.toggle('ob-wide',ob&&!state.inHub);
 $('loginNameLabel').textContent=(uya||ob)?'Username':'Agent name';
 $('registerNameLabel').textContent=(uya||ob)?'Username':'Agent name';
 $('meTitle').textContent=uya?'My player':(ob?'My survivor':'My agent');
 $('myStatsHint').textContent=uya
  ?'Your account works across both NTSC-U/C and PAL regions for this game. Each game on OpenMedius maintains its own separate account.'
  :(ob?'Outbreak accounts can be registered in-game or auto-created on first console login across US, PAL, and JP.'
      :'Stats are reported by clients after completed missions. Each game on OpenMedius maintains its own separate account.');
 $('liveGamesTitle').textContent=uya?'Active Matches':(ob?'Active Rooms':'Active Missions');
 $('recentMissionsTitle').textContent=uya?'Cities & Lobby Rooms':(ob?'Server Stack & Regions':(psp?'Top Agents Leaderboard':'Recent Mission Reports'));
 $('recentMissionsSub').textContent=uya?'Live lobby channels':(ob?'UmbrellaNet':(psp?(state.currentGame==='sfdm'?'Dark Mirror':(state.currentGame==='sfls'?"Logan's Shadow":"Combat Ops")):'Latest completed'));
 $('playersTitle').textContent=ob?'Online Survivors':'Players';
 $('playersSearchLabel').textContent=(uya||ob)?'Username':'Agent name';
 $('cellsTitle').textContent=uya?'Announcements & EULA':(ob?'Connection Guide':(psp?'Top Cells':'Find Cells'));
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
 $('hubLeaderboardPanel').classList.add('hidden');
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
 $('hubLeaderboardPanel').classList.remove('hidden');
 $('gameSubPortal').classList.add('hidden');
 $('outbreakMonitorSection').classList.add('hidden');
 $('mainShell').classList.remove('ob-wide');
 $('mastShell').classList.remove('ob-wide');
 $('liveServerPanel').classList.remove('hidden');
 $('backToHubBtn').classList.add('hidden');
 $('portalEyebrow').textContent='Multiplayer hub';
 $('portalHeroTitle').textContent='Choose your game';
 $('portalHeroDesc').textContent='Find your game, see live activity, and open its player portal.';
 loadHubLeaderboard();
 $('portalHeroTitle').focus();
}
function renderServerCounts(srv,mods){if(mods)renderGamesHub(mods);$('livePulse').textContent=srv?'Reporting':'Unavailable';$('livePulse').className='badge'+(srv?' online':'');for(const [id,key] of [['statOnlinePlayers','online_players'],['statActiveMatches','active_matches'],['statInGamePlayers','in_game_players'],['statCompletedMatches','completed_matches']])$(id).textContent=String(srv?.[key]??'—');}
async function refreshAnonymousSession(){try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','X-Omega-Player':'1'}});if(r.ok){const data=await r.json();state.csrf=data.csrf||'';renderServerCounts(data.server,data.modules);}}catch{state.csrf='';}}
async function api(path,options={}){const headers={'Accept':'application/json','X-Omega-Player':'1',...(options.headers||{})};if(options.body!==undefined)headers['Content-Type']='application/x-www-form-urlencoded';if(options.method&&options.method!=='GET')headers['X-CSRF-Token']=state.csrf;
 let response;try{response=await fetch(path,{credentials:'same-origin',cache:'no-store',...options,body:options.body===undefined?undefined:new URLSearchParams(options.body),headers});}catch{throw new Error('Network unavailable. Try again.');}
 let data={};try{data=await response.json();}catch{if(response.ok)throw new Error('The server returned an unreadable response.');}
 if(response.status===401){showSignedOut();if(path!=='/api/session')await refreshAnonymousSession();throw new Error('Your session ended. Sign in again.');}
 if(!response.ok)throw new Error(typeof data.error==='string'?data.error:'Request failed ('+response.status+').');return data;}
)PORTAL";

constexpr std::string_view script_part2 = R"PORTAL(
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
function renderOutbreakInfo(){
 const ob=state.currentGame==='reobf1'||state.currentGame==='reobf2';if(!ob)return;
 const out=$('cellsResults');clear(out);
 const isF2=state.currentGame==='reobf2';
 const c1=node('div','result');
 c1.append(node('h3','','US & PAL (SNAP + Capcom APP)'),node('p','small muted',isF2
  ?'Set PS2 Primary DNS to this server IP. SLUS-20984 (NTSC-U/C) & SLES-53319 (PAL) connect via app01:10127 and SNAP UDP:9090.'
  :'Set PS2 Primary DNS to this server IP. SLUS-20765 v1.01/v2.00 (NTSC-U/C) connects via app01:10127 and SNAP UDP:9090.'));
 const c2=node('div','result');
 c2.append(node('h3','','Japan (KDDI MMBB + cnLBS)'),node('p','small muted',isF2
  ?'SLPM-65692 (NTSC-J) connects via CRS HTTP and cnLBS TCP:8200 / GSLOGIN TCP:8590.'
  :'SLPM-65428 (NTSC-J) connects via CRS HTTP and cnLBS TCP:8300 / GSLOGIN TCP:8690.'));
 out.append(c1,c2);
}
function renderOutbreakPlayers(){
 const ob=state.currentGame==='reobf1'||state.currentGame==='reobf2';if(!ob)return;
 const out=$('playersResults');clear(out);
 const q=(state.players.q||'').toLowerCase();
 const rows=sortPlayersOnlineFirst((state.outbreakPlayers||[]).filter(p=>p.game_id===state.currentGame))
  .filter(p=>!q||String(p.name||'').toLowerCase().includes(q));
 if(!rows.length){out.append(node('div','empty','No survivors online right now.'));return;}
 for(const p of rows){
  const card=node('div','result'),top=node('div','result-head');
  top.append(node('strong','',p.name||'Survivor'),statusBadge(p.status||'online'));
  const details=[p.platform,p.region,p.transport,p.where].filter(Boolean).join(' · ');
  card.append(top,node('p','small muted',details||'Online'));
  out.append(card);
 }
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
function stats(parent,s,ps){
 if(ps){
  const grid=node('div','metric-grid');
  const kd=Number.isFinite(Number(ps.kd))?Number(ps.kd).toFixed(2):(ps.deaths>0?(ps.kills/ps.deaths).toFixed(2):String(ps.kills||0));
  for(const [k,v] of [['Rank / Lv',ps.level??0],['Games',ps.games??0],['Wins-Losses',`${ps.wins??0}-${ps.losses??0}`],['Kills',ps.kills??0],['Deaths',ps.deaths??0],['K/D',kd],['Headshots',ps.headshots??0],['Revives',ps.revives??0]])metric(grid,k,v);
  parent.append(grid);
  return;
 }
 if(!s){parent.append(node('p','muted','No stats reported yet.'));return;}
 const grid=node('div','metric-grid');for(const [k,v] of [['Rank',fmtSfosRank(s.rank,s.rank_label)],['Games',s.games],['Kills',s.kills],['Deaths',s.deaths],['Shots',s.shots],['Hits',s.hits],['Accuracy',s.accuracy],['Aim accuracy',s.aim_accuracy],['Ratings',s.ratings]])metric(grid,k,v);parent.append(grid);if(s.updated)parent.append(node('p','small muted','Last reported: '+s.updated));
}
function playerLine(p){const card=node('div','result');const top=node('div','result-head');const tag=p.psp_stats?.cell_tag?`[${p.psp_stats.cell_tag}] `:'';const button=node('button','',' '+tag+(p.name||'Unnamed agent'));button.type='button';button.addEventListener('click',()=>openPlayer(p.id));top.append(button,statusBadge(p.status));card.append(top);const ps=p.psp_stats;const rnk=ps?`Lv ${ps.level??0} · ${ps.wins??0}W-${ps.losses??0}L · ${ps.kills??0}K/${ps.deaths??0}D`:(p.stats?fmtSfosRank(p.stats.rank,p.stats.rank_label):'');const sub=[rnk&&rnk!=='-'?rnk:'',p.cell?'Cell: '+p.cell.name:'No Cell'].filter(Boolean).join(' · ');card.append(node('p','small muted',sub||'No Cell'));return card;}
function cellLine(c){const card=node('div','result');const ctitle=(c.tag?`[${c.tag}] `:'')+(c.name||'Unnamed Cell');card.append(node('h3','',ctitle));const wl=(c.wins!==undefined&&c.losses!==undefined)?` · Record: ${c.wins}W-${c.losses}L`:'';card.append(node('p','small muted','Leader: '+(c.leader?.name||c.leader||'Unknown')+wl));if(c.message)card.append(node('p','',c.message));const members=sortPlayersOnlineFirst(Array.isArray(c.members)?c.members:[]);const mcnt=Number.isFinite(Number(c.members))?Number(c.members):members.length;card.append(node('p','small muted',mcnt+' member'+(mcnt===1?'':'s')));if(members.length){const list=node('ul','members');for(const m of members){const li=node('li');li.append(node('span','',m.name||'Unnamed agent'),' ',statusBadge(m.status));list.append(li);}card.append(list);}return card;}
function renderPspLeaderboardRows(playersOut,cellsOut,lb){
 clear(playersOut);clear(cellsOut);
 const players=Array.isArray(lb?.players)?lb.players:[];
 const cells=Array.isArray(lb?.cells)?lb.cells:[];
 if(!players.length)playersOut.append(node('div','empty','No ranked agents recorded yet.'));
 else for(const p of players.slice(0,15)){
  const card=node('div','result'),head=node('div','result-head');
  const tag=p.cell_tag?`[${p.cell_tag}] `:'';
  head.append(node('strong','',`#${p.rank} ${tag}${p.name||'Agent'}`),statusBadge(p.status||'offline'));
  const kd=Number.isFinite(Number(p.kd))?Number(p.kd).toFixed(2):'0.00';
  card.append(head,node('p','small muted',`Lv ${p.level??0} · ${p.wins??0}W-${p.losses??0}L · ${p.kills??0}K / ${p.deaths??0}D (${kd} K/D) · ${p.headshots??0} HS`));
  playersOut.append(card);
 }
 if(!cells.length)cellsOut.append(node('div','empty','No Cells recorded yet.'));
 else for(const c of cells.slice(0,15)){
  const card=node('div','result'),head=node('div','result-head');
  const tag=c.tag?`[${c.tag}] `:'';
  head.append(node('strong','',`#${c.rank} ${tag}${c.name||'Cell'}`),node('span','badge',`${c.wins??0}W-${c.losses??0}L`));
  card.append(head,node('p','small muted',`Leader: ${c.leader||'Unknown'} · ${c.members??0} member(s)`));
  cellsOut.append(card);
 }
}
async function loadHubLeaderboard(){
 const g=state.hubLbGame==='sfdm'?'sfdm':(state.hubLbGame==='sfls'?'sfls':'sfco');
 $('hubLbSfdm').setAttribute('aria-selected',String(g==='sfdm'));
 $('hubLbSfco').setAttribute('aria-selected',String(g==='sfco'));
 $('hubLbSfls').setAttribute('aria-selected',String(g==='sfls'));
 try{
  const lb=await api('/api/leaderboard?game='+encodeURIComponent(g));
  state.pspLb[g]=lb;
  renderPspLeaderboardRows($('hubLbPlayers'),$('hubLbCells'),lb);
 }catch{}
}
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
 const p=await api('/api/me');clear(me);me.append(node('strong','',p.name||'Unnamed agent'),' ',statusBadge(p.status));me.append(node('p','small muted',p.cell?'Cell: '+p.cell.name:'No Cell'));clear(box);
 if(p.psp_stats){
  const ps=p.psp_stats,kd=Number.isFinite(Number(ps.kd))?Number(ps.kd).toFixed(2):(ps.deaths>0?(ps.kills/ps.deaths).toFixed(2):String(ps.kills||0));
  for(const [k,v] of [['Rank / Lv',ps.level??0],['Games',ps.games??0],['Wins-Losses',`${ps.wins??0}-${ps.losses??0}`],['Kills',ps.kills??0],['Deaths',ps.deaths??0],['K/D',kd],['Headshots',ps.headshots??0],['Revives',ps.revives??0]])metric(box,k,v);
 }else if(p.stats){
  for(const [k,v] of [['Rank',fmtSfosRank(p.stats.rank,p.stats.rank_label)],['Games',p.stats.games],['Kills',p.stats.kills],['Deaths',p.deaths],['Accuracy',p.stats.accuracy]])metric(box,k,v);
 }else box.append(node('p','muted','No stats reported yet.'));
}
async function openPlayer(id,silent=false){if(!id||state.currentGame==='rcuya')return;state.openPlayerId=id;const panel=$('detailPanel');panel.classList.remove('hidden');const target=$('detail');if(!silent){clear(target);target.append(node('p','muted','Loading agent…'));panel.scrollIntoView({block:'start'});}try{const p=await api('/api/player?id='+encodeURIComponent(id));clear(target);const head=node('div','result-head');head.append(node('h3','',p.name||'Unnamed agent'),statusBadge(p.status));target.append(head,node('p','muted',p.cell?'Cell: '+p.cell.name:'No Cell'));stats(target,p.stats,p.psp_stats);}catch(e){if(!silent){clear(target);target.append(node('p','message error',e.message));}}}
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
 if(state.currentGame==='reobf1'||state.currentGame==='reobf2'){if(kind==='players')renderOutbreakPlayers();else renderOutbreakInfo();return;}
 const signedIntoThisGame=Boolean(state.account&&(state.account.game_id||'sfos')===state.currentGame);
 if(!signedIntoThisGame){
  if(kind==='players')renderPublicPlayersFallback();
  else if(state.currentGame==='sfco'||state.currentGame==='sfls'||state.currentGame==='sfdm'){
   const lb=state.pspLb[state.currentGame];
   if(lb){const dummy=node('div','');renderPspLeaderboardRows(dummy,$('cellsResults'),lb);}
   else{const out=$('cellsResults');clear(out);out.append(node('div','empty','Loading Cells…'));}
   $('cellsPage').textContent='';$('cellsPrev').disabled=true;$('cellsNext').disabled=true;
  }else{const out=$('cellsResults');clear(out);out.append(node('div','empty','Sign in to browse Agency Cells.'));$('cellsPage').textContent='';$('cellsPrev').disabled=true;$('cellsNext').disabled=true;}
  return;
 }
 const s=state[kind],out=$(kind+'Results'),page=$(kind+'Page');if(!silent){clear(out);out.append(node('p','muted','Loading…'));}const query=new URLSearchParams({offset:String(s.offset),limit:String(state.limit),q:s.q,game:state.currentGame});try{const data=await api('/api/'+kind+'?'+query);s.total=Number(data.total)||0;s.offset=Number(data.offset)||0;const rawRows=Array.isArray(data[kind])?data[kind]:[];const rows=kind==='players'?sortPlayersOnlineFirst(rawRows):rawRows;clear(out);if(!rows.length)out.append(node('div','empty',kind==='players'?'No players found.':'No Cells found.'));else for(const row of rows)out.append(kind==='players'?playerLine(row):cellLine(row));page.textContent=s.total?`${s.offset+1}–${Math.min(s.offset+rows.length,s.total)} of ${s.total}`:'0 results';$(kind+'Prev').disabled=s.offset===0;$(kind+'Next').disabled=s.offset+rows.length>=s.total;}catch(e){if(kind==='players'){renderPublicPlayersFallback();return;}if(!silent){clear(out);out.append(node('p','message error',e.message));page.textContent='';$(kind+'Prev').disabled=true;$(kind+'Next').disabled=true;}}
}
)PORTAL";

constexpr std::string_view script_outbreak_svg = R"PORTAL(
function obEsc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function obPortraitSvg(charId,npcModel){
 if(npcModel&&npcModel>0)return '<svg viewBox="0 0 48 48" fill="none"><circle cx="24" cy="16" r="8" fill="#94a3b8"/><path d="M10 42c1-9 7-14 14-14s13 5 14 14" fill="#475569"/><path d="M17 14h14v4H17z" fill="#1e293b"/></svg>';
 switch(Number(charId)){
  case 0:return '<svg viewBox="0 0 48 48" fill="none"><path d="M9 44c1.5-10 7-15 15-15s13.5 5 15 15" fill="#1d4ed8"/><path d="M19 29l5 6 5-6" fill="#0f172a"/><circle cx="24" cy="17" r="8.5" fill="#f1c27d"/><path d="M15 16c1-6 6-9 11-8 3 .5 6 2 7 6-4-2-8-2-12-1-2 .5-4 1.5-6 3z" fill="#3b2314"/><polygon points="31,35 32.5,38 35,38.5 33,40.5 33.5,43 31,41.5 28.5,43 29,40.5 27,38.5 29.5,38" fill="#facc15"/></svg>';
  case 1:return '<svg viewBox="0 0 48 48" fill="none"><path d="M7 44c2-11 8-16 17-16s15 5 17 16" fill="#1e3a5f"/><path d="M20 28h8l-4 8z" fill="#e2e8f0"/><circle cx="24" cy="17" r="9" fill="#8d5524"/><path d="M16 12c2-3 14-3 16 0v3H16z" fill="#1f2937"/><rect x="17" y="15" width="6" height="3.5" rx="1" stroke="#e2e8f0" stroke-width="1.4"/><rect x="25" y="15" width="6" height="3.5" rx="1" stroke="#e2e8f0" stroke-width="1.4"/></svg>';
  case 2:return '<svg viewBox="0 0 48 48" fill="none"><path d="M9 44c1.5-10 7-15 15-15s13.5 5 15 15" fill="#ea580c"/><path d="M17 29h14v15H17z" fill="#fed7aa" fill-opacity=".22"/><circle cx="24" cy="18" r="8.2" fill="#8d5524"/><path d="M15 14c1-5 6-7 10-7 5 0 8 2 9 7H15z" fill="#2563eb"/><path d="M14 14h22v2.5H14z" fill="#1e40af"/></svg>';
  case 3:return '<svg viewBox="0 0 48 48" fill="none"><path d="M9 44c1.5-10 7-15 15-15s13.5 5 15 15" fill="#e2e8f0"/><path d="M20 29l4 9 4-9" fill="#0284c7"/><path d="M17 30c0 6 3 9 7 9s7-3 7-9" stroke="#334155" stroke-width="2"/><circle cx="31" cy="38" r="2.2" fill="#64748b"/><circle cx="24" cy="17" r="8.3" fill="#f1c27d"/><path d="M16 15c1-5 5-8 10-7 4 .4 6 3 6 7-4-2-11-2-16 0z" fill="#78350f"/></svg>';
  case 4:return '<svg viewBox="0 0 48 48" fill="none"><path d="M8 44c1.8-10 7.5-15 16-15s14.2 5 16 15" fill="#451a03"/><path d="M15 30l14 14" stroke="#a16207" stroke-width="3"/><circle cx="24" cy="17" r="8.4" fill="#e0ac69"/><path d="M15 16c0-6 5-9 10-9s9 3 9 9c-3-2-6-3-9-3s-7 1-10 3z" fill="#27272a"/></svg>';
  case 5:return '<svg viewBox="0 0 48 48" fill="none"><path d="M10 44c1.5-9.5 6.5-14.5 14-14.5S36.5 34.5 38 44" fill="#be123c"/><path d="M20 29.5l4 6 4-6" fill="#fde68a"/><path d="M14 17c0-6.5 4.5-10 10-10s10 3.5 10 10v7H14z" fill="#facc15"/><circle cx="24" cy="18" r="7.6" fill="#f8d5b0"/></svg>';
  case 6:return '<svg viewBox="0 0 48 48" fill="none"><path d="M10 44c1.5-9.5 6.5-14.5 14-14.5S36.5 34.5 38 44" fill="#334155"/><path d="M15 31v13M33 31v13" stroke="#dc2626" stroke-width="3"/><path d="M14 17c0-6.5 4.5-10 10-10s10 3.5 10 10v6H14z" fill="#0f172a"/><circle cx="24" cy="18" r="7.5" fill="#f8d5b0"/><rect x="17.5" y="16.5" width="5.5" height="3.2" rx="1" stroke="#1e293b" stroke-width="1.3"/><rect x="25" y="16.5" width="5.5" height="3.2" rx="1" stroke="#1e293b" stroke-width="1.3"/></svg>';
  case 7:return '<svg viewBox="0 0 48 48" fill="none"><circle cx="33" cy="14" r="4.5" fill="#92400e"/><path d="M10 44c1.5-9.5 6.5-14.5 14-14.5S36.5 34.5 38 44" fill="#0f766e"/><polygon points="21,31 24,33 21,35" fill="#f43f5e"/><polygon points="27,31 24,33 27,35" fill="#f43f5e"/><circle cx="24" cy="18" r="7.8" fill="#f8d5b0"/><path d="M16 16c1-5 5-8 9-8 4 0 7 3 8 8-4-2-12-2-17 0z" fill="#92400e"/></svg>';
  default:return '<svg viewBox="0 0 48 48" fill="none"><circle cx="24" cy="17" r="8" fill="#64748b"/><path d="M10 43c1.5-9 6.5-14 14-14s12.5 5 14 14" fill="#334155"/></svg>';
 }
}
function obItemSvg(cat){
 switch(cat){
  case 'kevin45':case 'personal_kevin':return '<svg viewBox="0 0 32 32" fill="none"><path d="M4 11h19l2 3h-6l-2 9h-5l1.5-8H4z" fill="#cbd5e1" stroke="#38bdf8" stroke-width="1.4"/><rect x="6" y="12.5" width="11" height="2" fill="#0ea5e9"/></svg>';
  case 'handgun':case 'personal_mark':return '<svg viewBox="0 0 32 32" fill="none"><path d="M5 11h17l1.5 3.5H17l-1.8 8.5h-4.7l1.3-7.5H5z" fill="#94a3b8" stroke="#e2e8f0" stroke-width="1.3"/></svg>';
  case 'magnum':return '<svg viewBox="0 0 32 32" fill="none"><path d="M3 11h22v3.5H16l-2 9H9.5l1.5-8H3z" fill="#e2e8f0" stroke="#facc15" stroke-width="1.3"/><circle cx="13" cy="13.5" r="2.2" fill="#475569"/></svg>';
  case 'shotgun':return '<svg viewBox="0 0 32 32" fill="none"><path d="M2 14h27v2.6H12l-5 5.4H3l3-4.5H2z" fill="#cbd5e1"/><rect x="13" y="16.5" width="9" height="2.4" rx="1" fill="#b45309"/></svg>';
  case 'smg':return '<svg viewBox="0 0 32 32" fill="none"><path d="M5 12h19v3.5h-5v7h-3v-7h-4l-1.5 6.5H7l1-6.5H5z" fill="#94a3b8" stroke="#cbd5e1" stroke-width="1.1"/></svg>';
  case 'rifle':return '<svg viewBox="0 0 32 32" fill="none"><path d="M2 14h28v2.5H15v5.5h-2.8v-5.5H8l-4 4.5H2z" fill="#94a3b8"/><rect x="11" y="11" width="8" height="2.2" rx="1" fill="#38bdf8"/></svg>';
  case 'launcher':return '<svg viewBox="0 0 32 32" fill="none"><rect x="4" y="11" width="19" height="6" rx="2" fill="#64748b" stroke="#f97316" stroke-width="1.3"/><path d="M11 17l-2 7h4l1.5-7M23 12h5v4h-5z" fill="#94a3b8"/></svg>';
  case 'spray_weapon':return '<svg viewBox="0 0 32 32" fill="none"><rect x="10" y="10" width="10" height="16" rx="2" fill="#eab308"/><path d="M13 7h4v3h-4zM20 9h4" stroke="#fef08a" stroke-width="1.8"/></svg>';
  case 'melee_blade':return '<svg viewBox="0 0 32 32" fill="none"><path d="M6 25l6-6m0 0L25 6c1 3 0 6-3 9l-7 7-3-3z" stroke="#e2e8f0" stroke-width="2" fill="#cbd5e1"/><path d="M5 26l5-5" stroke="#b45309" stroke-width="3.2" stroke-linecap="round"/></svg>';
  case 'melee_blunt':return '<svg viewBox="0 0 32 32" fill="none"><path d="M6 26L26 6" stroke="#94a3b8" stroke-width="4" stroke-linecap="round"/><path d="M6 26l4-4" stroke="#475569" stroke-width="4.5" stroke-linecap="round"/></svg>';
  case 'thrown':return '<svg viewBox="0 0 32 32" fill="none"><rect x="11" y="12" width="10" height="14" rx="3" fill="#ea580c"/><path d="M16 6c2 2 2 4 0 6-2-2-2-4 0-6z" fill="#facc15"/></svg>';
  case 'magazine':return '<svg viewBox="0 0 32 32" fill="none"><path d="M11 7h9l-2 18h-9z" fill="#475569" stroke="#cbd5e1" stroke-width="1.4"/><line x1="12" y1="11" x2="18" y2="11" stroke="#facc15" stroke-width="1.6"/></svg>';
  case 'ammo':return '<svg viewBox="0 0 32 32" fill="none"><rect x="5" y="14" width="22" height="12" rx="2" fill="#1e3a8a" stroke="#60a5fa" stroke-width="1.3"/><path d="M9 14V9c0-1.5 2-1.5 2 0v5M15 14V9c0-1.5 2-1.5 2 0v5M21 14V9c0-1.5 2-1.5 2 0v5" stroke="#facc15" stroke-width="1.8"/></svg>';
  case 'herb_green':return '<svg viewBox="0 0 32 32" fill="none"><path d="M16 26V12M16 18c-5-1-8-5-7-9 4 0 7 3 7 9zm0-2c5-1 8-5 7-9-4 0-7 3-7 9zm0-5c-2-3-2-6 0-8 2 2 2 5 0 8z" stroke="#22c55e" stroke-width="1.8" fill="#16a34a" fill-opacity=".45"/></svg>';
  case 'herb_blue':return '<svg viewBox="0 0 32 32" fill="none"><path d="M16 26V12M16 18c-5-1-8-5-7-9 4 0 7 3 7 9zm0-2c5-1 8-5 7-9-4 0-7 3-7 9zm0-5c-2-3-2-6 0-8 2 2 2 5 0 8z" stroke="#38bdf8" stroke-width="1.8" fill="#0284c7" fill-opacity=".45"/></svg>';
  case 'herb_red':return '<svg viewBox="0 0 32 32" fill="none"><path d="M16 26V12M16 18c-5-1-8-5-7-9 4 0 7 3 7 9zm0-2c5-1 8-5 7-9-4 0-7 3-7 9zm0-5c-2-3-2-6 0-8 2 2 2 5 0 8z" stroke="#f43f5e" stroke-width="1.8" fill="#e11d48" fill-opacity=".45"/></svg>';
  case 'herb_mixed':return '<svg viewBox="0 0 32 32" fill="none"><path d="M8 15h16l-2 9H10z" fill="#15803d" stroke="#86efac" stroke-width="1.4"/><path d="M11 15c2-4 8-4 10 0" fill="#fde047"/></svg>';
  case 'aid_spray':return '<svg viewBox="0 0 32 32" fill="none"><rect x="10" y="9" width="12" height="18" rx="2.5" fill="#f8fafc" stroke="#22c55e" stroke-width="1.5"/><rect x="13" y="5" width="6" height="4" rx="1" fill="#22c55e"/><path d="M16 14v8M12 18h8" stroke="#16a34a" stroke-width="2.4"/></svg>';
  case 'medicine':case 'personal_george':return '<svg viewBox="0 0 32 32" fill="none"><rect x="6" y="9" width="20" height="15" rx="3" fill="#f8fafc" stroke="#ef4444" stroke-width="1.5"/><path d="M12 9V7h8v2M16 13v7M12.5 16.5h7" stroke="#dc2626" stroke-width="2.2"/></svg>';
  case 'antivirus':return '<svg viewBox="0 0 32 32" fill="none"><rect x="11" y="7" width="10" height="18" rx="4" fill="#0ea5e9" fill-opacity=".35" stroke="#38bdf8" stroke-width="1.5"/><rect x="12.5" y="15" width="7" height="8.5" rx="2.5" fill="#38bdf8"/></svg>';
  case 'bottle':return '<svg viewBox="0 0 32 32" fill="none"><path d="M13 6h6v5l4 6v8a2 2 0 0 1-2 2H11a2 2 0 0 1-2-2v-8l4-6z" fill="#a855f7" fill-opacity=".3" stroke="#d8b4fe" stroke-width="1.5"/></svg>';
  case 'key':return '<svg viewBox="0 0 32 32" fill="none"><circle cx="11" cy="16" r="5" stroke="#facc15" stroke-width="2.2"/><path d="M16 16h11v4M23 16v3" stroke="#facc15" stroke-width="2.2" stroke-linecap="round"/></svg>';
  case 'personal_jim':return '<svg viewBox="0 0 32 32" fill="none"><circle cx="16" cy="16" r="10" fill="#eab308" stroke="#fef08a" stroke-width="1.6"/><polygon points="16,10 17.8,14 22,14.4 18.8,17.2 19.7,21.4 16,19.2 12.3,21.4 13.2,17.2 10,14.4 14.2,14" fill="#713f12"/></svg>';
  case 'personal_david':return '<svg viewBox="0 0 32 32" fill="none"><rect x="6" y="12" width="20" height="13" rx="2.5" fill="#78350f" stroke="#f59e0b" stroke-width="1.4"/><path d="M11 12V8l3-2v6M20 12V7h3v5" stroke="#cbd5e1" stroke-width="1.8"/><rect x="13" y="16" width="6" height="3" rx="1" fill="#f59e0b"/></svg>';
  case 'personal_alyssa':return '<svg viewBox="0 0 32 32" fill="none"><path d="M8 25V9l3-2M14 25V8h3M20 25V9l3 2M6 25h20" stroke="#e2e8f0" stroke-width="1.9" stroke-linecap="round"/></svg>';
  case 'personal_yoko':return '<svg viewBox="0 0 32 32" fill="none"><rect x="8" y="9" width="16" height="17" rx="4" fill="#b91c1c" stroke="#fca5a5" stroke-width="1.4"/><path d="M12 9V6h8v3" stroke="#fca5a5" stroke-width="1.6"/><rect x="11" y="16" width="10" height="6" rx="1.5" fill="#7f1d1d"/></svg>';
  case 'personal_cindy':return '<svg viewBox="0 0 32 32" fill="none"><rect x="5" y="9" width="22" height="15" rx="2.5" fill="#14532d" stroke="#86efac" stroke-width="1.4"/><line x1="16" y1="9" x2="16" y2="24" stroke="#86efac"/><line x1="5" y1="16.5" x2="27" y2="16.5" stroke="#86efac"/><circle cx="10.5" cy="13" r="2" fill="#22c55e"/><circle cx="21.5" cy="13" r="2" fill="#38bdf8"/><circle cx="10.5" cy="20" r="2" fill="#f43f5e"/><circle cx="21.5" cy="20" r="2" fill="#fde047"/></svg>';
  case 'tool':case 'personal_npc':return '<svg viewBox="0 0 32 32" fill="none"><path d="M10 22L22 10m-2-3l5 5-3 3-5-5z" stroke="#94a3b8" stroke-width="2" stroke-linecap="round"/></svg>';
  case 'empty':return '';
  default:return '<svg viewBox="0 0 32 32" fill="none"><rect x="7" y="7" width="18" height="18" rx="3" stroke="#64748b" stroke-width="1.5"/><path d="M13.5 13a2.5 2.5 0 1 1 3.5 2.3c-.9.4-1 1-1 2.2m0 3h.02" stroke="#94a3b8" stroke-width="1.8" stroke-linecap="round"/></svg>';
 }
}
function obEmptySlotSvg(){return '<svg viewBox="0 0 36 36" fill="none"><circle cx="18" cy="12" r="5.5" stroke="#4760ad" stroke-width="1.6"/><path d="M8 30c1.3-6.5 5-9.8 10-9.8s8.7 3.3 10 9.8" stroke="#4760ad" stroke-width="1.6" stroke-linecap="round"/></svg>';}
)PORTAL";

constexpr std::string_view script_outbreak_ui = R"PORTAL(
const OB_CHARS=['Kevin Ryman','Mark Wilkins','Jim Chapman','George Hamilton','David King','Alyssa Ashcroft','Yoko Suzuki','Cindy Lennox'];
const OB_STD_HP=[2300,3000,1800,2100,2200,2000,1300,1500];
const OB_GEAR=[
 ['personal_kevin',"Kevin's .45 Auto",'High-caliber R.P.D. custom pistol'],
 ['personal_mark',"Mark's Handgun",'9mm personal sidearm'],
 ['personal_jim',"Jim's Coin",'Flip coin for critical chance boost'],
 ['personal_george','Medical Set','Synthesizes recovery & hemostatic pills'],
 ['personal_david','Tool Kit','Tapes & combines melee weapons'],
 ['personal_alyssa','Picking Tool Set','4 lockpicks for simple/complex locks'],
 ['personal_yoko','Knapsack','Grants 4 extra backpack inventory slots'],
 ['personal_cindy','Herb Case','Stores & mixes green/blue/red herbs']
];
const _obRoomPrevSig=new Map(),_obRoomGlowUntil=new Map();
let _obHasInitial=false,_obLastGlobalSig='',_obLastStamp='';
function obFmtClock(sec){
 const s=Math.max(0,Math.floor(Number(sec)||0)),h=Math.floor(s/3600),m=Math.floor((s%3600)/60),r=s%60;
 const mm=String(m).padStart(h>0?2:1,'0'),ss=String(r).padStart(2,'0');
 return h>0?`${h}:${mm}:${ss}`:`${mm}:${ss}`;
}
function obDiffName(d){return['Easy','Normal','Hard','Very hard'][d]||('Diff '+d);}
function obDiffCls(d){return['diff-easy','diff-norm','diff-hard','diff-vhard'][d]||'diff-norm';}
function obHpCls(cond){
 if(cond==='Fine')return 'hp-fine';
 if(cond==='Caution')return 'hp-caution';
 if(cond==='Zombie')return 'hp-zombie';
 if(cond==='Dead')return 'hp-dead';
 return 'hp-danger';
}
function obVirusPill(t){
 if(!t.active)return '<span class="sc-virus-pill v-s0" title="T-Virus Gauge: 0% (Lobby Standby)">0%</span>';
 if(t.zombified)return '<span class="sc-virus-pill v-zom" title="T-Virus: 100% (Zombified)">ZOMBIE</span>';
 const stg=Math.min(3,Math.max(0,Number(t.virus_stage)||0));
 const cls=['v-s0','v-s1','v-s2','v-s3'][stg];
 const lbl=stg===0?'&lt;50%':stg===1?'50–79%':stg===2?'80–89%':'90%+';
 return `<span class="sc-virus-pill ${cls}" title="T-Virus Stage ${stg}: ${t.virus_min_pct??0}–${t.virus_max_pct??49}%">${lbl}</span>`;
}
function obItemTile(it,idx,prefix){
 if(!it||it.item_category==='empty'||!it.slot_index){
  return `<div class="sc-slot empty" title="${obEsc(prefix)} Slot ${idx+1}: Empty"></div>`;
 }
 const showCnt=(it.count!==undefined&&it.count>=0)&&(it.count>1||['kevin45','handgun','magnum','shotgun','smg','rifle','launcher','magazine','ammo','spray_weapon'].includes(it.item_category));
 const cntBadge=showCnt?`<span class="sc-cnt">${it.count}</span>`:'';
 const eqTxt=it.equipped?' [Equipped]':'';
 const cntTip=(it.count!==undefined&&it.count>=0)?` · Count/Ammo: ${it.count}`:(it.uses_observed>0?` · Uses: ${it.uses_observed}`:'');
 const idTip=(it.item_id!==undefined&&it.item_id>=0)?` · Item 0x${Number(it.item_id).toString(16).toUpperCase()}`:'';
 const tip=`${it.item_name||'Unknown Item'}${eqTxt}${cntTip} (${prefix} ${idx+1} · Table Slot #${it.slot_index}${idTip})`;
 return `<div class="sc-slot ${it.equipped?'eq':''}" title="${obEsc(tip)}">${obItemSvg(it.item_category)}${cntBadge}</div>`;
}
function obCharId(m,t){
 if(t.character_id!==undefined&&t.character_id>=0)return Number(t.character_id);
 if(m.character_id!==undefined&&m.character_id>=0)return Number(m.character_id);
 return -1;
}
function obCharTag(m,t,cid){
 const full=t.character_name||(cid>=0&&cid<8?OB_CHARS[cid]:(m.character_kind>0?`NPC #${m.character_kind}`:'Unassigned'));
 const first=full.split(' ')[0].toUpperCase();
 const ctag=(t.costume&&t.costume>0)?`${first}:${t.costume}`:first;
 const nick=m.nickname&&m.nickname!==m.username?` · ${m.nickname}`:'';
 return `${ctag}${nick}`;
}
function obSlotTip(m){
 const host=m.is_host?' · host':'';
 return `${m.username||m.nickname||'Survivor'} · in game: ${m.nickname||m.username||'Survivor'}${host} · ${m.region||'NTSC-U/C'}/${m.transport||'SNAP'}, UID ${m.user_id||0}`;
}
function obRenderDeparted(m){
 const t=m.telemetry||{};
 const cid=obCharId(m,t);
 const reason=m.depart_reason||((t.dead||t.zombified)?'died':((t.down||t.dying)?'quit_downed':'disconnected'));
 const isDied=reason==='died',isQuitDown=reason==='quit_downed';
 const sec=(isDied&&m.died_elapsed_s)?m.died_elapsed_s:(m.departed_elapsed_s||0);
 const lbl=isDied?`Died · ${obFmtClock(sec)} in`:isQuitDown?`Quit while downed · ${obFmtClock(sec)} in`:`Disconnected · ${obFmtClock(sec)} in`;
 return `<div class="surv-card departed" title="${obEsc(obSlotTip(m))}"><div class="sc-top"><div class="sc-portrait">${obPortraitSvg(cid,t.npc_model||m.character_kind)}</div><div class="sc-ident"><div class="sc-name-row"><span class="sc-nick">${obEsc(m.username||m.nickname||'Survivor')}</span>${m.is_host?'<span class="host-star" title="Room Host">★</span>':''}</div><div class="sc-char">${obEsc(obCharTag(m,t,cid))}</div></div></div><div class="sc-depart-note ${isDied||isQuitDown?'died':''}">${obEsc(lbl)}</div></div>`;
}
function obRenderSurvivor(m){
 if(m.disconnected)return obRenderDeparted(m);
 const t=m.telemetry||{};
 const cid=obCharId(m,t);
 const stdHp=(cid>=0&&cid<8)?OB_STD_HP[cid]:2000;
 const maxHp=Math.max(1,t.max_hp||stdHp);
 const curHp=t.active?Math.max(0,t.hp||0):maxHp;
 const hpPct=t.dead?0:Math.min(100,Math.round((curHp*100)/maxHp));
 const hpTxt=!t.active?`${maxHp} HP`:(t.dead?'DEAD':`${curHp}`);
 const hpTip=t.active?`Vitality: ${curHp} / ${maxHp} HP (${t.condition||'Fine'})`:`Lobby Standby — Standard Max HP: ${maxHp}`;
 const pulse=t.active&&!t.dead&&(t.condition==='Danger'||t.down||t.poisoned||t.bleeding);
 const locName=t.room_name||(t.active?`Room ${t.room_id||0}`:'Waiting Room');
 const locTip=t.active?`${locName} (Room #${t.room_id||0} · Pos ${Math.round(t.pos_x||0)}, ${Math.round(t.pos_y||0)}, ${Math.round(t.pos_z||0)})`:`${locName} · ${m.region||'NTSC-U/C'} (${m.transport||'SNAP'})`;
 const ailments=[];
 if(t.poisoned)ailments.push('<span class="ob-badge b-poison">POISON</span>');
 if(t.bleeding)ailments.push('<span class="ob-badge b-bleed">BLEED</span>');
 if(t.down&&!t.dead)ailments.push('<span class="ob-badge b-danger">DOWN</span>');
 if(t.action===2)ailments.push('<span class="ob-badge b-info">FIRING</span>');
 const diedNote=(t.active&&(t.dead||t.zombified))?`<div class="sc-depart-note died">Died · ${obEsc(obFmtClock(m.died_elapsed_s||0))} in</div>`:'';
 const items=Array.isArray(t.items)?t.items:[];
 const slots4=[0,1,2,3].map(i=>obItemTile(items[i],i,'Inventory')).join('');
 const gear=(cid>=0&&cid<8)?OB_GEAR[cid]:['tool','Personal Gear',''];
 const pIcon=(t.personal_item_icon&&t.personal_item_icon!=='personal_none')?t.personal_item_icon:gear[0];
 const pName=t.personal_item_name||gear[1];
 const pNote=t.personal_item_note||gear[2];
 const pTip=pNote?`Personal Equipment: ${pName} — ${pNote}`:`Personal Equipment: ${pName}`;
 const pEq=t.personal_item_id>=0&&t.equipped_item_id===t.personal_item_id;
 const pCnt=(cid===0&&t.equipped_item_id===0x190&&t.equipped_ammo>=0)?`<span class="sc-cnt">${t.equipped_ammo}</span>`:'';
 const personalTile=`<div class="sc-slot personal ${pEq?'eq':''}" title="${obEsc(pTip)}">${obItemSvg(pIcon)}${pCnt}</div>`;
 const hasPack=Boolean(t.has_backpack||cid===6);
 let packHtml='';
 if(hasPack){
  const pArr=Array.isArray(t.pack_items)?t.pack_items:[];
  packHtml=`<div class="sc-pack-row"><span class="sc-pack-tag" title="Extra 4-Slot Knapsack">Pack</span><div class="sc-slots4">${[0,1,2,3].map(i=>obItemTile(pArr[i],i,'Backpack')).join('')}</div></div>`;
 }
 const charTitle=t.character_name||(cid>=0&&cid<8?OB_CHARS[cid]:'Survivor');
 return `<div class="surv-card" title="${obEsc(obSlotTip(m))}"><div class="sc-top"><div class="sc-portrait" title="${obEsc(charTitle)}">${obPortraitSvg(cid,t.npc_model||m.character_kind)}</div><div class="sc-ident"><div class="sc-name-row"><span class="sc-nick">${obEsc(m.username||m.nickname||'Survivor')}</span>${m.is_host?'<span class="host-star" title="Room Host">★</span>':''}</div><div class="sc-char">${obEsc(obCharTag(m,t,cid))} · <span class="sc-reg">${obEsc(m.region||'NTSC-U/C')}</span></div><div class="sc-loc" title="${obEsc(locTip)}">${obEsc(locName)}</div></div></div><div class="sc-vitals"><div class="sc-hp-bar ${pulse?'pulse':''}" title="${obEsc(hpTip)}"><svg class="sc-hp-svg" viewBox="0 0 100 19" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="0" width="${hpPct}" height="19" class="${obHpCls(t.active?t.condition:'Fine')}"/></svg><div class="sc-hp-text">${obEsc(hpTxt)}</div></div>${obVirusPill(t)}</div>${ailments.length?`<div class="sc-ailments">${ailments.join('')}</div>`:''}${diedNote}<div class="sc-inv-row"><div class="sc-slots4">${slots4}</div><div class="sc-sep"></div>${personalTile}</div>${packHtml}</div>`;
}
function obRoomSig(r){
 const mSig=(r.members||[]).map(m=>`${m.user_id}:${m.slot_index}:${m.telemetry?.dead?1:0}:${m.telemetry?.zombified?1:0}`).join(',');
 const dSig=(r.departed_members||[]).map(m=>`${m.user_id}:${m.depart_reason}`).join(',');
 return `${r.game_id}|${r.in_game?1:0}|${r.scenario_id}|${r.difficulty}|${mSig}|${dSig}`;
}
)PORTAL";

constexpr std::string_view script_outbreak_ui2 = R"PORTAL(
function obRenderRoom(r,players){
 const key=`${r.game_id}:${r.room_oid}`,sig=obRoomSig(r),nowMs=Date.now();
 const prev=_obRoomPrevSig.get(key);
 if(_obHasInitial&&prev!==undefined&&prev!==sig)_obRoomGlowUntil.set(key,nowMs+9000);
 _obRoomPrevSig.set(key,sig);
 const changed=(_obRoomGlowUntil.get(key)||0)>nowMs;
 const maxP=Math.max(1,Math.min(4,r.max_players||4));
 const bySlot=new Array(maxP).fill(null);
 let members=Array.isArray(r.members)&&r.members.length?r.members:players.filter(p=>p.room_oid===r.room_oid).map((p,idx)=>({user_id:p.user_id||p.id||0,slot_index:idx,username:p.username||p.name,nickname:p.nickname||p.name,region:p.region,transport:p.transport,character_id:p.telemetry?.character_id??-1,character_kind:0,is_host:idx===0,telemetry:p.telemetry||{}}));
 for(const dm of(r.departed_members||[])){
  const s=(dm.slot_index!==undefined&&dm.slot_index<maxP)?dm.slot_index:bySlot.indexOf(null);
  if(s>=0&&s<maxP)bySlot[s]={...dm,disconnected:true};
 }
 for(const m of members){
  const s=(m.slot_index!==undefined&&m.slot_index<maxP&&(!bySlot[m.slot_index]||bySlot[m.slot_index].disconnected))?m.slot_index:bySlot.findIndex(x=>x===null||x.disconnected);
  if(s>=0&&s<maxP)bySlot[s]=m;
 }
 const cards=[];
 for(let i=0;i<maxP;++i)cards.push(bySlot[i]?obRenderSurvivor(bySlot[i]):`<div class="surv-card empty-slot" title="Free seat">${obEmptySlotSvg()}<span>Free seat</span></div>`);
 const title=(r.name&&r.name.trim())?r.name.trim():`No title #${r.room_oid}`;
 const tags=[];
 if(r.friendly_fire)tags.push('<span class="ob-badge b-danger">FF</span>');
 if(r.nightmare)tags.push('<span class="ob-badge b-poison">NIGHTMARE</span>');
 if(r.infinity)tags.push('<span class="ob-badge b-info">INFINITY</span>');
 if(r.has_password)tags.push('<span class="ob-badge b-caution" title="Password Protected">LOCKED</span>');
 const trSet=new Set(members.map(m=>(m.transport==='KDDI'||m.transport==='JP-TCP')?'KDDI':'SNAP'));
 const proto=trSet.size>1?'SNAP+KDDI':(trSet.values().next().value||'SNAP');
 const meta2=`${r.area_name||('Area '+(r.area_id||1))}${r.slot_id?(' · Slot '+r.slot_id):''} · ${proto}`;
 const waitLim=r.wait_limit_s||1800;
 const mode=r.in_game?'up':'down';
 const baseSec=r.in_game?(r.match_elapsed_s||r.age_s||0):Math.max(0,waitLim-(r.age_s||0));
 const stateLbl=r.in_game?'PLAYING':'STARTS IN';
 const launched=Math.max(r.cur_players||0,r.launched_players||0);
 const connSub=(r.in_game&&(r.departed_members||[]).length>0)
  ?`<div class="rm-conn-sub">${r.cur_players||0} of ${launched} connected</div>`
  :`<div class="room-meta">${obEsc(r.town_name||'Lobby')} · ${r.cur_players||0}/${maxP} survivors</div>`;
 return `<div class="room-box ${changed?'changed':''}"><div class="room-top"><div><div class="rm-title-line"><span>${obEsc(title)}</span>${tags.join('')}</div><div class="rm-sub-line"><strong>${obEsc(r.scenario_name||('Scenario #'+(r.scenario_id||1)))}</strong><span>·</span><span class="${obDiffCls(r.difficulty)}">${obEsc(obDiffName(r.difficulty))}</span></div><div class="rm-meta-line2">${obEsc(meta2)}</div></div><div class="rm-right"><div class="rm-state-row"><span class="${r.in_game?'rm-state-playing':'rm-state-open'}">${stateLbl}</span><span class="rm-clock" data-live-clock="1" data-clock-mode="${mode}" data-elapsed-base="${baseSec}" data-fetched-ms="${nowMs}">${obFmtClock(baseSec)}</span></div>${connSub}</div></div><div class="survivors-grid">${cards.join('')}</div></div>`;
}
function obSyncLayoutBtns(){
 const v=state.obLayout==='vertical';
 $('obBtnHoriz').classList.toggle('active',!v);
 $('obBtnVert').classList.toggle('active',v);
 $('obModBody').classList.toggle('vertical',v);
}
function renderOutbreakMonitor(){
 const mod=state.currentGame;
 if(mod!=='reobf1'&&mod!=='reobf2')return;
 obSyncLayoutBtns();
 const players=(state.outbreakPlayers||[]).filter(p=>p.game_id===mod);
 const rooms=(state.outbreakRooms||[]).filter(r=>r.game_id===mod);
 const lobbyPlayers=players.filter(p=>!p.room_oid);
 const openGames=rooms.filter(r=>!r.in_game);
 const activeGames=rooms.filter(r=>r.in_game);
 $('obMonTitle').textContent=mod==='reobf2'?'Resident Evil Outbreak File #2 — Status Monitor':'Resident Evil Outbreak — Status Monitor';
 $('obMonOnlinePill').textContent=`${players.length} online`;
 $('obCntLobby').textContent=String(lobbyPlayers.length);
 $('obCntOpen').textContent=String(openGames.length);
 $('obCntProg').textContent=String(activeGames.length);
 const gSig=`${mod}|`+players.map(u=>`${u.user_id||u.id}:${u.channel_oid||0}:${u.room_oid||0}`).join(',')+'#'+rooms.map(obRoomSig).join(';');
 if(gSig!==_obLastGlobalSig||!_obLastStamp){
  _obLastGlobalSig=gSig;
  const now=new Date();
  _obLastStamp=[now.getHours(),now.getMinutes(),now.getSeconds()].map(n=>String(n).padStart(2,'0')).join(':');
 }
 $('obLiveStamp').textContent=`LIVE · updated ${_obLastStamp}`;
 let lobHtml='';
 if(!lobbyPlayers.length){
  lobHtml='<div class="ob-empty">Nobody in the lobby</div>';
 }else{
  const groups=new Map();
  for(const lp of lobbyPlayers){
   const raw=lp.channel_name||'Lobby',parts=raw.split(' / '),town=parts[0]||'Lobby',area=parts[1]||raw;
   if(!groups.has(town))groups.set(town,[]);
   groups.get(town).push({...lp,_area:area});
  }
  for(const [town,list] of groups.entries()){
   lobHtml+=`<div class="ob-lobby-group"><div class="ob-lobby-hdr">${obEsc(town)}</div>${list.map(u=>{
    const cid=u.telemetry&&u.telemetry.character_id>=0?u.telemetry.character_id:-1;
    const tip=`${u.username||u.name} · ${u.region||'NTSC-U/C'}/${u.transport||'SNAP'}, UID ${u.user_id||u.id||0}`;
    return `<div class="ob-lobby-user" title="${obEsc(tip)}"><div class="ob-lobby-left"><div class="ob-lobby-avatar">${obPortraitSvg(cid,u.telemetry?.npc_model||0)}</div><span>${obEsc(u.username||u.name||'Survivor')}</span></div><small>${obEsc(u._area)}</small></div>`;
   }).join('')}</div>`;
  }
 }
 $('obLobbyList').innerHTML=lobHtml;
 $('obOpenList').innerHTML=openGames.length?`<div class="rooms-grid">${openGames.map(r=>obRenderRoom(r,players)).join('')}</div>`:'<div class="ob-empty">No open games waiting</div>';
 $('obProgList').innerHTML=activeGames.length?`<div class="rooms-grid">${activeGames.map(r=>obRenderRoom(r,players)).join('')}</div>`:'<div class="ob-empty">No games in progress</div>';
 _obHasInitial=true;
}
function tickOutbreakLiveClocks(){
 const now=Date.now();
 document.querySelectorAll('[data-live-clock="1"]').forEach(el=>{
  const base=Number(el.getAttribute('data-elapsed-base')||0);
  const t0=Number(el.getAttribute('data-fetched-ms')||now);
  const mode=el.getAttribute('data-clock-mode')||'up';
  const delta=Math.max(0,Math.floor((now-t0)/1000));
  el.textContent=obFmtClock(mode==='down'?Math.max(0,base-delta):(base+delta));
 });
}
setInterval(tickOutbreakLiveClocks,1000);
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
  }else if(module==='reobf1'||module==='reobf2'){
   state.outbreakPlayers=Array.isArray(data.outbreak_players)?data.outbreak_players:[];
   state.outbreakRooms=Array.isArray(data.outbreak_rooms)?data.outbreak_rooms:[];
   renderOutbreakMonitor();
   renderOutbreakPlayers();
   renderOutbreakInfo();
   const isF2=module==='reobf2';
   const s1=node('div','result');
   s1.append(node('h3','','UmbrellaNet Stack'),node('p','small muted',isF2
    ?'US/PAL: app01:10127 + SNAP UDP:9090 · JP: cnLBS:8200 / GSLOGIN:8590'
    :'US: app01:10127 + SNAP UDP:9090 · JP: cnLBS:8300 / GSLOGIN:8690'));
   const s2=node('div','result');
   s2.append(node('h3','','Account Login'),node('p','small muted','Enter any username & password in-game to auto-register on first login, or register via regweb.'));
   resOut.append(s1,s2);
  }else if(module==='sfco'||module==='sfls'||module==='sfdm'){
   try{
    const lb=await api('/api/leaderboard?game='+encodeURIComponent(module));
    if(module!==state.currentGame)return;
    state.pspLb[module]=lb;
    const dummyCells=node('div','');
    renderPspLeaderboardRows(resOut,dummyCells,lb);
    if(!(state.account&&(state.account.game_id||'sfos')===module)){
     renderPublicPlayersFallback();
     renderPspLeaderboardRows(node('div',''),$('cellsResults'),lb);
    }
   }catch{
    resOut.append(node('div','empty','Leaderboard unavailable right now.'));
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
setInterval(async()=>{try{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','X-Omega-Player':'1'}});if(!r.ok){renderServerCounts();return;}const d=await r.json();renderServerCounts(d.server,d.modules);if(d.authenticated){state.account=d.account;syncPortalAuthState();}else if(state.account){showSignedOut();}if(state.inHub)await loadHubLeaderboard();else await loadDashboard(true);}catch{renderServerCounts();}},3000);
function formData(form){return new FormData(form);}
$('backToHubBtn').addEventListener('click',showAllGamesHub);
$('hubLbSfdm').addEventListener('click',()=>{state.hubLbGame='sfdm';loadHubLeaderboard();});
$('hubLbSfco').addEventListener('click',()=>{state.hubLbGame='sfco';loadHubLeaderboard();});
$('hubLbSfls').addEventListener('click',()=>{state.hubLbGame='sfls';loadHubLeaderboard();});
$('obBtnHoriz').addEventListener('click',()=>{state.obLayout='horizontal';localStorage.setItem('om_ob_layout','horizontal');renderOutbreakMonitor();});
$('obBtnVert').addEventListener('click',()=>{state.obLayout='vertical';localStorage.setItem('om_ob_layout','vertical');renderOutbreakMonitor();});
$('loginTab').addEventListener('click',()=>tab('login'));$('registerTab').addEventListener('click',()=>tab('register'));$('resetTab').addEventListener('click',()=>tab('reset'));
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||''),password=String(d.get('password')||''),totp=String(d.get('totp')||'').trim();if(!validAccount(name,password)){message('loginMessage','Use a printable ASCII name and a password of 1–31 characters.',true);return;}busy(f,true);message('loginMessage','');try{await api('/api/login',{method:'POST',body:{name,password,totp,game_id:state.currentGame}});f.reset();await session();}catch(x){message('loginMessage',x.message,true);}finally{busy(f,false);}});
$('registerForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||''),password=String(d.get('password')||'');if(!validAccount(name,password)){message('registerMessage','Use a printable ASCII name and a password of 1–31 characters.',true);return;}const uya=state.currentGame==='rcuya';if(uya&&!state.uyaPolicy){await loadUyaMenu();if(!state.uyaPolicy){message('registerMessage','Account registration for this game is currently unavailable.',true);return;}}if(!uya&&!state.policy){message('registerMessage','Wait for the current policy to load.',true);return;}busy(f,true);message('registerMessage','');try{const body=uya?{name,password,uya_policy:state.uyaPolicy,accept:'yes',game_id:'rcuya'}:{name,password,policy_version:state.policy.version,accept:'yes',game_id:state.currentGame};await api('/api/register',{method:'POST',body});f.reset();tab('login');$('loginForm').elements.name.value=name;message('loginMessage','Account created. Sign in to continue.');}catch(x){message('registerMessage',x.message,true);if(uya&&x.message.includes('current UYA EULA'))await loadUyaMenu();}finally{busy(f,false);}});
$('resetForm').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,d=formData(f),name=String(d.get('name')||'').trim(),totp=String(d.get('totp')||'').trim(),password=String(d.get('password')||'');if(!validAccount(name,password)||!totp){message('resetMessage','Enter your agent name, 6-digit MFA code, and a new password of 1–31 characters.',true);return;}busy(f,true);message('resetMessage','');try{await api('/api/reset-password-mfa',{method:'POST',body:{name,password,totp,game_id:state.currentGame}});f.reset();tab('login');message('loginMessage','Password reset complete. Sign in with your new password.');}catch(x){message('resetMessage',x.message,true);}finally{busy(f,false);}});
$('mfaStartBtn').addEventListener('click',async()=>{message('mfaMessage','');try{const r=await api('/api/mfa',{method:'POST',body:{operation:'setup'}});state.pendingSecret=r.secret||'';$('mfaQrPath').setAttribute('d',r.qr_path||'');$('mfaSecretText').textContent=fmtSecret(state.pendingSecret);$('mfaUriText').textContent=r.uri||'';$('mfaEnrollStep').classList.remove('hidden');$('mfaEnableCode').focus();}catch(x){message('mfaMessage',x.message,true);}});
$('mfaEnableForm').addEventListener('submit',async e=>{e.preventDefault();message('mfaMessage','');try{await api('/api/mfa',{method:'POST',body:{operation:'enable',secret:state.pendingSecret,code:$('mfaEnableCode').value.trim()}});state.mfaEnabled=true;state.pendingSecret='';$('mfaEnableCode').value='';$('mfaEnrollStep').classList.add('hidden');renderMfa();message('mfaMessage','Authenticator App MFA enabled.');}catch(x){message('mfaMessage',x.message,true);}});
$('mfaDisableForm').addEventListener('submit',async e=>{e.preventDefault();message('mfaMessage','');try{await api('/api/mfa',{method:'POST',body:{operation:'disable',code:$('mfaDisableCode').value.trim()}});state.mfaEnabled=false;$('mfaDisableCode').value='';renderMfa();message('mfaMessage','Authenticator App MFA disabled.');}catch(x){message('mfaMessage',x.message,true);}});
function validAccount(name,password){return name.length>=1&&name.length<=31&&name===name.trim()&&/^[\x20-\x7e]+$/.test(name)&&password.length>=1&&password.length<=31;}
$('logout').addEventListener('click',async()=>{const b=$('logout');b.disabled=true;try{await api('/api/logout',{method:'POST',body:{}});await session();message('globalMessage','Signed out.');}catch(e){message('globalMessage',e.message,true);}finally{b.disabled=false;}});
for(const kind of ['players','cells']){$(kind+'Form').addEventListener('submit',e=>{e.preventDefault();state[kind].q=$(kind+'Query').value.trim();state[kind].offset=0;loadList(kind);});$(kind+'Prev').addEventListener('click',()=>{state[kind].offset=Math.max(0,state[kind].offset-state.limit);loadList(kind);});$(kind+'Next').addEventListener('click',()=>{state[kind].offset+=state.limit;loadList(kind);});}
$('detailClose').addEventListener('click',()=>{$('detailPanel').classList.add('hidden');$('detail').replaceChildren();});
renderGamesHub();
loadHubLeaderboard();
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
    out.reserve(head_css_base.size() + head_css_outbreak.size() + body_html.size() +
                script.size() + script_part2.size() + script_outbreak_svg.size() +
                script_outbreak_ui.size() + script_outbreak_ui2.size() + activity_script.size());
    out.append(head_css_base);
    out.append(head_css_outbreak);
    out.append(body_html);
    out.append(script);
    out.append(script_part2);
    out.append(script_outbreak_svg);
    out.append(script_outbreak_ui);
    out.append(script_outbreak_ui2);
    out.append(activity_script);
    const std::string mark = "{{NONCE}}";
    for (std::size_t at = out.find(mark); at != std::string::npos; at = out.find(mark, at + nonce.size()))
        out.replace(at, mark.size(), nonce);
    return out;
}

} // namespace omega::online
