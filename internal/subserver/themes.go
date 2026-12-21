package subserver

const baseCSS = `
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;overflow-x:hidden}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Vazirmatn","Segoe UI",Tahoma,system-ui,Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.5;min-height:100vh;-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%;font-variant-numeric:tabular-nums}
.wrap{max-width:560px;margin:0 auto;padding:20px 16px 56px;padding-inline:max(16px,env(safe-area-inset-left),env(safe-area-inset-right))}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;font-size:1.02rem;letter-spacing:-.01em;min-width:0}
.brand span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.logo{width:32px;height:32px;border-radius:9px;background:var(--accent);display:flex;align-items:center;justify-content:center;color:var(--accent-fg);flex:none}
.logo svg{width:18px;height:18px}
.actions{display:flex;gap:8px;align-items:center}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--border);background:var(--card);color:var(--fg);padding:8px 13px;min-height:36px;border-radius:var(--r-btn);font:inherit;font-size:.84rem;font-weight:500;cursor:pointer;text-decoration:none;transition:background-color .16s ease,border-color .16s ease,transform .16s ease,opacity .16s ease}
.btn:hover{border-color:var(--border-strong);background:var(--card-2)}
.btn:active{transform:scale(.97)}
.btn:focus-visible,.tab:focus-visible,.app:focus-visible,.import-chip:focus-visible,.qr:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.btn.primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);font-weight:600}
.btn.primary:hover{opacity:.9;background:var(--accent)}
.btn.small{padding:6px 11px;min-height:32px;font-size:.78rem}
.btn.copied{border-color:var(--ok)!important;color:var(--ok)!important;background:var(--accent-soft)!important}
.btn svg{width:15px;height:15px;flex:none}
.btn .ic-check{display:none}
.btn.copied .ic-copy{display:none}
.btn.copied .ic-check{display:inline-block}
.card{position:relative;background:var(--card);border:1px solid var(--border);border-radius:var(--r-card);padding:18px;margin-bottom:14px;animation:cardIn .5s cubic-bezier(.22,1,.36,1) both}
.wrap>.card:nth-child(3){animation-delay:.04s}
.wrap>.card:nth-child(4){animation-delay:.08s}
.wrap>.card:nth-child(5){animation-delay:.12s}
.wrap>.card:nth-child(6){animation-delay:.16s}
.wrap>.card:nth-child(7){animation-delay:.2s}
.wrap>.card:nth-child(8){animation-delay:.24s}
.card h2{margin:0 0 14px;font-size:.74rem;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.06em}
.notice{border:1px solid var(--border);border-inline-start:3px solid var(--accent);background:var(--accent-soft);padding:12px 14px;border-radius:var(--r-btn);margin-bottom:14px;font-size:.9rem}
.hero-grid{display:grid;grid-template-columns:1fr auto;gap:16px;align-items:center}
.hero-left{min-width:0}
.hero-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;margin-bottom:10px}
.hero-name{font-size:1.25rem;font-weight:700;word-break:break-all;letter-spacing:-.02em}
.hero-left p{margin:8px 0 0;font-size:.84rem;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:.75rem;font-weight:600;border:1px solid var(--border);background:var(--card-2);color:var(--muted)}
.badge i{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block}
.badge.active{color:var(--ok)}
.badge.on_hold{color:var(--warn)}
.badge.expired,.badge.depleted{color:var(--bad)}
.badge.disabled{color:var(--muted)}
.countdown-pill{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-size:.78rem;font-weight:600;font-variant-numeric:tabular-nums}
.ring-box{position:relative;width:96px;height:96px;flex:none;display:flex;align-items:center;justify-content:center}
.ring-box svg{width:96px;height:96px;transform:rotate(-90deg)}
.ring-track{fill:none;stroke:var(--ring-track);stroke-width:7}
.ring-fill{fill:none;stroke:var(--accent);stroke-width:7;stroke-linecap:round;stroke-dasharray:283;stroke-dashoffset:var(--ring-offset,283);animation:ringIn 1.2s cubic-bezier(.22,1,.36,1) both .15s;transition:stroke-dashoffset .9s cubic-bezier(.22,1,.36,1)}
.ring-fill.hot{stroke:var(--bad)}
.ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.ring-pct{font-size:1.02rem;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.1}
.ring-sub{font-size:.62rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-top:2px}
.meter{margin-top:14px}
.meter-track{height:6px;border-radius:999px;background:var(--ring-track);overflow:hidden}
.meter-bar{height:100%;border-radius:999px;background:var(--accent);width:var(--pct,0%);animation:barIn 1s cubic-bezier(.22,1,.36,1) both .15s;transition:width .9s cubic-bezier(.22,1,.36,1)}
.meter-bar.hot{background:var(--bad)}
.kpis{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.kpi{background:var(--card-2);border:1px solid var(--border);border-radius:var(--r-btn);padding:12px 14px;min-width:0}
.kpi .l{font-size:.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:600}
.kpi .v{font-size:1.02rem;font-weight:650;margin-top:3px;word-break:break-word;font-variant-numeric:tabular-nums}
.kpi .s{font-size:.72rem;color:var(--muted);margin-top:2px}
.row{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.qr{width:120px;height:120px;border-radius:var(--r-btn);overflow:hidden;background:#fff;flex:none;padding:6px;border:1px solid var(--border);cursor:pointer;transition:transform .2s cubic-bezier(.34,1.56,.64,1)}
.qr:hover{transform:scale(1.03)}
.qr svg{width:100%;height:100%;display:block}
.linkbox{flex:1;min-width:220px}
.linkbox p{margin:0 0 10px;font-size:.84rem;color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem;background:var(--card-2);border:1px solid var(--border);border-radius:var(--r-btn);padding:10px 12px;word-break:break-all;max-height:112px;overflow:auto;direction:ltr;text-align:left}
.imports{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.import-chip{display:inline-flex;align-items:center;padding:6px 11px;border-radius:var(--r-btn);border:1px solid var(--border);background:var(--card-2);color:var(--fg);font-size:.78rem;font-weight:500;text-decoration:none;transition:background-color .16s ease,border-color .16s ease,transform .16s ease}
.import-chip:hover{border-color:var(--accent);color:var(--accent)}
.import-chip:active{transform:scale(.97)}
.cfg{border:1px solid var(--border);border-radius:var(--r-btn);padding:13px;margin-bottom:10px;background:var(--card-2)}
.cfg:last-child{margin-bottom:0}
.cfg .hd{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.cfg .hd .imports{margin-top:0}
.cfg .title{font-weight:600;font-size:.9rem;display:flex;align-items:center;flex-wrap:wrap;gap:6px}
.tag{font-size:.68rem;padding:2px 8px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-weight:600}
.tabs{display:flex;gap:2px;padding:3px;margin-bottom:12px;background:var(--card-2);border:1px solid var(--border);border-radius:calc(var(--r-btn) + 3px);overflow-x:auto;scrollbar-width:none}
.tabs::-webkit-scrollbar{display:none}
.tab{flex:1 0 auto;padding:7px 12px;border-radius:var(--r-btn);border:1px solid transparent;background:transparent;color:var(--muted);cursor:pointer;font:inherit;font-size:.82rem;font-weight:550;white-space:nowrap;transition:background-color .2s ease,color .2s ease,box-shadow .2s ease}
.tab:hover{color:var(--fg)}
.tab[aria-selected=true]{background:var(--seg-active);color:var(--seg-active-fg);border-color:var(--border);box-shadow:0 1px 2px rgba(0,0,0,.28),0 1px 1px rgba(0,0,0,.12)}
.apps{display:grid;grid-template-columns:1fr;gap:8px}
.apps:not(.hidden){animation:fadeIn .25s ease both}
.app{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:11px 13px;border:1px solid var(--border);border-radius:var(--r-btn);background:var(--card-2);color:var(--fg);text-decoration:none;font-size:.88rem;font-weight:500;transition:border-color .16s ease,background-color .16s ease}
.app:hover{border-color:var(--border-strong)}
.app small{color:var(--muted);font-size:.74rem}
.hidden{display:none!important}
.foot{text-align:center;color:var(--muted);font-size:.76rem;margin-top:22px}
.foot a{color:inherit;text-decoration:underline;text-underline-offset:2px}
.toast{position:fixed;bottom:20px;inset-inline:16px;margin-inline:auto;width:fit-content;max-width:calc(100% - 32px);z-index:120;display:inline-flex;align-items:center;gap:8px;padding:9px 15px;border-radius:var(--r-btn);border:1px solid var(--ok);background:var(--card);color:var(--ok);font-size:.84rem;font-weight:600;opacity:0;transform:translateY(10px);pointer-events:none;transition:opacity .2s ease,transform .3s cubic-bezier(.34,1.56,.64,1)}
.toast.show{opacity:1;transform:translateY(0)}
.qr-modal{position:fixed;inset:0;z-index:110;display:flex;align-items:center;justify-content:center;padding:18px;background:rgba(0,0,0,.6);opacity:0;pointer-events:none;transition:opacity .22s ease}
.qr-modal.open{opacity:1;pointer-events:auto}
.qr-dialog{background:var(--card);border:1px solid var(--border);border-radius:var(--r-card);padding:20px;max-width:320px;width:100%;text-align:center;transform:scale(.9) translateY(14px);opacity:0;transition:transform .42s cubic-bezier(.34,1.56,.64,1),opacity .2s ease}
.qr-modal.open .qr-dialog{transform:scale(1) translateY(0);opacity:1}
.qr-dialog h3{margin:0 0 12px;font-size:.95rem;font-weight:650;word-break:break-word}
.qr-dialog .qr-big{width:220px;height:220px;max-width:100%;margin:0 auto 14px;background:#fff;padding:10px;border-radius:var(--r-btn)}
.qr-dialog .qr-big svg{width:100%;height:100%;display:block}
[dir=rtl] .mono{direction:ltr;text-align:left}
@keyframes cardIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}
@keyframes ringIn{from{stroke-dashoffset:283}}
@keyframes barIn{from{width:0}}
@keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.001ms!important;animation-delay:0s!important;animation-iteration-count:1!important;transition-duration:.001ms!important}}
@media (max-width:420px){.hero-grid{grid-template-columns:1fr}.ring-box{order:-1}.qr{width:104px;height:104px}.row{gap:12px}}
@media (min-width:520px){.apps{grid-template-columns:repeat(2,1fr)}}
`

func themeCSS(theme string) string {
	switch NormalizeTheme(theme) {
	case ThemeSwissLight:
		return `
:root{color-scheme:light}
body{--bg:#F8FAFC;--fg:#09090B;--muted:#71717A;--card:#FFFFFF;--card-2:#FAFAFA;--border:#E4E4E7;--border-strong:#D4D4D8;--accent:#09090B;--accent-fg:#FFFFFF;--accent-soft:#F4F4F5;--ok:#15803D;--warn:#B45309;--bad:#B91C1C;--ring-track:#E4E4E7;--seg-active:#FFFFFF;--seg-active-fg:#09090B;--r-card:14px;--r-btn:10px}
body{letter-spacing:-.003em}
.card h2{letter-spacing:.08em;font-weight:600}
.hero-name{letter-spacing:-.03em;font-weight:650}
.tag{background:#F4F4F5;color:#3F3F46}
.countdown-pill{background:#F4F4F5;color:#3F3F46}
.import-chip:hover{color:var(--fg);border-color:#A1A1AA}
.tab[aria-selected=true]{box-shadow:0 1px 2px rgba(9,9,11,.1),0 0 1px rgba(9,9,11,.12)}
.qr-modal{background:rgba(9,9,11,.4)}
.badge{background:#FFFFFF}
`
	case ThemeIOSCard:
		return `
:root{color-scheme:light dark}
body{--bg:#F2F2F7;--fg:#000000;--muted:#6C6C70;--card:#FFFFFF;--card-2:#FFFFFF;--border:rgba(60,60,67,.18);--border-strong:rgba(60,60,67,.3);--accent:#007AFF;--accent-fg:#FFFFFF;--accent-soft:rgba(0,122,255,.1);--ok:#248A3D;--warn:#B25000;--bad:#D70015;--ring-track:rgba(120,120,128,.16);--seg-active:#FFFFFF;--seg-active-fg:#000000;--r-card:14px;--r-btn:10px;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Vazirmatn","Segoe UI",system-ui,Roboto,sans-serif}
@media (prefers-color-scheme:dark){body{--bg:#000000;--fg:#FFFFFF;--muted:#98989F;--card:#1C1C1E;--card-2:#1C1C1E;--border:rgba(84,84,88,.55);--border-strong:rgba(84,84,88,.8);--accent:#0A84FF;--accent-soft:rgba(10,132,255,.18);--ok:#30D158;--warn:#FF9F0A;--bad:#FF453A;--ring-track:rgba(120,120,128,.32);--seg-active:#636366;--seg-active-fg:#FFFFFF}}
.card{border:0;padding:16px}
.card h2{text-transform:none;letter-spacing:0;font-size:.8rem;font-weight:500;margin-bottom:10px}
.kpis{display:block;margin:0 -16px -16px}
.kpi{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:2px 12px;background:none;border:0;border-radius:0;padding:11px 16px;border-top:.5px solid var(--border)}
.kpi:first-child{border-top:0}
.kpi .l{font-size:.92rem;text-transform:none;letter-spacing:0;font-weight:400;color:var(--fg)}
.kpi .v{margin-top:0;font-size:.95rem;font-weight:400;color:var(--muted)}
.kpi .s{width:100%;text-align:end;margin-top:0}
.cfg{border:0;background:none;padding:12px 0 0;margin:12px 0 0;border-radius:0;border-top:.5px solid var(--border)}
.cfg:first-of-type{border-top:0;padding-top:0;margin-top:0}
.app{background:none;border:0;border-radius:0;border-top:.5px solid var(--border);padding:12px 2px}
.apps{gap:0}
.apps .app:first-child{border-top:0}
.tabs{border:0;background:rgba(120,120,128,.16);border-radius:9px;padding:2px}
.tab{border-radius:7px;color:var(--fg);font-weight:500}
.tab[aria-selected=true]{border-color:rgba(0,0,0,.04);box-shadow:0 3px 8px rgba(0,0,0,.12),0 3px 1px rgba(0,0,0,.04)}
.btn{background:var(--accent-soft);border-color:transparent;color:var(--accent);font-weight:600}
.btn:hover{background:var(--accent-soft);border-color:transparent;opacity:.8}
.btn.primary{background:var(--accent);color:var(--accent-fg)}
.import-chip{background:var(--accent-soft);border-color:transparent;color:var(--accent);font-weight:600}
.mono{background:rgba(120,120,128,.12);border:0}
.badge{background:none;border-color:transparent;padding-inline:0}
.qr-modal{background:rgba(0,0,0,.4)}
.qr-dialog{border:0;border-radius:20px;transition:transform .5s cubic-bezier(.32,1.4,.5,1),opacity .2s ease}
`
	case ThemeSlateEmerald:
		return `
:root{color-scheme:dark}
body{--bg:#0F1115;--fg:#E6E8EC;--muted:#8B93A1;--card:#161920;--card-2:#1B1F27;--border:#262B35;--border-strong:#363D4A;--accent:#10B981;--accent-fg:#04130D;--accent-soft:rgba(16,185,129,.12);--ok:#34D399;--warn:#F59E0B;--bad:#F87171;--ring-track:#262B35;--seg-active:#262B35;--seg-active-fg:#F4F4F5;--r-card:14px;--r-btn:10px}
.badge.active i{animation:breathe 2.4s ease-in-out infinite}
.meter-track{height:4px}
.mono,.import-chip{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.import-chip{font-size:.74rem;background:var(--card-2)}
.kpi .v{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.98rem}
@keyframes breathe{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.7)}}
`
	case ThemeTerminalMono:
		return `
:root{color-scheme:dark}
body{--bg:#0A0A0A;--fg:#EDEDED;--muted:#8A8A8A;--card:#0F0F0F;--card-2:#0F0F0F;--border:#262626;--border-strong:#404040;--accent:#EDEDED;--accent-fg:#0A0A0A;--accent-soft:#1A1A1A;--ok:#4ADE80;--warn:#FBBF24;--bad:#F87171;--ring-track:#262626;--seg-active:#1F1F1F;--seg-active-fg:#FFFFFF;--r-card:4px;--r-btn:4px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:14px}
.card h2{text-transform:none;letter-spacing:0;font-size:.78rem}
.card h2::before{content:"> ";color:var(--muted)}
.card,.btn,.badge,.tag,.countdown-pill,.mono,.import-chip,.app,.tab,.tabs,.cfg,.notice,.qr,.qr-dialog,.toast,.logo{border-radius:4px}
.badge,.tag,.countdown-pill{border-radius:3px}
.kpis{display:block}
.kpi{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 12px;background:none;border:0;border-bottom:1px dashed var(--border);border-radius:0;padding:7px 0}
.kpi:last-child{border-bottom:0}
.kpi .l{flex:0 0 11ch;text-transform:none;letter-spacing:0;font-weight:400}
.kpi .v{margin-top:0;font-weight:600;font-size:.95rem;margin-inline-start:auto;text-align:end}
.kpi .s{width:100%;text-align:end;margin-top:0}
.hero-name{font-size:1.1rem;font-weight:600}
.ring-pct{font-weight:600}
.btn{font-weight:500}
.btn.primary{background:var(--fg);border-color:var(--fg)}
.tab{font-weight:500}
.tab[aria-selected=true]{color:var(--fg);border-color:var(--border-strong);box-shadow:none}
.tag{background:none;border:1px solid var(--border);color:var(--muted)}
.countdown-pill{background:none;border:1px solid var(--border);color:var(--fg)}
.badge{background:none}
.import-chip:hover{color:var(--fg)}
.logo{background:var(--fg)}
.brand{font-weight:600}
`
	case ThemeObsidianWarm:
		return `
:root{color-scheme:dark}
body{--bg:#121110;--fg:#F0EBE3;--muted:#A39A8E;--card:#1A1816;--card-2:#201D1A;--border:#2E2A26;--border-strong:#40392F;--accent:#D6A85A;--accent-fg:#1A1305;--accent-soft:rgba(214,168,90,.12);--ok:#9CC98B;--warn:#E3B04B;--bad:#E07A6E;--ring-track:#2E2A26;--seg-active:#2E2A26;--seg-active-fg:#D6A85A;--r-card:16px;--r-btn:10px}
.wrap{padding-top:28px}
.card{padding:22px;margin-bottom:16px}
.hero-name,.brand,.qr-dialog h3{font-family:ui-serif,Georgia,"Iowan Old Style","Times New Roman",serif;font-weight:600;letter-spacing:-.01em}
.hero-name{font-size:1.45rem}
.card h2{letter-spacing:.1em;font-weight:600;color:var(--accent)}
.tab[aria-selected=true]{color:var(--accent)}
.btn.primary{color:var(--accent-fg)}
.import-chip:hover{color:var(--accent)}
.kpi .v{font-family:ui-serif,Georgia,"Iowan Old Style","Times New Roman",serif;font-size:1.1rem;font-weight:600}
`
	default:
		return `
:root{color-scheme:dark}
body{--bg:#09090B;--fg:#F4F4F5;--muted:#A1A1AA;--card:#121215;--card-2:#17171B;--border:#242429;--border-strong:#34343B;--accent:#10B981;--accent-fg:#03140C;--accent-soft:rgba(16,185,129,.1);--ok:#34D399;--warn:#FBBF24;--bad:#F87171;--ring-track:#242429;--seg-active:#27272D;--seg-active-fg:#F4F4F5;--r-card:16px;--r-btn:10px}
`
	}
}

func themeBackdropHTML(theme string) string {
	return ""
}

const pageJS = `
(function(){
var FA={
"status.active":"فعال","status.on_hold":"در انتظار (از اولین اتصال شروع می‌شود)","status.expired":"منقضی شده","status.depleted":"ترافیک تمام شده","status.disabled":"غیرفعال",
"kpi.total":"ترافیک کل","kpi.used":"مصرف شده","kpi.remaining":"باقی‌مانده","kpi.days":"زمان باقی‌مانده","kpi.devices":"محدودیت دستگاه",
"sub.title":"لینک اشتراک","sub.hint":"این لینک را در برنامه‌ی VPN خود وارد کنید یا کد QR را اسکن کنید.","copy":"کپی","copied":"کپی شد","download":"دانلود","qr":"کد QR","open":"باز کردن","close":"بستن",
"configs.title":"همه‌ی کانفیگ‌ها","apps.title":"دانلود برنامه‌ها","import.title":"ورود سریع با یک کلیک","support":"پشتیبانی","unlimited":"نامحدود","inactive":"این اشتراک فعال نیست و کانفیگ‌ها نمایش داده نمی‌شوند.","onhold.note":"زمان اشتراک با اولین اتصال شروع می‌شود.","days":"روز","lang":"English","used_label":"مصرف شده","expires_in":"باقی‌مانده:","expired_now":"منقضی شده","sub_qr":"کد QR اشتراک"
};
var savedLang=null;
try{savedLang=localStorage.getItem("mg_sub_lang");}catch(e){}
var lang=savedLang||((navigator.language||"").toLowerCase().indexOf("fa")===0?"fa":"en");
function tr(k,fallback){return (lang==="fa"&&FA[k])?FA[k]:fallback;}
function applyLang(){
var rtl=lang==="fa";
document.documentElement.lang=lang;
document.documentElement.dir=rtl?"rtl":"ltr";
document.querySelectorAll("[data-i18n]").forEach(function(el){
if(!el.hasAttribute("data-en")){el.setAttribute("data-en",el.textContent);}
var k=el.getAttribute("data-i18n");
el.textContent=(rtl&&FA[k])?FA[k]:el.getAttribute("data-en");
});
updateCountdown();
}
var langBtn=document.getElementById("lang-toggle");
if(langBtn){
langBtn.addEventListener("click",function(){lang=lang==="fa"?"en":"fa";try{localStorage.setItem("mg_sub_lang",lang);}catch(e){}applyLang();});
}
var toastEl=document.getElementById("mg-toast");
var toastTimer=null;
function showToast(msg){
if(!toastEl){return;}
toastEl.textContent=msg;
toastEl.classList.add("show");
if(toastTimer){clearTimeout(toastTimer);}
toastTimer=setTimeout(function(){toastEl.classList.remove("show");},2100);
}
function fallbackCopy(text){
var ta=document.createElement("textarea");
ta.value=text;
ta.setAttribute("readonly","");
ta.style.position="fixed";
ta.style.left="-9999px";
ta.style.top="0";
ta.style.opacity="0";
document.body.appendChild(ta);
var ok=false;
try{ta.focus();ta.select();ta.setSelectionRange(0,text.length);ok=document.execCommand("copy");}catch(e){ok=false;}
document.body.removeChild(ta);
return ok;
}
function copyText(text,btn){
function done(){
var msg=tr("copied","Copied");
btn.classList.add("copied");
var l=btn.querySelector("[data-i18n]");
if(l){var oldKey=l.getAttribute("data-i18n");var oldEn=l.getAttribute("data-en")||l.textContent;l.textContent=msg;setTimeout(function(){btn.classList.remove("copied");l.textContent=tr(oldKey,oldEn);},2000);}
else{setTimeout(function(){btn.classList.remove("copied");},2000);}
showToast("✓ "+msg);
}
if(window.isSecureContext&&navigator.clipboard&&navigator.clipboard.writeText){
navigator.clipboard.writeText(text).then(done).catch(function(){if(fallbackCopy(text)){done();}});
return;
}
if(fallbackCopy(text)){done();}
}
document.querySelectorAll("[data-copy]").forEach(function(btn){btn.addEventListener("click",function(){
var src=document.getElementById(btn.getAttribute("data-copy"));copyText(src?src.textContent:"",btn);});});
var modal=document.getElementById("mg-qr-modal");
var modalTitle=document.getElementById("mg-qr-title");
var modalBody=document.getElementById("mg-qr-body");
function openQR(title,srcId){
var src=document.getElementById(srcId);
if(!modal||!modalBody||!src){return;}
if(modalTitle){modalTitle.textContent=title||tr("sub_qr","QR Code");}
modalBody.innerHTML=src.innerHTML;
modal.classList.add("open");
}
function closeQR(){if(modal){modal.classList.remove("open");}}
document.querySelectorAll("[data-qr-open]").forEach(function(btn){
btn.addEventListener("click",function(){
openQR(btn.getAttribute("data-qr-title"),btn.getAttribute("data-qr-open"));
});
});
var closeBtn=document.getElementById("mg-qr-close");
if(closeBtn){closeBtn.addEventListener("click",closeQR);}
if(modal){modal.addEventListener("click",function(ev){if(ev.target===modal){closeQR();}});}
document.addEventListener("keydown",function(ev){if(ev.key==="Escape"){closeQR();}});
var cdEl=document.getElementById("mg-countdown");
function updateCountdown(){
if(!cdEl){return;}
var exp=parseInt(cdEl.getAttribute("data-expire-unix")||"0",10);
if(!exp||exp<=0){return;}
var diff=exp-Math.floor(Date.now()/1000);
if(diff<=0){cdEl.textContent=tr("expired_now","Expired");return;}
var d=Math.floor(diff/86400);
var h=Math.floor((diff%86400)/3600);
var m=Math.floor((diff%3600)/60);
var s=diff%60;
function pad(n){return n<10?"0"+n:""+n;}
cdEl.textContent=tr("expires_in","Expires in:")+" "+d+"d "+pad(h)+"h "+pad(m)+"m "+pad(s)+"s";
}
if(cdEl&&parseInt(cdEl.getAttribute("data-expire-unix")||"0",10)>0){
setInterval(updateCountdown,1000);
}
var tabs=document.querySelectorAll("[data-os-tab]");
function selectOS(key){
tabs.forEach(function(t){t.setAttribute("aria-selected",t.getAttribute("data-os-tab")===key?"true":"false");});
document.querySelectorAll("[data-os-panel]").forEach(function(p){p.classList.toggle("hidden",p.getAttribute("data-os-panel")!==key);});
}
tabs.forEach(function(t){t.addEventListener("click",function(){selectOS(t.getAttribute("data-os-tab"));});});
var ua=navigator.userAgent.toLowerCase();var guess="android";
if(/iphone|ipad|ipod/.test(ua)){guess="ios";}else if(/android/.test(ua)){guess="android";}else if(/mac/.test(ua)){guess="macos";}else if(/win/.test(ua)){guess="windows";}else if(/linux/.test(ua)){guess="linux";}
if(tabs.length){selectOS(guess);}
applyLang();
})();
`
