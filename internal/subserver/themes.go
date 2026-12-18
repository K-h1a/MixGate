package subserver

const baseCSS = `
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:Vazirmatn,"Segoe UI",Tahoma,system-ui,-apple-system,Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.5;min-height:100vh;background-image:var(--bg-image)}
.wrap{max-width:880px;margin:0 auto;padding:20px 16px 56px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.15rem}
.logo{width:34px;height:34px;border-radius:10px;background:var(--accent);display:flex;align-items:center;justify-content:center;color:var(--accent-fg)}
.logo svg{width:20px;height:20px}
.actions{display:flex;gap:8px;align-items:center}
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);background:var(--card);color:var(--fg);padding:8px 14px;border-radius:10px;font:inherit;font-size:.86rem;cursor:pointer;text-decoration:none;transition:border-color .15s,background .15s}
.btn:hover{border-color:var(--accent)}
.btn.primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);font-weight:600}
.btn.small{padding:5px 10px;font-size:.78rem;border-radius:8px}
.btn.copied{border-color:var(--ok);color:var(--ok);background:var(--accent-soft)}
.toast{position:fixed;bottom:20px;inset-inline-end:20px;z-index:99;display:inline-flex;align-items:center;gap:8px;padding:9px 14px;border-radius:10px;border:1px solid var(--ok);background:var(--card);color:var(--ok);font-size:.82rem;font-weight:600;box-shadow:0 8px 24px rgba(0,0,0,.35);opacity:0;transform:translateY(8px);pointer-events:none;transition:opacity .18s,transform .18s}
.toast.show{opacity:1;transform:translateY(0)}
.btn svg{width:15px;height:15px;flex:none}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:18px;margin-bottom:16px;backdrop-filter:var(--blur);-webkit-backdrop-filter:var(--blur)}
.card h2{margin:0 0 12px;font-size:.95rem;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.hero{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
.hero .name{font-size:1.35rem;font-weight:700;word-break:break-all}
.badge{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;font-size:.8rem;font-weight:600;border:1px solid var(--border)}
.badge i{width:8px;height:8px;border-radius:50%;background:currentColor;display:inline-block}
.badge.active{color:var(--ok);border-color:var(--ok)}
.badge.on_hold{color:var(--warn);border-color:var(--warn)}
.badge.expired,.badge.depleted{color:var(--bad);border-color:var(--bad)}
.badge.disabled{color:var(--muted);border-color:var(--muted)}
.notice{border-left:3px solid var(--accent);background:var(--accent-soft);padding:10px 14px;border-radius:10px;margin-bottom:16px;font-size:.9rem}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--card-2);border:1px solid var(--border);border-radius:12px;padding:12px 14px}
.kpi .l{font-size:.74rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi .v{font-size:1.1rem;font-weight:700;margin-top:2px;word-break:break-word}
.meter{margin-top:14px}
.meter svg{width:100%;height:10px;display:block;border-radius:6px;overflow:hidden}
.meter .track{fill:var(--card-2)}
.meter .bar{fill:var(--accent)}
.meter .bar.hot{fill:var(--bad)}
.row{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
.qr{width:132px;height:132px;border-radius:10px;overflow:hidden;background:#fff;flex:none;padding:4px}
.qr svg{width:100%;height:100%;display:block}
.linkbox{flex:1;min-width:220px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem;background:var(--card-2);border:1px solid var(--border);border-radius:10px;padding:10px 12px;word-break:break-all;max-height:110px;overflow:auto;direction:ltr;text-align:left}
.cfg{border:1px solid var(--border);border-radius:14px;padding:14px;margin-bottom:12px;background:var(--card-2)}
.cfg .hd{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.cfg .title{font-weight:600}
.tag{font-size:.7rem;padding:2px 8px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-weight:600;margin-inline-start:8px}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.tab{padding:7px 14px;border-radius:999px;border:1px solid var(--border);background:transparent;color:var(--fg);cursor:pointer;font:inherit;font-size:.84rem}
.tab[aria-selected=true]{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);font-weight:600}
.apps{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px}
.app{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;border:1px solid var(--border);border-radius:12px;background:var(--card-2);color:var(--fg);text-decoration:none;font-size:.88rem}
.app:hover{border-color:var(--accent)}
.app small{color:var(--muted)}
.imports{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.hidden{display:none!important}
.foot{text-align:center;color:var(--muted);font-size:.78rem;margin-top:24px}
[dir=rtl] .mono{direction:ltr;text-align:left}
@media (max-width:560px){.qr{width:112px;height:112px}.top{flex-wrap:wrap}}
`

func themeCSS(theme string) string {
	switch theme {
	case ThemeEmeraldGlass:
		return `body{--bg:#04201a;--bg-image:radial-gradient(circle at 15% 10%,rgba(16,185,129,.35),transparent 45%),radial-gradient(circle at 85% 90%,rgba(20,184,166,.25),transparent 50%);--fg:#e8fff7;--muted:#8fc9b6;--card:rgba(255,255,255,.07);--card-2:rgba(255,255,255,.06);--border:rgba(167,243,208,.22);--accent:#10b981;--accent-fg:#022c22;--accent-soft:rgba(16,185,129,.16);--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--blur:blur(14px)}`
	case ThemeMinimalLight:
		return `body{--bg:#f6f7f8;--bg-image:none;--fg:#18181b;--muted:#6b7280;--card:#ffffff;--card-2:#f4f4f5;--border:#e4e4e7;--accent:#059669;--accent-fg:#ffffff;--accent-soft:rgba(5,150,105,.1);--ok:#059669;--warn:#b45309;--bad:#dc2626;--blur:none}`
	default:
		return `body{--bg:#09090b;--bg-image:none;--fg:#fafafa;--muted:#a1a1aa;--card:#18181b;--card-2:#111113;--border:#27272a;--accent:#10b981;--accent-fg:#022c22;--accent-soft:rgba(16,185,129,.12);--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--blur:none}`
	}
}

const pageJS = `
(function(){
var FA={
"status.active":"فعال","status.on_hold":"در انتظار (از اولین اتصال شروع می‌شود)","status.expired":"منقضی شده","status.depleted":"ترافیک تمام شده","status.disabled":"غیرفعال",
"kpi.total":"ترافیک کل","kpi.used":"مصرف شده","kpi.remaining":"باقی‌مانده","kpi.days":"زمان باقی‌مانده","kpi.devices":"محدودیت دستگاه",
"sub.title":"لینک اشتراک","sub.hint":"این لینک را در برنامه‌ی VPN خود وارد کنید یا کد QR را اسکن کنید.","copy":"کپی","copied":"کپی شد","download":"دانلود","qr":"کد QR","open":"باز کردن",
"configs.title":"همه‌ی کانفیگ‌ها","apps.title":"دانلود برنامه‌ها","import.title":"ورود سریع به برنامه","support":"پشتیبانی","unlimited":"نامحدود","inactive":"این اشتراک فعال نیست و کانفیگ‌ها نمایش داده نمی‌شوند.","onhold.note":"زمان اشتراک با اولین اتصال شروع می‌شود.","days":"روز","lang":"English"
};
var lang=localStorage.getItem("mg_sub_lang")||"en";
function apply(){
var rtl=lang==="fa";
document.documentElement.lang=lang;
document.documentElement.dir=rtl?"rtl":"ltr";
document.querySelectorAll("[data-i18n]").forEach(function(el){
if(!el.hasAttribute("data-en")){el.setAttribute("data-en",el.textContent);}
var k=el.getAttribute("data-i18n");
el.textContent=(rtl&&FA[k])?FA[k]:el.getAttribute("data-en");
});
}
document.getElementById("lang-toggle").addEventListener("click",function(){lang=lang==="fa"?"en":"fa";localStorage.setItem("mg_sub_lang",lang);apply();});
var toastEl=document.getElementById("mg-toast");
var toastTimer=null;
function showToast(msg){
if(!toastEl){return;}
toastEl.textContent=msg;
toastEl.classList.add("show");
if(toastTimer){clearTimeout(toastTimer);}
toastTimer=setTimeout(function(){toastEl.classList.remove("show");},2000);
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
var msg=(lang==="fa")?FA.copied:"Copied";
btn.classList.add("copied");
var l=btn.querySelector("[data-i18n]");
if(l){var old=l.getAttribute("data-en")||l.textContent;l.textContent=msg;setTimeout(function(){btn.classList.remove("copied");l.textContent=(lang==="fa"&&FA[l.getAttribute("data-i18n")])?FA[l.getAttribute("data-i18n")]:old;},2000);}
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
document.querySelectorAll("[data-qr-toggle]").forEach(function(btn){btn.addEventListener("click",function(){
var t=document.getElementById(btn.getAttribute("data-qr-toggle"));if(t){t.classList.toggle("hidden");}});});
var tabs=document.querySelectorAll("[data-os-tab]");
function selectOS(key){
tabs.forEach(function(t){t.setAttribute("aria-selected",t.getAttribute("data-os-tab")===key?"true":"false");});
document.querySelectorAll("[data-os-panel]").forEach(function(p){p.classList.toggle("hidden",p.getAttribute("data-os-panel")!==key);});
}
tabs.forEach(function(t){t.addEventListener("click",function(){selectOS(t.getAttribute("data-os-tab"));});});
var ua=navigator.userAgent.toLowerCase();var guess="android";
if(/iphone|ipad|ipod/.test(ua)){guess="ios";}else if(/android/.test(ua)){guess="android";}else if(/mac/.test(ua)){guess="macos";}else if(/win/.test(ua)){guess="windows";}else if(/linux/.test(ua)){guess="linux";}
if(tabs.length){selectOS(guess);}
apply();
})();
`
