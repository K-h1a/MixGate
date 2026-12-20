package subserver

const baseCSS = `
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;overflow-x:hidden}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Vazirmatn","Segoe UI",Tahoma,system-ui,Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.55;min-height:100vh;position:relative;-webkit-font-smoothing:antialiased}
.bg-stage{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden}
.wrap{position:relative;z-index:1;max-width:920px;margin:0 auto;padding:24px 16px 64px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:11px;font-weight:700;font-size:1.18rem;letter-spacing:-.01em}
.logo{width:38px;height:38px;border-radius:12px;background:var(--accent-grad,var(--accent));display:flex;align-items:center;justify-content:center;color:var(--accent-fg);box-shadow:var(--glow,0 6px 20px rgba(0,0,0,.2));flex:none}
.logo svg{width:21px;height:21px}
.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--border);background:var(--btn-bg,var(--card-2));color:var(--fg);padding:8px 14px;border-radius:11px;font:inherit;font-size:.84rem;font-weight:500;cursor:pointer;text-decoration:none;transition:transform .16s ease,border-color .18s ease,background .18s ease,box-shadow .18s ease}
.btn:hover{border-color:var(--accent);transform:translateY(-1px);box-shadow:var(--btn-hover-shadow,0 4px 14px rgba(0,0,0,.18))}
.btn:active{transform:translateY(0) scale(.98)}
.btn.primary{background:var(--accent-grad,var(--accent));color:var(--accent-fg);border-color:transparent;font-weight:600;box-shadow:var(--glow,none)}
.btn.small{padding:6px 11px;font-size:.78rem;border-radius:9px}
.btn.copied{border-color:var(--ok)!important;color:var(--ok)!important;background:var(--accent-soft)!important}
.btn svg{width:15px;height:15px;flex:none}
.btn .ic-check{display:none}
.btn.copied .ic-copy{display:none}
.btn.copied .ic-check{display:inline-block}
.btn:focus-visible,.tab:focus-visible,.import-chip:focus-visible{outline:3px solid color-mix(in srgb,var(--accent) 70%,white);outline-offset:3px}
.card{position:relative;background:var(--card);border:1px solid var(--border);border-radius:20px;padding:20px;margin-bottom:16px;backdrop-filter:var(--blur,none);-webkit-backdrop-filter:var(--blur,none);box-shadow:var(--card-shadow,0 10px 30px rgba(0,0,0,.18));overflow:hidden;animation:cardIn .45s cubic-bezier(.2,.8,.2,1) both}
.card::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;background:var(--specular,none);-webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none}
.card h2{margin:0 0 14px;font-size:.82rem;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.07em;display:flex;align-items:center;gap:8px}
.notice{border-inline-start:3px solid var(--accent);background:var(--accent-soft);border-top:1px solid var(--border);border-right:1px solid var(--border);border-bottom:1px solid var(--border);padding:12px 16px;border-radius:14px;margin-bottom:16px;font-size:.9rem;backdrop-filter:var(--blur,none);-webkit-backdrop-filter:var(--blur,none)}
.hero-grid{display:grid;grid-template-columns:1fr auto;gap:20px;align-items:center}
.hero-left{min-width:0}
.hero-head{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:10px}
.hero-name{font-size:1.45rem;font-weight:800;word-break:break-all;letter-spacing:-.02em}
.badge{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border);background:var(--card-2)}
.badge i{width:8px;height:8px;border-radius:50%;background:currentColor;display:inline-block;position:relative}
.badge.active{color:var(--ok);border-color:var(--ok)}
.badge.active i{animation:pulseDot 2s ease-in-out infinite}
.badge.on_hold{color:var(--warn);border-color:var(--warn)}
.badge.expired,.badge.depleted{color:var(--bad);border-color:var(--bad)}
.badge.disabled{color:var(--muted);border-color:var(--muted)}
.countdown-pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-size:.78rem;font-weight:600;font-variant-numeric:tabular-nums;margin-top:4px}
.ring-box{position:relative;width:112px;height:112px;flex:none;display:flex;align-items:center;justify-content:center}
.ring-box svg{width:112px;height:112px;transform:rotate(-90deg)}
.ring-track{fill:none;stroke:var(--ring-track,var(--card-2));stroke-width:9}
.ring-fill{fill:none;stroke:var(--accent);stroke-width:9;stroke-linecap:round;stroke-dasharray:283;stroke-dashoffset:var(--ring-offset,283);transition:stroke-dashoffset 1s cubic-bezier(.2,.8,.2,1);filter:var(--ring-glow,none)}
.ring-fill.hot{stroke:var(--bad)}
.ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.ring-pct{font-size:1.12rem;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.1}
.ring-sub{font-size:.66rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:2px}
.meter{margin-top:14px}
.meter-track{position:relative;height:9px;border-radius:999px;background:var(--card-2);border:1px solid var(--border);overflow:hidden}
.meter-bar{height:100%;border-radius:999px;background:var(--accent-grad,var(--accent));width:var(--pct,0%);transition:width .9s cubic-bezier(.2,.8,.2,1);position:relative;overflow:hidden}
.meter-bar::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,.35),transparent);transform:translateX(-100%);animation:shimmerBar 2.8s ease-in-out infinite}
.meter-bar.hot{background:linear-gradient(90deg,var(--bad),#fb7185)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--card-2);border:1px solid var(--border);border-radius:14px;padding:13px 15px;transition:border-color .18s ease,transform .18s ease}
.kpi:hover{border-color:var(--accent);transform:translateY(-1px)}
.kpi .l{font-size:.71rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:600}
.kpi .v{font-size:1.08rem;font-weight:700;margin-top:4px;word-break:break-word;font-variant-numeric:tabular-nums}
.kpi .s{font-size:.72rem;color:var(--muted);margin-top:3px}
.row{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.qr{width:136px;height:136px;border-radius:14px;overflow:hidden;background:#fff;flex:none;padding:6px;box-shadow:0 6px 20px rgba(0,0,0,.18);cursor:pointer;transition:transform .18s ease}
.qr:hover{transform:scale(1.03)}
.qr svg{width:100%;height:100%;display:block}
.linkbox{flex:1;min-width:230px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem;background:var(--card-2);border:1px solid var(--border);border-radius:12px;padding:11px 13px;word-break:break-all;max-height:112px;overflow:auto;direction:ltr;text-align:left}
.imports{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.import-chip{display:inline-flex;align-items:center;gap:6px;padding:7px 12px;border-radius:10px;border:1px solid var(--border);background:var(--card-2);color:var(--fg);font-size:.78rem;font-weight:600;text-decoration:none;transition:transform .15s ease,border-color .15s ease,background .15s ease}
.import-chip:hover{border-color:var(--accent);background:var(--accent-soft);transform:translateY(-1px)}
.cfg{border:1px solid var(--border);border-radius:15px;padding:14px;margin-bottom:12px;background:var(--card-2);transition:border-color .18s ease}
.cfg:hover{border-color:var(--accent)}
.cfg:last-child{margin-bottom:0}
.cfg .hd{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.cfg .title{font-weight:600;display:flex;align-items:center;flex-wrap:wrap;gap:6px}
.tag{font-size:.69rem;padding:2px 9px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-weight:700;letter-spacing:.02em}
.tabs{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:12px}
.tab{padding:7px 14px;border-radius:999px;border:1px solid var(--border);background:transparent;color:var(--fg);cursor:pointer;font:inherit;font-size:.82rem;font-weight:600;transition:all .16s ease}
.tab[aria-selected=true]{background:var(--accent-grad,var(--accent));color:var(--accent-fg);border-color:transparent;box-shadow:var(--glow,none)}
.apps{display:grid;grid-template-columns:repeat(auto-fill,minmax(195px,1fr));gap:10px}
.app{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:11px 13px;border:1px solid var(--border);border-radius:13px;background:var(--card-2);color:var(--fg);text-decoration:none;font-size:.86rem;font-weight:500;transition:border-color .16s ease,transform .16s ease}
.app:hover{border-color:var(--accent);transform:translateY(-1px)}
.app small{color:var(--muted);font-size:.74rem}
.hidden{display:none!important}
.foot{text-align:center;color:var(--muted);font-size:.78rem;margin-top:26px}
.foot a{color:inherit;text-decoration:underline;opacity:.85}
.toast{position:fixed;bottom:22px;inset-inline-end:22px;z-index:120;display:inline-flex;align-items:center;gap:8px;padding:10px 16px;border-radius:12px;border:1px solid var(--ok);background:var(--card);color:var(--ok);font-size:.84rem;font-weight:600;backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);box-shadow:0 12px 30px rgba(0,0,0,.35);opacity:0;transform:translateY(10px);pointer-events:none;transition:opacity .18s ease,transform .18s ease}
.toast.show{opacity:1;transform:translateY(0)}
.mobile-dock{display:none}
.qr-modal{position:fixed;inset:0;z-index:110;display:flex;align-items:center;justify-content:center;padding:18px;background:rgba(2,6,23,.72);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);opacity:0;pointer-events:none;transition:opacity .18s ease}
.qr-modal.open{opacity:1;pointer-events:auto}
.qr-dialog{background:var(--card);border:1px solid var(--border);border-radius:22px;padding:22px;max-width:340px;width:100%;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.45);transform:scale(.95);transition:transform .2s cubic-bezier(.2,.8,.2,1)}
.qr-modal.open .qr-dialog{transform:scale(1)}
.qr-dialog h3{margin:0 0 12px;font-size:.95rem;font-weight:700;word-break:break-word}
.qr-dialog .qr-big{width:232px;height:232px;margin:0 auto 14px;background:#fff;padding:10px;border-radius:16px}
.qr-dialog .qr-big svg{width:100%;height:100%;display:block}
[dir=rtl] .mono{direction:ltr;text-align:left}
@keyframes cardIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
@keyframes pulseDot{0%,100%{box-shadow:0 0 0 0 currentColor}50%{box-shadow:0 0 0 6px transparent}}
@keyframes shimmerBar{0%{transform:translateX(-100%)}60%,100%{transform:translateX(200%)}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important}}
@media (max-width:600px){.hero-grid{grid-template-columns:1fr}.ring-box{margin:4px auto 0}.qr{width:114px;height:114px}.wrap{padding:16px 12px calc(88px + env(safe-area-inset-bottom))}.mobile-dock{position:fixed;z-index:25;inset-inline:12px;bottom:calc(10px + env(safe-area-inset-bottom));display:flex;gap:8px;padding:8px;border:1px solid var(--border);border-radius:16px;background:var(--card);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);box-shadow:0 12px 32px rgba(0,0,0,.28)}.mobile-dock .btn{flex:1;min-height:42px;padding-inline:10px}.foot{margin-bottom:8px}}
`

func themeCSS(theme string) string {
	switch NormalizeTheme(theme) {
	case ThemeAuroraNeon:
		return `
body{--bg:#040714;--fg:#f0f9ff;--muted:#8aa2c8;--card:rgba(10,16,36,.78);--card-2:rgba(15,23,48,.78);--border:rgba(56,189,248,.24);--accent:#38bdf8;--accent-grad:linear-gradient(135deg,#06b6d4,#38bdf8,#a855f7);--accent-fg:#031224;--accent-soft:rgba(56,189,248,.14);--ok:#34d399;--warn:#fbbf24;--bad:#fb7185;--blur:blur(18px);--glow:0 0 24px rgba(56,189,248,.35);--ring-glow:drop-shadow(0 0 8px rgba(56,189,248,.7));--specular:linear-gradient(135deg,rgba(56,189,248,.45),rgba(168,85,247,.25),transparent 60%)}
.aurora-ribbon{position:absolute;width:140vw;height:44vh;left:-20vw;border-radius:50%;filter:blur(56px);opacity:.48;will-change:transform}
.aurora-ribbon.r1{top:-14vh;background:linear-gradient(90deg,#06b6d4,#22d3ee,#818cf8,#c084fc);animation:auroraWave1 16s ease-in-out infinite alternate}
.aurora-ribbon.r2{top:18vh;height:36vh;background:linear-gradient(90deg,#10b981,#0ea5e9,#ec4899);opacity:.3;animation:auroraWave2 21s ease-in-out infinite alternate}
.aurora-ribbon.r3{bottom:-18vh;background:linear-gradient(90deg,#6366f1,#06b6d4,#34d399);opacity:.26;animation:auroraWave1 24s ease-in-out infinite alternate-reverse}
@keyframes auroraWave1{0%{transform:translate3d(-6%,0,0) rotate(-4deg) scale(1)}100%{transform:translate3d(6%,8%,0) rotate(5deg) scale(1.12)}}
@keyframes auroraWave2{0%{transform:translate3d(5%,-4%,0) rotate(3deg) scale(1.05)}100%{transform:translate3d(-7%,6%,0) rotate(-5deg) scale(.96)}}
`
	case ThemeCyberGrid:
		return `
body{--bg:#04080d;--fg:#e2f8f5;--muted:#76a6a1;--card:rgba(7,16,24,.84);--card-2:rgba(10,22,32,.86);--border:rgba(16,185,129,.28);--accent:#10b981;--accent-grad:linear-gradient(135deg,#059669,#10b981,#2dd4bf);--accent-fg:#021c14;--accent-soft:rgba(16,185,129,.14);--ok:#34d399;--warn:#f59e0b;--bad:#f43f5e;--blur:blur(12px);--glow:0 0 22px rgba(16,185,129,.3);--ring-glow:drop-shadow(0 0 6px rgba(16,185,129,.65));--specular:linear-gradient(135deg,rgba(45,212,191,.38),transparent 55%)}
.cyber-plane{position:absolute;inset:-40% -25%;background-image:linear-gradient(rgba(16,185,129,.14) 1px,transparent 1px),linear-gradient(90deg,rgba(16,185,129,.14) 1px,transparent 1px);background-size:48px 48px;transform:perspective(560px) rotateX(62deg) translateY(0);transform-origin:center 68%;animation:gridScroll 14s linear infinite;mask-image:radial-gradient(ellipse at 50% 60%,#000 25%,transparent 76%);-webkit-mask-image:radial-gradient(ellipse at 50% 60%,#000 25%,transparent 76%);will-change:transform}
.cyber-radar{position:absolute;width:460px;height:460px;top:-140px;right:-110px;border-radius:50%;border:1px solid rgba(16,185,129,.22);background:conic-gradient(from 0deg,rgba(16,185,129,.26),transparent 26%);animation:radarSpin 9s linear infinite;opacity:.65;will-change:transform}
.cyber-radar::after{content:"";position:absolute;inset:24%;border-radius:50%;border:1px dashed rgba(45,212,191,.28)}
@keyframes gridScroll{0%{transform:perspective(560px) rotateX(62deg) translate3d(0,0,0)}100%{transform:perspective(560px) rotateX(62deg) translate3d(0,48px,0)}}
@keyframes radarSpin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}
`
	case ThemeMinimalPearl:
		return `
body{--bg:#f5f7fb;--fg:#0f172a;--muted:#64748b;--card:rgba(255,255,255,.82);--card-2:rgba(241,245,249,.86);--border:rgba(15,23,42,.09);--accent:#2563eb;--accent-grad:linear-gradient(135deg,#2563eb,#4f46e5);--accent-fg:#ffffff;--accent-soft:rgba(37,99,235,.09);--ok:#059669;--warn:#d97706;--bad:#dc2626;--blur:blur(22px);--card-shadow:0 12px 32px rgba(15,23,42,.07);--btn-hover-shadow:0 6px 18px rgba(37,99,235,.15);--ring-track:#e2e8f0;--specular:linear-gradient(135deg,rgba(255,255,255,.95),rgba(148,163,184,.18) 55%,transparent)}
.pearl-sheen{position:absolute;inset:-25%;background:radial-gradient(circle at 20% 20%,rgba(59,130,246,.16),transparent 42%),radial-gradient(circle at 80% 15%,rgba(99,102,241,.14),transparent 40%),radial-gradient(circle at 60% 85%,rgba(14,165,233,.13),transparent 45%);animation:pearlDrift 18s ease-in-out infinite alternate;will-change:transform}
@keyframes pearlDrift{0%{transform:translate3d(-3%,-2%,0) scale(1)}100%{transform:translate3d(4%,3%,0) scale(1.06)}}
`
	case ThemeObsidianGold:
		return `
body{--bg:#09090b;--fg:#faf8f2;--muted:#a8a29e;--card:rgba(20,19,22,.88);--card-2:rgba(28,26,30,.9);--border:rgba(212,175,55,.24);--accent:#d4af37;--accent-grad:linear-gradient(135deg,#b8860b,#e6c35c,#f5dc84);--accent-fg:#141004;--accent-soft:rgba(212,175,55,.13);--ok:#34d399;--warn:#f59e0b;--bad:#f87171;--blur:blur(16px);--glow:0 0 24px rgba(212,175,55,.26);--ring-glow:drop-shadow(0 0 6px rgba(212,175,55,.55));--specular:linear-gradient(135deg,rgba(245,220,132,.42),rgba(212,175,55,.1) 45%,transparent 70%)}
.gold-halo{position:absolute;width:68vw;height:68vw;max-width:760px;max-height:760px;border-radius:50%;filter:blur(75px);will-change:transform}
.gold-halo.g1{top:-28%;left:-16%;background:radial-gradient(circle,rgba(212,175,55,.22),transparent 65%);animation:goldFloat 19s ease-in-out infinite alternate}
.gold-halo.g2{bottom:-30%;right:-15%;background:radial-gradient(circle,rgba(184,134,11,.2),transparent 65%);animation:goldFloat 23s ease-in-out infinite alternate-reverse}
.gold-beam{position:absolute;inset:-20%;background:linear-gradient(115deg,transparent 42%,rgba(245,220,132,.07) 50%,transparent 58%);animation:goldSweep 11s ease-in-out infinite;will-change:transform}
@keyframes goldFloat{0%{transform:translate3d(0,0,0) scale(1)}100%{transform:translate3d(4%,5%,0) scale(1.1)}}
@keyframes goldSweep{0%{transform:translate3d(-35%,0,0)}100%{transform:translate3d(35%,0,0)}}
`
	case ThemeSunsetWave:
		return `
body{--bg:#160b24;--fg:#fff5f7;--muted:#d6b8d8;--card:rgba(36,18,56,.68);--card-2:rgba(50,24,74,.62);--border:rgba(251,146,60,.28);--accent:#fb7185;--accent-grad:linear-gradient(135deg,#f97316,#fb7185,#c084fc);--accent-fg:#1a0714;--accent-soft:rgba(251,113,133,.16);--ok:#34d399;--warn:#fbbf24;--bad:#fda4af;--blur:blur(18px);--glow:0 0 26px rgba(251,113,133,.32);--ring-glow:drop-shadow(0 0 8px rgba(251,113,133,.6));--specular:linear-gradient(135deg,rgba(253,186,116,.42),rgba(192,132,252,.25) 55%,transparent)}
.sunset-sky{position:absolute;inset:0;background:radial-gradient(circle at 80% 10%,rgba(249,115,22,.34),transparent 46%),radial-gradient(circle at 18% 22%,rgba(236,72,153,.3),transparent 50%),radial-gradient(circle at 50% 90%,rgba(124,58,237,.36),transparent 58%)}
.wave-svg{position:absolute;left:-10%;width:120%;height:220px;will-change:transform}
.wave-svg.top-w{top:-40px;opacity:.26;transform:rotate(180deg);animation:waveSlide 15s ease-in-out infinite alternate}
.wave-svg.bot-w{bottom:-24px;opacity:.42;animation:waveSlide 13s ease-in-out infinite alternate-reverse}
@keyframes waveSlide{0%{transform:translate3d(-4%,0,0)}100%{transform:translate3d(4%,0,0)}}
`
	default:
		return `
body{--bg:#060c18;--fg:#f4f8ff;--muted:#9fb2cc;--card:rgba(255,255,255,.075);--card-2:rgba(255,255,255,.055);--border:rgba(255,255,255,.16);--accent:#38bdf8;--accent-grad:linear-gradient(135deg,#38bdf8,#6366f1,#34d399);--accent-fg:#031322;--accent-soft:rgba(56,189,248,.16);--ok:#34d399;--warn:#fbbf24;--bad:#fb7185;--blur:blur(26px) saturate(160%);--card-shadow:0 18px 48px rgba(2,6,23,.45);--glow:0 8px 28px rgba(56,189,248,.32);--ring-glow:drop-shadow(0 0 8px rgba(56,189,248,.6));--specular:linear-gradient(135deg,rgba(255,255,255,.45),rgba(255,255,255,.08) 45%,transparent 72%)}
.orb{position:absolute;border-radius:50%;filter:blur(70px);opacity:.55;will-change:transform}
.orb.o1{width:460px;height:460px;top:-120px;left:-100px;background:radial-gradient(circle,#0ea5e9,transparent 70%);animation:orbFloat1 18s ease-in-out infinite alternate}
.orb.o2{width:520px;height:520px;top:24%;right:-140px;background:radial-gradient(circle,#6366f1,transparent 70%);animation:orbFloat2 22s ease-in-out infinite alternate}
.orb.o3{width:420px;height:420px;bottom:-120px;left:22%;background:radial-gradient(circle,#10b981,transparent 70%);opacity:.42;animation:orbFloat1 20s ease-in-out infinite alternate-reverse}
@keyframes orbFloat1{0%{transform:translate3d(0,0,0) scale(1)}100%{transform:translate3d(48px,32px,0) scale(1.12)}}
@keyframes orbFloat2{0%{transform:translate3d(0,0,0) scale(1.05)}100%{transform:translate3d(-52px,40px,0) scale(.94)}}
`
	}
}

func themeBackdropHTML(theme string) string {
	switch NormalizeTheme(theme) {
	case ThemeAuroraNeon:
		return `<div class="bg-stage" aria-hidden="true"><div class="aurora-ribbon r1"></div><div class="aurora-ribbon r2"></div><div class="aurora-ribbon r3"></div></div>`
	case ThemeCyberGrid:
		return `<div class="bg-stage" aria-hidden="true"><div class="cyber-plane"></div><div class="cyber-radar"></div></div>`
	case ThemeMinimalPearl:
		return `<div class="bg-stage" aria-hidden="true"><div class="pearl-sheen"></div></div>`
	case ThemeObsidianGold:
		return `<div class="bg-stage" aria-hidden="true"><div class="gold-halo g1"></div><div class="gold-halo g2"></div><div class="gold-beam"></div></div>`
	case ThemeSunsetWave:
		return `<div class="bg-stage" aria-hidden="true"><div class="sunset-sky"></div><svg class="wave-svg top-w" viewBox="0 0 1440 220" preserveAspectRatio="none"><path fill="#f97316" d="M0,128L80,144C160,160,320,192,480,176C640,160,800,96,960,90.7C1120,85,1280,139,1360,165.3L1440,192L1440,220L0,220Z"/></svg><svg class="wave-svg bot-w" viewBox="0 0 1440 220" preserveAspectRatio="none"><path fill="#fb7185" fill-opacity="0.65" d="M0,96L60,117.3C120,139,240,181,360,176C480,171,600,117,720,101.3C840,85,960,107,1080,133.3C1200,160,1320,192,1380,208L1440,224L1440,220L0,220Z"/><path fill="#a855f7" fill-opacity="0.5" d="M0,160L90,144C180,128,360,96,540,112C720,128,900,192,1080,197.3C1260,203,1350,149,1440,122.7L1440,220L0,220Z"/></svg></div>`
	default:
		return `<div class="bg-stage" aria-hidden="true"><div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div></div>`
	}
}

const pageJS = `
(function(){
var FA={
"status.active":"فعال","status.on_hold":"در انتظار (از اولین اتصال شروع می‌شود)","status.expired":"منقضی شده","status.depleted":"ترافیک تمام شده","status.disabled":"غیرفعال",
"kpi.total":"ترافیک کل","kpi.used":"مصرف شده","kpi.remaining":"باقی‌مانده","kpi.days":"زمان باقی‌مانده","kpi.devices":"محدودیت دستگاه",
"sub.title":"لینک اشتراک","sub.hint":"این لینک را در برنامه‌ی VPN خود وارد کنید یا کد QR را اسکن کنید.","copy":"کپی","copied":"کپی شد","download":"دانلود","qr":"کد QR","open":"باز کردن","close":"بستن",
"configs.title":"همه‌ی کانفیگ‌ها","apps.title":"دانلود برنامه‌ها","import.title":"ورود سریع با یک کلیک","support":"پشتیبانی","unlimited":"نامحدود","inactive":"این اشتراک فعال نیست و کانفیگ‌ها نمایش داده نمی‌شوند.","onhold.note":"زمان اشتراک با اولین اتصال شروع می‌شود.","days":"روز","lang":"English","used_label":"مصرف شده","expires_in":"باقی‌مانده:","expired_now":"منقضی شده","sub_qr":"کد QR اشتراک","copy_sub":"کپی لینک اشتراک"
};
var RU={
"status.active":"Активна","status.on_hold":"Ожидание (начнется при первом подключении)","status.expired":"Истекла","status.depleted":"Лимит трафика исчерпан","status.disabled":"Отключена",
"kpi.total":"Всего трафика","kpi.used":"Использовано","kpi.remaining":"Осталось трафика","kpi.days":"Осталось дней","kpi.devices":"Лимит устройств",
"sub.title":"Ссылка подписки","sub.hint":"Добавьте эту ссылку в VPN-приложение или отсканируйте QR-код.","copy":"Копировать","copied":"Скопировано","download":"Скачать","qr":"QR-код","open":"Открыть","close":"Закрыть",
"configs.title":"Все конфигурации","apps.title":"Скачать приложения","import.title":"Импорт в один клик","support":"Поддержка","unlimited":"Без ограничений","inactive":"Подписка неактивна, конфигурации скрыты.","onhold.note":"Срок подписки начнется при первом подключении.","days":"дн.","lang":"中文","used_label":"Использовано","expires_in":"Осталось:","expired_now":"Истекла","sub_qr":"QR-код подписки","copy_sub":"Копировать ссылку"
};
var ZH={
"status.active":"正常","status.on_hold":"待启用（首次连接后开始）","status.expired":"已过期","status.depleted":"流量已用完","status.disabled":"已禁用",
"kpi.total":"总流量","kpi.used":"已用流量","kpi.remaining":"剩余流量","kpi.days":"剩余天数","kpi.devices":"设备限制",
"sub.title":"订阅链接","sub.hint":"将此链接导入 VPN 应用，或扫描二维码。","copy":"复制","copied":"已复制","download":"下载","qr":"二维码","open":"打开","close":"关闭",
"configs.title":"所有配置","apps.title":"下载应用","import.title":"一键导入","support":"支持","unlimited":"无限制","inactive":"此订阅未激活，配置已隐藏。","onhold.note":"订阅时长将在首次连接后开始。","days":"天","lang":"EN","used_label":"已使用","expires_in":"剩余：","expired_now":"已过期","sub_qr":"订阅二维码","copy_sub":"复制订阅链接"
};
var savedLang=null;
try{savedLang=localStorage.getItem("mg_sub_lang");}catch(e){}
var browserLang=(navigator.language||"").toLowerCase();
var forcedLang=document.body.getAttribute("data-lang");
var lang=(forcedLang==="fa"||forcedLang==="ru"||forcedLang==="zh"||forcedLang==="en")?forcedLang:(savedLang==="fa"||savedLang==="ru"||savedLang==="zh"||savedLang==="en")?savedLang:(browserLang.indexOf("fa")===0?"fa":browserLang.indexOf("ru")===0?"ru":browserLang.indexOf("zh")===0?"zh":"en");
function tr(k,fallback){var dict=lang==="fa"?FA:lang==="ru"?RU:lang==="zh"?ZH:null;return (dict&&dict[k])?dict[k]:fallback;}
function applyLang(){
var rtl=lang==="fa";
document.documentElement.lang=lang;
document.documentElement.dir=rtl?"rtl":"ltr";
document.querySelectorAll("[data-i18n]").forEach(function(el){
if(!el.hasAttribute("data-en")){el.setAttribute("data-en",el.textContent);}
var k=el.getAttribute("data-i18n");
el.textContent=tr(k,el.getAttribute("data-en"));
});
updateCountdown();
}
var langBtn=document.getElementById("lang-toggle");
if(langBtn){
langBtn.addEventListener("click",function(){var langs=["en","fa","ru","zh"];lang=langs[(langs.indexOf(lang)+1)%langs.length];try{localStorage.setItem("mg_sub_lang",lang);}catch(e){}applyLang();});
}
var mobileApps=document.getElementById("mobile-apps");
if(mobileApps){mobileApps.addEventListener("click",function(){var target=document.getElementById("download-apps");if(target){target.scrollIntoView({behavior:"smooth",block:"start"});}});}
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
