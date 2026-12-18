# MixGate (میکس‌گیت)

[![Release](https://img.shields.io/github/v/release/Mrzinex/MixGate?style=flat-square&color=0ea5e9)](https://github.com/Mrzinex/MixGate/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Mrzinex/MixGate?style=flat-square&color=00add8)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Mrzinex/MixGate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml)

[English](README.md) | **فارسی (Persian)**

**MixGate** یک پنل مدیریت VPN چندسروره با معماری چهارموتوره (Quad-Engine) و تانل خودکار است که با Go و React ساخته شده است — شامل WireGuard و AmneziaWG بومی کرنل لینوکس، پشتیبانی کامل از Xray-core، پروکسی MTProto Fake-TLS با تگ اسپانسر تلگرام، پروتکل‌های کلاسیک VPN، تانل اختیاری ایران به خارج (`mixel`) و اتصال چندپنلی با امنیت mTLS بدون شل (Zero-Shell).

---

## امکانات کلیدی

| قابلیت | توضیحات |
| :--- | :--- |
| **موتور A — WireGuard و AmneziaWG کرنل لینوکس** | اجرای مستقیم در فضای کرنل لینوکس (`wgctrl-go` و `netlink`) برای بیشترین سرعت و کمترین پینگ. |
| **موتور B — هسته Xray-core** | پشتیبانی کامل در سطح `3x-ui` از پروتکل‌های `VLESS`، `VMess`، `Trojan`، `Shadowsocks`، `Hysteria2`، `SOCKS5` و `HTTP` با ترنسپورت‌های `TCP`، `XHTTP`، `WS`، `gRPC`، `HTTPUpgrade` و `REALITY`. |
| **موتور C — MTProto v2 Fake-TLS** | پروکسی داخلی تلگرام با پشتیبانی از کلیدهای `ee...`، دامنه فیک و تگ کانال اسپانسر (`ad_tag`). |
| **موتور D — VPN کلاسیک** | مدیریت `L2TP/IPsec`، `IKEv2` و `OpenVPN` همراه با خروجی خودکار فایل `.ovpn`. |
| **تانل خودکار اختیاری (`mixel`)** | ایجنت سبک مخصوص سرور ایران با حالت‌های UDP مستقیم/معکوس و TCP-Mux/FakeTCP و گزارش زنده پینگ (RTT) و پکت‌لاس. |
| **فدراسیون چندپنلی** | اتصال به پنل‌های دیگر **MixGate** (با سطح دسترسی کنترل‌شده) و پنل‌های **`MHSanaei/3x-ui`** و ترکیب آن‌ها در یک لینک سابسکریپشن واحد. |
| **مدیریت هاست‌ها (Managed Hosts)** | تعریف آدرس‌های اتصال دلخواه برای تانل ایران، CDN و دامنه‌های اختصاصی با تنظیمات SNI، Host و ALPN. |
| **مسیریابی ایزوله و WARP** | تعریف Outboundهای `WireGuard`، `WARP`، `VMess` و `VLESS` با اعمال کاملاً ایزوله روی هر Inbound بدون تداخل با سایر سرویس‌ها. |
| **چند ادمین (نمایندگی فروش)** | مسیر ورود اختصاصی برای هر نماینده، محدودیت ترافیک، زمان و تعداد کاربر (`0` = نامحدود) و جداسازی کامل دسترسی‌ها. |
| **سرور سابسکریپشن اختصاصی** | اجرا روی پورت جداگانه با تم‌های مختلف، QR کد، لینک دانلود اپلیکیشن‌ها و بازگشت خودکار به دامنه اصلی در صورت خالی بودن دامنه ساب. |
| **API عمومی ربات و تلگرام** | مستندات داخلی OpenAPI 3.1، وب‌هوک‌های امضاشده، گزارش روزانه تلگرام و بکاپ رمزنگاری‌شده خودکار. |
| **امنیت mTLS بدون شل** | احراز هویت دوطرفه mTLS، توکن نصب یک‌بارمصرف ۱۰ دقیقه‌ای، رمزنگاری `AES-256-GCM` دیتابیس، هش `Argon2id`، محافظت CSRF و قفل IP در برابر بروت‌فورس. |

---

## نصب سریع

### نصب تک‌خطی روی لینوکس (پیشنهادی)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

در طول نصب، پورت پنل و پورت لینک سابسکریپشن پرسیده می‌شود. با زدن کلید `Enter` پورت‌های آزاد و تصادفی در بازه `10000-60000` به‌صورت خودکار انتخاب می‌شوند.

### نصب با Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd mixgate
docker compose up -d
docker compose logs -f mixgate
```

---

## منوهای مدیریت خط فرمان (CLI)

### منوی سرور اصلی (`mix` یا `mixgate`)

1. `Install / Update` — نصب یا به‌روزرسانی پنل
2. `Change Installed Version` — تغییر نسخه نصب‌شده
3. `Change Panel Port` — تغییر پورت پنل
4. `Change Sub Link Port` — تغییر پورت سابسکریپشن
5. `Obtain SSL Certificate for Panel Domain` — دریافت گواهی SSL
6. `Set Panel Domain` — تنظیم دامنه پنل (همگام با تنظیمات وب)
7. `Set Sub Link Domain` — تنظیم دامنه سابسکریپشن (همگام با تنظیمات وب)
8. `Start / Stop Panel` — شروع یا توقف سرویس پنل
9. `Debugger` — عیب‌یابی، بررسی دیتابیس، پورت‌ها و لاگ‌ها
10. `Uninstall Panel` — حذف کامل پنل

### منوی سرور نود (`node_mix`)

1. `Update & Sync with Master Panel Version` — همگام‌سازی نسخه با سرور اصلی
2. `Start / Stop Node Agent` — شروع یا توقف ایجنت نود
3. `Troubleshoot / Diagnostics` — عیب‌یابی و بررسی اتصال mTLS، کرنل WireGuard و Xray
4. `Uninstall Node Agent` — حذف ایجنت نود

### منوی سرور تانل ایران (`mixel`)

1. `Update & Sync with Master Panel Version` — همگام‌سازی نسخه با سرور اصلی
2. `View Active Tunnels & Latency` — نمایش تانل‌های فعال، پینگ و پکت‌لاس
3. `Troubleshoot / Diagnostics` — عیب‌یابی و بررسی بافرهای شبکه و لاگ‌ها
4. `Uninstall Tunnel Agent` — حذف ایجنت تانل

---

## امنیت و مشارکت

- برای گزارش آسیب‌پذیری‌های امنیتی لطفاً فایل [SECURITY.md](SECURITY.md) را مطالعه کنید.
- برای مشارکت در توسعه، راهنمای [CONTRIBUTING.md](CONTRIBUTING.md) را ببینید.
- منتشرشده تحت مجوز [MIT](LICENSE).
