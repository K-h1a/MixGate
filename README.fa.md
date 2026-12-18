# MixGate (میکس‌گیت)

[![Release](https://img.shields.io/github/v/release/Mrzinex/MixGate?style=flat-square&color=007aff)](https://github.com/Mrzinex/MixGate/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Mrzinex/MixGate?style=flat-square&color=00add8)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-34c759.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Mrzinex/MixGate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml)

[English](README.md) | **فارسی (Persian)**

**میکس‌گیت نسخه v0.4.0** یک پنل متن‌باز مدیریت VPN چندسروره و تانل چندموتوره (ایران به خارج) است که با Go و React ساخته شده است. میکس‌گیت **WireGuard و AmneziaWG بومی کرنل لینوکس**، پشتیبانی کامل از **Xray-core**، پروکسی **MTProto v2**، پروتکل‌های کلاسیک VPN و **۴ موتور تانل مدیریت‌شده** (`Native Pure-Go`، باینری رسمی `Musixal/Backhaul`، `rathole-org/rathole` و `go-gost/gost` نسخه ۳) را با امنیت mTLS بدون شل (Zero-Shell) و رابط کاربری دو‌زبانه **Apple Liquid Glass** (راست‌به‌چپ فارسی و چپ‌به‌راست انگلیسی) یکپارچه می‌کند.

---

## تازه‌های نسخه v0.4.0

- **۴ موتور تانل مدیریت‌شده:** انتخاب بین موتور داخلی **Native Pure-Go** (۱۲ ترنسپورت: `tcp`، `tcpmux`، `stealth`، `ws`، `wsmux`، `wss`، `wssmux`، `udp`، `udp_kcp`، `udp_quic`، `icmp` و `direct`) یا نصب خودکار باینری‌های رسمی **`Backhaul`**، **`Rathole`** و **`GOST v3`** مستقیماً از GitHub Releases در کد خالص Go بدون اجرای شل.
- **همگام‌سازی فوری دوطرفه و عیب‌یابی زنده تانل:** هرگونه ایجاد، ویرایش یا فعال/غیرفعال‌سازی تانل بلافاصله به هر دو سرور ایران (`mixel`) و خارج (`node_mix`) ارسال می‌شود؛ حالت پیش‌فرض روی `tcpmux` پایدار قرار گرفته (با `carry_udp` برای WireGuard/AmneziaWG/Hysteria2)، پورت‌های موردنیاز فایروال ایران نمایش داده می‌شود و خطای سرور ایران و سرور خارج به‌صورت جداگانه گزارش می‌شود.
- **انتشار خودکار تغییرات Inbound روی کلاینت‌های موجود:** ویرایش پورت، SNI، shortId، flow، MTU یا ساب‌نت هر Inbound بلافاصله روی کلاینت‌های متصل، Managed Hostها، تانل‌های مرتبط، لینک سابسکریپشن (`/sub/:token`) و هر دو ایجنت `node_mix` و `mixel` اعمال می‌شود.
- **تفکیک بخش تانل‌ها از نودها:** بخش مستقل **تانل‌ها** (`/tunnels` شامل تب‌های تانل‌ها، سرورهای ایران و موتورهای تانل) جدا از بخش **نودها** (`/nodes` شامل نودهای VPN و پنل‌های متصل).
- **بازطراحی رابط کاربری Apple Liquid Glass:** سطوح شیشه‌ای شفاف در حالت تاریک و روشن، رنگ اصلی Apple System Blue، سایدبار شناور دسته‌بندی‌شده، کنترل‌های کپسولی و پشتیبانی کامل فارسی (RTL).
- **مستندات کامل OpenAPI 3.1 و راهنماهای مخزن:** پوشش ۱۰۰٪ مسیرهای API پنل و Bot API v1 همراه با تستر زنده در صفحه مستندات API.

---

## ماتریس امکانات

| بخش | قابلیت‌ها |
| :--- | :--- |
| **موتورهای VPN (`node_mix`)** | **WireGuard** و **AmneziaWG** در فضای کرنل لینوکس، **Xray-core** (`VLESS`، `VMess`، `Trojan`، `Shadowsocks 2022/AEAD`، `Hysteria2`، `SOCKS5`، `HTTP`، `Dokodemo-door`، `REALITY` + محافظ ضدسوءاستفاده)، **MTProto v2** (`mtg/v2` با Fake-TLS و `ad_tag`) و VPN کلاسیک (`OpenVPN` / `L2TP` / `IKEv2`). |
| **موتورهای تانل (`mixel` <-> `node_mix`)** | **Native Pure-Go** (۱۲ ترنسپورت، `carry_tcp` / `carry_udp`، پریست‌های سرعت، سقف ترافیک، فال‌بک خودکار)، **Backhaul**، **Rathole** (TCP / Noise X25519 / TLS / WebSocket) و **GOST v3** (`relay+tcp/tls/ws/wss/mwss/kcp/quic/grpc/h2`). |
| **کلاینت‌ها و سابسکریپشن** | کلاینت چند-Inbound، گروه‌بندی، جستجوی هوشمند، عملیات گروهی، حالت On-Hold، محدودیت دستگاه و سرور سابسکریپشن اختصاصی با QR کد و لینک مستقیم اپلیکیشن‌ها. |
| **مسیریابی و فدراسیون** | Outboundهای `WARP`، `WireGuard`، `VLESS` و `VMess` با مسیریابی ایزوله برای هر Inbound و اتصال چندپنلی به **MixGate** و **`3x-ui`**. |
| **مرکز مهاجرت (Migration)** | پیش‌نمایش و انتقال مستقیم دیتابیس از **`3x-ui`**، **`PasarGuard`**، **`Marzban`** و **`Hiddify`**. |
| **دیتابیس و بکاپ** | **SQLite WAL** (پیش‌فرض) یا **PostgreSQL**، بکاپ رمزنگاری‌شده `.mgbak` و **بکاپ شبانه خودکار تلگرام**. |
| **امنیت** | ایجنت‌های Zero-Shell (بدون `sh -c`)، احراز هویت دوطرفه mTLS 1.3، توکن نصب یک‌بارمصرف ۱۰ دقیقه‌ای، هش `Argon2id`، رمزنگاری `AES-256-GCM`، محافظت CSRF، ورود دو مرحله‌ای TOTP و سهمیه‌بندی نمایندگان فروش. |

---

## نصب سریع

### نصب تک‌خطی روی لینوکس (پیشنهادی)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

در طول نصب می‌توانید پورت پنل و پورت سابسکریپشن را وارد کنید یا با زدن `Enter` پورت‌های تصادفی و آزاد در بازه `10000-60000` انتخاب شوند.

### نصب با Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd MixGate
docker compose up -d
docker compose logs -f mixgate
```

در اولین اجرا، اطلاعات ورود Super-Admin و آدرس مخفی پنل در خروجی لاگ چاپ می‌شود.

---

## راهنماهای مستندات (`docs/`)

- [معماری و امنیت (`docs/architecture.md`)](docs/architecture.md)
- [راهنمای کامل تانل‌های چهارموتوره (`docs/tunnels.md`)](docs/tunnels.md)
- [اینباندها، کلاینت‌ها و سرور سابسکریپشن (`docs/inbounds-and-clients.md`)](docs/inbounds-and-clients.md)
- [راهنمای مهاجرت از 3x-ui، PasarGuard، Marzban و Hiddify (`docs/migration.md`)](docs/migration.md)
- [منوهای خط فرمان CLI و عملیات نگهداری (`docs/cli-and-ops.md`)](docs/cli-and-ops.md)
- [مستندات API عمومی ربات و وب‌هوک‌ها (`docs/api.md`)](docs/api.md)

---

## امنیت و مجوز

- گزارش آسیب‌پذیری‌های امنیتی: [SECURITY.md](SECURITY.md)
- راهنمای مشارکت: [CONTRIBUTING.md](CONTRIBUTING.md)
- منتشرشده تحت مجوز [MIT](LICENSE).
