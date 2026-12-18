# MixGate

[English](README.md) · [فارسی](README.fa.md)

پنل متن‌باز مدیریت VPN و تانل چندسروره با زبان Go و رابط کاربری React.

MixGate امکان مدیریت همزمان وایرگارد کرنل لینوکس، AmneziaWG، هسته Xray و پروکسی MTProto را روی چند سرور مختلف فراهم می‌کند و برای اتصال سرورهای رله (ایران) به سرورهای خارج، چند موتور تانل آماده و یکپارچه در اختیار می‌گذارد.

## امکانات اصلی

- **مدیریت چندنوده‌ای امن:** اتصال سرورهای VPN (`node_mix`) و سرورهای رله (`mixel`) با mTLS و بدون نیاز به اجرای دستورات Shell روی نودها.
- **پروتکل‌های پشتیبانی‌شده:** WireGuard و AmneziaWG در سطح کرنل لینوکس، Xray-core (شامل VLESS، VMess، Trojan، Shadowsocks، Hysteria2 و Reality)، پروکسی تلگرام MTProto (`mtg/v2`) و VPNهای کلاسیک.
- **موتورهای تانل:** پشتیبانی از موتور بومی Go (شامل TCP، TCP-Mux، WS/WSS، KCP، QUIC و...) در کنار دانلود و مدیریت خودکار باینری رسمی **Backhaul**، **Rathole** و **GOST v3**.
- **مدیریت کلاینت و ساب‌لینک:** اتصال چند اینباند از سرورهای مختلف به یک کاربر با حجم و تاریخ انقضای مشترک، گروه‌بندی، ویرایش گروهی و سرور ساب‌اسکریپشن اختصاصی.
- **مهاجرت از پنل‌های دیگر:** انتقال اینباندها و کاربران از `3x-ui`، `Marzban`، `PasarGuard` و `Hiddify`.
- **دیتابیس و بکاپ:** انتخاب بین SQLite (پیش‌فرض) یا PostgreSQL برای تعداد کاربر بالا، بکاپ رمزنگاری‌شده و ارسال خودکار بکاپ شبانه به تلگرام.

## نصب سریع (لینوکس)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Mrzinex/MixGate/main/scripts/install.sh)
```

در طول نصب می‌توانید پورت پنل و ساب‌لینک، نوع دیتابیس و اضافه شدن خودکار همین سرور به‌عنوان اولین نود را مشخص کنید. پس از نصب، با دستور `mix` در ترمینال به منوی مدیریت دسترسی دارید.

## نصب با Docker Compose

```bash
git clone https://github.com/Mrzinex/MixGate.git
cd MixGate
docker compose up -d
docker compose logs -f mixgate
```

مشخصات ورود اولیه و آدرس مخفی پنل در اولین اجرا در لاگ کانتینر چاپ می‌شود.

## مستندات

- [معماری و امنیت](docs/architecture.md)
- [راهنمای تانل‌ها و موتورها](docs/tunnels.md)
- [اینباندها، کلاینت‌ها و ساب‌لینک](docs/inbounds-and-clients.md)
- [مهاجرت از پنل‌های دیگر](docs/migration.md)
- [منوی ترمینال و عملیات](docs/cli-and-ops.md)
- [API و وب‌هوک‌ها](docs/api.md)

## لایسنس

منتشرشده تحت لایسنس [MIT](LICENSE).
