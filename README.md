# Rootless Shield 🛡

[English](#english) | [فارسی](#persian)

---

<a id="english"></a>
## English

A user-space anti-flood / anti-attack shield for small servers — **no root, no iptables, no fail2ban, no systemd required**.

### The problem

On hosts like Altare (proot containers), shared hosting or locked-down containers you cannot use kernel firewalls: there is no `CAP_NET_ADMIN`, so `iptables` and `fail2ban` simply do not work. But your web apps still get flooded, scanned and brute-forced.

### How it works

1. `shield.py` tails your web access logs (nginx / Apache combined format).
2. It counts requests per IP in a sliding window and spots three attack patterns:
   - **Flood** — too many requests in a short window (default: >100 in 10s)
   - **Scanner** — too many 404s, i.e. someone probing for `/wp-admin`, `/.env`, … (default: >30 in 10s)
   - **Brute force** — too many failed logins, i.e. 401/403 (default: >10 in 10s)
3. Offending IPs go into a blocklist file (`blocklist.json`).
4. Your app checks that file on every request (see `shield_middleware.py`) and answers **429** to blocked IPs. No root, no firewall, no restart — the blocklist is re-read whenever it changes.

Blocks expire automatically (default: 10 minutes). Whitelisted IPs are never blocked. Optional Telegram alerts tell you when a block happens.

### Quick start

```bash
cp config.example.json config.json
# edit config.json: set "logs" to your access log paths
python3 shield.py
```

Or try the demo (no server needed):

```bash
python3 examples/make_flood_log.py
python3 shield.py --once --config examples/demo-config.json
python3 shield.py --check 203.0.113.77 --config examples/demo-config.json
```

Expected demo result: exactly 3 IPs blocked — the flooder (`203.0.113.77`), the scanner (`203.0.113.99`) and the brute-forcer (`203.0.113.55`). Normal users (`198.51.100.x`) are never blocked.

### Protect your app

Copy `shield_middleware.py` next to your app and check every request:

**Plain WSGI**

```python
from shield_middleware import is_blocked, block_response

def app(environ, start_response):
    ip = environ.get("REMOTE_ADDR", "")
    if is_blocked(ip, "blocklist.json"):
        status, headers, body = block_response()
        start_response(status, headers)
        return [body]
    ...
```

**Flask**

```python
from flask import request, abort
from shield_middleware import is_blocked

@app.before_request
def _shield():
    if is_blocked(request.remote_addr, "blocklist.json"):
        abort(429)
```

**FastAPI / Starlette** — see the examples in `shield_middleware.py`.

### Config (`config.json`)

| Key | Default | What it does |
|---|---|---|
| `logs` | `["access.log"]` | Access logs to tail |
| `log_format` | `"auto"` | `"combined"` (nginx/Apache) or `"simple"` |
| `window_seconds` | `10` | Sliding window for counting |
| `max_requests` | `100` | Flood threshold per window |
| `max_404` | `30` | Scanner threshold per window |
| `max_auth_fail` | `10` | Brute-force threshold per window |
| `block_seconds` | `600` | Block duration (0 = forever) |
| `whitelist` | `["127.0.0.1", "::1"]` | Never blocked |
| `blocklist_path` | `"blocklist.json"` | Where blocks are written |
| `telegram.bot_token` / `telegram.chat_id` | `""` | Optional block alerts |
| `alert_cooldown_seconds` | `300` | Min seconds between alerts per IP |

### Commands

```bash
python3 shield.py                        # run forever (Ctrl+C to stop)
python3 shield.py --once                 # scan logs once and exit
python3 shield.py --check 1.2.3.4       # is this IP blocked?
python3 shield.py --config my.json       # use another config
```

### Honest limits

- This is **application-level** blocking. It stops floods, scanners and brute force that reach your app's logs. It cannot stop a volumetric flood that saturates your network pipe before traffic reaches you — for that you still need upstream protection (Cloudflare, your host's DDoS mitigation).
- It only sees what your logs see. If a request never reaches your access log (e.g. dropped by a proxy), the shield cannot count it.
- Keep `block_seconds` short and thresholds sane, or a shared IP (e.g. a CGNAT exit, a VPN gateway) can lock out real users.

### Tests

```bash
python3 test_shield.py   # 15 tests, stdlib only
```

### Layout

```
shield.py               # the daemon: tail logs, detect, block, alert
shield_middleware.py    # the app side: is_blocked() for WSGI/Flask/FastAPI
config.example.json     # copy to config.json and edit
test_shield.py          # unit + demo end-to-end tests
examples/
  make_flood_log.py     # generates a demo access log (flood + scanner + brute force)
  demo-config.json      # config for the demo
```

### Requirements

Python 3.10+, stdlib only — no pip packages.

---

<a id="persian"></a>
## فارسی

یه شیلد ضدحمله‌ی کاربر-فضا (user-space) برای سرورهای کوچیک — **بدون root، بدون iptables، بدون fail2ban، بدون systemd**.

### مشکل چیه؟

روی هاست‌هایی مثل Altare (کانتینر proot)، هاست اشتراکی یا کانتینرهای قفل‌شده نمی‌تونی از فایروال کرنل استفاده کنی: دسترسی `CAP_NET_ADMIN` نیست، پس `iptables` و `fail2ban` اصلاً کار نمی‌کنن. ولی وب‌اپ‌هات همچنان زیر سیل درخواست، اسکن و حمله‌ی brute-force می‌رن.

### چطور کار می‌کنه؟

1. `shield.py` لاگ دسترسی وب رو دنبال می‌کنه (فرمت combined ان‌جینکس / آپاچی).
2. درخواست‌ها رو به‌ازای هر آی‌پی تو یه پنجره‌ی زمانی می‌شمره و سه الگوی حمله رو پیدا می‌کنه:
   - **سیل (Flood)** — درخواست زیاد تو زمان کوتاه (پیش‌فرض: بیشتر از ۱۰۰ تا تو ۱۰ ثانیه)
   - **اسکنر** — ۴۰۴ زیاد، یعنی یکی دنبال `/wp-admin` و `/.env` می‌گرده (پیش‌فرض: بیشتر از ۳۰ تا تو ۱۰ ثانیه)
   - **Brute force** — لاگین ناموفق زیاد، یعنی 401/403 (پیش‌فرض: بیشتر از ۱۰ تا تو ۱۰ ثانیه)
3. آی‌پی‌های مهاجم تو یه فایل بلاک‌لیست (`blocklist.json`) نوشته می‌شن.
4. اپ تو با هر درخواست اون فایل رو چک می‌کنه (`shield_middleware.py`) و به آی‌پی‌های بلاک‌شده **429** می‌ده. بدون root، بدون فایروال، بدون ری‌استارت — بلاک‌لیست هر وقت عوض بشه دوباره خونده می‌شه.

بلاک‌ها خودکار منقضی می‌شن (پیش‌فرض: ۱۰ دقیقه). آی‌پی‌های وایت‌لیست هیچ‌وقت بلاک نمی‌شن. هشدار تلگرام (اختیاری) موقع بلاک بهت خبر می‌ده.

### شروع سریع

```bash
cp config.example.json config.json
# تو config.json مسیر لاگ‌هات رو بذار
python3 shield.py
```

یا دمو رو امتحان کن (بدون سرور):

```bash
python3 examples/make_flood_log.py
python3 shield.py --once --config examples/demo-config.json
python3 shield.py --check 203.0.113.77 --config examples/demo-config.json
```

نتیجه‌ی دمو: دقیقاً ۳ آی‌پی بلاک می‌شن — سیل‌زننده (`203.0.113.77`)، اسکنر (`203.0.113.99`) و brute-forcer (`203.0.113.55`). کاربرهای عادی (`198.51.100.x`) هیچ‌وقت بلاک نمی‌شن.

### محافظت از اپت

فایل `shield_middleware.py` رو کنار اپت بذار و هر درخواست رو چک کن:

**WSGI ساده**

```python
from shield_middleware import is_blocked, block_response

def app(environ, start_response):
    ip = environ.get("REMOTE_ADDR", "")
    if is_blocked(ip, "blocklist.json"):
        status, headers, body = block_response()
        start_response(status, headers)
        return [body]
    ...
```

**Flask**

```python
from flask import request, abort
from shield_middleware import is_blocked

@app.before_request
def _shield():
    if is_blocked(request.remote_addr, "blocklist.json"):
        abort(429)
```

**FastAPI / Starlette** — نمونه‌ها تو `shield_middleware.py` هست.

### تنظیمات (`config.json`)

| کلید | پیش‌فرض | کارش |
|---|---|---|
| `logs` | `["access.log"]` | لاگ‌هایی که دنبال می‌شن |
| `log_format` | `"auto"` | `"combined"` (ان‌جینکس/آپاچی) یا `"simple"` |
| `window_seconds` | `10` | پنجره‌ی زمانی شمارش |
| `max_requests` | `100` | سقف سیل تو هر پنجره |
| `max_404` | `30` | سقف اسکنر تو هر پنجره |
| `max_auth_fail` | `10` | سقف brute-force تو هر پنجره |
| `block_seconds` | `600` | مدت بلاک (0 = برای همیشه) |
| `whitelist` | `["127.0.0.1", "::1"]` | هیچ‌وقت بلاک نمی‌شن |
| `blocklist_path` | `"blocklist.json"` | جایی که بلاک‌ها نوشته می‌شن |
| `telegram.bot_token` / `telegram.chat_id` | `""` | هشدار بلاک (اختیاری) |
| `alert_cooldown_seconds` | `300` | کمترین فاصله‌ی بین دو هشدار برای یه آی‌پی |

### دستورها

```bash
python3 shield.py                        # همیشه اجرا (Ctrl+C برای توقف)
python3 shield.py --once                 # یه بار لاگ رو اسکن کن و تموم
python3 shield.py --check 1.2.3.4       # این آی‌پی بلاکه؟
python3 shield.py --config my.json       # کانفیگ دیگه
```

### محدودیت‌های صادقانه

- این بلاک **در سطح اپلیکیشن** هست. سیل و اسکن و brute-force‌ای که به لاگ اپت می‌رسن رو متوقف می‌کنه. ولی جلوی سیل حجمی که لوله‌ی شبکه رو قبل از رسیدن ترافیک به تو پر می‌کنه نمی‌ایسته — برای اون هنوز به محافظت بالادستی نیاز داری (Cloudflare، محافظت DDoS هاستت).
- فقط چیزی رو می‌بینه که تو لاگ‌هاته. اگه درخواستی به لاگ دسترسی نرسه (مثلاً پروکسی بندازتش)، شیلد نمی‌تونه بشمرتش.
- `block_seconds` رو کوتاه و سقف‌ها رو منطقی نگه دار، وگرنه یه آی‌پی اشتراکی (مثلاً خروجی CGNAT یا یه VPN) می‌تونه کاربرهای واقعی رو هم قفل کنه.

### تست‌ها

```bash
python3 test_shield.py   # ۱۵ تست، فقط stdlib
```

### ساختار

```
shield.py               # دیمون: دنبال‌کردن لاگ، تشخیص، بلاک، هشدار
shield_middleware.py    # سمت اپ: is_blocked() برای WSGI/Flask/FastAPI
config.example.json     # کپی کن به config.json و ویرایش کن
test_shield.py          # تست‌های واحد + تست سرتاسری دمو
examples/
  make_flood_log.py     # ساخت لاگ دمو (سیل + اسکنر + brute-force)
  demo-config.json      # کانفیگ دمو
```

### نیازمندی‌ها

پایتون 3.10 به بالا، فقط stdlib — هیچ پکیج pip لازم نیست.
