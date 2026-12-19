# corstest

![tests](https://github.com/DaLvEn-Al-Qahtani/corstest/actions/workflows/tests.yml/badge.svg)

Test a URL's **CORS policy** for the misconfigurations that let a malicious website read authenticated responses from your API.

It sends the same request with a series of crafted `Origin` headers and reports which the server wrongly trusts:

| Probe | Catches |
|---|---|
| **reflection** | server echoes *any* Origin back |
| **null-origin** | `Origin: null` allowed (sandboxed iframes, some redirects) |
| **subdomain-evil** | any subdomain trusted — one XSS/takeover becomes a CORS bypass |
| **prefix-match** | `startsWith` validation (`yoursite.com.evil.com`) |
| **suffix-match** | `endsWith` validation (`evilyoursite.com`) |
| **not-secure** | HTTPS site trusts its `http://` origin |

Each finding's severity rises to **high** when the server also returns `Access-Control-Allow-Credentials: true`, because that is what makes cookies/authenticated data readable cross-origin.

> ⚠️ **Authorised testing only.** Test endpoints you own or have explicit written permission to test. corstest sends a handful of ordinary GET (or `-X OPTIONS`) requests with different `Origin` headers, spaced by a short delay. It does not brute-force or flood.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/corstest
pip install truststore   # optional, recommended on Windows
```

Python 3.10+, no required dependencies. Also `python -m corstest`.

## Usage

```bash
corstest https://api.example.com/user/profile
corstest https://api.example.com/data -X OPTIONS --show-probes
corstest https://api.example.com/data -f json --fail-on medium
```

```
https://api.example.com/user/profile   (origin https://api.example.com)

Findings
  [HIGH  ] Arbitrary Origin reflected
           Sent Origin https://evil.example.com was echoed back with credentials
           (Allow-Credentials: true). An attacker page can read authenticated responses.
           -> Validate Origin against an exact allowlist of full origins (scheme+host+port).
```

Point it at an **endpoint that returns data for a logged-in user** (an API route), not just the homepage — that is where an unsafe CORS policy actually hurts. A plain `Access-Control-Allow-Origin: *` on public, unauthenticated data is usually fine; corstest marks it only medium/info and never high (since `*` can't be combined with credentials).

### Options

| Option | Description |
|---|---|
| `-X GET\|OPTIONS` | Method for probes (default GET) |
| `--show-probes` | Print every probe's raw ACAO/ACAC result |
| `--delay SECONDS` | Delay between probes (default 0.3) |
| `-f text\|json`, `--fail-on SEVERITY`, `--timeout`, `-k`, `--no-color` | |

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline (the classification logic is pure).

---

## بالعربي

**corstest** تختبر إعدادات **CORS** لأي رابط، وتكشف الأخطاء اللي تخلّي موقع خبيث يقرأ بيانات المستخدم المسجّل من الـ API حقك.

ترسل نفس الطلب بترويسات `Origin` مختلفة وتشوف أيها يثق فيه السيرفر بالغلط: انعكاس أي Origin، قبول `null`، الثقة بأي نطاق فرعي، ضعف فحص البداية/النهاية، والثقة بـ HTTP. وترتفع الخطورة إلى **high** لو السيرفر يرسل `Allow-Credentials: true` كمان.

> ⚠️ **للاستخدام المصرّح به فقط.** اختبر الروابط اللي تملكها أو عندك إذن مكتوب باختبارها. الأداة ترسل عدد محدود من طلبات GET/OPTIONS عادية مع تأخير بسيط بينها، وما تسوي أي تخمين عنيف.

> وجّهها لرابط API يرجّع بيانات مستخدم مسجّل، مو الصفحة الرئيسية — هذا المكان اللي يأثر فيه خطأ CORS فعلاً.

```bash
python -m corstest https://api.example.com/user/profile
```

## License

MIT
