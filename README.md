# ParamStrike

![Category](https://img.shields.io/badge/ARAIZCORP-PARAMSTRIKE-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/ParamStrike?style=for-the-badge&color=gold)](https://github.com/araizcorp/ParamStrike/stargazers)


```text
  ___                              _   _  __ _
 | _ \__ _ _ _  __ _ _ __  ___ __| |_(_)/ _(_)_ _
 |  _/ _` | ' \/ _` | '  \/ -_|_</ / |  _| | ' \
 |_| \__,_|_||_\__, |_|_|_\___/__/_\_\_|_| |_|_||_|
               |___/
        Evidence-backed param attacks · AraizCorp Security Research
```

**ParamStrike** tests a parameter of an HTTP request against **LFI, RFI and SQLi** and
only reports when it has **concrete, verifiable proof**. It is part of AraizCorp's
research arsenal; **RedHarpoon is not available to the public** — ParamStrike is
published as a standalone, free tool.

> A payload that "probably" works is not a finding. An extracted database error, the
> real contents of `/etc/passwd`, or a callback received on your listener, are.

## What each class proves

| Class | Required proof |
|---|---|
| SQLi error-based | MySQL/PostgreSQL/Oracle/MSSQL/SQLite error message reflected in the response |
| SQLi boolean-based | Differential between true and false conditions (response similarity < 85%) |
| SQLi time-based | Measured delay (SLEEP / pg_sleep / WAITFOR DELAY) equal to or greater than expected |
| LFI | Real file content extracted (`root:*:0:0:`, `[boot loader]`, Windows hosts file, PHP source via `php://filter`) |
| RFI | **Out-of-band** callback received on ParamStrike's built-in listener |
| SSTI | The template **evaluated** the expression (`{{7*7}}` → `49` reflected where the baseline didn't have it) |
| IDOR | Session B (low-priv) received the **same object** session A sees (same bytes) — or a range sweep shows **inconsistent enforcement** (some IDs 200, sibling IDs 403 for the anonymous session) |

**Important nuance**: `IDOR?` findings (with a question mark, MEDIUM) mean *"the
authorization model decides"* — e.g. a 95% coverage sweep matches public-by-design
sequential content (writeups, posts). That is **not** claimed as a vulnerability.
An `IDOR` finding (HIGH) requires either a two-session proof (`--low-priv`) or
inconsistent access control (the app blocks sibling IDs but not these). Read the
proof text: it states exactly which of the two patterns was observed and why.

Before any test runs, `scan` performs a **WAF pre-check**: it fires one offensive
probe and fingerprints the response. If a WAF is detected (14 known signatures or a
block heuristic), the report warns that **negative results are not trustworthy**
and suggests bypass strategies (encoding, parameter pollution, verb tampering).

If there is no proof, there is no finding: the report says so explicitly.

## Installation

```bash
git clone <repository-url> ParamStrike
cd ParamStrike
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Or use the bundled installer:

```bash
chmod +x install.sh && ./install.sh
export PATH="$HOME/.local/bin:$PATH"
```

## Usage

```bash
# Direct URL: tests all query string parameters
paramstrike scan "http://10.10.10.10/page.php?id=1"

# Single parameter
paramstrike scan "http://10.10.10.10/page.php?id=1&cat=2" --param cat

# POST (form)
paramstrike scan "http://10.10.10.10/login.php" --data "user=admin&pass=test" --param user

# Raw Burp request — sqlmap -r equivalent (keeps cookies/session)
paramstrike scan -r request.txt
paramstrike scan -r request.txt --https          # if the target is https
paramstrike scan -r request.txt --param token    # just one parameter from the file

# Only some classes, with export
paramstrike scan "http://t/page.php?page=home" --classes lfi,sqli --json out.json

# Through Burp/ZAP
paramstrike scan "http://t/page.php?id=1" --proxy http://127.0.0.1:8080

# Detect the WAF before trusting any negative result
paramstrike waf "http://t/index.php"

# IDOR: same request with a second (low-priv) session
paramstrike scan -r request.txt -c idor --low-priv "Cookie: session=userB"
paramstrike scan "http://t/profile.php?id=193" --idor-range 180-220 --param id
```

### IDOR testing (`idor` class)

`scan` fetches the request as **session A** (your `-r` headers) and as
**session B** (`--low-priv "Name: value"` headers, repeatable via comma; if
omitted, session B is the same request with Cookie/Authorization stripped —
fully anonymous). A finding requires session B to receive the **same bytes**
session A sees: that is a concrete read of another user's object, not a guess.
With `--idor-range 190-210 --param id`, ParamStrike iterates the parameter and
reports exactly how many foreign IDs return HTTP 200 for session B — the
quantitative proof that makes a report undisputable.

## WAF detection (`waf` command)

Sends a clean baseline request and one offensive probe (`UNION SELECT` +
`<script>`), then:

- Matches **14 WAF fingerprints** (Cloudflare, AWS WAF/CloudFront, Akamai,
  Incapsula, F5 BIG-IP, Sucuri, ModSecurity CRS, Azure, Barracuda, FortiWeb,
  NetScaler, DDoS-Guard, DenyALL, Varnish) against response headers **and** body.
- Falls back to a **block heuristic**: probe answered with 403/406/419/429/501 or
  a much smaller body than baseline → "generic/custom WAF".
- If a WAF is found, it warns that **negative scan results are not trustworthy**
  (the filter ate your payloads).

### Request file format (`-r`)

Copy the request from Burp (right-click → *Copy to file*) with headers and body
as-is; ParamStrike rebuilds the URL from the `Host` header, keeps cookies and
headers, and tests **all** query string and POST body parameters:

```http
POST /profile.php HTTP/1.1
Host: 10.10.10.10
Cookie: PHPSESSID=abc123; fs_session=def456
Content-Type: application/x-www-form-urlencoded
Content-Length: 27

uid=1&theme=default&debug=0
```

## Output

```
Confirmed vulnerabilities (evidence-backed)
┌──────────────────────┬───────┬──────────────────────────────┬──────────────────────────────┐
│ Vulnerability        │ Param │ Payload                      │ Proof                        │
├──────────────────────┼───────┼──────────────────────────────┼──────────────────────────────┤
│ SQLi (error-based)   │ id    │ '                            │ [MySQL] You have an error in │
│ LFI                  │ page  │ ../../../../../../etc/passwd │ root:x:0:0:root:/root:/bin…  │
└──────────────────────┴───────┴──────────────────────────────┴──────────────────────────────┘
```

And for each finding, a **PROOF** panel with the exact payload, the type of test and
the response snippet (or the listener line for RFI).

## Responsible use

Only use ParamStrike on your own systems, labs or assets with explicit authorization.
Time-based tests add deliberate delay and RFI tests require the target to reach your
listener. `--public-host` is required when your IP is not directly reachable (VPN,
NAT).

---

Part of [RedHarpoon](https://github.com/araizcorp) by AraizCorp Security Research —
the private offensive-security mega-tool. Did it work for you? Star the repo:
https://github.com/araizcorp

![ParamStrike updated](docs/images/paramstrike-new.png)


---

> ⭐ **If ParamStrike helped your workflow, please leave a Star on [ParamStrike](https://github.com/araizcorp/ParamStrike)!**
