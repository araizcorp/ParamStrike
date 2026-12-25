# ParamStrike

![Category](https://img.shields.io/badge/OFFENSIVE-PARAMSTRIKE-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/ParamStrike?style=for-the-badge&color=gold)](https://github.com/araizcorp/ParamStrike/stargazers)


```text
  ___                              _   _  __ _
 | _ \__ _ _ _  __ _ _ __  ___ __| |_(_)/ _(_)_ _
 |  _/ _` | ' \/ _` | '  \/ -_|_</ / |  _| | ' \
 |_| \__,_|_||_\__, |_|_|_\___/__/_\_\_|_| |_|_||_|
               |___/
        Evidence-backed param attacks · AraizCorp Security Research
```

![ParamStrike execution](docs/images/paramstrike-demo.jpg)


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
```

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

---

> ⭐ **If ParamStrike helped your workflow, please leave a Star on [ParamStrike](https://github.com/araizcorp/ParamStrike)!**
