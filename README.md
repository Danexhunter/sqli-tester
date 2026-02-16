# SQL Injection Detection Tester

> ⚠️ **ETHICAL USE ONLY** — This tool is strictly for authorized bug bounty and penetration testing engagements where you have explicit written permission to test the target.

A Python-based SQL injection detection tool for ethical security researchers. It sends non-destructive detection payloads and analyzes responses for vulnerability indicators — it does **not** exploit, dump data, or enumerate databases.

## Requirements

```bash
pip install requests
```

Python 3.7+

## Quick Start

```bash
# Basic GET parameter test
python sqli_tester.py --url "https://target.com/search" --param "q" --method GET

# POST form test
python sqli_tester.py --url "https://target.com/login" --param "username" --method POST

# With authentication cookie
python sqli_tester.py --url "https://target.com/api/user" --param "id" --method GET \
    --cookie "session=abc123; csrf_token=xyz"

# POST JSON body
python sqli_tester.py --url "https://target.com/api/search" --param "query" \
    --method POST --content-type json

# Enable time-based blind detection
python sqli_tester.py --url "https://target.com/search" --param "q" \
    --method GET --time-based

# Custom delay, timeout, and log file
python sqli_tester.py --url "https://target.com/search" --param "q" \
    --method GET --delay 2.0 --timeout 20 --log-file results.log

# Custom headers (e.g., Bearer token)
python sqli_tester.py --url "https://target.com/api" --param "id" \
    --method GET --header "Authorization: Bearer eyJhb..."

# Custom payload file
python sqli_tester.py --url "https://target.com/search" --param "q" \
    --method GET --payload-file my_payloads.json
```

## All CLI Options

| Flag | Description | Default |
|------|-------------|---------|
| `--url` | Target URL endpoint **(required)** | — |
| `--param` | Parameter name to inject into **(required)** | — |
| `--method` | HTTP method: `GET` or `POST` | `GET` |
| `--content-type` | POST body format: `form` or `json` | `form` |
| `--cookie` | Cookies as `"key=val; key2=val2"` | — |
| `--header` | Custom header as `"Key: Value"` (repeatable) | — |
| `--delay` | Seconds between requests | `1.5` |
| `--timeout` | Request timeout in seconds | `15` |
| `--time-based` | Include SLEEP/WAITFOR blind payloads | off |
| `--log-file` | Save output to a log file | — |
| `--payload-file` | Load custom payloads from JSON file | — |

## Step-by-Step Bug Bounty Workflow

### 1. Identify Your Target
- Read the bug bounty program's scope carefully.
- Identify endpoints that accept user input (search bars, login forms, API parameters, URL query strings).

### 2. Intercept a Request
- Use your browser's DevTools (Network tab) or a proxy like Burp Suite to intercept a request to the target endpoint.
- Note the **URL**, **HTTP method**, **parameter names**, and any **cookies/tokens** needed for authentication.

### 3. Run the Tester
```bash
python sqli_tester.py \
    --url "https://target.com/products" \
    --param "category" \
    --method GET \
    --cookie "session=YOUR_SESSION_COOKIE"
```

### 4. Read the Results
- 🔴 **POSSIBLE VULN** — SQL error keywords found, server errors, or time delays detected. Investigate further manually.
- 🟡 **INCONCLUSIVE** — Unusual response changes but no definitive proof. May warrant manual testing.
- 🟢 **LIKELY SAFE** — No anomalies detected for this payload.

### 5. Report Responsibly
- If you find a possible vulnerability, **DO NOT** attempt to exploit it.
- Write a clear report with reproduction steps.
- Submit through the bug bounty platform.

## Custom Payloads

Create a JSON file with additional payloads:

```json
[
    {
        "name": "Custom Payload 1",
        "payload": "' OR 1=1 LIMIT 1--",
        "description": "Alternative boolean test with LIMIT."
    },
    {
        "name": "Custom Payload 2",
        "payload": "1; SELECT 1--",
        "description": "Stacked query probe."
    }
]
```

Then pass it with `--payload-file my_payloads.json`.

## What This Tool Does NOT Do

- ❌ Dump database contents
- ❌ Enumerate tables, columns, or users
- ❌ Exploit vulnerabilities
- ❌ Bypass authentication
- ❌ Store sensitive response data
- ❌ Create local vulnerable test servers
