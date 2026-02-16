#!/usr/bin/env python3
"""
SQLi Detection Tester — Advanced Local Web Server
===================================================
Serves the web UI and proxies HTTP requests to the target.
Uses ONLY Python standard library — no pip installs required.

Usage:
    python3 server.py
    Then open http://localhost:8888 in Chrome.
"""

import http.server
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from difflib import SequenceMatcher
from http.server import HTTPServer, SimpleHTTPRequestHandler

PORT = 8888
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# SQL error patterns with DB type tags
SQL_ERROR_PATTERNS = {
    'MySQL': [
        r"you have an error in your sql syntax",
        r"warning.*?\bmysql\b", r"mysql_fetch", r"mysql_num_rows",
        r"mysql_query", r"MySqlException", r"MariaDB server",
    ],
    'PostgreSQL': [
        r"postgresql", r"pg_query", r"pg_exec",
        r"unterminated quoted string", r"PSQLException",
        r"ERROR:\s+syntax error at or near",
    ],
    'MSSQL': [
        r"microsoft ole db provider for sql server",
        r"unclosed quotation mark after the character string",
        r"mssql_query", r"\[microsoft\]\[odbc sql server driver\]",
        r"SqlException", r"Incorrect syntax near",
    ],
    'Oracle': [
        r"ora-\d{5}", r"oracle error", r"OracleException",
        r"quoted string not properly terminated",
    ],
    'SQLite': [
        r"sqlite3\.operationalerror", r"sqlite_error",
        r"SQLITE_ERROR", r"near \".*?\": syntax error",
        r"unrecognized token",
    ],
    'Generic': [
        r"sql syntax", r"sql error", r"syntax error",
        r"unexpected end of sql", r"invalid query",
        r"odbc drivers error", r"division by zero",
        r"supplied argument is not a valid",
        r"internal server error",
    ],
}

# WAF signature patterns
WAF_SIGNATURES = {
    'Cloudflare': [r'cf-ray', r'cloudflare', r'__cfduid'],
    'AWS WAF': [r'x-amzn-requestid', r'aws', r'awselb'],
    'ModSecurity': [r'mod_security', r'modsecurity', r'NOYB'],
    'Akamai': [r'akamai', r'x-akamai'],
    'Sucuri': [r'sucuri', r'x-sucuri'],
    'Imperva': [r'imperva', r'incapsula', r'x-iinfo'],
    'F5 BIG-IP': [r'bigipserver', r'x-cnection'],
    'Barracuda': [r'barracuda', r'barra_counter_session'],
}


class SQLiProxyHandler(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=SCRIPT_DIR, **kwargs)

    def do_POST(self):
        if self.path == '/api/test':
            self._handle_test()
        elif self.path == '/api/detect-params':
            self._handle_detect_params()
        else:
            self.send_error(404)

    def _handle_detect_params(self):
        """Extract parameters from a URL automatically."""
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            data = json.loads(body.decode('utf-8'))
            url = data.get('url', '')

            parsed = urllib.parse.urlparse(url)
            params = list(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())
            self._json_response(200, {'params': params, 'base_url': f'{parsed.scheme}://{parsed.netloc}{parsed.path}'})
        except Exception as e:
            self._json_response(500, {'error': str(e)})

    def _handle_test(self):
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            data = json.loads(body.decode('utf-8'))

            result = self._send_target_request(
                data.get('url', ''), data.get('param', ''),
                data.get('method', 'GET').upper(), data.get('content_type', 'form'),
                data.get('cookies', ''), data.get('headers', ''),
                data.get('payload', '')
            )

            # Advanced analysis
            body_text = result.get('body_snippet', '')
            headers_dict = result.get('response_headers', {})

            # DB fingerprinting
            result['db_fingerprint'] = self._fingerprint_db(body_text)

            # WAF detection
            all_header_str = json.dumps(headers_dict).lower() + ' ' + body_text.lower()
            result['waf_detected'] = self._detect_waf(all_header_str, headers_dict)

            # SQL error details
            result['sql_errors_detail'] = self._find_sql_errors(body_text)

            # Reflection detection
            payload = data.get('payload', '')
            result['payload_reflected'] = payload in body_text if payload else False

            self._json_response(200, result)

        except json.JSONDecodeError:
            self._json_response(400, {'error': 'Invalid JSON'})
        except Exception as e:
            self._json_response(500, {'error': str(e)})

    def _send_target_request(self, url, param, method, content_type,
                              cookie_str, header_str, payload_value):
        result = {
            'status_code': None, 'response_length': None,
            'response_time': None, 'body_snippet': '',
            'response_headers': {}, 'tested_url': '', 'error': None,
        }
        start = time.time()

        try:
            headers = {}
            if header_str:
                for line in header_str.strip().split('\n'):
                    line = line.strip()
                    if ':' in line:
                        key, val = line.split(':', 1)
                        headers[key.strip()] = val.strip()
            if cookie_str:
                headers['Cookie'] = cookie_str
            if 'User-Agent' not in headers:
                headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'

            req_url = url
            req_data = None

            if method == 'GET':
                parsed = urllib.parse.urlparse(url)
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                qs[param] = [payload_value]
                new_query = urllib.parse.urlencode(qs, doseq=True)
                req_url = urllib.parse.urlunparse(
                    (parsed.scheme, parsed.netloc, parsed.path,
                     parsed.params, new_query, parsed.fragment))
            elif method == 'POST':
                if content_type == 'json':
                    req_data = json.dumps({param: payload_value}).encode('utf-8')
                    headers['Content-Type'] = 'application/json'
                else:
                    req_data = urllib.parse.urlencode({param: payload_value}).encode('utf-8')
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'

            req = urllib.request.Request(req_url, data=req_data, headers=headers, method=method)
            result['tested_url'] = req_url

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
                body = resp.read().decode('utf-8', errors='replace')
                elapsed = time.time() - start
                result['status_code'] = resp.status
                result['response_length'] = len(body)
                result['response_time'] = round(elapsed, 3)
                result['body_snippet'] = body[:3000]
                result['response_headers'] = dict(resp.headers.items())

        except urllib.error.HTTPError as e:
            elapsed = time.time() - start
            try:
                body = e.read().decode('utf-8', errors='replace')
            except Exception:
                body = ''
            result['status_code'] = e.code
            result['response_length'] = len(body)
            result['response_time'] = round(elapsed, 3)
            result['body_snippet'] = body[:3000]
            try:
                result['response_headers'] = dict(e.headers.items())
            except Exception:
                pass

        except urllib.error.URLError as e:
            result['error'] = f"Connection error: {e.reason}"
        except Exception as e:
            elapsed = time.time() - start
            result['response_time'] = round(elapsed, 3)
            err_str = str(e).lower()
            if 'timed out' in err_str or 'timeout' in err_str:
                result['error'] = 'Request timed out (may indicate time-based blind SQLi)'
            else:
                result['error'] = str(e)

        return result

    def _fingerprint_db(self, body):
        """Identify database type from error messages."""
        body_lower = body.lower()
        matches = {}
        for db, patterns in SQL_ERROR_PATTERNS.items():
            if db == 'Generic':
                continue
            for p in patterns:
                if re.search(p, body_lower):
                    matches[db] = matches.get(db, 0) + 1
        if matches:
            return max(matches, key=matches.get)
        return None

    def _detect_waf(self, combined_text, headers):
        """Detect WAF from headers and response."""
        detected = []
        combined_lower = combined_text.lower()
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        for waf, patterns in WAF_SIGNATURES.items():
            for p in patterns:
                if re.search(p, combined_lower):
                    detected.append(waf)
                    break
                for hk, hv in headers_lower.items():
                    if re.search(p, hk) or re.search(p, hv):
                        detected.append(waf)
                        break
        return list(set(detected))

    def _find_sql_errors(self, body):
        """Find all SQL error matches with DB attribution."""
        body_lower = body.lower()
        results = []
        for db, patterns in SQL_ERROR_PATTERNS.items():
            for p in patterns:
                m = re.search(p, body_lower)
                if m:
                    results.append({'db': db, 'keyword': m.group(0), 'pattern': p})
        return results

    def _json_response(self, status, data):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main():
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║          SQLi Detection Tester v2.0 — Advanced Engine       ║
╠══════════════════════════════════════════════════════════════╣
║  ⚠️   USE ONLY ON AUTHORIZED TARGETS                        ║
╚══════════════════════════════════════════════════════════════╝

  🌐 http://localhost:{PORT}
  🛑 Ctrl+C to stop
""")
    server = HTTPServer(('127.0.0.1', PORT), SQLiProxyHandler)
    try:
        import webbrowser
        webbrowser.open(f'http://localhost:{PORT}')
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  🛑 Server stopped.")
        server.server_close()

if __name__ == '__main__':
    main()
