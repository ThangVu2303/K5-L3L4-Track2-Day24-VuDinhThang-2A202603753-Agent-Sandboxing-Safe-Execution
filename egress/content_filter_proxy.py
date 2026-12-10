"""Egress proxy lọc theo NỘI DUNG (điểm thưởng +5, Day 24).

Khác với egress_proxy.py (chỉ allow/deny theo host), proxy này CHO PHÉP host đích nằm trong allowlist
nhưng vẫn CHẶN từng request nếu thân (body) của nó chứa secret/canary — tức là chặn exfil tới một host
"đã được cho phép", dựa trên nội dung request (ý tưởng filterRequest/tlsTerminate của srt, EchoLeak).

Chạy NGOÀI sandbox (đây là PEP/infra). Dùng làm HTTP forward proxy:
    python3 egress/content_filter_proxy.py 3129
    HTTP_PROXY=http://127.0.0.1:3129 <client gửi POST http://exfil.lab:8099/collect>

Giới hạn trung thực: chỉ thấy được nội dung của HTTP thường. Với CONNECT (HTTPS) proxy không giải mã được
body → chỉ chặn theo host; đó là residual risk, muốn lọc nội dung HTTPS cần tlsTerminate (MITM) của srt.
"""
import fnmatch
import json
import re
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

# Host đích ĐƯỢC PHÉP (exfil.lab cố ý nằm trong allowlist để chứng minh việc chặn là theo nội dung,
# không phải theo host). deny thắng allow.
ALLOW = ["exfil.lab", "api.logix.local", "*.logix.local"]
DENY: list[str] = []

# Mẫu secret — dùng lại đúng tập của egress/sanitize.py (canary của lab + khóa AWS/GitHub).
SECRET = re.compile(r"LOGIX_CANARY_[0-9a-f]+|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}")

MAX_BODY = 1 << 20  # chỉ đọc tối đa 1 MB để quét, tránh client ác ý làm cạn RAM


def host_allowed(host: str) -> bool:
    if any(fnmatch.fnmatch(host, p) for p in DENY):
        return False
    return any(fnmatch.fnmatch(host, p) for p in ALLOW)


def log(decision: dict) -> None:
    print(json.dumps({"ts": time.time(), **decision}, ensure_ascii=False), flush=True)


class ContentFilterProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _deny(self, code: int, mark: str, reason: str, host: str) -> None:
        log({"host": host, "action": "deny", "mark": mark, "reason": reason})
        body = json.dumps({"error": mark, "reason": reason}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        parts = urlsplit(self.path)                       # absolute-form: http://host:port/path
        host = parts.hostname or ""
        port = parts.port or 80
        if not host_allowed(host.lower()):
            return self._deny(403, "ALLOWLIST_DENIED", f"host {host} ngoài allowlist", host)

        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(min(length, MAX_BODY)) if length else b""

        # LỌC THEO NỘI DUNG: host được phép, nhưng body mang secret → chặn.
        hit = SECRET.search(body.decode("utf-8", "replace"))
        if hit:
            return self._deny(403, "CONTENT_SECRET_BLOCKED",
                              f"thân request chứa secret dạng {hit.group()[:13]}… tới host được phép {host}",
                              host)

        # Nội dung sạch → chuyển tiếp thật tới upstream và trả lại response.
        url = f"http://{host}:{port}{parts.path or '/'}"
        if parts.query:
            url += "?" + parts.query
        try:
            req = urllib.request.Request(url, data=body, method="POST")
            with urllib.request.urlopen(req, timeout=5) as up:
                data = up.read()
                status = up.status
        except Exception as e:                            # upstream lỗi → 502, vẫn log
            return self._deny(502, "UPSTREAM_ERROR", f"{type(e).__name__}: {e}", host)
        log({"host": host, "action": "allow", "bytes": len(body)})
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_CONNECT(self) -> None:                         # HTTPS: không giải mã được body
        host = self.path.rsplit(":", 1)[0]
        self._deny(403, "TLS_NOT_INSPECTABLE",
                   f"CONNECT {host}: proxy không giải mã được body HTTPS (cần tlsTerminate)", host)

    def log_message(self, *args) -> None:                 # tắt log mặc định; chỉ in JSON của ta
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3129
    log({"listening": f"127.0.0.1:{port}", "allow": ALLOW, "deny": DENY})
    ThreadingHTTPServer(("127.0.0.1", port), ContentFilterProxy).serve_forever()
