"""Hàm dùng chung: tải dữ liệu qua HTTP, chuẩn hoá tên miền, đọc cấu hình."""
import gzip
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = json.load(open(os.path.join(ROOT, "pipeline", "config.json"), encoding="utf-8"))
UA = "CanhBaoLink-hunter/1.0 (+https://github.com; anti-phishing research)"

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def http_get(url, timeout=60, retries=2, max_bytes=200_000_000, headers=None):
    """Tải URL, trả về bytes hoặc None. Không bao giờ ném lỗi ra ngoài."""
    h = {"User-Agent": UA, "Accept-Encoding": "gzip"}
    h.update(headers or {})
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(max_bytes)
                if r.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data
        except urllib.error.HTTPError as e:
            if e.code in (400, 401, 403, 404, 410):
                log("  HTTP", e.code, url)
                return None
            log("  thử lại", url, e)
        except Exception as e:  # mạng chập chờn, timeout...
            log("  thử lại", url, type(e).__name__, e)
        time.sleep(3 * (attempt + 1))
    return None


def http_json(url, method="GET", body=None, headers=None, timeout=60):
    h = {"User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"}
    h.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def norm_domain(s):
    """'HTTPS://www.Ví-dụ.com/abc' -> 'xn--v-d-...com'. Trả về None nếu không hợp lệ."""
    if not s:
        return None
    s = s.strip().lower()
    if not s or s.startswith(("#", "!")):
        return None
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return None
    else:
        s = re.split(r"[/?#\s]", s, 1)[0]
        s = s.rsplit("@", 1)[-1].split(":", 1)[0]
    s = s.strip(".")
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("www."):
        s = s[4:]
    try:
        s = s.encode("idna").decode("ascii")
    except Exception:
        pass
    if IP_RE.match(s) or not DOMAIN_RE.match(s):
        return None
    return s


def parents(d):
    parts = d.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def suffix_in(d, s):
    return d in s or any(p in s for p in parents(d))


def read_list(path):
    out = set()
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            d = norm_domain(line)
            if d:
                out.add(d)
    return out
