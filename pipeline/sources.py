"""Nguồn dữ liệu: danh sách công khai, CT log, tên miền mới đăng ký, báo cáo cộng đồng (GitHub Issues)."""
import base64
import datetime as dt
import io
import json
import os
import re
import time
import zipfile

from common import CONFIG, http_get, http_json, log, norm_domain
from scoring import score

CA_INFRA = ("lencr.org", "letsencrypt.org", "sectigo.com", "digicert.com", "pki.goog", "globalsign.com", "zerossl.com",
            "amazontrust.com", "usertrust.com", "comodoca.com", "godaddy.com", "starfieldtech.com", "entrust.net",
            "identrust.com", "ssl.com", "gstatic.com", "certum.pl", "buypass.com", "trustwave.com")
HOST_IN_TEXT = re.compile(rb"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")


# ---------- 1. Danh sách công khai ----------
def fetch_feeds():
    """Trả về {tên miền: tên nguồn} từ các nguồn công khai. Nguồn nào lỗi thì bỏ qua."""
    out, stats = {}, {}
    for f in CONFIG["feeds"]:
        raw = http_get(f["url"], timeout=120)
        if raw is None:
            stats[f["name"]] = "lỗi"
            continue
        text = raw.decode("utf-8", "replace")
        items = []
        if f["kind"] == "json-urls":
            try:
                j = json.loads(text)
                j = j.get("data", j.get("result", j)) if isinstance(j, dict) else j
                for it in j if isinstance(j, list) else []:
                    if isinstance(it, dict):
                        items.append(it.get("url") or it.get("domain") or "")
                    else:
                        items.append(str(it))
            except Exception:
                stats[f["name"]] = "sai định dạng"
                continue
        else:
            items = text.splitlines()
        n = 0
        for it in items:
            d = norm_domain(it)
            if d and d not in out:
                out[d] = f["name"]; n += 1
        stats[f["name"]] = n
        log(f"nguồn {f['name']}: {n} tên miền")
    return out, stats


# ---------- 2. Certificate Transparency ----------
def ct_crtsh(days=3):
    """Hỏi crt.sh các chứng chỉ mới có chứa từ khoá thương hiệu VN."""
    since = (dt.datetime.utcnow() - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    found = set()
    for kw in CONFIG["ct_keywords"]:
        raw = http_get(f"https://crt.sh/?q=%25{kw}%25&output=json&exclude=expired", timeout=90, retries=1)
        time.sleep(2)
        if not raw:
            continue
        try:
            rows = json.loads(raw)
        except Exception:
            continue
        for r in rows:
            if (r.get("not_before") or "") < since:
                continue
            for name in (r.get("name_value") or "").split("\n"):
                d = norm_domain(name)
                if d:
                    found.add(d)
    log(f"crt.sh: {len(found)} tên miền trong chứng chỉ mới")
    return found


def names_from_der(der):
    """Lấy các tên miền (SAN/CN) trong chứng chỉ DER."""
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        names = set()
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names.update(san.get_values_for_type(x509.DNSName))
        except Exception:
            pass
        for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
            names.add(a.value)
        return {d for d in map(norm_domain, names) if d}
    except Exception:
        pass
    out = set()
    for m in HOST_IN_TEXT.findall(der.lower()):
        d = norm_domain(m.decode("ascii", "ignore"))
        if d and not any(d == c or d.endswith("." + c) for c in CA_INFRA):
            out.add(d)
    return out


def parse_leaf(leaf_input_b64, extra_b64):
    leaf = base64.b64decode(leaf_input_b64)
    etype = int.from_bytes(leaf[10:12], "big")
    if etype == 0:
        ln = int.from_bytes(leaf[12:15], "big")
        return names_from_der(leaf[15:15 + ln])
    extra = base64.b64decode(extra_b64)
    ln = int.from_bytes(extra[0:3], "big")
    return names_from_der(extra[3:3 + ln])


def ct_logs(state):
    """Đọc trực tiếp các CT log công khai (RFC 6962), lấy những chứng chỉ mới nhất."""
    raw = http_get("https://www.gstatic.com/ct/log_list/v3/log_list.json", timeout=60)
    if not raw:
        return set()
    now = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    logs = []
    for op in json.loads(raw).get("operators", []):
        for lg in op.get("logs", []):
            ti = lg.get("temporal_interval") or {}
            if "usable" in (lg.get("state") or {}) and ti.get("start_inclusive", "") <= now < ti.get("end_exclusive", "9"):
                logs.append(lg["url"])
    logs = logs[: CONFIG["ct_logs_max"]]
    per = CONFIG["ct_entries_per_log"]
    seen_pos = state.setdefault("ct_pos", {})
    found = set()
    for url in logs:
        try:
            size = http_json(url + "ct/v1/get-sth", timeout=30)["tree_size"]
        except Exception as e:
            log("  CT log lỗi", url, e); continue
        start = max(0, seen_pos.get(url, size - per), size - per)
        pos, got = start, 0
        while pos < size:
            try:
                j = http_json(f"{url}ct/v1/get-entries?start={pos}&end={min(pos + 255, size - 1)}", timeout=30)
            except Exception:
                break
            entries = j.get("entries", [])
            if not entries:
                break
            for e in entries:
                try:
                    found |= parse_leaf(e["leaf_input"], e["extra_data"])
                except Exception:
                    pass
            pos += len(entries); got += len(entries)
        seen_pos[url] = pos
        log(f"  CT {url}: đọc {got} chứng chỉ")
    log(f"CT log trực tiếp: {len(found)} tên miền")
    return found


# ---------- 3. Tên miền mới đăng ký ----------
def nrd(days):
    found = set()
    for k in range(1, days + 1):
        day = (dt.datetime.utcnow() - dt.timedelta(days=k)).strftime("%Y-%m-%d")
        key = base64.b64encode(f"{day}.zip".encode()).decode()
        raw = http_get(f"https://whoisds.com/whois-database/newly-registered-domains/{key}/nrd", timeout=120)
        if not raw or raw[:2] != b"PK":
            continue
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for name in z.namelist():
                for line in z.read(name).decode("utf-8", "ignore").splitlines():
                    d = norm_domain(line)
                    if d:
                        found.add(d)
        log(f"tên miền mới {day}: tổng {len(found)}")
    return found


# ---------- 4. Báo cáo cộng đồng qua GitHub Issues ----------
URL_IN_TEXT = re.compile(r"(?:https?://)?(?:[a-z0-9¡-￿-]+\.)+[a-z¡-￿]{2,}[^\s)\]>\"']*", re.I)


def github_reports():
    repo, tok = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo or not tok:
        return []
    try:
        issues = http_json(f"https://api.github.com/repos/{repo}/issues?labels=bao-cao&state=open&per_page=50",
                           headers={"Authorization": f"Bearer {tok}"})
    except Exception as e:
        log("không đọc được issues", e); return []
    out = []
    for it in issues:
        text = (it.get("title") or "") + "\n" + (it.get("body") or "")
        for m in URL_IN_TEXT.findall(text):
            d = norm_domain(m)
            if d and not d.endswith("github.com"):
                out.append((it["number"], d)); break
    log(f"báo cáo cộng đồng: {len(out)}")
    return out


def github_issue_reply(number, comment, close, labels):
    repo, tok = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo or not tok:
        return
    h = {"Authorization": f"Bearer {tok}"}
    base = f"https://api.github.com/repos/{repo}/issues/{number}"
    try:
        http_json(base + "/comments", "POST", {"body": comment}, h)
        if labels:
            http_json(base + "/labels", "POST", {"labels": labels}, h)
        if close:
            http_json(base, "PATCH", {"state": "closed"}, h)
    except Exception as e:
        log("không trả lời được issue", number, e)


def interesting(domains, min_score=55):
    """Lọc những tên miền có dấu hiệu nhái thương hiệu Việt Nam."""
    out = {}
    for d in domains:
        s, brand, why = score(d)
        if s >= min_score and brand:
            out[d] = (s, brand, why)
    return out
