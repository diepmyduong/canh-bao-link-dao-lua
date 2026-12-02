"""Kiểm thử không cần mạng: giả lập các nguồn dữ liệu, CT log và AI.  Chạy: python pipeline/test_pipeline.py"""
import base64
import datetime as dt
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai  # noqa: E402
import common  # noqa: E402
import sources  # noqa: E402
import run  # noqa: E402


def make_cert(names):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    sub = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(sub).issuer_name(sub).public_key(k.public_key())
         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=90))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
         .sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def leaf_x509(der):
    return base64.b64encode(b"\0\0" + b"\0" * 8 + b"\0\0" + len(der).to_bytes(3, "big") + der + b"\0\0").decode()


def leaf_precert(der):
    leaf = b"\0\0" + b"\0" * 8 + b"\0\1" + b"\0" * 32 + (10).to_bytes(3, "big") + b"x" * 10 + b"\0\0"
    extra = len(der).to_bytes(3, "big") + der + b"\0\0\0"
    return base64.b64encode(leaf).decode(), base64.b64encode(extra).decode()


FEEDS = {
    "Phishing-Database": b"good-feed-phish.com\nvietcombank-hoantien.xyz\n# comment\nwww.google.com\n",
    "openphish": b"https://paypa1-login.net/a/b\nhttp://mbbank-cskh.online/otp\n",
    "urlhaus": b"# urlhaus\nhttp://1.2.3.4/x.sh\nhttp://malware-host.ru/bin\n",
    "phishunt": b"",
    "chongluadao": b'{"data":[{"url":"https://dichvucong-dancu.top/vneid"}]}',
}


def fake_get(url, **kw):
    for k, v in FEEDS.items():
        if k in url:
            return v
    if "crt.sh" in url:
        today = dt.datetime.utcnow().strftime("%Y-%m-%dT00:00:00")
        if "vneid" in url:
            return json.dumps([{"not_before": today, "name_value": "vneid-capnhat.top\n*.vneid-capnhat.top"},
                               {"not_before": "2020-01-01", "name_value": "old-vneid.com"}]).encode()
        return b"[]"
    if "log_list.json" in url:
        return json.dumps({"operators": [{"logs": [{"url": "https://ct.example/log/", "state": {"usable": {}},
                                                     "temporal_interval": {"start_inclusive": "2020-01-01T00:00:00Z",
                                                                           "end_exclusive": "2099-01-01T00:00:00Z"}}]}]}).encode()
    return None


PRE = leaf_precert(make_cert(["agrlbank-xacminh.com"]))


def fake_json(url, method="GET", body=None, headers=None, timeout=60):
    if url.endswith("get-sth"):
        return {"tree_size": 2}
    if "get-entries" in url:
        return {"entries": [{"leaf_input": leaf_x509(make_cert(["sacombank-online.vip", "www.sacombank-online.vip"])),
                             "extra_data": ""},
                            {"leaf_input": PRE[0], "extra_data": PRE[1]}]}
    if "api.github.com" in url and method == "GET":
        return [{"number": 7, "title": "Báo cáo: link lạ", "body": "### Đường link\n\nhttps://evn-thanhtoan.click/pay\n"}]
    if "api.github.com" in url:
        REPLIES.append((url, body)); return {}
    raise AssertionError(url)


REPLIES = []


def fake_ask(prompt, max_tokens=0):
    if "ước lượng xác suất" in prompt:
        doms = prompt.strip().splitlines()[-40:]
        return {"ket_qua": [{"d": d, "p": 0.9 if ("vneid" in d or "agrl" in d or "evn" in d) else 0.2} for d in doms
                            if "." in d and " " not in d]}
    if "agrlbank" in prompt or "evn-thanhtoan" in prompt:
        return {"verdict": "phishing", "confidence": 0.93, "brand": "Agribank", "reason": "Trang đăng nhập giả, đòi OTP."}
    return {"verdict": "suspicious", "confidence": 0.6, "brand": None, "reason": "Chưa rõ."}


def fake_page(d):
    if "vneid-capnhat" in d:
        return {"error": "URLError"}
    return {"final_url": f"https://{d}/", "title": "Đăng nhập", "text": "Nhập mật khẩu và mã OTP", "has_password": True,
            "mentions_otp": True, "apk_links": [], "form_actions": [], "external_hosts": [], "is_apk_download": False}


def main():
    common.http_get = sources.http_get = fake_get
    common.http_json = sources.http_json = ai.http_json = fake_json
    ai._ask = fake_ask
    ai.fetch_page = fake_page
    sources.time.sleep = lambda *_: None
    os.environ.update(GITHUB_TOKEN="x", GITHUB_REPOSITORY="me/canh-bao-link", SKIP_NRD="1")
    os.environ.pop("ANTHROPIC_API_KEY", None)
    out = tempfile.mkdtemp()
    try:
        run.main(out)
        stats = json.load(open(os.path.join(out, "stats.json"), encoding="utf-8"))
        vn = open(os.path.join(out, "blocklist-vn.txt"), encoding="utf-8").read().split()
        mob = open(os.path.join(out, "blocklist.txt"), encoding="utf-8").read().split()
        state = json.load(open(os.path.join(out, "state.json"), encoding="utf-8"))
        c = state["candidates"]
        print(json.dumps(stats, ensure_ascii=False, indent=1))
        # nguồn công khai
        assert stats["feeds"]["phishing-database"] == 3 and stats["feeds"]["urlhaus-online"] == 1, stats["feeds"]
        assert "google.com" not in mob and "good-feed-phish.com" in mob and "malware-host.ru" in mob
        # nhái thương hiệu VN trong nguồn công khai -> xác nhận ngay
        assert c["vietcombank-hoantien.xyz"]["status"] == "phishing" and "vietcombank-hoantien.xyz" in vn
        assert c["mbbank-cskh.online"]["status"] == "phishing"
        assert c["dichvucong-dancu.top"]["status"] == "phishing"
        # CT: crt.sh + đọc CT log (cả chứng chỉ thường và precert)
        assert "vneid-capnhat.top" in c and c["vneid-capnhat.top"]["status"] == "unreachable"
        assert "old-vneid.com" not in c
        assert "sacombank-online.vip" in c and "ct-log" in c["sacombank-online.vip"]["sources"]
        assert c["agrlbank-xacminh.com"]["status"] == "phishing" and c["agrlbank-xacminh.com"]["by"] == "ai"
        assert "agrlbank-xacminh.com" in vn
        # báo cáo cộng đồng -> AI xác minh -> trả lời và đóng issue
        assert c["evn-thanhtoan.click"]["status"] == "phishing"
        assert any("/issues/7/comments" in u for u, _ in REPLIES), REPLIES
        assert any(u.endswith("/issues/7") and b == {"state": "closed"} for u, b in REPLIES)
        # tay + review
        assert "evnquocgia.com" in vn
        assert c["sacombank-online.vip"]["status"] == "low"  # AI sàng lọc thấy ít khả năng
        assert "# Cần người xem lại" in open(os.path.join(out, "review.md"), encoding="utf-8").read()
        # chạy lần 2: không trả lời issue lặp lại, giữ trạng thái
        n = len(REPLIES)
        run.main(out)
        assert len(REPLIES) == n, "trả lời issue bị lặp"
        print("\nTẤT CẢ KIỂM THỬ ĐỀU QUA")
    finally:
        shutil.rmtree(out)


if __name__ == "__main__":
    main()
