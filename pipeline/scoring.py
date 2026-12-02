"""Chấm điểm rủi ro theo tên miền (bản Python của Analyzer.java)."""
from common import CONFIG

OFFICIAL = CONFIG["official"]
BRANDS = CONFIG["brands"]
LONG = [b for b in BRANDS if len(b) >= 6]
BAD_TLD = {"top", "xyz", "cc", "icu", "buzz", "click", "online", "site", "shop", "vip", "live", "cyou", "sbs", "cfd",
           "info", "club", "work", "rest", "monster", "lol", "pw", "tk", "ml", "ga", "cf", "gq", "asia", "fun",
           "space", "store", "website", "life", "today"}
VN_SUFFIX = {"quocgia", "vietnam", "vn", "hotro", "cskh", "online", "bank", "app", "24h", "pay", "id", "gov", "mobile", "digital", "ebank", "smart"}
BAITS = ["dang-nhap", "dangnhap", "login", "xac-thuc", "xacthuc", "xac-minh", "xacminh", "cap-nhat", "capnhat", "otp",
         "hoan-tien", "hoantien", "nhan-qua", "nhanqua", "trung-thuong", "khoa-tai-khoan", "sinh-trac", "sinhtrachoc",
         "verify", "secure", "phat-nguoi", "kich-hoat", "hotro", "ho-tro", "cskh"]


def official(d):
    for o, name in OFFICIAL.items():
        if d == o or d.endswith("." + o):
            return name
    return None


def deconfuse(s):
    return (s.replace("rn", "m").replace("vv", "w").replace("0", "o").replace("1", "l")
            .replace("3", "e").replace("5", "s").replace("4", "a"))


def lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


BIGRAMS = {b: {b[i:i + 2] for i in range(len(b) - 1)} for b in LONG}


def near(t, b):
    """Gần giống (sai tối đa 2 ký tự), có lọc nhanh để chạy được trên hàng trăm nghìn tên miền."""
    if abs(len(t) - len(b)) > 2 or (t[0] != b[0] and t[-1] != b[-1]):
        return False
    bg = BIGRAMS[b]
    if sum(1 for i in range(len(t) - 1) if t[i:i + 2] in bg) < len(bg) - 4:
        return False
    return lev(t, b) <= 2


def score(d):
    """Trả về (điểm, thương hiệu bị nhái hoặc None, danh sách lý do)."""
    if official(d):
        return 0, None, ["official"]
    s, why, brand = 0, [], None
    tokens = d.replace("-", ".").split(".")
    flat = d.replace(".", "").replace("-", "")
    if "xn--" in d:
        s += 45; why.append("punycode")
    for b in LONG:
        if b in flat:
            brand = b; break
    if not brand:
        for b in BRANDS:
            if b in tokens or any(t.startswith(b) and t[len(b):] in VN_SUFFIX for t in tokens):
                brand = b; break
    if brand:
        s += 60; why.append("brand:" + brand)
    else:
        df = deconfuse(flat)
        dts = [deconfuse(t) for t in tokens if len(t) >= 5]
        for b in LONG:
            if b in df or any(near(t, b) for t in dts):
                brand = b; s += 55; why.append("lookalike:" + b); break
    tld = d.rsplit(".", 1)[-1]
    if tld in BAD_TLD:
        s += 25; why.append("tld:" + tld)
    for k in BAITS:
        if k in d:
            s += 20; why.append("bait:" + k); break
    if d.count(".") >= 4:
        s += 15; why.append("deep")
    return s, brand, why
