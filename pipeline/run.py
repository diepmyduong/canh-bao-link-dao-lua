"""Chạy toàn bộ dây chuyền: thu thập -> săn -> AI xác minh -> xuất danh sách cho app.

Cách dùng:  python pipeline/run.py <thư mục dữ liệu>
Thư mục dữ liệu chứa state.json từ lần chạy trước và nhận các file kết quả.
Tắt từng phần bằng biến môi trường: SKIP_FEEDS, SKIP_CT, SKIP_NRD, SKIP_AI = 1.
"""
import datetime as dt
import json
import os
import sys

import ai
import sources
from common import CONFIG, ROOT, log, read_list, suffix_in
from scoring import official, score

NOW = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%MZ")
KEEP_DAYS = 60


def on(name):
    return os.environ.get(name, "0") != "1"


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    state_path = os.path.join(out_dir, "state.json")
    state = json.load(open(state_path, encoding="utf-8")) if os.path.exists(state_path) else {}
    cands = state.setdefault("candidates", {})
    allow = read_list(os.path.join(ROOT, "data", "allow.txt"))
    manual = read_list(os.path.join(ROOT, "data", "manual-block.txt"))

    def allowed(d):
        return official(d) is not None or suffix_in(d, allow)

    # 1. Danh sách công khai
    feeds, feed_stats = sources.fetch_feeds() if on("SKIP_FEEDS") else ({}, {})

    # 2. Săn chủ động: CT log + tên miền mới đăng ký + báo cáo cộng đồng
    hunted = {}
    if on("SKIP_CT"):
        for d in sources.ct_crtsh():
            hunted.setdefault(d, set()).add("ct-crtsh")
        for d in sources.ct_logs(state):
            hunted.setdefault(d, set()).add("ct-log")
    if on("SKIP_NRD"):
        for d in sources.nrd(CONFIG["nrd_days"]):
            hunted.setdefault(d, set()).add("nrd")
    reports = sources.github_reports()
    # Tên miền trong danh sách công khai mà nhái thương hiệu VN cũng là ứng viên đáng chú ý
    for d, src in feeds.items():
        hunted.setdefault(d, set()).add("feed:" + src)

    flagged = sources.interesting(hunted.keys())
    for _, d in reports:
        s, b, w = score(d)
        flagged[d] = (max(s, 40), b, w + ["community"])
    for d, (s, brand, why) in flagged.items():
        if allowed(d):
            continue
        c = cands.setdefault(d, {"first_seen": NOW, "status": "new", "checks": 0})
        c.update(score=s, brand=brand, why=why, last_seen=NOW,
                 sources=sorted(set(c.get("sources", [])) | hunted.get(d, set()) | ({"community"} if "community" in why else set())))
        if d in feeds and c["status"] in ("new", "low", "unreachable", "suspicious"):
            c["status"] = "phishing"; c["by"] = "feed:" + feeds[d]
    log(f"ứng viên nhái thương hiệu VN: {len(flagged)} (tổng đang theo dõi {len(cands)})")

    # 3. AI: sàng lọc nhanh rồi xác minh sâu
    if on("SKIP_AI") and ai.provider():
        log("AI:", ai.provider())
        reported = {d for _, d in reports}
        new = sorted((d for d, c in cands.items() if c["status"] == "new" and d not in reported),
                     key=lambda d: -cands[d]["score"])
        B = CONFIG["ai_triage_batch"]
        for i in range(CONFIG["ai_triage_calls"]):
            batch = new[i * B:(i + 1) * B]
            if not batch:
                break
            res = ai.triage(batch)
            for d in batch:
                if d in res:
                    cands[d]["ai_p"] = res[d]
                    cands[d]["status"] = "queued" if res[d] >= 0.5 else "low"
        deep = [d for d in reported if d in cands and cands[d]["status"] not in ("phishing", "legit")]
        deep += sorted((d for d, c in cands.items() if c["status"] in ("queued", "unreachable") and c["checks"] < 4),
                       key=lambda d: -(cands[d].get("ai_p", 0) + cands[d]["score"] / 200))
        for d in list(dict.fromkeys(deep))[: CONFIG["ai_deep_checks"]]:
            c = cands[d]
            v = ai.verify(d, ", ".join(c["why"]))
            c["checks"] += 1
            c["last_checked"] = NOW
            if not v:
                continue
            c["ai"] = {k: v[k] for k in ("verdict", "confidence", "brand", "reason")}
            c["page"] = v.get("page")
            if v["verdict"] == "phishing" and v["confidence"] >= 0.8:
                c["status"], c["by"] = "phishing", "ai"
            elif v["verdict"] in ("phishing", "suspicious"):
                c["status"] = "suspicious"
            elif v["verdict"] == "unreachable":
                c["status"] = "unreachable"
            else:
                c["status"] = v["verdict"]
            log(f"  {d}: {c['status']} ({v.get('confidence')}) {v.get('reason', '')[:90]}")

    # 4. Trả lời các báo cáo cộng đồng (mỗi trạng thái chỉ trả lời một lần)
    replied = state.setdefault("replied", {})
    for num, d in reports:
        c = cands.get(d, {})
        st = "official" if official(d) else c.get("status")
        if replied.get(str(num)) == st:
            continue
        replied[str(num)] = st
        if official(d):
            sources.github_issue_reply(num, f"`{d}` là tên miền chính thức ({official(d)}), không chặn.", True, ["hop-phap"])
        elif st == "phishing":
            sources.github_issue_reply(num, f"Đã xác nhận `{d}` là lừa đảo và đưa vào danh sách chặn. Cảm ơn bạn!\n\n"
                                            f"Lý do: {c.get('ai', {}).get('reason') or c.get('by')}", True, ["da-chan"])
        elif st == "legit":
            sources.github_issue_reply(num, f"AI đánh giá `{d}` có vẻ hợp pháp: {c.get('ai', {}).get('reason', '')}\n"
                                            "Người kiểm duyệt sẽ xem lại.", False, ["can-xem"])
        elif st in ("suspicious", "unreachable"):
            sources.github_issue_reply(num, f"`{d}` đáng ngờ, đang chờ người kiểm duyệt. {c.get('ai', {}).get('reason', '')}",
                                       False, ["can-xem"])

    # 5. Dọn dẹp ứng viên cũ không phải lừa đảo
    cutoff = (dt.datetime.utcnow() - dt.timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    for d in [d for d, c in cands.items() if c["status"] != "phishing" and c.get("last_seen", NOW) < cutoff]:
        del cands[d]

    # 6. Xuất kết quả
    confirmed = {d for d, c in cands.items() if c["status"] == "phishing"}
    vn = (confirmed | manual) - {d for d in confirmed | manual if allowed(d)}
    global_ = {d for d in feeds if not allowed(d)} - vn
    mobile = sorted(vn) + sorted(global_)[: max(0, CONFIG["mobile_list_max"] - len(vn))]

    def write(name, lines, header=""):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            if header:
                f.write(header)
            f.write("\n".join(lines) + ("\n" if lines else ""))

    hdr = f"# Cảnh Báo Link - danh sách chặn - cập nhật {NOW}\n"
    write("blocklist.txt", mobile, hdr)
    write("blocklist-vn.txt", sorted(vn), hdr)
    write("blocklist-full.txt", sorted(vn | global_), hdr)
    rows = ["domain,status,brand,score,ai_confidence,sources,first_seen,reason"]
    for d in sorted(cands, key=lambda d: cands[d]["first_seen"], reverse=True):
        c = cands[d]
        rows.append(",".join(str(x).replace(",", ";").replace("\n", " ") for x in (
            d, c["status"], c.get("brand") or "", c["score"], (c.get("ai") or {}).get("confidence", ""),
            "|".join(c.get("sources", [])), c["first_seen"], (c.get("ai") or {}).get("reason", ""))))
    write("vn-candidates.csv", rows)
    review = [f"# Cần người xem lại ({NOW})", "",
              "Tên miền AI thấy đáng ngờ nhưng chưa đủ chắc chắn. Nếu xác nhận lừa đảo: thêm vào `data/manual-block.txt`; "
              "nếu hợp pháp: thêm vào `data/allow.txt`.", "",
              "| Tên miền | Thương hiệu | Điểm | AI | Lý do |", "|---|---|---|---|---|"]
    for d, c in sorted(cands.items(), key=lambda x: -x[1]["score"]):
        if c["status"] == "suspicious":
            a = c.get("ai") or {}
            review.append(f"| `{d}` | {c.get('brand') or ''} | {c['score']} | {a.get('confidence', '')} | "
                          f"{(a.get('reason') or '').replace('|', '/')} |")
    write("review.md", review)
    by_status = {}
    for c in cands.values():
        by_status[c["status"]] = by_status.get(c["status"], 0) + 1
    stats = {"updated": NOW, "mobile_list": len(mobile), "vn_confirmed": len(vn), "global_feeds": len(global_),
             "candidates": by_status, "feeds": feed_stats, "hunted_domains_scanned": len(hunted),
             "community_reports": len(reports), "ai_provider": ai.provider()}
    json.dump(stats, open(os.path.join(out_dir, "stats.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    json.dump(state, open(state_path, "w", encoding="utf-8"), ensure_ascii=False)
    log("xong:", json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out"))
