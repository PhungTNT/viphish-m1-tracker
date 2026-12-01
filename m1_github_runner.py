import csv, datetime, json, re, urllib.parse, urllib.request
from pathlib import Path

DATA_DIR = Path("data")
DATA_DIR.mkdir(exist_ok=True)

CT_CSV = DATA_DIR / "ct_alerts.csv"
BL_CSV = DATA_DIR / "blacklist_first_seen.csv"
QUEUE_TXT = DATA_DIR / "m1_to_m2_queue.txt"
REPORT_MD = Path("README.md")

ACTION_KW = (
    "vietcombank", "vcb", "bidv", "vietinbank", "agribank", "techcombank",
    "mbbank", "acb", "vpbank", "tpbank", "sacombank", "momo", "zalopay",
    "vnpay", "dichvucong", "vneid", "gdt", "baohiem", "viettel", "vnpost",
    "dangnhap", "xacminh", "baomat", "hoantien", "cskh"
)

OFFICIAL_DOMAINS = {
    "vietcombank.com.vn", "bidv.com.vn", "vietinbank.vn", "agribank.com.vn",
    "techcombank.com", "mbbank.com.vn", "acb.com.vn", "vpbank.com.vn",
    "tpb.vn", "sacombank.com.vn", "momo.vn", "zalopay.vn", "vnpay.vn",
    "dichvucong.gov.vn", "vneid.gov.vn", "gdt.gov.vn", "baohiemxahoi.gov.vn"
}
BRAND_LABELS = {d.split(".")[0] for d in OFFICIAL_DOMAINS if len(d.split(".")[0]) >= 4}

def levenshtein(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]

def score_domain(raw_domain: str):
    d = raw_domain.lower().strip().lstrip("*.")
    if not d or d.endswith((".gov.vn", ".edu.vn", ".mil.vn")):
        return 0, []
    bare = d[4:] if d.startswith("www.") else d
    if any(bare == od or bare.endswith("." + od) for od in OFFICIAL_DOMAINS):
        return 0, []

    reasons, score = [], 0
    is_idn = "xn--" in bare
    try:
        decoded = bare.encode("ascii").decode("idna") if is_idn else bare
    except Exception:
        decoded = bare

    matched_kw = [k for k in ACTION_KW if k in decoded]
    if matched_kw:
        score += 2
        reasons.append(f"kw:{','.join(matched_kw[:3])}")

    main_label = decoded.split(".")[0]
    if len(main_label) >= 4:
        for bl in BRAND_LABELS:
            if abs(len(main_label) - len(bl)) <= 2 and levenshtein(main_label, bl) <= 2:
                score += 2
                reasons.append(f"lev<=2:{bl}" + ("(IDN)" if is_idn else ""))
                break
    return score, reasons

# Nạp dữ liệu cũ
if not CT_CSV.exists():
    with open(CT_CSV, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(["ct_timestamp_utc", "domain", "issuer", "score", "reasons"])

if not BL_CSV.exists():
    with open(BL_CSV, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(["first_seen_utc", "source", "domain", "url"])

seen_ct = {}
with open(CT_CSV, "r", encoding="utf-8", errors="ignore") as f:
    next(f, None)
    for r in csv.reader(f):
        if len(r) >= 2:
            seen_ct[r[1]] = r[0]

seen_bl = set()
with open(BL_CSV, "r", encoding="utf-8", errors="ignore") as f:
    next(f, None)
    for r in csv.reader(f):
        if len(r) >= 3:
            seen_bl.add((r[1], r[2]))

now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

# 1. Quét Certificate Transparency từ crt.sh theo từ khóa thương hiệu VN
new_ct_rows, new_queue = [], []
for kw in ("vietcombank", "vneid", "dichvucong", "mbbank", "bidv", "techcombank", "agribank", "momo", "zalopay"):
    try:
        url = f"https://crt.sh/?q=%25{kw}%25&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            for row in json.loads(resp.read().decode())[:60]:
                issuer = str(row.get("issuer_name", ""))[:80]
                logged_at = str(row.get("entry_timestamp") or now_utc)
                for raw_d in str(row.get("name_value", "")).splitlines():
                    d = raw_d.lower().strip().lstrip("*.")
                    if d and d not in seen_ct:
                        sc, rsn = score_domain(d)
                        if sc >= 2:
                            seen_ct[d] = logged_at
                            new_ct_rows.append([logged_at, d, issuer, sc, ";".join(rsn)])
                            new_queue.append(f"https://{d}")
    except Exception:
        pass

if new_ct_rows:
    with open(CT_CSV, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(new_ct_rows)
    with open(QUEUE_TXT, "a", encoding="utf-8") as fq:
        fq.write("\n".join(new_queue) + "\n")

# 2. Quét danh sách đen (OpenPhish, PhishStats, ChongLuaDao) ghi first_seen_utc
new_bl_rows = []
def add_bl(source: str, u: str):
    host = (urllib.parse.urlparse(u).hostname or "").lower().lstrip("www.")
    if host and (source, host) not in seen_bl:
        seen_bl.add((source, host))
        new_bl_rows.append([now_utc, source, host, u])

try:
    with urllib.request.urlopen("https://openphish.com/feed.txt", timeout=15) as resp:
        for line in resp.read().decode(errors="ignore").splitlines():
            if line.startswith(("http://", "https://")):
                add_bl("OpenPhish", line.strip())
except Exception:
    pass

try:
    req = urllib.request.Request("https://phishstats.info:2096/api/phishing?_sort=-id&_size=250", headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        for item in json.loads(resp.read().decode()):
            u = (item.get("url") or "").strip()
            if u.startswith(("http://", "https://")):
                add_bl("PhishStats", u)
except Exception:
    pass

for cld_url in ("https://api.chongluadao.vn/v2/blacklist", "https://chongluadao.vn/api/blacklist"):
    try:
        req = urllib.request.Request(cld_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            items = data if isinstance(data, list) else data.get("data", [])
            for it in items[:500]:
                u = it if isinstance(it, str) else (it.get("url") or "")
                if u.startswith(("http://", "https://")):
                    add_bl("ChongLuaDao", u.strip())
            break
    except Exception:
        pass

if new_bl_rows:
    with open(BL_CSV, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(new_bl_rows)

# 3. Cập nhật thống kê RQ1 ra README.md để theo dõi trực tiếp trên web
matched = 0
with open(BL_CSV, "r", encoding="utf-8", errors="ignore") as f:
    next(f, None)
    for r in csv.reader(f):
        if len(r) >= 3 and r[2] in seen_ct:
            matched += 1

REPORT_MD.write_text(
    f"# ViPhish M1 — Giám sát Certificate Transparency & Danh sách đen (24/7)\n\n"
    f"- **Cập nhật lần cuối (UTC):** `{now_utc}`\n"
    f"- **Tổng cảnh báo CT đã ghi nhận (`data/ct_alerts.csv`):** `{len(seen_ct)}` domain\n"
    f"- **Tổng mốc danh sách đen đã ghi (`data/blacklist_first_seen.csv`):** `{len(seen_bl)}` cặp (nguồn, domain)\n"
    f"- **Số domain khớp chéo CT $\leftrightarrow$ Danh sách đen (RQ1):** `{matched}` domain\n",
    encoding="utf-8"
)
