# =============================================================================
# dashboard.py - Tao trang HTML so sanh TRUOC / SAU hardening tu 2 log cis_report
# Cach dung: python3 scripts/dashboard.py <log_truoc> <log_sau> <file_html_ra>
#            [--initial log_verify_initial] [--final log_verify_final]
# Kiem tra chat che log dau vao (dung 1 host, khong bi ngat, du 28 rule, so dem
# khop) roi ve bang: ty le PASS/28, so rule tu dong dat /20, thu cong /8, va tung rule.
# =============================================================================
"""Render a private, offline comparison from two complete cis_report logs."""
import argparse
import csv
import re
from collections import Counter
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


# load: doc 1 log ket qua (bo ma mau ANSI), lay trang thai tung rule;
# bao loi neu log thieu/ghep nhieu lan chay/rule la/rule tu dong ma PENDING/so dem lech
def load(path, controls):
    text = re.sub(r"\x1b\[[0-9;]*m", "", path.read_text())
    hosts = re.findall(r"^Host: (\S+)\s*$", text, re.M)
    if len(hosts) != 1 or re.search(r"^\[(TASK ERROR|UNREACHABLE)\]", text, re.M):
        raise ValueError(f"{path}: missing, interrupted or combined run")
    rows = {}
    for state, rule in re.findall(r"^\[(PASS|FAIL|ERROR|PENDING)\]\s+([\d.]+)\b", text, re.M):
        if rule in rows or rule not in controls:
            raise ValueError(f"{path}: duplicate or unknown ID {rule}")
        if state == "PENDING" and controls[rule]["type"] != "Manual":
            raise ValueError(f"{path}: automated rule pending")
        rows[rule] = state
    if rows.keys() != controls.keys():
        raise ValueError(f"{path}: expected the 28 assigned rules")
    counts = Counter(rows.values())
    for label in ("PASS", "FAIL", "ERROR", "PENDING"):
        if re.findall(rf"^{label}: (\d+)$", text, re.M) != [str(counts[label])]:
            raise ValueError(f"{path}: inconsistent {label} count")
    return hosts[0], rows


# health: tom tat log verify_application (ung dung con chay khong)
def health(path):
    if not path:
        return "Chưa có log"
    text = path.read_text()
    if not re.search(r"unreachable=0\s+failed=0", text) or re.search(r"(?:unreachable|failed)=[1-9]", text):
        return "Lỗi hoặc thiếu kết quả"
    return " · ".join(escape(x) for x in re.findall(
        r'"([^"\n]{1,60}: (?:200 - )?(?:PASS|SKIPPED|FAIL))"', text
    )) or "Chưa có bằng chứng dịch vụ"


# main: doc controls.csv (28 rule), nap 2 log, dung HTML (escape du lieu chong chen ma),
# ghi file moi (che do 'x' -> khong ghi de)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--initial", type=Path)
    parser.add_argument("--final", type=Path)
    args = parser.parse_args()
    with (ROOT / "controls.csv").open(encoding="utf-8-sig") as source:
        controls = {r["id"]: r for r in csv.DictReader(source)}
    if len(controls) != 28:
        raise ValueError("Expected 28 IDs")
    host, before = load(args.before, controls)
    other, after = load(args.after, controls)
    if host != other:
        raise ValueError("Different targets")
    cards = []
    for name, data, verification in (("Trước", before, args.initial), ("Sau", after, args.final)):
        count = Counter(data.values())
        auto = sum(data[k] == "PASS" and row["type"] == "Automated" for k, row in controls.items())
        cards.append(f"""<section><b>{name}</b><h2>{count['PASS']}/28 · {count['PASS']/28:.2%}</h2>
        Tự động đạt {auto}/20 · Thủ công đã đánh giá {8-count['PENDING']-sum(data[k]=='ERROR' and r['type']=='Manual' for k,r in controls.items())}/8
        <p>FAIL {count['FAIL']} · ERROR {count['ERROR']} · PENDING {count['PENDING']}</p>
        <small>{health(verification)}</small></section>""")
    rows = []
    for k, row in controls.items():
        rows.append(f"""<tr><td>{escape(k)}<br><small>{escape(row['level'])} · {escape(row['type'])}</small>
        <td>{escape(row['check'])}<td class="{before[k]}">{before[k]}<td class="{after[k]}">{after[k]}</tr>""")
    delta = list(after.values()).count("PASS") - list(before.values()).count("PASS")
    page = f"""<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <title>NT542 · CIS Ubuntu 24.04</title><style>
    body{{max-width:1080px;margin:4vw auto;padding:0 16px;font:16px/1.55 system-ui;color:#15364a}}
    article{{display:flex;gap:16px;flex-wrap:wrap}}section{{flex:1 1 300px;padding:22px;background:#edf5f6;border-radius:14px}}
    small{{color:#506977}}h2{{font-size:32px;margin:0}}table{{border-collapse:collapse;width:100%}}
    th,td{{padding:12px 6px;text-align:left;border-bottom:1px solid #cadce1}}th{{background:white;position:sticky;top:0}}
    .PASS{{color:#006548}}.FAIL,.ERROR{{color:#a52019}}.PENDING{{color:#865300}}div{{overflow:auto}}
    </style><h1>NT542 · Ubuntu 24.04</h1><p>{escape(host)} · 28 tiêu chí được giao · Thay đổi {delta:+d} mục đạt</p>
    <article>{''.join(cards)}</article><p>Tỷ lệ tính trên 28 mục. Các mục chờ đánh giá và lỗi không được tính đạt.</p>
    <div><table><thead><tr><th>CIS ID<th>Nội dung kiểm tra<th>Trước<th>Sau</tr></thead>
    <tbody>{''.join(rows)}</tbody></table></div></html>"""
    with args.output.open("x", encoding="utf-8") as output:
        output.write(page)


if __name__ == "__main__":
    main()
