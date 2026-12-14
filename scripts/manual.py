# =============================================================================
# manual.py - Ghi nhan ket qua danh gia THU CONG (8 rule Manual) gan voi bang chung
# Cach dung: python3 scripts/manual.py <host> <ip> <run> [--rule ID --status PASS|FAIL --reason "..."]
# Nguyen tac: ket qua chi hop le khi gan chat voi file bang chung:
#   reports/<host>/<run>/<rule>.txt (output collector) + target.json (host/ip/run)
#   quyet dinh luu o <rule>.json kem sha256 cua file bang chung, ly do, thoi diem.
#   Neu bang chung bi sua (sha256 doi), thieu, hoac khac may -> rule ve PENDING.
# In ra JSON {rule_id: PASS|FAIL|PENDING} de playbook doc.
# =============================================================================
"""Record reviewed evidence. Missing or unrelated evidence always yields PENDING."""
import argparse
import csv
import hashlib
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re

# ROOT: thu muc goc du an
ROOT = Path(__file__).resolve().parents[1]


def main():
    # Tham so: host, ip, run (ma lan thu thap bang chung); tuy chon ghi quyet dinh cho 1 rule
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("ip", type=ipaddress.IPv4Address)
    p.add_argument("run")
    p.add_argument("--rule")
    p.add_argument("--status", choices=["PASS", "FAIL"])
    p.add_argument("--reason")
    args = p.parse_args()
    # Chong path traversal: host/run chi gom ky tu an toan
    if not re.fullmatch(r"[A-Za-z0-9-]+", args.host) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.run):
        p.error("Invalid host or evidence run")
    # Lay danh sach rule Manual tu controls.csv, mac dinh tat ca PENDING;
    # ghi quyet dinh thi bat buoc co rule hop le + status + ly do
    with (ROOT / "controls.csv").open(encoding="utf-8-sig") as source:
        statuses = {r["id"]: "PENDING" for r in csv.DictReader(source) if r["type"] == "Manual"}
    if args.rule and (args.rule not in statuses or not args.status or not (args.reason or "").strip()):
        p.error("Specify a manual ID, status and rationale")
    # target.json phai khop dung host/ip/run, neu khong thi khong tin bang chung nao
    folder = ROOT / "reports" / args.host / args.run
    identity = {"host": args.host, "ip": str(args.ip), "run": args.run}
    manifest = folder / "target.json"
    if not manifest.is_file() or json.loads(manifest.read_text()) != identity:
        if args.rule:
            p.error("No matching evidence run")
        print(json.dumps(statuses))
        return
    # File tao ra chi chu so huu doc duoc
    os.umask(0o077)
    # Voi tung rule Manual: can file bang chung khong rong; tinh sha256;
    # ghi quyet dinh (mo che do 'x' = khong ghi de quyet dinh cu);
    # chi chap nhan quyet dinh co du truong va khop host/ip/run/sha256
    for rule in statuses:
        evidence = folder / f"{rule}.txt"
        decision = folder / f"{rule}.json"
        if not evidence.is_file() or not evidence.read_bytes().strip():
            if args.rule == rule:
                p.error("Missing evidence")
            continue
        binding = dict(identity, id=rule, sha256=hashlib.sha256(evidence.read_bytes()).hexdigest())
        if args.rule == rule:
            with decision.open("x") as out:
                json.dump(dict(binding, status=args.status, reason=args.reason,
                               reviewed_at=datetime.now(timezone.utc).isoformat()), out, ensure_ascii=False)
        if decision.is_file():
            record = json.loads(decision.read_text())
            if (all(record.get(k) == v for k, v in binding.items()) and record.get("reason")
                    and record.get("reviewed_at") and record.get("status") in ("PASS", "FAIL")):
                statuses[rule] = record["status"]
    print(json.dumps(statuses))


if __name__ == "__main__":
    main()
