#!/usr/bin/env python3
# =============================================================================
# init_manual_results.py - Khoi tao file ket qua danh gia thu cong cho tung Victim
#   --check            : chi kiem tra file mau manual_results.yml.example cua 4 member
#                        (moi member dung 2 rule Manual, tat ca PENDING)
#   --target X --ip Y  : tao roles/memberN/vars/manual_results.X.Y.yml tu file mau;
#                        da ton tai thi GIU NGUYEN (khong ghi de ket qua da danh gia)
# =============================================================================

import argparse
import ipaddress
import os
import re
from pathlib import Path

import yaml

project = Path(__file__).resolve().parents[1]

# Doc tham so; khi tao file thi bat buoc target hop le va IP IPv4 hop le
parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true")
parser.add_argument("--target")
parser.add_argument("--ip")
args = parser.parse_args()

if not args.check:
    if not args.target or not args.ip:
        parser.error("--target and --ip are required")

    if not re.fullmatch(r"[a-zA-Z0-9-]+", args.target):
        parser.error("Invalid target name")

    ipaddress.IPv4Address(args.ip)

# Kiem tra file mau cua 4 member
templates = []

for number in range(1, 5):
    member = f"member{number}"
    directory = project / "roles" / member / "vars"
    template = directory / "manual_results.yml.example"

    content = template.read_text()
    data = yaml.safe_load(content)
    results = data[f"{member}_manual_results"]

    if len(results) != 2:
        raise SystemExit(f"[ERROR] {member}: expected 2 manual rules")

    if any(status != "PENDING" for status in results.values()):
        raise SystemExit(f"[ERROR] {member}: template must contain PENDING only")

    templates.append((directory, content))
    print(f"[PASS] {member}: 2 PENDING manual rules")

# Che do --check: dung tai day
if args.check:
    print("[PASS] All 8 manual rules are initialized as PENDING")
    raise SystemExit(0)

# Tao file rieng theo may (quyen 600, mo che do 'x' -> khong ghi de)
filename = f"manual_results.{args.target}.{args.ip}.yml"

os.umask(0o077)

for directory, content in templates:
    destination = directory / filename

    try:
        with destination.open("x") as output:
            output.write(content)

        print(f"[CREATED] {destination}")

    except FileExistsError:
        print(f"[PRESERVED] {destination}")

print(f"[INFO] cis_manual_results_file={filename}")
