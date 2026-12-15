---
title: Shell rewrite of CIS automation reaches 28/28
date: 2026-12-15
summary: Ansible replaced by Bash playbooks; live cycle on cis-victim-test went 4/28 to 28/28 PASS
---

# Shell rewrite of CIS automation reaches 28/28

## What happened
- Branch `refactor/shell-minimal` replaces the Ansible roles with `playbooks/{infra,setup,verify,cis}.sh`, `audit/`, `remediation/`, `common/` and CSV reports.
- Live run on cis-controller + cis-victim-test after a test-only break script: audit 4/28, remediate 16 FIXED, manual 6 FIXED + 1 ERROR, reaudit 28/28 PASS, verify final 10/10 PASS. Evidence in `evidence/run-20261215/`.

## Bugs found only on real hosts
- AWS CLI on Windows emits CRLF, so the generated host IP file carried `\r` and `setup.sh` refused to run; stripped in `ec2()` and `load_config`.
- 7.1.13 flagged snap SUID binaries as UNOWNED; now classified as SNAP.
- 2.1.4: `systemctl mask` fails when the unit file lives in `/etc/systemd/system`; `mask_unit` backs it up, removes it, then masks.

## Next steps
- Container test (phase 7 step 1) not run: Docker Desktop was closed.
- Branch not pushed; test artifacts remain on cis-victim-test.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
