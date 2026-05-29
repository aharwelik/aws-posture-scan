<p align="center">
  <img src="assets/banner.svg" alt="aws-posture-scan" width="100%">
</p>

<p align="center">
  <img src="https://github.com/aharwelik/aws-posture-scan/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/PowerShell-7%2B-0078d4" alt="PowerShell 7+">
  <img src="https://img.shields.io/badge/cloud-AWS-ff9900" alt="AWS">
  <img src="https://img.shields.io/badge/benchmark-CIS--style-ffb84d" alt="CIS">
  <img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT">
</p>

# aws-posture-scan

The **core of a cloud security posture management (CSPM) tool** for AWS, open and free. Collect a **read-only** snapshot of an account, then score it against a CIS-style benchmark and get a graded, per-domain report card with remediation. No agents, no SaaS, **your config never leaves the account.**

🌐 **Landing page:** [`web/index.html`](web/index.html) (ready for GitHub Pages)

> Sibling project: [azure-posture-scan](https://github.com/aharwelik/azure-posture-scan) — same engine, Azure benchmark.

---

## How it works

```
collect-aws-snapshot.sh  ──►  aws-snapshot.json  ──►  Invoke-AwsPostureScan.ps1  ──►  graded report
   (read-only `aws`, once)        (portable)             (offline, repeatable)       (text / json / html)
```

```bash
# 1) Collect — read-only, needs aws creds (SecurityAudit / ReadOnlyAccess)
./bash/collect-aws-snapshot.sh -o snap.json

# 2) Score — fully offline, produces a graded HTML report card
pwsh ./powershell/Invoke-AwsPostureScan.ps1 -SnapshotPath snap.json -Format html -OutFile report.html
```

Try the engine now against the bundled sample (no AWS needed):

```bash
pwsh ./powershell/Invoke-AwsPostureScan.ps1 -SnapshotPath examples/aws-snapshot.json -Format text
```

## Coverage

15+ controls across **IAM, S3, Logging (CloudTrail/Config), Network (VPC/Security Groups), KMS, and Database (RDS)**, mapped to CIS AWS guidance. The benchmark lives in [`controls/aws-cis.json`](controls/aws-cis.json) — each control is a dot-path + operator + remediation.

## Requirements

- **PowerShell 7+** (`pwsh`) for the scoring engine.
- **AWS CLI + `jq`** for live collection (SecurityAudit or ReadOnlyAccess credentials).

## Testing

```bash
bash tests/run-tests.sh    # 8 passed, 0 failed
```

> **Verification boundary (honest):** the **scoring engine** runs for real in CI against the sample snapshot (parse + JSON/HTML + grading verified). `collect-aws-snapshot.sh` talks to a **live account**, so CI only syntax-checks it — review and extend the read-only `aws` queries before relying on it. This is a transparent baseline, **not** a replacement for a managed CSPM.

## Author

**Anthony Harwelik** — security & AI engineering
📧 [aharwelik@gmail.com](mailto:aharwelik@gmail.com) · 🐙 [github.com/aharwelik](https://github.com/aharwelik)

<sub>© 2026 Anthony Harwelik · MIT License · Posture scoring without the price tag.</sub>
