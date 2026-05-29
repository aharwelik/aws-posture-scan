#!/usr/bin/env bash
# collect-aws-snapshot.sh - Build a read-only AWS posture snapshot via `aws`.
#
# Runs only read/list/describe `aws` commands and assembles the JSON snapshot
# consumed by Invoke-AwsPostureScan.ps1. Requires the AWS CLI + credentials with
# at least the SecurityAudit / ReadOnlyAccess managed policy.
#
# NOTE: talks to a live account, so CI validates SYNTAX (bash -n) only; it is
# not executed. Review before running. bash 3.2+ / jq required.
#
# Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
# License: MIT
set -euo pipefail

OUT="aws-snapshot.json"; PROFILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out) OUT="${2:-}"; shift 2;;
    -p|--profile) PROFILE="${2:-}"; shift 2;;
    -h|--help) echo "usage: collect-aws-snapshot.sh [-p profile] [-o out.json]"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
command -v aws >/dev/null 2>&1 || { echo "AWS CLI not found" >&2; exit 2; }
command -v jq  >/dev/null 2>&1 || { echo "jq not found" >&2; exit 2; }
AWSP=(); [ -n "$PROFILE" ] && AWSP=(--profile "$PROFILE")

acct="$(aws "${AWSP[@]}" sts get-caller-identity --query Account --output text 2>/dev/null || echo unknown)"

# Root MFA + root keys come from the IAM credential report / account summary.
root_mfa=$(aws "${AWSP[@]}" iam get-account-summary --query 'SummaryMap.AccountMFAEnabled' --output text 2>/dev/null || echo 0)
root_keys=$(aws "${AWSP[@]}" iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent' --output text 2>/dev/null || echo 0)

# Public buckets: buckets whose Block Public Access is not fully enabled.
pub_buckets=0
for b in $(aws "${AWSP[@]}" s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null); do
  cfg=$(aws "${AWSP[@]}" s3api get-public-access-block --bucket "$b" \
        --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]' \
        --output text 2>/dev/null || echo "False False False False")
  echo "$cfg" | grep -qi false && pub_buckets=$((pub_buckets+1))
done

# Security groups open to the world on 22/3389.
open_sg=$(aws "${AWSP[@]}" ec2 describe-security-groups \
  --query "SecurityGroups[?IpPermissions[?(FromPort==\`22\` || FromPort==\`3389\`) && IpRanges[?CidrIp=='0.0.0.0/0']]] | length(@)" \
  --output text 2>/dev/null || echo 0)

ct_multi=$(aws "${AWSP[@]}" cloudtrail describe-trails --query "trailList[?IsMultiRegionTrail==\`true\`] | length(@)" --output text 2>/dev/null || echo 0)

jq -n \
  --arg acct "$acct" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --argjson rootmfa "$([ "$root_mfa" = "1" ] && echo true || echo false)" \
  --argjson rootkeys "${root_keys:-0}" --argjson pub "${pub_buckets:-0}" \
  --argjson opensg "${open_sg:-0}" --argjson ctmulti "$([ "${ct_multi:-0}" -gt 0 ] 2>/dev/null && echo true || echo false)" \
  '{
    _meta: { account: ("acct (" + $acct + ")"), collectedUtc: $ts, tool: "collect-aws-snapshot" },
    iam:        { rootMfaEnabled: $rootmfa, rootAccessKeyCount: $rootkeys, strongPasswordPolicy: null, consoleUsersWithoutMfaCount: null },
    s3:         { publicBucketCount: $pub, bucketsWithoutEncryptionCount: null },
    cloudtrail: { multiRegionEnabled: $ctmulti, logValidationEnabled: null },
    config:     { recorderAllRegions: null },
    vpc:        { openMgmtSgCount: $opensg, defaultSgOpenCount: null, flowLogsAllVpcs: null },
    kms:        { keysWithoutRotationCount: null },
    rds:        { publicInstanceCount: null, unencryptedInstanceCount: null }
  }' > "$OUT"

echo "wrote snapshot -> $OUT"
echo "NOTE: null fields need extra read-only calls (password policy, encryption, flow logs); extend as needed." >&2
