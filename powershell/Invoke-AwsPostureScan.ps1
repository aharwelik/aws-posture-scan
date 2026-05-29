#requires -Version 7.0
<#
.SYNOPSIS
    Score an AWS account's security posture against a CIS-style benchmark.
.DESCRIPTION
    Free, transparent CSPM core for AWS: collect a read-only posture snapshot
    (see collect-aws-snapshot.sh), then score it offline against a benchmark and
    get a graded report grouped by domain (IAM, S3, Logging, Network, KMS,
    Database). Controls are data (controls/aws-cis.json) -- tune without code.
.PARAMETER SnapshotPath
    Path to the posture snapshot JSON.
.PARAMETER ControlsPath
    Controls definition (default: controls/aws-cis.json).
.PARAMETER Format
    text | json | html  (default text)
.PARAMETER OutFile
    Optional output path.
.EXAMPLE
    ./Invoke-AwsPostureScan.ps1 -SnapshotPath examples/aws-snapshot.json -Format html -OutFile report.html
.NOTES
    Exit 0 = no failures, 1 = failures present, 2 = bad input.
    Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
    License: MIT
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SnapshotPath,
    [string]$ControlsPath = (Join-Path $PSScriptRoot '..' 'controls' 'aws-cis.json'),
    [ValidateSet('text','json','html')][string]$Format = 'text',
    [string]$OutFile
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $SnapshotPath)) { Write-Error "snapshot not found: $SnapshotPath"; exit 2 }
if (-not (Test-Path $ControlsPath)) { Write-Error "controls not found: $ControlsPath"; exit 2 }

$snapshot = Get-Content $SnapshotPath -Raw | ConvertFrom-Json
$controls = @(Get-Content $ControlsPath -Raw | ConvertFrom-Json)

$MISSING = [object]::new(); $script:MISSING = $MISSING
function Get-ByPath { param($Root,[string]$Path)
    $cur = $Root
    foreach ($seg in ($Path -split '\.')) {
        if ($null -eq $cur) { return $script:MISSING }
        $p = $cur.PSObject.Properties[$seg]
        if ($null -eq $p) { return $script:MISSING }
        $cur = $p.Value
    }
    return $cur
}
function Test-Control { param($Actual,[string]$Op,$Expected)
    if ($Actual -eq $script:MISSING) { return 'UNKNOWN' }
    $pass = switch ($Op) {
        'equals'{ $Actual -eq $Expected } 'notEquals'{ $Actual -ne $Expected }
        'isTrue'{ $Actual -eq $true } 'isFalse'{ $Actual -eq $false }
        'gte'{ [double]$Actual -ge [double]$Expected } 'lte'{ [double]$Actual -le [double]$Expected }
        'contains'{ @($Actual) -contains $Expected } default { throw "unknown op: $Op" }
    }
    if ($pass) { 'PASS' } else { 'FAIL' }
}
function ConvertTo-HtmlSafe { param([string]$s) ($s -replace '&','&amp;') -replace '<','&lt;' -replace '>','&gt;' }

$results = [System.Collections.Generic.List[object]]::new()
foreach ($c in $controls) {
    $actual = Get-ByPath $snapshot $c.path
    $results.Add([pscustomobject]@{
        Id=$c.id; Domain=$c.domain; Severity=$c.severity; Title=$c.title
        Status=(Test-Control $actual $c.op $c.expected)
        Observed= if ($actual -eq $script:MISSING) {'(not collected)'} else {"$actual"}
        Remediation=$c.remediation
    })
}
$pass=@($results|Where-Object Status -eq 'PASS').Count
$fail=@($results|Where-Object Status -eq 'FAIL').Count
$unk =@($results|Where-Object Status -eq 'UNKNOWN').Count
$scored=$pass+$fail
$score= if($scored -gt 0){[Math]::Round(100.0*$pass/$scored,1)}else{0}
$grade= if($score -ge 90){'A'}elseif($score -ge 80){'B'}elseif($score -ge 70){'C'}elseif($score -ge 60){'D'}else{'F'}

$report = switch ($Format) {
    'json' {
        [pscustomobject]@{ tool='AwsPostureScan'; scorePct=$score; grade=$grade
            summary=@{pass=$pass;fail=$fail;unknown=$unk}; controls=$results } | ConvertTo-Json -Depth 6
    }
    'html' {
        $rows = ($results | Sort-Object Domain,Id | ForEach-Object {
            "<tr class='$($_.Status.ToLower())'><td>$($_.Id)</td><td>$($_.Domain)</td><td>$($_.Severity)</td><td>$(ConvertTo-HtmlSafe $_.Title)</td><td><b>$($_.Status)</b></td><td>$(ConvertTo-HtmlSafe ([string]$_.Remediation))</td></tr>"
        }) -join "`n"
        @"
<!doctype html><html><head><meta charset=utf-8><title>AWS Posture Report</title>
<style>
:root{--ok:#16a34a;--bad:#dc2626;--unk:#ca8a04}
body{font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;background:#161e2d;color:#e8edf5}
header{padding:28px 32px;background:linear-gradient(135deg,#1b2330,#2a2118);border-bottom:1px solid #3a2f1c}
h1{margin:0;font-size:22px}.sub{color:#9aa6b6;margin-top:4px}
.cards{display:flex;gap:16px;padding:24px 32px;flex-wrap:wrap}
.card{background:#1d2738;border:1px solid #33405a;border-radius:12px;padding:18px 24px;min-width:120px}
.card .n{font-size:30px;font-weight:700}.grade{font-size:46px;font-weight:800;color:#ff9900}
table{width:calc(100% - 64px);margin:8px 32px 40px;border-collapse:collapse;background:#1a2334;border-radius:10px;overflow:hidden}
th,td{padding:9px 12px;border-bottom:1px solid #2a3650;text-align:left;font-size:13px}
th{background:#222d42;color:#cbd5e1}
tr.fail td{background:#2a1010}tr.pass td:first-child{border-left:3px solid var(--ok)}
tr.fail td:first-child{border-left:3px solid var(--bad)}tr.unknown td:first-child{border-left:3px solid var(--unk)}
td b{color:#fff}.foot{color:#7c8aa0;padding:0 32px 28px;font-size:12px}
</style></head><body>
<header><h1>AWS Security Posture Report</h1>
<div class=sub>$(ConvertTo-HtmlSafe ([string]$snapshot._meta.account)) &middot; generated by AwsPostureScan</div></header>
<div class=cards>
<div class=card><div class=grade>$grade</div><div>$score% controls passing</div></div>
<div class=card><div class=n style='color:var(--ok)'>$pass</div><div>passing</div></div>
<div class=card><div class=n style='color:var(--bad)'>$fail</div><div>failing</div></div>
<div class=card><div class=n style='color:var(--unk)'>$unk</div><div>not collected</div></div>
</div>
<table><tr><th>ID</th><th>Domain</th><th>Sev</th><th>Control</th><th>Status</th><th>Remediation</th></tr>
$rows
</table>
<div class=foot>Anthony Harwelik &middot; aharwelik@gmail.com &middot; github.com/aharwelik &middot; read-only assessment, not a substitute for a full audit</div>
</body></html>
"@
    }
    default {
        $lines=@("AWS Posture Scan  -  Grade $grade  ($score% : PASS $pass / FAIL $fail / UNKNOWN $unk)","")
        foreach($r in ($results|Sort-Object Domain,Id)){ $lines += ("{0,-9} {1,-9} {2,-6} {3}  [{4}]" -f $r.Id,$r.Domain,$r.Severity,$r.Title,$r.Status) }
        $lines -join "`n"
    }
}
if ($OutFile) { $report | Set-Content -Path $OutFile -Encoding utf8; Write-Host "wrote $OutFile" } else { $report }
if ($fail -gt 0) { exit 1 } else { exit 0 }
