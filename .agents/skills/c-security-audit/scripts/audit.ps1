# audit.ps1 - deterministic, agentless pre-pass for the c-security-audit skill.
# Emits one JSON finding per violation on stdout: {file,line,rule,cwe,severity,evidence}.
# Exit 0 = clean, exit 1 = violations found. 'note' findings are informational
# (a project's own gates decide them); high/medium findings are blocking. Windows PowerShell 5.1 compatible, no dependencies.
# Parameters:
#   -Root      project root to scan (default: current directory)
#   -Whitelist path fragments exempt from the allocator/atoi bans (the allocator
#            seam, plus non-shipped tests/tools). String-API, goto and realloc
#            self-assign checks still apply everywhere.
#   -Json      emit a single JSON array instead of one JSON object per line
param(
    [string]$Root = (Get-Location).Path,
    [string[]]$Whitelist = @('common\util.c', 'common/util.c', 'backends\', 'backends/',
                             'tests\', 'tools\'),
    [switch]$Json
)
$ErrorActionPreference = 'Stop'
$RootFull = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\', '/') + '\'
$findings = New-Object System.Collections.ArrayList

function Test-Whitelisted([string]$path) {
    foreach ($w in $Whitelist) { if ($path -like ('*' + $w + '*')) { return $true } }
    return $false
}

$excludeDirs = '\\(third_party|build|out|node_modules|\.git|\.agents)[\\]'
$files = Get-ChildItem -LiteralPath $RootFull.TrimEnd('\') -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { ($_.Extension -eq '.c' -or $_.Extension -eq '.h') -and $_.FullName -notmatch $excludeDirs }

function Add-Finding($file, $line, $rule, $cwe, $sev, $evidence) {
    $obj = [ordered]@{
        file     = $file.Substring($RootFull.Length).Replace('\', '/')
        line     = [int]$line
        rule     = $rule
        cwe      = $cwe
        severity = $sev
        evidence = ($evidence -replace '\s+', ' ').Trim()  # ConvertTo-Json escapes the text
    }
    [void]$findings.Add($obj)
}

foreach ($f in $files) {
    $n = 0
    $isWhite = Test-Whitelisted $f.FullName
    foreach ($ln in [System.IO.File]::ReadLines($f.FullName)) {
        $n++
        $t = $ln.Trim()
        if ($t.StartsWith('//') -or $t.StartsWith('*') -or $t.StartsWith('/*')) { continue }  # comment line
        # 1. raw atoi/atol/atof/strtod outside the allocator seam
        if (-not $isWhite -and $t -match '\b(atoi|atol|atof|strtod)\s*\(') {
            Add-Finding $f.FullName $n 'CERT-INT32-C' 'CWE-190' 'high' $ln
        }
        # 2. self-assign realloc:  p = realloc(p, ...)  loses the old block on failure.
        #    Compare normalized LHS and first argument (handles member chains like r->accept).
        $m = [regex]::Match($t, '^(.+?)\s*=\s*realloc\s*\(\s*([^,()]+)\s*[,)]')
        if ($m.Success) {
            $lhs = $m.Groups[1].Value -replace '\s', ''
            $arg = $m.Groups[2].Value -replace '\s', ''
            if ($lhs -eq $arg) {
                Add-Finding $f.FullName $n 'CONTROLLED-ALLOC-SELFASSIGN' 'CWE-401' 'high' $ln
            }
        }
        # 3. raw allocators outside the whitelist (free() is ownership teardown: allowed)
        if (-not $isWhite -and $t -match '\b(malloc|calloc|realloc)\s*\(') {
            Add-Finding $f.FullName $n 'CONTROLLED-ALLOC' 'CWE-401' 'medium' $ln
        }
        # 4. goto (style/flow; downgrade to note where a project gate bans it)
        if ($t -match '\bgoto\s+[A-Za-z_]\w*\s*[;:]') {
            Add-Finding $f.FullName $n 'PO10-FLOW-NO-GOTO' 'none' 'note' $ln
        }
        # 5. unbounded string APIs
        if ($t -match '\b(strcpy|strcat|sprintf|vsprintf)\s*\(') {
            Add-Finding $f.FullName $n 'CERT-STR31-C' 'CWE-120' 'high' $ln
        }
    }
}

if ($Json) {
    ConvertTo-Json @($findings) -Compress
} else {
    foreach ($v in $findings) { $v | ConvertTo-Json -Compress }
}
$blocking = @($findings | Where-Object { $_.severity -ne 'note' })
if ($blocking.Count -gt 0) { exit 1 } else { exit 0 }
