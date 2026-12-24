$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$collector = Join-Path $root 'ir_collect.ps1'
$env:IR_COLLECT_LIB_ONLY = '1'
. $collector
$env:IR_COLLECT_LIB_ONLY = ''

$out = Join-Path $PSScriptRoot 'out_v15_lib'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
$www = Join-Path $PSScriptRoot 'mock_www'
if (Test-Path -LiteralPath $www) { Remove-Item -LiteralPath $www -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $www 'uploads') -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $www 'uploads\shell.aspx'), 'mock', (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $www 'index.php'), 'mock', (New-Object System.Text.UTF8Encoding($false)))
(Get-Item -LiteralPath (Join-Path $www 'index.php')).LastWriteTime = (Get-Date).AddDays(-30)
New-Item -ItemType Directory -Path (Join-Path $out 'nginx\conf') -Force | Out-Null
$nconf = "server {`r`n  listen 8181;`r`n  root '" + ($www -replace '\\', '/') + "';`r`n  access_log '" + ($out -replace '\\', '/') + "/custom/access.log';`r`n}`r`n"
New-Item -ItemType Directory -Path (Join-Path $out 'custom') -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $out 'custom\access.log'), "127.0.0.1 - - [24/Dec/2026:10:00:00 +0800] `"GET / HTTP/1.1`" 200 1`r`n", (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $out 'nginx\conf\nginx.conf'), $nconf, (New-Object System.Text.UTF8Encoding($false)))
foreach ($d in @('meta', 'nginx', 'tomcat', 'iis', 'apache')) { New-Item -ItemType Directory -Path (Join-Path $out $d) -Force | Out-Null }

$IncidentStart = (Get-Date).AddHours(-6).ToString('yyyy-MM-dd HH:mm')
$IncidentEnd = (Get-Date).AddHours(1).ToString('yyyy-MM-dd HH:mm')
$script:Out = $out
$script:ProcCsv = ''
$script:Errors = New-Object System.Collections.ArrayList
$script:Notes = New-Object System.Collections.ArrayList
$script:Sampling = New-Object System.Collections.ArrayList
$script:SkippedBig = New-Object System.Collections.ArrayList

$r14 = Get-M14WebArtifacts
Write-Host ('M14=' + $r14)
$r15 = Get-M15EvtxText
Write-Host ('M15=' + $r15)
$csv = [System.IO.File]::ReadAllText((Join-Path $out 'webroot_recent.csv'), [System.Text.Encoding]::UTF8)
Write-Host ('WEBROOT_RECENT_OK=' + ($csv -match 'shell\.aspx' -and $csv -match 'SUSPICIOUS_NAME'))
$wp = [System.IO.File]::ReadAllText((Join-Path $out 'meta\web_paths.txt'), [System.Text.Encoding]::UTF8)
Write-Host ('WEB_PATHS_OK=' + ($wp -match 'COPIED_LOG nginx' -and $wp -match 'mock_www'))
$evx = [System.IO.File]::ReadAllText((Join-Path $out 'evtx_txt_info.txt'), [System.Text.Encoding]::UTF8)
Write-Host ('EVTX_TXT_INFO_OK=' + ($evx -match 'Security,Security\.xml,[1-9]'))
Write-Host ('EVTX_TXT_FILE_OK=' + (Test-Path -LiteralPath (Join-Path $out 'evtx_txt\Security.xml')) + ' size=' + (Get-Item -LiteralPath (Join-Path $out 'evtx_txt\Security.xml')).Length)
Write-Host ('ERRORS=' + $script:Errors.Count)
if ($script:Errors.Count -gt 0) { $script:Errors | ForEach-Object { Write-Host ('ERR ' + $_) } }
Write-Host ('NOTES=' + ($script:Notes -join ' | '))
