$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$collector = Join-Path $root 'ir_collect.ps1'
$py = 'D:\Base\apps\python310\current\python.exe'
$script:fail = 0
$script:pass = 0
function Check([bool]$cond, [string]$msg) {
    if ($cond) { $script:pass++; Write-Host ('PASS ' + $msg) }
    else { $script:fail++; Write-Host ('FAIL ' + $msg) }
}
function Wait-Done([string]$dir, [int]$timeoutSec) {
    $t0 = Get-Date
    $ri = Join-Path $dir 'run_info.txt'
    while (((Get-Date) - $t0).TotalSeconds -lt $timeoutSec) {
        if (Test-Path -LiteralPath $ri) {
            $txt = $null
            try { $txt = [System.IO.File]::ReadAllText($ri, [System.Text.Encoding]::UTF8) } catch {}
            if ($txt -match '(?m)^done=') { return $true }
        }
        Start-Sleep -Seconds 2
    }
    return $false
}

# ---------- 1. 库函数单测 ----------
$env:IR_COLLECT_LIB_ONLY = '1'
. $collector
$env:IR_COLLECT_LIB_ONLY = ''
$h = Get-GatewayHints ("192.0.2.2  00-00-5e-00-01-01  dynamic" + "`r`n" + "192.0.2.1  00-00-5e-00-01-02  dynamic")
Check ((($h -join "`n") -match '172\.24\.3\.2 = 00-00-5e-00-01-01') -and (($h -join "`n") -match 'VRRP')) 'VRRP 虚 MAC 识别'
$h2 = Get-GatewayHints '192.168.1.1  00-00-0c-07-ac-01  dynamic'
Check ((($h2 -join "`n") -match 'HSRP')) 'HSRP 虚 MAC 识别'
$h3 = Get-GatewayHints '192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic'
Check ((($h3 -join "`n") -match '未发现')) '普通 MAC 无提示'
$script:NginxEntries.Clear()
Parse-NginxConf ("server {" + "`r`n" + "  listen 8181;" + "`r`n" + "  server_name 203.0.113.24:8181;" + "`r`n" + "  location / { proxy_pass http://198.51.100.24:8085; }" + "`r`n" + "}") 'nginx.conf'
$e = $null
if ($script:NginxEntries.Count -gt 0) { $e = $script:NginxEntries[0] }
Check (($script:NginxEntries.Count -eq 1) -and ($e.Listen -eq '8181') -and ($e.ServerName -eq '203.0.113.24:8181') -and ($e.ProxyPass -eq 'http://198.51.100.24:8085')) 'nginx 代理配置解析'

# ---------- 2. 管理员全量采集 ----------
$outAdmin = Join-Path $PSScriptRoot 'out_collect'
if (Test-Path -LiteralPath $outAdmin) { Remove-Item -LiteralPath $outAdmin -Recurse -Force }
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Out $outAdmin -IncidentStart '2026-11-26 00:00' -IncidentEnd '2026-11-28 00:00' | Out-Null
Check (Wait-Done $outAdmin 5) '管理员全量采集完成(run_info done=)'
foreach ($rel in @('summary.md','manifest.csv','run_info.txt','evtx_info.txt','errors.txt','logs_freshness.csv','meta\host.txt','meta\arp.txt','proc\processes.csv','meta\manifest.json')) {
    Check (Test-Path -LiteralPath (Join-Path $outAdmin $rel)) ('产物存在 ' + $rel)
}
$sum = ''
if (Test-Path -LiteralPath (Join-Path $outAdmin 'summary.md')) { $sum = [System.IO.File]::ReadAllText((Join-Path $outAdmin 'summary.md'), [System.Text.Encoding]::UTF8) }
Check ($sum -match '事件日志覆盖') 'summary 含事件日志覆盖'
Check ($sum -match '已滚动') 'summary 含已滚动标注'
Check ($sum -match '管理员组成员') 'summary 含管理员组'
$riTxt = ''
if (Test-Path -LiteralPath (Join-Path $outAdmin 'run_info.txt')) { $riTxt = [System.IO.File]::ReadAllText((Join-Path $outAdmin 'run_info.txt'), [System.Text.Encoding]::UTF8) }
Check ($riTxt -match 'admin=True') 'run_info admin=True'
$evx = ''
if (Test-Path -LiteralPath (Join-Path $outAdmin 'evtx_info.txt')) { $evx = [System.IO.File]::ReadAllText((Join-Path $outAdmin 'evtx_info.txt'), [System.Text.Encoding]::UTF8) }
Check ($evx -match 'Security' -and $evx -match 'NumberOfLogRecords') 'evtx_info 非空且有 Security'
# manifest 抽验
$mOk = $false
if (Test-Path -LiteralPath (Join-Path $outAdmin 'manifest.csv')) {
    foreach ($row in ([System.IO.File]::ReadAllLines((Join-Path $outAdmin 'manifest.csv'), [System.Text.Encoding]::UTF8))) {
        if ($row -match '^meta\\host\.txt,') {
            $parts = $row.Split(',')
            $fp = Join-Path $outAdmin 'meta\host.txt'
            $sha = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLower()
            if ($parts.Length -ge 4 -and $parts[3] -eq $sha) { $mOk = $true }
        }
    }
}
Check $mOk 'manifest.csv sha256 抽验 meta\host.txt'
$errTxt = ''
if (Test-Path -LiteralPath (Join-Path $outAdmin 'errors.txt')) { $errTxt = [System.IO.File]::ReadAllText((Join-Path $outAdmin 'errors.txt'), [System.Text.Encoding]::UTF8) }
Check ($errTxt.Trim() -eq '') '管理员 run errors.txt 为空'

# ---------- 3. 300MB 抽样 + mock nginx + VRRP/proxy 摘要 ----------
$bigOk = $false
$mockNginx = 'C:\nginx'
$outBig = Join-Path $PSScriptRoot 'out_big'
if (-not (Test-Path -LiteralPath $mockNginx)) {
    try {
        New-Item -ItemType Directory -Path (Join-Path $mockNginx 'conf') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $mockNginx 'logs') -Force | Out-Null
        $conf = "server {`r`n  listen 8181;`r`n  server_name 203.0.113.24:8181;`r`n  location / { proxy_pass http://198.51.100.24:8085; }`r`n}`r`n"
        [System.IO.File]::WriteAllText((Join-Path $mockNginx 'conf\nginx.conf'), $conf, (New-Object System.Text.UTF8Encoding($false)))
        $errLog = "2026/12/24 10:00:00 [error] 1#0: *1 access forbidden by rule, client: 192.0.2.2, server: 203.0.113.24, request: ""GET /app/login_submit.php HTTP/1.1"", host: 203.0.113.24:8181, upstream: ""http://198.51.100.24:8085/app/login_submit.php"", upstream_status: 502, HTTP/1.1"" 502`r`n"
        [System.IO.File]::WriteAllText((Join-Path $mockNginx 'logs\error.log'), $errLog, (New-Object System.Text.UTF8Encoding($false)))
        & $py (Join-Path $PSScriptRoot 'make_big.py') | Out-Null
        Check ($LASTEXITCODE -eq 0) 'make_big.py 生成 300MB 样本'
        $old = (Get-Date).AddDays(-10)
        (Get-Item -LiteralPath (Join-Path $mockNginx 'logs\access.log')).LastWriteTime = $old
        (Get-Item -LiteralPath (Join-Path $mockNginx 'logs\error.log')).LastWriteTime = (Get-Date)
        if (Test-Path -LiteralPath $outBig) { Remove-Item -LiteralPath $outBig -Recurse -Force }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Out $outBig | Out-Null
        Check (Wait-Done $outBig 5) '300MB mock 采集完成'
        $headF = Join-Path $outBig 'nginx\logs\access.log.head'
        $tailF = Join-Path $outBig 'nginx\logs\access.log.tail'
        Check (Test-Path -LiteralPath $headF) 'access.log.head 生成'
        Check (Test-Path -LiteralPath $tailF) 'access.log.tail 生成'
        if (Test-Path -LiteralPath $headF) { Check ((Get-Item -LiteralPath $headF).Length -eq 1048576) ('head 大小 1MB 实际=' + (Get-Item -LiteralPath $headF).Length) }
        if (Test-Path -LiteralPath $tailF) { $tl = (Get-Item -LiteralPath $tailF).Length; Check (($tl -gt 1000000) -and ($tl -le 20971520)) ('tail 大小在 1MB~20MB 实际=' + $tl) }
        $samp = ''
        if (Test-Path -LiteralPath (Join-Path $outBig 'sampling.txt')) { $samp = [System.IO.File]::ReadAllText((Join-Path $outBig 'sampling.txt'), [System.Text.Encoding]::UTF8) }
        Check ($samp -match 'access\.log') 'sampling.txt 记有 access.log'
        $skip = ''
        if (Test-Path -LiteralPath (Join-Path $outBig 'skipped_big.txt')) { $skip = [System.IO.File]::ReadAllText((Join-Path $outBig 'skipped_big.txt'), [System.Text.Encoding]::UTF8) }
        Check ($skip -notmatch 'access\.log') 'skipped_big.txt 不含 access.log'
        $sum2 = ''
        if (Test-Path -LiteralPath (Join-Path $outBig 'summary.md')) { $sum2 = [System.IO.File]::ReadAllText((Join-Path $outBig 'summary.md'), [System.Text.Encoding]::UTF8) }
        Check ($sum2 -match '反向代理网关') 'summary 识别反向代理'
        Check ($sum2 -match 'proxy_pass http://192\.168\.27\.24:8085') 'summary 含 proxy_pass 地址'
        Check ($sum2 -match 'stopped') 'summary 标记 stopped 日志'
        $fr = ''
        if (Test-Path -LiteralPath (Join-Path $outBig 'logs_freshness.csv')) { $fr = [System.IO.File]::ReadAllText((Join-Path $outBig 'logs_freshness.csv'), [System.Text.Encoding]::UTF8) }
        Check ($fr -match 'nginx,access,[^\r\n]*access\.log[^\r\n]*,stopped') 'logs_freshness.csv access=stopped'
        Check (Test-Path -LiteralPath (Join-Path $outBig 'nginx\conf\nginx.conf')) 'nginx.conf 已拷贝'
        $bigOk = $true
    } finally {
        if (Test-Path -LiteralPath $mockNginx) { Remove-Item -LiteralPath $mockNginx -Recurse -Force -ErrorAction SilentlyContinue }
    }
} else {
    Write-Host 'SKIP C:\nginx 已存在，跳过 300MB mock 测试'
}

# ---------- 4. 非管理员跑（NT AUTHORITY\LOCAL SERVICE 计划任务） ----------
$outNA = Join-Path $PSScriptRoot 'out_nonadmin'
if (Test-Path -LiteralPath $outNA) { Remove-Item -LiteralPath $outNA -Recurse -Force }
$naPub = 'C:\Users\Public\ir_test_na'
if (Test-Path -LiteralPath $naPub) { Remove-Item -LiteralPath $naPub -Recurse -Force -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Path (Join-Path $naPub 'out') -Force | Out-Null
Copy-Item -LiteralPath $collector -Destination (Join-Path $naPub 'ir_collect.ps1') -Force
& icacls.exe $naPub /grant 'Users:(OI)(CI)RX' | Out-Null
& icacls.exe (Join-Path $naPub 'out') /grant 'NT AUTHORITY\LOCAL SERVICE:(OI)(CI)F' | Out-Null
$naTask = 'ir_collect_na_test'
$naTr = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + (Join-Path $naPub 'ir_collect.ps1') + ' -Out ' + (Join-Path $naPub 'out')
& schtasks.exe /create /tn $naTask /tr $naTr /sc once /st 23:59 /ru 'NT AUTHORITY\LOCAL SERVICE' /f | Out-Null
& schtasks.exe /run /tn $naTask | Out-Null
$naOut = Join-Path $naPub 'out'
$naDone = Wait-Done $naOut 180
Check $naDone '非管理员(服务账户)采集完成(run_info done=)'
if ($naDone) {
    $naRi = [System.IO.File]::ReadAllText((Join-Path $naOut 'run_info.txt'), [System.Text.Encoding]::UTF8)
    Check ($naRi -match 'admin=False') '非管理员 run_info admin=False'
    $naSum = ''
    if (Test-Path -LiteralPath (Join-Path $naOut 'summary.md')) { $naSum = [System.IO.File]::ReadAllText((Join-Path $naOut 'summary.md'), [System.Text.Encoding]::UTF8) }
    Check (Test-Path -LiteralPath (Join-Path $naOut 'summary.md')) '非管理员仍产出 summary.md'
    $naErr = ''
    if (Test-Path -LiteralPath (Join-Path $naOut 'errors.txt')) { $naErr = [System.IO.File]::ReadAllText((Join-Path $naOut 'errors.txt'), [System.Text.Encoding]::UTF8) }
    Write-Host ('   非管理员 errors.txt 行数=' + (($naErr -split "`r?`n") | Where-Object { $_.Trim() -ne '' }).Count)
    Check ($naSum -match '缺权限模块：M3') 'summary 标注缺权限模块 M3'
    New-Item -ItemType Directory -Path $outNA -Force | Out-Null
    foreach ($n in @('run_info.txt', 'summary.md', 'errors.txt', 'evtx_info.txt', 'logs_freshness.csv')) {
        if (Test-Path -LiteralPath (Join-Path $naOut $n)) { Copy-Item -LiteralPath (Join-Path $naOut $n) -Destination $outNA -Force }
    }
}
& schtasks.exe /delete /tn $naTask /f | Out-Null
Remove-Item -LiteralPath $naPub -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ('RESULT pass=' + $script:pass + ' fail=' + $script:fail)
if ($script:fail -gt 0) { exit 1 }
exit 0
