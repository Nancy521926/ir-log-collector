# ============================================================
# ir_collect.ps1  v1.5
# 轻量化应急响应日志提取器（Windows 目标机端，只读、无外部依赖）
# 兼容 PowerShell 2.0 / .NET 2.0（Server 2008 R2）与 5.1
# 约束：不写注册表、不改服务/任务/防火墙、不清日志、不装软件、不联网、不杀进程、不提权
# 所有输出只落 -Out 目录；每个模块 try/catch，失败写 errors.txt 并继续
# ============================================================
param(
    [string]$Out = '',
    [string]$IncidentStart = '',
    [string]$IncidentEnd = '',
    [string]$IOC = '',
    [int]$MaxFileMB = 200,
    [int]$TailMB = 20,
    [int]$TotalCapMB = 400,
    [int]$SocDays = 3,
    [int]$ProcDumpTop = 3,
    [int]$ProcDumpMaxMB = 300,
    [switch]$MemDump
)

$ErrorActionPreference = 'SilentlyContinue'
try { $script:ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path } catch { $script:ScriptDir = '' }
if ($script:ScriptDir -eq $null) { $script:ScriptDir = '' }
# 不使用 StrictMode：老系统大量属性缺失，StrictMode 会中断
[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture

# ---------------- 常量与全局状态 ----------------
$script:Version = '1.5'
$script:StartTime = Get-Date
$script:MaxBytes = [int64]$MaxFileMB * 1MB
$script:TailBytes = [int64]$TailMB * 1MB
$script:TotalCapBytes = [int64]$TotalCapMB * 1MB
$script:HeadBytes = [int64]1MB

$script:Errors = New-Object System.Collections.ArrayList
$script:Modules = New-Object System.Collections.ArrayList
$script:Fresh = New-Object System.Collections.ArrayList
$script:Sampling = New-Object System.Collections.ArrayList
$script:SkippedBig = New-Object System.Collections.ArrayList
$script:Notes = New-Object System.Collections.ArrayList
$script:MissingPerm = New-Object System.Collections.ArrayList
$script:EvtxInfo = New-Object System.Collections.ArrayList
$script:NginxEntries = New-Object System.Collections.ArrayList
$script:NginxLocations = New-Object System.Collections.ArrayList
$script:WebRootList = New-Object System.Collections.ArrayList
$script:WebPathsLog = New-Object System.Collections.ArrayList
$script:IsAdmin = $false
$script:Esent = $true
$script:ServiceRunning = @{}
$script:ProcCsv = ''
$script:TotalCopiedBytes = [int64]0
$script:FavSrc = New-Object System.Collections.ArrayList
$script:FavThread = New-Object System.Collections.ArrayList
$script:EventSummary = New-Object System.Collections.ArrayList

function Q([string]$s) {
    # Windows 命令行只认双引号作为引用
    return '"' + $s + '"'
}

function Log-Err([string]$module, [string]$message) {
    $msg = ($message -replace "[\r\n]+", ' ')
    [void]$script:Errors.Add(("ERR {0} {1}" -f $module, $msg))
}

function Ensure-Dir([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) {
        [void](New-Item -ItemType Directory -Path $path -Force)
    }
}

function Write-Utf8Line([string]$line) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    $w = New-Object System.IO.StreamWriter($script:RunInfoPath, $true, $enc)
    $w.WriteLine($line)
    $w.Close()
}

function Read-Captured([string]$path) {
    # 自动探测编码：严格 UTF-8 失败则回退系统 ANSI（GBK）
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    try {
        $bytes = [System.IO.File]::ReadAllBytes($path)
        if ($bytes.Length -eq 0) { return '' }
        $utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
        try { return $utf8Strict.GetString($bytes) } catch {}
        return [System.Text.Encoding]::Default.GetString($bytes)
    } catch { return '' }
}

function Run-Exe {
    # 兼容 PS2/.NET 2.0：用 cmd 重定向到临时文件捕获输出，避免异步读与管道死锁
    param([string]$exe, [string]$arguments)
    $tmpBase = [System.IO.Path]::GetTempFileName()
    $tmpOut = $tmpBase + '.out'
    $tmpErr = $tmpBase + '.err'
    try {
        $cmd = '""' + $exe + '" ' + $arguments + ' > "' + $tmpOut + '" 2> "' + $tmpErr + '""'
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $env:ComSpec
        $psi.Arguments = '/c ' + $cmd
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        if (-not $p.WaitForExit(180000)) {
            try { $p.Kill() } catch {}
            $code = -1
        } else {
            $p.WaitForExit()
            $code = $p.ExitCode
        }
        $p.Dispose()
        $out = Read-Captured $tmpOut
        $err = Read-Captured $tmpErr
        try { Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $tmpErr -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $tmpBase -Force -ErrorAction SilentlyContinue } catch {}
        return @{ Out = $out; Err = $err; Code = $code }
    } catch {
        try { Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $tmpErr -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $tmpBase -Force -ErrorAction SilentlyContinue } catch {}
        return @{ Out = ''; Err = $_.Exception.Message; Code = -1 }
    }
}

function Run-Cmd([string]$cmdline) {
    return (Run-Exe 'cmd.exe' ('/c ' + $cmdline))
}

function Invoke-MiniDump {
    # 直接启动 rundll32 做 comsvcs MiniDump（不经 cmd：避免逗号被拆成缺条目的入口名，且能等待转储完成）
    param([string]$dll, [int]$procId, [string]$outFile, [int]$timeoutMs)
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = Join-Path $env:SystemRoot 'System32\rundll32.exe'
        $psi.Arguments = $dll + ', MiniDump ' + $procId + ' ' + $outFile + ' full'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        if (-not $p.WaitForExit($timeoutMs)) {
            try { $p.Kill() } catch {}
            $p.Dispose()
            return @{ Code = -1; Err = 'timeout' }
        }
        $p.WaitForExit()
        $code = $p.ExitCode
        $p.Dispose()
        return @{ Code = $code; Err = '' }
    } catch {
        return @{ Code = -1; Err = $_.Exception.Message }
    }
}

function Parse-Bool([string]$s) {
    if ($s -match '^\s*true\s*$') { return 'Yes' }
    if ($s -match '^\s*false\s*$') { return 'No' }
    return $s
}

function Parse-Num([string]$s) {
    if ($s -match '^\s*0x([0-9A-Fa-f]+)\s*$') {
        return [Convert]::ToInt64($Matches[1], 16)
    }
    if ($s -match '^\s*(\d+)\s*$') { return [int64]$Matches[1] }
    return [int64]0
}

function Format-Mb([int64]$bytes) {
    return [string][math]::Round($bytes / 1MB, 1)
}

function Format-Time([datetime]$dt) {
    if ($dt -eq [datetime]::MinValue) { return '' }
    return $dt.ToString('yyyy-MM-dd HH:mm:ss')
}

function Read-Lines([string]$path) {
    # 读取文本文件（自动探测编码：UTF-8 BOM / UTF-16 / 本地 ANSI）
    try {
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        $txt = $sr.ReadToEnd()
        $sr.Close()
        $fs.Close()
        return $txt
    } catch {
        return ''
    }
}

# ---------------- 拷贝 / 抽样 / 新鲜度（M4 公共） ----------------
function Copy-Small([string]$src, [string]$dst) {
    Ensure-Dir (Split-Path -Parent $dst)
    try {
        Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
        return $true
    } catch {
        Log-Err 'M4' ("copy fail {0}: {1}" -f $src, $_.Exception.Message)
        return $false
    }
}

function Copy-Large([string]$src, [string]$dst) {
    # 头 1MB + 尾 TailMB，用 FileStream Seek，.NET 2.0 兼容
    Ensure-Dir (Split-Path -Parent $dst)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($src, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $len = $fs.Length
        $headLen = [int64][math]::Min($script:HeadBytes, $len)
        $tailLen = [int64][math]::Min($script:TailBytes, $len)
        $tailOffset = $len - $tailLen
        $headFile = $dst + '.head'
        $tailFile = $dst + '.tail'
        $buf = New-Object byte[] 65536
        $ofs = New-Object System.IO.FileStream($headFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        [void]$fs.Seek(0, [System.IO.SeekOrigin]::Begin)
        $remaining = $headLen
        while ($remaining -gt 0) {
            $n = [int][math]::Min($buf.Length, $remaining)
            $r = $fs.Read($buf, 0, $n)
            if ($r -le 0) { break }
            $ofs.Write($buf, 0, $r)
            $remaining -= $r
        }
        $ofs.Close()
        $tfs = New-Object System.IO.FileStream($tailFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        [void]$fs.Seek($tailOffset, [System.IO.SeekOrigin]::Begin)
        # 从尾部起点往后读，跳过可能截断的首行（换行到下一个 0x0A）
        $skip = $true
        while ($true) {
            $r = $fs.Read($buf, 0, $buf.Length)
            if ($r -le 0) { break }
            if ($skip) {
                $i = [Array]::IndexOf($buf, [byte]10)
                if ($i -ge 0) {
                    $tfs.Write($buf, $i + 1, $r - $i - 1)
                    $skip = $false
                }
                continue
            }
            $tfs.Write($buf, 0, $r)
        }
        $tfs.Close()
        [void]$script:Sampling.Add(('{0} size={1} head_bytes={2} tail_offset={3} tail_bytes={4}' -f $src, $len, $headLen, $tailOffset, $tailLen))
        return $true
    } catch {
        Log-Err 'M4' ("large sample fail {0}: {1}" -f $src, $_.Exception.Message)
        return $false
    } finally {
        if ($fs -ne $null) { $fs.Close() }
    }
}

function Copy-LogFile([string]$src, [string]$dst) {
    # 业务日志：≤MaxFileMB 全量拷（受 TotalCap 限制），否则/超过总量则头+尾抽样
    $len = 0
    try { $len = (New-Object System.IO.FileInfo($src)).Length } catch { return }
    if ($len -gt $script:MaxBytes) {
        [void](Copy-Large $src $dst)
        return
    }
    if (($script:TotalCopiedBytes + $len) -gt $script:TotalCapBytes) {
        [void](Copy-Large $src $dst)
        return
    }
    if (Copy-Small $src $dst) {
        $script:TotalCopiedBytes += $len
    }
}

function New-Location([string]$server, [string]$kind, [string]$file, [string]$state, [string]$note) {
    # 记录业务日志位置，用于新鲜度计算与后续拷贝
    $obj = @{}
    $obj.Server = $server
    $obj.Kind = $kind
    $obj.File = $file
    $obj.Name = Split-Path -Leaf $file
    $obj.State = $state
    $obj.Note = $note
    $obj.Size = [int64]0
    $obj.Mtime = [datetime]::MinValue
    try {
        $fi = New-Object System.IO.FileInfo($file)
        if ($fi.Exists) {
            $obj.Size = $fi.Length
            $obj.Mtime = $fi.LastWriteTime
        }
    } catch {}
    [void]$script:NginxLocations.Add($obj)
}

function Add-Fresh([string]$server, [string]$kind, [string]$path, [string]$group, [string]$state, [string]$note, [int]$svcRunning) {
    $fi = $null
    try { $fi = New-Object System.IO.FileInfo($path) } catch {}
    if ($fi -eq $null -or -not $fi.Exists) { return }
    $mtime = $fi.LastWriteTime
    $ageH = [math]::Round((($script:StartTime - $mtime).TotalHours), 1)
    $nowStr = $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    $mtimeStr = $mtime.ToString('yyyy-MM-dd HH:mm:ss')
    $obj = @{}
    $obj.Server = $server
    $obj.Kind = $kind
    $obj.Server_Path = $path
    $obj.Group = $group
    $obj.Size = $fi.Length
    $obj.Mtime = $mtimeStr
    $obj.Age_Hours_At_Capture = $ageH
    $obj.Now_At_Capture = $nowStr
    $obj.Service_Running = $svcRunning
    $obj.State = $state
    $obj.Note = $note
    [void]$script:Fresh.Add($obj)
}

function state_eq([string]$a, [string]$b) { return $a -eq $b }

function Add-StressPaths {
    # 收集 SOC agent 目录清单（M5）
    param([string]$name, [string]$dir)
    if (-not (Test-Path -LiteralPath $dir)) { return }
    $cut = $script:StartTime.AddDays(-$script:SocDays)
    $files = @()
    try { $files = Get-ChildItem -LiteralPath $dir -Recurse -ErrorAction SilentlyContinue } catch {}
    foreach ($f in $files) {
        if ($f.PSIsContainer) { continue }
        $dest = Join-Path $script:Out ("soc\" + $name + "\" + $f.FullName.Substring($dir.Length).TrimStart('\'))
        try {
            $rel = $f.FullName.Substring($dir.Length).TrimStart('\')
            [void]$script:FavThread.Add(("SOCFILE {0}\t{1}\t{2}\t{3}" -f $name, $rel, $f.Length, (Format-Time $f.LastWriteTime)))
        } catch {}
        if ($f.LastWriteTime -ge $cut -and $f.Length -le 50MB -and ($f.Extension -eq '.log' -or $f.Extension -eq '.txt' -or $f.Extension -eq '.json' -or $f.Extension -eq '.out')) {
            Ensure-Dir (Split-Path -Parent $dest)
            try { Copy-Item -LiteralPath $f.FullName -Destination $dest -Force } catch { Log-Err 'M5' ("copy {0}: {1}" -f $f.FullName, $_.Exception.Message) }
        }
    }
}

# ============================================================
# M1 主机身份
# ============================================================
function Get-M1HostIdentity {
    $dir = Join-Path $script:Out 'meta'
    Ensure-Dir $dir
    $sb = New-Object System.Text.StringBuilder
    $os = $null
    try { $os = Get-WmiObject Win32_OperatingSystem } catch {}
    $cs = $null
    try { $cs = Get-WmiObject Win32_ComputerSystem } catch {}
    $bios = $null
    try { $bios = Get-WmiObject Win32_BIOS } catch {}
    [void]$sb.AppendLine("Hostname: " + $env:COMPUTERNAME)
    [void]$sb.AppendLine("CurrentUser: " + $env:USERDOMAIN + "\" + $env:USERNAME)
    if ($os -ne $null) {
        [void]$sb.AppendLine("OS: " + $os.Caption + " | Version " + $os.Version + " | Build " + $os.BuildNumber + " | " + $os.OSArchitecture)
        try {
            $boot = $os.ConvertToDateTime($os.LastBootUpTime)
            $up = (Get-Date) - $boot
            [void]$sb.AppendLine("BootTime: " + (Format-Time $boot) + "  Uptime: " + [int]$up.TotalHours + "h " + $up.Minutes + "m")
        } catch {}
        [void]$sb.AppendLine("SystemDrive: " + $os.SystemDrive + "  WindowsDir: " + $env:SystemRoot)
    }
    if ($cs -ne $null) {
        [void]$sb.AppendLine("Domain: " + $cs.Domain + "  Manufacturer: " + $cs.Manufacturer + "  Model: " + $cs.Model + "  CPUs: " + $cs.NumberOfLogicalProcessors + "  MemoryMB: " + [int]($cs.TotalPhysicalMemory / 1MB))
    }
    if ($bios -ne $null) { [void]$sb.AppendLine("BIOS: " + $bios.Manufacturer + " " + $bios.SMBIOSBIOSVersion) }
    [void]$sb.AppendLine("PSVersion: " + $PSVersionTable.PSVersion.ToString() + "  Edition: " + $script:PSVersionTableEdition)
    [void]$sb.AppendLine("CLRVersion: " + [Environment]::Version.ToString())
    [void]$sb.AppendLine("TimeZone: " + [System.TimeZone]::CurrentTimeZone.DisplayName + " (" + [System.TimeZone]::CurrentTimeZone.StandardName + ")")
    [void]$sb.AppendLine("IsAdmin: " + $script:IsAdmin)
    [void]$sb.AppendLine("IncidentStart: " + $IncidentStart + "  IncidentEnd: " + $IncidentEnd)
    # 网卡 IP
    try {
        $ips = @()
        foreach ($mc in (Get-WmiObject Win32_NetworkAdapterConfiguration)) {
            if ($mc.IPEnabled -and $mc.IPAddress) {
                foreach ($ip in $mc.IPAddress) { $ips += $ip }
            }
        }
        [void]$sb.AppendLine("IPList: " + ($ips -join ', '))
        $script:IPList = $ips
    } catch {}
    $txt = $sb.ToString()
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $dir 'host.txt'), $txt, $enc)

    $r = Run-Exe 'ipconfig.exe' '/all'
    [System.IO.File]::WriteAllText((Join-Path $dir 'ipconfig.txt'), $r.Out, $enc)
    $r2 = Run-Exe 'arp.exe' '-a'
    [System.IO.File]::WriteAllText((Join-Path $dir 'arp.txt'), $r2.Out, $enc)
    $r3 = Run-Exe 'route.exe' 'print'
    [System.IO.File]::WriteAllText((Join-Path $dir 'route.txt'), $r3.Out, $enc)
    $r4 = Run-Exe 'netstat.exe' '-ano'
    # netstat 摘要：监听 + 按状态计数
    $listen = @()
    $counts = @{}
    foreach ($line in ($r4.Out -split "`r?`n")) {
        if ($line -match '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)') {
            if ($Matches[3] -eq 'LISTENING') { $listen += $line.Trim() }
            $counts[$Matches[3]] = [int]$counts[$Matches[3]] + 1
        } elseif ($line -match '^\s*UDP\s+(\S+)\s+(\S+)\s+(\d+)') {
            $counts['UDP'] = [int]$counts['UDP'] + 1
        }
    }
    $sb2 = New-Object System.Text.StringBuilder
    [void]$sb2.AppendLine("== TCP/UDP 状态计数 ==")
    foreach ($k in $counts.Keys) { [void]$sb2.AppendLine($k + ": " + $counts[$k]) }
    [void]$sb2.AppendLine("== TCP LISTENING ==")
    foreach ($l in $listen) { [void]$sb2.AppendLine($l) }
    [System.IO.File]::WriteAllText((Join-Path $dir 'netstat_summary.txt'), $sb2.ToString(), $enc)
    $fs = New-Object System.IO.FileStream((Join-Path $dir 'netstat.txt'), [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    $bytes = $enc.GetBytes($r4.Out)
    $fs.Write($bytes, 0, $bytes.Length)
    $fs.Close()

    $enhosts = (Read-Lines (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'))
    [System.IO.File]::WriteAllText((Join-Path $dir 'hosts.txt'), $enhosts, $enc)

    # 代理设置
    $ps = New-Object System.Text.StringBuilder
    foreach ($k in @(
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings')) {
        $q = Run-Exe 'reg.exe' ('query ' + (Q $k))
        if ($q.Code -eq 0) {
            foreach ($line in ($q.Out -split "`r?`n")) {
                if ($line -match 'ProxyEnable|ProxyServer|ProxyOverride|AutoConfigURL') { [void]$ps.AppendLine($k + " :: " + $line.Trim()) }
            }
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'proxy.txt'), $ps.ToString(), $enc)

    # whoami /groups 精简
    $wg = Run-Exe 'whoami.exe' '/groups'
    $sb3 = New-Object System.Text.StringBuilder
    foreach ($line in ($wg.Out -split "`r?`n")) {
        if ($line -match 'S-1-5-32-544|S-1-5-32-548|S-1-16-12288|S-1-16-8192|Administrators|Remote Desktop|Remote Management') { [void]$sb3.AppendLine($line) }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'whoami_groups.txt'), $sb3.ToString(), $enc)

    # systeminfo 精简
    $si = Run-Exe 'systeminfo.exe' ''
    $sb4 = New-Object System.Text.StringBuilder
    foreach ($line in ($si.Out -split "`r?`n")) {
        if ($line -match 'OS Name|OS Version|OS Manufacturer|System Boot Time|System Type|Hotfix|Domain|Logon Server|Time Zone|Total Physical|系统启动时间|系统类型|操作系统') { [void]$sb4.AppendLine($line) }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'systeminfo.txt'), $sb4.ToString(), $enc)
}

# ============================================================
# M2 进程 / 服务
# ============================================================
function Get-M2ProcSvc {
    $dir = Join-Path $script:Out 'proc'
    Ensure-Dir $dir
    $enc = New-Object System.Text.UTF8Encoding($false)
    # 优先 WMI（老系统 wmic 可用），回退 cmd /c wmic
    $wmiOk = $false
    try {
        $procs = Get-WmiObject Win32_Process -ErrorAction Stop
        $wmiOk = $true
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine')
        foreach ($p in $procs) {
            [void]$sb.AppendLine((('{0},{1},{2},{3},{4}' -f $p.Name, $p.ProcessId, $p.ParentProcessId, $p.ExecutablePath, ((('' + $p.CommandLine) -replace '[\r\n]+', ' ')) -replace '"', '""')))
        }
        $script:ProcCsv = $sb.ToString()
        [System.IO.File]::WriteAllText((Join-Path $dir 'processes.csv'), $script:ProcCsv, $enc)
    } catch {}
    if (-not $wmiOk) {
        $r = Run-Exe 'wmic.exe' 'process get name,processid,executablepath,commandline /format:csv'
        if ($r.Code -eq 0 -and $r.Out.Trim() -ne '') {
            $script:ProcCsv = $r.Out
            [System.IO.File]::WriteAllText((Join-Path $dir 'processes.csv'), $r.Out, $enc)
        } else {
            Log-Err 'M2' ('no WMI/wmic process listing: ' + $r.Err.Trim())
        }
    }
    $r = Run-Exe 'sc.exe' 'query state= all'
    [System.IO.File]::WriteAllText((Join-Path $dir 'sc_query.txt'), $r.Out, $enc)
    $wmiOk = $false
    try {
        $svcs = Get-WmiObject Win32_Service -ErrorAction Stop
        $wmiOk = $true
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('Name,DisplayName,StartMode,ExtendedState,ProcessId,PathName')
        foreach ($s in $svcs) {
            [void]$sb.AppendLine((('{0},{1},{2},{3},{4},{5}' -f $s.Name, $s.DisplayName, $s.StartMode, $s.State, $s.ProcessId, $s.PathName) -replace '[\r\n]+', ' '))
        }
        [System.IO.File]::WriteAllText((Join-Path $dir 'services.csv'), $sb.ToString(), $enc)
    } catch {}
    if (-not $wmiOk) {
        $r2 = Run-Exe 'wmic.exe' 'service get name,displayname,pathname,startmode,startname /format:csv'
        if ($r2.Code -eq 0 -and $r2.Out.Trim() -ne '') {
            [System.IO.File]::WriteAllText((Join-Path $dir 'services.csv'), $r2.Out, $enc)
        } else {
            Log-Err 'M2' ('no WMI/wmic service listing: ' + $r2.Err.Trim())
        }
    }
    # 可疑 web 进程
    $sb3 = New-Object System.Text.StringBuilder
    [void]$sb3.AppendLine('Name,ProcessId,ExecutablePath,CommandLine')
    $webNames = '^(nginx|java|javaw|tomcat\d*|w3wp|httpd|apache|apache2|php-cgi|caddy|traefik)(\.exe)?$'
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -eq '' -or $line -like 'Name,*' -or $line -like 'Node,*') { continue }
        if ($line -match $webNames) {
            # 只取名称列做初筛，再判断命令行是否含服务关键字
            $parts = $line.Split(',')
            $nm = $parts[0]
            if ($line -match 'nginx|tomcat|w3wp|httpd|catalina|apache|java|8080|8009|8000|9520|php') {
                [void]$sb3.AppendLine($line)
            }
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'suspicious_web.csv'), $sb3.ToString(), $enc)
    # 服务运行态：进程名 -> 是否运行
    foreach ($pname in @('nginx.exe', 'java.exe', 'javaw.exe', 'w3wp.exe', 'httpd.exe', 'apache.exe')) {
        $script:ServiceRunning[$pname] = 0
    }
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -eq '' -or $line -like 'Name,*' -or $line -like 'Node,*') { continue }
        $nm = $line.Split(',')[0].ToLower()
        foreach ($k in @('nginx.exe', 'java.exe', 'javaw.exe', 'w3wp.exe', 'httpd.exe', 'apache.exe')) {
            if ($nm -eq $k) { $script:ServiceRunning[$k] = 1 }
        }
    }
}

# ============================================================
# M3 事件日志
# ============================================================
function Convert-EventTime([string]$s) {
    # 近似解析 Date 属性 -> 本地时间；失败返回 MinValue
    try {
        $clean = ($s -replace '\.\d+Z$', 'Z') -replace '\.(\d+)[+-]\d\d:\d\d$', 'Z'
        return [System.DateTime]::Parse($clean, [System.Globalization.CultureInfo]::InvariantCulture).ToLocalTime()
    } catch { return [datetime]::MinValue }
}

function ConvertTo-EvtLocal([string]$utcStr) {
    # wevtutil /f:text 的本地时间 "yyyy-MM-ddTHH:mm:ss.xxx" -> DateTime
    try { return [datetime]::Parse($utcStr, [System.Globalization.CultureInfo]::InvariantCulture) } catch { return [datetime]::MinValue }
}

function Parse-EventXml([string]$xml) {
    $doc = $null
    try { $doc = New-Object System.Xml.XmlDocument; $doc.LoadXml($xml) } catch { return $null }
    $o = @{}
    $o.Provider = ''
    $o.Channel = ''
    $o.EventId = ''
    $o.TimeCreated = ''
    $o.Level = ''
    $o.UserName = ''
    $o.Context = ''
    $o.Data = @{}
    try {
        $root = $doc.DocumentElement
        if ($root -eq $null) { return $o }
        foreach ($node in $root.ChildNodes) {
            if ($node.NodeType -ne 'Element') { continue }
            if ($node.LocalName -eq 'System') {
                foreach ($sysNode in $node.ChildNodes) {
                    if ($sysNode.NodeType -ne 'Element') { continue }
                    $ln = $sysNode.LocalName
                    if ($ln -eq 'Provider') { $o.Provider = $sysNode.GetAttribute('Name') }
                    elseif ($ln -eq 'Channel') { $o.Channel = $sysNode.InnerText }
                    elseif ($ln -eq 'EventID') { $o.EventId = $sysNode.InnerText }
                    elseif ($ln -eq 'Level') { $o.Level = $sysNode.InnerText }
                    elseif ($ln -eq 'TimeCreated') { $o.TimeCreated = $sysNode.GetAttribute('SystemTime') }
                    elseif ($ln -eq 'Security') { $o.UserName = $sysNode.GetAttribute('UserID') }
                }
            } elseif ($node.LocalName -eq 'EventData') {
                $idx = 0
                foreach ($d in $node.ChildNodes) {
                    if ($d.NodeType -ne 'Element') { continue }
                    $nm = $d.GetAttribute('Name')
                    if ($nm -eq '') { $nm = 'Data' + $idx }
                    $o.Data[$nm] = $d.InnerText
                    $idx++
                }
            } elseif ($node.LocalName -eq 'UserData') {
                $txt = $node.InnerText
                if ($txt -ne '') { $o.Context = ($txt -replace '\s+', ' ').Trim() }
            }
        }
    } catch {}
    return $o
}

function Get-DataStr($o, [string]$name) {
    if ($o.Data.ContainsKey($name)) { return [string]$o.Data[$name] }
    return ''
}

function Get-M3EventLogs {
    $evdir = Join-Path $script:Out 'evtx'
    Ensure-Dir $evdir
    $enc = New-Object System.Text.UTF8Encoding($false)
    $channels = @(
        'Security', 'System', 'Application',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
        'Microsoft-Windows-PowerShell/Operational',
        'Windows PowerShell',
        'Microsoft-Windows-WinRM/Operational',
        'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
        'Microsoft-Windows-Windows Defender/Operational',
        'Microsoft-Windows-Sysmon/Operational'
    )
    # Archive-Security-*：取最新一份
    try {
        $arch = Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32\winevt\Logs') -Filter 'Archive-Security-*.evtx' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if ($arch -ne $null) { $channels += ('ARCHIVE|' + $arch.Name) }
    } catch {}

    foreach ($ch in $channels) {
        $isArchive = $false
        $chanName = $ch
        $fileName = ''
        if ($ch.StartsWith('ARCHIVE|')) {
            $isArchive = $true
            $chanName = 'Archive-Security'
            $fileName = $ch.Substring(8)
        } else {
            $fileName = ($ch -replace '[\\/]', '_') + '.evtx'
        }
        # wevtutil gl 取元数据
        $gl = Run-Exe 'wevtutil.exe' ('gl ' + (Q $chanName))
        if ($gl.Code -ne 0) {
            [void]$script:EvtxInfo.Add(@{ Channel = $chanName; Status = 'N/A'; Enabled = ''; MaxSize = ''; Retention = ''; NumberOfLogRecords = ''; Oldest = ''; Newest = ''; LogFile = ''; Rolled = '' })
            continue
        }
        $meta = @{
            Channel = $chanName; Status = 'OK'; Enabled = ''; MaxSize = ''; Retention = ''
            NumberOfLogRecords = ''; Oldest = ''; Newest = ''; LogFile = ''; Rolled = ''
        }
        foreach ($line in ($gl.Out -split "`r?`n")) {
            if ($line -match '^\s*enabled:\s*(\S+)') { $meta.Enabled = Parse-Bool $Matches[1] }
            elseif ($line -match '^\s*maxSize:\s*(\S+)') { $meta.MaxSize = [string](Parse-Num $Matches[1]) }
            elseif ($line -match '^\s*retention:\s*(\S+)') { $meta.Retention = $Matches[1] }
            elseif ($line -match '^\s*numberOfLogRecords:\s*(\d+)') { $meta.NumberOfLogRecords = $Matches[1] }
            elseif ($line -match '^\s*logFileName:\s*(\S+)') { $meta.LogFile = ($Matches[1] -replace '%SystemRoot%', $env:SystemRoot) }
        }
        if ($isArchive) {
            $f = Join-Path (Join-Path $env:SystemRoot 'System32\winevt\Logs') $fileName
            $meta.LogFile = $f
        }
        if (-not $isArchive) {
            $gli = Run-Exe 'wevtutil.exe' ('gli ' + (Q $chanName))
            if ($gli.Code -eq 0) {
                foreach ($line in ($gli.Out -split "`r?`n")) {
                    if ($line -match '^\s*numberOfLogRecords:\s*(\d+)') { $meta.NumberOfLogRecords = $Matches[1] }
                }
            }
        }
        # 时间范围：/f:xml /c:1，不渲染 Message
        $qNew = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /c:1 /rd:true /f:xml')
        $qOld = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /c:1 /rd:false /f:xml')
        $newEvent = $null
        $oldEvent = $null
        if ($qNew.Out.Trim() -ne '') { $newEvent = Parse-EventXml $qNew.Out }
        if ($qOld.Out.Trim() -ne '') { $oldEvent = Parse-EventXml $qOld.Out }
        $oldest = [datetime]::MinValue
        $newest = [datetime]::MinValue
        if ($oldEvent -ne $null) { $oldest = Convert-EventTime $oldEvent.TimeCreated }
        if ($newEvent -ne $null) { $newest = Convert-EventTime $newEvent.TimeCreated }
        $meta.Oldest = Format-Time $oldest
        $meta.Newest = Format-Time $newest
        # 已滚动判定：最早晚于 IncidentStart
        if ($IncidentStart -ne '' -and $oldest -ne [datetime]::MinValue) {
            $is = [datetime]::MinValue
            try { $is = [datetime]::Parse($IncidentStart) } catch {}
            if ($is -ne [datetime]::MinValue) {
                if ($oldest -gt $is) { $meta.Rolled = 'YES' }
                else { $meta.Rolled = 'NO' }
            }
        }
        [void]$script:EvtxInfo.Add($meta)

        # 导出
        $outFile = Join-Path $evdir $fileName
        if ($isArchive) {
            # 归档文件直接拷贝
            $src = $meta.LogFile
            $len = 0
            try { $len = (New-Object System.IO.FileInfo($src)).Length } catch {}
            if ($len -gt $script:MaxBytes) {
                [void]$script:SkippedBig.Add(('{0} {1} MB' -f $fileName, (Format-Mb $len)))
            } else {
                Copy-Small $src $outFile
            }
        } else {
            # 先看文件大小（LogFile）
            $needExport = $true
            if ($meta.LogFile -ne '' -and (Test-Path -LiteralPath $meta.LogFile)) {
                try {
                    $fi = New-Object System.IO.FileInfo($meta.LogFile)
                    if ($fi.Length -gt $script:MaxBytes) {
                        [void]$script:SkippedBig.Add(('{0} {1} MB (> {2} MB)' -f $fileName, (Format-Mb $fi.Length), $MaxFileMB))
                        $needExport = $false
                    }
                } catch {}
            }
            if ($needExport) {
                $ep = Run-Exe 'wevtutil.exe' ('epl ' + (Q $chanName) + ' ' + (Q $outFile))
                if ($ep.Code -ne 0) {
                    Log-Err 'M3' ('epl fail ' + $chanName + ': ' + $ep.Err.Trim())
                    if ($ep.Err -match '(?i)denied|not authorized|privilege|拒绝|权限') { if (-not $script:MissingPerm.Contains('M3')) { [void]$script:MissingPerm.Add('M3') } }
                }
            }
        }

        # 异常规则采集
        try {
            if ($chanName -eq 'System') {
                # 7045 新服务
                $x = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /q:*[System[(EventID=7045)]] /f:xml /c:300 /rd:true')
                $newSvc = New-Object System.Collections.ArrayList
                foreach ($m in [regex]::Matches($x.Out, '<Event[\s>][\s\S]*?</Event>')) {
                    $o = Parse-EventXml $m.Value
                    if ($o -eq $null) { continue }
                    $t = Convert-EventTime $o.TimeCreated
                    $nm = Get-DataStr $o 'ServiceName'; if ($nm -eq '') { $nm = Get-DataStr $o 'param2' }
                    $ip = Get-DataStr $o 'ImagePath'; if ($ip -eq '') { $ip = Get-DataStr $o 'param4' }
                    $ty = Get-DataStr $o 'ServiceType'; if ($ty -eq '') { $ty = Get-DataStr $o 'param1' }
                    $st = Get-DataStr $o 'StartType'; if ($st -eq '') { $st = Get-DataStr $o 'param3' }
                    $newSvc.Add(@{ Time = $t; Name = $nm; ImagePath = $ip; Type = $ty; Start = $st })
                }
                $script:EvSvc = $newSvc
            } elseif ($chanName -eq 'Security') {
                # 4624 登录类型 10（RDP）来源汇总
                $x = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /q:*[System[(EventID=4624)]] /f:xml /c:5000 /rd:true')
                $rdp = @{}
                $cnt = 0
                foreach ($m in [regex]::Matches($x.Out, '<Event[\s>][\s\S]*?</Event>')) {
                    $o = Parse-EventXml $m.Value
                    if ($o -eq $null) { continue }
                    $lt = Get-DataStr $o 'LogonType'
                    if ($lt -eq '10') {
                        $ip = Get-DataStr $o 'IpAddress'
                        if ($ip -eq '') { $ip = 'unknown' }
                        if ($rdp.ContainsKey($ip)) { $rdp[$ip] = $rdp[$ip] + 1 } else { $rdp[$ip] = 1 }
                        $cnt++
                    }
                }
                $script:EvRdp = $rdp
                $script:EvRdpCnt = $cnt
                # 近期账户变更：4720 4722 4723 4724 4725 4726 4728 4732 4756 4738
                $x2 = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /q:*[System[(EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=4738)]] /f:xml /c:200 /rd:true')
                $aca = New-Object System.Collections.ArrayList
                foreach ($m in [regex]::Matches($x2.Out, '<Event[\s>][\s\S]*?</Event>')) {
                    $o = Parse-EventXml $m.Value
                    if ($o -eq $null) { continue }
                    $acct = Get-DataStr $o 'TargetUserName'
                    if ($acct -eq '') { $acct = Get-DataStr $o 'MemberName' }
                    $sub = Get-DataStr $o 'SubjectUserName'
                    $aca.Add(@{ Time = (Convert-EventTime $o.TimeCreated); EventId = $o.EventId; Account = $acct; Subject = $sub })
                }
                $script:EvAcct = $aca
            } elseif ($chanName -eq 'Microsoft-Windows-PowerShell/Operational' -or $chanName -eq 'Windows PowerShell') {
                # 按天计数（只统计事件时间，不渲染 Message）
                $x = Run-Exe 'wevtutil.exe' ('qe ' + (Q $chanName) + ' /f:xml /c:20000 /rd:true')
                $days = @{}
                if ($script:EvPsDays -ne $null) { $days = $script:EvPsDays }
                foreach ($m in [regex]::Matches($x.Out, "<TimeCreated SystemTime=['`"]([^'`"]+)['`"]")) {
                    $t = Convert-EventTime $m.Groups[1].Value
                    if ($t -eq [datetime]::MinValue) { continue }
                    $d = $t.ToString('yyyy-MM-dd')
                    if ($days.ContainsKey($d)) { $days[$d] = $days[$d] + 1 } else { $days[$d] = 1 }
                }
                $script:EvPsDays = $days
            }
        } catch {
            Log-Err 'M3' ('query ' + $chanName + ': ' + $_.Exception.Message)
        }
        # 每个通道后做 300ms 让出（避免长时间占用）
        try { [void](Run-Exe 'cmd.exe' '/c exit') } catch {}
    }
}

# ============================================================
# M4 Web 服务器
# ============================================================
function Get-ServerFreshness([string]$server, [string]$kind, [string]$group, [int]$svcRunning, [string]$staleRule) {
    $access = New-Object System.Collections.ArrayList
    $errorL = New-Object System.Collections.ArrayList
    $others = New-Object System.Collections.ArrayList
    foreach ($loc in $script:NginxLocations) {
        if ($loc.Server -ne $server) { continue }
        $nm = $loc.Name.ToLower()
        if ($nm -match 'access') { [void]$access.Add($loc) }
        elseif ($nm -match 'error') { [void]$errorL.Add($loc) }
        else { [void]$others.Add($loc) }
    }
    $newestAccess = [datetime]::MinValue
    foreach ($a in $access) { if ($a.Mtime -gt $newestAccess) { $newestAccess = $a.Mtime } }
    $newestError = [datetime]::MinValue
    foreach ($e in $errorL) { if ($e.Mtime -gt $newestError) { $newestError = $e.Mtime } }
    foreach ($a in $access) {
        $state = 'active'; $rule = ''
        $ageH = ($script:StartTime - $a.Mtime).TotalHours
        if ($svcRunning -eq 1 -and $ageH -gt 48) {
            $state = 'stale'; $rule = ('[规则1] 服务进程在跑但 {0}h 未写入' -f [math]::Round($ageH, 1))
        } elseif ($access.Count -gt 1 -and $newestAccess -ne [datetime]::MinValue -and (($newestAccess - $a.Mtime).TotalHours -gt 48)) {
            $state = 'stale'; $rule = ('[规则2] 同类日志中明显偏旧（最新 {0}）' -f $newestAccess.ToString('MM-dd HH:mm'))
        } elseif ($newestError -ne [datetime]::MinValue -and (($newestError - $a.Mtime).TotalHours -gt 3)) {
            $state = 'stopped'; $rule = ('[规则3] error 最新 {0} 远晚于 access（疑似停写）' -f $newestError.ToString('MM-dd HH:mm'))
        }
        Add-Fresh $server 'access' $a.File $group $state $rule $svcRunning
    }
    foreach ($e in $errorL) {
        $state = 'active'; $rule = ''
        $ageH = ($script:StartTime - $e.Mtime).TotalHours
        if ($svcRunning -eq 1 -and $ageH -gt 48) {
            $state = 'stale'; $rule = ('[规则1] 服务进程在跑但 {0}h 未写入' -f [math]::Round($ageH, 1))
        }
        Add-Fresh $server 'error' $e.File $group $state $rule $svcRunning
    }
    foreach ($o in $others) {
        Add-Fresh $server 'other' $o.File $group 'active' '' $svcRunning
    }
}

function Copy-Locations([string]$server, [string]$destRoot) {
    foreach ($loc in $script:NginxLocations) {
        if ($loc.Server -ne $server) { continue }
        $rel = ''
        if ($loc.Note -match '^rel=(.+)$') { $rel = $Matches[1] }
        if ($rel -eq '') { $rel = $loc.Name }
        $rel = $rel.TrimStart('\')
        $dst = Join-Path $destRoot $rel
        Ensure-Dir (Split-Path -Parent $dst)
        Copy-LogFile $loc.File $dst
    }
}

function Get-M4Nginx {
    $server = 'nginx'
    $sb = New-Object System.Text.StringBuilder
    # 定位 nginx.exe
    $nginxExes = New-Object System.Collections.ArrayList
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -match '(?i)nginx\.exe') {
            $parts = $line.Split(',')
            if ($parts.Length -ge 4 -and $parts[3] -ne '') {
                $d = Split-Path -Parent $parts[3]
                if (-not $nginxExes.Contains($d)) { [void]$nginxExes.Add($d) }
            }
        }
    }
    foreach ($base in @(
        (Join-Path $env:ProgramFiles 'nginx'),
        (Join-Path $env:ProgramFiles 'nginx-1.19.2'),
        'C:\nginx', 'C:\nginx\nginx-1.19.2',
        'D:\nginx', 'D:\nginx\nginx-1.19.2',
        'D:\tools\nginx', 'C:\ProgramData\nginx')) {
        if (Test-Path -LiteralPath $base) {
            if (-not $nginxExes.Contains($base)) { [void]$nginxExes.Add($base) }
        }
    }
    try {
        foreach ($d in (Get-ChildItem -Path 'C:\', 'D:\' -Directory -Filter 'nginx*' -ErrorAction SilentlyContinue)) {
            if (-not $nginxExes.Contains($d.FullName)) { [void]$nginxExes.Add($d.FullName) }
        }
    } catch {}

    if ($nginxExes.Count -eq 0) {
        [void]$sb.AppendLine('N/A 未发现 nginx（无 nginx.exe 进程、无常见目录）')
        return 'N/A'
    }
    $serverEng = 0
    if ($script:ServiceRunning.ContainsKey('nginx.exe') -and $script:ServiceRunning['nginx.exe'] -eq 1) { $serverEng = 1 }
    foreach ($base in $nginxExes) {
        $confDst = Join-Path (Join-Path $script:Out 'nginx') 'conf'
        # 拷 *.conf 保留相对目录（相对 base）
        $confs = @()
        try { $confs = Get-ChildItem -LiteralPath $base -Recurse -Filter '*.conf' -ErrorAction SilentlyContinue } catch {}
        foreach ($c in $confs) {
            $rel = $c.FullName.Substring($base.Length).TrimStart('\')
            $dest = Join-Path (Join-Path $script:Out 'nginx') $rel
            Ensure-Dir (Split-Path -Parent $dest)
            Copy-Small $c.FullName $dest
            # 解析 listen / server_name / proxy_pass / upstream
            $txt = Read-Lines $c.FullName
            Parse-NginxConf $txt $c.FullName
        }
        # logs 目录
        foreach ($sub in @('logs', 'log')) {
            $lp = Join-Path $base $sub
            if (Test-Path -LiteralPath $lp) {
                $lf = @()
                try { $lf = Get-ChildItem -LiteralPath $lp -File -ErrorAction SilentlyContinue } catch {}
                foreach ($f in $lf) {
                    if ($f.Name -match '^(access|error)') {
                        $rel = $f.FullName.Substring($base.Length).TrimStart('\')
                        New-Location $server 'access' $f.FullName '' ('rel=' + $rel)
                    }
                }
            }
        }
        # nginx -T
        $exe = Join-Path $base 'nginx.exe'
        if (Test-Path -LiteralPath $exe) {
            $nt = Run-Exe $exe ('-p ' + (Q ($base.TrimEnd('\') + '\')) + ' -T')
            if ($nt.Out.Trim() -ne '') {
                [System.IO.File]::WriteAllText((Join-Path (Join-Path $script:Out 'nginx') 'nginx_T.txt'), $nt.Out, (New-Object System.Text.UTF8Encoding($false)))
            }
        }
        [void]$sb.AppendLine('nginx base: ' + $base)
    }
    Get-ServerFreshness $server 'nginx' 'nginx' $serverEng ''
    Copy-Locations $server (Join-Path $script:Out 'nginx')
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $script:Out 'meta') 'm4_status.txt'), $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    return 'OK'
}

function Parse-NginxConf([string]$txt, [string]$file) {
    # 按 server { } 块解析 listen / server_name / proxy_pass（支持 http{} 内嵌与单行块）
    $depth = 0
    $inServer = $false
    $startDepth = 0
    $curListen = ''; $curName = ''; $curProxy = ''
    $any = $false
    foreach ($line in ($txt -split "`r?`n")) {
        $cl = ($line -replace '#.*$', '')
        if (-not $inServer -and $cl -match '\bserver\s*\{') {
            $inServer = $true
            $startDepth = $depth
            $curListen = ''; $curName = ''; $curProxy = ''
        } elseif ($inServer) {
            if ($cl -match '\blisten\s+([^;]+);') { $curListen = $Matches[1].Trim() }
            elseif ($cl -match '\bserver_name\s+([^;]+);') { $curName = $Matches[1].Trim() }
            elseif ($cl -match '\bproxy_pass\s+([^;]+);') { $curProxy = $Matches[1].Trim() }
        }
        $opens = ([regex]::Matches($cl, '\{')).Count
        $closes = ([regex]::Matches($cl, '\}')).Count
        $depth += ($opens - $closes)
        if ($inServer -and $depth -le $startDepth) {
            if ($curProxy -ne '' -and $curListen -ne '') {
                $obj = @{}
                $obj.Listen = $curListen
                $obj.ServerName = $curName
                $obj.ProxyPass = $curProxy
                $obj.File = $file
                [void]$script:NginxEntries.Add($obj)
                $any = $true
            }
            $inServer = $false
        }
    }
    # 兜底：include 拆分等导致块解析未命中时，用整文件字面量匹配一条
    if (-not $any) {
        $listen = ''; $serverName = ''; $proxyPass = ''
        $body = ($txt -replace '(?m)#.*$', '')
        if ($body -match '\blisten\s+([^;]+);') { $listen = $Matches[1].Trim() }
        if ($body -match '\bserver_name\s+([^;]+);') { $serverName = $Matches[1].Trim() }
        if ($body -match '\bproxy_pass\s+([^;]+);') { $proxyPass = $Matches[1].Trim() }
        if ($listen -ne '' -and $proxyPass -ne '') {
            $obj = @{}
            $obj.Listen = $listen
            $obj.ServerName = $serverName
            $obj.ProxyPass = $proxyPass
            $obj.File = $file
            [void]$script:NginxEntries.Add($obj)
        }
    }
}

function Get-M4Tomcat {
    $server = 'tomcat'
    $bases = New-Object System.Collections.ArrayList
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -match '(?i)catalina\.base') {
            if ($line -match '-Dcatalina\.base=("([^"]+)"|([^\s,\r\n]+))') {
                $d = $Matches[2]; if (-not $d) { $d = $Matches[3] }
                if ($d -ne '' -and -not $bases.Contains($d)) { [void]$bases.Add($d) }
            }
        }
    }
    foreach ($base in @('C:\tomcat', 'D:\tomcat', 'C:\apache-tomcat', 'D:\apache-tomcat', 'C:\Program Files\Apache Software Foundation', 'D:\Program Files\Apache Software Foundation')) {
        if (Test-Path -LiteralPath $base) {
            try {
                foreach ($d in (Get-ChildItem -LiteralPath $base -Directory -Filter '*tomcat*' -ErrorAction SilentlyContinue)) {
                    if (-not $bases.Contains($d.FullName)) { [void]$bases.Add($d.FullName) }
                }
            } catch {}
        }
    }
    if ($bases.Count -eq 0) {
        [void]$script:Notes.Add('M4 tomcat: N/A 未发现 (catalina.base 或常见目录)')
        return 'N/A'
    }
    $svcRunning = 0
    foreach ($k in @('java.exe', 'javaw.exe')) { if ($script:ServiceRunning[$k] -eq 1) { $svcRunning = 1 } }
    foreach ($base in $bases) {
        $sx = Join-Path $base 'conf\server.xml'
        if (Test-Path -LiteralPath $sx) {
            $dst = Join-Path $script:Out 'tomcat\conf\server.xml'
            Ensure-Dir (Split-Path -Parent $dst)
            Copy-Small $sx $dst
            # AccessLogValve 模式
            $txt = Read-Lines $sx
            $vl = New-Object System.Collections.ArrayList
            foreach ($m in [regex]::Matches($txt, '<Valve[^>]*AccessLogValve[^>]*>')) { [void]$vl.Add($m.Value) }
            [System.IO.File]::WriteAllText((Join-Path $script:Out 'tomcat\access_valve.txt'), ($vl -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
        }
        $ld = Join-Path $base 'logs'
        if (Test-Path -LiteralPath $ld) {
            $lf = @()
            try { $lf = Get-ChildItem -LiteralPath $ld -File -Filter '*.log' -ErrorAction SilentlyContinue } catch {}
            try { $lf += Get-ChildItem -LiteralPath $ld -File -Filter '*.txt' -ErrorAction SilentlyContinue } catch {}
            foreach ($f in $lf) {
                $rel = $f.FullName.Substring($base.Length).TrimStart('\')
                New-Location $server 'access' $f.FullName '' ('rel=' + $rel) 
            }
        }
    }
    Get-ServerFreshness $server 'tomcat' 'tomcat' $svcRunning ''
    Copy-Locations $server (Join-Path $script:Out 'tomcat')
    return 'OK'
}

function Get-M4IIS {
    if (-not ($script:ServiceRunning.ContainsKey('w3wp.exe') -and $script:ServiceRunning['w3wp.exe'] -eq 1)) {
        # 也可以有 IIS 日志但无 w3wp：按需求只 w3wp 才做
        return 'N/A'
    }
    $server = 'iis'
    $root = Join-Path $env:SystemRoot 'System32\LogFiles'
    $dirs = New-Object System.Collections.ArrayList
    try {
        foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -Filter 'W3SVC*' -ErrorAction SilentlyContinue)) {
            if (-not $dirs.Contains($d.FullName)) { [void]$dirs.Add($d.FullName) }
        }
        foreach ($sub in @('LogFiles\HttpRawLogs', 'LogFiles\HTTPERR')) {
            $p = Join-Path $env:SystemRoot ('System32\' + $sub)
            if (Test-Path -LiteralPath $p) {
                foreach ($d in (Get-ChildItem -LiteralPath $p -Directory -ErrorAction SilentlyContinue)) {
                    if (-not $dirs.Contains($d.FullName)) { [void]$dirs.Add($d.FullName) }
                }
            }
        }
    } catch {}
    if ($dirs.Count -eq 0) { [void]$script:Notes.Add('M4 iis: w3wp 在跑但未见 W3SVC* 目录'); return 'N/A' }
    $svcRunning = 1
    foreach ($d in $dirs) {
        $lf = @()
        try { $lf = Get-ChildItem -LiteralPath $d -File -Filter '*.log' -ErrorAction SilentlyContinue } catch {}
        foreach ($f in $lf) {
            if ($f.Name -notmatch '^u_ex\d+') { continue }
            $site = Split-Path -Leaf $d
            $rel = $site + '\' + $f.Name
            New-Location $server 'access' $f.FullName '' ('rel=' + $rel) 
        }
    }
    $cfg = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $cfg) {
        Copy-Small $cfg (Join-Path $script:Out 'iis\applicationHost.config')
    }
    Get-ServerFreshness $server 'iis' 'iis' $svcRunning ''
    Copy-Locations $server (Join-Path $script:Out 'iis')
    return 'OK'
}

function Get-M4Apache {
    $server = 'apache'
    $bases = New-Object System.Collections.ArrayList
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -match '(?i)(httpd|apache2)\.exe') {
            $parts = $line.Split(',')
            if ($parts.Length -ge 4 -and $parts[3] -ne '') {
                $d = Split-Path -Parent $parts[3]
                if (-not $bases.Contains($d)) { [void]$bases.Add($d) }
            }
        }
    }
    foreach ($p in @('C:\Apache24', 'D:\Apache24', 'C:\xampp\apache', 'D:\xampp\apache', 'C:\phpstudy\Apache', 'D:\phpstudy\Apache',
        'C:\Program Files\Apache Software Foundation\Apache2.2', 'C:\Program Files\Apache Software Foundation\Apache2.4')) {
        if (Test-Path -LiteralPath $p) { if (-not $bases.Contains($p)) { [void]$bases.Add($p) } }
    }
    if ($bases.Count -eq 0) { return 'N/A' }
    $svcRunning = 0
    foreach ($k in @('httpd.exe', 'apache.exe')) { if ($script:ServiceRunning[$k] -eq 1) { $svcRunning = 1 } }
    foreach ($base in $bases) {
        $hc = Join-Path $base 'conf\httpd.conf'
        if (Test-Path -LiteralPath $hc) {
            Copy-Small $hc (Join-Path $script:Out 'apache\conf\httpd.conf')
            $txt = Read-Lines $hc
            Parse-ApacheConf $txt $hc
        }
        $ld = Join-Path $base 'logs'
        if (Test-Path -LiteralPath $ld) {
            $lf = @()
            try { $lf = Get-ChildItem -LiteralPath $ld -File -ErrorAction SilentlyContinue } catch {}
            foreach ($f in $lf) {
                if ($f.Name -notmatch '^(access|error)') { continue }
                $rel = $f.FullName.Substring($base.Length).TrimStart('\')
                New-Location $server 'access' $f.FullName '' ('rel=' + $rel) 
            }
        }
    }
    Get-ServerFreshness $server 'apache' 'apache' $svcRunning ''
    Copy-Locations $server (Join-Path $script:Out 'apache')
    return 'OK'
}

function Parse-ApacheConf([string]$txt, [string]$file) {
    $listen = ''
    $serverName = ''
    $proxyPass = ''
    $proxyPassMatch = ''
    foreach ($line in ($txt -split "`r?`n")) {
        if ($line -match '^\s*Listen\s+([^#]+)') { $listen = $Matches[1].Trim() }
        elseif ($line -match '^\s*ServerName\s+([^#]+)') { $serverName = $Matches[1].Trim() }
        elseif ($line -match '^\s*ProxyPass\s+([^#]+)') { $proxyPass = $Matches[1].Trim() }
        elseif ($line -match '^\s*ProxyPassMatch\s+([^#]+)') { $proxyPassMatch = $Matches[1].Trim() }
    }
    if ($proxyPass -ne '' -or $proxyPassMatch -ne '') {
        $obj = New-Object PSObject
        $obj.Listen = $listen
        $obj.ServerName = $serverName
        $obj.ProxyPass = ($proxyPass + ' ' + $proxyPassMatch).Trim()
        $obj.File = $file
        [void]$script:NginxEntries.Add($obj)
    }
}

function Get-M4WebServer {
    $status = @{}
    try { $status['nginx'] = Get-M4Nginx } catch { Log-Err 'M4' ('nginx: ' + $_.Exception.Message); $status['nginx'] = 'FAIL' }
    try { $status['tomcat'] = Get-M4Tomcat } catch { Log-Err 'M4' ('tomcat: ' + $_.Exception.Message); $status['tomcat'] = 'FAIL' }
    try { $status['iis'] = Get-M4IIS } catch { Log-Err 'M4' ('iis: ' + $_.Exception.Message); $status['iis'] = 'FAIL' }
    try { $status['apache'] = Get-M4Apache } catch { Log-Err 'M4' ('apache: ' + $_.Exception.Message); $status['apache'] = 'FAIL' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in $status.Keys) { [void]$sb.AppendLine($k + ': ' + $status[$k]) }
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $script:Out 'meta') 'm4_status.txt'), $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    # 新鲜度表
    $rows = @('Server,Kind,Server_Path,Group,Size,Mtime,Age_Hours_At_Capture,Now_At_Capture,Service_Running,State,Note')
    foreach ($f in $script:Fresh) {
        $rows += (('{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10}' -f $f.Server, $f.Kind, $f.Server_Path, $f.Group, $f.Size, $f.Mtime, $f.Age_Hours_At_Capture, $f.Now_At_Capture, $f.Service_Running, $f.State, ($f.Note -replace ',', ';')) -replace '[\r\n]+', ' ')
    }
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'logs_freshness.csv'), ($rows -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    return 'OK'
}

# ============================================================
# M5 SOC / 安全 Agent
# ============================================================
function Get-M5Soc {
    $found = New-Object System.Collections.ArrayList
    # 已装服务名筛 soc/agent/edr/wazuh/ossec
    $scTxt = Read-Lines (Join-Path $script:Out 'proc\sc_query.txt')
    foreach ($m in [regex]::Matches($scTxt, '(?im)^SERVICE_NAME:\s*(\S+)')) {
        $nm = $m.Groups[1].Value
        if ($nm -match '(?i)soc|agent|edr|wazuh|ossec|hids|edr') { [void]$found.Add('service:' + $nm) }
    }
    # 常见路径
    $paths = New-Object System.Collections.ArrayList
    try {
        foreach ($d in (Get-ChildItem -LiteralPath 'C:\' -Directory -Filter 'socAgent*' -ErrorAction SilentlyContinue)) { [void]$paths.Add($d.FullName) }
    } catch {}
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($pf) {
            try {
                foreach ($d in (Get-ChildItem -LiteralPath $pf -Directory -ErrorAction SilentlyContinue)) {
                    if ($d.Name -match '(?i)agent|soc|edr|wazuh|ossec|hids|tianqing|qax|360|boshida|deepin') { [void]$paths.Add($d.FullName) }
                }
            } catch {}
        }
    }
    foreach ($d in @('C:\soc', 'D:\soc', 'C:\socAgent', 'C:\ProgramData\socAgent')) { if (Test-Path -LiteralPath $d) { [void]$paths.Add($d) } }
    $n = 0
    foreach ($p in $paths) {
        $n++
        Add-StressPaths ('agent' + $n) $p
    }
    # 进程中也筛
    foreach ($line in ($script:ProcCsv -split "`r?`n")) {
        if ($line -match '(?i)soc|agent|edr|wazuh|ossec|hids') { [void]$found.Add('proc:' + ($line.Split(',')[0])) }
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('== found ==')
    foreach ($x in $found) { [void]$sb.AppendLine($x) }
    [void]$sb.AppendLine('== paths ==')
    foreach ($p in $paths) { [void]$sb.AppendLine($p) }
    Ensure-Dir (Join-Path $script:Out 'soc')
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'soc\found.txt'), $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    if ($paths.Count -eq 0 -and $found.Count -eq 0) { [void]$script:Notes.Add('M5: 未发现 SOC / 安全 Agent'); return 'N/A' }
    return 'OK'
}

# ============================================================
# M6 持久化面
# ============================================================
function Get-M6Persist {
    $dir = Join-Path $script:Out 'persist'
    Ensure-Dir $dir
    $enc = New-Object System.Text.UTF8Encoding($false)
    $r = Run-Exe 'schtasks.exe' '/query /fo CSV /v'
    if ($r.Code -eq 0 -and $r.Out.Trim() -ne '') {
        [System.IO.File]::WriteAllText((Join-Path $dir 'tasks.csv'), $r.Out, $enc)
    } else {
        Log-Err 'M6' ('schtasks fail: ' + $r.Err.Trim())
    }
    # Tasks 目录清单
    $taskRoot = Join-Path $env:SystemRoot 'System32\Tasks'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('TaskName,Size,Mtime,Microsoft')
    try {
        foreach ($f in (Get-ChildItem -LiteralPath $taskRoot -Recurse -File -ErrorAction SilentlyContinue)) {
            $rel = $f.FullName.Substring($taskRoot.Length).TrimStart('\')
            $ms = 'No'
            if ($rel -like 'Microsoft\*' -or $f.Name -like 'Microsoft*') { $ms = 'Yes' }
            [void]$sb.AppendLine(($rel + ',' + $f.Length + ',' + (Format-Time $f.LastWriteTime) + ',' + $ms))
        }
    } catch {}
    [System.IO.File]::WriteAllText((Join-Path $dir 'tasks_dir.csv'), $sb.ToString(), $enc)

    # Run / RunOnce 导出
    $regdir = Join-Path $script:Out 'reg'
    Ensure-Dir $regdir
    $keys = @(
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name = 'HKLM_Run.reg' },
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Name = 'HKLM_RunOnce.reg' },
        @{ Key = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name = 'HKCU_Run.reg' },
        @{ Key = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Name = 'HKCU_RunOnce.reg' },
        @{ Key = 'HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'; Name = 'HKLM_Wow6432_Run.reg' },
        @{ Key = 'HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Name = 'HKLM_Wow6432_RunOnce.reg' },
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'HKLM_Winlogon.reg' },
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'HKLM_Windows_AppInit.reg' },
        @{ Key = 'HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'HKLM_Wow6432_Windows_AppInit.reg' },
        @{ Key = 'HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'HKCU_Windows_AppInit.reg' },
        @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'; Name = 'HKLM_SessionManager.reg' }
    )
    foreach ($k in $keys) {
        $dst = Join-Path $regdir $k.Name
        $ex = Run-Exe 'reg.exe' ('export ' + (Q $k.Key) + ' ' + (Q $dst) + ' /y')
        if ($ex.Code -ne 0) {
        [void]$script:Notes.Add(('M6 reg export N/A ' + $k.Key))
        if ($ex.Err -match '(?i)denied|not authorized|privilege|拒绝|权限') { if (-not $script:MissingPerm.Contains('M6')) { [void]$script:MissingPerm.Add('M6') } }
    }
    }
    # 启动目录
    $sb2 = New-Object System.Text.StringBuilder
    foreach ($sd in @(
        [Environment]::GetFolderPath('Startup'),
        [Environment]::GetFolderPath('CommonStartup'))) {
        [void]$sb2.AppendLine('== ' + $sd + ' ==')
        try {
            foreach ($f in (Get-ChildItem -LiteralPath $sd -ErrorAction SilentlyContinue)) {
                [void]$sb2.AppendLine((Format-Time $f.LastWriteTime) + '  ' + $f.Name)
            }
        } catch {}
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'startup_folders.txt'), $sb2.ToString(), $enc)
    # IFEO
    $ifeo = Run-Exe 'reg.exe' 'query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s'
    [System.IO.File]::WriteAllText((Join-Path $dir 'ifeo.txt'), $ifeo.Out, $enc)
    # WMI 事件订阅
    $wmi = New-Object System.Text.StringBuilder
    foreach ($cls in @('__EventFilter', '__FilterToConsumerBinding', '__EventConsumer')) {
        $w = Run-Exe 'wmic.exe' ('/namespace:\\root\subscription path ' + $cls + ' get * /format:list')
        [void]$wmi.AppendLine('== ' + $cls + ' ==')
        [void]$wmi.AppendLine($w.Out)
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'wmi_sub.txt'), $wmi.ToString(), $enc)
    # 本地用户 / 管理员组
    $nu = Run-Exe 'net.exe' 'user'
    $la = Run-Exe 'net.exe' 'localgroup administrators'
    $sb3 = New-Object System.Text.StringBuilder
    [void]$sb3.AppendLine('== net user =='); [void]$sb3.AppendLine($nu.Out)
    [void]$sb3.AppendLine('== net localgroup administrators =='); [void]$sb3.AppendLine($la.Out)
    [void]$sb3.AppendLine('== hosts =='); [void]$sb3.AppendLine((Read-Lines (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts')))
    [System.IO.File]::WriteAllText((Join-Path $dir 'users.txt'), $sb3.ToString(), $enc)
    return 'OK'
}

# ============================================================
# M9 应急补充取证（只读，系统自带命令；纯 PowerShell 2.0 语法）
# 产出：DNS 缓存、登录会话、SMB 共享/会话、防火墙规则、
#       PowerShell 历史、用户目录痕迹、Prefetch、卷影副本、数据库线索
# ============================================================
function Write-Cap([string]$rel, [string]$text) {
    $p = Join-Path $script:Out $rel
    Ensure-Dir (Split-Path -Parent $p)
    [System.IO.File]::WriteAllText($p, $text, (New-Object System.Text.UTF8Encoding($true)))
}

function Csv-Esc([string]$s) {
    if ($s -eq $null) { return '' }
    if ($s.IndexOfAny([char[]]@(',', '"', "`r", "`n")) -ge 0) {
        return '"' + $s.Replace('"', '""') + '"'
    }
    return $s
}

function Copy-Shared([string]$src, [string]$dst) {
    # 共享读复制（SQLite / 正在运行的可执行文件也能拿走）
    $fi = $null
    $fo = $null
    try {
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue }
        $fi = New-Object System.IO.FileStream($src, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $fo = New-Object System.IO.FileStream($dst, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $buf = New-Object byte[] 65536
        while ($true) {
            $n = $fi.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $fo.Write($buf, 0, $n)
        }
        $fo.Close(); $fo = $null
        $fi.Close(); $fi = $null
        return $true
    } catch {
        return $false
    } finally {
        if ($fo -ne $null) { try { $fo.Close() } catch {} }
        if ($fi -ne $null) { try { $fi.Close() } catch {} }
    }
}

function Get-M9Extra {
    $info = New-Object System.Text.StringBuilder

    # 1) DNS 缓存（最近解析过的域名，恶意域名 C2 常在这里留痕）
    $dns = Run-Exe 'ipconfig.exe' '/displaydns'
    Write-Cap 'meta\dns_cache.txt' ($dns.Out + "`r`n" + $dns.Err)

    # 2) 登录会话
    $qu = Run-Exe 'query.exe' 'user'
    $qa = Run-Exe 'qwinsta.exe' ''
    Write-Cap 'meta\sessions.txt' ("== query user ==`r`n" + $qu.Out + $qu.Err + "== qwinsta ==`r`n" + $qa.Out + $qa.Err)

    # 3) SMB 共享与会话（横向移动线索）
    $sh = Run-Exe 'net.exe' 'share'
    $se = Run-Exe 'net.exe' 'session'
    Write-Cap 'meta\smb.txt' ("== net share ==`r`n" + $sh.Out + $sh.Err + "== net session ==`r`n" + $se.Out + $se.Err)

    # 4) 防火墙规则
    $fw = Run-Exe 'netsh.exe' 'advfirewall firewall show rule name=all'
    Write-Cap 'persist\firewall_rules.txt' $fw.Out

    # 5) 各用户 PowerShell 历史（PSReadLine）
    $histDir = Join-Path $script:Out 'shell\ps_history'
    Ensure-Dir $histDir
    $hCnt = 0
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    $dirs = @()
    try { $dirs = @(Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue) } catch {}
    foreach ($u in $dirs) {
        $hp = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $hp) {
            $dst = Join-Path $histDir ($u.Name + '__ConsoleHost_history.txt')
            try {
                Copy-Item -LiteralPath $hp -Destination $dst -Force -ErrorAction Stop
                $hCnt++
            } catch {
                [void]$info.AppendLine('PowerShell 历史读取受限: ' + $hp)
            }
        }
    }
    [void]$info.AppendLine('PowerShell 历史文件: ' + $hCnt + ' 个 -> shell\ps_history\')

    # 6) 用户目录痕迹（桌面/下载/文档/最近/启动）
    $uf = New-Object System.Text.StringBuilder
    [void]$uf.AppendLine('User,Area,Name,Mtime,Size')
    foreach ($u in $dirs) {
        $areas = @('Desktop', 'Downloads', 'Documents', 'AppData\Roaming\Microsoft\Windows\Recent', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        foreach ($a in $areas) {
            $ap = Join-Path $u.FullName $a
            if (-not (Test-Path -LiteralPath $ap)) { continue }
            $c = 0
            try {
                foreach ($f in (Get-ChildItem -LiteralPath $ap -ErrorAction SilentlyContinue)) {
                    if ($c -ge 300) { break }
                    $c++
                    [void]$uf.AppendLine(($u.Name + ',' + $a + ',' + $f.Name + ',' + (Format-Time $f.LastWriteTime) + ',' + $f.Length))
                }
            } catch {}
        }
    }
    Write-Cap 'files\user_files.txt' $uf.ToString()

    # 7) Prefetch 列表（执行痕迹）
    $pf = New-Object System.Text.StringBuilder
    [void]$pf.AppendLine('Name,Mtime,Size')
    $pfCnt = 0
    try {
        $pfRoot = Join-Path $env:SystemRoot 'Prefetch'
        $items = @()
        if (Test-Path -LiteralPath $pfRoot) {
            $items = @(Get-ChildItem -LiteralPath $pfRoot -Filter '*.pf' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object -First 2000)
        }
        foreach ($f in $items) {
            [void]$pf.AppendLine(($f.Name + ',' + (Format-Time $f.LastWriteTime) + ',' + $f.Length))
            $pfCnt++
        }
    } catch {}
    Write-Cap 'meta\prefetch.txt' $pf.ToString()
    [void]$info.AppendLine('Prefetch 条目: ' + $pfCnt)

    # 8) 卷影副本 / 系统还原存储
    $vs1 = Run-Exe 'vssadmin.exe' 'list shadows'
    $vs2 = Run-Exe 'vssadmin.exe' 'list shadowstorage'
    Write-Cap 'meta\shadow_copies.txt' ("== vssadmin list shadows ==`r`n" + $vs1.Out + $vs1.Err + "== vssadmin list shadowstorage ==`r`n" + $vs2.Out + $vs2.Err)

    # 9) 数据库线索：服务 / 配置 / 日志 / Web 根下的数据文件
    $db = New-Object System.Text.StringBuilder
    [void]$db.AppendLine('== 数据库相关服务（proc\services.csv 过滤）==')
    $svcPath = Join-Path $script:Out 'proc\services.csv'
    try {
        foreach ($line in ((Read-Lines $svcPath) -split "`r?`n")) {
            if ($line -match '(?i)mysql|mariadb|mssql|sqlserver|sql agent|postgres|redis|mongo|oracle|sqlbrowser|db2|sqlite|达梦|dameng|kingbase') {
                [void]$db.AppendLine($line)
            }
        }
    } catch {}
    $confOut = Join-Path $script:Out 'db\conf'
    Ensure-Dir $confOut
    $confCnt = 0
    $cands = @()
    foreach ($root in @($env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $root) { continue }
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
                if ($d.Name -match '(?i)mysql|mariadb|postgres|redis|mongo|oracle|mssql|sql server|sqlserver|达梦|dameng|kingbase') {
                    [void]$cands.Add($d.FullName)
                }
            }
        } catch {}
    }
    foreach ($c in @('C:\Windows\my.ini', 'C:\my.ini')) { if (Test-Path -LiteralPath $c) { $cands += $c } }
    $probe = @('my.ini', 'my.cnf', 'conf\my.cnf', '*\my.ini', '*\my.cnf', '*\conf\my.cnf', '*\data\postgresql.conf', '*\data\pg_hba.conf', '*\MSSQL\Log\ERRORLOG', '*\Log\ERRORLOG', 'redis.conf', 'conf\redis.conf', '*\redis.conf', '*\mongod.cfg')
    $seenCfg = New-Object System.Collections.ArrayList
    [void]$db.AppendLine('')
    [void]$db.AppendLine('== 配置文件 ==')
    foreach ($d in $cands) {
        foreach ($pr in $probe) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            try {
                $p2 = Join-Path $d $pr
                foreach ($f in (Get-ChildItem -Path $p2 -ErrorAction SilentlyContinue)) {
                    if ($f.PSIsContainer) { continue }
                    if ($seenCfg.Contains($f.FullName)) { continue }
                    [void]$seenCfg.Add($f.FullName)
                    $confCnt++
                    $tag = ''
                    if ($f.Length -le 5MB) {
                        $dst = Join-Path $confOut (($confCnt.ToString() + '_' + $f.Name))
                        try { Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop } catch { $tag = ' (拷贝受限)' }
                    } else { $tag = ' (过大未拷贝)' }
                    [void]$db.AppendLine(('{0}  size={1}  mtime={2}{3}' -f $f.FullName, $f.Length, (Format-Time $f.LastWriteTime), $tag))
                }
            } catch {}
        }
    }
    # Web 根目录（含 Tomcat webapps）里的数据库 / 备份文件
    $webRoots = New-Object System.Collections.ArrayList
    foreach ($wr in @('C:\inetpub\wwwroot', 'C:\wwwroot', 'D:\wwwroot', 'C:\nginx\html')) {
        if (Test-Path -LiteralPath $wr) { [void]$webRoots.Add($wr) }
    }
    try {
        foreach ($line in ($script:ProcCsv -split "`r?`n")) {
            if ($line -match '(?i)java|tomcat') {
                $m = [regex]::Match($line, '(?i)-Dcatalina\.base=("([^"]+)"|([^ ]+))')
                if ($m.Success) {
                    $b = $m.Groups[2].Value
                    if ($b -eq '') { $b = $m.Groups[3].Value }
                    $b = $b.Trim('"')
                    if ($b -ne '' -and (Test-Path -LiteralPath $b)) {
                        $wa = Join-Path $b 'webapps'
                        if (Test-Path -LiteralPath $wa) { [void]$webRoots.Add($wa) }
                    }
                }
            }
        }
    } catch {}
    $dbOut = Join-Path $script:Out 'db\files'
    Ensure-Dir $dbOut
    $dbCnt = 0
    $dbSkip = 0
    [void]$db.AppendLine('')
    [void]$db.AppendLine('== Web 根目录下的数据/备份文件 ==')
    foreach ($root in $webRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            $files = @(Get-ChildItem -Path ($root + '\*') -Recurse -ErrorAction SilentlyContinue | Where-Object { (-not $_.PSIsContainer) -and ($_.Extension -match '(?i)^\.(mdb|accdb|sqlite|sqlite3|db|sql|bak)$') })
            foreach ($f in $files) {
                if ($dbCnt -ge 50) { break }
                $tag = ''
                if ($f.Length -gt $script:MaxBytes) {
                    $tag = ' (超过单文件上限未拷贝)'
                } elseif (($script:TotalCopiedBytes + $f.Length) -gt $script:TotalCapBytes) {
                    $tag = ' (超过总量上限未拷贝)'
                } else {
                    $dst = Join-Path $dbOut (($dbCnt + 1).ToString() + '_' + $f.Name)
                    try {
                        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop
                        $script:TotalCopiedBytes += $f.Length
                        $dbCnt++
                    } catch { $tag = ' (拷贝受限)' }
                }
                if ($tag -ne '') { $dbSkip++ }
                [void]$db.AppendLine(('{0}  size={1}  mtime={2}{3}' -f $f.FullName, $f.Length, (Format-Time $f.LastWriteTime), $tag))
            }
        } catch {}
    }
    Write-Cap 'db\db_info.txt' $db.ToString()
    [void]$info.AppendLine('数据库配置: ' + $confCnt + ' 个；Web 数据文件已拷贝: ' + $dbCnt + ' 个，未拷贝: ' + $dbSkip)

    # 10) 注册表完整 hive（离线可解析 Shimcache / Amcache / UserAssist / USB 等）
    $hiveDir = Join-Path $script:Out 'registry_hives'
    Ensure-Dir $hiveDir
    $hiveCnt = 0
    $hives = @(
        @('HKLM\SYSTEM', 'SYSTEM'),
        @('HKLM\SOFTWARE', 'SOFTWARE'),
        @('HKLM\SECURITY', 'SECURITY'),
        @('HKLM\SAM', 'SAM'),
        @('HKU\.DEFAULT', 'DEFAULT')
    )
    foreach ($h in $hives) {
        $dst = Join-Path $hiveDir ($h[1] + '.hive')
        [void](Run-Exe 'reg.exe' ('save ' + $h[0] + ' "' + $dst + '" /y'))
        if (Test-Path -LiteralPath $dst) { $hiveCnt++ }
    }
    [void]$info.AppendLine('注册表 hive 导出: ' + $hiveCnt + ' -> registry_hives\')

    # 11) Defender 状态与排除项（攻击者常加排除项 / 关闭防护）
    $def = Run-Exe 'powershell.exe' '-NoProfile -ExecutionPolicy Bypass -Command "Get-MpComputerStatus | Format-List *; Get-MpPreference | Format-List *"'
    Write-Cap 'persist\defender.txt' ($def.Out + $def.Err)

    # 12) BITS 任务（持久化 / 下载执行痕迹）
    $bits = Run-Exe 'bitsadmin.exe' '/list /allusers /verbose'
    Write-Cap 'persist\bits.txt' ($bits.Out + $bits.Err)

    # 13) WLAN 配置（只列名称，不含密钥）
    $wl = Run-Exe 'netsh.exe' 'wlan show profiles'
    Write-Cap 'meta\wlan.txt' ($wl.Out + $wl.Err)

    # 14) 浏览器历史/书签/Cookie/下载（全部用户、全部 Profile：Edge/Chrome/360/Firefox）
    $brDir = Join-Path $script:Out 'browser'
    Ensure-Dir $brDir
    $brCnt = 0
    $brSkip = 0
    $chromium = @(
        @('Edge', 'AppData\Local\Microsoft\Edge\User Data'),
        @('Chrome', 'AppData\Local\Google\Chrome\User Data'),
        @('360SE', 'AppData\Local\360Chrome\Chrome\User Data')
    )
    $chromiumFiles = @('History', 'Bookmarks', 'Cookies', 'Login Data', 'Web Data', 'Preferences', 'Network\Cookies')
    foreach ($u in $dirs) {
        foreach ($cb in $chromium) {
            $baseDir = Join-Path $u.FullName $cb[1]
            if (-not (Test-Path -LiteralPath $baseDir)) { continue }
            $bname = $cb[0]
            $profDirs = @()
            try { $profDirs = @(Get-ChildItem -LiteralPath $baseDir -Directory -ErrorAction SilentlyContinue) } catch {}
            foreach ($pd in $profDirs) {
                $pn = $pd.Name
                if ($pn -ne 'Default' -and $pn -ne 'Guest Profile' -and $pn -notlike 'Profile *') { continue }
                $safe = $pn.Replace(' ', '_')
                foreach ($fn in $chromiumFiles) {
                    $src = Join-Path $pd.FullName $fn
                    if (-not (Test-Path -LiteralPath $src)) { continue }
                    $dstDir = Join-Path (Join-Path $brDir ($u.Name + '__' + $bname)) $safe
                    Ensure-Dir $dstDir
                    $dst = Join-Path $dstDir ($fn.Replace('\', '__'))
                    if (Copy-Shared $src $dst) { $brCnt++ } else { $brSkip++ }
                }
            }
        }
        $ffDir = Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffDir) {
            $fps = @()
            try { $fps = @(Get-ChildItem -LiteralPath $ffDir -Directory -ErrorAction SilentlyContinue) } catch {}
            foreach ($fp in $fps) {
                foreach ($fn in @('places.sqlite', 'cookies.sqlite', 'formhistory.sqlite', 'logins.json', 'key3.db', 'key4.db', 'prefs.js')) {
                    $src = Join-Path $fp.FullName $fn
                    if (-not (Test-Path -LiteralPath $src)) { continue }
                    $dstDir = Join-Path (Join-Path $brDir ($u.Name + '__Firefox')) $fp.Name
                    Ensure-Dir $dstDir
                    if (Copy-Shared $src (Join-Path $dstDir $fn)) { $brCnt++ } else { $brSkip++ }
                }
            }
        }
    }
    [void]$info.AppendLine('浏览器文件（全用户/全 Profile，含 Cookie/下载/表单）: ' + $brCnt + ' 个（失败 ' + $brSkip + '） -> browser\')

    # 15) PowerShell 转录文件（GPO 开启时才有）
    $trDir = Join-Path $script:Out 'shell\transcripts'
    Ensure-Dir $trDir
    $trCnt = 0
    foreach ($u in $dirs) {
        try {
            $files = @(Get-ChildItem -Path (Join-Path $u.FullName 'Documents\PowerShell_transcript*') -ErrorAction SilentlyContinue)
            foreach ($f in $files) {
                if ($f.PSIsContainer) { continue }
                if ($f.Length -gt 5MB) { continue }
                $dst = Join-Path $trDir ($u.Name + '__' + $f.Name)
                try { Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop; $trCnt++ } catch {}
            }
        } catch {}
    }
    [void]$info.AppendLine('PowerShell 转录文件: ' + $trCnt + ' -> shell\transcripts\')

    Write-Cap 'meta\extra_inventory.txt' $info.ToString()
    return 'OK'
}

# ============================================================
# M7 哈希清单
# ============================================================
# ============================================================
# M10 / M11 磁盘工件（VSS 卷影快照）与内存镜像（WinPmem）
# VSS：WMI Win32_ShadowCopy 创建 ClientAccessible 快照 → 只读复制 → 删除
# 复制内容：$MFT(<=1GB)、$UsnJrnl:$J(尾部 256MB)、SRUDB.dat、Amcache.hve、$LogFile(前 64MB)
# 内存：需 tools\winpmem_mini_x64_rc2.exe（随工具附带），+MemDump 时执行
# ============================================================
function Copy-ShadowStream([string]$src, [string]$dst, [int64]$MaxBytes, [int64]$TailBytes) {
    $in = $null; $out = $null
    try {
        $in = New-Object System.IO.FileStream($src, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $len = $in.Length
        $start = [int64]0
        $count = $len
        if ($TailBytes -gt 0 -and $len -gt $TailBytes) { $start = $len - $TailBytes; $count = $TailBytes }
        if ($MaxBytes -gt 0 -and $count -gt $MaxBytes) { $count = $MaxBytes }
        Ensure-Dir (Split-Path -Parent $dst)
        $out = New-Object System.IO.FileStream($dst, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        if ($start -gt 0) { [void]$in.Seek($start, [System.IO.SeekOrigin]::Begin) }
        $buf = New-Object byte[] 1048576
        [int64]$remain = $count
        while ($remain -gt 0) {
            $n = [int][math]::Min([double]$buf.Length, [double]$remain)
            $r = $in.Read($buf, 0, $n)
            if ($r -le 0) { break }
            $out.Write($buf, 0, $r)
            $remain -= $r
        }
        return @{ Ok = $true; Total = $len; Bytes = ($count - $remain); Start = $start }
    } catch {
        return @{ Ok = $false; Error = $_.Exception.Message }
    } finally {
        if ($out -ne $null) { $out.Close() }
        if ($in -ne $null) { $in.Close() }
    }
}

function Copy-MftFromVolume([string]$volPath, [string]$dst, [int64]$MaxBytes) {
    # 通过快照卷原始 NTFS 解析 $MFT（管理员无法直接打开 \$MFT 元数据文件）
    # 步骤：读引导扇区 → 定位 MFT 起始簇 → 读记录 0 → USA fixup → 解析 $DATA 数据运行 → 按运行表拷贝
    $in = $null; $out = $null
    try {
        $in = New-Object System.IO.FileStream($volPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $boot = New-Object byte[] 512
        $n = $in.Read($boot, 0, 512)
        if ($n -lt 512) { return @{ Ok = $false; Error = 'boot read short' } }
        $oem = [System.Text.Encoding]::ASCII.GetString($boot, 3, 8)
        if ($oem -ne 'NTFS    ') { return @{ Ok = $false; Error = ('not NTFS: ' + $oem) } }
        $bps = [int][BitConverter]::ToUInt16($boot, 0x0B)
        $spcRaw = [int]$boot[0x0D]
        $spc = $spcRaw
        if ($spcRaw -gt 127) { $spc = [int][math]::Pow(2, 256 - $spcRaw) }
        $cluster = [int64]$bps * [int64]$spc
        $mftLcn = [int64][BitConverter]::ToUInt64($boot, 0x30)
        $cpr = [int]$boot[0x40]
        if ($cpr -gt 127) { $cpr = $cpr - 256 }
        $recSize = [int64]0
        if ($cpr -lt 0) { $recSize = [int64][math]::Pow(2, -$cpr) } else { $recSize = [int64]$cpr * $cluster }
        if ($recSize -le 0 -or $recSize -gt 1048576) { return @{ Ok = $false; Error = ('bad record size ' + $recSize) } }
        [void]$in.Seek($mftLcn * $cluster, [System.IO.SeekOrigin]::Begin)
        $rec = New-Object byte[] ([int]$recSize)
        $got = 0
        while ($got -lt $rec.Length) {
            $r = $in.Read($rec, $got, $rec.Length - $got)
            if ($r -le 0) { break }
            $got += $r
        }
        if ([System.Text.Encoding]::ASCII.GetString($rec, 0, 4) -ne 'FILE') { return @{ Ok = $false; Error = 'MFT record signature not FILE' } }
        $usaOff = [int][BitConverter]::ToUInt16($rec, 4)
        $usaCnt = [int][BitConverter]::ToUInt16($rec, 6)
        $i = 1
        while ($i -lt $usaCnt) {
            $pos = $i * $bps - 2
            if ($pos + 2 -le $rec.Length -and ($usaOff + $i * 2 + 2) -le $rec.Length) {
                $rec[$pos] = $rec[$usaOff + $i * 2]
                $rec[$pos + 1] = $rec[$usaOff + $i * 2 + 1]
            }
            $i++
        }
        $attrOff = [int][BitConverter]::ToUInt16($rec, 0x14)
        $runs = New-Object System.Collections.ArrayList
        $realSize = [int64]0
        $residentData = $null
        $loops = 0
        while ($attrOff + 16 -lt $rec.Length -and $loops -lt 64) {
            $loops++
            $atype = [BitConverter]::ToUInt32($rec, $attrOff)
            if ($atype -eq 0xFFFFFFFF -or $atype -eq 0) { break }
            $alen = [int][BitConverter]::ToUInt32($rec, $attrOff + 4)
            if ($alen -le 0) { break }
            $nonres = [int]$rec[$attrOff + 8]
            $nameLen = [int]$rec[$attrOff + 9]
            if ($atype -eq 0x80 -and $nameLen -eq 0) {
                if ($nonres -eq 0) {
                    $vlen = [int][BitConverter]::ToUInt32($rec, $attrOff + 16)
                    $voff = [int][BitConverter]::ToUInt16($rec, $attrOff + 20)
                    if ($voff + $vlen -le $rec.Length) {
                        $residentData = New-Object byte[] $vlen
                        [Array]::Copy($rec, $attrOff + $voff, $residentData, 0, $vlen)
                    }
                    break
                } else {
                    $realSize = [int64][BitConverter]::ToUInt64($rec, $attrOff + 48)
                    $runOff = [int][BitConverter]::ToUInt16($rec, $attrOff + 32)
                    $p = $attrOff + $runOff
                    $end = $attrOff + $alen
                    [int64]$curLcn = 0
                    while ($p -lt $end -and $p -lt $rec.Length) {
                        $hb = [int]$rec[$p]
                        if ($hb -eq 0) { break }
                        $lb = $hb -band 0x0F
                        $ob = [int][math]::Floor($hb / 16) -band 0x0F
                        $p++
                        if ($lb -lt 1 -or $lb -gt 8 -or $ob -gt 8) { break }
                        [int64]$runLen = 0
                        $k = 0
                        while ($k -lt $lb) { $runLen = $runLen + [int64]([double]$rec[$p + $k] * [math]::Pow(2, 8 * $k)); $k++ }
                        $p += $lb
                        if ($ob -eq 0) {
                            [void]$runs.Add(@{ Lcn = [int64]-1; Len = $runLen })
                        } else {
                            [int64]$delta = 0
                            $k = 0
                            while ($k -lt $ob) { $delta = $delta + [int64]([double]$rec[$p + $k] * [math]::Pow(2, 8 * $k)); $k++ }
                            if ([int]$rec[$p + $ob - 1] -ge 0x80) { $delta = $delta - [int64][math]::Pow(2, 8 * $ob) }
                            $p += $ob
                            $curLcn = $curLcn + $delta
                            [void]$runs.Add(@{ Lcn = $curLcn; Len = $runLen })
                        }
                    }
                    break
                }
            }
            $attrOff += $alen
        }
        Ensure-Dir (Split-Path -Parent $dst)
        $out = New-Object System.IO.FileStream($dst, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        [int64]$written = 0
        if ($residentData -ne $null) {
            $out.Write($residentData, 0, $residentData.Length)
            $written = $residentData.Length
        } else {
            if ($runs.Count -eq 0) { return @{ Ok = $false; Error = 'no $DATA runlist' } }
            $buf = New-Object byte[] 1048576
            foreach ($rn in $runs) {
                if ($rn.Lcn -lt 0) { continue }
                [int64]$left = [int64]$rn.Len * $cluster
                [void]$in.Seek($rn.Lcn * $cluster, [System.IO.SeekOrigin]::Begin)
                while ($left -gt 0) {
                    if ($MaxBytes -gt 0 -and $written -ge $MaxBytes) { break }
                    $want = [int][math]::Min([double]$buf.Length, [double]$left)
                    if ($MaxBytes -gt 0) { $want = [int][math]::Min([double]$want, [double]($MaxBytes - $written)) }
                    $r = $in.Read($buf, 0, $want)
                    if ($r -le 0) { break }
                    $out.Write($buf, 0, $r)
                    $left -= $r
                    $written += $r
                }
                if ($MaxBytes -gt 0 -and $written -ge $MaxBytes) { break }
            }
        }
        $out.Close(); $out = $null; $in.Close(); $in = $null
        return @{ Ok = $true; Bytes = $written; RealSize = $realSize; Runs = $runs.Count; Cluster = $cluster; RecSize = $recSize }
    } catch {
        return @{ Ok = $false; Error = $_.Exception.Message }
    } finally {
        if ($out -ne $null) { $out.Close() }
        if ($in -ne $null) { $in.Close() }
    }
}

function Get-M10Disk {
    $info = New-Object System.Text.StringBuilder
    if (-not $script:IsAdmin) {
        Write-Cap 'disk\skipped.txt' '非管理员，跳过磁盘工件（VSS 快照 / $MFT / $UsnJrnl / SRUDB.dat / Amcache.hve）'
        return 'N/A'
    }
    Ensure-Dir (Join-Path $script:Out 'disk')
    [void]$info.AppendLine('== fsutil usn queryjournal C: ==')
    $q = Run-Exe 'fsutil.exe' 'usn queryjournal C:'
    if ($q.Out -ne $null -and $q.Out.Trim() -ne '') { [void]$info.AppendLine($q.Out.TrimEnd()) }
    [void]$info.AppendLine('')
    # 1) USN 日志导出为 CSV（fsutil 内置，无需快照）
    $usnOut = Join-Path $script:Out 'disk\$UsnJrnl_J.csv'
    $usnErr = Join-Path $env:TEMP ('ir_usn_' + $PID + '.err')
    try {
        $fsu = Join-Path $env:SystemRoot 'System32\fsutil.exe'
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $env:ComSpec
        $psi.Arguments = '/c ""' + $fsu + '" usn readjournal C: csv > "' + $usnOut + '" 2> "' + $usnErr + '""'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $exitOk = $p.WaitForExit(300000)
        if (-not $exitOk) { try { $p.Kill() } catch {} }
        $p.WaitForExit()
        $ucode = $p.ExitCode
        $p.Dispose()
        $uInfo = ''
        if (Test-Path -LiteralPath $usnOut) { $uInfo = ' size=' + (Get-Item -LiteralPath $usnOut).Length }
        [void]$info.AppendLine('usn_journal_csv: exit=' + $ucode + ' timeout=' + (-not $exitOk) + $uInfo)
        if (Test-Path -LiteralPath $usnErr) {
            $e = Read-Captured $usnErr
            if ($e -ne $null -and $e.Trim() -ne '') { [void]$info.AppendLine('usn_err: ' + $e.Trim()) }
        }
    } catch { [void]$info.AppendLine('usn_journal_csv FAIL: ' + $_.Exception.Message) }
    try { if (Test-Path -LiteralPath $usnErr) { Remove-Item -LiteralPath $usnErr -Force -ErrorAction SilentlyContinue } } catch {}
    # 2) VSS 快照：SRUDB.dat / Amcache.hve 复制；$MFT 走快照卷原始 NTFS 解析
    $shadowId = ''
    $dev = ''
    try {
        $cls = [wmiclass]'root\cimv2:Win32_ShadowCopy'
        $res = $cls.Create('C:\', 'ClientAccessible')
        if ($res.ReturnValue -eq 0) { $shadowId = [string]$res.ShadowID } else { [void]$info.AppendLine('ShadowCopy.Create ReturnValue=' + $res.ReturnValue) }
        if ($shadowId -ne '') {
            $sh = Get-WmiObject -Class Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.ID -eq $shadowId }
            if ($sh -ne $null) { $dev = [string]$sh.DeviceObject }
        }
        [void]$info.AppendLine('ShadowID=' + $shadowId)
        [void]$info.AppendLine('Device=' + $dev)
        if ($dev -ne '') {
            $copies = @(
                @{ Name = 'Windows\System32\sru\SRUDB.dat'; Rel = 'disk\SRUDB.dat'; Max = [int64]0 },
                @{ Name = 'Windows\AppCompat\Programs\Amcache.hve'; Rel = 'disk\Amcache.hve'; Max = [int64]0 }
            )
            foreach ($j in $copies) {
                $r = Copy-ShadowStream ($dev + '\' + $j.Name) (Join-Path $script:Out $j.Rel) $j.Max ([int64]0)
                if ($r.Ok) { [void]$info.AppendLine(('OK  {0}  total={1}  copied={2}' -f $j.Name, $r.Total, $r.Bytes)) }
                else { [void]$info.AppendLine(('FAIL  {0}  {1}' -f $j.Name, $r.Error)); Log-Err 'M10' ('copy ' + $j.Name + ': ' + $r.Error) }
            }
            # 用户 hive：NTUSER.DAT / UsrClass.dat（供离线解析 UserAssist / TypedPaths / RunMRU）
            $uhDir = Join-Path $script:Out 'registry_hives\users'
            Ensure-Dir $uhDir
            $liveUsers = @()
            try { $liveUsers = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue) } catch {}
            foreach ($lu in $liveUsers) {
                $dstN = Join-Path $uhDir ($lu.Name + '__NTUSER.DAT')
                $rn = Copy-ShadowStream ($dev + '\Users\' + $lu.Name + '\NTUSER.DAT') $dstN ([int64]0) ([int64]0)
                if ($rn.Ok) { [void]$info.AppendLine(('OK  Users\' + $lu.Name + '\NTUSER.DAT  bytes=' + $rn.Bytes)) }
                $dstU = Join-Path $uhDir ($lu.Name + '__UsrClass.dat')
                $ru = Copy-ShadowStream ($dev + '\Users\' + $lu.Name + '\AppData\Local\Microsoft\Windows\UsrClass.dat') $dstU ([int64]0) ([int64]0)
                if ($ru.Ok) { [void]$info.AppendLine(('OK  Users\' + $lu.Name + '\UsrClass.dat  bytes=' + $ru.Bytes)) }
            }
            $m = Copy-MftFromVolume $dev (Join-Path $script:Out 'disk\$MFT') ([int64]1073741824)
            if ($m.Ok) { [void]$info.AppendLine(('OK  $MFT  bytes={0}  realSize={1}  runs={2}  cluster={3}  recSize={4}' -f $m.Bytes, $m.RealSize, $m.Runs, $m.Cluster, $m.RecSize)) }
            else { [void]$info.AppendLine('FAIL  $MFT  ' + $m.Error); Log-Err 'M10' ('$MFT: ' + $m.Error) }
        } else {
            Log-Err 'M10' 'VSS 快照未创建成功'
        }
    } catch {
        [void]$info.AppendLine('VSS 异常: ' + $_.Exception.Message)
        Log-Err 'M10' ('VSS: ' + $_.Exception.Message)
    } finally {
        if ($shadowId -ne '') {
            try {
                $all = Get-WmiObject -Class Win32_ShadowCopy -ErrorAction SilentlyContinue
                foreach ($s in $all) { if ($s.ID -eq $shadowId) { $dr = $s.Delete(); [void]$info.AppendLine('shadow_delete rc=' + $dr) } }
            } catch { [void]$info.AppendLine('shadow_delete err: ' + $_.Exception.Message) }
        }
    }
    Write-Cap 'disk\disk_info.txt' $info.ToString()
    return 'OK'
}

function Get-M10Memory {
    $memDir = Join-Path $script:Out 'memory'
    Ensure-Dir $memDir
    $info = New-Object System.Text.StringBuilder
    $is64 = $true
    if ($env:PROCESSOR_ARCHITECTURE -notmatch '64') { $is64 = $false }
    $names = @()
    if ($is64) { $names += 'winpmem_mini_x64_rc2.exe'; $names += 'winpmem_mini_x64.exe' } else { $names += 'winpmem_mini_x86.exe' }
    $names += 'winpmem.exe'
    $tool = $null
    foreach ($n in $names) {
        $cand = Join-Path (Join-Path $script:ScriptDir 'tools') $n
        if (Test-Path -LiteralPath $cand) { $tool = $cand; break }
    }
    if ($tool -eq $null) {
        Write-Cap 'memory\memory_info.txt' ("NO_TOOL: 未找到 tools\winpmem_mini_x64_rc2.exe`r`n")
        return 'N/A'
    }
    $img = Join-Path $memDir ('memdump_' + $env:COMPUTERNAME + '.raw')
    [void]$info.AppendLine('tool=' + $tool)
    [void]$info.AppendLine('image=' + $img)
    $sw = New-Object System.Diagnostics.Stopwatch
    $sw.Start()
    $code = -1
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $tool
        $psi.Arguments = '"' + $img + '"'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = $memDir
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.WaitForExit()
        $code = $p.ExitCode
        $p.Dispose()
    } catch {
        [void]$info.AppendLine('run error: ' + $_.Exception.Message)
    }
    $sw.Stop()
    [void]$info.AppendLine('exit=' + $code + '  seconds=' + [math]::Round($sw.Elapsed.TotalSeconds, 1))
    if (Test-Path -LiteralPath $img) {
        $len = (Get-Item -LiteralPath $img).Length
        [void]$info.AppendLine('image_size=' + $len + ' (' + (Format-Mb $len) + ')')
    } else {
        [void]$info.AppendLine('image_size=0 (未生成)')
    }
    Write-Cap 'memory\memory_info.txt' $info.ToString()
    if ($code -ne 0) { Log-Err 'M11' ('winpmem exit=' + $code) }
    return 'OK'
}

function Get-M12Suspicious {
    # 可疑进程识别 + 系统自带 comsvcs MiniDump + 映像样本拷贝（不杀进程）
    $info = New-Object System.Text.StringBuilder
    $rows = @('pid,ppid,name,path,cmdline,score,reasons,sha256,sample,dumped,dmp_bytes,dump_note')
    $procs = @()
    try { $procs = @(Get-WmiObject -Class Win32_Process -ErrorAction SilentlyContinue) } catch {}
    $hotDir = @('\temp\', '\users\public\', '\downloads\', '\windows\temp\', '\perflogs\', '\$recycle.bin\', '\appdata\local\temp\')
    $warmDir = @('\appdata\roaming\', '\programdata\', '\appdata\local\')
    $badCmd = @(' -enc ', '-encodedcommand', 'frombase64string', 'downloadstring', 'invoke-expression', ' iex(', ' iex ', ' -w hidden', ' -windowstyle hidden', 'certutil -urlcache', 'certutil -decode', 'bitsadmin /transfer', 'mshta javascript', 'mshta http', 'regsvr32 /s /u /i', 'regsvr32 /i:http', ' -executionpolicy bypass', ' -ep bypass')
    $cands = @()
    foreach ($p in $procs) {
        $ppid = [int]$p.ProcessId
        if ($ppid -eq $PID) { continue }
        $path = ''; $cmd = ''; $name = ''
        try { if ($p.ExecutablePath -ne $null) { $path = [string]$p.ExecutablePath } } catch {}
        try { if ($p.CommandLine -ne $null) { $cmd = [string]$p.CommandLine } } catch {}
        try { $name = [string]$p.Name } catch {}
        if ($name -eq '' -and $path -ne '') { try { $name = [System.IO.Path]::GetFileName($path) } catch {} }
        if ($cmd.IndexOf('ir_collect.ps1') -ge 0) { continue }
        $score = 0
        $why = @()
        $strong = $false
        $lc = (' ' + $cmd.ToLower() + ' ')
        foreach ($k in $badCmd) {
            if ($lc.IndexOf($k) -ge 0) { $score += 3; $strong = $true; $why += ('cmd:' + $k.Trim()); break }
        }
        $lp = ('\' + $path.ToLower())
        $isHot = $false
        foreach ($d in $hotDir) {
            if ($lp.IndexOf($d) -ge 0) { $isHot = $true; break }
        }
        if ($isHot) { $score += 2; $why += 'path:temp-or-public' }
        else {
            foreach ($d in $warmDir) {
                if ($lp.IndexOf($d) -ge 0) { $score += 1; $why += ('path:' + $d.Trim('\')); break }
            }
        }
        if ($path -ne '' -and (Test-Path -LiteralPath $path)) {
            $sig = ''
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
                if ($s -ne $null) { $sig = [string]$s.Status }
            } catch {}
            if ($sig -eq 'NotSigned' -or $sig -eq 'HashMismatch' -or $sig -eq 'UnknownError') {
                $score += 1
                if ($isHot -or $strong) { $why += ('sig:' + $sig) }
            } elseif ($sig -eq 'Valid' -and -not $strong -and -not $isHot) {
                $score -= 2
            }
        }
        if ($lp.IndexOf('\windows\system32\') -ge 0 -and -not $strong) { $score -= 1 }
        if ($score -ge 3) {
            $cands += @{ Pid = $ppid; Ppid = [int]$p.ParentProcessId; Name = $name; Path = $path; Cmd = $cmd; Score = $score; Why = ($why -join ';') }
        }
    }
    $cands = @($cands | Sort-Object { $_.Score } -Descending)
    $sampleDir = Join-Path $script:Out 'samples'
    Ensure-Dir $sampleDir
    $dumped = 0
    $dumpBytes = [int64]0
    $maxDumpBytes = [int64]$ProcDumpMaxMB * 1MB
    $dumpBase = $env:ProgramData
    if ($dumpBase -eq $null -or $dumpBase.IndexOf(' ') -ge 0) { $dumpBase = $env:SystemDrive + '\' }
    $tmpBase = Join-Path $dumpBase ('ir_dump_tmp_' + $PID)
    $i = 0
    foreach ($c in $cands) {
        $sampleRel = ''; $hash = ''; $dmpRel = ''; $dmpSize = ''; $note = ''
        if ($i -lt $ProcDumpTop -and $ProcDumpTop -gt 0) {
            if ($c.Path -ne '' -and (Test-Path -LiteralPath $c.Path)) {
                $hash = Get-Sha256 $c.Path
                try {
                    $len = (Get-Item -LiteralPath $c.Path).Length
                    if ($len -le $script:MaxBytes) {
                        $sn = ([System.IO.Path]::GetFileName($c.Path)) -replace '[^A-Za-z0-9._-]', '_'
                        $sname = '' + $c.Pid + '_' + $sn
                        if (Copy-Shared $c.Path (Join-Path $sampleDir $sname)) { $sampleRel = 'samples\' + $sname } else { $note += 'sample-copy-fail;' }
                    } else { $note += 'sample-too-big;' }
                } catch { $note += 'sample-err;' }
            }
            if (-not $script:IsAdmin) {
                $note += 'dump-need-admin;'
            } elseif ($dumpBytes -ge $maxDumpBytes) {
                $note += 'dump-cap;'
            } else {
                $memDir = Join-Path $script:Out 'memory'
                Ensure-Dir $memDir
                Ensure-Dir $tmpBase
                $dll = Join-Path $env:SystemRoot 'System32\comsvcs.dll'
                $sn2 = ($c.Name -replace '[^A-Za-z0-9._-]', '_')
                $dmpName = 'proc_' + $c.Pid + '_' + $sn2 + '.dmp'
                $dmpPath = Join-Path $memDir $dmpName
                $tmpDmp = Join-Path $tmpBase ('p_' + $c.Pid + '.dmp')
                try { if (Test-Path -LiteralPath $tmpDmp) { Remove-Item -LiteralPath $tmpDmp -Force -ErrorAction SilentlyContinue } } catch {}
                $r = $null
                if ($dll.IndexOf(' ') -ge 0 -or $tmpDmp.IndexOf(' ') -ge 0) {
                    $note += 'dump-path-has-space;'
                } else {
                    $r = Invoke-MiniDump $dll ([int]$c.Pid) $tmpDmp 180000
                }
                $sz = [int64]-1
                if (Test-Path -LiteralPath $tmpDmp) { try { $sz = (Get-Item -LiteralPath $tmpDmp).Length } catch {} }
                if ($sz -gt 0) {
                    try {
                        [System.IO.File]::Move($tmpDmp, $dmpPath)
                        $dumpBytes += $sz
                        $dmpRel = 'memory\' + $dmpName
                        $dmpSize = [string]$sz
                        $dumped++
                    } catch {
                        $note += ('dump-move-fail:' + $_.Exception.Message + ';')
                    }
                } else {
                    if ($r -ne $null) {
                        $note += ('dump-fail(code=' + $r.Code + ');')
                        Log-Err 'M12' ('minidump pid=' + $c.Pid + ' name=' + $c.Name + ' code=' + $r.Code + ' ' + $r.Err.Trim())
                    }
                }
                try { if (Test-Path -LiteralPath $tmpDmp) { Remove-Item -LiteralPath $tmpDmp -Force -ErrorAction SilentlyContinue } } catch {}
            }
        } else {
            if ($i -ge $ProcDumpTop -and $ProcDumpTop -gt 0) { $note = 'below-top-N' }
        }
        $line = (@([string]$c.Pid, [string]$c.Ppid, $c.Name, $c.Path, $c.Cmd, [string]$c.Score, $c.Why, $hash, $sampleRel, $dmpRel, $dmpSize, $note) | ForEach-Object { Csv-Esc $_ }) -join ','
        $rows += $line
        $i++
    }
    try { if (Test-Path -LiteralPath $tmpBase) { Remove-Item -LiteralPath $tmpBase -Recurse -Force -ErrorAction SilentlyContinue } } catch {}
    Write-Cap 'proc\suspicious_processes.csv' ($rows -join "`r`n")
    [void]$info.AppendLine('suspicious_processes=' + $cands.Count + '  dumped=' + $dumped + '  dump_bytes=' + $dumpBytes + '  samples=samples\\')
    [void]$info.AppendLine('说明: dump 方法=comsvcs.dll MiniDump full（系统自带）；样本仅拷贝映像文件，sha256 在 suspicious_processes.csv；低于 Top N 的候选仅记录不做 hash/样本/dump')
    Write-Cap 'proc\proc_analysis_info.txt' $info.ToString()
    return 'OK'
}

function Get-M13Domain {
    # 域控（NTDS.dit / GPO / SYSVOL）+ 容器（docker / wsl）线索
    $info = New-Object System.Text.StringBuilder
    $wmi = Run-Exe 'wmic.exe' 'computersystem get Domain,PartOfDomain,Name /value'
    Write-Cap 'meta\domain.txt' ($wmi.Out + $wmi.Err)
    if ($env:USERDNSDOMAIN -ne $null -and $env:USERDNSDOMAIN -ne '') {
        $nlt = Run-Exe 'nltest.exe' ('/dsgetdc:' + $env:USERDNSDOMAIN)
        $dd = Run-Exe 'net.exe' 'group "Domain Admins" /domain'
        Write-Cap 'meta\domain_tools.txt' ("== nltest ==`r`n" + $nlt.Out + $nlt.Err + "== net group Domain Admins ==`r`n" + $dd.Out + $dd.Err)
    }
    $ct = New-Object System.Text.StringBuilder
    $dk = ''
    if ($env:ProgramFiles -ne $null) {
        $cand = Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'
        if (Test-Path -LiteralPath $cand) { $dk = $cand }
    }
    if ($dk -eq '') { $dk = 'docker.exe' }
    $d1 = Run-Exe $dk 'ps -a --no-trunc'
    if ($d1.Code -eq 0 -and $d1.Out.Trim() -ne '') {
        [void]$ct.AppendLine('== docker ps -a ==')
        [void]$ct.AppendLine($d1.Out.TrimEnd())
        if ($d1.Err.Trim() -ne '') { [void]$ct.AppendLine('err: ' + $d1.Err.TrimEnd()) }
        $d2 = Run-Exe $dk 'images --no-trunc'
        [void]$ct.AppendLine('== docker images ==')
        [void]$ct.AppendLine($d2.Out.TrimEnd())
        $d3 = Run-Exe $dk 'volume ls'
        [void]$ct.AppendLine('== docker volume ls ==')
        [void]$ct.AppendLine($d3.Out.TrimEnd())
    } else {
        [void]$ct.AppendLine('docker: 未安装或不可用（code=' + $d1.Code + '）')
    }
    $wl = Run-Exe 'wsl.exe' '--list --verbose'
    [void]$ct.AppendLine('== wsl --list --verbose ==')
    [void]$ct.AppendLine($wl.Out + $wl.Err)
    $cdir = Join-Path $env:ProgramData 'docker\containers'
    if (Test-Path -LiteralPath $cdir) {
        $names = @()
        try { foreach ($d in (Get-ChildItem -LiteralPath $cdir -Directory -ErrorAction SilentlyContinue)) { $names += $d.Name } } catch {}
        [void]$ct.AppendLine('== docker containers dir ==')
        [void]$ct.AppendLine(($names -join ' '))
    }
    Write-Cap 'meta\containers.txt' $ct.ToString()
    $ntds = Join-Path $env:SystemRoot 'NTDS\NTDS.dit'
    if (-not (Test-Path -LiteralPath $ntds)) {
        Write-Cap 'domain\domain_info.txt' ("NTDS.dit 未发现，本机不是域控（或未安装 AD DS）`r`ndocker / wsl 信息见 meta\containers.txt`r`n")
        return 'OK'
    }
    if (-not $script:IsAdmin) {
        Write-Cap 'domain\domain_info.txt' '发现 NTDS.dit，但当前非管理员，跳过 NTDS/GPO/SYSVOL 采集'
        return 'N/A'
    }
    Ensure-Dir (Join-Path $script:Out 'domain')
    $shadowId = ''
    $dev = ''
    try {
        $cls = [wmiclass]'root\cimv2:Win32_ShadowCopy'
        $res = $cls.Create('C:\', 'ClientAccessible')
        if ($res.ReturnValue -eq 0) { $shadowId = [string]$res.ShadowID }
        if ($shadowId -ne '') {
            $sh = Get-WmiObject -Class Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.ID -eq $shadowId }
            if ($sh -ne $null) { $dev = [string]$sh.DeviceObject }
        }
        [void]$info.AppendLine('ShadowID=' + $shadowId)
        [void]$info.AppendLine('Device=' + $dev)
        if ($dev -ne '') {
            $r = Copy-ShadowStream ($dev + '\Windows\NTDS\NTDS.dit') (Join-Path $script:Out 'domain\NTDS.dit') ([int64]0) ([int64]0)
            [void]$info.AppendLine(('NTDS.dit ok={0} bytes={1} err={2}' -f $r.Ok, $r.Total, $r.Error))
            if (-not $r.Ok) { Log-Err 'M13' ('NTDS.dit: ' + $r.Error) }
            foreach ($lg in @('edb.log', 'edb00001.log', 'edb00002.log', 'edbres00001.jrs', 'edbres00002.jrs')) {
                $rr = Copy-ShadowStream ($dev + '\Windows\NTDS\' + $lg) (Join-Path $script:Out ('domain\' + $lg)) ([int64]0) ([int64]0)
                if ($rr.Ok) { [void]$info.AppendLine(('log ' + $lg + ' bytes=' + $rr.Bytes)) }
            }
        } else { Log-Err 'M13' 'VSS 快照未创建成功' }
    } catch {
        [void]$info.AppendLine('VSS 异常: ' + $_.Exception.Message)
        Log-Err 'M13' ('VSS: ' + $_.Exception.Message)
    } finally {
        if ($shadowId -ne '') {
            try {
                $all = Get-WmiObject -Class Win32_ShadowCopy -ErrorAction SilentlyContinue
                foreach ($s in $all) { if ($s.ID -eq $shadowId) { $dr = $s.Delete(); [void]$info.AppendLine('shadow_delete rc=' + $dr) } }
            } catch {}
        }
    }
    $gpoSrc = Join-Path $env:SystemRoot 'System32\GroupPolicy'
    if (Test-Path -LiteralPath $gpoSrc) {
        $rg = Run-Exe 'robocopy.exe' ((Q $gpoSrc) + ' ' + (Q (Join-Path $script:Out 'domain\GPO')) + ' /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP')
        [void]$info.AppendLine('robocopy GPO exit=' + $rg.Code)
    }
    $sysSrc = Join-Path $env:SystemRoot 'SYSVOL\sysvol'
    if (Test-Path -LiteralPath $sysSrc) {
        $rs = Run-Exe 'robocopy.exe' ((Q $sysSrc) + ' ' + (Q (Join-Path $script:Out 'domain\SYSVOL')) + ' /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP')
        [void]$info.AppendLine('robocopy SYSVOL exit=' + $rs.Code)
    }
    Write-Cap 'domain\domain_info.txt' $info.ToString()
    return 'OK'
}

function Get-Sha256([string]$path) {
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
        $bytes = $sha.ComputeHash($fs)
        $sb = New-Object System.Text.StringBuilder
        foreach ($b in $bytes) { [void]$sb.Append($b.ToString('x2')) }
        return $sb.ToString()
    } catch {
        return ''
    } finally {
        if ($fs -ne $null) { $fs.Close() }
    }
}


# ============================================================
# M14 Web 根目录 / 近期文件 / 自定义日志路径发现（v1.5，PS2 兼容）
# ============================================================
function Get-WebBases([string]$server) {
    $r = New-Object System.Collections.ArrayList
    if ($server -eq 'nginx') {
        foreach ($line in ($script:ProcCsv -split "`r?`n")) {
            if ($line -match '(?i)nginx\.exe') {
                $parts = $line.Split(',')
                if ($parts.Length -ge 4 -and $parts[3] -ne '') {
                    $d = Split-Path -Parent $parts[3]
                    if (-not $r.Contains($d)) { [void]$r.Add($d) }
                }
            }
        }
        foreach ($p in @('C:\nginx', 'C:\nginx\nginx-1.19.2', 'D:\nginx', 'D:\nginx\nginx-1.19.2', 'D:\tools\nginx', 'C:\Program Files\nginx', 'C:\ProgramData\nginx')) {
            if ((Test-Path -LiteralPath $p) -and -not $r.Contains($p)) { [void]$r.Add($p) }
        }
    } elseif ($server -eq 'tomcat') {
        foreach ($line in ($script:ProcCsv -split "`r?`n")) {
            if ($line -match '(?i)catalina\.base') {
                if ($line -match '-Dcatalina\.base=("([^"]+)"|([^\s,\r\n]+))') {
                    $d = $Matches[2]; if (-not $d) { $d = $Matches[3] }
                    if ($d -ne '' -and -not $r.Contains($d)) { [void]$r.Add($d) }
                }
            }
        }
        foreach ($p in @('C:\tomcat', 'D:\tomcat', 'C:\apache-tomcat', 'D:\apache-tomcat')) {
            if (Test-Path -LiteralPath $p) {
                try {
                    foreach ($d in (Get-ChildItem -LiteralPath $p -Directory -Filter '*tomcat*' -ErrorAction SilentlyContinue)) {
                        if (-not $r.Contains($d.FullName)) { [void]$r.Add($d.FullName) }
                    }
                } catch {}
            }
        }
    } elseif ($server -eq 'apache') {
        foreach ($line in ($script:ProcCsv -split "`r?`n")) {
            if ($line -match '(?i)(httpd|apache2)\.exe') {
                $parts = $line.Split(',')
                if ($parts.Length -ge 4 -and $parts[3] -ne '') {
                    $d = Split-Path -Parent $parts[3]
                    if (-not $r.Contains($d)) { [void]$r.Add($d) }
                }
            }
        }
        foreach ($p in @('C:\Apache24', 'D:\Apache24', 'C:\xampp\apache', 'D:\xampp\apache', 'C:\phpstudy\Apache', 'D:\phpstudy\Apache', 'C:\Program Files\Apache Software Foundation\Apache2.2', 'C:\Program Files\Apache Software Foundation\Apache2.4')) {
            if ((Test-Path -LiteralPath $p) -and -not $r.Contains($p)) { [void]$r.Add($p) }
        }
    } elseif ($server -eq 'iis') {
        [void]$r.Add((Join-Path $env:SystemRoot 'System32\LogFiles'))
    }
    return $r
}

function Add-WebRootItem([string]$server, [string]$p, [string]$src) {
    if ($p -eq $null) { return }
    $p = $p.Trim()
    if ($p.Length -ge 2 -and $p.StartsWith('"') -and $p.EndsWith('"')) { $p = $p.Substring(1, $p.Length - 2) }
    if ($p.Length -ge 2 -and $p.StartsWith("'") -and $p.EndsWith("'")) { $p = $p.Substring(1, $p.Length - 2) }
    if ($p -eq '' -or $p -match '\$' -or $p -match '\*' -or $p -match '\?') { return }
    try { $p = [Environment]::ExpandEnvironmentVariables($p) } catch {}
    $p = $p -replace '/', '\'
    if ($p -notmatch '^[A-Za-z]:\\' -and $p -notmatch '^\\\\') { return }
    $p = $p.TrimEnd('\')
    if (-not (Test-Path -LiteralPath $p -PathType Container)) {
        if ($src -ne 'default') { [void]$script:WebPathsLog.Add('MISSING ' + $server + ' ' + $p + ' (' + $src + ')') }
        return
    }
    foreach ($x in $script:WebRootList) { if ($x.Path -ieq $p) { return } }
    [void]$script:WebRootList.Add(@{ Path = $p; Server = $server; Source = $src })
    [void]$script:WebPathsLog.Add('ROOT ' + $server + ' ' + $p + ' (' + $src + ')')
}

function Add-CustomWebLog([string]$server, [string]$raw, [string]$hint) {
    if ($raw -eq $null) { return }
    $raw = $raw.Trim()
    if ($raw.Length -ge 2 -and (($raw.StartsWith('"') -and $raw.EndsWith('"')) -or ($raw.StartsWith("'") -and $raw.EndsWith("'")))) { $raw = $raw.Substring(1, $raw.Length - 2) }
    if ($raw -eq '' -or $raw -match '\$' -or $raw -match '^(off|-|stderr|syslog:|memory:)' -or $raw -match '[*?|]') { return }
    try { $raw = [Environment]::ExpandEnvironmentVariables($raw) } catch {}
    $raw = $raw -replace '/', '\'
    if ($raw -notmatch '^[A-Za-z]:\\' -and $raw -notmatch '^\\\\') {
        $found = ''
        foreach ($b in (Get-WebBases $server)) {
            $cand = Join-Path $b $raw
            if (Test-Path -LiteralPath $cand) { $found = $cand; break }
        }
        if ($found -eq '') {
            $key = 'LOG_UNRESOLVED ' + $server + ' ' + $raw + ' (' + $hint + ')'
            if (-not $script:WebPathsLog.Contains($key)) { [void]$script:WebPathsLog.Add($key) }
            return
        }
        $raw = $found
    }
    if (-not (Test-Path -LiteralPath $raw)) {
        [void]$script:WebPathsLog.Add('LOG_MISSING ' + $server + ' ' + $raw + ' (' + $hint + ')')
        return
    }
    [void]$script:WebPathsLog.Add('LOGPATH ' + $server + ' ' + $raw + ' (' + $hint + ')')
    $files = @()
    if (Test-Path -LiteralPath $raw -PathType Container) {
        try { $files = @(Get-ChildItem -LiteralPath $raw -ErrorAction SilentlyContinue) } catch {}
    } else {
        try { $files = @(Get-Item -LiteralPath $raw -ErrorAction SilentlyContinue) } catch {}
    }
    foreach ($f in $files) {
        if ($f.PSIsContainer) { continue }
        $nm = $f.Name
        $okName = $false
        if (($server -eq 'nginx' -or $server -eq 'apache') -and $nm -match '^(access|error)') { $okName = $true }
        if ($server -eq 'tomcat' -and $nm -match '^(localhost_access_log|localhost\.)') { $okName = $true }
        if ($server -eq 'iis' -and $nm -match '^u_ex') { $okName = $true }
        if (-not $okName) { continue }
        $destDir = Join-Path (Join-Path $script:Out $server) 'logs'
        Ensure-Dir $destDir
        $dest = Join-Path $destDir $nm
        if (Test-Path -LiteralPath $dest) { continue }
        Copy-LogFile $f.FullName $dest
        [void]$script:WebPathsLog.Add('COPIED_LOG ' + $server + ' ' + $f.FullName + ' -> ' + $server + '\logs\' + $nm)
    }
}

function Get-M14WebArtifacts {
    $script:WebRootList.Clear()
    $script:WebPathsLog.Clear()

    # 1) IIS applicationHost.config
    $iisConf = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $iisConf) {
        $itxt = Read-Lines $iisConf
        foreach ($m in [regex]::Matches($itxt, '(?i)physicalPath\s*=\s*"([^"]+)"')) {
            if ($m.Groups[1].Value -notmatch '(?i)\\inetsrv\\config\\') { Add-WebRootItem 'iis' $m.Groups[1].Value 'applicationHost.config' }
        }
        foreach ($m in [regex]::Matches($itxt, '(?i)logFile[^>]*directory\s*=\s*"([^"]+)"')) {
            Add-CustomWebLog 'iis' $m.Groups[1].Value 'applicationHost.config:logFile'
        }
    }

    # 2) 常见默认根
    $dIis = 'iis|' + (Join-Path $env:SystemRoot 'inetpub\wwwroot')
    $defs = @(
        $dIis, 'iis|D:\inetpub\wwwroot',
        'nginx|C:\nginx\html', 'nginx|D:\nginx\html', 'nginx|C:\nginx\www',
        'apache|C:\Apache24\htdocs', 'apache|D:\Apache24\htdocs', 'apache|C:\xampp\htdocs', 'apache|D:\xampp\htdocs',
        'apache|C:\phpstudy\WWW', 'apache|D:\phpstudy\WWW', 'apache|C:\phpStudy\PHPTutorial\WWW', 'apache|D:\phpStudy\PHPTutorial\WWW',
        'tomcat|C:\tomcat\webapps', 'tomcat|D:\tomcat\webapps', 'tomcat|C:\apache-tomcat\webapps', 'tomcat|D:\apache-tomcat\webapps',
        'generic|C:\wwwroot', 'generic|D:\wwwroot', 'generic|E:\wwwroot'
    )
    foreach ($d in $defs) {
        $parts = $d.Split('|')
        if ($parts.Length -ge 2) {
            $srv = $parts[0]; if ($srv -eq 'generic') { $srv = 'other' }
            Add-WebRootItem $srv $parts[1] 'default'
        }
    }

    # 3) nginx 配置（已采集副本）
    $nroot = Join-Path $script:Out 'nginx'
    if (Test-Path -LiteralPath $nroot) {
        $nconfs = @()
        try { $nconfs = @(Get-ChildItem -LiteralPath $nroot -Recurse -Filter '*.conf' -ErrorAction SilentlyContinue) } catch {}
        foreach ($c in $nconfs) {
            $txt = Read-Lines $c.FullName
            foreach ($m in [regex]::Matches($txt, '(?im)^\s*(?:root|alias)\s+([^;\r\n]+)\s*;')) {
                Add-WebRootItem 'nginx' $m.Groups[1].Value ('nginx:' + $c.Name)
            }
            foreach ($m in [regex]::Matches($txt, '(?im)^\s*(?:access_log|error_log)\s+(?:"([^"]+)"|([^\s;]+))')) {
                $v = $m.Groups[1].Value
                if ($v -eq '') { $v = $m.Groups[2].Value }
                Add-CustomWebLog 'nginx' $v ('nginx:' + $c.Name)
            }
        }
    }

    # 4) apache 配置
    $aconf = Join-Path $script:Out 'apache\conf\httpd.conf'
    if (Test-Path -LiteralPath $aconf) {
        $txt = Read-Lines $aconf
        foreach ($m in [regex]::Matches($txt, '(?im)^\s*DocumentRoot\s+(?:"([^"]+)"|([^\s#]+))')) {
            $v = $m.Groups[1].Value; if ($v -eq '') { $v = $m.Groups[2].Value }
            Add-WebRootItem 'apache' $v 'httpd.conf:DocumentRoot'
        }
        foreach ($m in [regex]::Matches($txt, '(?im)^\s*Alias\s+\S+\s+(?:"([^"]+)"|([^\s#]+))')) {
            $v = $m.Groups[1].Value; if ($v -eq '') { $v = $m.Groups[2].Value }
            Add-WebRootItem 'apache' $v 'httpd.conf:Alias'
        }
        foreach ($m in [regex]::Matches($txt, '(?im)^\s*(?:ErrorLog|CustomLog|TransferLog)\s+(?:"([^"]+)"|([^\s#]+))')) {
            $v = $m.Groups[1].Value; if ($v -eq '') { $v = $m.Groups[2].Value }
            Add-CustomWebLog 'apache' $v 'httpd.conf:log'
        }
    }

    # 5) tomcat
    foreach ($b in (Get-WebBases 'tomcat')) {
        Add-WebRootItem 'tomcat' (Join-Path $b 'webapps') 'tomcat:webapps'
        $sx = Join-Path $b 'conf\server.xml'
        if (Test-Path -LiteralPath $sx) {
            $txt = Read-Lines $sx
            foreach ($m in [regex]::Matches($txt, '(?i)appBase\s*=\s*"([^"]+)"')) {
                $v = $m.Groups[1].Value
                if ($v -notmatch '^[A-Za-z]:\\') { $v = Join-Path $b $v }
                Add-WebRootItem 'tomcat' $v 'server.xml:appBase'
            }
            foreach ($m in [regex]::Matches($txt, '(?i)docBase\s*=\s*"([^"]+)"')) {
                $v = $m.Groups[1].Value
                if ($v -notmatch '^[A-Za-z]:\\' -and $v -notmatch '^\\\\') { $v = Join-Path (Join-Path $b 'webapps') $v }
                Add-WebRootItem 'tomcat' $v 'server.xml:docBase'
            }
            foreach ($vm in [regex]::Matches($txt, '<Valve[^>]*AccessLogValve[^>]*>')) {
                if ($vm.Value -match '(?i)directory\s*=\s*"([^"]+)"') {
                    $dir = $Matches[1]
                    if ($dir -notmatch '^[A-Za-z]:\\') { $dir = Join-Path $b $dir }
                    Add-CustomWebLog 'tomcat' $dir 'server.xml:AccessLogValve'
                }
            }
        }
    }

    # 6) 扫描时间窗内近期 Web 文件
    $wEnd = Get-Date
    $wStart = $wEnd.AddDays(-7)
    if ($IncidentStart -ne '') { try { $t = [datetime]::Parse($IncidentStart); $wStart = $t } catch {} }
    if ($IncidentEnd -ne '') { try { $t = [datetime]::Parse($IncidentEnd); $wEnd = $t } catch {} }
    $extPat = '^\.(aspx|ashx|asmx|ascx|asp|php|php3|php4|php5|phtml|jsp|jspx|jspf|war|jar|config|htaccess|user\.ini|cgi|pl|py|sh|ps1|exe|dll|do|action|svc|cer|asa)$'
    $skipDir = @('node_modules', '.git', '.svn')
    $rows = New-Object System.Collections.ArrayList
    $scan = @{ Files = 0; Dirs = 0; Truncated = $false }
    $maxRows = 1000
    foreach ($root in $script:WebRootList) {
        $stack = New-Object System.Collections.ArrayList
        [void]$stack.Add(@{ D = $root.Path; Rel = ''; Depth = 0 })
        while ($stack.Count -gt 0 -and -not $scan.Truncated) {
            $cur = $stack[$stack.Count - 1]
            $stack.RemoveAt($stack.Count - 1)
            $scan.Dirs++
            $items = @()
            try { $items = @(Get-ChildItem -LiteralPath $cur.D -Force -ErrorAction SilentlyContinue) } catch {}
            foreach ($it in $items) {
                if ($scan.Files -ge 60000) { $scan.Truncated = $true; break }
                if ($it.PSIsContainer) {
                    if ($cur.Depth -lt 8 -and ($skipDir -notcontains $it.Name.ToLower())) {
                        $r2 = $it.Name
                        if ($cur.Rel -ne '') { $r2 = $cur.Rel + '\' + $it.Name }
                        [void]$stack.Add(@{ D = $it.FullName; Rel = $r2; Depth = ($cur.Depth + 1) })
                    }
                } else {
                    $scan.Files++
                    $ext = $it.Extension.ToLower()
                    $nm = $it.Name.ToLower()
                    $match = $false
                    if ($ext -match $extPat) { $match = $true }
                    if ($nm -eq 'web.config' -or $nm -eq '.htaccess' -or $nm -eq '.user.ini') { $match = $true }
                    if (-not $match) { continue }
                    if ($it.LastWriteTime -lt $wStart -or $it.LastWriteTime -gt $wEnd) { continue }
                    if ($rows.Count -ge $maxRows) { $scan.Truncated = $true; break }
                    $relp = $it.Name
                    if ($cur.Rel -ne '') { $relp = $cur.Rel + '\' + $it.Name }
                    $sha = ''
                    if ($it.Length -le 10485760) { $sha = (Get-Sha256 $it.FullName) }
                    $flag = ''
                    if ($nm -match '(shell|webshell|cmd|eval|hack|upfile|upload|chopper|behinder|godzilla)') { $flag = 'SUSPICIOUS_NAME' }
                    if ($nm -match '\.(jpg|jpeg|png|gif|txt|zip|rar|tmp)\.(aspx?|php\d?|jspx?|ashx|asmx)$') {
                        if ($flag -eq '') { $flag = 'DOUBLE_EXT' } else { $flag = $flag + ';DOUBLE_EXT' }
                    }
                    if ($flag -eq '') { $flag = 'RECENT' }
                    [void]$rows.Add(@{ Server = $root.Server; WebRoot = $root.Path; RelPath = $relp; Extension = $ext; Size = $it.Length; Mtime = $it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'); Sha256 = $sha; Flag = $flag })
                }
            }
        }
    }

    # 写 webroot_recent.csv
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('Server,WebRoot,RelPath,Extension,Size,Mtime,Sha256,Flag')
    $sorted = @($rows | Sort-Object { $_.Mtime } -Descending)
    foreach ($r in $sorted) {
        [void]$sb.AppendLine(((Csv-Esc $r.Server) + ',' + (Csv-Esc $r.WebRoot) + ',' + (Csv-Esc $r.RelPath) + ',' + (Csv-Esc $r.Extension) + ',' + [string]$r.Size + ',' + (Csv-Esc $r.Mtime) + ',' + (Csv-Esc $r.Sha256) + ',' + (Csv-Esc $r.Flag)))
    }
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'webroot_recent.csv'), $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

    # 写 meta\web_paths.txt
    $wsb = New-Object System.Text.StringBuilder
    [void]$wsb.AppendLine('# M14 web roots / custom log paths  window=' + $wStart.ToString('yyyy-MM-dd HH:mm:ss') + ' ~ ' + $wEnd.ToString('yyyy-MM-dd HH:mm:ss'))
    foreach ($l in $script:WebPathsLog) { [void]$wsb.AppendLine($l) }
    [void]$wsb.AppendLine('RECENT_FILES total=' + $rows.Count + ' scanned_files=' + $scan.Files + ' scanned_dirs=' + $scan.Dirs + ' truncated=' + $scan.Truncated)
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $script:Out 'meta') 'web_paths.txt'), $wsb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    if ($scan.Truncated) { [void]$script:Notes.Add('M14: webroot_recent.csv 达上限(1000 行)或扫描文件数超 60000，结果已截断') }
    if ($script:WebRootList.Count -eq 0) { return 'N/A' }
    return 'OK'
}

# ============================================================
# M15 EVTX 事件文本导出（按时间窗，供离线分析；v1.5）
# ============================================================
function Get-M15EvtxText {
    $dst = Join-Path $script:Out 'evtx_txt'
    Ensure-Dir $dst
    $enc = New-Object System.Text.UTF8Encoding($false)
    $uStart = ''; $uEnd = ''
    if ($IncidentStart -ne '') { try { $t = [datetime]::Parse($IncidentStart); $uStart = $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } catch {} }
    if ($IncidentEnd -ne '') { try { $t2 = [datetime]::Parse($IncidentEnd); $uEnd = $t2.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } catch {} }
    $xpath = ''
    if ($uStart -ne '' -and $uEnd -ne '') { $xpath = "*[System[TimeCreated[@SystemTime>='" + $uStart + "' and @SystemTime<='" + $uEnd + "']]]" }
    elseif ($uStart -ne '') { $xpath = "*[System[TimeCreated[@SystemTime>='" + $uStart + "']]]" }
    elseif ($uEnd -ne '') { $xpath = "*[System[TimeCreated[@SystemTime<='" + $uEnd + "']]]" }
    $channels = @(
        'Security', 'System', 'Application',
        'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell',
        'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-WinRM/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
        'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Sysmon/Operational'
    )
    $winTxt = ($uStart + '~' + $uEnd)
    $rows = New-Object System.Collections.ArrayList
    [void]$rows.Add('Channel,File,Events,Cap,Window,Status,Note')
    foreach ($ch in $channels) {
        $safe = ($ch -replace '[^A-Za-z0-9]+', '_')
        $file = $safe + '.xml'
        $qargs = 'qe ' + (Q $ch) + ' /f:xml /c:20000 /rd:true'
        if ($xpath -ne '') { $qargs = 'qe ' + (Q $ch) + ' /q:' + (Q $xpath) + ' /f:xml /c:20000 /rd:true' }
        $r = Run-Exe 'wevtutil.exe' $qargs
        if ($r.Code -ne 0 -or $r.Out.Trim() -eq '') {
            $note = 'empty'
            if ($r.Code -ne 0) { $note = ('exit=' + $r.Code + ' ' + (($r.Err -replace '[\r\n]+', ' ').Trim()) -replace ',', ';') }
            if ($r.Code -eq 0) { [void]$rows.Add($ch + ',' + $file + ',0,20000,' + $winTxt + ',EMPTY,' + $note) }
            else { [void]$rows.Add($ch + ',' + $file + ',0,20000,' + $winTxt + ',FAIL,' + $note) }
            continue
        }
        $cnt = ([regex]::Matches($r.Out, '<Event[\s>]')).Count
        [System.IO.File]::WriteAllText((Join-Path $dst $file), $r.Out, $enc)
        $nnote = ''
        if ($cnt -ge 20000) { $nnote = 'cap reached, window may be incomplete' }
        [void]$rows.Add($ch + ',' + $file + ',' + $cnt + ',20000,' + $winTxt + ',OK,' + $nnote)
        try { [void](Run-Exe 'cmd.exe' '/c exit') } catch {}
    }
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'evtx_txt_info.txt'), ($rows -join "`r`n"), $enc)
    return 'OK'
}


function Get-M7Manifest {
    $rows = @('rel_path,size,mtime,sha256')
    $outRoot = $script:Out.TrimEnd('\')
    $files = @()
    try { $files = Get-ChildItem -LiteralPath $outRoot -Recurse -File -ErrorAction SilentlyContinue } catch {}
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($outRoot.Length).TrimStart('\')
        if ($rel -ieq 'manifest.csv' -or $rel -ieq 'meta\manifest.json' -or $rel -ieq 'run_info.txt') { continue }
        $h = Get-Sha256 $f.FullName
        [void]$script:ManifestRows.Add(('{0},{1},{2},{3}' -f $rel, $f.Length, (Format-Time $f.LastWriteTime), $h))
    }
    $rows += $script:ManifestRows
    [System.IO.File]::WriteAllText((Join-Path $outRoot 'manifest.csv'), ($rows -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    # meta/manifest.json
    $js = '{"host":"' + $env:COMPUTERNAME + '","user":"' + ($env:USERDOMAIN + '\' + $env:USERNAME).Replace('\', '\\') + '","start":"' + $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss') + '","end":"' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + '","version":"' + $script:Version + '","modules":['
    $first = $true
    foreach ($m in $script:Modules) {
        if (-not $first) { $js += ',' }
        $first = $false
        $js += '{"name":"' + $m.Name + '","status":"' + $m.Status + '","seconds":' + $m.Seconds + '}'
    }
    $js += '],"counts":{"fresh":' + $script:Fresh.Count + ',"sampling":' + $script:Sampling.Count + ',"skipped_big":' + $script:SkippedBig.Count + ',"errors":' + $script:Errors.Count + '},"file_count":' + $script:ManifestRows.Count + '}'
    [System.IO.File]::WriteAllText((Join-Path $outRoot 'meta\manifest.json'), $js, (New-Object System.Text.UTF8Encoding($false)))
}

# ============================================================
# M8 summary.md
# ============================================================
function Get-GatewayHints([string]$arpTxt) {
    # 从 arp -a 文本识别 VRRP / HSRP 虚 MAC，返回提示行数组
    $hints = @()
    $vrrp = 0; $hsrp = 0
    foreach ($line in ($arpTxt -split "`r?`n")) {
        if ($line -match '(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2})') {
            $ip = $Matches[1]; $mac = $Matches[2].ToLower()
            if ($mac.StartsWith('00-00-5e-00-')) {
                $hints += ('**' + $ip + ' = ' + $mac + ' → 疑似 VRRP 虚拟 IP / NAT 网关（客户端真实来源需查上游 NAT/防火墙日志）**')
                $vrrp++
            } elseif ($mac.StartsWith('00-00-0c-07-ac-')) {
                $hints += ('**' + $ip + ' = ' + $mac + ' → 疑似 HSRP 虚拟 IP / 网关**')
                $hsrp++
            }
        }
    }
    if ($vrrp -eq 0 -and $hsrp -eq 0) { $hints += '未发现 VRRP/HSRP 虚 MAC 模式' }
    return $hints
}

function Get-M8Summary {
    $enc = New-Object System.Text.UTF8Encoding($true)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('# 应急响应采集摘要 - ' + $env:COMPUTERNAME)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('- 采集时间：' + $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss') + ' ~ ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    $isTxt = '(未指定)'; if ($IncidentStart -ne '') { $isTxt = $IncidentStart }
    $ieTxt = '(未指定)'; if ($IncidentEnd -ne '') { $ieTxt = $IncidentEnd }
    [void]$sb.AppendLine('- 事件窗口：' + $isTxt + ' ~ ' + $ieTxt)
    [void]$sb.AppendLine('- 用户：' + $env:USERDOMAIN + '\' + $env:USERNAME + '  管理员：' + $script:IsAdmin)
    [void]$sb.AppendLine('')

    # 1. 主机身份
    [void]$sb.AppendLine('## 1. 主机身份')
    [void]$sb.AppendLine('- 主机名：' + $env:COMPUTERNAME + '  IP：' + ($script:IPList -join ', '))
    [void]$sb.AppendLine('- 说明：详见 meta\host.txt')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### 网关 ARP（VRRP / HSRP 虚 MAC 识别）')
    $arpTxt = Read-Lines (Join-Path $script:Out 'meta\arp.txt')
    foreach ($h in (Get-GatewayHints $arpTxt)) { [void]$sb.AppendLine('- ' + $h) }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 2. 角色判定（反向代理 / 网关）')
    if ($script:NginxEntries.Count -eq 0) {
        [void]$sb.AppendLine('- 未从 nginx/apache 配置中发现 proxy_pass（非反向代理或未定位到配置）')
    } else {
        foreach ($e in $script:NginxEntries) {
            [void]$sb.AppendLine(('- **本机是反向代理网关：listen {0} → proxy_pass {1}**（server_name: {2}）' -f $e.Listen, $e.ProxyPass, $e.ServerName))
        }
        [void]$sb.AppendLine('- 日志 client(remote_addr) 可能是前端 NAT（如 192.0.2.2），真实来源需上游 NAT/防火墙日志。')
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 3. 日志新鲜度')
    $staleList = @()
    foreach ($f in $script:Fresh) { if ($f.State -eq 'stale') { $staleList += $f } }
    $stoppedList = @()
    foreach ($f in $script:Fresh) { if ($f.State -eq 'stopped') { $stoppedList += $f } }
    [void]$sb.AppendLine('- 共检查 ' + $script:Fresh.Count + ' 个日志；stale ' + $staleList.Count + '；疑似停写 ' + $stoppedList.Count)
    if ($staleList.Count + $stoppedList.Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('| 服务 | 类型 | 路径 | 大小(MB) | 最后写入 | 距今(h) | 状态 | 说明 |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
        foreach ($f in ($staleList + $stoppedList)) {
            $mb = [math]::Round($f.Size / 1MB, 1)
            [void]$sb.AppendLine(('| {0} | {1} | {2} | {3} | {4} | {5} | **{6}** | {7} |' -f $f.Server, $f.Kind, $f.Server_Path, $mb, $f.Mtime, $f.Age_Hours_At_Capture, $f.State, $f.Note))
        }
    }
    [void]$sb.AppendLine('- 完整表：logs_freshness.csv')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 4. 事件日志覆盖')
    [void]$sb.AppendLine('| 通道 | maxSize(MB) | retention | 条数 | 最早事件 | 最新事件 | 已滚动？ |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|')
    foreach ($e in $script:EvtxInfo) {
        if ($e.Status -eq 'N/A') {
            [void]$sb.AppendLine(('| {0} | N/A | N/A | N/A | N/A | N/A | N/A |' -f $e.Channel))
            continue
        }
        $ms = ''
        if ($e.MaxSize -ne '') { $ms = [math]::Round([double]$e.MaxSize / 1MB, 0) }
        $roll = $e.Rolled
        if ($roll -eq 'YES') { $roll = '**已滚动，事件窗口缺失**' }
        [void]$sb.AppendLine(('| {0} | {1} | {2} | {3} | {4} | {5} | {6} |' -f $e.Channel, $ms, $e.Retention, $e.NumberOfLogRecords, $e.Oldest, $e.Newest, $roll))
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 5. 异常速览')
    # 7045
    [void]$sb.AppendLine('### 7045 新服务（最近 30 天醒目标出）')
    $cut = $script:StartTime.AddDays(-30)
    if ($script:EvSvc -ne $null -and $script:EvSvc.Count -gt 0) {
        foreach ($s in $script:EvSvc) {
            $flag = ''
            if ($s.Time -ge $cut) { $flag = ' 【最近30天】' }
            [void]$sb.AppendLine(('- {0}{1} 服务名={2} 启动={3} 路径={4}' -f (Format-Time $s.Time), $flag, $s.Name, $s.Start, $s.ImagePath))
        }
    } else { [void]$sb.AppendLine('- 无（System 无覆盖或无 7045）') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### PowerShell 事件按天计数')
    if ($script:EvPsDays -ne $null -and $script:EvPsDays.Count -gt 0) {
        $days = $script:EvPsDays.Keys | Sort-Object
        foreach ($d in $days) { [void]$sb.AppendLine('- ' + $d + ' : ' + $script:EvPsDays[$d]) }
    } else { [void]$sb.AppendLine('- 无数据（通道 N/A 或为空）') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### RDP 登录来源汇总（4624 LogonType=10，取最近 5000 条）')
    if ($script:EvRdp -ne $null -and $script:EvRdp.Count -gt 0) {
        foreach ($k in $script:EvRdp.Keys) { [void]$sb.AppendLine('- ' + $k + ' : ' + $script:EvRdp[$k]) }
        [void]$sb.AppendLine('- 合计 ' + $script:EvRdpCnt)
    } else { [void]$sb.AppendLine('- 无数据或 Security 无覆盖') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### 非微软计划任务')
    $td = Read-Lines (Join-Path $script:Out 'persist\tasks_dir.csv')
    $nonMs = 0
    foreach ($line in ($td -split "`r?`n")) {
        if ($line -eq '' -or $line -like 'TaskName,*') { continue }
        if ($line.EndsWith(',No')) {
            [void]$sb.AppendLine('- ' + $line.Split(',')[0])
            $nonMs++
        }
    }
    if ($nonMs -eq 0) { [void]$sb.AppendLine('- 无') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### 管理员组成员')
    $ut = Read-Lines (Join-Path $script:Out 'persist\users.txt')
    $inAdm = $false
    foreach ($line in ($ut -split "`r?`n")) {
        if ($line -match '== net localgroup administrators ==') { $inAdm = $true; continue }
        if ($line -match '^== ') { $inAdm = $false; continue }
        if ($inAdm -and $line.Trim() -ne '' -and $line -notmatch '^The command completed') { [void]$sb.AppendLine('- ' + $line.Trim()) }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### 补充取证（M9）')
    [void]$sb.AppendLine('- DNS 缓存 meta\dns_cache.txt；登录会话 meta\sessions.txt；SMB 共享/会话 meta\smb.txt；防火墙 persist\firewall_rules.txt')
    [void]$sb.AppendLine('- PowerShell 历史 shell\ps_history\；用户目录痕迹 files\user_files.txt；Prefetch meta\prefetch.txt；卷影副本 meta\shadow_copies.txt')
    [void]$sb.AppendLine('- 数据库线索 db\db_info.txt（配置 db\conf\，Web 数据文件 db\files\）；清单 meta\extra_inventory.txt')
    [void]$sb.AppendLine('- 完整注册表 hive registry_hives\；Defender persist\defender.txt；BITS persist\bits.txt；WLAN meta\wlan.txt；浏览器历史/书签 browser\；PS 转录 shell\transcripts\')
    [void]$sb.AppendLine('### Web 取证与事件文本补充（M14/M15）')
    [void]$sb.AppendLine('- Web 根/自定义日志路径：meta\web_paths.txt；近期 Web 文件：webroot_recent.csv')
    [void]$sb.AppendLine('- EVTX 事件文本（按时间窗）：evtx_txt\；覆盖信息见 evtx_txt_info.txt')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### 近期账户变更（Security 有覆盖时）')
    $secCovered = $false
    foreach ($e in $script:EvtxInfo) { if ($e.Channel -eq 'Security' -and $e.Status -eq 'OK') { $secCovered = $true } }
    if ($secCovered -and $script:EvAcct -ne $null -and $script:EvAcct.Count -gt 0) {
        foreach ($a in $script:EvAcct) {
            [void]$sb.AppendLine(('- {0} EventID={1} 目标={2} 操作者={3}' -f (Format-Time $a.Time), $a.EventId, $a.Account, $a.Subject))
        }
    } else { [void]$sb.AppendLine('- 无（Security 无覆盖或无记录）') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 6. 错误 / 跳过 / 覆盖率 / 耗时')
    $totalSec = [math]::Round(((Get-Date) - $script:StartTime).TotalSeconds, 1)
    [void]$sb.AppendLine('- 总耗时：' + $totalSec + ' 秒')
    $ok = 0; $fail = 0; $na = 0
    foreach ($m in $script:Modules) {
        if ($m.Status -eq 'OK') { $ok++ } elseif ($m.Status -eq 'FAIL') { $fail++ } else { $na++ }
    }
    [void]$sb.AppendLine('- 模块：OK ' + $ok + ' / FAIL ' + $fail + ' / N/A ' + $na)
    $mpTxt = '无'; if ($script:MissingPerm.Count -gt 0) { $mpTxt = ($script:MissingPerm -join ', ') }
    [void]$sb.AppendLine('- 缺权限模块：' + $mpTxt)
    [void]$sb.AppendLine('- 错误：' + $script:Errors.Count + ' 条（errors.txt）')
    [void]$sb.AppendLine('- 跳过的超大 evtx：' + $script:SkippedBig.Count + ' 个（skipped_big.txt）')
    [void]$sb.AppendLine('- 大文件头/尾抽样：' + $script:Sampling.Count + ' 个（sampling.txt）')
    foreach ($n in $script:Notes) { [void]$sb.AppendLine('- ' + $n) }
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'summary.md'), $sb.ToString(), $enc)
}

# ============================================================
# 主流程
# ============================================================
if ($env:IR_COLLECT_LIB_ONLY -eq '1') { return }
# 默认输出目录
if ($Out -eq '') {
    $Out = 'C:\case\ir_logs_' + $env:COMPUTERNAME + '_' + (Get-Date).ToString('yyyyMMdd_HHmmss')
}
$script:Out = $Out.TrimEnd('\')
Ensure-Dir $script:Out
foreach ($d in @('meta', 'proc', 'evtx', 'evtx_txt', 'nginx', 'tomcat', 'iis', 'apache', 'soc', 'persist', 'reg', 'db', 'files', 'shell', 'registry_hives', 'browser', 'samples', 'domain')) {
    Ensure-Dir (Join-Path $script:Out $d)
}
$script:RunInfoPath = Join-Path $script:Out 'run_info.txt'
$script:ManifestRows = New-Object System.Collections.ArrayList
$script:EvSvc = $null
$script:EvRdp = $null
$script:EvAcct = $null
$script:EvPsDays = $null
$script:IPList = @()
$script:PSVersionTableEdition = ''
try { $script:PSVersionTableEdition = $PSVersionTable.PSEdition } catch { $script:PSVersionTableEdition = 'Desktop' }

# 管理员判定
try {
    $wp = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $script:IsAdmin = $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $script:IsAdmin = $false }

Write-Utf8Line ('IR Collect v' + $script:Version + '  start=' + $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss'))
Write-Utf8Line ('host=' + $env:COMPUTERNAME + '  user=' + $env:USERDOMAIN + '\' + $env:USERNAME + '  admin=' + $script:IsAdmin + '  ps=' + $PSVersionTable.PSVersion.ToString())
Write-Utf8Line ('out=' + $script:Out)
Write-Utf8Line ('params: IncidentStart=' + $IncidentStart + ' IncidentEnd=' + $IncidentEnd + ' IOC=' + $IOC + ' MaxFileMB=' + $MaxFileMB + ' TailMB=' + $TailMB + ' TotalCapMB=' + $TotalCapMB + ' SocDays=' + $SocDays + ' ProcDumpTop=' + $ProcDumpTop + ' ProcDumpMaxMB=' + $ProcDumpMaxMB + ' MemDump=' + $MemDump)
Write-Utf8Line ''

function Run-Module([string]$name, [scriptblock]$sb) {
    $sw = New-Object System.Diagnostics.Stopwatch
    $sw.Start()
    $status = 'OK'
    try {
        $r = & $sb
        if ($r -eq 'N/A') { $status = 'N/A' }
    } catch {
        $status = 'FAIL'
        Log-Err $name ('exception: ' + $_.Exception.Message)
        # 非管理员缺权限识别
        if ($_.Exception -match '(?i)unauthorized|Access is denied|拒绝访问') { [void]$script:MissingPerm.Add($name) }
    }
    $sw.Stop()
    $sec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $obj = @{}
    $obj.Name = $name; $obj.Status = $status; $obj.Seconds = $sec
    [void]$script:Modules.Add($obj)
    Write-Utf8Line (('{0} [{1}] {2}s' -f $name, $status, $sec))
}

Run-Module 'M1' { Get-M1HostIdentity }
Run-Module 'M2' { Get-M2ProcSvc }
Run-Module 'M3' { Get-M3EventLogs }
Run-Module 'M4' { Get-M4WebServer }
Run-Module 'M5' { Get-M5Soc }
Run-Module 'M6' { Get-M6Persist }
Run-Module 'M9' { Get-M9Extra }
Run-Module 'M10' { Get-M10Disk }
if ($MemDump) { Run-Module 'M11' { Get-M10Memory } }
Run-Module 'M12' { Get-M12Suspicious }
Run-Module 'M13' { Get-M13Domain }
Run-Module 'M14' { Get-M14WebArtifacts }
Run-Module 'M15' { Get-M15EvtxText }


# evtx_info.txt
$nenc = New-Object System.Text.UTF8Encoding($false)
$esb = New-Object System.Text.StringBuilder
[void]$esb.AppendLine('Channel,Status,Enabled,MaxSize_Records,MaxSize_MB,Retention,NumberOfLogRecords,OldestEvent,NewestEvent,Rolled,LogFile')
foreach ($e in $script:EvtxInfo) {
    if ($e.Status -eq 'N/A') {
        [void]$esb.AppendLine(($e.Channel + ',N/A,,,,,,,,,'))
        continue
    }
    $msMb = ''
    if ($e.MaxSize -ne '') { $msMb = [math]::Round([double]$e.MaxSize / 1MB, 0) }
    [void]$esb.AppendLine(('{0},OK,{1},{2},{3},{4},{5},{6},{7},{8},{9}' -f $e.Channel, $e.Enabled, $e.MaxSize, $msMb, $e.Retention, $e.NumberOfLogRecords, $e.Oldest, $e.Newest, $e.Rolled, $e.LogFile))
}
[System.IO.File]::WriteAllText((Join-Path $script:Out 'evtx_info.txt'), $esb.ToString(), $nenc)

# IOC 写入 meta（分析器可直接 --ioc 指定）
if ($IOC -ne '' -and (Test-Path -LiteralPath $IOC)) {
    try { Copy-Item -LiteralPath $IOC -Destination (Join-Path (Join-Path $script:Out 'meta') 'ioc.txt') -Force } catch {}
}

# summary 先写（M8），再 manifest（M7 需要 summary 的哈希）
try { Get-M8Summary } catch { Log-Err 'M8' ('summary: ' + $_.Exception.Message) }
# 写辅助文件（在 M8 之后，确保 M8 的错误也被写出）
$nenc = New-Object System.Text.UTF8Encoding($false)
if ($script:Errors.Count -gt 0) { [System.IO.File]::WriteAllText((Join-Path $script:Out 'errors.txt'), ($script:Errors -join "`r`n"), $nenc) }
else { [System.IO.File]::WriteAllText((Join-Path $script:Out 'errors.txt'), '', $nenc) }
if ($script:SkippedBig.Count -gt 0) { [System.IO.File]::WriteAllText((Join-Path $script:Out 'skipped_big.txt'), ($script:SkippedBig -join "`r`n"), $nenc) }
else { [System.IO.File]::WriteAllText((Join-Path $script:Out 'skipped_big.txt'), '', $nenc) }
[System.IO.File]::WriteAllText((Join-Path $script:Out 'sampling.txt'), ($script:Sampling -join "`r`n"), $nenc)
Run-Module 'M7' { Get-M7Manifest }

# 追加 summary 的 M7 耗时
try {
    $t = Get-Date
    $add = "`r`n- 哈希清单：M7 已完成，manifest.csv " + ($script:ManifestRows.Count + 1) + " 行`r`n"
    $oldTxt = [System.IO.File]::ReadAllText((Join-Path $script:Out 'summary.md'), [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText((Join-Path $script:Out 'summary.md'), ($oldTxt + $add), (New-Object System.Text.UTF8Encoding($true)))
} catch {}

Write-Utf8Line ''
Write-Utf8Line ('done=' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Write-Host ('IR Collect done -> ' + $script:Out)
