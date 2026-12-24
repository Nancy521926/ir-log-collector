# -*- coding: utf-8 -*-
"""v1.5 补丁 b：Add-CustomWebLog 支持单引号与环境变量；清理重复 LOG_UNRESOLVED。"""
import io
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
p = os.path.join(ROOT, 'ir_collect.ps1')
txt = io.open(p, 'r', encoding='utf-8-sig').read()

old = r'''    $raw = $raw.Trim()
    if ($raw.Length -ge 2 -and $raw.StartsWith('"') -and $raw.EndsWith('"')) { $raw = $raw.Substring(1, $raw.Length - 2) }
    if ($raw -eq '' -or $raw -match '\$' -or $raw -match '^(off|-|stderr|syslog:|memory:)' -or $raw -match '[*?|]') { return }
    $raw = $raw -replace '/', '\'
'''
new = r'''    $raw = $raw.Trim()
    if ($raw.Length -ge 2 -and (($raw.StartsWith('"') -and $raw.EndsWith('"')) -or ($raw.StartsWith("'") -and $raw.EndsWith("'")))) { $raw = $raw.Substring(1, $raw.Length - 2) }
    if ($raw -eq '' -or $raw -match '\$' -or $raw -match '^(off|-|stderr|syslog:|memory:)' -or $raw -match '[*?|]') { return }
    try { $raw = [Environment]::ExpandEnvironmentVariables($raw) } catch {}
    $raw = $raw -replace '/', '\'
'''
assert txt.count(old) == 1, 'anchor new count=%d' % txt.count(old)
txt = txt.replace(old, new)

old2 = r'''        if ($found -eq '') {
            [void]$script:WebPathsLog.Add('LOG_UNRESOLVED ' + $server + ' ' + $raw + ' (' + $hint + ')')
            return
        }
'''
new2 = r'''        if ($found -eq '') {
            $key = 'LOG_UNRESOLVED ' + $server + ' ' + $raw + ' (' + $hint + ')'
            if (-not $script:WebPathsLog.Contains($key)) { [void]$script:WebPathsLog.Add($key) }
            return
        }
'''
assert txt.count(old2) == 1
txt = txt.replace(old2, new2)
io.open(p, 'w', encoding='utf-8-sig', newline='').write(txt)
print('IR_COLLECT_PATCH_V15B OK')
