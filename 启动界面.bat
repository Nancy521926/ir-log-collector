@echo off
cd /d "%~dp0"

rem 1) 优先用随工具附带的便携 Python 运行时（整个文件夹拷到任何 Windows 机器都能用）
set "PYW="
if exist "%~dp0python\pythonw.exe" set "PYW=%~dp0python\pythonw.exe"

rem 2) 其次找系统 PATH 里的 pythonw / pyw
if not defined PYW for %%P in (pythonw.exe) do if not "%%~$PATH:P"=="" set "PYW=%%~$PATH:P"
if not defined PYW for %%P in (pyw.exe) do if not "%%~$PATH:P"=="" (
  start "" "%%~$PATH:P" -3 "%~dp0ir_gui.py"
  exit /b 0
)

rem 3) 再次找本机常见安装路径（含旧版写死的 D:\Base）
if not defined PYW if exist "D:\Base\apps\python310\current\pythonw.exe" set "PYW=D:\Base\apps\python310\current\pythonw.exe"
if not defined PYW if exist "%LocalAppData%\Programs\Python\Python310\pythonw.exe" set "PYW=%LocalAppData%\Programs\Python\Python310\pythonw.exe"
if not defined PYW if exist "%ProgramFiles%\Python310\pythonw.exe" set "PYW=%ProgramFiles%\Python310\pythonw.exe"

if defined PYW (
  start "" "%PYW%" "%~dp0ir_gui.py"
  exit /b 0
)

rem 4) 没有 pythonw 时退而用 python 控制台版
set "PY="
if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
if not defined PY for %%P in (python.exe) do if not "%%~$PATH:P"=="" set "PY=%%~$PATH:P"
if defined PY (
  start "" "%PY%" "%~dp0ir_gui.py"
  exit /b 0
)

rem 5) 整台机器都没有 Python：直接用系统自带 PowerShell 采集（默认最近 24 小时，只采集）
echo 未找到 Python，已改用 PowerShell 直接采集（默认最近 24 小时，只采集不分析）。
powershell -NoProfile -ExecutionPolicy Bypass -Command "$e=Get-Date; $s=$e.AddHours(-24); & '%~dp0ir_collect.ps1' -IncidentStart $s.ToString('yyyy-MM-dd HH:mm') -IncidentEnd $e.ToString('yyyy-MM-dd HH:mm')"
echo.
echo 采集结束，请把输出目录拷回分析机运行 ir_analyze.py 生成报告。
pause