@echo off
cd /d "%~dp0"
set "PYW=D:\Base\apps\python310\current\pythonw.exe"
if exist "%PYW%" (
  start "" "%PYW%" "%~dp0ir_gui.py"
) else (
  start "" pythonw "%~dp0ir_gui.py"
)
