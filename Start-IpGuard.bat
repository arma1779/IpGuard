@echo off
:: Double-click: open IpGuard (asks for admin).  Other uses:
::   Start-IpGuard.bat Install     start minimized at every logon
::   Start-IpGuard.bat Uninstall   remove autostart and restore normal internet
::   Start-IpGuard.bat Unblock     emergency: stop guard and restore normal internet
::   Start-IpGuard.bat Check       read-only test (IP, country, IPv6/DNS leaks)
set MODE=%1
if "%MODE%"=="" set MODE=Gui
if /I "%MODE%"=="Gui" (
  start "" powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0IpGuard.ps1" -Mode Gui
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0IpGuard.ps1" -Mode %MODE%
  pause
)
