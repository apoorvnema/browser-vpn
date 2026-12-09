@echo off
rem Removes the Browser VPN helper, its registry entries and its Docker container image.
"%LOCALAPPDATA%\BrowserVPN\browser-vpn-host.exe" uninstall
echo.
pause
