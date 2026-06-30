@echo off
title ForensicNexus HIGH Demo
color 0E

echo Creating SAFE demo indicators for ForensicNexus...

set DEMO_DIR=%USERPROFILE%\Desktop\ForensicNexus-HIGH-DEMO
mkdir "%DEMO_DIR%" 2>nul

echo DEMO ONLY - suspicious powershell indicator > "%DEMO_DIR%\demo_payload.ps1"
echo DEMO ONLY - fake credential dump > "%DEMO_DIR%\mimikatz_demo.txt"
echo DEMO ONLY - fake ransomware note > "%DEMO_DIR%\ransomware_demo.txt"

schtasks /Create /TN "ForensicNexus_Demo_High_Task" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%DEMO_DIR%\demo_payload.ps1\"" /SC ONCE /ST 23:59 /F

reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "ForensicNexusDemoHigh" /t REG_SZ /d "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%DEMO_DIR%\demo_payload.ps1\"" /f

echo.
echo Demo HIGH indicators created successfully.
echo Now run ForensicNexus Scan.
echo.
pause