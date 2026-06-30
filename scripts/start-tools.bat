@echo off
setlocal EnableExtensions

title ForensicNexus Full Launcher - Auto Admin

:: Check Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Requesting Administrator permission...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo [OK] Running as Administrator.
echo.

echo Starting Ollama AI...
start "Ollama CPU" cmd /k "set OLLAMA_NO_GPU=1 && set OLLAMA_LLM_LIBRARY=cpu && ollama serve"

timeout /t 5 >nul

echo Starting DFIR Collector with quarantine support on port 8000...
start "DFIR Collector" cmd /k "cd /d E:\ForensicNexus\Forensic\Forensic\python_tool && python -m uvicorn dfir_agent_readonly:app --host 127.0.0.1 --port 8000"

timeout /t 3 >nul

echo Starting Frontend...
start "Frontend" cmd /k "cd /d E:\ForensicNexus\Forensic\Forensic\code - Copy && npm run dev"

timeout /t 5 >nul

start http://localhost:3000

echo.
echo All services started:
echo Collector:  http://127.0.0.1:8000
echo Frontend:   http://localhost:3000
echo Ollama:     http://127.0.0.1:11434
echo.
echo If your Visual Studio backend is required, start it manually.
echo.
pause
