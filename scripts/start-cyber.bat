@echo off
cd /d E:\ForensicNexus\Forensic\Forensic\python_tool
python -m uvicorn dfir_agent_readonly:app --host 127.0.0.1 --port 8000