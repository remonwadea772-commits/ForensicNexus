# ForensicNexus

ForensicNexus is an AI-powered Windows DFIR assistant designed to help users investigate suspicious system activity, collect digital evidence, analyze cyber indicators, and generate human-readable security reports.

The project combines:

- Windows Cybersecurity / DFIR scanning
- Backend API
- AI-based explanation using Ollama
- Web dashboard
- Case management
- Security report generation

---

## Project Structure

```text
ForensicNexus/
├── Forensic/
│   └── Forensic/
│       ├── code - Copy/          # Frontend dashboard
│       ├── ForensicNexusAPI/     # Backend API
│       └── python_tool/          # Cyber / DFIR scanning tool
├── models/                       # AI model configuration
├── scripts/                      # Startup scripts
├── .gitignore
├── .gitattributes
└── README.md
