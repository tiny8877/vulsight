# VulSight — AI-Powered Source Code Vulnerability Scanner

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/FastAPI-0.115+-009688.svg" alt="FastAPI">
  <img src="https://img.shields.io/badge/Semgrep-SAST-orange.svg" alt="Semgrep">
  <img src="https://img.shields.io/badge/Claude_AI-Anthropic-blueviolet.svg" alt="Claude AI">
</p>

**VulSight** is a hybrid vulnerability scanner that combines **Semgrep static analysis rules** with **Claude AI deep code analysis** to find security vulnerabilities in source code. Built for security researchers and bug hunters.

## Features

- **Hybrid Scanning** — Semgrep rules + Claude AI analysis for maximum coverage
- **Multi-Language** — PHP, JavaScript, Python, Ruby, Java
- **6 Input Methods** — Paste code, upload file, upload folder, upload ZIP, local path, Git URL
- **Auto CVSS Scoring** — CVSS 3.1 vector and score for each finding
- **POC Generation** — AI-generated proof-of-concept exploits
- **PDF Reports** — Professional vulnerability reports via WeasyPrint
- **CVE Templates** — Auto-generate CVE JSON 5.x templates for submission
- **Web Dashboard** — Track projects, scans, and findings

## Vulnerability Coverage

| Language | Key Vulnerabilities |
|----------|-------------------|
| PHP | SQLi, XSS, RCE, LFI/RFI, Deserialization, SSRF |
| JavaScript | XSS, Prototype Pollution, SSRF, NoSQL Injection, Command Injection |
| Python | Code Injection, SSTI, Command Injection, SQLi, Deserialization |
| Ruby | Mass Assignment, Command Injection, SQLi, XSS |
| Java | Deserialization, XXE, JNDI Injection, SQLi, EL Injection |

## Quick Start

### Option 1: Docker (Recommended)

```bash
git clone https://github.com/YOUR_USERNAME/vulsight.git
cd vulsight

# Set your API key (optional - needed for AI scanning)
echo "ANTHROPIC_API_KEY=your-key-here" > .env

# Run with Docker Compose
docker-compose up -d

# Open browser
open http://localhost:8000
```

### Option 2: Manual Install

```bash
git clone https://github.com/YOUR_USERNAME/vulsight.git
cd vulsight

# Install dependencies
pip install -e .

# Install Semgrep (for rule-based scanning)
pip install semgrep

# Copy environment config
cp .env.example .env
# Edit .env and add your Anthropic API key (optional)

# Run the server
python3.11 -m uvicorn backend.main:app --reload --port 8000

# Open browser
open http://localhost:8000
```

## Usage

### 1. Create a Project
Go to **Projects** → Create a new project to organize your scans.

### 2. Start a Scan
Go to **New Scan** → Choose your input method:

| Method | Description |
|--------|-------------|
| **Paste Code** | Paste source code directly |
| **Upload File** | Upload a single source file |
| **Upload Folder** | Select an entire project folder |
| **Upload ZIP** | Upload a zipped project |
| **Local Path** | Enter path to a local folder |
| **Git URL** | Clone and scan a Git repository |

Choose scan type:
- **Rules Only** — Fast, free, uses Semgrep patterns (no API key needed)
- **AI Only** — Deep analysis using Claude AI
- **Hybrid** — Both combined (recommended, best results)

### 3. Review Findings
Each finding includes:
- Vulnerability type, CWE ID, severity, CVSS score
- Vulnerable code snippet with line numbers
- Attack scenario and remediation advice
- AI-generated proof-of-concept (POC)

### 4. Generate CVE Template
For confirmed vulnerabilities, generate a **CVE JSON 5.x template** ready for submission to MITRE.

### 5. Export PDF Report
Generate professional PDF vulnerability reports for documentation and disclosure.

## Configuration

Set these in `.env` or via the **Settings** page (`http://localhost:8000/settings`):

| Variable | Default | Description |
|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | — | Your Anthropic API key (for AI scanning) |
| `AI_MODEL` | `claude-sonnet-4-20250514` | Claude model to use |
| `AI_MAX_CONCURRENT` | `3` | Max parallel AI requests |
| `SEMGREP_TIMEOUT` | `60` | Semgrep timeout in seconds |

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend | Python 3.11+ / FastAPI |
| Frontend | Jinja2 + HTMX + Tailwind CSS + Alpine.js |
| Database | SQLite (SQLAlchemy ORM) |
| Rule Scanner | Semgrep |
| AI Scanner | Claude API (Anthropic) |
| PDF Reports | WeasyPrint |

## Project Structure

```
vulsight/
├── backend/
│   ├── main.py              # FastAPI entry point
│   ├── config.py             # Settings
│   ├── database.py           # SQLAlchemy setup
│   ├── api/routes/           # API endpoints
│   ├── models/               # ORM models
│   ├── schemas/              # Pydantic schemas
│   ├── engine/               # Scanning engine
│   │   ├── orchestrator.py   # Scan coordinator
│   │   ├── rule_scanner.py   # Semgrep integration
│   │   ├── ai_scanner.py     # Claude AI scanner
│   │   ├── deduplicator.py   # Merge findings
│   │   ├── severity.py       # CVSS scoring
│   │   ├── poc_generator.py  # POC generation
│   │   └── rules/            # Semgrep YAML rules
│   └── services/             # Report, CVE, Git, File services
├── frontend/
│   ├── templates/            # Jinja2 HTML pages
│   └── static/               # CSS, JS
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

## For Bug Hunters

VulSight is designed for finding vulnerabilities in open-source projects:

1. Clone a target repository
2. Scan with **Rules Only** first (fast, free)
3. Review findings and mark false positives
4. Re-scan interesting files with **AI Only** for deeper analysis
5. Generate POCs for confirmed vulnerabilities
6. Create CVE template and submit to MITRE
7. Generate PDF report for responsible disclosure

## Disclaimer

This tool is intended for **authorized security testing** and **responsible vulnerability research** only. Always:
- Get proper authorization before scanning
- Follow responsible disclosure practices
- Respect the terms of service of target software
- Report vulnerabilities to vendors before public disclosure

## License

MIT License — see [LICENSE](LICENSE) for details.

## Contributing

Pull requests welcome! Please open an issue first to discuss proposed changes.
