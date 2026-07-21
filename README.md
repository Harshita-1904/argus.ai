# argus.ai

**Automated Reverse Engineering Intelligence**

> *"Automated Reverse Engineering Intelligence"*

argus.ai is an AI-powered malware reverse engineering & threat intelligence platform that combines static analysis,
YARA scanning, Ghidra-based decompilation, graph analysis with VIKOR ranking,
and LLM-driven threat assessment to produce structured MITRE ATT&CK-mapped reports.

---

## Features

- **Static Analysis** — PE structure, imports, exports, sections, entropy, strings, hashes (MD5/SHA1/SHA256/imphash)
- **YARA Scanning** — Custom + community rules with compiled rule caching for fast scans
- **Ghidra Decompilation** — Automated headless Ghidra analysis with function recovery and decompilation
- **Graph Analysis** — Call graph construction with VIKOR multi-criteria ranking to identify critical functions
- **LLM Reporting** — AI-powered threat assessment with MITRE ATT&CK mapping, capability inference, and function naming
- **Packer Detection** — Entropy analysis and signature-based packing detection (UPX, Themida, VMProtect, etc.)
- **Interactive Chat** — Query analysis results conversationally with offline rule-based or LLM-powered responses
- **Multi-User Auth** — Role-based access control (analyst/admin) with SQLite-backed user management
- **Job Persistence** — Analysis jobs persist across server restarts with automatic stale job recovery
- **PDF Reports** — One-click PDF export of full analysis reports
- **Docker Ready** — Multi-stage Dockerfile with Ghidra 12.1 pre-installed

---

## Architecture

```
Upload ──► Static Analysis ──► YARA Scan ──► Ghidra Decompilation
                                                  │
                                                  ▼
         LLM Report ◄── Graph Analysis (VIKOR) ◄──┘
              │
              ▼
         JSON Report ──► Dashboard ──► PDF Export / Chat
```

### Pipeline Stages

| Stage | Module | Description |
|-------|--------|-------------|
| Static | `argus/analyzers/static.py` | PE parsing, imports, strings, entropy, hashes |
| YARA | `argus/analyzers/yara_scanner.py` | Rule matching with compiled cache |
| Ghidra | `argus/analyzers/ghidra.py` | Headless decompilation and function analysis |
| Graph | `argus/analyzers/graph.py` | Call graph + VIKOR ranking of critical functions |
| Packer | `argus/analyzers/packer_analyzer.py` | Packing/virtualization detection |
| LLM | `argus/analyzers/llm.py` | AI threat assessment and ATT&CK mapping |
| Chat | `argus/analyzers/chat.py` | Conversational Q&A about analysis results |
| Report | `argus/reporting/report.py` | JSON report generation and PDF export |

---

## Prerequisites

- **Python 3.10+**
- **Java 21** (for Ghidra)
- **Ghidra 12.1** (optional — analysis works without it, but decompilation is skipped)
- **LLM API access** (optional — falls back to offline rule-based analysis)

---

## Quick Start (Docker)

```bash
# Clone
git clone <repo-url> && cd malware_pipeline

# Configure
cp .env.example .env
# Edit .env — set FLASK_SECRET_KEY, ADMIN_PASSWORD, GLM_API_KEY

# Build & run
docker compose up --build

# Access
# http://localhost:5000
# Login with ADMIN_USERNAME / ADMIN_PASSWORD from .env
```

---

## Manual Installation

```bash
# Clone
git clone <repo-url> && cd malware_pipeline

# Virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure
cp .env.example .env
# Edit .env — set FLASK_SECRET_KEY, ADMIN_PASSWORD, GLM_API_KEY

# (Optional) Install Ghidra
# Download Ghidra 12.1 from: https://github.com/NationalSecurityAgency/ghidra/releases
# Unzip and set GHIDRA_INSTALL_DIR in .env

# Run
python web.py
# or: gunicorn -w 4 -b 0.0.0.0:5000 web:app
```

---

## Configuration

All configuration is via environment variables (or `.env` file):

| Variable | Default | Description |
|----------|---------|-------------|
| `GLM_API_KEY` | *(empty)* | LLM API key. If empty, falls back to offline analysis |
| `LLM_BASE_URL` | `https://api.ai.oac/v1` | LLM API endpoint |
| `LLM_MODEL` | `Basic_no_think` | Model for analysis reports |
| `CHAT_MODEL` | `Basic_no_think` | Model for chat responses |
| `LLM_VERIFY_SSL` | `true` | Verify SSL certificates for LLM API calls |
| `FLASK_SECRET_KEY` | *(empty)* | Flask session secret. **Must be set** |
| `ADMIN_USERNAME` | `admin` | Default admin username (created on first startup) |
| `ADMIN_PASSWORD` | *(empty)* | Default admin password. If empty, no admin is created |
| `GHIDRA_INSTALL_DIR` | `~/Downloads/ghidra_12.1_PUBLIC` | Path to Ghidra installation |
| `GHIDRA_ENABLED` | `auto` | `auto`/`true`/`false` — control Ghidra analysis |
| `LARGE_FILE_THRESHOLD` | `50` | File size (MB) above which large-file mode activates |
| `LARGE_FILE_GHIDRA_TIMEOUT` | `1800` | Ghidra timeout for large files (seconds) |
| `PIPELINE_PARALLEL` | `true` | Run pipeline stages in parallel where possible |
| `PIPELINE_MAX_WORKERS` | `4` | Max parallel workers for pipeline stages |

---

## Usage

### Web Interface

1. Navigate to `http://localhost:5000`
2. Log in with your credentials (or register a new analyst account)
3. Upload a sample via the **Analyze** page
4. Monitor progress on the **Dashboard**
5. View the full report, export PDF, or chat about findings

### CLI

```bash
# Run analysis on a single file
python -m argus.cli analyze sample.exe

# Skip specific stages
python -m argus.cli analyze sample.exe --skip-ghidra --skip-llm
```

### API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/health` | None | Health check |
| `GET` | `/` | User | Dashboard with job history |
| `GET` | `/analyze` | User | Upload page |
| `POST` | `/api/analyze` | User | Submit file for analysis |
| `GET` | `/api/job/<job_id>` | User | Job status (in-memory + DB fallback) |
| `POST` | `/api/job/<job_id>/cancel` | User | Cancel a running job |
| `POST` | `/api/job/<job_id>/pause` | User | Pause a running job |
| `POST` | `/api/job/<job_id>/resume` | User | Resume a paused job |
| `GET` | `/reports` | User | List analysis reports |
| `GET` | `/report/<filename>` | User | View analysis report |
| `GET` | `/report/<filename>/download/json` | User | Download JSON report |
| `GET` | `/report/<filename>/download/pdf` | User | Download PDF report |
| `POST` | `/api/chat` | User | Chat about a report |
| `GET` | `/api/graph/<filename>` | User | Get call graph data |
| `GET` | `/yara` | User | View YARA rules |
| `GET` | `/settings` | User | View settings |
| `GET` | `/admin/users` | Admin | User management |
| `POST` | `/admin/users/<id>/delete` | Admin | Delete a user |
| `POST` | `/admin/users/<id>/role` | Admin | Change user role |
| `GET` | `/login` | None | Login page |
| `POST` | `/login` | None | Authenticate |
| `GET` | `/register` | None | Registration page |
| `POST` | `/register` | None | Register new analyst |
| `POST` | `/logout` | User | Logout |

---

## Testing

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run tests
python -m pytest tests/ -v

# With coverage
python -m pytest tests/ -v --cov=argus
```

### Test Suite

| File | Tests | Coverage |
|------|-------|----------|
| `tests/test_db.py` | 30 | User CRUD, reports, chat history, jobs, default admin |
| `tests/test_auth.py` | 8 | Login required, admin required, session management |
| `tests/test_app_routes.py` | 20 | Public/protected routes, admin routes, path traversal, job fallback |
| `tests/test_chat.py` | 25 | Offline Q&A, context building, message construction, DB persistence |
| `tests/conftest.py` | — | Shared fixtures: app, client, db, auth users |

---

## Security

- **Authentication**: All routes protected with `@login_required`; admin routes with `@admin_required`
- **Password Hashing**: Werkzeug `generate_password_hash` with scrypt
- **Session Security**: `FLASK_SECRET_KEY` required; `SESSION_COOKIE_HTTPONLY=True`
- **Path Traversal Protection**: All report routes validate filenames against `..` and absolute paths
- **No Hardcoded Secrets**: All credentials via environment variables
- **SSL Verification**: `LLM_VERIFY_SSL` controls TLS verification across all HTTP clients
- **User Isolation**: Reports and chat history are scoped per-user; admins see all

---

## Project Structure

```
malware_pipeline/
├── argus/
│   ├── analyzers/
│   │   ├── static.py          # PE analysis, strings, hashes
│   │   ├── yara_scanner.py    # YARA rule matching
│   │   ├── ghidra.py          # Headless Ghidra integration
│   │   ├── ghidra_worker.py   # Ghidra background worker
│   │   ├── graph.py           # Call graph + VIKOR ranking
│   │   ├── llm.py             # LLM threat assessment
│   │   ├── chat.py            # Conversational Q&A
│   │   ├── packer_analyzer.py # Packer/virtualization detection
│   │   ├── unpacker.py        # Unpacking support
│   │   ├── function_namer.py  # LLM function name inference
│   │   └── yara_rule_fetcher.py
│   ├── web/
│   │   ├── app.py             # Flask app, routes, job management
│   │   ├── auth.py            # Login/register/role decorators
│   │   └── db.py              # SQLite database layer
│   ├── reporting/
│   │   ├── report.py          # JSON report generation
│   │   └── pdf_report.py      # PDF export
│   ├── utils/
│   │   ├── json_extractor.py
│   │   ├── mitre_cache.py
│   │   └── update_mitre.py
│   ├── config.py              # All configuration
│   ├── pipeline.py            # Pipeline orchestration
│   └── cli.py                 # Command-line interface
├── tests/
│   ├── conftest.py            # Pytest fixtures
│   ├── test_db.py             # Database tests
│   ├── test_auth.py           # Auth decorator tests
│   ├── test_app_routes.py     # Route + security tests
│   └── test_chat.py           # Chat/offline analysis tests
├── yara_rules/                # YARA rule files
├── output/                    # Reports, uploads, cache (gitignored)
├── data/                      # SQLite DB (gitignored)
├── web.py                     # Gunicorn entrypoint
├── Dockerfile                 # Multi-stage: Ghidra + Python
├── docker-compose.yml         # Container orchestration
├── requirements.txt           # Production dependencies
├── requirements-dev.txt       # Development dependencies
├── .env.example               # Configuration template
└── .gitignore
```

---

## License

This project is for internal research and educational use.
