# Argus.ai

**Automated Reverse Engineering Intelligence**

## Overview

Argus.ai is an AI-powered malware reverse engineering and threat intelligence platform that automates the end-to-end analysis of suspicious binaries — from static disassembly to MITRE ATT&CK-mapped threat reporting. The platform combines static analysis, YARA scanning, Ghidra-based decompilation, call graph analysis with VIKOR multi-criteria ranking, and LLM-driven threat assessment into a single unified pipeline. It provides a secure, interactive web interface with function call graph visualization, conversational Q&A, and one-click PDF export.

---

## Features

### Static Analysis
- PE, ELF, and Mach-O binary format support
- Import/export table extraction with suspicious API detection
- Section analysis with entropy scoring per section
- String extraction with suspicious keyword highlighting
- Hash computation (MD5, SHA1, SHA256, imphash)
- Legitimacy assessment with known legitimate company signatures

### YARA Scanning
- Custom and community YARA rule support
- Compiled rule caching for fast repeated scans
- Automatic YARA re-scanning on UPX-decompressed binaries
- Severity-tagged match reporting (critical, high, medium, low)

### Ghidra Decompilation
- Automated headless Ghidra 12.1 analysis with JDK 21
- Function recovery and C-like decompilation
- BFS traversal mode for large binaries (>50 MB)
- Entropy gate to skip custom-packed binaries
- Decompiled code sanitization (address and constant masking)

### Graph Analysis (VIKOR)
- Call graph construction from decompiled functions
- VIKOR multi-criteria ranking (PageRank, Betweenness, Degree) to identify critical functions
- Strongly Connected Component (SCC) detection and collapse for obfuscation loops
- Topological sorting of function execution order
- Boilerplate function filtering and low-importance node collapsing

### LLM-Powered Threat Assessment
- AI-driven malware family identification and confidence scoring
- MITRE ATT&CK technique mapping (516 API entries → 53 techniques across 11 tactics)
- Capability inference from static imports and decompiled code
- LLM-powered function name inference for unnamed functions
- IOC extraction (URLs, IPs, registry keys, DLLs, suspicious APIs)
- Offline rule-based fallback when LLM is unavailable

### Packer Detection & Unpacking
- Entropy-based packer detection
- Signature-based identification (UPX, Themida, VMProtect, ASPack)
- Automatic UPX decompression with re-analysis
- XOR brute-force decryption for simple encryption
- Post-decompilation Ghidra re-run on unpacked binaries

### Interactive Web Interface
- Real-time job monitoring with progress tracking
- Interactive function call graph with vis.js (search, highlight, fullscreen)
- Collapsible function detail cards with drag-to-reorder
- Auto-loaded default function decompilation
- Sticky summary stats bar on scroll
- Tabbed report view (Overview, TTPs, IOCs, Binary Analysis, YARA, Graph)
- One-click PDF report export
- Conversational AI chat for querying analysis results

### Multi-User & Security
- Role-based access control (analyst / admin)
- SQLite-backed user management with scrypt password hashing
- HTTP-only session cookies with Flask secret key
- Path traversal protection on all file routes
- User-scoped reports and chat history (admins see all)
- Per-user job queue with position tracking

### Job Management
- Persistent analysis jobs across server restarts
- Automatic stale job recovery on startup
- Job lifecycle: running → paused → completed / cancelled / interrupted
- Concurrent job limiting with configurable max workers
- ProcessPoolExecutor for CPU-intensive Ghidra analysis

### Deployment
- Multi-stage Dockerfile with Ghidra 12.1 and Temurin JDK 21 pre-installed
- Docker Compose with resource limits (4G memory, 2 CPU, 256 PIDs)
- Health check endpoint with automatic restart
- tmpfs for temporary Ghidra project files
- JSON-lines file logging + RichHandler console output

---

## Architecture

The application follows a multi-stage pipeline architecture with the following components:

- **Frontend**: Flask/Jinja2 templates with vis.js network graph and vanilla JavaScript
- **Backend**: Flask 3.0 web server with Gunicorn, ProcessPoolExecutor for Ghidra
- **Analysis Engine**: Static analysis, YARA, Ghidra, graph processing, LLM integration
- **Database**: SQLite for users, reports, jobs, and chat history
- **External Services**: LLM API (OpenAI-compatible), Ghidra headless analyzer

### High-Level Diagram

```
graph TD
    A[User] --> B[Flask Web Server :5000]
    B --> C[Static Analysis]
    B --> D[YARA Scanner]
    B --> E[Ghidra Decompilation]
    E --> F[Graph Analysis - VIKOR]
    C --> G[LLM Threat Assessment]
    D --> G
    F --> G
    G --> H[JSON Report]
    H --> I[Dashboard / PDF / Chat]
    B --> J[SQLite Database]
    B --> K[LLM API]
```

### Pipeline Flow

```
Upload ──► Static Analysis ──► YARA Scan ──► Packer Detection
                                                   │
                                                   ▼
          LLM Report ◄── Graph Analysis (VIKOR) ◄── Ghidra Decompilation
               │                                        │
               ▼                                        ▼
          JSON Report ──► Dashboard ──► PDF Export / Chat
```

### Pipeline Stages

| Stage | Module | Description |
|-------|--------|-------------|
| Static | `argus/analyzers/static.py` | PE/ELF/Mach-O parsing, imports, strings, entropy, hashes |
| YARA | `argus/analyzers/yara_scanner.py` | Rule matching with compiled cache + UPX re-scan |
| Ghidra | `argus/analyzers/ghidra.py` | Headless decompilation and function analysis |
| Graph | `argus/analyzers/graph.py` | Call graph + VIKOR ranking, SCC collapse, topo sort |
| Packer | `argus/analyzers/packer_analyzer.py` | Packing/virtualization detection, UPX decompression |
| Unpacker | `argus/analyzers/unpacker.py` | Entropy-based packer detection |
| LLM | `argus/analyzers/llm.py` | AI threat assessment and ATT&CK mapping |
| Chat | `argus/analyzers/chat.py` | Conversational Q&A about analysis results |
| Report | `argus/reporting/report.py` | JSON report generation and PDF export |

---

## Tech Stack

### Backend
- **Framework**: Flask 3.0, Gunicorn
- **Language**: Python 3.11
- **Database**: SQLite
- **Authentication**: Werkzeug scrypt password hashing, session-based

### Analysis Tools
- **Reverse Engineering**: Ghidra 12.1, pyghidra
- **Static Analysis**: pefile, LIEF, python-magic
- **Graph Analysis**: NetworkX, NumPy (VIKOR multi-criteria ranking)
- **YARA**: yara-python with compiled rule caching
- **LLM**: OpenAI-compatible API (GLM/OpenAI)

### Frontend
- **Templates**: Jinja2
- **Graph Visualization**: vis.js Network
- **Styling**: Custom CSS with CSS variables (dark theme)
- **JavaScript**: Vanilla JS (no framework)

### Infrastructure
- **Containerization**: Docker, Docker Compose
- **Java**: Eclipse Temurin JDK 21
- **Logging**: RichHandler (console) + JSON-lines (file)
- **PDF**: fpdf2

---

## Setup Instructions

### Prerequisites

- Docker and Docker Compose (recommended)
- Python 3.10+ (for manual installation)
- Java 21 JDK (for Ghidra — required for decompilation)
- Ghidra 12.1 (optional — analysis works without it, but decompilation is skipped)
- LLM API access (optional — falls back to offline rule-based analysis)

### Environment Variables

Create a `.env` file in the root directory with the following variables:

```env
# ── LLM ──
GLM_API_KEY=your_api_key_here
LLM_BASE_URL=https://api.ai.oac/v1
LLM_MODEL=Basic_no_think
CHAT_MODEL=Basic_no_think
LLM_VERIFY_SSL=true
LLM_MAX_CHARS=20000

# ── Authentication ──
FLASK_SECRET_KEY=your_secret_key_here
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your_admin_password

# ── Ghidra ──
GHIDRA_INSTALL_DIR=~/Downloads/ghidra_12.1_PUBLIC
GHIDRA_ENABLED=auto

# ── Large File Handling ──
LARGE_FILE_THRESHOLD=50
LARGE_FILE_GHIDRA_TIMEOUT=1800
LARGE_FILE_MAX_FUNCTIONS=5000
LARGE_FILE_BFS_BASE_DEPTH=2
LARGE_FILE_BFS_MAX_DEPTH=5
LARGE_FILE_ENTROPY_GATE=7.2

# ── Pipeline ──
PIPELINE_PARALLEL=true
PIPELINE_MAX_WORKERS=4

# ── Function Analysis ──
LLM_FUNCTION_MAX_FUNCS=300
FUNCTION_COUNT_THRESHOLD=500
```

### Configuration Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `GLM_API_KEY` | *(empty)* | LLM API key. If empty, falls back to offline analysis |
| `LLM_BASE_URL` | `https://api.ai.oac/v1` | LLM API endpoint |
| `LLM_MODEL` | `Basic_no_think` | Model for analysis reports |
| `CHAT_MODEL` | `Basic_no_think` | Model for chat responses |
| `LLM_VERIFY_SSL` | `true` | Verify SSL certificates for LLM API calls |
| `LLM_MAX_CHARS` | `20000` | Max chars sent to LLM per request |
| `FLASK_SECRET_KEY` | *(empty)* | Flask session secret. **Must be set** |
| `ADMIN_USERNAME` | `admin` | Default admin username (created on first startup) |
| `ADMIN_PASSWORD` | *(empty)* | Default admin password. If empty, no admin is created |
| `GHIDRA_INSTALL_DIR` | `~/Downloads/ghidra_12.1_PUBLIC` | Path to Ghidra installation |
| `GHIDRA_ENABLED` | `auto` | `auto`/`true`/`false` — control Ghidra analysis |
| `LARGE_FILE_THRESHOLD` | `50` | File size (MB) above which large-file mode activates |
| `LARGE_FILE_GHIDRA_TIMEOUT` | `1800` | Ghidra timeout for large files (seconds) |
| `LARGE_FILE_MAX_FUNCTIONS` | `5000` | Max functions to decompile in large-file mode |
| `LARGE_FILE_BFS_BASE_DEPTH` | `2` | BFS traversal base depth for large files |
| `LARGE_FILE_BFS_MAX_DEPTH` | `5` | BFS traversal max depth for large files |
| `LARGE_FILE_ENTROPY_GATE` | `7.2` | Entropy threshold to skip Ghidra (likely custom packer) |
| `MAX_CONCURRENT_JOBS` | `2` | Maximum concurrent analysis jobs |
| `PIPELINE_PARALLEL` | `true` | Run pipeline stages in parallel where possible |
| `PIPELINE_MAX_WORKERS` | `4` | Max parallel workers for pipeline stages |
| `FUNCTION_COUNT_THRESHOLD` | `500` | Function count above which LLM naming is batched |

---

### Running with Docker Compose

1. Clone the repository
2. Create the `.env` file with required variables (see above)
3. Run the application using Docker Compose:

```bash
docker compose up --build
```

The application will be available at:

- **Web Interface**: http://localhost:5000
- **Health Check**: http://localhost:5000/health

Login with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from your `.env` file.

### Development Setup

**Backend**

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

## Usage

### Web Interface

1. Navigate to http://localhost:5000
2. Log in with your credentials (or register a new analyst account)
3. Upload a sample via the **Analyze** page
4. Monitor progress on the **Dashboard** with real-time job status and queue position
5. View the full report with tabs:
   - **Overview** — Family match, TTPs, obfuscation, Ghidra function count
   - **TTPs & Kill Chain** — MITRE ATT&CK techniques mapped to kill chain phases
   - **IOCs** — URLs, IPs, registry keys, DLLs, suspicious APIs
   - **Binary Analysis** — PE sections, imports, exports, entropy
   - **YARA** — Rule matches with severity and metadata
   - **Function Call Graph** — Interactive vis.js graph with VIKOR-ranked nodes
6. Export PDF report or chat about findings conversationally

### CLI

```bash
# Run analysis on a single file
python -m argus.cli analyze sample.exe

# Skip specific stages
python -m argus.cli analyze sample.exe --skip-ghidra --skip-llm
```

---

## API Documentation

### Authentication Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/login` | None | Login page |
| `POST` | `/login` | None | Authenticate user |
| `GET` | `/register` | None | Registration page |
| `POST` | `/register` | None | Register new analyst |
| `POST` | `/logout` | User | Logout |

### Analysis Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/analyze` | User | Upload page |
| `POST` | `/api/analyze` | User | Submit file for analysis |
| `GET` | `/api/job/<job_id>` | User | Job status (in-memory + DB fallback) |
| `POST` | `/api/job/<job_id>/cancel` | User | Cancel a running job |
| `POST` | `/api/job/<job_id>/pause` | User | Pause a running job |
| `POST` | `/api/job/<job_id>/resume` | User | Resume a paused job |

### Report Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/reports` | User | List analysis reports |
| `GET` | `/report/<filename>` | User | View analysis report |
| `GET` | `/report/<filename>/download/json` | User | Download JSON report |
| `GET` | `/report/<filename>/download/pdf` | User | Download PDF report |
| `GET` | `/` | User | Dashboard with job history |

### Graph & Chat Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/graph/<filename>` | User | Get call graph data (nodes, edges, stats) |
| `GET` | `/api/graph/<filename>/node/<node_id>` | User | Get function decompiled code |
| `POST` | `/api/chat` | User | Chat about a report |

### YARA & Settings Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/yara` | User | View YARA rules |
| `GET` | `/settings` | User | View settings |
| `GET` | `/health` | None | Health check |

### Admin Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/admin/users` | Admin | User management dashboard |
| `POST` | `/admin/users/<id>/delete` | Admin | Delete a user |
| `POST` | `/admin/users/<id>/role` | Admin | Change user role |

---

## Database Schema

The application uses SQLite with the following tables:

### Users Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PRIMARY KEY | Auto-increment ID |
| `username` | TEXT UNIQUE | Username |
| `password_hash` | TEXT | scrypt hashed password |
| `role` | TEXT | User role (`analyst` or `admin`) |
| `created_at` | TEXT | Account creation timestamp |
| `last_login` | TEXT | Last login timestamp |

### Reports Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PRIMARY KEY | Auto-increment ID |
| `filename` | TEXT | JSON report filename |
| `owner_id` | INTEGER | Foreign key → users.id |
| `sha256` | TEXT | File SHA256 hash |
| `original_filename` | TEXT | Original uploaded filename |
| `malware_family` | TEXT | Detected malware family |
| `family_match_confidence` | TEXT | Confidence percentage |
| `obfuscation_detected` | TEXT | Yes/No |
| `ghidra_available` | INTEGER | 0 or 1 |
| `ttps_count` | INTEGER | Number of TTPs detected |
| `is_benign` | INTEGER | 0 or 1 |
| `analysis_confidence` | TEXT | `full`, `partial`, `limited` |
| `generated_at` | TEXT | Report generation timestamp |
| `created_at` | TEXT | Record creation timestamp |

### Jobs Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PRIMARY KEY | Auto-increment ID |
| `job_id` | TEXT UNIQUE | UUID job identifier |
| `user_id` | INTEGER | Foreign key → users.id |
| `filename` | TEXT | Input filename |
| `status` | TEXT | `running`, `paused`, `completed`, `cancelled`, `interrupted` |
| `progress` | INTEGER | 0-100 progress percentage |
| `step` | TEXT | Current pipeline step description |
| `started` | TEXT | Start timestamp |
| `completed` | TEXT | Completion timestamp |
| `report_path` | TEXT | Path to generated report |
| `error` | TEXT | Error message if failed |
| `is_large_file` | INTEGER | 0 or 1 |

### Chat History Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PRIMARY KEY | Auto-increment ID |
| `report_filename` | TEXT | Associated report filename |
| `user_id` | INTEGER | Foreign key → users.id |
| `role` | TEXT | `user` or `assistant` |
| `content` | TEXT | Message content |
| `created_at` | TEXT | Message timestamp |

### Indexes

| Index | Table | Columns | Purpose |
|-------|-------|---------|---------|
| `idx_reports_owner` | reports | `owner_id` | Fast user report lookups |
| `idx_reports_filename` | reports | `filename` | Fast filename lookups |
| `idx_chat_user_report` | chat_history | `user_id, report_filename` | Fast chat history retrieval |
| `idx_jobs_user` | jobs | `user_id` | Fast user job lookups |
| `idx_jobs_status` | jobs | `status` | Fast active job queries |

---

## Security Features

- **Authentication**: All routes protected with `@login_required`; admin routes with `@admin_required`
- **Password Hashing**: Werkzeug `generate_password_hash` with scrypt
- **Session Security**: `FLASK_SECRET_KEY` required; `SESSION_COOKIE_HTTPONLY=True`
- **Path Traversal Protection**: All report routes validate filenames against `..` and absolute paths
- **No Hardcoded Secrets**: All credentials via environment variables
- **SSL Verification**: `LLM_VERIFY_SSL` controls TLS verification across all HTTP clients
- **User Isolation**: Reports and chat history are scoped per-user; admins see all
- **Resource Limits**: Docker pids limit (256), memory cap (4G), CPU cap (2), tmpfs (512M)

---

## MITRE ATT&CK Coverage

The platform maps 516 API entries to 53 unique MITRE ATT&CK technique IDs across 11 tactics:

| Tactic | Techniques |
|--------|-----------|
| Execution | T1059, T1059.001, T1059.003, T1106, T1047, T1204, T1559.001 |
| Persistence | T1547.001, T1136.001, T1543.003, T1547.006 |
| Privilege Escalation | T1055, T1055.001, T1055.003, T1055.004, T1055.012, T1055.015, T1134, T1134.001, T1548, T1548.001, T1548.002 |
| Defense Evasion | T1027, T1027.002, T1027.007, T1070, T1070.001, T1070.004, T1036, T1140, T1112, T1480, T1497.001, T1497.003, T1562, T1222.002 |
| Credential Access | T1056.001, T1003, T1003.001, T1003.002, T1003.008 |
| Discovery | T1082, T1083, T1057, T1010, T1012, T1087, T1135, T1518, T1046, T1049, T1016 |
| Collection | T1113, T1123, T1115, T1005 |
| Command and Control | T1071.001, T1071.004, T1105, T1095, T1571, T1572, T1573 |
| Lateral Movement | T1021, T1210 |
| Exfiltration | T1041, T1048 |
| Impact | T1486, T1489, T1490, T1485, T1499, T1529 |

Coverage spans Windows, Linux (POSIX), and macOS malware families.

---

## Logging

The application implements comprehensive logging:

- **Console Output**: RichHandler with colored, formatted output
- **File Logging**: JSON-lines format for machine-parseable logs
- **Log Levels**: DEBUG, INFO, WARNING, ERROR, CRITICAL
- **Logged Events**: Authentication, API access, job lifecycle, Ghidra execution, YARA scans, LLM calls, errors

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
| `tests/test_binary_analysis.py` | 6 | YARA tools, binary analysis utilities |
| `tests/test_yara_tools.py` | 5 | YARA rule fetching and compilation |
| `tests/conftest.py` | — | Shared fixtures: app, client, db, auth users |

---

## Deployment

The application is designed for containerized deployment using Docker Compose.

### Docker Configuration

| Setting | Value | Description |
|---------|-------|-------------|
| Memory Limit | 4G | Maximum container memory |
| Memory Reservation | 1G | Guaranteed minimum memory |
| CPU Limit | 2.0 | Maximum CPU cores |
| PIDs Limit | 256 | Maximum process count (prevents fork bombs) |
| Tmpfs | 512M | Temporary filesystem for /tmp |
| Health Check | 30s interval | HTTP health check on /health endpoint |
| Restart Policy | unless-stopped | Auto-restart on failure |
| Port | 5000 | Exposed web server port |

### Dockerfile

Multi-stage build:
1. **Stage 1 (ghidra-downloader)**: Downloads and unzips Ghidra 12.1
2. **Stage 2 (runtime)**: Python 3.11-slim + system dependencies + Temurin JDK 21 + Ghidra + application code

### Deployment Commands

```bash
# Build and start
docker compose up --build

# Rebuild from scratch (no cache)
docker compose build --no-cache && docker compose up -d

# Stop
docker compose down

# View logs
docker compose logs -f
```

---

## Project Structure

```
malware_pipeline/
├── argus/
│   ├── analyzers/
│   │   ├── static.py              # PE/ELF/Mach-O analysis, strings, hashes
│   │   ├── yara_scanner.py        # YARA rule matching + UPX re-scan
│   │   ├── ghidra.py              # Headless Ghidra integration
│   │   ├── ghidra_worker.py       # Ghidra background worker
│   │   ├── graph.py               # Call graph + VIKOR ranking
│   │   ├── llm.py                 # LLM threat assessment
│   │   ├── chat.py                # Conversational Q&A
│   │   ├── packer_analyzer.py     # Packer detection, UPX decompression
│   │   ├── unpacker.py            # Entropy-based packer detection
│   │   ├── function_namer.py      # LLM function name inference
│   │   └── yara_rule_fetcher.py   # YARA rule fetching
│   ├── web/
│   │   ├── app.py                 # Flask app, routes, job management
│   │   ├── auth.py                # Login/register/role decorators
│   │   └── db.py                  # SQLite database layer
│   ├── reporting/
│   │   ├── report.py              # JSON report generation
│   │   └── pdf_report.py          # PDF export
│   ├── utils/
│   │   ├── json_extractor.py      # JSON extraction utilities
│   │   ├── mitre_cache.py         # MITRE ATT&CK cache
│   │   ├── update_mitre.py        # MITRE data updater
│   │   └── logging_config.py      # JSON-lines + RichHandler logging
│   ├── config.py                  # All configuration + MITRE TTP database
│   ├── pipeline.py                # Pipeline orchestration
│   └── cli.py                     # Command-line interface
├── tests/
│   ├── conftest.py                # Pytest fixtures
│   ├── test_db.py                 # Database tests
│   ├── test_auth.py               # Auth decorator tests
│   ├── test_app_routes.py         # Route + security tests
│   ├── test_chat.py               # Chat/offline analysis tests
│   ├── test_binary_analysis.py    # Binary analysis tests
│   └── test_yara_tools.py         # YARA tools tests
├── yara_rules/                    # YARA rule files
├── output/                        # Reports, uploads, cache (gitignored)
├── data/                          # SQLite DB (gitignored)
├── web.py                         # Gunicorn entrypoint
├── Dockerfile                     # Multi-stage: Ghidra + Python
├── docker-compose.yml             # Container orchestration
├── requirements.txt               # Production dependencies
├── requirements-dev.txt           # Development dependencies
├── .env.example                   # Configuration template
└── .gitignore
```

---

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## License

This project is for internal research and educational use.
