#!/usr/bin/env python3
"""Generate a professional README.docx for the Argus.ai project."""

from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement


def set_cell_border(cell, **kwargs):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement('w:tcBorders')
    for edge in ('top', 'left', 'bottom', 'right'):
        border = OxmlElement(f'w:{edge}')
        border.set(qn('w:val'), 'single')
        border.set(qn('w:sz'), '4')
        border.set(qn('w:color'), '666666')
        tcBorders.append(border)
    tcPr.append(tcBorders)


def shade_cell(cell, color):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:fill'), color)
    tcPr.append(shd)


def add_code_block(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.3)
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    run = p.add_run(text)
    run.font.name = 'Courier New'
    run.font.size = Pt(9.5)
    run.font.color.rgb = RGBColor(0x1a, 0x1a, 0x2e)
    pPr = p._p.get_or_add_pPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:fill'), 'F0F0F0')
    pPr.append(shd)


def add_table(doc, headers, rows):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        shade_cell(cell, '1E3A5F')
        for p in cell.paragraphs:
            for run in p.runs:
                run.font.bold = True
                run.font.size = Pt(10)
                run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        set_cell_border(cell)
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            cell = table.rows[r_idx + 1].cells[c_idx]
            cell.text = str(val)
            for p in cell.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(9.5)
            set_cell_border(cell)
    return table


def build_doc():
    doc = Document()

    style = doc.styles['Normal']
    style.font.name = 'Calibri'
    style.font.size = Pt(11)

    for level in range(1, 4):
        hs = doc.styles[f'Heading {level}']
        hs.font.color.rgb = RGBColor(0x1E, 0x3A, 0x5F)

    # ── Title ──
    title = doc.add_heading('Argus.ai', level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in title.runs:
        run.font.color.rgb = RGBColor(0x1E, 0x3A, 0x5F)
        run.font.size = Pt(36)

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run('Automated Reverse Engineering Intelligence')
    run.font.size = Pt(14)
    run.font.italic = True
    run.font.color.rgb = RGBColor(0x6B, 0x72, 0x80)

    doc.add_paragraph()

    # ── Overview ──
    doc.add_heading('Overview', level=1)
    doc.add_paragraph(
        'Argus.ai is an AI-powered malware reverse engineering and threat intelligence platform '
        'that combines static analysis, YARA scanning, Ghidra-based decompilation, graph analysis '
        'with VIKOR ranking, and LLM-driven threat assessment to produce structured MITRE ATT&CK-mapped '
        'reports. The platform supports PE, ELF, and Mach-O binaries, includes packer detection and '
        'UPX decompression with YARA re-scanning, and provides an interactive web interface with '
        'function call graph visualization, conversational Q&A, and one-click PDF export.'
    )

    # ── Features ──
    doc.add_heading('Features', level=1)
    features = [
        ('Static Analysis', 'PE structure, imports, exports, sections, entropy, strings, hashes (MD5/SHA1/SHA256/imphash). Supports PE, ELF, and Mach-O formats.'),
        ('YARA Scanning', 'Custom + community rules with compiled rule caching for fast scans. Automatic re-scan of UPX-decompressed binaries.'),
        ('Ghidra Decompilation', 'Automated headless Ghidra 12.1 analysis with function recovery, decompilation, and BFS mode for large binaries.'),
        ('Graph Analysis (VIKOR)', 'Call graph construction with VIKOR multi-criteria ranking to identify critical functions. SCC detection/collapse and topological sorting.'),
        ('LLM Reporting', 'AI-powered threat assessment with MITRE ATT&CK mapping, capability inference, malware family identification, and function naming.'),
        ('Packer Detection', 'Entropy analysis and signature-based packing detection (UPX, Themida, VMProtect, ASPack). UPX decompression with automatic re-analysis.'),
        ('Interactive Chat', 'Query analysis results conversationally with offline rule-based or LLM-powered responses.'),
        ('Multi-User Auth', 'Role-based access control (analyst/admin) with SQLite-backed user management and scrypt password hashing.'),
        ('Job Persistence', 'Analysis jobs persist across server restarts with automatic stale job recovery and queue position tracking.'),
        ('PDF Reports', 'One-click PDF export of full analysis reports with MITRE ATT&CK mapping and IOC details.'),
        ('Docker Ready', 'Multi-stage Dockerfile with Ghidra 12.1 and JDK 21 pre-installed. Resource limits, health checks, and tmpfs configured.'),
    ]
    for name, desc in features:
        p = doc.add_paragraph(style='List Bullet')
        run = p.add_run(f'{name} — ')
        run.font.bold = True
        p.add_run(desc)

    # ── Architecture ──
    doc.add_heading('Architecture', level=1)
    doc.add_paragraph('The pipeline processes each sample through the following stages:')

    add_code_block(doc,
        'Upload --> Static Analysis --> YARA Scan --> Ghidra Decompilation\n'
        '                                                  |\n'
        '                                                  v\n'
        '         LLM Report <-- Graph Analysis (VIKOR) <--+\n'
        '              |\n'
        '              v\n'
        '         JSON Report --> Dashboard --> PDF Export / Chat'
    )

    doc.add_paragraph()
    doc.add_heading('Pipeline Stages', level=2)
    add_table(doc,
        ['Stage', 'Module', 'Description'],
        [
            ['Static', 'argus/analyzers/static.py', 'PE/ELF/Mach-O parsing, imports, strings, entropy, hashes'],
            ['YARA', 'argus/analyzers/yara_scanner.py', 'Rule matching with compiled cache + UPX re-scan'],
            ['Ghidra', 'argus/analyzers/ghidra.py', 'Headless decompilation and function analysis'],
            ['Graph', 'argus/analyzers/graph.py', 'Call graph + VIKOR ranking, SCC collapse, topo sort'],
            ['Packer', 'argus/analyzers/packer_analyzer.py', 'Packing/virtualization detection, UPX decompression'],
            ['Unpacker', 'argus/analyzers/unpacker.py', 'Entropy-based packer detection'],
            ['LLM', 'argus/analyzers/llm.py', 'AI threat assessment and ATT&CK mapping'],
            ['Chat', 'argus/analyzers/chat.py', 'Conversational Q&A about analysis results'],
            ['Report', 'argus/reporting/report.py', 'JSON report generation and PDF export'],
        ]
    )

    # ── Prerequisites ──
    doc.add_heading('Prerequisites', level=1)
    for item in [
        'Python 3.10+',
        'Java 21 (JDK required by Ghidra 12.1)',
        'Ghidra 12.1 (optional — analysis works without it, but decompilation is skipped)',
        'LLM API access (optional — falls back to offline rule-based analysis)',
        'Docker and Docker Compose (for containerized deployment)',
    ]:
        doc.add_paragraph(item, style='List Bullet')

    # ── Quick Start (Docker) ──
    doc.add_heading('Quick Start (Docker)', level=1)
    add_code_block(doc,
        '# Clone\n'
        'git clone <repo-url> && cd malware_pipeline\n\n'
        '# Configure\n'
        'cp .env.example .env\n'
        '# Edit .env -- set FLASK_SECRET_KEY, ADMIN_PASSWORD, GLM_API_KEY\n\n'
        '# Build & run\n'
        'docker compose up --build\n\n'
        '# Access\n'
        '# http://localhost:5000\n'
        '# Login with ADMIN_USERNAME / ADMIN_PASSWORD from .env'
    )

    # ── Manual Installation ──
    doc.add_heading('Manual Installation', level=1)
    add_code_block(doc,
        '# Clone\n'
        'git clone <repo-url> && cd malware_pipeline\n\n'
        '# Virtual environment\n'
        'python3 -m venv venv\n'
        'source venv/bin/activate\n\n'
        '# Install dependencies\n'
        'pip install -r requirements.txt\n\n'
        '# Configure\n'
        'cp .env.example .env\n'
        '# Edit .env -- set FLASK_SECRET_KEY, ADMIN_PASSWORD, GLM_API_KEY\n\n'
        '# (Optional) Install Ghidra\n'
        '# Download Ghidra 12.1 from: https://github.com/NationalSecurityAgency/ghidra/releases\n'
        '# Unzip and set GHIDRA_INSTALL_DIR in .env\n\n'
        '# Run\n'
        'python web.py\n'
        '# or: gunicorn -w 4 -b 0.0.0.0:5000 web:app'
    )

    # ── Configuration ──
    doc.add_heading('Configuration', level=1)
    doc.add_paragraph('All configuration is via environment variables (or .env file):')
    add_table(doc,
        ['Variable', 'Default', 'Description'],
        [
            ['GLM_API_KEY', '(empty)', 'LLM API key. If empty, falls back to offline analysis'],
            ['LLM_BASE_URL', 'https://api.ai.oac/v1', 'LLM API endpoint'],
            ['LLM_MODEL', 'Basic_no_think', 'Model for analysis reports'],
            ['CHAT_MODEL', 'Basic_no_think', 'Model for chat responses'],
            ['LLM_VERIFY_SSL', 'true', 'Verify SSL certificates for LLM API calls'],
            ['LLM_MAX_CHARS', '20000', 'Max chars sent to LLM per request'],
            ['FLASK_SECRET_KEY', '(empty)', 'Flask session secret. Must be set'],
            ['ADMIN_USERNAME', 'admin', 'Default admin username (created on first startup)'],
            ['ADMIN_PASSWORD', '(empty)', 'Default admin password. If empty, no admin is created'],
            ['GHIDRA_INSTALL_DIR', '~/Downloads/ghidra_12.1_PUBLIC', 'Path to Ghidra installation'],
            ['GHIDRA_ENABLED', 'auto', 'auto/true/false -- control Ghidra analysis'],
            ['LARGE_FILE_THRESHOLD', '50', 'File size (MB) above which large-file mode activates'],
            ['LARGE_FILE_GHIDRA_TIMEOUT', '1800', 'Ghidra timeout for large files (seconds)'],
            ['LARGE_FILE_MAX_FUNCTIONS', '5000', 'Max functions to decompile in large-file mode'],
            ['LARGE_FILE_BFS_BASE_DEPTH', '2', 'BFS traversal base depth for large files'],
            ['LARGE_FILE_BFS_MAX_DEPTH', '5', 'BFS traversal max depth for large files'],
            ['LARGE_FILE_ENTROPY_GATE', '7.2', 'Entropy threshold to skip Ghidra (likely custom packer)'],
            ['LARGE_FILE_CONCURRENCY', '1', 'Concurrency for large file Ghidra analysis'],
            ['MAX_CONCURRENT_JOBS', '2', 'Maximum concurrent analysis jobs'],
            ['PIPELINE_PARALLEL', 'true', 'Run pipeline stages in parallel where possible'],
            ['PIPELINE_MAX_WORKERS', '4', 'Max parallel workers for pipeline stages'],
            ['FUNCTION_COUNT_THRESHOLD', '500', 'Function count above which LLM naming is batched'],
            ['STRING_EXTRACT_MAX', '50000', 'Maximum strings to extract'],
        ]
    )

    # ── Usage ──
    doc.add_heading('Usage', level=1)

    doc.add_heading('Web Interface', level=2)
    for step in [
        'Navigate to http://localhost:5000',
        'Log in with your credentials (or register a new analyst account)',
        'Upload a sample via the Analyze page',
        'Monitor progress on the Dashboard with real-time job status',
        'View the full report with MITRE ATT&CK mapping, IOCs, YARA results, and function call graph',
        'Export PDF report or chat about findings conversationally',
    ]:
        doc.add_paragraph(step, style='List Number')

    doc.add_heading('CLI', level=2)
    add_code_block(doc,
        '# Run analysis on a single file\n'
        'python -m argus.cli analyze sample.exe\n\n'
        '# Skip specific stages\n'
        'python -m argus.cli analyze sample.exe --skip-ghidra --skip-llm'
    )

    doc.add_heading('API Endpoints', level=2)
    add_table(doc,
        ['Method', 'Path', 'Auth', 'Description'],
        [
            ['GET', '/health', 'None', 'Health check'],
            ['GET', '/', 'User', 'Dashboard with job history'],
            ['GET', '/analyze', 'User', 'Upload page'],
            ['POST', '/api/analyze', 'User', 'Submit file for analysis'],
            ['GET', '/api/job/<job_id>', 'User', 'Job status (in-memory + DB fallback)'],
            ['POST', '/api/job/<job_id>/cancel', 'User', 'Cancel a running job'],
            ['POST', '/api/job/<job_id>/pause', 'User', 'Pause a running job'],
            ['POST', '/api/job/<job_id>/resume', 'User', 'Resume a paused job'],
            ['GET', '/reports', 'User', 'List analysis reports'],
            ['GET', '/report/<filename>', 'User', 'View analysis report'],
            ['GET', '/report/<filename>/download/json', 'User', 'Download JSON report'],
            ['GET', '/report/<filename>/download/pdf', 'User', 'Download PDF report'],
            ['POST', '/api/chat', 'User', 'Chat about a report'],
            ['GET', '/api/graph/<filename>', 'User', 'Get call graph data'],
            ['GET', '/api/graph/<filename>/node/<node_id>', 'User', 'Get function decompiled code'],
            ['GET', '/yara', 'User', 'View YARA rules'],
            ['GET', '/settings', 'User', 'View settings'],
            ['GET', '/admin/users', 'Admin', 'User management'],
            ['POST', '/admin/users/<id>/delete', 'Admin', 'Delete a user'],
            ['POST', '/admin/users/<id>/role', 'Admin', 'Change user role'],
            ['GET', '/login', 'None', 'Login page'],
            ['POST', '/login', 'None', 'Authenticate'],
            ['GET', '/register', 'None', 'Registration page'],
            ['POST', '/register', 'None', 'Register new analyst'],
            ['POST', '/logout', 'User', 'Logout'],
        ]
    )

    # ── Testing ──
    doc.add_heading('Testing', level=1)
    add_code_block(doc,
        '# Install dev dependencies\n'
        'pip install -r requirements-dev.txt\n\n'
        '# Run tests\n'
        'python -m pytest tests/ -v\n\n'
        '# With coverage\n'
        'python -m pytest tests/ -v --cov=argus'
    )
    doc.add_paragraph()
    add_table(doc,
        ['File', 'Tests', 'Coverage'],
        [
            ['tests/test_db.py', '30', 'User CRUD, reports, chat history, jobs, default admin'],
            ['tests/test_auth.py', '8', 'Login required, admin required, session management'],
            ['tests/test_app_routes.py', '20', 'Public/protected routes, admin routes, path traversal, job fallback'],
            ['tests/test_chat.py', '25', 'Offline Q&A, context building, message construction, DB persistence'],
            ['tests/test_binary_analysis.py', '6', 'YARA tools, binary analysis utilities'],
            ['tests/test_yara_tools.py', '5', 'YARA rule fetching and compilation'],
            ['tests/conftest.py', '-', 'Shared fixtures: app, client, db, auth users'],
        ]
    )

    # ── Security ──
    doc.add_heading('Security', level=1)
    for item in [
        ('Authentication', 'All routes protected with @login_required; admin routes with @admin_required'),
        ('Password Hashing', 'Werkzeug generate_password_hash with scrypt'),
        ('Session Security', 'FLASK_SECRET_KEY required; SESSION_COOKIE_HTTPONLY=True'),
        ('Path Traversal Protection', 'All report routes validate filenames against .. and absolute paths'),
        ('No Hardcoded Secrets', 'All credentials via environment variables'),
        ('SSL Verification', 'LLM_VERIFY_SSL controls TLS verification across all HTTP clients'),
        ('User Isolation', 'Reports and chat history are scoped per-user; admins see all'),
        ('Resource Limits', 'Docker pids limit (256), memory cap (4G), CPU cap (2), tmpfs (512M)'),
    ]:
        p = doc.add_paragraph(style='List Bullet')
        run = p.add_run(f'{item[0]}: ')
        run.font.bold = True
        p.add_run(item[1])

    # ── Project Structure ──
    doc.add_heading('Project Structure', level=1)
    add_code_block(doc,
        'malware_pipeline/\n'
        '|-- argus/\n'
        '|   |-- analyzers/\n'
        '|   |   |-- static.py            # PE/ELF/Mach-O analysis, strings, hashes\n'
        '|   |   |-- yara_scanner.py       # YARA rule matching + UPX re-scan\n'
        '|   |   |-- ghidra.py             # Headless Ghidra integration\n'
        '|   |   |-- ghidra_worker.py      # Ghidra background worker\n'
        '|   |   |-- graph.py              # Call graph + VIKOR ranking\n'
        '|   |   |-- llm.py                # LLM threat assessment\n'
        '|   |   |-- chat.py               # Conversational Q&A\n'
        '|   |   |-- packer_analyzer.py    # Packer detection, UPX decompression\n'
        '|   |   |-- unpacker.py           # Entropy-based packer detection\n'
        '|   |   |-- function_namer.py     # LLM function name inference\n'
        '|   |   `-- yara_rule_fetcher.py\n'
        '|   |-- web/\n'
        '|   |   |-- app.py                # Flask app, routes, job management\n'
        '|   |   |-- auth.py               # Login/register/role decorators\n'
        '|   |   `-- db.py                 # SQLite database layer\n'
        '|   |-- reporting/\n'
        '|   |   |-- report.py             # JSON report generation\n'
        '|   |   `-- pdf_report.py         # PDF export\n'
        '|   |-- utils/\n'
        '|   |   |-- json_extractor.py\n'
        '|   |   |-- mitre_cache.py\n'
        '|   |   |-- update_mitre.py\n'
        '|   |   `-- logging_config.py     # JSON-lines file + RichHandler console\n'
        '|   |-- config.py                 # All configuration + MITRE TTP database\n'
        '|   |-- pipeline.py               # Pipeline orchestration\n'
        '|   `-- cli.py                    # Command-line interface\n'
        '|-- tests/\n'
        '|   |-- conftest.py               # Pytest fixtures\n'
        '|   |-- test_db.py                # Database tests\n'
        '|   |-- test_auth.py              # Auth decorator tests\n'
        '|   |-- test_app_routes.py        # Route + security tests\n'
        '|   |-- test_chat.py              # Chat/offline analysis tests\n'
        '|   |-- test_binary_analysis.py   # Binary analysis tests\n'
        '|   `-- test_yara_tools.py        # YARA tools tests\n'
        '|-- yara_rules/                   # YARA rule files\n'
        '|-- output/                       # Reports, uploads, cache (gitignored)\n'
        '|-- data/                         # SQLite DB (gitignored)\n'
        '|-- web.py                        # Gunicorn entrypoint\n'
        '|-- Dockerfile                    # Multi-stage: Ghidra + Python\n'
        '|-- docker-compose.yml            # Container orchestration\n'
        '|-- requirements.txt              # Production dependencies\n'
        '|-- requirements-dev.txt          # Development dependencies\n'
        '|-- .env.example                  # Configuration template\n'
        '`-- .gitignore'
    )

    # ── Tech Stack ──
    doc.add_heading('Tech Stack', level=1)
    add_table(doc,
        ['Category', 'Technology'],
        [
            ['Backend', 'Python 3.11, Flask 3.0, Gunicorn'],
            ['Reverse Engineering', 'Ghidra 12.1, pyghidra'],
            ['Static Analysis', 'pefile, LIEF, python-magic'],
            ['Graph Analysis', 'NetworkX, NumPy (VIKOR multi-criteria ranking)'],
            ['YARA', 'yara-python with compiled rule caching'],
            ['LLM', 'OpenAI-compatible API (GLM/OpenAI)'],
            ['Frontend', 'Jinja2 templates, vis.js network graph, vanilla JS'],
            ['Database', 'SQLite (users, reports, jobs, chat history)'],
            ['PDF', 'fpdf2'],
            ['Deployment', 'Docker, Docker Compose'],
            ['Java', 'Eclipse Temurin JDK 21'],
            ['Logging', 'RichHandler (console) + JSON-lines (file)'],
        ]
    )

    # ── MITRE ATT&CK Coverage ──
    doc.add_heading('MITRE ATT&CK Coverage', level=1)
    doc.add_paragraph(
        'The platform maps 516 API entries to 53 unique MITRE ATT&CK technique IDs across 11 tactics. '
        'The API-to-TTP mapping covers Windows, Linux (POSIX), and macOS malware families, including:'
    )
    for item in [
        'Execution (T1059, T1106, T1047, T1204, T1559.001)',
        'Persistence (T1547.001, T1136.001, T1543.003)',
        'Privilege Escalation (T1055, T1134, T1548)',
        'Defense Evasion (T1027, T1070, T1036, T1140, T1112, T1480, T1497)',
        'Credential Access (T1056.001, T1003)',
        'Discovery (T1082, T1083, T1057, T1010, T1012, T1087)',
        'Collection (T1113, T1123, T1115, T1005)',
        'Command and Control (T1071, T1105, T1095, T1571, T1572, T1573)',
        'Lateral Movement (T1021, T1210)',
        'Exfiltration (T1041, T1048)',
        'Impact (T1486, T1489, T1490, T1485, T1499)',
    ]:
        doc.add_paragraph(item, style='List Bullet')

    # ── Docker Configuration ──
    doc.add_heading('Docker Configuration', level=1)
    doc.add_paragraph('The docker-compose.yml defines the following resource limits and configuration:')
    add_table(doc,
        ['Setting', 'Value', 'Description'],
        [
            ['Memory Limit', '4G', 'Maximum container memory'],
            ['Memory Reservation', '1G', 'Guaranteed minimum memory'],
            ['CPU Limit', '2.0', 'Maximum CPU cores'],
            ['PIDs Limit', '256', 'Maximum process count (prevents fork bombs)'],
            ['Tmpfs', '512M', 'Temporary filesystem for /tmp'],
            ['Health Check', '30s interval', 'HTTP health check on /health endpoint'],
            ['Restart Policy', 'unless-stopped', 'Auto-restart on failure'],
            ['Port', '5000', 'Exposed web server port'],
        ]
    )

    # ── License ──
    doc.add_heading('License', level=1)
    doc.add_paragraph('This project is for internal research and educational use.')

    # ── Footer ──
    doc.add_paragraph()
    footer_p = doc.add_paragraph()
    footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = footer_p.add_run('Argus.ai v2.0 | Generated by generate_readme_docx.py')
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x9C, 0xA3, 0xAF)

    output_path = '/home/ubuntu/Harshita/malware_pipeline/README.docx'
    doc.save(output_path)
    print(f'Saved: {output_path}')


if __name__ == '__main__':
    build_doc()
