import atexit
import json
import logging
import multiprocessing
import os
import secrets
import threading
import time
import uuid
import httpx
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash, session, abort

from argus.config import (
    OUTPUT_DIR, YARA_RULES_DIR, LLM_API_KEY, LLM_BASE_URL, LLM_MODEL,
    GHIDRA_INSTALL_DIR, LARGE_FILE_THRESHOLD, LARGE_FILE_ENTROPY_GATE,
    LARGE_FILE_CONCURRENCY, LARGE_FILE_GHIDRA_TIMEOUT,
    MAX_CONCURRENT_JOBS,
    PIPELINE_PARALLEL, PIPELINE_MAX_WORKERS, LLM_VERIFY_SSL,
    SECRET_KEY, DB_PATH,
)
from argus.analyzers.static import run_static_analysis, KNOWN_LEGITIMATE_COMPANIES
from argus.analyzers.yara_scanner import run_yara_scan, merge_yara_results
from argus.analyzers.unpacker import is_packed
from argus.analyzers.ghidra import run_ghidra_extraction
from argus.analyzers.graph import process_ghidra_json
from argus.analyzers.function_namer import name_functions
from argus.analyzers.llm import generate_full_report
from argus.analyzers.packer_analyzer import (
    analyze_packed_binary, xor_brute_force, identify_packer, _offline_packer_analysis,
)
from argus.analyzers.chat import chat_about_report, clear_chat_history
from argus.reporting.report import generate_final_report
from argus.reporting.pdf_report import generate_pdf_report
from argus.web.db import (
    init_db, verify_user, create_user, get_all_users, delete_user,
    get_reports_for_user, get_reports_with_metadata, get_report_owner, add_report, delete_report_record,
    create_job, update_job, get_job, get_jobs_for_user, mark_stale_jobs_interrupted,
    import_legacy_reports, update_password,
    get_active_jobs_for_user, get_queue_position,
)
from argus.web.auth import (
    login_user, logout_user, current_user, login_required, admin_required,
)

logger = logging.getLogger(__name__)

class JobCancelledError(Exception):
    pass


def _check_job_control(job_id, jobs):
    job = jobs.get(job_id)
    if not job:
        raise JobCancelledError('Job not found')
    if job.get('cancel_event') and job['cancel_event'].is_set():
        raise JobCancelledError('Analysis stopped by user')
    pause_event = job.get('pause_event')
    if pause_event and not pause_event.is_set():
        jobs[job_id]['step'] = jobs[job_id].get('step', '') + ' (Paused)'
        pause_event.wait()
        jobs[job_id]['step'] = jobs[job_id]['step'].replace(' (Paused)', '')


def _run_with_cancel(func, cancel_event, *args, poll_interval=0.5, timeout=300, **kwargs):
    result_holder = {}
    exc_holder = {}

    def _worker():
        try:
            result_holder['result'] = func(*args, **kwargs)
        except Exception as e:
            exc_holder['exc'] = e

    import threading as _threading
    import time as _time
    t = _threading.Thread(target=_worker, daemon=True)
    t.start()

    start = _time.monotonic()
    while t.is_alive():
        t.join(timeout=poll_interval)
        if cancel_event and cancel_event.is_set():
            raise JobCancelledError('Analysis stopped by user')
        if _time.monotonic() - start > timeout:
            raise TimeoutError(f'{func.__name__} timed out after {timeout}s')

    if exc_holder:
        raise exc_holder['exc']
    return result_holder.get('result')


def _run_in_process(process_pool, func, cancel_event, *args, **kwargs):
    if process_pool is None:
        return _run_with_cancel(func, cancel_event, *args, **kwargs)
    future = process_pool.submit(func, *args, **kwargs)
    while True:
        try:
            return future.result(timeout=2)
        except FuturesTimeoutError:
            if cancel_event and cancel_event.is_set():
                future.cancel()
                raise JobCancelledError('Analysis stopped by user')


def _extract_report_metadata(data):
    raw_conf = data.get('family_match_confidence', '0%')
    conf_map = {'High': '90%', 'Medium': '50%', 'Low': '20%'}
    normalized_conf = conf_map.get(raw_conf, raw_conf) if not raw_conf.strip().endswith('%') else raw_conf
    return {
        'malware_family': data.get('malware_family', 'Unknown'),
        'family_match_confidence': normalized_conf,
        'obfuscation_detected': data.get('obfuscation_detected', 'No'),
        'ghidra_available': data.get('ghidra_analysis', {}).get('available', False),
        'ttps_count': len(data.get('ttps', [])),
        'is_benign': data.get('is_benign', False),
        'analysis_confidence': data.get('analysis_confidence', 'full'),
        'generated_at': data.get('report_metadata', {}).get('generated_at'),
    }


def create_app():
    app = Flask(__name__,
                template_folder=os.path.join(os.path.dirname(__file__), 'templates'),
                static_folder=os.path.join(os.path.dirname(__file__), 'static'))
    app.config["APP_NAME"]    = "Argus.ai"
    app.config["APP_TAGLINE"] = "Automated Reverse Engineering Intelligence"

    app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024
    app.config['UPLOAD_FOLDER'] = str(OUTPUT_DIR / 'uploads')
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

    app.config['SECRET_KEY'] = SECRET_KEY or secrets.token_hex(32)
    app.permanent_session_lifetime = timedelta(hours=12)

    init_db()
    mark_stale_jobs_interrupted()
    import_legacy_reports(OUTPUT_DIR / 'reports')

    analysis_jobs = {}
    large_file_semaphore = threading.Semaphore(LARGE_FILE_CONCURRENCY)
    job_semaphore = threading.Semaphore(MAX_CONCURRENT_JOBS)
    if os.environ.get('ARGUS_TESTING'):
        process_pool = None
    else:
        process_pool = ProcessPoolExecutor(
            max_workers=min(4, max(1, (os.cpu_count() or 2) - 1)),
            mp_context=multiprocessing.get_context('fork'),
        )
        atexit.register(lambda: process_pool.shutdown(wait=False))

    @app.context_processor
    def inject_globals():
        return {
            'llm_configured': bool(LLM_API_KEY),
            'ghidra_configured': bool(os.path.exists(GHIDRA_INSTALL_DIR)),
            'current_user': current_user(),
        }

    @app.route('/health')
    def health():
        return jsonify({'status': 'ok'})

    @app.route('/login', methods=['GET', 'POST'])
    def login_page():
        if session.get('user_id'):
            return redirect(url_for('dashboard'))
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            user = verify_user(username, password)
            if user:
                login_user(user)
                return redirect(url_for('dashboard'))
            flash('Invalid username or password', 'error')
        return render_template('login.html')

    @app.route('/register', methods=['GET', 'POST'])
    def register_page():
        if session.get('user_id'):
            return redirect(url_for('dashboard'))
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            confirm = request.form.get('confirm_password', '')
            if password != confirm:
                flash('Passwords do not match', 'error')
            elif len(username) < 3:
                flash('Username must be at least 3 characters', 'error')
            elif len(password) < 6:
                flash('Password must be at least 6 characters', 'error')
            elif create_user(username, password):
                flash('Account created. Please sign in.', 'info')
                return redirect(url_for('login_page'))
            else:
                flash('Username already exists', 'error')
        return render_template('register.html')

    @app.route('/logout', methods=['POST'])
    def logout_page():
        logout_user()
        return redirect(url_for('login_page'))

    @app.route('/admin/users', methods=['GET', 'POST'])
    @admin_required
    def admin_users():
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            role = request.form.get('role', 'analyst')
            if role not in ('admin', 'analyst'):
                role = 'analyst'
            if len(username) < 3:
                flash('Username must be at least 3 characters', 'error')
            elif len(password) < 6:
                flash('Password must be at least 6 characters', 'error')
            elif create_user(username, password, role):
                flash(f'User "{username}" created', 'info')
            else:
                flash('Username already exists', 'error')
            return redirect(url_for('admin_users'))
        users = get_all_users()
        return render_template('admin_users.html', users=users)

    @app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
    @admin_required
    def admin_delete_user(user_id):
        cu = current_user()
        if cu and cu['id'] == user_id:
            flash('Cannot delete your own account', 'error')
            return redirect(url_for('admin_users'))
        delete_user(user_id)
        flash('User deleted', 'info')
        return redirect(url_for('admin_users'))

    @app.route('/admin/users/<int:user_id>/reset-password', methods=['POST'])
    @admin_required
    def admin_reset_password(user_id):
        new_password = request.form.get('password', '')
        if len(new_password) < 6:
            flash('Password must be at least 6 characters', 'error')
            return redirect(url_for('admin_users'))
        update_password(user_id, new_password)
        flash('Password updated', 'info')
        return redirect(url_for('admin_users'))

    @app.route('/')
    @login_required
    def dashboard():
        cu = current_user()
        reports = []
        total_analyzed = 0

        if cu:
            db_reports = get_reports_with_metadata(cu['id'], include_admin=(cu['role'] == 'admin'))
            for r in db_reports:
                reports.append({
                    'filename': r['filename'],
                    'sha256': r.get('sha256') or 'N/A',
                    'file_name': r.get('original_filename') or 'N/A',
                    'malware_family': r.get('malware_family') or 'Unknown',
                    'family_match_confidence': r.get('family_match_confidence') or '0%',
                    'obfuscation_detected': r.get('obfuscation_detected') or 'No',
                    'ghidra_available': bool(r.get('ghidra_available')),
                    'ttps_count': r.get('ttps_count') or 0,
                    'is_benign': bool(r.get('is_benign')),
                    'analysis_confidence': r.get('analysis_confidence') or 'full',
                    'generated_at': r.get('generated_at') or 'N/A',
                })
            total_analyzed = len(reports)

        yara_rules = []
        if YARA_RULES_DIR.exists():
            for f in YARA_RULES_DIR.glob('*.yar'):
                yara_rules.append({'name': f.name, 'path': str(f), 'size': f.stat().st_size})

        safe_jobs = {
            jid: {k: v for k, v in job.items() if not isinstance(v, threading.Event)}
            for jid, job in analysis_jobs.items()
            if cu and (job.get('user_id') == cu['id'] or cu['role'] == 'admin')
        }

        try:
            db_jobs = get_jobs_for_user(cu['id'], include_admin=(cu['role'] == 'admin'), limit=20)
            for dj in db_jobs:
                jid = dj['job_id']
                if jid not in safe_jobs:
                    safe_jobs[jid] = dj
        except Exception:
            pass

        return render_template('dashboard.html', reports=reports, yara_rules=yara_rules, jobs=safe_jobs, ghidra_configured=os.path.exists(GHIDRA_INSTALL_DIR), total_analyzed=total_analyzed)

    @app.route('/api/reports/delete', methods=['POST'])
    @login_required
    def delete_reports():
        data = request.get_json()
        filenames = data.get('filenames', []) if data else []
        if not filenames:
            return jsonify({'error': 'No files specified'}), 400

        cu = current_user()
        reports_dir = OUTPUT_DIR / 'reports'
        deleted = []
        for name in filenames:
            safe_name = Path(name).name
            if safe_name != name:
                continue
            target = reports_dir / safe_name
            if not target.exists() or not target.is_file() or target.suffix != '.json':
                continue
            owner = get_report_owner(safe_name)
            if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
                continue
            target.unlink()
            delete_report_record(safe_name)
            txt_target = reports_dir / safe_name.replace('.json', '.txt')
            if txt_target.exists():
                txt_target.unlink()
            deleted.append(safe_name)

        return jsonify({'deleted': deleted})

    @app.route('/analyze', methods=['GET', 'POST'])
    @login_required
    def analyze_page():
        cu = current_user()
        if request.method == 'GET':
            return render_template('analyze.html', ghidra_configured=os.path.exists(GHIDRA_INSTALL_DIR))

        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400

        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400

        job_id = str(uuid.uuid4())[:8]
        original_filename = file.filename
        _, ext = os.path.splitext(original_filename)
        safe_filename = f"{job_id}{ext}" if ext else f"{job_id}_{original_filename}"
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], safe_filename)
        file.save(upload_path)

        file_size_mb = os.path.getsize(upload_path) / (1024 * 1024)
        is_large_file = file_size_mb >= LARGE_FILE_THRESHOLD

        skip_ghidra = request.form.get('skip_ghidra') == 'true'
        skip_llm = request.form.get('skip_llm') == 'true'

        cancel_event = threading.Event()
        pause_event = threading.Event()
        pause_event.set()
        # NOTE: job_type is in-memory only to avoid a schema migration.
        # If we need to query/filter by job type in the DB later, add a
        # job_type TEXT column to the jobs table.
        analysis_jobs[job_id] = {
            'status': 'queued',
            'job_type': 'full',
            'file': original_filename,
            'filename': original_filename,
            'progress': 0,
            'step': 'Queued...',
            'started': datetime.now().isoformat(),
            'report_path': None,
            'error': None,
            'is_large_file': is_large_file,
            'cancel_event': cancel_event,
            'pause_event': pause_event,
            'user_id': cu['id'] if cu else None,
        }

        try:
            create_job(job_id, cu['id'] if cu else 0, original_filename, is_large_file=is_large_file)
        except Exception as e:
            logger.warning("Failed to persist job to DB: %s", e)

        thread = threading.Thread(target=_run_analysis_with_queue, args=(
            job_id, upload_path, skip_ghidra, skip_llm, analysis_jobs,
            is_large_file, job_semaphore, large_file_semaphore,
            original_filename, process_pool, 'full',
        ))
        thread.daemon = True
        thread.start()

        return jsonify({'job_id': job_id, 'file': file.filename})

    @app.route('/api/job/<job_id>')
    @login_required
    def job_status(job_id):
        cu = current_user()
        job = analysis_jobs.get(job_id)
        if not job:
            db_job = get_job(job_id)
            if not db_job:
                return jsonify({'error': 'Job not found'}), 404
            if db_job.get('user_id') != cu['id'] and cu['role'] != 'admin':
                return jsonify({'error': 'Job not found'}), 404
            db_job['job_type'] = 'full'
            return jsonify(db_job)
        if job.get('user_id') != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Job not found'}), 404
        safe = {k: v for k, v in job.items() if not isinstance(v, threading.Event)}
        safe['job_id'] = job_id
        if safe.get('status') == 'queued' and safe.get('started'):
            try:
                safe['queue_position'] = get_queue_position(job_id, safe['started'], cu['id'])
            except Exception:
                pass
        return jsonify(safe)

    @app.route('/api/job/<job_id>/stop', methods=['POST'])
    @login_required
    def stop_job(job_id):
        cu = current_user()
        job = analysis_jobs.get(job_id)
        if not job:
            return jsonify({'error': 'Job not found'}), 404
        if job.get('user_id') != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Job not found'}), 404
        if job['status'] not in ('running', 'paused', 'queued'):
            return jsonify({'error': 'Job is not running'}), 400
        job['cancel_event'].set()
        job['pause_event'].set()
        job['status'] = 'stopping'
        try:
            update_job(job_id, status='stopping', step='Stopping...')
        except Exception:
            pass
        return jsonify({'status': 'stopping'})

    @app.route('/api/job/<job_id>/pause', methods=['POST'])
    @login_required
    def pause_job(job_id):
        cu = current_user()
        job = analysis_jobs.get(job_id)
        if not job:
            return jsonify({'error': 'Job not found'}), 404
        if job.get('user_id') != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Job not found'}), 404
        if job['status'] != 'running':
            return jsonify({'error': 'Job is not running'}), 400
        job['pause_event'].clear()
        job['status'] = 'paused'
        return jsonify({'status': 'paused'})

    @app.route('/api/job/<job_id>/resume', methods=['POST'])
    @login_required
    def resume_job(job_id):
        cu = current_user()
        job = analysis_jobs.get(job_id)
        if not job:
            return jsonify({'error': 'Job not found'}), 404
        if job.get('user_id') != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Job not found'}), 404
        if job['status'] != 'paused':
            return jsonify({'error': 'Job is not paused'}), 400
        job['pause_event'].set()
        job['status'] = 'running'
        return jsonify({'status': 'running'})

    @app.route('/api/jobs/recent')
    @login_required
    def recent_jobs():
        cu = current_user()
        limit = request.args.get('limit', 5, type=int)
        limit = min(max(limit, 1), 20)
        try:
            db_jobs = get_jobs_for_user(cu['id'], include_admin=(cu['role'] == 'admin'), limit=limit)
        except Exception:
            db_jobs = []
        result = []
        for dj in db_jobs:
            jid = dj['job_id']
            live = analysis_jobs.get(jid)
            if live:
                safe = {k: v for k, v in live.items() if not isinstance(v, threading.Event)}
                safe['job_id'] = jid
                safe['job_type'] = live.get('job_type', 'full')
                result.append(safe)
            else:
                dj['job_type'] = 'full'
                result.append(dj)
        return jsonify(result)

    @app.route('/api/jobs/active')
    @login_required
    def active_jobs():
        cu = current_user()
        try:
            active = get_active_jobs_for_user(cu['id'], include_admin=(cu['role'] == 'admin'))
        except Exception:
            active = []
        jobs_out = []
        for aj in active:
            jid = aj['job_id']
            live = analysis_jobs.get(jid)
            if live:
                safe = {k: v for k, v in live.items() if not isinstance(v, threading.Event)}
                safe['job_id'] = jid
                safe['job_type'] = live.get('job_type', 'full')
                jobs_out.append(safe)
            else:
                aj['job_type'] = 'full'
                jobs_out.append(aj)
        return jsonify({'count': len(jobs_out), 'jobs': jobs_out})

    @app.route('/api/quick_scan_result/<job_id>')
    @login_required
    def quick_scan_result(job_id):
        cu = current_user()
        job = analysis_jobs.get(job_id)
        if job:
            if job.get('user_id') != cu['id'] and cu['role'] != 'admin':
                return jsonify({'error': 'Job not found'}), 404
            if job.get('status') != 'completed':
                return jsonify({'error': 'Quick scan not complete'}), 400
            return jsonify(job.get('quick_scan_result', {}))
        quick_path = OUTPUT_DIR / 'quick_scans' / f'{job_id}.json'
        if not quick_path.exists():
            return jsonify({'error': 'Not found'}), 404
        with open(quick_path) as f:
            return jsonify(json.load(f))

    @app.route('/report/<filename>')
    @login_required
    def view_report(filename):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            abort(404)
        reports_dir = OUTPUT_DIR / 'reports'
        json_path = (reports_dir / safe_name).resolve()
        if not str(json_path).startswith(str(reports_dir.resolve())):
            abort(404)
        if not json_path.exists():
            return redirect(url_for('dashboard'))

        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            abort(403)

        with open(json_path) as f:
            report = json.load(f)

        return render_template('report.html', report=report, filename=safe_name)

    @app.route('/report/<filename>/download/<fmt>')
    @login_required
    def download_report(filename, fmt):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            abort(404)
        reports_dir = OUTPUT_DIR / 'reports'
        if fmt == 'json':
            path = (reports_dir / safe_name).resolve()
        elif fmt == 'txt':
            txt_name = safe_name.replace('.json', '.txt')
            path = (reports_dir / txt_name).resolve()
        else:
            return jsonify({'error': 'Invalid format'}), 400

        if not str(path).startswith(str(reports_dir.resolve())):
            abort(404)
        if not path.exists():
            return jsonify({'error': 'File not found'}), 404

        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            abort(403)

        return send_file(str(path), as_attachment=True)

    @app.route('/report/<filename>/download/pdf')
    @login_required
    def download_pdf_report(filename):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            abort(404)
        reports_dir = OUTPUT_DIR / 'reports'
        json_path = (reports_dir / safe_name).resolve()
        if not str(json_path).startswith(str(reports_dir.resolve())):
            abort(404)
        if not json_path.exists():
            return jsonify({'error': 'Report not found'}), 404

        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            abort(403)

        with open(json_path) as f:
            report = json.load(f)

        pdf_name = safe_name.replace('.json', '.pdf')
        pdf_path = reports_dir / pdf_name

        try:
            generate_pdf_report(report, str(pdf_path))
        except Exception as e:
            logger.error("PDF generation failed: %s", e, exc_info=True)
            return jsonify({'error': f'PDF generation failed: {e}'}), 500

        return send_file(str(pdf_path), as_attachment=True)

    def _find_ghidra_json(report):
        ghidra_dir = OUTPUT_DIR / 'ghidra_json'
        hashes = report.get('file_information', {}).get('hashes', {})
        file_name = report.get('file_information', {}).get('file_name', '')
        for candidate in [
            f"{hashes.get('sha256', '')}_analysis.json",
            f"{hashes.get('md5', '')}_analysis.json",
            f"{file_name}_analysis.json",
        ]:
            if not candidate or candidate == '_analysis.json':
                continue
            p = ghidra_dir / candidate
            if p.exists():
                return p
        return None

    @app.route('/api/graph/<filename>')
    @login_required
    def graph_data(filename):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            return jsonify({'error': 'Report not found'}), 404
        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Report not found'}), 404
        reports_dir = OUTPUT_DIR / 'reports'
        json_path = reports_dir / safe_name
        if not json_path.exists():
            return jsonify({'error': 'Report not found'}), 404

        with open(json_path) as f:
            report = json.load(f)

        ghidra_json_path = _find_ghidra_json(report)
        if not ghidra_json_path:
            return jsonify({'error': 'No Ghidra JSON found for this sample'}), 404

        with open(ghidra_json_path) as f:
            data = json.load(f)

        nodes = data.get('nodes', [])
        edges = data.get('edges', [])

        in_degree = {}
        out_degree = {}
        for e in edges:
            out_degree[e['src']] = out_degree.get(e['src'], 0) + 1
            in_degree[e['dst']] = in_degree.get(e['dst'], 0) + 1

        lightweight_nodes = []
        for n in nodes:
            nid = n['id']
            od = out_degree.get(nid, 0)
            ind = in_degree.get(nid, 0)
            lightweight_nodes.append({
                'id': nid,
                'name': n.get('name', nid),
                'degree': od + ind,
                'in_degree': ind,
                'out_degree': od,
            })

        return jsonify({
            'nodes': lightweight_nodes,
            'edges': edges,
            'stats': {
                'node_count': len(nodes),
                'edge_count': len(edges),
            },
        })

    @app.route('/api/graph/<filename>/node/<node_id>')
    @login_required
    def graph_node_detail(filename, node_id):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            return jsonify({'error': 'Report not found'}), 404
        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Report not found'}), 404
        reports_dir = OUTPUT_DIR / 'reports'
        json_path = reports_dir / safe_name
        if not json_path.exists():
            return jsonify({'error': 'Report not found'}), 404

        with open(json_path) as f:
            report = json.load(f)

        ghidra_json_path = _find_ghidra_json(report)
        if not ghidra_json_path:
            return jsonify({'error': 'No Ghidra JSON found for this sample'}), 404

        with open(ghidra_json_path) as f:
            data = json.load(f)

        for n in data.get('nodes', []):
            if n['id'] == node_id:
                return jsonify({
                    'id': n['id'],
                    'name': n.get('name', n['id']),
                    'code': n.get('code', ''),
                })

        return jsonify({'error': 'Node not found'}), 404

    @app.route('/reports')
    @login_required
    def reports_page():
        cu = current_user()
        reports = []
        if cu:
            db_reports = get_reports_with_metadata(cu['id'], include_admin=(cu['role'] == 'admin'))
            for r in db_reports:
                reports.append({
                    'filename': r['filename'],
                    'sha256': r.get('sha256') or 'N/A',
                    'file_name': r.get('original_filename') or 'N/A',
                    'malware_family': r.get('malware_family') or 'Unknown',
                    'family_match_confidence': r.get('family_match_confidence') or '0%',
                    'ghidra_available': bool(r.get('ghidra_available')),
                    'ttps_count': r.get('ttps_count') or 0,
                    'is_benign': bool(r.get('is_benign')),
                    'analysis_confidence': r.get('analysis_confidence') or 'full',
                    'generated_at': r.get('generated_at') or 'N/A',
                })
        return render_template('reports.html', reports=reports)

    @app.route('/yara')
    @login_required
    def yara_rules_page():
        rules = []
        if YARA_RULES_DIR.exists():
            for f in YARA_RULES_DIR.glob('*.yar'):
                content = f.read_text()
                rule_count = content.count('rule ')
                rules.append({
                    'name': f.name,
                    'path': str(f),
                    'rule_count': rule_count,
                    'size': f.stat().st_size,
                    'modified': datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
                    'content': content,
                })
        return render_template('yara.html', rules=rules)

    @app.route('/settings', methods=['GET', 'POST'])
    @login_required
    def settings_page():
        if request.method == 'POST':
            import argus.config as dconfig
            global LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
            for key, env_key in [('llm_key', 'GLM_API_KEY'), ('llm_base_url', 'LLM_BASE_URL'), ('llm_model', 'LLM_MODEL'), ('ghidra_dir', 'GHIDRA_INSTALL_DIR')]:
                val = request.form.get(key, '').strip()
                if val:
                    os.environ[env_key] = val
                    if env_key == 'GLM_API_KEY':
                        LLM_API_KEY = val
                        dconfig.LLM_API_KEY = val
                    elif env_key == 'LLM_BASE_URL':
                        LLM_BASE_URL = val
                        dconfig.LLM_BASE_URL = val
                    elif env_key == 'LLM_MODEL':
                        LLM_MODEL = val
                        dconfig.LLM_MODEL = val
            flash('Settings saved and applied.', 'success')
            return redirect(url_for('settings_page'))

        config = {
            'llm_key_set': bool(LLM_API_KEY),
            'llm_base_url': LLM_BASE_URL,
            'llm_model': LLM_MODEL,
            'ghidra_dir': os.environ.get('GHIDRA_INSTALL_DIR', ''),
            'ghidra_exists': os.path.exists(os.environ.get('GHIDRA_INSTALL_DIR', '/nonexistent')),
            'max_concurrent_jobs': MAX_CONCURRENT_JOBS,
        }
        return render_template('settings.html', config=config)

    @app.route('/api/test/llm', methods=['POST'])
    @login_required
    def test_llm_connection():
        api_key = os.environ.get("GLM_API_KEY", os.environ.get("OPENAI_API_KEY", LLM_API_KEY))
        if not api_key:
            return jsonify({'status': 'error', 'error': 'No API key configured. Set GLM_API_KEY or OPENAI_API_KEY.'})
        try:
            from openai import OpenAI
            base_url = os.environ.get("LLM_BASE_URL", LLM_BASE_URL)
            model = os.environ.get("LLM_MODEL", LLM_MODEL)
            client = OpenAI(
                api_key=api_key,
                base_url=base_url,
                http_client=httpx.Client(verify=LLM_VERIFY_SSL, timeout=120),
                max_retries=1,
            )
            resp = client.chat.completions.create(
                model=model,
                messages=[{'role': 'user', 'content': 'Respond with exactly: OK'}],
                max_tokens=5,
            )
            return jsonify({
                'status': 'ok',
                'model': model,
                'response': resp.choices[0].message.content.strip(),
            })
        except Exception as e:
            return jsonify({'status': 'error', 'error': str(e)})

    @app.route('/api/quick_scan', methods=['POST'])
    @login_required
    def quick_scan():
        cu = current_user()
        if 'file' not in request.files:
            return jsonify({'error': 'No file'}), 400
        file = request.files['file']
        quick_id = str(uuid.uuid4())[:8]
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], f'quickscan_{quick_id}_{file.filename}')
        file.save(upload_path)

        cancel_event = threading.Event()
        pause_event = threading.Event()
        pause_event.set()
        analysis_jobs[quick_id] = {
            'status': 'queued',
            'job_type': 'quick_scan',
            'file': file.filename,
            'filename': file.filename,
            'progress': 0,
            'step': 'Queued...',
            'started': datetime.now().isoformat(),
            'report_path': None,
            'error': None,
            'is_large_file': False,
            'cancel_event': cancel_event,
            'pause_event': pause_event,
            'user_id': cu['id'] if cu else None,
        }

        try:
            create_job(quick_id, cu['id'] if cu else 0, file.filename, is_large_file=False)
        except Exception as e:
            logger.warning("Failed to persist quick scan job to DB: %s", e)

        thread = threading.Thread(target=_run_analysis_with_queue, args=(
            quick_id, upload_path, True, True, analysis_jobs,
            False, job_semaphore, large_file_semaphore,
            file.filename, process_pool, 'quick_scan',
        ))
        thread.daemon = True
        thread.start()

        return jsonify({'job_id': quick_id, 'file': file.filename})

    @app.route('/api/chat/<filename>', methods=['POST'])
    @login_required
    def chat(filename):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            return jsonify({'error': 'Report not found'}), 404
        owner = get_report_owner(safe_name)
        if owner is not None and owner != cu['id'] and cu['role'] != 'admin':
            return jsonify({'error': 'Report not found'}), 404

        data = request.get_json()
        if not data or 'message' not in data:
            return jsonify({'error': 'No message provided'}), 400

        message = data['message'].strip()
        if not message:
            return jsonify({'error': 'Empty message'}), 400

        if len(message) > 2000:
            return jsonify({'error': 'Message too long (max 2000 chars)'}), 400

        result = chat_about_report(safe_name, message, user_id=cu['id'])
        if result.get('error') and not result.get('response'):
            return jsonify({'error': result['error']}), 500

        return jsonify(result)

    @app.route('/api/chat/<filename>/clear', methods=['POST'])
    @login_required
    def clear_chat(filename):
        cu = current_user()
        safe_name = Path(filename).name
        if safe_name != filename:
            return jsonify({'error': 'Report not found'}), 404
        clear_chat_history(safe_name, user_id=cu['id'])
        return jsonify({'status': 'cleared'})

    return app


def _run_analysis_with_queue(job_id, sample_path, skip_ghidra, skip_llm, jobs,
                             is_large_file, job_sem, large_file_sem,
                             original_filename, process_pool, job_type='full'):
    jobs[job_id]['job_type'] = job_type
    jobs[job_id]['status'] = 'queued'
    jobs[job_id]['step'] = 'Queued...'
    try:
        update_job(job_id, status='queued', step='Queued...')
    except Exception:
        pass

    large_sem_acquired = False
    job_sem_acquired = False

    try:
        # Acquisition order (documented to prevent future deadlocks):
        #   Small files:  job_sem only
        #   Large files:  large_file_sem -> job_sem
        # A large-file job waiting on large_file_sem does NOT hold job_sem,
        # so small-file jobs can proceed. No circular wait is possible.
        if is_large_file and large_file_sem:
            jobs[job_id]['step'] = 'Waiting (large file queue)'
            while not large_file_sem.acquire(timeout=1):
                _check_job_control(job_id, jobs)
            large_sem_acquired = True

        jobs[job_id]['step'] = 'Waiting (job queue)'
        while not job_sem.acquire(timeout=1):
            _check_job_control(job_id, jobs)
        job_sem_acquired = True

        jobs[job_id]['status'] = 'running'
        try:
            update_job(job_id, status='running', step='Starting...')
        except Exception:
            pass

        if job_type == 'quick_scan':
            _run_quick_analysis(job_id, sample_path, jobs, original_filename, process_pool)
        else:
            _run_analysis(job_id, sample_path, skip_ghidra, skip_llm, jobs,
                          is_large_file, large_file_sem, original_filename, process_pool)
    except JobCancelledError:
        jobs[job_id]['status'] = 'cancelled'
        jobs[job_id]['step'] = 'Cancelled'
        try:
            update_job(job_id, status='cancelled', step='Cancelled', completed=datetime.now().isoformat())
        except Exception:
            pass
    finally:
        if job_sem_acquired:
            job_sem.release()
        if large_sem_acquired:
            large_file_sem.release()


def _run_quick_analysis(job_id, sample_path, jobs, original_filename, process_pool):
    import json as _json
    jobs[job_id]['step'] = 'Quick scan: static + YARA'
    jobs[job_id]['progress'] = 10
    try:
        update_job(job_id, progress=10, step='Quick scan: static + YARA')
    except Exception:
        pass

    _check_job_control(job_id, jobs)
    result = _run_with_cancel(run_static_analysis, jobs[job_id]['cancel_event'], sample_path)
    yara_result = _run_with_cancel(run_yara_scan, jobs[job_id]['cancel_event'], sample_path)

    combined = {
        'hashes': result.get('hashes', {}),
        'entropy': result.get('entropy', 0),
        'file_type': result.get('file_type', {}),
        'indicators': result.get('indicators', []),
        'yara_matches': len(yara_result.get('matches', [])),
        'pe_analysis': result.get('pe_analysis', result.get('binary_analysis', {})),
        'binary_analysis': result.get('binary_analysis', result.get('pe_analysis', {})),
    }

    quick_dir = OUTPUT_DIR / 'quick_scans'
    quick_dir.mkdir(parents=True, exist_ok=True)
    out_file = quick_dir / f'{job_id}.json'
    with open(out_file, 'w') as f:
        _json.dump(combined, f, indent=2)

    jobs[job_id]['status'] = 'completed'
    jobs[job_id]['progress'] = 100
    jobs[job_id]['step'] = 'Quick scan complete'
    jobs[job_id]['report_path'] = f'quick_{job_id}'
    jobs[job_id]['quick_scan_result'] = combined
    try:
        update_job(job_id, status='completed', progress=100, step='Quick scan complete',
                    report_path=f'quick_{job_id}', completed=datetime.now().isoformat())
    except Exception:
        pass


def _run_analysis(job_id, sample_path, skip_ghidra, skip_llm, jobs, is_large_file=False, semaphore=None, original_filename=None, process_pool=None):
    sem_acquired = False
    try:
        if is_large_file and semaphore:
            jobs[job_id]['step'] = 'Waiting (large file queue)'
            while not semaphore.acquire(timeout=1):
                _check_job_control(job_id, jobs)
            sem_acquired = True

        results = {'sample_path': sample_path, 'original_filename': original_filename}
        timing = {}
        pipeline_start = time.time()

        _check_job_control(job_id, jobs)

        ghidra_output_dir = str(OUTPUT_DIR / 'ghidra_json')
        dossier_output_dir = str(OUTPUT_DIR / 'dossiers')

        # Phase 1: Static + YARA (parallel or sequential)
        t0 = time.time()
        if PIPELINE_PARALLEL:
            jobs[job_id]['step'] = 'Static + YARA (parallel)'
            jobs[job_id]['progress'] = 5
            try:
                update_job(job_id, progress=5, step='Static + YARA (parallel)')
            except Exception:
                pass

            cancel_ev = jobs[job_id].get('cancel_event')

            if process_pool is not None:
                future_static = process_pool.submit(run_static_analysis, sample_path)
            else:
                static_holder = {}
                def _static_worker():
                    try:
                        static_holder['result'] = run_static_analysis(sample_path)
                    except Exception as e:
                        static_holder['exc'] = e
                future_static = None
                thread_static = threading.Thread(target=_static_worker, daemon=True)
                thread_static.start()

            thread_yara = threading.Thread(target=lambda r, s: r.__setitem__('yara', run_yara_scan(s)), args=(results, sample_path), daemon=True)
            thread_yara.start()

            if future_static is not None:
                static_start = time.time()
                while not future_static.done():
                    if cancel_ev and cancel_ev.is_set():
                        future_static.cancel()
                        raise JobCancelledError('Analysis stopped by user')
                    if time.time() - static_start > 300:
                        future_static.cancel()
                        raise TimeoutError('Static analysis timed out after 300s')
                    time.sleep(0.5)
                results['static'] = future_static.result()
            else:
                static_start = time.time()
                while thread_static.is_alive():
                    thread_static.join(timeout=2)
                    if cancel_ev and cancel_ev.is_set():
                        raise JobCancelledError('Analysis stopped by user')
                    if time.time() - static_start > 300:
                        raise TimeoutError('Static analysis timed out after 300s')
                if 'exc' in static_holder:
                    raise static_holder['exc']
                results['static'] = static_holder.get('result')

            while thread_yara.is_alive():
                thread_yara.join(timeout=2)
                if cancel_ev and cancel_ev.is_set():
                    raise JobCancelledError('Analysis stopped by user')

            jobs[job_id]['progress'] = 10
            try:
                update_job(job_id, progress=10, step='Static + YARA complete')
            except Exception:
                pass
        else:
            jobs[job_id]['step'] = 'Static Analysis'
            jobs[job_id]['progress'] = 5
            try:
                update_job(job_id, progress=5, step='Static Analysis')
            except Exception:
                pass
            cancel_ev = jobs[job_id].get('cancel_event')
            results['static'] = _run_in_process(process_pool, run_static_analysis, cancel_ev, sample_path)

            _check_job_control(job_id, jobs)
            jobs[job_id]['step'] = 'YARA Scanning'
            jobs[job_id]['progress'] = 10
            try:
                update_job(job_id, progress=10, step='YARA Scanning')
            except Exception:
                pass
            cancel_ev = jobs[job_id].get('cancel_event')
            results['yara'] = _run_with_cancel(run_yara_scan, cancel_ev, sample_path)

        timing['static_yara'] = round(time.time() - t0, 2)

        if results.get('static', {}).get('is_likely_legitimate'):
            yara_matches = results.get('yara', {}).get('matches', [])
            critical_hits = [m for m in yara_matches if m.get('meta', {}).get('severity', '').lower() == 'critical']
            family_hits = [m for m in yara_matches if 'Family' in m.get('tags', [])]
            if critical_hits or family_hits:
                results['static']['is_likely_legitimate'] = False
                results['static']['legitimacy_reasons'] = []

        # SHA256 report cache — if report exists, reuse static/ghidra data but re-run LLM
        skip_to_llm = False
        cached_report_path = None
        sha256 = results.get('static', {}).get('hashes', {}).get('sha256', '')
        if sha256:
            reports_dir = OUTPUT_DIR / 'reports'
            if reports_dir.exists():
                for existing_report in reports_dir.glob('*.json'):
                    _check_job_control(job_id, jobs)
                    try:
                        with open(existing_report) as f:
                            existing_data = json.load(f)
                        existing_sha = existing_data.get('file_information', {}).get('hashes', {}).get('sha256', '')
                        if existing_sha == sha256:
                            if skip_llm:
                                jobs[job_id]['step'] = 'Cached result found'
                                jobs[job_id]['progress'] = 100
                                jobs[job_id]['ghidra_status'] = 'Cached'
                                jobs[job_id]['llm_status'] = 'Cached'
                                jobs[job_id]['pack_status'] = 'Cached'
                                jobs[job_id]['cache_hit'] = True
                                jobs[job_id]['status'] = 'completed'
                                jobs[job_id]['step'] = 'Complete (cached)'
                                jobs[job_id]['report_path'] = existing_report.name
                                jobs[job_id]['completed'] = datetime.now().isoformat()
                                try:
                                    update_job(job_id, status='completed', progress=100, step='Complete (cached)',
                                                report_path=existing_report.name, completed=datetime.now().isoformat())
                                except Exception:
                                    pass
                                logger.info("Job %s: cache hit for SHA256 %s, returning existing report %s", job_id, sha256[:12], existing_report.name)
                                try:
                                    from argus.web.db import add_report as _add_report
                                    _meta = _extract_report_metadata(existing_data)
                                    _add_report(existing_report.name, jobs[job_id].get('user_id'),
                                                sha256=sha256, original_filename=original_filename, **_meta)
                                except Exception:
                                    pass
                                return
                            else:
                                skip_to_llm = True
                                cached_report_path = existing_report
                                logger.info("Job %s: cache hit for SHA256 %s, re-running LLM analysis", job_id, sha256[:12])
                                file_info = existing_data.get('file_information', {})
                                results['static']['pe_analysis'] = existing_data.get('pe_analysis', existing_data.get('binary_analysis', {}))
                                results['static']['binary_analysis'] = existing_data.get('binary_analysis', existing_data.get('pe_analysis', {}))
                                results['static']['indicators'] = existing_data.get('static_indicators', [])
                                results['static']['suspicious_strings'] = existing_data.get('suspicious_strings', [])
                                results['static']['is_likely_legitimate'] = existing_data.get('is_benign', False)
                                results['static']['legitimacy_reasons'] = existing_data.get('benign_reasons', [])
                                results['yara'] = existing_data.get('yara_scan', {})
                                results['ghidra_available'] = existing_data.get('ghidra_analysis', {}).get('available', False)
                                _cached_ghidra_path = existing_data.get('ghidra_analysis', {}).get('ghidra_json_path')
                                _cached_dossier_path = existing_data.get('ghidra_analysis', {}).get('dossier_path')
                                if _cached_ghidra_path and not os.path.exists(_cached_ghidra_path):
                                    _fallback = OUTPUT_DIR / 'ghidra_json' / os.path.basename(_cached_ghidra_path)
                                    _cached_ghidra_path = str(_fallback) if _fallback.exists() else None
                                if _cached_dossier_path and not os.path.exists(_cached_dossier_path):
                                    _fallback = OUTPUT_DIR / 'dossiers' / os.path.basename(_cached_dossier_path)
                                    _cached_dossier_path = str(_fallback) if _fallback.exists() else None
                                results['ghidra_json_path'] = _cached_ghidra_path
                                results['dossier_path'] = _cached_dossier_path
                                results['is_packed'] = existing_data.get('is_packed', False)
                                results['upx_decompressed'] = existing_data.get('upx_decompressed', False)
                                results['upx_result'] = existing_data.get('upx_result')
                                xor_section = existing_data.get('xor_analysis')
                                if xor_section:
                                    results['xor_results'] = xor_section
                                packer_section = existing_data.get('packer_analysis')
                                if packer_section:
                                    results['packer_analysis_data'] = {'packer_analysis': packer_section}
                                break
                    except Exception:
                        continue

        # Fix 2: Legitimate software check — skip deep analysis if strongly legitimate
        _pe = results.get('static', {}).get('binary_analysis') or results.get('static', {}).get('pe_analysis', {})
        _has_sig = _pe.get('has_digital_signature', False)
        _company = _pe.get('version_info_company', '')
        _yara_total = results.get('yara', {}).get('summary', {}).get('total_matches', 0)
        _is_known_vendor = any(k in _company.lower() for k in KNOWN_LEGITIMATE_COMPANIES) if _company else False
        _file_entropy = results.get('static', {}).get('entropy', 0.0)
        skip_deep_analysis = _has_sig and _is_known_vendor and _yara_total == 0 and _file_entropy < 7.5
        ghidra_json_path = None
        dossier_path = None
        packed = False

        if skip_deep_analysis:
            results['report_source'] = 'static_fallback'
            results['is_packed'] = False
            results['ghidra_available'] = False
            jobs[job_id]['ghidra_status'] = 'Skipped (legitimate software)'
            jobs[job_id]['pack_status'] = 'Skipped (legitimate software)'
            jobs[job_id]['llm_status'] = 'Skipped (legitimate software)'
            jobs[job_id]['step'] = 'Generating Report (legitimate software)'
            jobs[job_id]['progress'] = 90
            logger.info("Job %s: skipping deep analysis — legitimate software (signed by known vendor, no YARA matches)", job_id)
        else:
            if skip_to_llm:
                dossier_path = results.get('dossier_path')
                packed = results.get('is_packed', False)
                ghidra_json_path = results.get('ghidra_json_path')
                jobs[job_id]['ghidra_status'] = 'Cached'
                jobs[job_id]['pack_status'] = 'Cached'
                jobs[job_id]['graph_status'] = 'Cached'
                jobs[job_id]['step'] = 'Re-running LLM analysis (cached static data)'
                jobs[job_id]['progress'] = 70
                try:
                    update_job(job_id, progress=70, step='Re-running LLM analysis (cached static data)')
                except Exception:
                    pass
                timing['packer_detection'] = 0
                timing['ghidra_xor'] = 0
                timing['function_naming_graph'] = 0
                timing['packer_analysis'] = 0
                logger.info("Job %s: skipping deep analysis phases (cache hit), proceeding to LLM", job_id)
            else:
                # Phase 2: Early packer detection + UPX decompression (Optimization A)
                t0 = time.time()
                _check_job_control(job_id, jobs)
                packed = is_packed(results.get('static', {}))
                results['is_packed'] = packed
                ghidra_target = sample_path

                if packed:
                    jobs[job_id]['step'] = 'UPX Detection'
                    jobs[job_id]['progress'] = 15
                    try:
                        update_job(job_id, progress=15, step='UPX Detection')
                    except Exception:
                        pass
                    jobs[job_id]['pack_status'] = 'Packed binary detected — checking UPX...'
                    from argus.analyzers.packer_analyzer import check_and_decompress_upx
                    cancel_ev = jobs[job_id].get('cancel_event')
                    upx_result = _run_with_cancel(check_and_decompress_upx, cancel_ev, sample_path)
                    if upx_result and upx_result.get('decompressed'):
                        decompressed_path = upx_result['decompressed_path']
                        results['upx_decompressed'] = True
                        results['upx_result'] = upx_result
                        results['is_packed'] = False
                        packed = False
                        ghidra_target = decompressed_path
                        jobs[job_id]['pack_status'] = 'UPX decompressed — analyzing unpacked binary'

                        cancel_ev = jobs[job_id].get('cancel_event')
                        decompressed_yara = _run_with_cancel(run_yara_scan, cancel_ev, decompressed_path)
                        results['yara'] = merge_yara_results(
                            results.get('yara', {}), decompressed_yara)
                        new_matches = results['yara']['summary'].get('decompressed_only_matches', 0)
                        if new_matches:
                            logger.info("Job %s: YARA re-scan on decompressed binary found %d new match(es)", job_id, new_matches)
                    else:
                        jobs[job_id]['pack_status'] = 'Packed (not UPX) — analyzing as packed'
                else:
                    jobs[job_id]['pack_status'] = 'Not packed'
                timing['packer_detection'] = round(time.time() - t0, 2)

                # Entropy gate check (on original or decompressed file)
                results['ghidra_available'] = False

                file_entropy = results.get('static', {}).get('entropy', 0.0)
                skip_ghidra_entropy = is_large_file and file_entropy > LARGE_FILE_ENTROPY_GATE

                if ghidra_target != sample_path:
                    from argus.analyzers.static import compute_entropy as _compute_entropy
                    decomp_size_mb = os.path.getsize(ghidra_target) / (1024 * 1024)
                    decomp_large = decomp_size_mb >= LARGE_FILE_THRESHOLD
                    decomp_entropy = _compute_entropy(ghidra_target)
                    skip_ghidra_entropy = decomp_large and decomp_entropy > LARGE_FILE_ENTROPY_GATE
                    is_large_file = decomp_large

                if skip_ghidra_entropy and not skip_ghidra:
                    results['ghidra_skip_reason'] = 'entropy_gate'
                    jobs[job_id]['ghidra_status'] = f'Skipped (entropy > {LARGE_FILE_ENTROPY_GATE})'

                # Phase 3: Ghidra (+ parallel XOR if packed — Fix 5)
                t0 = time.time()
                xor_results_precomputed = None

                if PIPELINE_PARALLEL:
                    thread_ghidra = None
                    ghidra_holder = {}
                    async_xor = None
                    thread_xor = None
                    xor_holder = {}
                    if not skip_ghidra and not skip_ghidra_entropy:
                        _check_job_control(job_id, jobs)
                        jobs[job_id]['step'] = 'Ghidra Decompilation'
                        jobs[job_id]['progress'] = 25
                        try:
                            update_job(job_id, progress=25, step='Ghidra Decompilation')
                        except Exception:
                            pass
                        cancel_ev = jobs[job_id].get('cancel_event')
                        ghidra_holder = {}
                        def _ghidra_worker():
                            try:
                                ghidra_holder['result'] = run_ghidra_extraction(
                                    ghidra_target, ghidra_output_dir,
                                    large_file_mode=is_large_file, cancel_event=cancel_ev)
                            except Exception as e:
                                ghidra_holder['exc'] = e
                        thread_ghidra = threading.Thread(target=_ghidra_worker, daemon=True)
                        thread_ghidra.start()
                        if packed:
                            if process_pool is not None:
                                async_xor = process_pool.submit(
                                    xor_brute_force, ghidra_target, results.get('static', {}))
                            else:
                                xor_holder = {}
                                def _xor_worker():
                                    try:
                                        xor_holder['result'] = xor_brute_force(ghidra_target, results.get('static', {}))
                                    except Exception as e:
                                        xor_holder['exc'] = e
                                thread_xor = threading.Thread(target=_xor_worker, daemon=True)
                                thread_xor.start()

                    if thread_ghidra is not None:
                        cancel_ev = jobs[job_id].get('cancel_event')
                        while thread_ghidra.is_alive():
                            thread_ghidra.join(timeout=2)
                            if cancel_ev and cancel_ev.is_set():
                                raise JobCancelledError('Analysis stopped by user')
                        if 'exc' in ghidra_holder:
                            raise ghidra_holder['exc']
                        ghidra_json_path, cached = ghidra_holder.get('result', (None, False))
                        if ghidra_json_path:
                            results['ghidra_available'] = True
                            results['ghidra_json_path'] = ghidra_json_path
                            jobs[job_id]['ghidra_status'] = f'Done ({"cached" if cached else "fresh"})'
                        else:
                            jobs[job_id]['ghidra_status'] = 'Skipped (Ghidra unavailable or failed)'
                    else:
                        jobs[job_id]['ghidra_status'] = 'Skipped (by user)'

                    if async_xor is not None:
                        cancel_ev = jobs[job_id].get('cancel_event')
                        while not async_xor.done():
                            if cancel_ev and cancel_ev.is_set():
                                async_xor.cancel()
                                raise JobCancelledError('Analysis stopped by user')
                            time.sleep(0.5)
                        xor_results_precomputed = async_xor.result()
                    elif thread_xor is not None:
                        cancel_ev = jobs[job_id].get('cancel_event')
                        while thread_xor.is_alive():
                            thread_xor.join(timeout=2)
                            if cancel_ev and cancel_ev.is_set():
                                raise JobCancelledError('Analysis stopped by user')
                        if 'exc' in xor_holder:
                            raise xor_holder['exc']
                        xor_results_precomputed = xor_holder.get('result')
                else:
                    _check_job_control(job_id, jobs)
                    if not skip_ghidra and not skip_ghidra_entropy:
                        jobs[job_id]['step'] = 'Ghidra Decompilation'
                        jobs[job_id]['progress'] = 25
                        try:
                            update_job(job_id, progress=25, step='Ghidra Decompilation')
                        except Exception:
                            pass
                        cancel_ev = jobs[job_id].get('cancel_event')
                        ghidra_json_path, cached = run_ghidra_extraction(
                            ghidra_target, ghidra_output_dir,
                            large_file_mode=is_large_file, cancel_event=cancel_ev
                        )
                        if ghidra_json_path:
                            results['ghidra_available'] = True
                            results['ghidra_json_path'] = ghidra_json_path
                            jobs[job_id]['ghidra_status'] = f'Done ({"cached" if cached else "fresh"})'
                        else:
                            jobs[job_id]['ghidra_status'] = 'Skipped (Ghidra unavailable or failed)'
                    else:
                        jobs[job_id]['ghidra_status'] = 'Skipped (by user)'
                timing['ghidra_xor'] = round(time.time() - t0, 2)

                # Phase 4+5: Function naming -> graph
                t0 = time.time()
                _check_job_control(job_id, jobs)
                if ghidra_json_path:
                    jobs[job_id]['step'] = 'Function Naming'
                    jobs[job_id]['progress'] = 38
                    try:
                        update_job(job_id, progress=38, step='Function Naming')
                    except Exception:
                        pass
                    cancel_ev = jobs[job_id].get('cancel_event')
                    naming_stats = _run_with_cancel(name_functions, cancel_ev, ghidra_json_path, skip_llm=skip_llm, timeout=600)
                    results['function_naming'] = naming_stats

                    jobs[job_id]['step'] = 'Graph Processing'
                    jobs[job_id]['progress'] = 40
                    try:
                        update_job(job_id, progress=40, step='Graph Processing')
                    except Exception:
                        pass

                    cancel_ev = jobs[job_id].get('cancel_event')
                    dossier_path = _run_in_process(process_pool, process_ghidra_json, cancel_ev, ghidra_json_path, dossier_output_dir)
                    results['dossier_path'] = dossier_path

                    if dossier_path:
                        jobs[job_id]['graph_status'] = 'Done'
                    else:
                        jobs[job_id]['graph_status'] = 'No dossier produced'
                timing['function_naming_graph'] = round(time.time() - t0, 2)

                # Phase 6: Packer analysis
                t0 = time.time()
                _check_job_control(job_id, jobs)
                if packed:
                    jobs[job_id]['step'] = 'Packed Binary Enhancement'
                    jobs[job_id]['progress'] = 50
                    try:
                        update_job(job_id, progress=50, step='Packed Binary Enhancement')
                    except Exception:
                        pass
                    try:
                        if xor_results_precomputed is not None:
                            # Fix 5: XOR already computed in parallel — use directly
                            cancel_ev = jobs[job_id].get('cancel_event')
                            packer_sig = _run_with_cancel(identify_packer, cancel_ev, sample_path, results.get('static', {}))
                            _check_job_control(job_id, jobs)
                            packer_analysis = _offline_packer_analysis(xor_results_precomputed, results.get('static', {}), packer_sig)
                            results['xor_results'] = xor_results_precomputed
                            results['packer_analysis_data'] = {
                                'xor_results': xor_results_precomputed,
                                'packer_analysis': packer_analysis,
                                'needs_ghidra_rerun': False,
                                'packer_type': packer_sig.get("name", "other").lower() if packer_sig else "other",
                            }
                        else:
                            # Sequential path: call analyze_packed_binary (uses _offline_packer_analysis via Fix 4)
                            cancel_ev = jobs[job_id].get('cancel_event')
                            packer_result = _run_in_process(
                                process_pool,
                                analyze_packed_binary,
                                cancel_ev,
                                sample_path=sample_path,
                                static_results=results.get('static', {}),
                                yara_results=results.get('yara', {}),
                                dossier_path=dossier_path
                            )
                            results['packer_analysis_data'] = packer_result

                            if packer_result.get('needs_ghidra_rerun') and packer_result.get('upx_decompressed'):
                                results['upx_decompressed'] = True
                                results['upx_result'] = packer_result.get('upx_result')
                                decompressed_path = packer_result['upx_decompressed']

                                if not skip_ghidra:
                                    from argus.analyzers.static import compute_entropy as _compute_entropy
                                    decomp_size_mb = os.path.getsize(decompressed_path) / (1024 * 1024)
                                    decomp_large = decomp_size_mb >= LARGE_FILE_THRESHOLD
                                    decomp_entropy = _compute_entropy(decompressed_path)
                                    decomp_skip = decomp_large and decomp_entropy > LARGE_FILE_ENTROPY_GATE

                                    if decomp_skip:
                                        results['ghidra_skip_reason'] = 'entropy_gate_post_upx'
                                        jobs[job_id]['pack_status'] = f'UPX decompressed but entropy still high ({decomp_entropy})'
                                    else:
                                        _check_job_control(job_id, jobs)
                                        cancel_ev = jobs[job_id].get('cancel_event')
                                        ghidra_json_path2, cached2 = run_ghidra_extraction(
                                            decompressed_path, ghidra_output_dir,
                                            large_file_mode=decomp_large, cancel_event=cancel_ev
                                        )
                                        if ghidra_json_path2:
                                            cancel_ev = jobs[job_id].get('cancel_event')
                                            _run_with_cancel(name_functions, cancel_ev, ghidra_json_path2, skip_llm=skip_llm, timeout=600)
                                            cancel_ev = jobs[job_id].get('cancel_event')
                                            dossier_path2 = _run_in_process(process_pool, process_ghidra_json, cancel_ev, ghidra_json_path2, dossier_output_dir)
                                            if dossier_path2:
                                                dossier_path = dossier_path2
                                                results['dossier_path'] = dossier_path
                                                results['ghidra_json_path'] = ghidra_json_path2
                                                results['ghidra_available'] = True
                                                results['is_packed'] = False
                                                results.pop('ghidra_skip_reason', None)
                                                jobs[job_id]['pack_status'] = 'UPX decompressed — full analysis available'

                            if packer_result.get('xor_results'):
                                results['xor_results'] = packer_result['xor_results']

                        xor_count = results.get('xor_results', {}).get('total_decrypted', 0)
                        jobs[job_id]['packer_status'] = f'Done (XOR: {xor_count} strings decrypted)'
                    except JobCancelledError:
                        raise
                    except Exception as e:
                        logger.error("Packer analysis failed: %s", e, exc_info=True)
                        jobs[job_id]['packer_status'] = f'Failed: {e}'
                timing['packer_analysis'] = round(time.time() - t0, 2)

            # Phase 7: LLM report
            t0 = time.time()
            _check_job_control(job_id, jobs)
            if not skip_llm:
                jobs[job_id]['step'] = 'LLM Report Generation'
                jobs[job_id]['progress'] = 70
                try:
                    update_job(job_id, progress=70, step='LLM Report Generation')
                except Exception:
                    pass
                dossier_text = None
                if dossier_path and os.path.exists(dossier_path):
                    with open(dossier_path, 'r') as f:
                        dossier_text = f.read()

                packer_analysis = None
                if packed and results.get('packer_analysis_data', {}).get('packer_analysis'):
                    packer_analysis = results['packer_analysis_data']['packer_analysis']

                cancel_ev = jobs[job_id].get('cancel_event')
                llm_result = _run_with_cancel(
                    generate_full_report,
                    cancel_ev,
                    timeout=600,
                    analysis_data=results,
                    dossier_text=dossier_text,
                    packer_analysis=packer_analysis,
                    is_packed=results.get('is_packed', False)
                )
                results['llm'] = llm_result

                if llm_result.get('report'):
                    results['report_source'] = 'llm'
                    jobs[job_id]['llm_status'] = f'Done ({llm_result.get("model", "?")})'
                else:
                    results['report_source'] = 'static_fallback'
                    jobs[job_id]['llm_status'] = f'Failed — static fallback used'
                    logger.error("LLM analysis failed for job %s: %s", job_id, llm_result.get('error', 'unknown error'))
            else:
                results['report_source'] = 'static_fallback'
                jobs[job_id]['llm_status'] = 'Skipped — static-only report'
            timing['llm_report'] = round(time.time() - t0, 2)

        # Report generation (always runs)
        _check_job_control(job_id, jobs)
        jobs[job_id]['step'] = 'Generating Report'
        jobs[job_id]['progress'] = 90
        try:
            update_job(job_id, progress=90, step='Generating Report')
        except Exception:
            pass
        report_output_dir = str(OUTPUT_DIR / 'reports')

        timing['total'] = round(time.time() - pipeline_start, 2)
        results['timing'] = timing
        logger.info("Job %s timing: %s", job_id, timing)

        json_path, text_path = generate_final_report(results, report_output_dir)

        _check_job_control(job_id, jobs)

        if cached_report_path and cached_report_path != json_path:
            try:
                os.remove(cached_report_path)
                old_text = cached_report_path.with_suffix('.txt')
                if old_text.exists():
                    os.remove(old_text)
                logger.info("Deleted old cached report: %s", cached_report_path.name)
            except Exception as e:
                logger.warning("Failed to delete old report %s: %s", cached_report_path, e)

        jobs[job_id]['status'] = 'completed'
        jobs[job_id]['progress'] = 100
        jobs[job_id]['step'] = 'Complete'
        jobs[job_id]['report_path'] = os.path.basename(json_path)
        jobs[job_id]['completed'] = datetime.now().isoformat()

        try:
            update_job(job_id, status='completed', progress=100, step='Complete',
                        report_path=os.path.basename(json_path), completed=datetime.now().isoformat())
        except Exception:
            pass

        try:
            from argus.web.db import add_report as _add_report
            sha256 = results.get('static', {}).get('hashes', {}).get('sha256', '')
            with open(json_path) as _fp:
                _report_data = json.load(_fp)
            _meta = _extract_report_metadata(_report_data)
            _add_report(os.path.basename(json_path), jobs[job_id].get('user_id'),
                        sha256=sha256, original_filename=original_filename, **_meta)
        except Exception as e:
            logger.warning("Failed to register report in DB: %s", e)

    except JobCancelledError:
        jobs[job_id]['status'] = 'cancelled'
        jobs[job_id]['step'] = 'Stopped by user'
        try:
            update_job(job_id, status='cancelled', step='Stopped by user', completed=datetime.now().isoformat())
        except Exception:
            pass
    except Exception as e:
        jobs[job_id]['status'] = 'error'
        jobs[job_id]['error'] = str(e)
        jobs[job_id]['step'] = f'Error: {str(e)[:100]}'
        try:
            update_job(job_id, status='error', error=str(e), step=f'Error: {str(e)[:100]}', completed=datetime.now().isoformat())
        except Exception:
            pass
    finally:
        if sem_acquired and semaphore:
            semaphore.release()
