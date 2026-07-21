import hashlib
import json
import logging
import os
import subprocess
import sys

from argus.config import GHIDRA_INSTALL_DIR, LARGE_FILE_THRESHOLD, LARGE_FILE_GHIDRA_TIMEOUT

logger = logging.getLogger(__name__)


def _compute_sha256(file_path):
    h = hashlib.sha256()
    with open(file_path, 'rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_ghidra_extraction(exe_path, output_dir, ghidra_dir=None, large_file_mode=False, cancel_event=None):
    ghidra_dir = ghidra_dir or GHIDRA_INSTALL_DIR
    os.makedirs(output_dir, exist_ok=True)

    sha256 = _compute_sha256(exe_path)
    json_output_path = os.path.abspath(os.path.join(output_dir, f"{sha256}_analysis.json"))

    if os.path.exists(json_output_path):
        try:
            if os.path.getsize(json_output_path) > 0:
                with open(json_output_path, 'r') as f:
                    data = json.load(f)
                if data.get("nodes") and len(data["nodes"]) > 0:
                    return json_output_path, True
                else:
                    logger.warning("Cached Ghidra output has no functions, re-analyzing: %s", json_output_path)
                    os.remove(json_output_path)
            else:
                logger.warning("Cached Ghidra output is empty, re-analyzing: %s", json_output_path)
                os.remove(json_output_path)
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Cached Ghidra output is corrupt (%s), re-analyzing: %s", e, json_output_path)
            os.remove(json_output_path)

    if not os.path.exists(ghidra_dir):
        logger.warning("Ghidra install dir not found: %s", ghidra_dir)
        return None, False

    file_size_mb = os.path.getsize(exe_path) / (1024 * 1024)
    if file_size_mb >= LARGE_FILE_THRESHOLD:
        large_file_mode = True

    logger.info("Starting Ghidra analysis: %s (%.1f MB, large_file_mode=%s)", os.path.basename(exe_path), file_size_mb, large_file_mode)

    try:
        import pyghidra  # noqa: F401
    except ImportError:
        logger.warning("pyghidra not installed, skipping Ghidra analysis")
        return None, False

    timeout = LARGE_FILE_GHIDRA_TIMEOUT if large_file_mode else 600

    cmd = [
        sys.executable, "-m", "argus.analyzers.ghidra_worker",
        exe_path, json_output_path, ghidra_dir,
    ]
    if large_file_mode:
        cmd.append("--large-file")

    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env = {**os.environ, "PYTHONPATH": project_root}

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
    except Exception as e:
        logger.error("Failed to launch ghidra worker: %s", e)
        return None, False

    if cancel_event is not None:
        stdout = ""
        stderr = ""
        cancelled = False
        elapsed = 0

        while True:
            if cancel_event.is_set():
                cancelled = True
                break
            try:
                stdout, stderr = proc.communicate(timeout=2)
                break
            except subprocess.TimeoutExpired:
                elapsed += 2
                if elapsed >= timeout:
                    break

        if cancelled:
            logger.info("Ghidra analysis cancelled by user for: %s", os.path.basename(exe_path))
            proc.kill()
            proc.wait()
            return None, False

        if elapsed >= timeout and proc.poll() is None:
            logger.error("Ghidra worker timed out after %ds for %s", timeout, os.path.basename(exe_path))
            proc.kill()
            proc.wait()
            return None, False

        if proc.returncode is None:
            stdout, stderr = proc.communicate()
    else:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.error("Ghidra worker timed out after %ds for %s", timeout, os.path.basename(exe_path))
            proc.kill()
            proc.wait()
            return None, False

    return _evaluate_ghidra_result(proc.returncode, json_output_path, exe_path, stdout, stderr)


def _evaluate_ghidra_result(returncode, json_output_path, exe_path, stdout, stderr):
    if stderr:
        for line in stderr.strip().split("\n")[-5:]:
            logger.info("Ghidra worker: %s", line)

    if returncode == 0:
        if os.path.exists(json_output_path) and os.path.getsize(json_output_path) > 0:
            logger.info("Ghidra analysis complete for: %s", os.path.basename(exe_path))
            return json_output_path, False
        logger.error("Ghidra worker exited 0 but no output file produced: %s", os.path.basename(exe_path))
        return None, False
    elif returncode == 2:
        logger.warning("Ghidra found 0 functions (likely packed/protected binary): %s", os.path.basename(exe_path))
        return None, False
    else:
        logger.error("Ghidra worker failed (exit %d) for %s", returncode, os.path.basename(exe_path))
        if stderr:
            logger.error("Worker stderr: %s", stderr[-500:])
        return None, False
