import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from collections import Counter, deque

from argus.config import (
    API_TTP_MAP,
    SUSPICIOUS_KEYWORDS,
    LARGE_FILE_MAX_FUNCTIONS,
    LARGE_FILE_BFS_BASE_DEPTH,
    LARGE_FILE_BFS_MAX_DEPTH,
    FUNCTION_COUNT_THRESHOLD,
)

BOILERPLATE_REGEX = [
    r"^__cxa_", r"^_RTC_", r"^_ZSt", r"^_security_",   #The ^ means "starts with" — so it matches at the beginning of a function name.  eg-__cxa_allocate_exception
    r"^_initterm", r"^_Unwind_", r"^__gxx_", r"^std\.",
]

HEAVY_ANALYZERS = [
    "Decompiler Parameter ID",
    "Aggressive Instruction Finder",
    "Stack",
    "Function Start Search",
    "Non-Return Functions",
    "Call Convention ID",
]


def sanitize_malgne(code_str):
    s = code_str
    s = re.sub(r'0x[0-9a-fA-F]+', '<ADDR>', s)
    s = re.sub(r'(?<=[,\s])\b[0-9]+\b', '<IMM>', s)
    return s


def _is_important_api(called_names, api_keys):
    for name in called_names:
        name_lower = name.lower()
        for api_key in api_keys:
            if api_key.lower() in name_lower:
                return True
    return False


def _is_suspicious_name(name, keywords):
    name_lower = name.lower()
    return any(kw in name_lower for kw in keywords)


def _is_boilerplate(name):
    return any(re.search(p, name) for p in BOILERPLATE_REGEX)


def _get_bfs_roots(program, fm):
    addr_factory = program.getAddressFactory()  #This grabs a tool that can translate a raw string like "00401000" into a real address object Ghidra understands.
    roots = []
    entry_iter = program.getSymbolTable().getExternalEntryPointIterator() # it returns address which has entry point.
    while entry_iter.hasNext():
        ep_str = str(entry_iter.next())
        try:
            ep_addr = addr_factory.getAddress(ep_str)
            func = fm.getFunctionAt(ep_addr)
            if func is None:
                func = fm.getFunctionContaining(ep_addr)
            if func:
                roots.append(func.getEntryPoint())
        except Exception:
            continue
    return roots


def _run_large_file_extraction(program, decompiler, monitor):  # program — Ghidra's full binary representation, decompiler — Ghidra's decompiler engine (converts assembly → C),  monitor — tracks progress, allows cancellation
    api_keys = list(API_TTP_MAP.keys())
    fm = program.getFunctionManager() #ask ghidra the data

    all_functions = {}
    for func in fm.getFunctions(True):
        all_functions[func.getEntryPoint()] = func

    if not all_functions:
        return [], []

    bfs_roots = _get_bfs_roots(program, fm)
    if not bfs_roots:
        bfs_roots = [list(all_functions.keys())[0]]

    visited = {}
    queue = deque()
    for root in bfs_roots:
        queue.append((root, 0))

    important_api_found = False

    def _visit(addr, depth, max_depth_override=None):
        nonlocal important_api_found #Inner function — nonlocal means it can modify important_api_found in the outer scope.
        if addr in visited or len(visited) >= LARGE_FILE_MAX_FUNCTIONS: # limiting ghidra here or stop conditions
            return
        func = all_functions.get(addr)
        if not func:
            return

        try:
            called = list(func.getCalledFunctions(monitor))
        except Exception:
            called = []
        called_names = [c.getName() for c in called]
        func_name = func.getName()

        tags = {
            "important_api": _is_important_api(called_names, api_keys),
            "suspicious_name": _is_suspicious_name(func_name, SUSPICIOUS_KEYWORDS),
            "is_boilerplate": _is_boilerplate(func_name),
            "bfs_depth": depth,
        }
        if tags["important_api"]:
            important_api_found = True # suspicios file found therefore flag turns to true

        visited[addr] = {
            "func": func,
            "tags": tags,
            "called": called,
        }

        effective_max = max_depth_override if max_depth_override else (
            LARGE_FILE_BFS_MAX_DEPTH if (tags["important_api"] or tags["suspicious_name"])
            else LARGE_FILE_BFS_BASE_DEPTH
        )

        if depth < effective_max:
            for c in called:
                if not c.isExternal() and not c.isThunk():  #  not c.isExternal() — skip Windows API calls (kernel32, ntdll etc.), not c.isThunk() — skip thunks (tiny redirect stubs, not real functions)
                    c_addr = c.getEntryPoint()
                    if c_addr in all_functions and c_addr not in visited:
                        queue.append((c_addr, depth + 1))

    while queue and len(visited) < LARGE_FILE_MAX_FUNCTIONS:
        addr, depth = queue.popleft()
        _visit(addr, depth)

    if not important_api_found and len(visited) < LARGE_FILE_MAX_FUNCTIONS: #second pass  emergency expansion because malware can be deeply rooted
        frontier = [
            addr for addr, info in visited.items()
            if info["tags"]["bfs_depth"] >= LARGE_FILE_BFS_BASE_DEPTH
        ]
        for addr in frontier:
            info = visited[addr]
            for c in info["called"]:
                if not c.isExternal() and not c.isThunk():
                    c_addr = c.getEntryPoint()
                    if c_addr in all_functions and c_addr not in visited:
                        queue.append((c_addr, LARGE_FILE_BFS_BASE_DEPTH))

        while queue and len(visited) < LARGE_FILE_MAX_FUNCTIONS:
            addr, depth = queue.popleft()
            _visit(addr, depth, max_depth_override=LARGE_FILE_BFS_MAX_DEPTH)

    if not visited:
        return [], []

    succ_map = {} # succesor
    pred_map = {} # predecessor
    for addr in visited:
        succ_map[addr] = set()
        pred_map[addr] = set()

    in_degree = Counter()
    for addr, info in visited.items():
        for c in info["called"]:
            if not c.isExternal() and not c.isThunk():
                c_addr = c.getEntryPoint()
                if c_addr in visited:
                    succ_map[addr].add(c_addr)
                    pred_map[c_addr].add(addr)
                    in_degree[c_addr] += 1

    survivors = set() # survivor filtering 
    for addr, info in visited.items():
        tags = info["tags"]
        if (tags["is_boilerplate"] and not tags["important_api"]
                and not tags["suspicious_name"] and in_degree.get(addr, 0) < 3):
            continue
        survivors.add(addr)

    changed = True
    while changed and len(survivors) < 1000:
        changed = False
        for addr in list(visited.keys()):
            if addr in survivors:
                continue
            has_survivor_pred = any(p in survivors for p in pred_map[addr])
            has_survivor_succ = any(s in survivors for s in succ_map[addr])
            if has_survivor_pred and has_survivor_succ:
                survivors.add(addr)
                changed = True
    #importance ranking
    if len(survivors) > 500:
        def importance_score(addr):
            tags = visited[addr]["tags"]
            score = 0
            if tags["important_api"]:
                score += 100
            if tags["suspicious_name"]:
                score += 50
            score += min(in_degree.get(addr, 0), 10)
            return score

        ranked = sorted(survivors, key=importance_score, reverse=True)
        survivors = set(ranked[:500])

    nodes = []
    edges = []
    for addr in survivors: #only 500 items
        info = visited[addr]
        func = info["func"]
        func_name = func.getName()

        try:
            decomp_results = decompiler.decompileFunction(func, 60, monitor)
            if decomp_results and decomp_results.getDecompiledFunction():
                raw_code = decomp_results.getDecompiledFunction().getC()
                sanitized_code = sanitize_malgne(raw_code)
            else:
                sanitized_code = "// Decompilation Failed"
        except Exception:
            sanitized_code = "// Decompilation Failed"

        nodes.append({
            "id": str(addr),
            "name": func_name,
            "code": sanitized_code,
            "important_api": info["tags"]["important_api"],
        })

        for called_func in info["called"]:
            if called_func.isExternal() or called_func.isThunk():
                continue
            called_addr = called_func.getEntryPoint()
            if called_addr in survivors:
                edges.append({"src": str(addr), "dst": str(called_addr)})
            elif called_addr in visited:
                for transitively_called in visited[called_addr]["called"]:
                    if transitively_called.isExternal() or transitively_called.isThunk():
                        continue
                    tc_addr = transitively_called.getEntryPoint()
                    if tc_addr in survivors and tc_addr != addr:
                        edges.append({"src": str(addr), "dst": str(tc_addr)})

    return nodes, edges


def _run_normal_extraction(program, decompiler, monitor):
    fm = program.getFunctionManager()
    func_mgr = fm.getFunctions(True)

    nodes = []
    edges = []
    count = 0

    for func in func_mgr:
        count += 1
        func_name = func.getName()
        entry_addr = str(func.getEntryPoint())

        try:
            decomp_results = decompiler.decompileFunction(func, 60, monitor)
            if decomp_results and decomp_results.getDecompiledFunction():
                raw_code = decomp_results.getDecompiledFunction().getC()
                sanitized_code = sanitize_malgne(raw_code)
            else:
                sanitized_code = "// Decompilation Failed"
        except Exception:
            sanitized_code = "// Decompilation Failed"

        nodes.append({
            "id": entry_addr,
            "name": func_name,
            "code": sanitized_code,
        })

        try:
            for called_func in func.getCalledFunctions(monitor):
                called_addr = str(called_func.getEntryPoint())
                edges.append({"src": entry_addr, "dst": called_addr})
        except Exception:
            pass

    return nodes, edges


def main():
    parser = argparse.ArgumentParser(description="Ghidra analysis worker")
    parser.add_argument("exe_path", help="Path to executable")
    parser.add_argument("json_output_path", help="Path to write JSON output")
    parser.add_argument("ghidra_dir", help="Ghidra install directory")
    parser.add_argument("--large-file", action="store_true", default=False,
                        help="Enable large file mode (adaptive BFS + filtering)")
    args = parser.parse_args()

    exe_path = os.path.abspath(args.exe_path)
    json_output_path = os.path.abspath(args.json_output_path)
    ghidra_dir = args.ghidra_dir

    if not os.path.exists(exe_path):
        print("ERROR: Executable not found: %s" % exe_path, file=sys.stderr)
        sys.exit(1)

    try:
        import pyghidra
    except ImportError:
        print("ERROR: pyghidra not installed", file=sys.stderr)
        sys.exit(1)

    try:
        pyghidra.start(install_dir=ghidra_dir)
    except Exception as e:
        print("ERROR: Failed to start pyghidra: %s" % e, file=sys.stderr)
        sys.exit(1)

    from java.io import File
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.app.cmd.disassemble import DisassembleCommand

    project_dir = os.path.join(tempfile.gettempdir(), f"argus_ghidra_{uuid.uuid4().hex[:12]}")
    os.makedirs(project_dir, exist_ok=True)

    try:
        project = GhidraProject.openProject(project_dir, "Argus_Project", True)
    except Exception:
        project = GhidraProject.createProject(project_dir, "Argus_Project", True)

    try:
        exe_name = os.path.basename(exe_path)
        try:
            program = project.importProgram(File(exe_path))
        except Exception:
            existing = project.findProgram(File(exe_path).getName())
            if existing:
                program = existing
            else:
                program = None

        if program is None:
            print("ERROR: Could not import program: %s" % exe_name, file=sys.stderr)
            sys.exit(1)

        monitor = ConsoleTaskMonitor()

        if args.large_file:
            try:
                options = program.getOptions("Analyzers")
                for analyzer_name in HEAVY_ANALYZERS:
                    options.setBoolean(analyzer_name, False)
            except Exception:
                pass

        addr_factory = program.getAddressFactory()
        entry_iter = program.getSymbolTable().getExternalEntryPointIterator()
        while entry_iter.hasNext():
            ep = addr_factory.getAddress(str(entry_iter.next()))
            cmd = DisassembleCommand(ep, None, True)
            cmd.applyTo(program, monitor)

        aam = AutoAnalysisManager.getAnalysisManager(program)
        aam.initializeOptions()
        aam.startAnalysis(monitor)

        decompiler = DecompInterface()
        decompiler.openProgram(program)

        try:
            fm = program.getFunctionManager()
            func_count = sum(1 for _ in fm.getFunctions(True))
            use_bfs_mode = args.large_file or func_count > FUNCTION_COUNT_THRESHOLD
            if use_bfs_mode:
                if not args.large_file:
                    print("INFO: %d functions found (threshold=%d) — switching to BFS+filter mode" % (func_count, FUNCTION_COUNT_THRESHOLD), file=sys.stderr)
                nodes, edges = _run_large_file_extraction(program, decompiler, monitor)
            else:
                nodes, edges = _run_normal_extraction(program, decompiler, monitor)
        finally:
            decompiler.dispose()

        if not nodes:
            print("WARNING: No functions found (likely packed/protected): %s" % exe_name, file=sys.stderr)
            try:
                project.close()
            except Exception:
                pass
            sys.exit(2)

        with open(json_output_path, 'w') as f:
            json.dump({"nodes": nodes, "edges": edges}, f, indent=4)

        print("OK: %s — %d functions, %d edges" % (exe_name, len(nodes), len(edges)), file=sys.stderr)

        try:
            project.close()
        except Exception:
            pass

        sys.exit(0)

    except Exception as e:
        print("ERROR: %s" % e, file=sys.stderr)
        import traceback
        traceback.print_exc(file=sys.stderr)
        try:
            project.close()
        except Exception:
            pass
        sys.exit(1)
    finally:
        shutil.rmtree(project_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
