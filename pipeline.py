import json
import os
import re
import time
import pyghidra

GHIDRA_INSTALL_DIR = os.path.expanduser("~/Downloads/ghidra_12.1_PUBLIC")

def sanitize_malgne(code_str):
    s = code_str
    s = re.sub(r'0x[0-9a-fA-F]+', '<ADDR>', s)
    s = re.sub(r'(?<=[,\s])\b[0-9]+\b', '<IMM>', s)
    return s

def run_ghidra_extraction(exe_path, output_dir="./output_json"):
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    exe_name = os.path.basename(exe_path)
    json_output_path = os.path.abspath(os.path.join(output_dir, f"{exe_name}_analysis.json"))

    if os.path.exists(json_output_path):
        print(f"[-] Already analyzed: {exe_name}")
        return json_output_path

    print(f"[+] Running Ghidra via PyGhidra on {exe_name}...")

    pyghidra.start(GHIDRA_INSTALL_DIR)

    from java.io import File
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    project_dir = os.path.abspath("./temp_ghidra_project")
    os.makedirs(project_dir, exist_ok=True)

    try:
        project = GhidraProject.openProject(project_dir, "Drishti_Project", True)
    except Exception:
        project = GhidraProject.createProject(project_dir, "Drishti_Project", True)

    try:
        exe_abs = os.path.abspath(exe_path)
        print(f"[+] Importing {exe_name}...")
        program = project.importProgram(File(exe_abs))

        if program is None:
            print(f"[!] Failed to import {exe_name}")
            return None

        print(f"[+] Auto-analysis running (triggered by import)...")
        time.sleep(5)

        monitor = ConsoleTaskMonitor()
        print(f"[+] Extracting functions and decompiling...")

        decompiler = DecompInterface()
        decompiler.openProgram(program)

        fm = program.getFunctionManager()
        func_mgr = fm.getFunctions(True)

        results = {"nodes": [], "edges": []}
        count = 0

        for func in func_mgr:
            count += 1
            func_name = func.getName()
            entry_addr = str(func.getEntryPoint())

            decompile_results = decompiler.decompileFunction(func, 60, monitor)
            if decompile_results and decompile_results.getDecompiledFunction():
                raw_code = decompile_results.getDecompiledFunction().getC()
                sanitized_code = sanitize_malgne(raw_code)
            else:
                sanitized_code = "// Decompilation Failed"

            results["nodes"].append({
                "id": entry_addr,
                "name": func_name,
                "code": sanitized_code
            })

            for called_func in func.getCalledFunctions(monitor):
                called_addr = str(called_func.getEntryPoint())
                results["edges"].append({
                    "src": entry_addr,
                    "dst": called_addr
                })

            if count % 50 == 0:
                print(f"    ... processed {count} functions")

        decompiler.dispose()

        with open(json_output_path, 'w') as f:
            json.dump(results, f, indent=4)
        print(f"[+] Extraction complete. Saved to {json_output_path}")
        print(f"[+] Extracted {len(results['nodes'])} functions and {len(results['edges'])} edges.")

        try:
            project.close()
        except Exception:
            pass

        return json_output_path

    except Exception as e:
        print(f"[!] Error during analysis: {e}")
        import traceback
        traceback.print_exc()
        try:
            project.close()
        except Exception:
            pass
        return None

if __name__ == "__main__":
    test_file = "./data/malware/Backdoor.Win32.Tyupkin.h.exe.ViR"

    if os.path.exists(test_file):
        json_path = run_ghidra_extraction(test_file)
        if json_path:
            with open(json_path, 'r') as f:
                data = json.load(f)
                print(f"[+] Final: {len(data['nodes'])} functions and {len(data['edges'])} edges.")
    else:
        print("[!] Test file not found. Please check the path.")
