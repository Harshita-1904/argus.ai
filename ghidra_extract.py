# @category Analysis
import json
import re
import ghidra.app.decompiler as decomp

def sanitize_malgne(code_str):
    s = code_str
    s = re.sub(r'0x[0-9a-fA-F]+', '<ADDR>', s)
    s = re.sub(r'(?<=[,\s])\b[0-9]+\b', '<IMM>', s)
    return s

def extract_features(output_json_path):
    decompiler = decomp.DecompInterface()
    decompiler.openProgram(currentProgram)

    fm = currentProgram.getFunctionManager()
    func_mgr = fm.getFunctions(True)

    results = {"nodes": [], "edges": []}

    print("[*] Starting extraction...")

    for func in func_mgr:
        func_name = func.getName()
        entry_addr = str(func.getEntryPoint())

        decompile_results = decompiler.decompileFunction(func, 60, monitor)
        if decompile_results and decompile_results.decompiledFunction:
            raw_code = decompile_results.decompiledFunction.getC()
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

    with open(output_json_path, 'w') as f:
        json.dump(results, f, indent=4)
    print(f"[+] Extraction complete. Saved to {output_json_path}")

output_path = getScriptArgs()[0]
extract_features(output_path)
