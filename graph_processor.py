import json
import os
import networkx as nx
import re
import numpy as np

BOILERPLATE_REGEX = [r"^__cxa_", r"^_RTC_", r"^_ZSt", r"^_security_", r"^_initterm", r"^_Unwind_", r"^__gxx_", r"^std\."]

def is_garbage_decompilation(code_str):
    overlapping_instr = "WARNING: Instruction at (ram,<ADDR>) overlaps instruction"
    bad_control_flow = "WARNING: Control flow encountered bad instruction data"
    if overlapping_instr in code_str or bad_control_flow in code_str:
        return True
    concat_count = code_str.count("CONCAT")
    carry_count = code_str.count("CARRY")
    if concat_count > 10 or carry_count > 5:
        return True
    return False

def calculate_vikor_scores(G):
    try:
        pagerank = nx.pagerank(G, max_iter=100)
        betweenness = nx.betweenness_centrality(G, normalized=True)
        degree = nx.degree_centrality(G)
    except:
        return {n: 0 for n in G.nodes()}

    nodes = list(G.nodes())
    weights = {'pr': 0.4, 'bw': 0.4, 'deg': 0.2}
    pr_vals = list(pagerank.values())
    bw_vals = list(betweenness.values())
    deg_vals = list(degree.values())
    f_star = {'pr': max(pr_vals), 'bw': max(bw_vals), 'deg': max(deg_vals)}
    f_minus = {'pr': min(pr_vals), 'bw': min(bw_vals), 'deg': min(deg_vals)}
    S_dict, R_dict, Q_dict = {}, {}, {}
    for node in nodes:
        s_sum, r_max = 0, 0
        metrics = {'pr': pagerank[node], 'bw': betweenness[node], 'deg': degree[node]}
        for key in metrics:
            w = weights[key]; f = metrics[key]; f_st = f_star[key]; f_mn = f_minus[key]
            if f_st == f_mn: gap = 0
            else: gap = w * (f_st - f) / (f_st - f_mn)
            s_sum += gap; r_max = max(r_max, gap)
        S_dict[node] = s_sum; R_dict[node] = r_max
    S_star, S_minus = min(S_dict.values()), max(S_dict.values())
    R_star, R_minus = min(R_dict.values()), max(R_dict.values())
    v = 0.5
    for node in nodes:
        s_term = 0 if S_minus == S_star else v * (S_dict[node] - S_star) / (S_minus - S_star)
        r_term = 0 if R_minus == R_star else (1 - v) * (R_dict[node] - R_star) / (R_minus - R_star)
        Q_dict[node] = s_term + r_term
    return Q_dict

def process_ghidra_json(json_path, output_dir="./output_dossiers", vikor_threshold=0.85, scc_size_limit=20):
    if not os.path.exists(output_dir): os.makedirs(output_dir)
    dossier_filename = os.path.basename(json_path).replace("_analysis.json", "_dossier.txt")
    dossier_path = os.path.join(output_dir, dossier_filename)
    if os.path.exists(dossier_path): return dossier_path

    print(f"[*] Processing graph for {dossier_filename}...")

    with open(json_path, 'r') as f: data = json.load(f)

    G = nx.DiGraph()
    for node in data['nodes']: G.add_node(node['id'], name=node.get('name', 'unknown'), code=node.get('code', ''))
    for edge in data['edges']: G.add_edge(edge['src'], edge['dst'])

    print("    [*] Resolving Strongly Connected Components (SCCs)...")
    sccs = list(nx.strongly_connected_components(G))
    macro_node_counter = 0

    for scc in sccs:
        if len(scc) <= 1:
            continue

        if len(scc) > scc_size_limit:
            macro_node_id = f"MACRO_OBFUSCATION_VM_{macro_node_counter}"
            macro_node_counter += 1
            entry_node = None
            for node in scc:
                for pred in G.predecessors(node):
                    if pred not in scc:
                        entry_node = node
                        break
                if entry_node: break
            meta_code = f"// [ABSTRACTED: Custom Virtual Machine / Obfuscation Loop]\n// Size: {len(scc)} nodes\n// This component is a massive mutual recursion likely used to hide logic.\n"
            G.add_node(macro_node_id, name=macro_node_id, code=meta_code)
            if entry_node:
                for pred in list(G.predecessors(entry_node)):
                    if pred not in scc:
                        G.add_edge(pred, macro_node_id)
            for node in scc:
                for succ in list(G.successors(node)):
                    if succ not in scc:
                        G.add_edge(macro_node_id, succ)
            for node in scc:
                G.remove_node(node)
            print(f"        [+] Abstracted large SCC ({len(scc)} nodes) into {macro_node_id}")
        else:
            subgraph = G.subgraph(scc)
            edges_in_scc = list(subgraph.edges())
            if edges_in_scc:
                edge_to_remove = edges_in_scc[-1]
                G.remove_edge(edge_to_remove[0], edge_to_remove[1])

    print("    [*] Calculating VIKOR scores and filtering boilerplate...")
    vikor_scores = calculate_vikor_scores(G)
    nodes_to_collapse = []

    for node_id in list(G.nodes()):
        name = G.nodes[node_id].get('name', '')
        code = G.nodes[node_id].get('code', '')
        q_score = vikor_scores.get(node_id, 1.0)

        is_untouchable = any(api in code for api in ['VirtualAlloc', 'CreateProcess', 'WriteProcessMemory', 'RegSetValue', 'GetAsyncKeyState', 'InternetConnect', 'URLDownload'])
        is_macro_vm = "MACRO_OBFUSCATION_VM" in name

        is_regex_boilerplate = any(re.search(p, name) for p in BOILERPLATE_REGEX)
        is_low_importance = q_score > vikor_threshold

        if (is_regex_boilerplate or is_low_importance) and not is_untouchable and not is_macro_vm:
            nodes_to_collapse.append(node_id)

    for node in nodes_to_collapse:
        preds = list(G.predecessors(node))
        succs = list(G.successors(node))
        for p in preds:
            for s in succs:
                if p != s: G.add_edge(p, s)
        G.remove_node(node)

    print(f"    [+] Collapsed {len(nodes_to_collapse)} boilerplate nodes. Remaining: {G.number_of_nodes()}")

    try:
        final_sorted_nodes = list(nx.topological_sort(G))
    except nx.NetworkXUnfeasible:
        print("    [!] Warning: Graph still has cycles. Falling back to standard iteration.")
        final_sorted_nodes = list(G.nodes())

    dossier_text = f"=== MALWARE STATIC DOSSIER (VIKOR Filtered, SCC Resolved, Topologically Sorted) ===\n\n"
    for node_id in final_sorted_nodes:
        if G.has_node(node_id):
            name = G.nodes[node_id].get('name', 'unknown')
            code = G.nodes[node_id].get('code', '')
            if is_garbage_decompilation(code):
                clean_code = f"// [PACKED/VIRTUALIZED STUB: Function {name} contains highly obfuscated/unreadable control flow. Likely an unpacker or VM dispatcher.]\n"
            else:
                clean_code = code
            dossier_text += f"// --- Function: {name} ---\n{clean_code}\n\n"

    with open(dossier_path, 'w') as f:
        f.write(dossier_text)

    print(f"[+] Clean Dossier saved to: {dossier_path}")
    return dossier_path

if __name__ == "__main__":
    JSON_FILE = "./output_json/Backdoor.Win32.Tyupkin.h.exe.ViR_analysis.json"
    if os.path.exists(JSON_FILE):
        process_ghidra_json(JSON_FILE, scc_size_limit=20)
    else:
        print(f"[!] JSON file not found.")
