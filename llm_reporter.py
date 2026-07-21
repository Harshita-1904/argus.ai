import os
import json
from openai import OpenAI
from pydantic import BaseModel, Field

class TTPEvidence(BaseModel):
    ttp_id: str = Field(description="MITRE ATT&CK ID, e.g., T1055.001")
    ttp_name: str = Field(description="Name of the technique")
    confidence: str = Field(description="High, Medium, or Low")
    evidence: str = Field(description="Brief quote or description from the dossier proving this TTP")

class MalwareReport(BaseModel):
    malware_family: str = Field(description="Predicted malware family or 'Unknown Packed'")
    executive_summary: str = Field(description="2-3 sentence summary of what the malware attempts to do")
    ttps: list[TTPEvidence] = Field(description="List of mapped MITRE ATT&CK techniques")
    obfuscation_detected: str = Field(description="Yes or No, based on [PACKED/VIRTUALIZED STUB] comments")

def generate_threat_report(dossier_path, output_dir="./final_reports"):
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    if not os.path.exists(dossier_path):
        print(f"[!] Dossier not found at {dossier_path}")
        return

    with open(dossier_path, 'r') as f:
        dossier_text = f.read()

    api_key = os.environ.get("GLM_API_KEY", "")
    base_url = os.environ.get("LLM_BASE_URL", "https://open.bigmodel.cn/api/paas/v4/")
    model_name = os.environ.get("LLM_MODEL", "glm-4-flash")

    print(f"[*] Sending dossier to {model_name} via {base_url}...")
    print(f"    Dossier size: {len(dossier_text)} chars")
    print(f"    Sending first 15000 chars to LLM...")

    client = OpenAI(api_key=api_key, base_url=base_url)

    prompt = f"""You are an expert malware reverse engineer. Analyze the following static malware dossier and produce a structured threat intelligence report.

CRITICAL RULES:
1. The code has been OOV-sanitized: `<ADDR>` means a memory address, `<IMM>` means a constant number.
2. The code is topologically sorted (reads like execution order).
3. If you see `[PACKED/VIRTUALIZED STUB]`, do NOT try to guess the payload. Just map the obfuscation technique (T1027).
4. Only map MITRE ATT&CK TTPs that you can clearly see in the code or metadata. Do not hallucinate APIs that are not there.

Respond with a JSON object matching this exact schema:
{{
  "malware_family": "string - predicted family or Unknown Packed",
  "executive_summary": "string - 2-3 sentence summary",
  "ttps": [
    {{
      "ttp_id": "string - MITRE ATT&CK ID like T1055.001",
      "ttp_name": "string - technique name",
      "confidence": "string - High, Medium, or Low",
      "evidence": "string - brief evidence from dossier"
    }}
  ],
  "obfuscation_detected": "string - Yes or No"
}}

=== DOSSIER START ===
{dossier_text[:15000]}
=== DOSSIER END ===
"""

    try:
        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": "You are a malware reverse engineering expert. Always respond with valid JSON only. No markdown, no explanations outside JSON."},
                {"role": "user", "content": prompt}
            ],
            temperature=0,
            max_tokens=4096
        )

        raw_response = response.choices[0].message.content.strip()

        if raw_response.startswith("```"):
            raw_response = raw_response.split("\n", 1)[1].rsplit("```", 1)[0].strip()

        report_data = json.loads(raw_response)

        report_filename = os.path.basename(dossier_path).replace("_dossier.txt", "_report.json")
        report_path = os.path.join(output_dir, report_filename)

        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=4)

        print(f"[+] Threat Intelligence Report saved to: {report_path}")

        print("\n" + "="*60)
        print("  MALWARE THREAT INTELLIGENCE REPORT")
        print("="*60)
        print(f"\n  Family: {report_data.get('malware_family', 'N/A')}")
        print(f"\n  Summary: {report_data.get('executive_summary', 'N/A')}")
        print(f"\n  Obfuscation: {report_data.get('obfuscation_detected', 'N/A')}")
        print(f"\n  MITRE ATT&CK TTPs:")
        for ttp in report_data.get('ttps', []):
            print(f"    [{ttp.get('confidence','?')}] {ttp.get('ttp_id','?')} - {ttp.get('ttp_name','?')}")
            print(f"           Evidence: {ttp.get('evidence','?')}")
        print("="*60)

        return report_path

    except json.JSONDecodeError as e:
        print(f"[!] JSON parse error: {e}")
        print(f"    Raw response saved for inspection.")
        err_path = os.path.join(output_dir, "raw_llm_response.txt")
        with open(err_path, 'w') as f:
            f.write(raw_response)
        print(f"    Saved to: {err_path}")
        return None
    except Exception as e:
        print(f"[!] LLM Error: {e}")
        return None

if __name__ == "__main__":
    DOSSIER_FILE = "./output_dossiers/Backdoor.Win32.Tyupkin.h.exe.ViR_dossier.txt"
    generate_threat_report(DOSSIER_FILE)
