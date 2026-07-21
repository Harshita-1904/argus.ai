import os
from datetime import datetime

from fpdf import FPDF, XPos, YPos


class _ReportPDF(FPDF):
    def header(self):
        self.set_fill_color(30, 41, 59)
        self.rect(0, 0, self.w, 28, 'F')
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(255, 255, 255)
        self.cell(0, 14, 'argus.ai Threat Report', 0, 1, 'L')
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}  |  argus.ai v2.0  |  {datetime.now().strftime("%Y-%m-%d")}', 0, 0, 'C')

    def section_header(self, title):
        self.ln(3)
        self.set_fill_color(59, 130, 246)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 11)
        self.cell(0, 8, f'  {title}', 0, 1, 'L', fill=True)
        self.set_text_color(0, 0, 0)
        self.ln(2)

    def kv_table(self, rows):
        self.set_font('Helvetica', '', 9)
        for label, value in rows:
            self.set_fill_color(241, 245, 249)
            self.set_text_color(100, 116, 139)
            self.cell(60, 6, f' {label}', 0, 0, 'L', fill=True)
            self.set_text_color(15, 23, 42)
            val = str(value) if value is not None else 'N/A'
            self.cell(0, 6, f' {val[:120]}', 0, 1, 'L')
        self.ln(1)

    def body_text(self, text):
        self.set_font('Helvetica', '', 9)
        self.set_text_color(30, 41, 59)
        if not text:
            text = 'N/A'
        self.multi_cell(0, 5, str(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)


def generate_pdf_report(report, output_path):
    pdf = _ReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    fi = report.get('file_information', {})
    hashes = fi.get('hashes', {})
    meta = report.get('report_metadata', {})

    pdf.section_header('File Information')
    pdf.kv_table([
        ('File Name', fi.get('file_name', 'N/A')),
        ('File Size', fi.get('file_size', 'N/A')),
        ('File Type', fi.get('file_type', 'N/A')),
        ('Entropy', fi.get('entropy', 'N/A')),
        ('SHA256', hashes.get('sha256', 'N/A')),
        ('MD5', hashes.get('md5', 'N/A')),
        ('SHA1', hashes.get('sha1', 'N/A')),
    ])

    pdf.section_header('Malware Family Identification')
    pdf.kv_table([
        ('Family', report.get('malware_family', 'Unknown')),
        ('Confidence', report.get('family_match_confidence', '0%')),
    ])
    pdf.body_text(report.get('family_description', 'N/A'))

    pdf.section_header('Executive Summary')
    pdf.body_text(report.get('executive_summary', 'N/A'))

    if report.get('is_benign'):
        pdf.section_header('Benign Software Detected')
        pdf.body_text('This file has been identified as legitimate software, not malware.')
        for reason in report.get('benign_reasons', []):
            pdf.body_text(f'  - {reason}')
    else:
        ttps = report.get('ttps', [])
        if ttps:
            pdf.section_header(f'MITRE ATT&CK TTPs ({len(ttps)} detected)')
            for ttp in ttps:
                conf = ttp.get('confidence', '?')
                tid = ttp.get('ttp_id', '?')
                tname = ttp.get('ttp_name', '?')
                tactic = ttp.get('tactic', '')
                evidence = ttp.get('evidence', '')

                pdf.set_font('Helvetica', 'B', 9)
                pdf.set_text_color(59, 130, 246)
                pdf.cell(0, 6, f'  [{conf}] {tid} - {tname}', 0, 1)
                if tactic:
                    pdf.set_font('Helvetica', 'I', 8)
                    pdf.set_text_color(100, 116, 139)
                    pdf.cell(0, 5, f'    Tactic: {tactic}', 0, 1)
                if evidence:
                    ev_text = evidence if isinstance(evidence, str) else '; '.join(str(e) for e in evidence)
                    pdf.set_font('Helvetica', '', 8)
                    pdf.set_text_color(60, 60, 60)
                    pdf.multi_cell(0, 4, f'    Evidence: {ev_text[:300]}', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                pdf.ln(1)

        iocs = report.get('iocs_and_artifacts', {})
        if iocs:
            pdf.section_header('IOCs and Artifacts')
            for key, val in iocs.items():
                if not val:
                    continue
                if isinstance(val, list):
                    pdf.set_font('Helvetica', 'B', 9)
                    pdf.set_text_color(100, 116, 139)
                    pdf.cell(0, 6, f'  {key}:', 0, 1)
                    for item in val[:20]:
                        pdf.set_font('Helvetica', '', 8)
                        pdf.set_text_color(30, 41, 59)
                        pdf.cell(0, 5, f'    - {item}', 0, 1)
                else:
                    pdf.kv_table([(key, val)])
            pdf.ln(1)

        yara_matches = report.get('yara_scan', {}).get('matches', [])
        if yara_matches:
            pdf.section_header(f'YARA Rule Matches ({len(yara_matches)})')
            for m in yara_matches:
                severity = m.get('meta', {}).get('severity', 'unknown')
                pdf.set_font('Helvetica', 'B', 9)
                pdf.set_text_color(220, 38, 38)
                pdf.cell(0, 6, f'  [{severity.upper()}] {m["rule"]}', 0, 1)
                desc = m.get('meta', {}).get('description', '')
                if desc:
                    pdf.set_font('Helvetica', '', 8)
                    pdf.set_text_color(60, 60, 60)
                    pdf.multi_cell(0, 4, f'    {desc}', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1)

    if report.get('obfuscation_details'):
        obf = report['obfuscation_details']
        pdf.section_header('Obfuscation Analysis')
        pdf.kv_table([
            ('Obfuscation Detected', report.get('obfuscation_detected', 'No')),
            ('Packed Functions', obf.get('packed_functions', 0)),
            ('Readable Functions', obf.get('readable_functions', 0)),
            ('Total Functions', obf.get('total_functions', 0)),
            ('Obfuscation Ratio', obf.get('obfuscation_ratio', '0%')),
        ])

    if report.get('is_packed'):
        pdf.section_header('Packed Binary')
        pdf.kv_table([
            ('Packed', 'Yes'),
            ('UPX Decompressed', 'Yes' if report.get('upx_decompressed') else 'No'),
        ])

    llm = report.get('llm_analysis')
    if llm:
        pdf.section_header(f'LLM Threat Assessment ({report.get("llm_model", "N/A")})')
        if llm.get('malware_category'):
            pdf.kv_table([('Malware Category', llm['malware_category'])])
        pdf.body_text(llm.get('executive_summary', 'N/A'))
        if llm.get('reasoning'):
            pdf.ln(1)
            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(100, 116, 139)
            pdf.cell(0, 6, '  Analysis Reasoning:', 0, 1)
            pdf.set_font('Courier', '', 7)
            pdf.set_text_color(30, 41, 59)
            reasoning = llm['reasoning']
            for line in reasoning.split('\n'):
                pdf.multi_cell(0, 4, f'    {line}', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        caps = llm.get('capabilities', [])
        if caps:
            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(100, 116, 139)
            pdf.cell(0, 6, '  Capabilities:', 0, 1)
            for cap in caps:
                pdf.set_font('Helvetica', '', 8)
                pdf.set_text_color(30, 41, 59)
                pdf.cell(0, 5, f'    - {cap}', 0, 1)
        if llm.get('recommendations'):
            pdf.ln(1)
            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(100, 116, 139)
            pdf.cell(0, 6, '  Recommendations:', 0, 1)
            pdf.body_text(llm['recommendations'])

    pdf.section_header('Report Metadata')
    pdf.kv_table([
        ('Generated At', meta.get('generated_at', 'N/A')),
        ('Tool', meta.get('tool', 'argus.ai v2.0')),
        ('Report Source', meta.get('report_source', 'N/A')),
        ('Analysis Confidence', report.get('analysis_confidence', 'N/A')),
    ])

    pdf.output(output_path)
    return output_path
