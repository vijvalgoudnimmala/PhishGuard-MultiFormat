import math
import re
import zipfile
from openpyxl import load_workbook

def _text_entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)

def extract_xlsx_features(file_path: str) -> dict:
    numeric_cells = 0
    string_cells = 0
    str_lengths = []
    all_text_parts = []

    try:
        wb = load_workbook(file_path, read_only=True, data_only=False)
        for sheet in wb.worksheets:
            for row in sheet.iter_rows(values_only=True):
                for val in row:
                    if val is None:
                        continue
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        numeric_cells += 1
                    else:
                        s = str(val)
                        string_cells += 1
                        str_lengths.append(len(s))
                        if len(all_text_parts) < 5000:
                            all_text_parts.append(s)
        wb.close()
    except Exception:
        pass

    vba_text = ""
    remote_template = 0
    try:
        with zipfile.ZipFile(file_path, "r") as z:
            for name in z.namelist():
                low = name.lower()
                if "vbaproject" in low:
                    vba_text += z.read(name).decode("latin-1", errors="ignore") + "\n"
                if low.endswith(".rels"):
                    rel_data = z.read(name).decode("latin-1", errors="ignore").lower()
                    if 'targetmode="external"' in rel_data and ("template" in rel_data or "http" in rel_data):
                        remote_template = 1
    except zipfile.BadZipFile:
        pass

    tokens = re.findall(r"[A-Za-z_]\w*", vba_text)
    lines = vba_text.splitlines() if vba_text else []
    ops = re.findall(r"[+\-*/]|\bMod\b", vba_text, flags=re.IGNORECASE)
    chr_calls = len(re.findall(r"\bChrW?\s*\(", vba_text, flags=re.IGNORECASE))

    return {
        "entropy_of_text": round(_text_entropy(" ".join(all_text_parts)[:20000]), 5),
        "macro_chr_count": chr_calls,
        "macro_vocab_size": len(set(t.lower() for t in tokens)),
        "macro_arithmetic_operator_count": len(ops),
        "macro_token_count": len(tokens),
        "macro_max_line_length": max((len(l) for l in lines), default=0),
        "remote_template_present": remote_template,
        "numeric_cell_count": numeric_cells,
        "string_cell_count": string_cells,
        "avg_cell_length": round(sum(str_lengths) / max(len(str_lengths), 1), 4),
    }
