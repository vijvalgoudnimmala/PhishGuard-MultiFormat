import math
import os
import re
import zipfile

VBA_KEYWORDS = [
    "autoopen", "autoclose", "document_open", "shell", "createobject",
    "powershell", "wscript", "cmd.exe", "urldownloadtofile", "execute", "eval"
]

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)

def extract_docx_features(file_path: str) -> dict:
    file_size = os.path.getsize(file_path)
    with open(file_path, "rb") as f:
        raw = f.read()

    ole_count = 0
    ole_types = set()
    macro_present = 0
    dde_present = 0
    vba_keywords_count = 0
    struct_content_type = 0
    struct_part_name = 0
    struct_pos = 0

    try:
        with zipfile.ZipFile(file_path, "r") as z:
            names = z.namelist()
            for name in names:
                low = name.lower()
                if "vbaProject".lower() in low or low.endswith(".bin"):
                    if "vbaproject" in low:
                        macro_present = 1
                if "embeddings/" in low:
                    ole_count += 1
                    ext = os.path.splitext(low)[1] or "unknown"
                    ole_types.add(ext)

                if low.endswith(".xml") or low.endswith(".rels") or "vbaproject" in low:
                    content = z.read(name).decode("latin-1", errors="ignore")
                    content_low = content.lower()
                    if "ddeauto" in content_low or "dde " in content_low:
                        dde_present = 1
                    if "vbaproject" in low or "macro" in low:
                        vba_keywords_count += sum(content_low.count(kw) for kw in VBA_KEYWORDS)
                    struct_content_type += content.count("ContentType=")
                    struct_part_name += content.count("PartName=")
                    struct_pos += len(re.findall(r'\bpos="', content))
    except zipfile.BadZipFile:
        pass

    return {
        "ole_object_count": ole_count,
        "ole_object_type_count": len(ole_types),
        "macro_present": macro_present,
        "dde_present": dde_present,
        "vba_keywords_count": vba_keywords_count,
        "entropy": round(_shannon_entropy(raw), 5),
        "struct_ContentType": struct_content_type,
        "struct_PartName": struct_part_name,
        "file_size": file_size,
        "struct_pos": struct_pos,
    }
