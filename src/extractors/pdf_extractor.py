import math
import os
import re
import fitz  # PyMuPDF

FILTER_NAMES = [
    b"/FlateDecode", b"/LZWDecode", b"/ASCIIHexDecode", b"/ASCII85Decode",
    b"/RunLengthDecode", b"/DCTDecode", b"/JPXDecode", b"/JBIG2Decode", b"/CCITTFaxDecode"
]

def _bytes_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)

def extract_pdf_features(file_path: str) -> dict:
    file_size = os.path.getsize(file_path)
    with open(file_path, "rb") as f:
        raw = f.read()

    valid_header = int(bool(re.match(rb"^%PDF-\d\.\d", raw[:16])))
    object_count = len(re.findall(rb"\b\d+\s+\d+\s+obj\b", raw))
    streams = re.findall(rb"stream\r?\n(.*?)\r?\nendstream", raw, flags=re.DOTALL)
    stream_count = len(re.findall(rb"\bstream\b", raw))
    endstream_count = len(re.findall(rb"\bendstream\b", raw))
    total_filters = sum(raw.count(flt) for flt in FILTER_NAMES)
    entropy_of_streams = (
        sum(_bytes_entropy(s) for s in streams) / len(streams) if streams else 0.0
    )

    text_length = 0
    title_chars = 0
    metadata_size = 0
    try:
        doc = fitz.open(file_path)
        meta = doc.metadata or {}
        title_chars = len(str(meta.get("title") or ""))
        xmp = doc.get_xml_metadata() or ""
        metadata_size = len(xmp.encode("utf-8"))
        for page in doc:
            text_length += len(page.get_text("text"))
        doc.close()
    except Exception:
        pass

    return {
        "text_length": text_length,
        "total_filters": total_filters,
        "title_chars": title_chars,
        "file_size": file_size,
        "object_count": object_count,
        "stream_count": stream_count,
        "endstream_count": endstream_count,
        "metadata_size": metadata_size,
        "valid_pdf_header": valid_header,
        "entropy_of_streams": round(entropy_of_streams, 5),
    }
