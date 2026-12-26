from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

VERDICT_COLORS = {
    "Benign": colors.HexColor("#16a34a"),
    "Suspicious": colors.HexColor("#d97706"),
    "Malicious": colors.HexColor("#dc2626"),
}

def generate_pdf_report(result: dict, output_path: str) -> str:
    doc = SimpleDocTemplate(output_path, pagesize=A4, title="PhishGuard Analysis Report")
    styles = getSampleStyleSheet()
    verdict = result.get("verdict", "Unknown")
    v_color = VERDICT_COLORS.get(verdict, colors.black)

    title_style = ParagraphStyle("TitleCustom", parent=styles["Title"], textColor=colors.HexColor("#0f172a"))
    verdict_style = ParagraphStyle("Verdict", parent=styles["Heading2"], textColor=v_color)

    story = [
        Paragraph("PhishGuard — Security Analysis Report", title_style),
        Spacer(1, 8),
        Paragraph(f"Verdict: {verdict} (Risk Score: {result.get('risk_score', 0):.1f} / 100)", verdict_style),
        Spacer(1, 10),
    ]

    meta_rows = [
        ["Field", "Value"],
        ["File Name", result.get("file_name", "-")],
        ["Detected Type", result.get("detected_type", "-")],
        ["File Size (bytes)", str(result.get("file_size_bytes", "-"))],
        ["SHA-256", result.get("sha256", "-")[:32] + "..."],
        ["Scoring Mode", result.get("scoring_mode", "-")],
        ["Model Confidence", str(result.get("model_confidence")) if result.get("model_confidence") is not None else "N/A"],
        ["Timestamp (UTC)", result.get("timestamp_utc", "-")],
    ]
    if result.get("decoded_payload"):
        meta_rows.append(["Decoded Payload", str(result["decoded_payload"])[:90]])

    meta_tbl = Table(meta_rows, colWidths=[140, 350])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story += [Paragraph("File Information", styles["Heading3"]), meta_tbl, Spacer(1, 14)]

    story.append(Paragraph("Observed Indicators", styles["Heading3"]))
    for ind in result.get("observed_indicators", []):
        story.append(Paragraph(f"• {ind}", styles["Normal"]))
    story.append(Spacer(1, 14))

    feats = result.get("extracted_features", {})
    if feats:
        feat_rows = [["Feature", "Value"]] + [[k, str(v)] for k, v in feats.items()]
        feat_tbl = Table(feat_rows, colWidths=[240, 250])
        feat_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ]))
        story += [Paragraph("Extracted Static Features", styles["Heading3"]), feat_tbl]

    doc.build(story)
    return output_path
