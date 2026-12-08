from html import escape


def html_report(report: dict) -> str:
    rows = "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in
                                      (f["source"], f["category"], f["value"], f["detail"])) + "</tr>"
                   for f in report["findings"])
    errors = "".join(f"<li>{escape(str(e))}</li>" for e in report["errors"])
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>SPECTRA — {escape(report['target'])}</title>
<style>body{{background:#09111f;color:#dbe7ff;font-family:Arial;padding:32px}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #26334d;padding:10px;text-align:left}}h1{{color:#50c8ff}}</style></head>
<body><h1>SPECTRA Investigation Report</h1><p><b>Target:</b>{escape(report['target'])}<br><b>Generated:</b>{escape(report['generated_at'])}</p>
<h2>Findings</h2><table><tr><th>Source</th><th>Category</th><th>Value</th><th>Detail</th></tr>{rows}</table><h2>Errors</h2><ul>{errors}</ul></body></html>"""
