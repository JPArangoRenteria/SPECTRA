import logging
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from .database import get_investigation, list_investigations, save_investigation
from .graph import build_graph
from .models import Investigation
from .reports import html_report
from .sources import (certificate_transparency, dns_intelligence, github_intelligence,
                      http_header_analysis, normalize_target, rdap_intelligence)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
app = FastAPI(title="SPECTRA", version="0.1.0", description="Passive OSINT and infrastructure intelligence")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/v1/investigate")
async def investigate(domain: str = Query(...), include_headers: bool = False, authorized: bool = False):
    try:
        domain = normalize_target(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if include_headers and not authorized:
        raise HTTPException(status_code=400, detail="Header checks require explicit authorization confirmation")

    inv = Investigation(domain)
    await dns_intelligence(domain, inv)
    await rdap_intelligence(domain, inv)
    await certificate_transparency(domain, inv)
    await github_intelligence(domain, inv)
    if include_headers:
        await http_header_analysis(domain, inv)

    report = inv.to_dict()
    report["graph"] = build_graph(report)
    investigation_id = save_investigation(domain, report)
    return {"id": investigation_id, **report}


@app.get("/api/v1/investigations")
async def investigations(limit: int = Query(50, ge=1, le=100)):
    return list_investigations(limit)


@app.get("/api/v1/investigations/{investigation_id}")
async def investigation(investigation_id: int):
    report = get_investigation(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return report


@app.get("/api/v1/investigations/{investigation_id}/report.html", response_class=HTMLResponse)
async def html_report_endpoint(investigation_id: int):
    report = get_investigation(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return html_report(report)
