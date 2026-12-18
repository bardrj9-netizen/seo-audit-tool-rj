"""Web app: submit a URL, watch progress, read and download the report."""
import asyncio
import csv
import io
import json
import logging
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager, closing
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from crawler import Crawler, CrawlError, Settings, normalize, site_key
from rules import audit

env = os.environ.get
DB = env("DB_PATH", "audits.db")
MAX_PAGES = int(env("MAX_PAGES", "200"))
MAX_SECONDS = int(env("MAX_SECONDS", "300"))
MAX_RUNNING = int(env("MAX_RUNNING", "3"))      # audits at the same time
MAX_WAITING = int(env("MAX_WAITING", "20"))     # running and queued audits
PER_HOUR = int(env("AUDITS_PER_HOUR", "5"))     # per visitor IP
KEEP_DAYS = int(env("KEEP_DAYS", "7"))
USER_AGENT = env("USER_AGENT", "SiteAuditBot/1.0")
ALLOW_PRIVATE = env("ALLOW_PRIVATE", "0") == "1"  # never enable on a public server

log = logging.getLogger("audit")
active: dict[str, dict] = {}
recent: dict[str, deque] = defaultdict(deque)
tasks: set[asyncio.Task] = set()
slots = asyncio.Semaphore(MAX_RUNNING)


def db():
    con = sqlite3.connect(DB, timeout=10)
    con.execute("CREATE TABLE IF NOT EXISTS audits "
                "(id TEXT PRIMARY KEY, created REAL, report TEXT)")
    return closing(con)


def save(audit_id: str, report: dict):
    with db() as con, con:
        con.execute("DELETE FROM audits WHERE created < ?", (time.time() - KEEP_DAYS * 86400,))
        con.execute("INSERT INTO audits VALUES (?, ?, ?)",
                    (audit_id, time.time(), json.dumps(report)))


def load(audit_id: str) -> dict:
    with db() as con:
        row = con.execute("SELECT report FROM audits WHERE id = ? AND created > ?",
                          (audit_id, time.time() - KEEP_DAYS * 86400)).fetchone()
    if not row:
        raise HTTPException(404, "Report not found. It may have expired.")
    return json.loads(row[0])


async def work(audit_id: str, url: str):
    job = active[audit_id]
    try:
        async with slots:
            job["state"] = "running"
            cfg = Settings(user_agent=USER_AGENT, max_pages=MAX_PAGES,
                           max_seconds=MAX_SECONDS, allow_private=ALLOW_PRIVATE)
            crawl = await Crawler(url, cfg, lambda d, f: job.update(done=d, found=f)).run()
            report = await asyncio.to_thread(audit, crawl)
            report["state"] = "done"
    except CrawlError as exc:
        report = {"state": "failed", "message": str(exc)}
    except Exception:
        log.exception("Audit failed: %s", url)
        report = {"state": "failed", "message": "Something went wrong on our side. Please try again."}
    try:
        await asyncio.to_thread(save, audit_id, report)
    finally:
        active.pop(audit_id, None)


@asynccontextmanager
async def lifespan(_):
    yield
    for task in tasks:
        task.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def headers(request: Request, call_next):
    res = await call_next(request)
    res.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["Referrer-Policy"] = "no-referrer"  # report links are private
    if request.url.path.startswith("/api/"):
        res.headers["X-Robots-Tag"] = "noindex"
        res.headers["Cache-Control"] = "no-store"
    return res


class NewAudit(BaseModel):
    url: str = Field(min_length=3, max_length=2000)


@app.post("/api/audits", status_code=202)
async def create(body: NewAudit, request: Request):
    raw = body.url.strip()
    url = normalize(raw if "://" in raw else "https://" + raw)
    if not url:
        raise HTTPException(422, "Enter a web address such as example.com")

    now, ip = time.time(), request.client.host if request.client else "unknown"
    for key in [k for k, v in recent.items() if not v or v[-1] < now - 3600]:
        del recent[key]
    history = recent[ip]
    while history and history[0] < now - 3600:
        history.popleft()
    if len(history) >= PER_HOUR:
        raise HTTPException(429, f"You can run {PER_HOUR} audits per hour. Please try again later.")
    if any(j["site"] == site_key(url) for j in active.values()):
        raise HTTPException(409, "This site is being audited right now. Try again in a few minutes.")
    if len(active) >= MAX_WAITING:
        raise HTTPException(503, "We are busy right now. Please try again in a few minutes.")

    history.append(now)
    audit_id = secrets.token_urlsafe(16)
    active[audit_id] = {"state": "waiting", "site": site_key(url), "done": 0, "found": 1}
    task = asyncio.create_task(work(audit_id, url))
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    return {"id": audit_id}


@app.get("/api/audits/{audit_id}")
async def read(audit_id: str):
    if job := active.get(audit_id):
        return {**job, "limit": MAX_PAGES}
    return await asyncio.to_thread(load, audit_id)


def safe_cell(value):
    """Stop text from a crawled site running as a spreadsheet formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


@app.get("/api/audits/{audit_id}/{kind}.csv")
def export(audit_id: str, kind: str):
    if kind not in ("issues", "pages"):
        raise HTTPException(404, "Not found")
    report = load(audit_id)
    if report["state"] != "done":
        raise HTTPException(404, "This audit has no report.")
    if kind == "pages":
        rows = report["pages"]
    else:
        rows = [{"severity": i["severity"], "issue": i["title"], "url": u["url"],
                 "detail": u["detail"], "how_to_fix": i["fix"]}
                for i in report["issues"] for u in i["urls"]]
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, rows[0].keys())
        writer.writeheader()
        writer.writerows({k: safe_cell(v) for k, v in row.items()} for row in rows)
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="seo-{kind}.csv"'})


STATIC = Path(__file__).parent / "static"


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
