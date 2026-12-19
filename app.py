import sqlite3
import subprocess
from datetime import datetime

from flask import Flask, abort, g, redirect, render_template, request, url_for

from engine import run_scan

DB = "portsentinel.db"
app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                open_count INTEGER, high INTEGER, medium INTEGER, low INTEGER
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id),
                port INTEGER, protocol TEXT, service TEXT,
                version TEXT, risk TEXT, reason TEXT
            );
        """)


@app.route("/")
def index():
    return render_template("index.html", error=None)


@app.route("/scan", methods=["POST"])
def scan():
    target = request.form.get("target", "").strip()
    try:
        findings = run_scan(target)
    except (ValueError, RuntimeError, subprocess.TimeoutExpired) as e:
        return render_template("index.html", error=str(e)), 400

    counts = {r: sum(1 for f in findings if f["risk"] == r)
              for r in ("High", "Medium", "Low")}
    db = get_db()
    cur = db.execute(
        "INSERT INTO scans (target, scanned_at, open_count, high, medium, low) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (target, datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         len(findings), counts["High"], counts["Medium"], counts["Low"]))
    scan_id = cur.lastrowid
    db.executemany(
        "INSERT INTO findings (scan_id, port, protocol, service, version, risk, reason) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(scan_id, f["port"], f["protocol"], f["service"],
          f["version"], f["risk"], f["reason"]) for f in findings])
    db.commit()
    return redirect(url_for("result", scan_id=scan_id))


@app.route("/scan/<int:scan_id>")
def result(scan_id):
    db = get_db()
    scan_row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan_row is None:
        abort(404)
    rows = db.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY "
        "CASE risk WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END, port",
        (scan_id,)).fetchall()
    return render_template("result.html", scan=scan_row, findings=rows)


@app.route("/history")
def history():
    scans = get_db().execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    return render_template("history.html", scans=scans)


init_db()

if __name__ == "__main__":
    # Bound to localhost only: the tool is reachable from this machine alone.
    app.run(host="127.0.0.1", port=5000, debug=False)
