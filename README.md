# PortSentinel

A web-based port scanner for lab environments. It scans a host with Nmap, rates every open port as High, Medium or Low risk with a plain-language reason, and keeps a history of all scans.

Many users have no visibility of which ports are open on their systems, and even when they do, they cannot tell which ones are dangerous. PortSentinel closes that gap by turning raw scan results into a ranked, readable risk report.

## Features
- **Scan from the browser:** enter a target IP and get service names and versions via Nmap `-sV`.
- **Risk rating:** each open port is matched against a rule table and labeled High, Medium or Low, with the reason it matters.
- **Scan history:** every scan is stored in SQLite and can be reopened later.
- **Printable report:** save any report as a PDF from the browser.
- **Safety guard:** only a single private IP address is accepted. Public IPs, hostnames and ranges are rejected, and the app listens on localhost only.

## Tech stack
Kali Linux, Python 3, Nmap, Flask, SQLite (all free and open source).

## Setup
```bash
sudo apt install -y nmap python3-flask
git clone https://github.com/sonysingh894/portsentinel.git
cd portsentinel
python3 app.py
```
Open http://127.0.0.1:5000 in a browser.

Command-line only (no web UI):
```bash
python3 engine.py <private-ip>
```

## Files
| File | Purpose |
|---|---|
| `engine.py` | Runs Nmap, parses results, applies risk rules, enforces the safety guard |
| `app.py` | Flask web app and SQLite storage |
| `templates/` | HTML pages (scan form, report, history) |
| `sample_report.pdf` | Example report from a scan of Metasploitable2 |

## Screenshots
**Home page**
![Home](portsentinel_screenshots/01_home.png)

**Scan report with risk ratings**
![Report](portsentinel_screenshots/02_report.png)

**Scan history**
![History](portsentinel_screenshots/03_history.png)

**Safety guard rejecting a public IP**
![Guard](portsentinel_screenshots/04_guard.png)

**Backend data stored in SQLite**
![Database](portsentinel_screenshots/05_database.png)

## Ethical use
Only scan systems you own or have permission to test. This project was tested against an intentionally vulnerable VM (Metasploitable2) on an isolated lab network.

## Future scope
- Compare two scans to show what changed
- CVE lookup for detected service versions
- Export reports as CSV and JSON
- User accounts and scheduled scans
- Mobile-friendly interface
