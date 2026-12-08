# Port Status Checker

A beginner-friendly cybersecurity project built with **Python**, **Socket Programming**, **HTML**, **CSS**, and **JavaScript**.  
It provides a dark, cybersecurity-themed web dashboard (and an optional command-line tool) to check whether TCP ports on a target IP address or hostname are **OPEN**, **CLOSED**, or **FILTERED**.

---

## Ethical & Security Notice

> **Important:** Only scan `localhost` (`127.0.0.1`), devices/servers you personally own, or systems for which you have **explicit written permission**.  
> Unauthorized port scanning can violate institutional policies or laws. This tool enforces polite concurrency and caps scans at **100 ports per run** so it never performs aggressive scanning.

---

## Features

- **Modern Cybersecurity Web Dashboard**: Dark interface with green and blue accents, KPI summary cards, and responsive layout.
- **Flexible Target Input**: Accepts IPv4 addresses (`127.0.0.1`), IPv6 addresses (`::1`), or hostnames (`localhost`).
- **Flexible Port Input**: Supports single ports (`80`), comma-separated lists (`22, 80, 443`), ranges (`8000-8005`), or quick presets.
- **Accurate Status Detection**:
  - **OPEN**: TCP 3-way handshake succeeded (a service is listening).
  - **CLOSED**: Target actively refused the connection with a TCP Reset (`RST`).
  - **FILTERED**: Connection timed out or was blocked/unreachable (often due to a firewall).
- **Service Name Lookup**: Displays common service names (HTTP, HTTPS, SSH, MySQL, etc.) using a curated table plus Python's `socket.getservbyport()`.
- **Clean Results Table & Filtering**: Filter results by `All`, `Open`, `Closed`, or `Filtered` and inspect response times in milliseconds.
- **Clear Results Button**: Resets the table, summary counters, and errors in one click.
- **Input Validation & Error Handling**: Friendly messages on both the frontend and backend for invalid hosts, malformed port ranges, DNS failures, or oversized scans.
- **Zero Heavy Dependencies**: Uses Python's built-in standard library (`socket`, `http.server`, `concurrent.futures`, `ipaddress`).

---

## Project Structure

```text
Port_Status_Checker/
├── app.py                 # Python HTTP server & JSON API (/api/health, /api/scan)
├── scanner.py             # Core TCP socket scanner, validation, DNS & service lookup
├── cli.py                 # Optional command-line interface reusing scanner.py
├── requirements.txt       # Project dependency documentation
├── README.md              # Setup guide, usage, and interview tips
├── templates/
│   └── index.html         # Cybersecurity dashboard UI
├── static/
│   ├── style.css          # Dark theme styling with green & blue accents
│   └── app.js             # Frontend validation, API calls, table rendering & Clear Results
└── tests/
    └── test_scanner.py    # Automated unit and HTTP API integration tests
```

---

## How It Works (Beginner Explanation)

1. **DNS Resolution (`resolve_target`)**:  
   If you enter a hostname like `localhost`, Python converts it to an IP address (`127.0.0.1`) using `socket.getaddrinfo()`.
2. **TCP Socket Probe (`check_single_port`)**:  
   For each port, the scanner creates a TCP socket (`socket.SOCK_STREAM`) and attempts `sock.connect((ip, port))` with a timeout:
   - If `connect()` succeeds → **OPEN**
   - If the OS raises `ConnectionRefusedError` → **CLOSED**
   - If the OS raises `TimeoutError` or unreachable error → **FILTERED**
3. **Why `connect()` instead of `connect_ex()` on Windows?**:  
   On Windows, calling `settimeout()` with `connect_ex()` often returns `10035` (`WSAEWOULDBLOCK`) immediately instead of waiting for the connection result. Using `connect()` lets Python wait properly for the timeout or `ConnectionRefusedError`.

---

## Installation & Setup

### 1. Check Python Version
Make sure Python **3.9 or newer** is installed:
```bash
python --version
```

### 2. Create a Virtual Environment (Recommended)
In the project folder (`Port_Status_Checker`):

**Windows (PowerShell / CMD):**
```bash
python -m venv venv
venv\Scripts\activate
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```
*(Note: Because this project uses Python's built-in standard library, `requirements.txt` requires no external runtime packages—making it fast and reliable even on offline lab machines.)*

---

## Running the Application

### Option A: Web Dashboard (Recommended)
1. Start the local web server:
   ```bash
   python app.py
   ```
   *(Optional: run `python app.py --open-browser` to launch your browser automatically, or `--port 8080` to choose a different port.)*
2. Open your browser and visit:
   ```text
   http://127.0.0.1:5000
   ```
3. To safely test right away:
   - Keep target as `127.0.0.1`
   - Scan ports `22, 80, 443, 5000, 8080`
   - Port `5000` will show **OPEN** (because the dashboard server itself is listening on `5000`!), while unused local ports will show **CLOSED**.

### Option B: Command-Line Interface (CLI)
```bash
python cli.py 127.0.0.1 -p 22,80,443,5000
```

---

## Running Automated Tests

Run the included unit and live HTTP API integration tests:
```bash
python -m unittest discover -s tests -v
```

---

## How to Demonstrate This Project in an Internship Interview

1. **Start with a 30-second summary**:  
   *"I built Port Status Checker using Python's `socket` and `http.server` modules with a custom HTML/CSS/JS dashboard to understand how TCP handshakes, port states (`OPEN`, `CLOSED`, `FILTERED`), and input validation work in practice."*
2. **Do a safe live demo on `localhost`**:
   - Start `python app.py` and open `http://127.0.0.1:5000`.
   - Scan `127.0.0.1` with ports `22, 80, 5000, 8000` to show port `5000` as **OPEN** and unused ports as **CLOSED**.
   - Show an invalid input (like `http://localhost` or port `99999`) to demonstrate clean validation & error handling, then click **Clear Results**.
3. **Highlight security & engineering decisions**:
   - **Ethical guardrails**: Bounded thread pool (`MAX_WORKERS = 10`), max 100 ports per scan, localhost-only server binding (`127.0.0.1`), and path-traversal protection when serving static files.
   - **Real debugging insight**: Mention why you chose `sock.connect()` over `sock.connect_ex()` with timeouts on Windows (avoiding `WSAEWOULDBLOCK / 10035`) and why a `2.5s` timeout prevents false `FILTERED` results on Windows loopback.
