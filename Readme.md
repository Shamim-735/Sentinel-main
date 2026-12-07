# Sentinel
**A lightweight network discovery and audit dashboard for local subnets**

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Security: Educational](https://img.shields.io/badge/Security-Educational-green.svg)]()

## 📌 Project Overview
**Sentinel** is a Flask-based dashboard that discovers hosts on a local subnet, scans common TCP ports, applies a small rule-based security check, and exports the results as JSON, CSV, or HTML.

The current codebase is intentionally small and focused. It includes a simple web UI, a discovery endpoint, an async port scanner, and a report generator that writes files to a local `reports/` directory.

---

## 🚀 Key Features

### 1. Subnet Discovery
*   Uses ARP to discover live hosts on a target subnet.
*   Falls back to `192.168.1.0/24` when no target is provided.
*   Reports IP, MAC address, guessed OS, and online status.

### 2. Async Port Scanning
*   Uses Python `asyncio` for TCP connect checks.
*   Limits concurrency with a semaphore to avoid overwhelming the host.
*   Scans ports 1 through 1024 during a full audit.

### 3. Rule-Based Security Findings
*   Flags common exposed services such as FTP, Telnet, HTTP, SMB, RDP, MySQL, and MongoDB.
*   Adds a basic network hygiene warning when too many ports are open.
*   Produces a host-by-host findings list that can be exported.

### 4. Web Dashboard
*   Displays a device table and a small OS breakdown chart.
*   Lets you run discovery, launch a full audit, and export the latest results.
*   Renders a minimal browser UI from Flask templates and static assets.

---

## 🛠️ Technology Stack
*   **Backend:** Python 3.9+, Flask, Scapy, Asyncio.
*   **Frontend:** Vanilla JavaScript, CSS, Chart.js.
*   **Exports:** JSON, CSV, HTML.

---

## 📋 Installation & Setup

### Prerequisites
1.  **Python 3.9+** installed.
2.  **Windows Users:** Install **[Npcap](https://npcap.com/)** for ARP-based MAC discovery. Without it, the app falls back to ICMP-based discovery and still runs.
3.  **Linux Users:** Ensure packet capture libraries are installed: 
    ```bash
    sudo apt install tcpdump libpcap-dev
    ```

### Step 1: Clone the Repository
```bash
git clone https://github.com/Shamim-735/Sentinel.git
cd Sentinel
```

### Step 2: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Run with Elevated Privileges
Network discovery requires access to local network interfaces, and Scapy often needs elevated privileges.

*   **Windows (Admin CMD/PowerShell):**
    ```powershell
    python app.py
    ```
*   **Linux/macOS:**
    ```bash
    sudo python3 app.py
    ```

---

## 🖥️ Usage Guide
1.  Open your browser to `http://127.0.0.1:5000`.
2.  Enter a subnet such as `192.168.1.0/24` and click **Discover**.
3.  Use **Scan** on a device row to run the full audit for that host.
4.  Open the **Security** view to inspect findings.
5.  Export the latest audit with **JSON**, **CSV**, or **HTML**.

## 🔌 API Endpoints
*   `GET /api/discover?target=192.168.1.0/24` returns discovered hosts.
*   `POST /api/full_audit` runs discovery and port scanning, then stores results in memory.
*   `GET /api/export/json`, `GET /api/export/csv`, and `GET /api/export/html` download the latest report.

---

## 📊 System Architecture
The project is split into a small Flask app and a few focused helper modules:
*   `app.py`: Flask routes and in-memory state.
*   `scanner_engine.py`: Host discovery and port scanning.
*   `security_logic.py`: Rule-based findings.
*   `report_generator.py`: JSON, CSV, and HTML exports.
*   `templates/index.html`: The dashboard shell.
*   `static/`: Frontend JavaScript and CSS.

---

## ⚖️ Legal & Ethical Disclaimer
This tool is for **educational and authorized security auditing purposes only**. Unauthorized scanning of networks you do not own or have explicit permission to test is illegal. The developers are not responsible for misuse or damages caused by this software.

---

## 📎 Notes
*   Reports are written to a local `reports/` directory beside the application files.
*   The dashboard expects Chart.js from a CDN.
*   `requirements.txt` currently includes only the packages used by the codebase: Flask and Scapy.