from flask import Flask, render_template, jsonify, request, send_file
from scanner_engine import ScannerEngine
from security_logic import SecurityAnalyzer
from report_generator import ReportGenerator
import ipaddress
import socket

app = Flask(__name__)
engine = ScannerEngine()
analyzer = SecurityAnalyzer()

# Central Data Store
DATA_STATE = {
    "results": []
}

PORTS_TO_SCAN = list(range(1, 1025)) + [3306, 3389, 27017]


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/discover', methods=['GET', 'POST'])
def discover():
    payload = request.get_json(silent=True) or {}
    target = request.args.get('target') or payload.get('target') or engine.get_local_subnet()
    return jsonify(engine.discover_devices(target))


@app.route('/api/full_audit', methods=['POST'])
async def full_audit():
    payload = request.get_json(silent=True) or {}
    target = payload.get('target') or engine.get_local_subnet()

    # 1. Host Discovery
    devices = engine.discover_devices(target)

    # Allow scanning a single IP directly (e.g., own PC or 127.0.0.1) if ARP skips it
    if not devices:
        try:
            ipaddress.ip_address(target)
            devices = [{"ip": target, "mac": "Local/Direct", "os": "Unknown"}]
        except ValueError:
            pass

    final_results = []
    for device in devices:
        # 2. Port Scan (Async)
        open_ports = await engine.run_port_scan(device['ip'], PORTS_TO_SCAN)

        # 3. Format ports & detect service names
        port_details = []
        for p in open_ports:
            try:
                service_name = socket.getservbyport(p, "tcp").upper()
            except OSError:
                service_name = analyzer.rules.get(p, {}).get("name", "Unknown")
            port_details.append({"port": p, "service": service_name})

        # 4. Security Analysis
        findings = analyzer.analyze(device['ip'], port_details, {})

        final_results.append({
            "ip": device['ip'],
            "mac": device['mac'],
            "os": device['os'],
            "open_ports": port_details,
            "findings": findings
        })

    DATA_STATE["results"] = final_results
    return jsonify({"results": final_results})


@app.route('/api/export/<fmt>')
def export_report(fmt):
    if fmt not in {'json', 'csv', 'html'}:
        return jsonify({"error": "Unsupported report format"}), 400

    reporter = ReportGenerator(DATA_STATE)
    if fmt == 'json':
        path = reporter.generate_json()
    elif fmt == 'csv':
        path = reporter.generate_csv()
    else:
        path = reporter.generate_html()

    return send_file(path, as_attachment=True)


if __name__ == '__main__':
    app.run(debug=True)
