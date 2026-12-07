from flask import Flask, render_template, jsonify, request, send_file
from scanner_engine import ScannerEngine
from security_logic import SecurityAnalyzer
from report_generator import ReportGenerator
import asyncio

app = Flask(__name__)
engine = ScannerEngine()
analyzer = SecurityAnalyzer()

# Central Data Store
DATA_STATE = {
    "results": [] # List of host objects
}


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
    target = payload.get('target') or engine.get_local_subnet() # e.g. 192.168.1.0/24
    
    # 1. Host Discovery
    devices = engine.discover_devices(target)
    
    final_results = []
    for device in devices:
        # 2. Port Scan (Async)
        open_ports = await engine.run_port_scan(device['ip'], range(1, 1025))
        
        # 3. Format ports for analysis
        port_details = [{"port": p, "service": "detecting..."} for p in open_ports]
        
        # 4. Security Analysis
        findings = analyzer.analyze(device['ip'], port_details, {})
        
        device_report = {
            "ip": device['ip'],
            "mac": device['mac'],
            "os": device['os'],
            "open_ports": port_details,
            "findings": findings
        }
        final_results.append(device_report)
    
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