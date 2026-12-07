import json
import csv
import datetime
import os
from html import escape

class ReportGenerator:
    def __init__(self, data):
        self.data = data # This is the DATA_STATE from app.py
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.report_dir = os.path.join(self.base_dir, "reports")
        
        if not os.path.exists(self.report_dir):
            os.makedirs(self.report_dir)

    def generate_json(self):
        filepath = os.path.join(self.report_dir, f"audit_{self.timestamp}.json")
        with open(filepath, 'w') as f:
            json.dump(self.data, f, indent=4)
        return filepath

    def generate_csv(self):
        filepath = os.path.join(self.report_dir, f"audit_{self.timestamp}.csv")
        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["IP", "OS", "Port", "Service", "Severity", "Description"])
            
            for host in self.data.get('results', []):
                ip = host['ip']
                os_guess = host['os']
                for p in host.get('open_ports', []):
                    # Match vulnerability if exists
                    vuln = next((v for v in host.get('findings', []) if v.get('port') == p['port']), None)
                    writer.writerow([
                        ip, os_guess, p['port'], p['service'], 
                        vuln['severity'] if vuln else "Low", 
                        vuln['desc'] if vuln else "Normal service"
                    ])
        return filepath

    def generate_html(self):
        filepath = os.path.join(self.report_dir, f"audit_{self.timestamp}.html")
        # Using a python f-string as a simple template engine
        html_content = f"""
        <html>
        <head>
            <title>Network Security Audit</title>
            <style>
                body {{ font-family: sans-serif; background: #f4f7f6; color: #333; }}
                .container {{ width: 80%; margin: auto; background: white; padding: 20px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
                .critical {{ color: white; background: #dc3545; padding: 3px 8px; border-radius: 4px; }}
                .high {{ color: white; background: #fd7e14; padding: 3px 8px; border-radius: 4px; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
                th, td {{ padding: 12px; border: 1px solid #ddd; text-align: left; }}
                th {{ background: #2c3e50; color: white; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Security Audit Executive Summary</h1>
                <p>Date: {self.timestamp}</p>
                <hr>
                <h2>Discovered Vulnerabilities</h2>
                <table>
                    <tr><th>IP</th><th>Port</th><th>Severity</th><th>Description</th><th>Remediation</th></tr>
        """
        
        for host in self.data.get('results', []):
            for v in host.get('findings', []):
                sev_class = v['severity'].lower()
                html_content += f"""
                    <tr>
                        <td>{escape(str(host['ip']))}</td>
                        <td>{escape(str(v['port']))}</td>
                        <td><span class="{escape(sev_class)}">{escape(v['severity'])}</span></td>
                        <td>{escape(v['desc'])}</td>
                        <td>{escape(v['fix'])}</td>
                    </tr>
                """
        
        html_content += "</table></div></body></html>"
        
        with open(filepath, 'w') as f:
            f.write(html_content)
        return filepath