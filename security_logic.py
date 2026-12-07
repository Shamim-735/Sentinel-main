class SecurityAnalyzer:
    def __init__(self):
        # Define severity-based rules
        self.rules = {
            21: {"name": "FTP", "severity": "High", "desc": "Insecure File Transfer", "fix": "Use SFTP or FTPS."},
            23: {"name": "Telnet", "severity": "Critical", "desc": "Unencrypted Remote Access", "fix": "Disable Telnet and use SSH (Port 22)."},
            80: {"name": "HTTP", "severity": "Medium", "desc": "Unencrypted Web Traffic", "fix": "Implement SSL/TLS (HTTPS)."},
            445: {"name": "SMB", "severity": "High", "desc": "File Sharing exposed", "fix": "Ensure SMBv1 is disabled and port is firewalled."},
            3389: {"name": "RDP", "severity": "Medium", "desc": "Remote Desktop exposed", "fix": "Use a VPN or limit IP access."},
            3306: {"name": "MySQL", "severity": "High", "desc": "Database exposed", "fix": "Bind to localhost or use a firewall."},
            27017: {"name": "MongoDB", "severity": "High", "desc": "NoSQL Database exposed", "fix": "Enable authentication and restrict access."}
        }

    def analyze(self, host_ip, open_ports, banners):
        findings = []
        
        # 1. Rule-based analysis
        for port_info in open_ports:
            port = port_info['port']
            if port in self.rules:
                finding = self.rules[port].copy()
                finding['port'] = port
                findings.append(finding)
        
        # 2. Heuristic Analysis (Banner searching)
        for ip, banner in banners.items():
            if "expired" in banner.lower() or "old" in banner.lower():
                findings.append({
                    "port": "Multiple",
                    "severity": "Low",
                    "desc": "Possible Outdated Service Version",
                    "fix": "Update the service to the latest stable version."
                })

        # 3. Network Hygiene Checks
        if len(open_ports) > 20:
            findings.append({
                "port": "All",
                "severity": "Medium",
                "desc": "Excessive Attack Surface",
                "fix": "Close unnecessary ports to reduce entry points."
            })

        return findings