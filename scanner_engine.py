import scapy.all as scapy
import socket
import asyncio
import platform
import subprocess
import re
import ipaddress

class ScannerEngine:
    def __init__(self):
        self.operating_systems = {
            64: "Linux/Android",
            128: "Windows",
            255: "Cisco/Network Device"
        }
        self.max_concurrency = 100

    def get_local_subnet(self):
        # Fallback to a common subnet if detection fails
        return "192.168.1.0/24" 

    def discover_devices(self, target_ip):
        """Discover active hosts using ARP first, then fall back to ICMP probing."""
        try:
            return self._discover_with_arp(target_ip)
        except RuntimeError as exc:
            message = str(exc).lower()
            if "winpcap" in message or "layer 2" in message:
                return self._discover_with_icmp(target_ip)
            raise

    def _discover_with_arp(self, target_ip):
        arp_request = scapy.ARP(pdst=target_ip)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]

        devices = []
        for element in answered_list:
            ip = element[1].psrc
            mac = element[1].hwsrc
            ttl = self.get_ttl(ip)
            devices.append({
                "ip": ip,
                "mac": mac,
                "vendor": "Unknown Vendor", # In production, use OUI lookup
                "os": self.guess_os(ttl),
                "status": "Online"
            })
        return devices

    def _discover_with_icmp(self, target_ip):
        try:
            network = ipaddress.ip_network(target_ip, strict=False)
        except ValueError:
            return []

        devices = []
        for host in network.hosts():
            packet = scapy.IP(dst=str(host)) / scapy.ICMP()
            reply = scapy.sr1(packet, timeout=1, verbose=False)
            if reply:
                ttl = getattr(reply, "ttl", 0)
                devices.append({
                    "ip": str(host),
                    "mac": "Unavailable",
                    "vendor": "Unknown Vendor",
                    "os": self.guess_os(ttl),
                    "status": "Online"
                })
        return devices

    def get_ttl(self, ip):
        try:
            res = scapy.sr1(scapy.IP(dst=ip)/scapy.ICMP(), timeout=1, verbose=False)
            return res.ttl if res else 0
        except: return 0

    def guess_os(self, ttl):
        if ttl == 0: return "Unknown"
        # Approximate common TTL-based fingerprints.
        if ttl >= 200:
            return self.operating_systems[255]
        if ttl >= 100:
            return self.operating_systems[128]
        return self.operating_systems[64]

    async def scan_port(self, ip, port):
        """Asynchronous TCP Connect Scan"""
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.0)
            writer.close()
            await writer.wait_closed()
            return port, True
        except:
            return port, False

    async def run_port_scan(self, ip, port_range):
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def limited_scan(port):
            async with semaphore:
                return await self.scan_port(ip, port)

        tasks = [limited_scan(port) for port in port_range]
        results = await asyncio.gather(*tasks)
        return [port for port, opened in results if opened]