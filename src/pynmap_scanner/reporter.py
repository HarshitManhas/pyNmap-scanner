"""
Reporter module for generating various output formats.
"""

import json
from typing import Any, Dict, List, Optional
from datetime import datetime
from pathlib import Path

try:
    from colorama import init, Fore, Style
    init()  # Initialize colorama
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Fallback color constants
    class Fore:
        RED = ""
        GREEN = ""
        YELLOW = ""
        BLUE = ""
        CYAN = ""
        MAGENTA = ""
        WHITE = ""
    
    class Style:
        RESET_ALL = ""
        BRIGHT = ""


class ScanReporter:
    """Generate reports in different formats from scan results."""
    
    def __init__(self):
        self.html_template = self._get_html_template()
    
    def generate_console_report(self, scan_data: Dict[str, Any], verbose: bool = False) -> str:
        """
        Generate human-readable console report.
        
        Args:
            scan_data: Parsed scan data from NmapParser
            verbose: Include detailed information
        
        Returns:
            Formatted console report string
        """
        report = []
        meta = scan_data.get("meta", {})
        hosts = scan_data.get("hosts", [])
        
        # Header
        report.append(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        report.append(f"{Fore.CYAN}{Style.BRIGHT}Nmap Scan Report{Style.RESET_ALL}")
        report.append(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        # Scan metadata
        if verbose and meta:
            report.append(f"\n{Fore.YELLOW}Scan Information:{Style.RESET_ALL}")
            report.append(f"  Scanner: {meta.get('scanner', 'Unknown')}")
            report.append(f"  Arguments: {meta.get('args', 'Unknown')}")
            if meta.get('startstr'):
                report.append(f"  Started: {meta.get('startstr')}")
            if meta.get('elapsed'):
                report.append(f"  Duration: {meta.get('elapsed')} seconds")
        
        # Host results
        total_hosts = len(hosts)
        up_hosts = len([h for h in hosts if h.get("status") == "up"])
        
        report.append(f"\n{Fore.GREEN}Summary:{Style.RESET_ALL}")
        report.append(f"  Total hosts scanned: {total_hosts}")
        report.append(f"  Hosts up: {Fore.GREEN}{up_hosts}{Style.RESET_ALL}")
        report.append(f"  Hosts down: {Fore.RED}{total_hosts - up_hosts}{Style.RESET_ALL}")
        
        # Detailed host information
        for host in hosts:
            if host.get("status") != "up":
                continue
                
            # Host header
            addresses = host.get("addresses", [])
            hostnames = host.get("hostnames", [])
            
            primary_ip = next((a["addr"] for a in addresses if a.get("addrtype") == "ipv4"), "Unknown")
            
            report.append(f"\n{Fore.BLUE}{'─'*40}{Style.RESET_ALL}")
            report.append(f"{Fore.BLUE}{Style.BRIGHT}Host: {primary_ip}{Style.RESET_ALL}")
            
            if hostnames:
                report.append(f"Hostnames: {', '.join(hostnames)}")
            
            if verbose:
                for addr in addresses:
                    report.append(f"Address ({addr.get('addrtype')}): {addr.get('addr')}")
            
            # OS Information
            os_matches = host.get("os", [])
            if os_matches and verbose:
                best_match = max(os_matches, key=lambda x: int(x.get("accuracy", 0) or 0))
                report.append(f"OS: {best_match.get('name')} ({best_match.get('accuracy')}% accuracy)")
            
            # Port information
            ports = host.get("ports", [])
            open_ports = [p for p in ports if p.get("state") == "open"]
            
            if open_ports:
                report.append(f"\n{Fore.GREEN}Open ports ({len(open_ports)}):{Style.RESET_ALL}")
                for port in open_ports:
                    port_id = port.get("portid")
                    protocol = port.get("protocol")
                    service = port.get("service", {})
                    service_name = service.get("name", "unknown")
                    
                    port_line = f"  {port_id}/{protocol} - {service_name}"
                    
                    if verbose:
                        product = service.get("product")
                        version = service.get("version")
                        if product:
                            port_line += f" ({product}"
                            if version:
                                port_line += f" {version}"
                            port_line += ")"
                    
                    report.append(port_line)
            else:
                report.append(f"\n{Fore.YELLOW}No open ports found{Style.RESET_ALL}")
            
            # Filtered/closed ports summary
            if verbose:
                filtered_ports = [p for p in ports if p.get("state") == "filtered"]
                closed_ports = [p for p in ports if p.get("state") == "closed"]
                
                if filtered_ports:
                    report.append(f"Filtered ports: {len(filtered_ports)}")
                if closed_ports:
                    report.append(f"Closed ports: {len(closed_ports)}")
        
        report.append(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        return "\n".join(report)
    
    def generate_json_report(self, scan_data: Dict[str, Any]) -> str:
        """
        Generate JSON report.
        
        Args:
            scan_data: Parsed scan data from NmapParser
        
        Returns:
            JSON formatted string
        """
        # Add timestamp to the report
        report_data = {
            "generated_at": datetime.now().isoformat(),
            "scan_data": scan_data
        }
        return json.dumps(report_data, indent=2, default=str)
    
    def generate_html_report(self, scan_data: Dict[str, Any]) -> str:
        """
        Generate HTML report.
        
        Args:
            scan_data: Parsed scan data from NmapParser
        
        Returns:
            HTML formatted string
        """
        meta = scan_data.get("meta", {})
        hosts = scan_data.get("hosts", [])
        
        # Generate host rows
        host_rows = []
        for host in hosts:
            if host.get("status") != "up":
                continue
                
            addresses = host.get("addresses", [])
            hostnames = host.get("hostnames", [])
            ports = host.get("ports", [])
            os_matches = host.get("os", [])
            
            primary_ip = next((a["addr"] for a in addresses if a.get("addrtype") == "ipv4"), "Unknown")
            hostname_str = ", ".join(hostnames) if hostnames else "N/A"
            
            open_ports = [p for p in ports if p.get("state") == "open"]
            port_list = []
            for port in open_ports:
                service = port.get("service", {})
                port_desc = f"{port.get('portid')}/{port.get('protocol')}"
                if service.get("name"):
                    port_desc += f" ({service.get('name')})"
                port_list.append(port_desc)
            
            ports_str = ", ".join(port_list) if port_list else "No open ports"
            
            os_str = "Unknown"
            if os_matches:
                best_match = max(os_matches, key=lambda x: int(x.get("accuracy", 0) or 0))
                os_str = f"{best_match.get('name')} ({best_match.get('accuracy')}%)"
            
            host_rows.append({
                "ip": primary_ip,
                "hostname": hostname_str,
                "ports": ports_str,
                "os": os_str
            })
        
        # Format template
        total_hosts = len(hosts)
        up_hosts = len([h for h in hosts if h.get("status") == "up"])
        
        return self.html_template.format(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            nmap_args=meta.get("args", "Unknown"),
            scan_duration=meta.get("elapsed", "Unknown"),
            total_hosts=total_hosts,
            up_hosts=up_hosts,
            down_hosts=total_hosts - up_hosts,
            host_rows="\n".join([
                f"""        <tr>
            <td>{host['ip']}</td>
            <td>{host['hostname']}</td>
            <td>{host['ports']}</td>
            <td>{host['os']}</td>
        </tr>""" for host in host_rows
            ])
        )
    
    def save_report(self, content: str, filename: str, format_type: str) -> None:
        """
        Save report to file.
        
        Args:
            content: Report content
            filename: Output filename
            format_type: Report format (console, json, html)
        """
        # Ensure directory exists
        Path(filename).parent.mkdir(parents=True, exist_ok=True)
        
        # Write content
        with open(filename, "w", encoding="utf-8") as f:
            f.write(content)
    
    def _get_html_template(self) -> str:
        """Get HTML template for reports."""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nmap Scan Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
            color: #333;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #2c3e50;
            text-align: center;
            margin-bottom: 30px;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }}
        .summary-item {{
            background: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            text-align: center;
        }}
        .summary-item h3 {{
            margin: 0 0 10px 0;
            color: #34495e;
        }}
        .summary-item .value {{
            font-size: 1.5em;
            font-weight: bold;
            color: #3498db;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #3498db;
            color: white;
            font-weight: bold;
        }}
        tr:hover {{
            background-color: #f1f1f1;
        }}
        .footer {{
            margin-top: 30px;
            text-align: center;
            color: #7f8c8d;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Nmap Scan Report</h1>
        
        <div class="summary">
            <div class="summary-item">
                <h3>Generated</h3>
                <div class="value">{timestamp}</div>
            </div>
            <div class="summary-item">
                <h3>Nmap Args</h3>
                <div class="value" style="font-size: 1em;">{nmap_args}</div>
            </div>
            <div class="summary-item">
                <h3>Duration</h3>
                <div class="value">{scan_duration}s</div>
            </div>
            <div class="summary-item">
                <h3>Total Hosts</h3>
                <div class="value">{total_hosts}</div>
            </div>
            <div class="summary-item">
                <h3>Hosts Up</h3>
                <div class="value" style="color: #27ae60;">{up_hosts}</div>
            </div>
            <div class="summary-item">
                <h3>Hosts Down</h3>
                <div class="value" style="color: #e74c3c;">{down_hosts}</div>
            </div>
        </div>
        
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Open Ports</th>
                    <th>Operating System</th>
                </tr>
            </thead>
            <tbody>
{host_rows}
            </tbody>
        </table>
        
        <div class="footer">
            <p>Generated by pyNmap-scanner</p>
        </div>
    </div>
</body>
</html>"""
