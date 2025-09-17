#!/usr/bin/env python3
"""
Basic usage examples for pyNmap-scanner.

This demonstrates how to use the scanner programmatically.
"""

import sys
from pathlib import Path

# Add src directory to path
src_dir = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_dir))

from pynmap_scanner import NmapScanner, NmapParser, ScanReporter


def basic_scan_example():
    """Example of basic programmatic usage."""
    # Initialize components
    scanner = NmapScanner()
    parser = NmapParser()
    reporter = ScanReporter()
    
    # Example target (change to your test target)
    target = "scanme.nmap.org"
    
    print(f"Scanning {target} with fast preset...")
    
    try:
        # Perform scan
        scan_result = scanner.scan(target=target, preset="fast")
        
        # Parse results
        scan_data = parser.parse(scan_result.xml_output)
        
        # Generate console report
        console_report = reporter.generate_console_report(scan_data, verbose=True)
        print(console_report)
        
        # Generate JSON report
        json_report = reporter.generate_json_report(scan_data)
        reporter.save_report(json_report, "scan_result.json", "json")
        print("\\nJSON report saved to scan_result.json")
        
    except Exception as e:
        print(f"Scan failed: {e}")


def list_presets_example():
    """Example of listing available presets."""
    scanner = NmapScanner()
    presets = scanner.get_available_presets()
    
    print("Available scan presets:")
    for name, info in presets.items():
        print(f"- {name}: {info.get('description', 'No description')}")


if __name__ == "__main__":
    print("pyNmap-scanner Example Usage")
    print("=" * 40)
    
    # List presets
    list_presets_example()
    print()
    
    # Basic scan (commented out by default - uncomment to test)
    # basic_scan_example()
    
    print("\\nTo run a real scan, uncomment the basic_scan_example() call.")
    print("Make sure you have permission to scan the target host!")