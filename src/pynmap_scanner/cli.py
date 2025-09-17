"""
Command-line interface for pyNmap-scanner.
"""

import argparse
import sys
from typing import List, Optional

from .scanner import NmapScanner, ScanResult
from .parser import NmapParser
from .reporter import ScanReporter


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="pynmap-scanner",
        description="A CLI Python scanner that runs nmap with different presets and provides human-friendly output formats.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  %(prog)s 192.168.1.1 --preset fast
  %(prog)s 192.168.1.0/24 --preset full --output-format json --output-file scan.json
  %(prog)s example.com --preset service --verbose
  %(prog)s 10.0.0.1 --preset scripts --output-format html --output-file report.html

presets:
  fast     - Quick port scan of common ports
  full     - Comprehensive scan with service detection and OS fingerprinting
  service  - Service and version detection with default scripts
  scripts  - Script scan with vulnerability detection
  stealth  - Slow, stealthy scan to avoid detection
  udp      - UDP port scan of common services
        """
    )
    
    # Required arguments
    parser.add_argument(
        "target",
        help="Target host, IP address, or network range to scan (e.g., 192.168.1.1, example.com, 10.0.0.0/24)"
    )
    
    # Scan options
    parser.add_argument(
        "-p", "--preset",
        choices=["fast", "full", "service", "scripts", "stealth", "udp"],
        default="fast",
        help="Scan preset to use (default: fast)"
    )
    
    parser.add_argument(
        "-a", "--args",
        nargs="*",
        help="Additional nmap arguments to append to the preset"
    )
    
    # Output options
    parser.add_argument(
        "-f", "--output-format",
        choices=["console", "json", "html"],
        default="console",
        help="Output format (default: console)"
    )
    
    parser.add_argument(
        "-o", "--output-file",
        help="Output file path (prints to stdout if not specified)"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output with detailed information"
    )
    
    # Scanner options
    parser.add_argument(
        "--nmap-path",
        default="nmap",
        help="Path to nmap executable (default: nmap)"
    )
    
    parser.add_argument(
        "--list-presets",
        action="store_true",
        help="List all available scan presets and exit"
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 0.1.0"
    )
    
    return parser


def list_presets(scanner: NmapScanner) -> None:
    """Display available scan presets."""
    presets = scanner.get_available_presets()
    
    print("Available scan presets:")
    print("=" * 40)
    
    for preset_name, preset_info in presets.items():
        print(f"\n{preset_name.upper()}:")
        print(f"  Name: {preset_info.get('name', 'Unknown')}")
        print(f"  Description: {preset_info.get('description', 'No description')}")
        print(f"  Arguments: {' '.join(preset_info.get('nmap_args', []))}")
        print(f"  Estimated time: {preset_info.get('estimated_time', 'Unknown')}")


def handle_scan_error(error: Exception, target: str) -> None:
    """Handle scan errors with user-friendly messages."""
    print(f"Error scanning {target}:", file=sys.stderr)
    
    if "nmap not available" in str(error):
        print("  nmap is not installed or not found in PATH.", file=sys.stderr)
        print("  Please install nmap and ensure it's accessible.", file=sys.stderr)
    elif "Invalid preset" in str(error):
        print(f"  {error}", file=sys.stderr)
        print("  Use --list-presets to see available options.", file=sys.stderr)
    elif "timed out" in str(error):
        print("  Scan timed out. Try a faster preset or smaller target range.", file=sys.stderr)
    else:
        print(f"  {error}", file=sys.stderr)
    
    sys.exit(1)


def main() -> None:
    """Main entry point for the CLI application."""
    parser = create_parser()
    args = parser.parse_args()
    
    # Initialize components
    try:
        scanner = NmapScanner(nmap_path=args.nmap_path)
    except RuntimeError as e:
        handle_scan_error(e, args.target if hasattr(args, 'target') else "unknown")
        return
    
    # Handle list presets
    if args.list_presets:
        list_presets(scanner)
        return
    
    # Validate target
    if not scanner.validate_target(args.target):
        print(f"Error: Invalid target '{args.target}'", file=sys.stderr)
        print("Target may contain unsafe characters or be empty.", file=sys.stderr)
        sys.exit(1)
    
    # Show scan information if verbose
    if args.verbose:
        presets = scanner.get_available_presets()
        preset_info = presets.get(args.preset, {})
        print(f"Starting {preset_info.get('name', args.preset)} scan of {args.target}")
        print(f"Estimated time: {preset_info.get('estimated_time', 'Unknown')}")
        print(f"Nmap arguments: {' '.join(preset_info.get('nmap_args', []))}")
        if args.args:
            print(f"Additional arguments: {' '.join(args.args)}")
        print("-" * 50)
    
    # Perform scan
    try:
        scan_result = scanner.scan(
            target=args.target,
            preset=args.preset,
            additional_args=args.args
        )
    except (ValueError, RuntimeError) as e:
        handle_scan_error(e, args.target)
        return
    
    # Check if scan was successful
    if scan_result.return_code != 0:
        print(f"Warning: nmap returned exit code {scan_result.return_code}", file=sys.stderr)
        if scan_result.error_message:
            print(f"Error output: {scan_result.error_message}", file=sys.stderr)
        # Continue processing - nmap might still have produced useful output
    
    # Parse results
    parser_obj = NmapParser()
    scan_data = parser_obj.parse(scan_result.xml_output)
    
    # Generate report
    reporter = ScanReporter()
    
    if args.output_format == "console":
        report_content = reporter.generate_console_report(scan_data, verbose=args.verbose)
    elif args.output_format == "json":
        report_content = reporter.generate_json_report(scan_data)
    elif args.output_format == "html":
        report_content = reporter.generate_html_report(scan_data)
    else:
        print(f"Error: Unknown output format '{args.output_format}'", file=sys.stderr)
        sys.exit(1)
    
    # Output report
    if args.output_file:
        try:
            reporter.save_report(report_content, args.output_file, args.output_format)
            print(f"Report saved to: {args.output_file}")
        except IOError as e:
            print(f"Error saving report: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(report_content)
    
    # Show scan summary if verbose
    if args.verbose:
        print(f"\nScan completed in {scan_result.elapsed_time:.2f} seconds")
        print(f"Command executed: {scan_result.nmap_command}")


if __name__ == "__main__":
    main()
