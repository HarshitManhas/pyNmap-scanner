# pyNmap-scanner

A CLI Python scanner that runs nmap with different presets, parses XML output, and provides human-friendly output formats including console output, JSON, and HTML reports.

## Features

- **Multiple Scan Presets**: Fast, full, service/version detection, and script scans
- **Output Formats**: Console (human-readable), JSON, and HTML reports
- **XML Parsing**: Processes nmap XML output into structured data
- **Modular Design**: Clean, extensible architecture for future GUI or scheduler integration
- **Vulnerability Checks**: Basic vulnerability detection capabilities
- **Scheduling Support**: Foundation for scheduled scanning (future enhancement)

## Installation

### From Source

```bash
git clone <repository-url>
cd pyNmap-scanner
pip install -e .
```

### Development Installation

```bash
git clone <repository-url>
cd pyNmap-scanner
pip install -e .[dev]
```

## Prerequisites

- Python 3.8+
- nmap installed and available in PATH
- Appropriate permissions for network scanning

### Installing nmap

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install nmap
```

**macOS:**
```bash
brew install nmap
```

**Windows:**
Download from https://nmap.org/download.html

## Usage

### Basic Usage

```bash
# Fast scan of a single host
pynmap-scanner 192.168.1.1 --preset fast

# Full scan with service detection
pynmap-scanner 192.168.1.0/24 --preset full --output-format json

# Custom scan with HTML report
pynmap-scanner target.example.com --preset scripts --output-format html --output-file report.html
```

### Scan Presets

- **fast**: Quick port scan (`-F -T4`)
- **full**: Comprehensive scan with service detection (`-sS -sV -O -A`)
- **service**: Service and version detection (`-sV -sC`)
- **scripts**: Script scan with vulnerability checks (`-sC --script vuln`)

### Output Formats

- **console**: Human-readable terminal output (default)
- **json**: JSON format for programmatic processing
- **html**: Detailed HTML report with styling

### Examples

```bash
# Scan a network range with JSON output
pynmap-scanner 10.0.0.0/24 --preset service --output-format json --output-file network_scan.json

# Quick scan with verbose output
pynmap-scanner example.com --preset fast --verbose

# Full scan with HTML report
pynmap-scanner 192.168.1.100 --preset full --output-format html --output-file detailed_report.html
```

## Project Structure

```
pyNmap-scanner/
├── src/
│   └── pynmap_scanner/
│       ├── __init__.py
│       ├── scanner.py      # Core nmap execution
│       ├── parser.py       # XML parsing logic
│       ├── reporter.py     # Output formatting
│       └── cli.py          # Command-line interface
├── tests/                  # Unit tests
├── docs/                   # Documentation
├── config/                 # Configuration files
├── examples/               # Example scripts
├── pyproject.toml          # Project configuration
├── requirements.txt        # Dependencies
└── README.md              # This file
```

## Development

### Setting Up Development Environment

```bash
# Clone the repository
git clone <repository-url>
cd pyNmap-scanner

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install in development mode with dev dependencies
pip install -e .[dev]
```

### Running Tests

```bash
pytest
```

### Code Formatting

```bash
black src/ tests/
```

### Type Checking

```bash
mypy src/
```

## Architecture

The project follows a modular architecture:

- **Scanner Module**: Handles nmap execution with different presets
- **Parser Module**: Processes nmap XML output into Python objects
- **Reporter Module**: Formats scan results for different output types
- **CLI Module**: Provides command-line interface and argument parsing

This design allows for easy extension with additional features like:
- GUI interface
- Scheduled scanning
- Database storage
- Custom scan templates
- Integration with other security tools

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Security Considerations

- Always ensure you have permission to scan target networks
- Be aware of local laws and regulations regarding network scanning
- Use appropriate scan intensities to avoid overwhelming target systems
- Consider rate limiting for large network scans

## Roadmap

- [ ] GUI interface using tkinter or PyQt
- [ ] Scheduled scanning with cron-like functionality
- [ ] Database integration for scan history
- [ ] Advanced vulnerability assessment
- [ ] Integration with vulnerability databases
- [ ] Custom scan templates
- [ ] Network discovery features
- [ ] Reporting dashboard