#!/usr/bin/env python3
"""
Main entry point for pyNmap-scanner.

This script provides a convenient way to run the scanner directly
from the project directory during development.
"""

import sys
from pathlib import Path

# Add src directory to Python path for development
src_dir = Path(__file__).parent / "src"
sys.path.insert(0, str(src_dir))

from pynmap_scanner.cli import main

if __name__ == "__main__":
    main()