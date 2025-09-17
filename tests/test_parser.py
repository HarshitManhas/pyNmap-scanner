"""
Basic tests for the NmapParser module.
"""

import unittest
import sys
from pathlib import Path

# Add src directory to path
src_dir = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_dir))

from pynmap_scanner.parser import NmapParser


class TestNmapParser(unittest.TestCase):
    """Test cases for NmapParser."""

    def setUp(self):
        """Set up test fixtures."""
        self.parser = NmapParser()

    def test_parse_empty_xml(self):
        """Test parsing empty XML content."""
        result = self.parser.parse("")
        self.assertEqual(result, {"meta": {}, "hosts": []})

    def test_parse_invalid_xml(self):
        """Test parsing invalid XML content."""
        result = self.parser.parse("invalid xml content")
        self.assertEqual(result, {"meta": {}, "hosts": []})

    def test_parse_minimal_xml(self):
        """Test parsing minimal valid XML."""
        xml_content = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -F" start="1234567890" startstr="Test" version="7.80">
</nmaprun>"""
        
        result = self.parser.parse(xml_content)
        
        self.assertIn("meta", result)
        self.assertIn("hosts", result)
        self.assertEqual(result["meta"]["scanner"], "nmap")
        self.assertEqual(result["meta"]["args"], "nmap -F")
        self.assertEqual(result["hosts"], [])


if __name__ == "__main__":
    unittest.main()