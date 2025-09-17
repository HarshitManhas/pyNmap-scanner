"""
Core scanner module for running nmap with different presets.
"""

import json
import subprocess
import tempfile
import os
from pathlib import Path
from typing import Dict, List, Optional, Union
from dataclasses import dataclass


@dataclass
class ScanResult:
    """Container for scan results."""
    target: str
    preset: str
    xml_output: str
    nmap_command: str
    return_code: int
    elapsed_time: float
    error_message: Optional[str] = None


class NmapScanner:
    """Core scanner class for executing nmap with different presets."""
    
    def __init__(self, nmap_path: str = "nmap"):
        """
        Initialize the scanner.
        
        Args:
            nmap_path: Path to nmap executable
        """
        self.nmap_path = nmap_path
        self.presets = self._load_presets()
        self._validate_nmap()
    
    def _load_presets(self) -> Dict:
        """Load scan presets from configuration file."""
        try:
            config_path = Path(__file__).parent.parent.parent / "config" / "scan_presets.json"
            with open(config_path, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            # Fallback presets if config file not found
            return {
                "fast": {
                    "name": "Fast Scan",
                    "description": "Quick port scan of common ports",
                    "nmap_args": ["-F", "-T4"],
                    "estimated_time": "1-2 minutes"
                },
                "full": {
                    "name": "Full Scan",
                    "description": "Comprehensive scan with service detection",
                    "nmap_args": ["-sS", "-sV", "-O", "-A", "-T4"],
                    "estimated_time": "10-30 minutes"
                },
                "service": {
                    "name": "Service Detection",
                    "description": "Service and version detection",
                    "nmap_args": ["-sV", "-sC", "-T4"],
                    "estimated_time": "5-10 minutes"
                },
                "scripts": {
                    "name": "Script Scan",
                    "description": "Script scan with vulnerability detection",
                    "nmap_args": ["-sC", "--script", "vuln", "-T4"],
                    "estimated_time": "15-45 minutes"
                }
            }
    
    def _validate_nmap(self) -> None:
        """Validate that nmap is available."""
        try:
            result = subprocess.run(
                [self.nmap_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode != 0:
                raise RuntimeError(f"nmap not found or not working: {result.stderr}")
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            raise RuntimeError(f"nmap not available: {e}")
    
    def get_available_presets(self) -> Dict[str, Dict]:
        """Get all available scan presets."""
        return self.presets.copy()
    
    def scan(
        self,
        target: str,
        preset: str = "fast",
        additional_args: Optional[List[str]] = None,
        output_file: Optional[str] = None
    ) -> ScanResult:
        """
        Execute nmap scan with specified preset.
        
        Args:
            target: Target host/network to scan
            preset: Scan preset to use
            additional_args: Additional nmap arguments
            output_file: Optional XML output file path
        
        Returns:
            ScanResult object containing scan results
        
        Raises:
            ValueError: If preset is not valid
            RuntimeError: If scan execution fails
        """
        if preset not in self.presets:
            available = ", ".join(self.presets.keys())
            raise ValueError(f"Invalid preset '{preset}'. Available: {available}")
        
        # Create temporary file for XML output if not specified
        if output_file is None:
            temp_file = tempfile.NamedTemporaryFile(suffix=".xml", delete=False)
            xml_output_path = temp_file.name
            temp_file.close()
        else:
            xml_output_path = output_file
        
        try:
            # Build nmap command
            cmd = [self.nmap_path]
            cmd.extend(self.presets[preset]["nmap_args"])
            cmd.extend(["-oX", xml_output_path])  # XML output
            
            if additional_args:
                cmd.extend(additional_args)
            
            cmd.append(target)
            
            # Execute scan
            import time
            start_time = time.time()
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600  # 1 hour timeout
            )
            
            elapsed_time = time.time() - start_time
            
            # Read XML output
            try:
                with open(xml_output_path, "r") as f:
                    xml_content = f.read()
            except FileNotFoundError:
                xml_content = ""
            
            # Clean up temporary file if we created it
            if output_file is None:
                try:
                    os.unlink(xml_output_path)
                except OSError:
                    pass
            
            return ScanResult(
                target=target,
                preset=preset,
                xml_output=xml_content,
                nmap_command=" ".join(cmd),
                return_code=result.returncode,
                elapsed_time=elapsed_time,
                error_message=result.stderr if result.stderr else None
            )
            
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Scan timed out after 1 hour")
        except Exception as e:
            raise RuntimeError(f"Scan execution failed: {e}")
    
    def validate_target(self, target: str) -> bool:
        """
        Validate target format (basic validation).
        
        Args:
            target: Target to validate
        
        Returns:
            True if target appears valid
        """
        # Basic validation - could be enhanced
        if not target or len(target.strip()) == 0:
            return False
        
        # Check for obviously invalid characters
        invalid_chars = [';', '&', '|', '`', '$']
        return not any(char in target for char in invalid_chars)
