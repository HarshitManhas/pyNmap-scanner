"""
XML parser module for processing nmap output.
"""

from typing import Any, Dict, List
import xml.etree.ElementTree as ET


class NmapParser:
    """Parses nmap XML output into Python structures."""

    def parse(self, xml_content: str) -> Dict[str, Any]:
        """
        Parse nmap XML content into a structured dictionary.

        Returns a dict with scan metadata and hosts list.
        """
        if not xml_content:
            return {"meta": {}, "hosts": []}

        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError:
            return {"meta": {}, "hosts": []}

        meta = {
            "scanner": root.attrib.get("scanner"),
            "args": root.attrib.get("args"),
            "start": root.attrib.get("start"),
            "startstr": root.attrib.get("startstr"),
            "version": root.attrib.get("version"),
        }

        runstats = root.find("runstats")
        if runstats is not None:
            finished = runstats.find("finished")
            if finished is not None:
                meta["finished_time"] = finished.attrib.get("time")
                meta["elapsed"] = finished.attrib.get("elapsed")
                meta["exit"] = finished.attrib.get("exit")

        hosts: List[Dict[str, Any]] = []
        for host in root.findall("host"):
            status = host.find("status")
            addr_nodes = host.findall("address")
            hostname_nodes = host.findall("hostnames/hostname")
            ports_node = host.find("ports")
            os_node = host.find("os")

            addresses = [
                {"addr": a.attrib.get("addr"), "addrtype": a.attrib.get("addrtype")}
                for a in addr_nodes
            ]
            hostnames = [h.attrib.get("name") for h in hostname_nodes if h is not None]

            ports: List[Dict[str, Any]] = []
            if ports_node is not None:
                for port in ports_node.findall("port"):
                    state_node = port.find("state")
                    service_node = port.find("service")
                    ports.append(
                        {
                            "protocol": port.attrib.get("protocol"),
                            "portid": port.attrib.get("portid"),
                            "state": state_node.attrib.get("state") if state_node is not None else None,
                            "reason": state_node.attrib.get("reason") if state_node is not None else None,
                            "service": {
                                "name": service_node.attrib.get("name") if service_node is not None else None,
                                "product": service_node.attrib.get("product") if service_node is not None else None,
                                "version": service_node.attrib.get("version") if service_node is not None else None,
                                "extrainfo": service_node.attrib.get("extrainfo") if service_node is not None else None,
                            },
                        }
                    )

            os_matches: List[Dict[str, Any]] = []
            if os_node is not None:
                for osmatch in os_node.findall("osmatch"):
                    os_matches.append(
                        {
                            "name": osmatch.attrib.get("name"),
                            "accuracy": osmatch.attrib.get("accuracy"),
                            "line": osmatch.attrib.get("line"),
                        }
                    )

            hosts.append(
                {
                    "status": status.attrib.get("state") if status is not None else None,
                    "addresses": addresses,
                    "hostnames": hostnames,
                    "ports": ports,
                    "os": os_matches,
                }
            )

        return {"meta": meta, "hosts": hosts}
