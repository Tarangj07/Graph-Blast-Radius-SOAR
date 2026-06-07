"""Parse nmap XML output and populate Asset nodes + CONNECTS_TO edges in Neo4j.

Usage:
    python -m ingestion.nmap_parser --input ingestion/sample_data/sample_nmap.xml
"""

import argparse
import os
import sys
import xml.etree.ElementTree as ET

# Add project root to path so we can import graph modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from graph.db import get_driver, close_driver
from graph.queries import create_asset, create_relationship


def parse_nmap_xml(filepath: str) -> dict:
    """Parse an nmap XML file and return a dict of host information.

    Returns:
        dict mapping ip -> {hostname, os, ports: [{port, protocol, service}]}
    """
    tree = ET.parse(filepath)
    root = tree.getroot()

    hosts = {}
    for host in root.findall(".//host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            continue
        ip = addr_elem.get("addr")

        hostname = ""
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        os_guess = ""
        os_elem = host.find("os")
        if os_elem is not None:
            osmatch = os_elem.find("osmatch")
            if osmatch is not None:
                os_guess = osmatch.get("name", "")

        ports = []
        ports_elem = host.find("ports")
        if ports_elem is not None:
            for port in ports_elem.findall("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    service_elem = port.find("service")
                    svc_name = service_elem.get("name", "") if service_elem is not None else ""
                    ports.append({
                        "port": int(port.get("portid", 0)),
                        "protocol": port.get("protocol", "tcp"),
                        "service": svc_name,
                    })

        hosts[ip] = {
            "hostname": hostname,
            "os": os_guess,
            "ports": ports,
        }

    return hosts


def ingest_to_neo4j(hosts: dict) -> None:
    """Write parsed nmap data into Neo4j.

    - Creates Asset nodes for each host.
    - Creates CONNECTS_TO edges between hosts on the same subnet
      (based on shared open ports).
    """
    # Create all asset nodes
    for ip, info in hosts.items():
        primary_service = info["ports"][0]["service"] if info["ports"] else ""
        create_asset(
            ip=ip,
            hostname=info["hostname"],
            os=info["os"],
            service=primary_service,
        )
    print(f"  Created {len(hosts)} Asset nodes.")

    # Build adjacency: if host A and B share any port/service pair, connect them
    ip_list = list(hosts.keys())
    edge_count = 0
    for i in range(len(ip_list)):
        for j in range(i + 1, len(ip_list)):
            a_ports = {(p["port"], p["protocol"]) for p in hosts[ip_list[i]]["ports"]}
            b_ports = {(p["port"], p["protocol"]) for p in hosts[ip_list[j]]["ports"]}
            shared = a_ports & b_ports
            if shared:
                port = sorted(shared, key=lambda x: x[0])[0][0]
                proto = sorted(shared, key=lambda x: x[0])[0][1]
                create_relationship(ip_list[i], ip_list[j], "CONNECTS_TO",
                                    port=port, protocol=proto)
                edge_count += 1

    print(f"  Created {edge_count} CONNECTS_TO relationships.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse nmap XML → Neo4j")
    parser.add_argument("--input", required=True, help="Path to nmap XML file")
    args = parser.parse_args()

    print(f"Parsing {args.input}...")
    hosts = parse_nmap_xml(args.input)
    print(f"Found {len(hosts)} live hosts.")

    print("Ingesting into Neo4j...")
    try:
        ingest_to_neo4j(hosts)
        print("Ingestion complete.")
    finally:
        close_driver()


if __name__ == "__main__":
    main()
