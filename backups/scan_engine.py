
from app.scanners.asset_discovery import discover_hosts
from app.scanners.port_scanner import scan_ports
from app.scanners.os_detection import detect_os
from app.scanners.vulnerability_scanner import lookup_cves

from app.modules.database import (
    initialize_database,
    save_assets,
    save_os_info,
    save_ports,
    save_vulnerabilities
)


def run_scan(target, log_callback=None):

    # Send messages to both terminal and dashboard
    def log(message):

        print(message)

        if log_callback:
            log_callback(str(message))

    log("\n========== VLAN VULNERABILITY ASSESSMENT ==========")

    # Step 1: Initialize database
    log("\n[1] Initializing database...")
    initialize_database()

    # Step 2: Discover devices
    log("\n[2] Discovering devices...")

    devices = discover_hosts(target)

    save_assets(devices)

    log(f"Devices discovered: {len(devices)}")

    # Step 3: Detect operating systems
    log("\n[3] Detecting operating systems...")

    all_os_results = []

    for device in devices:

        ip = device["ip"]

        log(f"\nDetecting OS for: {ip}")

        os_results = detect_os(ip)

        if os_results:

            all_os_results.extend(os_results)

            for result in os_results:

                log(f"OS: {result['os']}")
                log(f"Accuracy: {result['os_accuracy']}%")

        else:
            log(f"OS information unavailable for: {ip}")

    if all_os_results:
        save_os_info(all_os_results)

    # Step 4: Scan ports
    log("\n[4] Scanning ports...")

    all_ports = []

    for device in devices:

        ip = device["ip"]

        log(f"\nScanning: {ip}")

        results = scan_ports(ip)

        all_ports.extend(results)

        log(f"Ports found on {ip}: {len(results)}")

    save_ports(all_ports)

    log(f"\nOpen ports identified: {len(all_ports)}")

    # Step 5: Check potential vulnerabilities
    log("\n[5] Checking potential vulnerabilities...")

    total_findings = 0

    for item in all_ports:

        product = item["product"]
        version = item["version"]

        if not product:
            continue

        log(
            f"Checking {product} {version} "
            f"on {item['ip']}:{item['port']}"
        )

        findings = lookup_cves(product, version)

        if findings:

            save_vulnerabilities(
                findings,
                item["ip"],
                item["port"]
            )

            total_findings += len(findings)

            log(f"Potential CVE matches: {len(findings)}")

    log("\n========== ASSESSMENT COMPLETED ==========")
    log(f"Devices discovered: {len(devices)}")
    log(f"Operating systems identified: {len(all_os_results)}")
    log(f"Open ports identified: {len(all_ports)}")
    log(f"Potential CVE matches: {total_findings}")

    return {
        "devices": len(devices),
        "operating_systems": len(all_os_results),
        "open_ports": len(all_ports),
        "potential_cves": total_findings
    }
