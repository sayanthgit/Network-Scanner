
from app.scanners.asset_discovery import discover_hosts
from app.scanners.port_scanner import scan_ports
from app.scanners.os_detection import detect_os
from app.scanners.vulnerability_scanner import lookup_cves

from app.modules.database import (
    initialize_database,
    create_assessment,
    save_assessment_assets,
    save_assessment_os,
    save_assessment_ports,
    save_assessment_findings,
    finish_assessment
)


def run_scan(target, log_callback=None):

    assessment_id = None

    # Send messages to terminal and dashboard
    def log(message):
        print(message)

        if log_callback:
            log_callback(str(message))

    log("\n========== VLAN VULNERABILITY ASSESSMENT ==========")

    try:

        # Step 1: Initialize database
        log("\n[1] Initializing database...")

        initialize_database()

        # Step 2: Create assessment record
        log("\n[2] Creating assessment...")

        assessment_id = create_assessment(
            target,
            scan_profile="top-1000-tcp"
        )

        log(f"Assessment ID: {assessment_id}")

        # Step 3: Discover devices
        log("\n[3] Discovering devices...")

        devices = discover_hosts(target)

        save_assessment_assets(assessment_id, devices)

        log(f"Devices discovered: {len(devices)}")

        # Step 4: Detect operating systems
        log("\n[4] Detecting operating systems...")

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
            save_assessment_os(assessment_id, all_os_results)

        log(
            f"Operating systems identified: "
            f"{len(all_os_results)}"
        )

        # Step 5: Scan ports
        log("\n[5] Scanning ports...")

        all_ports = []

        for device in devices:

            ip = device["ip"]

            log(f"\nScanning: {ip}")

            results = scan_ports(ip)

            all_ports.extend(results)

            log(f"Ports found on {ip}: {len(results)}")

        save_assessment_ports(assessment_id, all_ports)

        log(f"\nOpen ports identified: {len(all_ports)}")

        # Step 6: Check potential vulnerabilities
        log("\n[6] Checking potential vulnerabilities...")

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

                save_assessment_findings(
                    assessment_id,
                    findings,
                    item["ip"],
                    item["port"]
                )

                total_findings += len(findings)

                log(
                    f"Potential CVE matches: "
                    f"{len(findings)}"
                )

        # Step 7: Complete assessment
        finish_assessment(
            assessment_id,
            status="completed"
        )

        log("\n========== ASSESSMENT COMPLETED ==========")
        log(f"Assessment ID: {assessment_id}")
        log(f"Devices discovered: {len(devices)}")
        log(f"Operating systems identified: {len(all_os_results)}")
        log(f"Open ports identified: {len(all_ports)}")
        log(f"Potential CVE matches: {total_findings}")

        return {
            "assessment_id": assessment_id,
            "devices": len(devices),
            "operating_systems": len(all_os_results),
            "open_ports": len(all_ports),
            "potential_cves": total_findings
        }

    except Exception as error:

        log(f"\n[ASSESSMENT ERROR] {error}")

        if assessment_id is not None:

            try:
                finish_assessment(
                    assessment_id,
                    status="failed",
                    error=str(error)
                )

            except Exception as db_error:
                log(f"Could not update assessment status: {db_error}")

        raise
