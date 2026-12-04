
import nmap


def scan_ports(target):

    scanner = nmap.PortScanner()

    print(f"\n[PORT SCAN] Target: {target}")

    try:
        scanner.scan(
            hosts=target,
            arguments="-Pn -n -sT -sV -T3 --top-ports 1000"
        )

    except nmap.PortScannerError as error:
        print(f"[NMAP ERROR] {error}")
        return []

    results = []

    for host in scanner.all_hosts():

        print(f"\nScanning results for: {host}")

        for protocol in scanner[host].all_protocols():

            ports = scanner[host][protocol].keys()

            for port in sorted(ports):

                service = scanner[host][protocol][port]

                # Keep only genuinely open ports
                if service.get("state") != "open":
                    continue

                port_info = {
                    "ip": host,
                    "port": port,
                    "protocol": protocol,
                    "state": service.get("state", "unknown"),
                    "service": service.get("name", "unknown"),
                    "product": service.get("product", ""),
                    "version": service.get("version", ""),
                }

                results.append(port_info)

                print(
                    f"[OPEN] {host}:{port}/{protocol} "
                    f"- {port_info['service']} "
                    f"{port_info['product']} "
                    f"{port_info['version']}"
                )

    print(f"\nTotal open ports found: {len(results)}")

    return results

