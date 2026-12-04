
import nmap


def discover_hosts(target):

    scanner = nmap.PortScanner()

    scanner.scan(
        hosts=target,
        arguments="-sn -R"
    )

    discovered_devices = []

    for host in scanner.all_hosts():

        addresses = scanner[host].get("addresses", {})

        hostname = scanner[host].hostname()

        if not hostname:
            hostname = "Unknown"

        device = {
            "ip": host,
            "hostname": hostname,
            "state": scanner[host].state(),
            "mac": addresses.get("mac", "Unknown")
        }

        discovered_devices.append(device)

    return discovered_devices

