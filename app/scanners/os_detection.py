
import nmap


def detect_os(target):

    scanner = nmap.PortScanner()

    scanner.scan(
        hosts=target,
        arguments="-O -T4 --osscan-guess"
    )

    results = []

    for host in scanner.all_hosts():

        os_matches = scanner[host].get("osmatch", [])

        os_name = "Unknown"
        os_accuracy = 0

        if os_matches:

            best_match = os_matches[0]

            os_name = best_match.get("name", "Unknown")
            os_accuracy = int(best_match.get("accuracy", 0))

        results.append({
            "ip": host,
            "os": os_name,
            "os_accuracy": os_accuracy,
            "detection_method": "Nmap OS fingerprint"
        })

    return results

