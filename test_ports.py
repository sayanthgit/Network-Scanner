
from app.scanners.port_scanner import scan_ports

from app.modules.database import initialize_database, save_ports


# Target machine
target = "127.0.0.1"


# Initialize database
initialize_database()


# Perform port scanning
results = scan_ports(target)


# Display scan results
print("\n========== PORT SCAN RESULTS ==========")

for item in results:

    print(
        f"IP: {item['ip']} | "
        f"Port: {item['port']} | "
        f"Protocol: {item['protocol']} | "
        f"Service: {item['service']} | "
        f"Product: {item['product']} | "
        f"Version: {item['version']}"
    )


# Save results into SQLite
save_ports(results)


print("\nTotal open ports identified:", len(results))


