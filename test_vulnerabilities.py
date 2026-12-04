
from app.scanners.vulnerability_scanner import lookup_cves

from app.modules.database import (
    initialize_database,
    save_vulnerabilities
)


# Test target details
ip_address = "127.0.0.1"
port = 5000

product = "Werkzeug"
version = "3.1.9"


# Create database tables if they do not exist
initialize_database()


# Search NVD
findings = lookup_cves(product, version)


# Display results
print("\n========== VULNERABILITY RESULTS ==========")

for finding in findings:

    print("\nCVE ID:", finding["cve_id"])
    print("Severity:", finding["severity"])
    print("CVSS Score:", finding["score"])
    print("Description:", finding["description"])
    print("Assessment:", finding["assessment"])


# Save findings into SQLite
if findings:

    save_vulnerabilities(
        findings,
        ip_address,
        port
    )

print("\nTotal potential matches:", len(findings))


