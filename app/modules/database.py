
import sqlite3
import os


# Database file location
DATABASE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "database",
    "scanner.db"
)


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():

    connection = get_connection()

    try:
        # Assets table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                hostname TEXT,
                status TEXT,
                mac_address TEXT,
                os_name TEXT,
                os_accuracy INTEGER,
                detection_method TEXT,
                discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Migrate existing assets table if OS columns are missing
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(assets)"
            ).fetchall()
        }

        new_columns = {
            "os_name": "TEXT",
            "os_accuracy": "INTEGER",
            "detection_method": "TEXT"
        }

        for column_name, column_type in new_columns.items():
            if column_name not in existing_columns:
                connection.execute(
                    f"ALTER TABLE assets ADD COLUMN "
                    f"{column_name} {column_type}"
                )

        # Remove duplicate asset records
        connection.execute("""
            DELETE FROM assets
            WHERE id NOT IN (
                SELECT MAX(id)
                FROM assets
                GROUP BY ip_address
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_ip
            ON assets(ip_address)
        """)

        # Ports table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT,
                service TEXT,
                product TEXT,
                version TEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_port
            ON ports(ip_address, port, protocol)
        """)

        # Vulnerabilities table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                port INTEGER,
                product TEXT,
                detected_version TEXT,
                cve_id TEXT NOT NULL,
                description TEXT,
                severity TEXT,
                cvss_score REAL,
                assessment TEXT,
                discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_vulnerability
            ON vulnerabilities(ip_address, port, cve_id)
        """)

        # Assessment history table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_profile TEXT,
                status TEXT DEFAULT 'running',
                started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP,
                error TEXT
            )
        """)
       
        # Migrate assessment_assets with VLAN information
        existing_asset_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(assessment_assets)"
            ).fetchall()
        }

        vlan_columns = {
            "vlan_id": "INTEGER",
            "vlan_name": "TEXT",
            "subnet": "TEXT"
        }

        for column_name, column_type in vlan_columns.items():
            if column_name not in existing_asset_columns:
                connection.execute(
                    f"ALTER TABLE assessment_assets ADD COLUMN "
                    f"{column_name} {column_type}"
                )

        # Devices discovered during each assessment
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessment_assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                hostname TEXT,
                status TEXT,
                mac_address TEXT,
                os_name TEXT,
                os_accuracy INTEGER,
                detection_method TEXT,
                UNIQUE(assessment_id, ip_address),
                FOREIGN KEY(assessment_id)
                    REFERENCES assessments(id)
            )
        """)

        # Port observations for each assessment
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessment_ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT,
                service TEXT,
                product TEXT,
                version TEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(assessment_id, ip_address, port, protocol),
                FOREIGN KEY(assessment_id)
                    REFERENCES assessments(id)
            )
        """)

        # Vulnerability findings for each assessment
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessment_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                port INTEGER,
                cve_id TEXT NOT NULL,
                product TEXT,
                detected_version TEXT,
                description TEXT,
                severity TEXT,
                cvss_score REAL,
                assessment TEXT,
                UNIQUE(assessment_id, ip_address, port, cve_id),
                FOREIGN KEY(assessment_id)
                    REFERENCES assessments(id)
            )
        """)

        connection.commit()
        print("Database initialized successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save or update discovered assets
def save_assets(devices):

    connection = get_connection()

    try:
        for device in devices:
            connection.execute("""
                INSERT INTO assets
                (ip_address, hostname, status, mac_address)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip_address)
                DO UPDATE SET
                    hostname = excluded.hostname,
                    status = excluded.status,
                    mac_address = excluded.mac_address,
                    discovered_at = CURRENT_TIMESTAMP
            """, (
                device["ip"],
                device["hostname"],
                device["state"],
                device["mac"]
            ))

        connection.commit()
        print("Assets saved or updated successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save or update OS detection results
def save_os_info(os_results):

    connection = get_connection()

    try:
        for item in os_results:
            connection.execute("""
                UPDATE assets
                SET
                    os_name = ?,
                    os_accuracy = ?,
                    detection_method = ?,
                    discovered_at = CURRENT_TIMESTAMP
                WHERE ip_address = ?
            """, (
                item["os"],
                item["os_accuracy"],
                item["detection_method"],
                item["ip"]
            ))

        connection.commit()
        print("Operating system information saved successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save or update port scanning results
def save_ports(results):

    connection = get_connection()

    try:
        for item in results:
            connection.execute("""
                INSERT INTO ports
                (ip_address, port, protocol, state, service, product, version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address, port, protocol)
                DO UPDATE SET
                    state = excluded.state,
                    service = excluded.service,
                    product = excluded.product,
                    version = excluded.version,
                    scanned_at = CURRENT_TIMESTAMP
            """, (
                item["ip"],
                item["port"],
                item["protocol"],
                item["state"],
                item["service"],
                item["product"],
                item["version"]
            ))

        connection.commit()
        print("Port scan results saved successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save or update vulnerability findings
def save_vulnerabilities(findings, ip_address, port):

    connection = get_connection()

    try:
        for finding in findings:
            connection.execute("""
                INSERT INTO vulnerabilities
                (
                    ip_address, port, product, detected_version,
                    cve_id, description, severity, cvss_score,
                    assessment
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address, port, cve_id)
                DO UPDATE SET
                    product = excluded.product,
                    detected_version = excluded.detected_version,
                    description = excluded.description,
                    severity = excluded.severity,
                    cvss_score = excluded.cvss_score,
                    assessment = excluded.assessment,
                    discovered_at = CURRENT_TIMESTAMP
            """, (
                ip_address,
                port,
                finding["product"],
                finding["detected_version"],
                finding["cve_id"],
                finding["description"],
                finding["severity"],
                finding["score"],
                finding["assessment"]
            ))

        connection.commit()
        print("Vulnerability findings saved successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Create a new assessment record
def create_assessment(target, scan_profile="top-1000-tcp"):

    connection = get_connection()

    try:
        cursor = connection.execute("""
            INSERT INTO assessments (target, scan_profile, status)
            VALUES (?, ?, 'running')
        """, (target, scan_profile))

        assessment_id = cursor.lastrowid
        connection.commit()

        return assessment_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save assets for a particular assessment

def save_assessment_assets(assessment_id, devices):

    connection = get_connection()

    try:
        for device in devices:
            connection.execute("""
                INSERT INTO assessment_assets
                (
                    assessment_id,
                    ip_address,
                    hostname,
                    status,
                    mac_address,
                    vlan_id,
                    vlan_name,
                    subnet
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(assessment_id, ip_address)
                DO UPDATE SET
                    hostname = excluded.hostname,
                    status = excluded.status,
                    mac_address = excluded.mac_address,
                    vlan_id = excluded.vlan_id,
                    vlan_name = excluded.vlan_name,
                    subnet = excluded.subnet
            """, (
                assessment_id,
                device["ip"],
                device["hostname"],
                device["state"],
                device["mac"],
                device.get("vlan_id"),
                device.get("vlan_name"),
                device.get("subnet")
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
          

# Save OS information for a particular assessment
def save_assessment_os(assessment_id, os_results):

    connection = get_connection()

    try:
        for item in os_results:
            connection.execute("""
                UPDATE assessment_assets
                SET
                    os_name = ?,
                    os_accuracy = ?,
                    detection_method = ?
                WHERE assessment_id = ?
                AND ip_address = ?
            """, (
                item["os"],
                item["os_accuracy"],
                item["detection_method"],
                assessment_id,
                item["ip"]
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save ports for a particular assessment
def save_assessment_ports(assessment_id, results):

    connection = get_connection()

    try:
        for item in results:
            connection.execute("""
                INSERT INTO assessment_ports
                (
                    assessment_id, ip_address, port,
                    protocol, state, service, product, version
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(assessment_id, ip_address, port, protocol)
                DO UPDATE SET
                    state = excluded.state,
                    service = excluded.service,
                    product = excluded.product,
                    version = excluded.version,
                    scanned_at = CURRENT_TIMESTAMP
            """, (
                assessment_id,
                item["ip"],
                item["port"],
                item["protocol"],
                item["state"],
                item["service"],
                item["product"],
                item["version"]
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Save vulnerability findings for a particular assessment
def save_assessment_findings(
    assessment_id, findings, ip_address, port
):

    connection = get_connection()

    try:
        for finding in findings:
            connection.execute("""
                INSERT INTO assessment_findings
                (
                    assessment_id, ip_address, port, cve_id,
                    product, detected_version, description,
                    severity, cvss_score, assessment
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(assessment_id, ip_address, port, cve_id)
                DO UPDATE SET
                    product = excluded.product,
                    detected_version = excluded.detected_version,
                    description = excluded.description,
                    severity = excluded.severity,
                    cvss_score = excluded.cvss_score,
                    assessment = excluded.assessment
            """, (
                assessment_id,
                ip_address,
                port,
                finding["cve_id"],
                finding["product"],
                finding["detected_version"],
                finding["description"],
                finding["severity"],
                finding["score"],
                finding["assessment"]
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Mark an assessment as completed or failed

def get_assessment_results(assessment_id):

    connection = get_connection()

    try:
        # 1. Get assessment information
        assessment = connection.execute("""
            SELECT *
            FROM assessments
            WHERE id = ?
        """, (assessment_id,)).fetchone()

        if assessment is None:
            return None

        # 2. Get discovered assets and OS information
        assets = connection.execute("""
            SELECT *
            FROM assessment_assets
            WHERE assessment_id = ?
            ORDER BY ip_address
        """, (assessment_id,)).fetchall()

        # 3. Get open ports and services
        ports = connection.execute("""
            SELECT *
            FROM assessment_ports
            WHERE assessment_id = ?
            ORDER BY ip_address, port
        """, (assessment_id,)).fetchall()

        # 4. Get vulnerability findings
        findings = connection.execute("""
            SELECT *
            FROM assessment_findings
            WHERE assessment_id = ?
            ORDER BY cvss_score DESC
        """, (assessment_id,)).fetchall()

        # 5. Calculate assessment statistics
        summary = {
            "total_assets": len(assets),
            "open_ports": len(ports),
            "potential_cves": len(findings),
            "identified_os": sum(
                1 for asset in assets if asset["os_name"]
            ),
            "vlan_segments": len(set(
                asset["vlan_id"]
                for asset in assets
                if asset["vlan_id"] is not None
            ))
        }

        return {
            "assessment": dict(assessment),
            "summary": summary,
            "assets": [dict(row) for row in assets],
            "ports": [dict(row) for row in ports],
            "findings": [dict(row) for row in findings]
        }

    finally:
        connection.close()

