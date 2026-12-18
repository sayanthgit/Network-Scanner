VLAN Vulnerability Scanner

A Python-based network vulnerability assessment tool designed to discover network assets, identify open ports and services, classify devices based on configured VLAN subnets, and retrieve potential vulnerability information using the NVD CVE API.
The project uses Nmap as its primary network scanning engine and provides a Flask-based dashboard for managing and viewing assessment results.

Overview

The VLAN Vulnerability Scanner automates key stages of network security assessment by combining host discovery, operating system detection, service enumeration, VLAN-based asset classification, and vulnerability intelligence.
It helps security professionals gain visibility into network assets and identify services that may require further security investigation.

Features

Host Discovery: Discover live hosts within specified IP ranges using Nmap.

Operating System Detection: Identify operating systems using Nmap OS fingerprinting.

Port Scanning: Detect open TCP ports and enumerate services.

Service Detection: Identify service names, software products, and versions.

VLAN Classification: Associate discovered assets with configured VLAN subnets.

CVE Lookup: Integrate with the NVD API to retrieve potential CVE matches.

Assessment Management: Store assessment history and scan results using SQLite.

Web Dashboard: Manage assessments and view discovered assets and findings through Flask.

Technology Stack

Component

Technology

Programming Language

Python

Network Scanning

Nmap

Nmap Integration

python-nmap

Web Framework

Flask

Database

SQLite

Vulnerability Intelligence

NVD CVE API

Frontend

HTML, CSS, JavaScript

Operating Environment

Kali Linux

Architecture

                 Target Network
                       |
                       v
                Flask Dashboard
                       |
                       v
                  Scan Engine
                       |
          +------------+------------+
          |            |            |
          v            v            v
     Host Discovery  OS Detection  Port Scanning
          |            |            |
          +------------+------------+
                       |
                       v
                VLAN Classification
                       |
                       v
                  NVD CVE API
                       |
                       v
                 SQLite Database
                       |
                       v
                Assessment Results
                       |
                       v
                 Flask Dashboard

Project Structure

lan-vulnerability-scanner/
│
├── app/
│   ├── __init__.py
│   ├── routes.py
│   │
│   ├── scanners/
│   │   ├── __init__.py
│   │   ├── asset_discovery.py
│   │   ├── os_detection.py
│   │   ├── port_scanner.py
│   │   ├── vlan_scanner.py
│   │   └── vulnerability_scanner.py
│   │
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── scan_engine.py
│   │   └── database.py
│   │
│   ├── templates/
│   └── static/
│
├── config/
│   └── vlan_config.py
│
├── database/
│   └── scanner.db
│
├── reports/
│
├── run.py
└── README.md

The structure above represents the main project components. Additional files may exist in the working project.

Installation

1. Clone the repository

git clone https://github.com/YOUR-USERNAME/Network-Scanner.git

cd Network-Scanner

2. Install Nmap

On Kali Linux:

sudo apt update
sudo apt install nmap -y

Verify installation:

nmap --version

3. Create a Python virtual environment

python3 -m venv venv

Activate it:

source venv/bin/activate

4. Install Python dependencies

pip install flask python-nmap requests

If a requirements.txt file is available, use:

pip install -r requirements.txt

5. Configure VLAN subnets

Edit:

config/vlan_config.py

Configure your authorized network segments with their VLAN IDs, names, and subnet ranges.

Example:

VLAN_CONFIG = {
    "10": {
        "name": "Servers",
        "subnet": "10.10.10.0/24"
    },
    "20": {
        "name": "Employees",
        "subnet": "10.10.20.0/24"
    },
    "30": {
        "name": "Management",
        "subnet": "10.10.30.0/24"
    }
}

Adapt this example to the actual configuration format used by your project.

Usage

1. Start the application

python run.py

2. Access the dashboard

Open your browser and navigate to:

http://127.0.0.1:5000

Use the dashboard to initiate assessments against authorized network targets.

3. Assessment workflow

The scanner follows this sequence:

Accepts an authorized target IP or CIDR range.

Discovers live hosts using Nmap.

Performs operating system fingerprinting.

Scans TCP ports and identifies services.

Associates discovered assets with configured VLAN subnets.

Searches the NVD API for potential CVE matches.

Stores assessment results in SQLite.

Displays assessment information through the Flask dashboard.

Nmap Scanning

The current scanner uses the following Nmap arguments:

Operation

Nmap arguments

Host Discovery

-sn -R

OS Detection

-O -T4 --osscan-guess

Port and Service Detection

-Pn -n -sT -sV -T3 --top-ports 1000

OS fingerprinting may require root privileges and suitable network visibility.

Vulnerability Intelligence

The project integrates with the National Vulnerability Database (NVD) CVE API.

It uses detected product information to search for related vulnerability records.

Important: Keyword-based CVE matches are potential matches, not proof that a particular device is vulnerable. Product identity, affected versions, configurations, and applicability must be independently verified.

Limitations

VLAN association currently relies on configured subnet mappings and does not independently verify switch VLAN membership.

Port scanning currently focuses on the top 1,000 TCP ports.

OS detection accuracy depends on network visibility and available fingerprint information.

CVE keyword matches require additional version and applicability verification.

Scan results depend on network reachability, firewall rules, and target responses.

Future Enhancements

Improved CVE matching using CPE and affected-version validation.

UDP port scanning.

SNMP-based switch and VLAN information collection.

Advanced network segmentation analysis.

Risk scoring and vulnerability prioritization.

Professional PDF assessment reports.

Enhanced real-time scan monitoring.

Assessment comparison and historical trend analysis.

Automated testing and scan result validation.

Security and Authorization

This project is intended for authorized network security assessments, educational purposes, and controlled lab environments.

Only scan systems and networks for which you have explicit permission.
