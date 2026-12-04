
from config.vlan_config import VLAN_CONFIG
from app.scanners.asset_discovery import discover_hosts


def scan_vlans():

    print("\n========== VLAN DISCOVERY ==========")

    all_devices = []

    for vlan_name, vlan_details in VLAN_CONFIG.items():

        vlan_id = vlan_details["vlan_id"]
        subnet = vlan_details["subnet"]
        name = vlan_details["name"]

        print(f"\nScanning {vlan_name}")
        print("VLAN ID:", vlan_id)
        print("VLAN Name:", name)
        print("Subnet:", subnet)

        devices = discover_hosts(subnet)

        for device in devices:

            device["vlan_id"] = vlan_id
            device["vlan_name"] = name
            device["subnet"] = subnet

            all_devices.append(device)

        print("Devices discovered:", len(devices))

    print("\n========== VLAN SCAN COMPLETED ==========")
    print("Total devices discovered:", len(all_devices))

    return all_devices
