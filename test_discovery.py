from app.scanners.asset_discovery import discover_hosts
from app.modules.database import initialize_database, save_assets

target = "10.10.105.0/24"

# Create database and table if they don't exist
initialize_database()

# Discover network devices
devices = discover_hosts(target)

# Display discovered devices
print("\n========== ASSET INVENTORY ==========")

for device in devices:
    print(device)

# Save discovered devices
save_assets(devices)

print("Total devices discovered:", len(devices))
