import os
import json

def build_demo_vault():
    vault_dir = "secure_demo_vault"
    os.makedirs(vault_dir, exist_ok=True)

    # File 1: Fake user credentials
    credentials_data = (
        "admin_user: $2y$10$dummyhash1234567890\n"
        "db_admin: $2y$10$dummyhash0987654321\n"
        "guest: $2y$10$dummyhash1111111111\n"
    )
    with open(os.path.join(vault_dir, "auth_logs.txt"), "w") as file:
        file.write(credentials_data)

    # File 2: Application configuration
    config_data = {
        "host_ip": "192.168.1.45",
        "open_ports": [22, 80, 443],
        "encryption_status": "active",
        "protocol": "TCP"
    }
    with open(os.path.join(vault_dir, "server_config.json"), "w") as file:
        json.dump(config_data, file, indent=4)

    # File 3: Simulated intercepted message
    with open(os.path.join(vault_dir, "intercepted_packet.dat"), "wb") as file:
        file.write(b"\x00\x01\x02\x03\x04\x05CONFIDENTIAL_PAYLOAD\x06\x07\x08")

    print(f"[{vault_dir}] created with target files.")

if __name__ == "__main__":
    build_demo_vault()