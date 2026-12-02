import hashlib
import os
from datetime import datetime
from jinja2 import Template
from netmiko import ConnectHandler

class PacketSentryDeviceManager:
    def __init__(self, backup_dir="./backups"):
        self.backup_dir = backup_dir
        os.makedirs(self.backup_dir, exist_ok=True)

    def compute_sha256(self, content: str) -> str:
        """Calculate SHA-256 hash for configuration integrity verification."""
        return hashlib.sha256(content.encode('utf-8')).hexdigest()

    def backup_config(self, hostname: str, config_text: str) -> str:
        """Save timestamped configuration backup and log SHA-256 hash."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{hostname}_backup_{timestamp}.cfg"
        filepath = os.path.join(self.backup_dir, filename)
        
        sha256_hash = self.compute_sha256(config_text)
        
        with open(filepath, "w") as f:
            f.write(f"! SHA256: {sha256_hash}\n")
            f.write(config_text)
            
        print(f"[+] Backup saved: {filepath}")
        print(f"[+] SHA-256 Hash: {sha256_hash}")
        return filepath

    def render_template(self, template_str: str, variables: dict) -> str:
        """Render Cisco configuration using Jinja2 template engine."""
        j2_template = Template(template_str)
        return j2_template.render(variables)

    def apply_config_with_safety(self, device_params: dict, config_commands: list):
        """Pre-change safety backup followed by human preview-and-confirm flow."""
        hostname = device_params.get("host", "unknown_device")
        
        print(f"\n--- CONNECTING TO DEVICE: {hostname} ---")
        try:
            # 1. SSH Connect & Fetch Running Config
            with ConnectHandler(**device_params) as net_connect:
                running_config = net_connect.send_command("show running-config")
                
                # 2. Automatic Safety Backup (SRS 3.2)
                self.backup_config(hostname, running_config)
                
                # 3. Human Preview & Confirm Flow (SRS 3.1)
                print("\n================ CONFIG PREVIEW ================")
                for cmd in config_commands:
                    print(f"  {cmd}")
                print("================================================")
                
                confirm = input("\nDo you confirm pushing these commands to the device? (yes/no): ")
                if confirm.lower() == "yes":
                    output = net_connect.send_config_set(config_commands)
                    print("\n[+] Configuration applied successfully:")
                    print(output)
                else:
                    print("\n[-] Operation cancelled by administrator. No changes made.")
                    
        except Exception as e:
            print(f"[-] Error managing device {hostname}: {e}")