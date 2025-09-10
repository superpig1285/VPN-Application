# ./venv/Scripts/active
# uvicorn main:app --reload --host 0.0.0.0 --port 8000

from time import time
from typing import Union

from fastapi import FastAPI
import subprocess
import os
import asyncio
import time

app = FastAPI()

# HELPER FUNCTIONS AND CONSTANTS

SERVER_ENDPOINT = os.getenv("SERVER_ENDPOINT", "your.server.com:51820")
WG_ALLOWED_IPS = os.getenv("WG_ALLOWED_IPS", "")
WG_DNS = os.getenv("WG_DNS", "")
WG_KEEPALIVE = os.getenv("WG_KEEPALIVE", "25")

def get_server_pubkey(priv_path="/etc/wireguard/server.key"):
    with open(priv_path, "r") as f:
        priv = f.read().strip()
    result = subprocess.run(["wg", "pubkey"], input=priv, text=True, capture_output=True, check=True)
    return result.stdout.strip()

def get_all_assigned_ips():
    result = subprocess.run(["wg", "show", "wg0", "allowed-ips"], capture_output=True, text=True, check=True)
    lines = result.stdout.strip().split("\n")
    ips = [line.split("\t")[1] for line in lines if "\t" in line]
    return ips

def get_next_ip():
    assigned_ips = get_all_assigned_ips()
    base_ip = "10.8.0."
    for i in range(2, 255):
        candidate_ip = f"{base_ip}{i}/32"
        if candidate_ip not in assigned_ips:
            return candidate_ip
    raise Exception("No available IPs")


@app.get("/")
def read_root():
    return {"Hello": "World"}

def remove_peers():
    WG_INTERFACE = "wg0"
    cutoff = int(time.time()) - 7200  # 2 hours ago

    try:
        # Capture latest handshakes
        result = subprocess.run(
            ["wg", "show", WG_INTERFACE, "latest-handshakes"],
            check=True, capture_output=True, text=True
        )
    except subprocess.CalledProcessError as e:
        return {"error": f"Failed to get latest handshakes: {e}"}

    removed = []
    for line in result.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        pubkey, handshake = parts[0], int(parts[1]) # pubkeyA   1694273001

        # handshake == 0 means never connected
        if handshake == 0 or handshake < cutoff:
            try:
                subprocess.run(
                    ["wg", "set", WG_INTERFACE, "peer", pubkey, "remove"],
                    check=True
                )
                removed.append(pubkey)
            except subprocess.CalledProcessError as e:
                return {"error": f"Failed to remove peer {pubkey}: {e}"}

    return {"removed": removed}

async def periodic_cleanup():
    while True:
        remove_peers()
        await asyncio.sleep(600)  # Run every 10 minutes
        
periodic_cleanup_task = None
@app.on_event("startup")
async def startup_event():
    global periodic_cleanup_task
    periodic_cleanup_task = asyncio.create_task(periodic_cleanup())

@app.on_event("shutdown")
async def shutdown_event():
    global periodic_cleanup_task
    if periodic_cleanup_task:
        periodic_cleanup_task.cancel()
        try:
            await periodic_cleanup_task
        except asyncio.CancelledError:
            pass

@app.post("/connect/")
def create_peer(public_key: str):
    # Check if the public key is valid (basic checks)
    if not public_key:
        return {"error": "Public key and IP are required"}

    # Define the WireGuard interface name
    WG_INTERFACE = "wg0"

    ASSIGNED_IP = get_next_ip()

    # Add the peer to the WireGuard interface using wg set command
    try:
        subprocess.run(["wg", "set", WG_INTERFACE, "peer", public_key, "allowed-ips", ASSIGNED_IP], check=True)
    except subprocess.CalledProcessError as e:
        return {"error": f"Failed to add peer: {e}"}
    
    # Get the server's public key
    server_pub = get_server_pubkey()

    # Respond with the config pieces they need

    return {
        "status": "Peer added successfully",
        "assigned_ip": ASSIGNED_IP, # 10.8.0.2 - 10.8.0.254 ---- 10.8.0.1 reserved for server
        "server_public_key": server_pub,
        "server_endpoint": SERVER_ENDPOINT,
        "dns": WG_DNS,
        "allowed_ips": WG_ALLOWED_IPS,
        "persistent_keepalive": WG_KEEPALIVE,
    }