import os
import asyncio
import json
import threading
import requests
import subprocess
import socket
from datetime import datetime, timedelta
from typing import List, Optional
from collections import defaultdict

# Framework & Security Imports
from fastapi import FastAPI, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from dotenv import load_dotenv

# Network & Project Logic Imports
from scapy.all import ARP, Ether, srp, sniff, IP, TCP, UDP, ICMP, conf
from auth import Token, create_access_token, get_current_user, verify_admin_role, ACCESS_TOKEN_EXPIRE_MINUTES
from honeypot import start_honeypot_service, honeypot_trigger_logic

# --- Initialization ---
load_dotenv()
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="AI-Powered IDS API", description="API for Intrusion Detection System")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

# --- Security: CORS ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- MongoDB Setup (optional) ---
ENABLE_MONGODB = os.getenv("ENABLE_MONGODB", "false").lower() == "true"
db_collection = None
if ENABLE_MONGODB:
    try:
        from pymongo import MongoClient
        mongo_client = MongoClient(os.getenv("MONGODB_URI", "mongodb://localhost:27017"), serverSelectionTimeoutMS=3000)
        mongo_client.server_info()  # test connection
        ids_db = mongo_client["ids_db"]
        db_collection = ids_db["traffic_logs"]
        print("[MongoDB] Connected successfully.")
    except Exception as e:
        print(f"[MongoDB] Connection failed (running without persistence): {e}")
        db_collection = None

# --- Pydantic Data Models ---
class LogEntry(BaseModel):
    id: int
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    length: int
    prediction: str = Field(..., description="Normal or Anomaly")
    threat_level: float = Field(..., ge=0.0, le=1.0)

class Alert(BaseModel):
    message: str
    severity: str
    timestamp: str

class BlockIPRequest(BaseModel):
    ip: str

class UserRegister(BaseModel):
    username: str
    password: str
    role: str = "Analyst"
    first_name: Optional[str] = None
    middle_name: Optional[str] = None
    last_name: Optional[str] = None
    email: Optional[str] = None
    mobile: Optional[str] = None
    dob: Optional[str] = None
    country: Optional[str] = None
    state: Optional[str] = None
    city: Optional[str] = None

# --- User Persistence ---
USERS_FILE = os.path.join(os.path.dirname(__file__), "users.json")

def load_users():
    if not os.path.exists(USERS_FILE):
        # Default users
        return {
            "admin": {"password": os.getenv("ADMIN_PASSWORD", "admin"), "role": "Admin"},
            "analyst": {"password": os.getenv("ANALYST_PASSWORD", "analyst"), "role": "Analyst"}
        }
    try:
        with open(USERS_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)

# --- WebSocket Connection Manager ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        payload = json.dumps(message)
        dead = []
        for connection in self.active_connections:
            try:
                await connection.send_text(payload)
            except Exception:
                dead.append(connection)
        for c in dead:
            self.disconnect(c)

manager = ConnectionManager()
BLACKLIST_IPS = set()

# --- GeoIP In-Memory Cache ---
_geoip_cache: dict = {}

# Private/loopback CIDR prefixes to skip GeoIP lookups for
_PRIVATE_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "169.254.", "::1"
)

def _is_private_ip(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)

# --- Core Logic Functions ---

async def update_threat_feed():
    enable_threat_feed = os.getenv("ENABLE_THREAT_FEED", "true").lower() == "true"
    if not enable_threat_feed:
        return
    while True:
        try:
            resp = requests.get(
                "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
                timeout=10
            )
            if resp.status_code == 200:
                lines = resp.text.splitlines()
                new_ips = set(
                    line.strip() for line in lines
                    if not line.startswith('#') and '/' not in line
                )
                BLACKLIST_IPS.update(new_ips)
                print(f"[Threat Feed] Loaded {len(BLACKLIST_IPS)} IPs.")
        except Exception as e:
            print("[Threat Feed] Failed to pull:", e)
        await asyncio.sleep(3600)

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def get_active_interface():
    """Finds the network interface associated with the local IP address."""
    local_ip = get_local_ip()
    if local_ip == "127.0.0.1":
        return conf.iface
        
    # On Windows, Scapy's conf.iface might be a string ID or object.
    # We try to find the one matching our local IP.
    from scapy.arch import get_if_list
    from scapy.all import get_if_addr
    
    for iface in get_if_list():
        try:
            if get_if_addr(iface) == local_ip:
                print(f"[Sniffer] Auto-detected active interface: {iface} ({local_ip})")
                return iface
        except:
            continue
    return conf.iface

def scan_network(network_range=None):
    """Scans the local network for connected devices using ARP."""
    if not network_range:
        local_ip = get_local_ip()
        if local_ip == "127.0.0.1":
            network_range = "192.168.1.0/24"
        else:
            network_range = ".".join(local_ip.split(".")[:-1]) + ".0/24"
            
    print(f"[ARP Scan] Scanning range: {network_range}")
    try:
        arp = ARP(pdst=network_range)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        result = srp(packet, timeout=3, verbose=0)[0]
        devices = [{'ip': received.psrc, 'mac': received.hwsrc} for _, received in result]
        return devices
    except Exception as e:
        print(f"[ARP Scan] Error: {e}")
        return []

# ---------------------------------------------------------------------------
# REAL-TIME PACKET SNIFFER
# ---------------------------------------------------------------------------
_packet_log_id = 0
_loop: Optional[asyncio.AbstractEventLoop] = None

def _classify_packet(src_ip: str, proto: str, length: int) -> tuple:
    """Simple heuristic classifier — returns (class_label, threat_level, reasons)."""
    reasons = []
    is_anomaly = False
    threat = 0.05

    if src_ip in BLACKLIST_IPS:
        return "Anomaly", 1.0, ["Blacklisted IP Match"]

    # Heuristics
    if length > 1400:
        reasons.append("Oversized Packet")
        threat += 0.2
        is_anomaly = True
    if proto == "ICMP":
        reasons.append("ICMP Probe")
        threat += 0.1
    if proto == "TCP" and length < 40:
        reasons.append("Suspicious Short TCP")
        threat += 0.15
        is_anomaly = True

    threat = min(round(threat, 3), 0.99)
    label = "Anomaly" if is_anomaly else "Normal"
    return label, threat, reasons

def _on_packet(pkt):
    """Called by Scapy for every captured packet (runs in sniffer thread)."""
    global _packet_log_id
    if not IP in pkt:
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    print(f"[Traffic] {src} -> {dst}")
    length = len(pkt)

    # Determine protocol
    if TCP in pkt:
        proto = "TCP"
    elif UDP in pkt:
        proto = "UDP"
    elif ICMP in pkt:
        proto = "ICMP"
    else:
        proto = "IP"

    label, threat, reasons = _classify_packet(src, proto, length)
    _packet_log_id += 1

    log_entry = {
        "type": "traffic_update",
        "data": {
            "id": _packet_log_id,
            "timestamp": datetime.now().isoformat(),
            "source": src,
            "destination": dst,
            "proto": proto,
            "length": length,
            "class": label,
            "threat_level": threat,
            "reasons": reasons,
        }
    }

    # Persist to MongoDB if enabled
    if db_collection is not None:
        try:
            db_collection.insert_one({**log_entry["data"], "logged_at": datetime.now()})
        except Exception:
            pass

    # Schedule broadcast on the event loop (thread-safe)
    if _loop and not _loop.is_closed():
        asyncio.run_coroutine_threadsafe(manager.broadcast(log_entry), _loop)

def _run_sniffer():
    iface = os.getenv("SNIFF_IFACE", None) or get_active_interface()
    print(f"[Sniffer] Starting live capture on interface: {iface}")
    try:
        sniff(iface=iface, prn=_on_packet, store=False)
    except Exception as e:
        print(f"[Sniffer] ERROR — {e}")
        print("[Sniffer] Make sure Npcap is installed and you're running as Administrator.")

async def live_packet_sniffer():
    """Launches the blocking Scapy sniffer in a background thread."""
    global _loop
    try:
        _loop = asyncio.get_running_loop()
    except RuntimeError:
        _loop = asyncio.get_event_loop()
        
    t = threading.Thread(target=_run_sniffer, daemon=True)
    t.start()

# --- API Endpoints ---

@app.api_route("/honeypot-entry", methods=["GET", "POST"])
async def honeypot_entry(request: Request):
    """Honeypot endpoint — any access triggers a critical alert."""
    attacker_ip = request.client.host
    result = honeypot_trigger_logic(attacker_ip)

    # Broadcast real-time alert over WebSocket
    await manager.broadcast({
        "type": "alert",
        "data": {
            "message": f"Honeypot accessed by {attacker_ip}!",
            "severity": "Critical",
            "timestamp": datetime.now().isoformat()
        }
    })
    return result

@app.get("/geo-ip/{ip}")
async def get_geoip(ip: str, user: dict = Depends(get_current_user)):
    """Proxies ip-api.com and returns GeoIP data. Results are cached in memory."""
    if _is_private_ip(ip):
        # Place local IPs at a fixed 'Home' position to show activity on map
        return {"lat": 20.5937, "lon": 78.9629, "country": "Private/Local", "org": "Internal LAN", "city": "Home"}

    if ip in _geoip_cache:
        return _geoip_cache[ip]

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,org",
            timeout=5
        )
        data = resp.json()
        if data.get("status") == "success":
            result = {
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "country": data.get("country", "Unknown"),
                "city": data.get("city", ""),
                "org": data.get("org", "Unknown"),
            }
            _geoip_cache[ip] = result
            return result
    except Exception as e:
        print(f"[GeoIP] Lookup failed for {ip}: {e}")

    return {"lat": 0, "lon": 0, "country": "Unknown", "org": "Unknown", "city": ""}

@app.get("/api/scan-network")
async def get_network_devices(username: str = Depends(get_current_user)):
    """API called by dashboard to list connected devices."""
    devices = scan_network() # Now detects range automatically
    return {"connected_devices": devices, "count": len(devices)}

@app.post("/token", response_model=Token)
@limiter.limit("5/minute")
async def login_for_access_token(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    users = load_users()
    user_data = users.get(form_data.username)
    
    if user_data and user_data.get("password") == form_data.password:
        role = user_data.get("role", "Analyst")
        access_token = create_access_token(
            data={"sub": form_data.username, "role": role},
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        )
        return {"access_token": access_token, "token_type": "bearer", "role": role}

    # Broadcast failed-login alert
    await manager.broadcast({
        "type": "alert",
        "data": {
            "message": f"Failed login attempt for user '{form_data.username}' from {request.client.host}",
            "severity": "High",
            "timestamp": datetime.now().isoformat()
        }
    })
    raise HTTPException(status_code=401, detail="Incorrect credentials")

@app.post("/register")
async def register_user(user: UserRegister):
    users = load_users()
    if user.username in users:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Validate role
    role = user.role if user.role in ["Admin", "Analyst"] else "Analyst"
    
    # Store new user
    users[user.username] = {
        "password": user.password,
        "role": role,
        "profile": {
            "first_name": user.first_name,
            "middle_name": user.middle_name,
            "last_name": user.last_name,
            "email": user.email,
            "mobile": user.mobile,
            "dob": user.dob,
            "country": user.country,
            "state": user.state,
            "city": user.city
        }
    }
    save_users(users)
    return {"status": "success", "message": f"User registered successfully as {role}"}

@app.post("/block-ip")
@limiter.limit("5/minute")
def block_ip(request: Request, body: BlockIPRequest, user: dict = Depends(verify_admin_role)):
    cmd = f'netsh advfirewall firewall add rule name="Block IP {body.ip}" dir=in action=block remoteip={body.ip}'
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        raise HTTPException(status_code=500, detail="Firewall command failed")
    return {"status": "success", "message": f"IP {body.ip} blocked"}

@app.websocket("/ws/traffic")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# --- Startup Event ---
@app.on_event("startup")
async def startup_event():
    # Use a different port for honeypot if default 2222 is busy
    os.environ["HONEYPOT_PORT"] = os.getenv("HONEYPOT_PORT", "2223")
    asyncio.create_task(live_packet_sniffer())
    asyncio.create_task(update_threat_feed())
    asyncio.create_task(start_honeypot_service(manager))

@app.get("/health")
async def health_check():
    return {
        "status": "online",
        "sniffer": "active",
        "interface": get_active_interface(),
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    import uvicorn
    # Start on 0.0.0.0:8000
    uvicorn.run(app, host="0.0.0.0", port=8000)