"""
OSINT-TIP Launcher
------------------
Starts MongoDB, FastAPI backend, and Flask dashboard in one command.
Works on Windows, macOS, and Linux.

Usage:
    python run.py
"""

import os
import sys
import time
import socket
import platform
import subprocess
import webbrowser

# ── Ports ────────────────────────────────────────────────────────────────────
MONGO_PORT   = 27017
API_PORT     = 8001
DASH_PORT    = 5000

# ── Colours (disabled on Windows unless ANSI is supported) ───────────────────
IS_WIN = platform.system() == "Windows"

def _c(code, text):
    if IS_WIN:
        return text
    return f"\033[{code}m{text}\033[0m"

def green(t):  return _c("92", t)
def yellow(t): return _c("93", t)
def red(t):    return _c("91", t)
def bold(t):   return _c("1",  t)
def cyan(t):   return _c("96", t)

# ── Helpers ───────────────────────────────────────────────────────────────────
def port_open(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if something is already listening on the port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex((host, port)) == 0


def wait_for_port(port: int, label: str, timeout: int = 30) -> bool:
    """Poll until the port is open or timeout is reached."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port):
            print(green(f"  ✓ {label} is ready on port {port}"))
            return True
        time.sleep(1)
    print(red(f"  ✗ {label} did not start within {timeout}s"))
    return False


def root_dir() -> str:
    """Absolute path of the directory that contains run.py."""
    return os.path.dirname(os.path.abspath(__file__))


def python_bin() -> str:
    """Return the current Python interpreter path so venvs are respected."""
    return sys.executable


# ── Step launchers ────────────────────────────────────────────────────────────
def start_mongodb():
    print(bold("\n[1/3] MongoDB"))
    if port_open(MONGO_PORT):
        print(yellow("  → already running, skipping."))
        return True

    data_dir = os.path.join(root_dir(), "data", "db")
    os.makedirs(data_dir, exist_ok=True)

    print(f"  Starting mongod  (data dir: {data_dir})")
    try:
        if IS_WIN:
            subprocess.Popen(
                ["mongod", "--dbpath", data_dir],
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
        else:
            subprocess.Popen(
                ["mongod", "--dbpath", data_dir],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except FileNotFoundError:
        print(red("  ✗ 'mongod' not found. Is MongoDB installed and on your PATH?"))
        print(yellow("    Tip: https://www.mongodb.com/docs/manual/installation/"))
        return False

    return wait_for_port(MONGO_PORT, "MongoDB")


def start_api():
    print(bold("\n[2/3] FastAPI backend"))
    if port_open(API_PORT):
        print(yellow("  → already running on port 8000, skipping."))
        return True

    cmd = [
        python_bin(), "-m", "uvicorn",
        "api.main:app",
        "--host", "0.0.0.0",
        "--port", str(API_PORT),
        "--reload",
    ]
    print(f"  {' '.join(cmd)}")
    try:
        if IS_WIN:
            subprocess.Popen(cmd, cwd=root_dir(), creationflags=subprocess.CREATE_NEW_CONSOLE)
        else:
            log = open(os.path.join(root_dir(), "logs", "api.log"), "a")
            subprocess.Popen(cmd, cwd=root_dir(), stdout=log, stderr=log)
    except Exception as e:
        print(red(f"  ✗ Failed to start FastAPI: {e}"))
        return False

    return wait_for_port(API_PORT, "FastAPI")


def start_dashboard():
    print(bold("\n[3/3] Flask dashboard"))
    if port_open(DASH_PORT):
        print(yellow("  → already running on port 5000, skipping."))
        return True

    cmd = [python_bin(), "dashboard/app.py"]
    print(f"  {' '.join(cmd)}")
    try:
        if IS_WIN:
            subprocess.Popen(cmd, cwd=root_dir(), creationflags=subprocess.CREATE_NEW_CONSOLE)
        else:
            os.makedirs(os.path.join(root_dir(), "logs"), exist_ok=True)
            log = open(os.path.join(root_dir(), "logs", "dashboard.log"), "a")
            subprocess.Popen(cmd, cwd=root_dir(), stdout=log, stderr=log)
    except Exception as e:
        print(red(f"  ✗ Failed to start dashboard: {e}"))
        return False

    return wait_for_port(DASH_PORT, "Flask dashboard")


# ── Banner ────────────────────────────────────────────────────────────────────
def print_banner():
    print(cyan("""
  ██████╗ ███████╗██╗███╗   ██╗████████╗    ████████╗██╗██████╗
  ██╔══██╗██╔════╝██║████╗  ██║╚══██╔══╝       ██╔══╝██║██╔══██╗
  ██║  ██║███████╗██║██╔██╗ ██║   ██║    █████╗██║   ██║██████╔╝
  ██║  ██║╚════██║██║██║╚██╗██║   ██║    ╚════╝██║   ██║██╔═══╝
  ██████╔╝███████║██║██║ ╚████║   ██║          ██║   ██║██║
  ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝          ╚═╝   ╚═╝╚═╝
    """))
    print(bold("  OSINT-Based Threat Intelligence Platform"))
    print("  ─────────────────────────────────────────\n")


def print_summary(ok_mongo, ok_api, ok_dash):
    print("\n" + "─" * 50)
    print(bold("  Service Status"))
    print("─" * 50)
    print(f"  MongoDB    : {green('✓ running') if ok_mongo else red('✗ failed')}  (port {MONGO_PORT})")
    print(f"  FastAPI    : {green('✓ running') if ok_api   else red('✗ failed')}  → http://localhost:{API_PORT}/docs")
    print(f"  Dashboard  : {green('✓ running') if ok_dash  else red('✗ failed')}  → http://localhost:{DASH_PORT}")
    print("─" * 50)
    if ok_dash:
        print(green("\n  Opening dashboard in your browser..."))
    print()


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print_banner()

    # Create logs dir (used on Mac/Linux)
    os.makedirs(os.path.join(root_dir(), "logs"), exist_ok=True)

    ok_mongo = start_mongodb()
    ok_api   = start_api()
    ok_dash  = start_dashboard()

    print_summary(ok_mongo, ok_api, ok_dash)

    if ok_dash:
        webbrowser.open(f"http://localhost:{DASH_PORT}")
    elif not ok_mongo:
        print(red("  ⚠  MongoDB failed to start. Check that mongod is installed."))
        sys.exit(1)
    elif not ok_api:
        print(red("  ⚠  FastAPI failed. Try: pip install -r requirements.txt"))
        sys.exit(1)