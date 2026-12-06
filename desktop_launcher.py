"""
GARUDA Desktop Standalone Launcher (v10 TypeScript Zenith Engine).
Syncs bundled frontend/rules/seed_data into a persistent local app folder,
starts the bundled Node.js v10 TypeScript server bundle, waits for /api/health,
and opens the live dashboard in the default browser.
"""

import os
import sys
import time
import socket
import shutil
import signal
import subprocess
import urllib.request
import webbrowser
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def get_bundle_dir() -> Path:
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


def get_runtime_dir(bundle_dir: Path) -> Path:
    if not is_frozen():
        return bundle_dir
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "GARUDA"
    base.mkdir(parents=True, exist_ok=True)
    for folder in ("frontend", "public", "rules"):
        src = bundle_dir / folder
        dst = base / folder
        if src.exists():
            shutil.copytree(src, dst, dirs_exist_ok=True)
    data_dir = base / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    seed_oui = bundle_dir / "seed_data" / "ieee_oui_cache.json"
    target_oui = data_dir / "ieee_oui_cache.json"
    if seed_oui.exists() and not target_oui.exists():
        shutil.copy2(seed_oui, target_oui)
    return base


def find_free_port(preferred: int = 8000) -> int:
    for candidate in (preferred, preferred + 1, preferred + 2, 0):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", candidate))
            port = s.getsockname()[1]
            s.close()
            return port
        except OSError:
            s.close()
    return 8000


def get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def resolve_node_and_server(bundle_dir: Path) -> tuple[str, list[str]]:
    bundled_node = bundle_dir / "runtime" / ("node.exe" if os.name == "nt" else "node")
    node_exe = str(bundled_node) if bundled_node.exists() else (shutil.which("node") or "node")

    bundled_server = bundle_dir / "dist" / "server.cjs"
    if bundled_server.exists():
        return node_exe, [str(bundled_server)]

    tsx_cmd = bundle_dir / "node_modules" / ".bin" / ("tsx.cmd" if os.name == "nt" else "tsx")
    if tsx_cmd.exists():
        return str(tsx_cmd), [str(bundle_dir / "server.ts")]

    raise FileNotFoundError("Could not locate dist/server.cjs or tsx entrypoint.")


def wait_for_health(port: int, timeout_sec: float = 18.0) -> bool:
    deadline = time.time() + timeout_sec
    url = f"http://127.0.0.1:{port}/api/health"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main():
    bundle_dir = get_bundle_dir()
    runtime_dir = get_runtime_dir(bundle_dir)
    preferred_port = int(os.environ.get("GARUDA_PORT", os.environ.get("PORT", "8000")))
    port = find_free_port(preferred_port)
    lan_ip = get_lan_ip()

    exe, args = resolve_node_and_server(bundle_dir)
    env = os.environ.copy()
    env["PORT"] = str(port)

    print("=" * 66)
    print("  GARUDA v10 Zenith Engine — Tactical Network Guardian")
    print(f"  Data Directory : {runtime_dir}")
    print(f"  Local Dashboard: http://localhost:{port}/")
    print(f"  Phone / LAN URL: http://{lan_ip}:{port}/")
    print("=" * 66)

    use_shell = os.name == "nt" and exe.lower().endswith(".cmd")
    proc = subprocess.Popen(
        [exe, *args],
        cwd=str(runtime_dir),
        env=env,
        shell=use_shell,
    )

    def shutdown_handler(_signum=None, _frame=None):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    if wait_for_health(port):
        print(f"[GARUDA] Engine healthy on http://127.0.0.1:{port}/")
        if os.environ.get("GARUDA_NO_BROWSER") != "1":
            try:
                webbrowser.open(f"http://localhost:{port}/")
            except Exception as err:
                print(f"[GARUDA] Browser auto-open skipped: {err}")
    else:
        print("[GARUDA] Warning: health check timed out, server still starting...")

    try:
        rc = proc.wait()
        sys.exit(rc)
    except KeyboardInterrupt:
        shutdown_handler()


if __name__ == "__main__":
    main()
