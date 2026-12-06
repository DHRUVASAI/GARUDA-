import os
import sys
import shutil
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DIST_DIR = BASE_DIR / "dist"
DIST_DIR.mkdir(exist_ok=True)
SERVER_BUNDLE = DIST_DIR / "server.cjs"


def run_step(cmd: list[str], label: str) -> None:
    print(f"[build_exe] {label}:\n  {' '.join(cmd)}")
    use_shell = os.name == "nt" and cmd[0].lower().endswith(".cmd")
    res = subprocess.run(cmd, cwd=str(BASE_DIR), shell=use_shell)
    if res.returncode != 0:
        sys.exit(res.returncode)


# 1. Bundle the live GARUDA v10 TypeScript engine with esbuild
esbuild_bin = BASE_DIR / "node_modules" / ".bin" / ("esbuild.cmd" if os.name == "nt" else "esbuild")
if not esbuild_bin.exists():
    found = shutil.which("esbuild")
    if not found:
        sys.exit("Error: esbuild not found. Run npm install first.")
    esbuild_bin = Path(found)

run_step(
    [
        str(esbuild_bin),
        "server.ts",
        "--bundle",
        "--platform=node",
        "--target=node24",
        "--format=cjs",
        "--external:node:sqlite",
        f"--outfile={SERVER_BUNDLE}",
    ],
    "Bundling GARUDA v10 TypeScript server",
)

# 2. Bundle Node.js runtime + compiled server + frontend + rules + seed OUI cache
node_bin = shutil.which("node")
if not node_bin:
    sys.exit("Error: node runtime executable not found on PATH.")

sep = os.pathsep
pyi_cmd = [
    sys.executable,
    "-m",
    "PyInstaller",
    "--name=GARUDA",
    "--onefile",
    "--clean",
    "--noconfirm",
    f"--add-binary={node_bin}{sep}runtime",
    f"--add-data={SERVER_BUNDLE}{sep}dist",
    f"--add-data={BASE_DIR / 'frontend'}{sep}frontend",
    f"--add-data={BASE_DIR / 'public'}{sep}public",
    f"--add-data={BASE_DIR / 'rules'}{sep}rules",
    f"--add-data={BASE_DIR / 'data' / 'ieee_oui_cache.json'}{sep}seed_data",
    "--exclude-module=torch",
    "--exclude-module=torchvision",
    "--exclude-module=torchaudio",
    "--exclude-module=scipy",
    "--exclude-module=pytest",
    "--exclude-module=matplotlib",
    "--exclude-module=IPython",
    "--exclude-module=PIL",
    "--exclude-module=uvicorn",
    "--exclude-module=fastapi",
    "--exclude-module=scapy",
    "--exclude-module=sqlalchemy",
    str(BASE_DIR / "desktop_launcher.py"),
]

run_step(pyi_cmd, "Compiling standalone GARUDA.exe via PyInstaller")
print(f"[build_exe] Done: {DIST_DIR / ('GARUDA.exe' if os.name == 'nt' else 'GARUDA')}")
