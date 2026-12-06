# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/desktop_launcher.py'],
    pathex=[],
    binaries=[('C:/Program Files/nodejs/node.EXE', 'runtime')],
    datas=[('C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/dist/server.cjs', 'dist'), ('C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/frontend', 'frontend'), ('C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/public', 'public'), ('C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/rules', 'rules'), ('C:/Users/dhruv/Downloads/GARUDA--main/GARUDA--main/data/ieee_oui_cache.json', 'seed_data')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['torch', 'torchvision', 'torchaudio', 'scipy', 'pytest', 'matplotlib', 'IPython', 'PIL', 'uvicorn', 'fastapi', 'scapy', 'sqlalchemy'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='GARUDA',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
