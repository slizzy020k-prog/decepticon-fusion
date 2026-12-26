from pathlib import Path

from PyInstaller.utils.hooks import collect_all


package_dir = Path(SPECPATH)
repo_root = package_dir.parents[1]
entry_point = package_dir / "decepticon_fusion" / "desktop.py"
datas = [(str(package_dir / "decepticon_fusion" / "licenses"), "decepticon_fusion/licenses")]
binaries = []
hiddenimports = []

for package_name in ("fastapi", "starlette", "uvicorn", "pydantic", "pydantic_core"):
    package_datas, package_binaries, package_hiddenimports = collect_all(package_name)
    datas.extend(package_datas)
    binaries.extend(package_binaries)
    hiddenimports.extend(package_hiddenimports)

analysis = Analysis(
    [str(entry_point)],
    pathex=[
        str(repo_root / "packages" / "decepticon-core"),
        str(package_dir),
    ],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "httpx"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(analysis.pure)
executable = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="DecepticonFusion",
    console=True,
    upx=False,
    bootloader_ignore_signals=False,
    strip=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
COLLECT(
    executable,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    name="DecepticonFusion",
)
