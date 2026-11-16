"""Remove only generated NETWATCH packaging outputs under this project."""
from pathlib import Path
import shutil
ROOT=Path(__file__).resolve().parents[1]
ALLOWED=(ROOT/"build",ROOT/"dist"/"NETWATCH")
for target in ALLOWED:
    resolved=target.resolve()
    if resolved!=target or ROOT not in resolved.parents:
        raise SystemExit(f"Refusing to remove unexpected path: {target}")
    if target.exists():
        if target.is_dir():shutil.rmtree(target)
        else:target.unlink()
        print(f"Removed generated output: {target.relative_to(ROOT)}")
    else:print(f"No generated output: {target.relative_to(ROOT)}")
