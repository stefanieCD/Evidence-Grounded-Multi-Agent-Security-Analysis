"""Reapply the pinned public-log acceptance to the Windows-deployment release."""
from pathlib import Path
import smoke_package_v0120 as acceptance

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    acceptance.APP = root / "output/协证卫士_v0.13.0.pyz"
    acceptance.REPORT = root / "output/v0.13.0/package-validation.json"
    acceptance.EXPECTED_VERSION = "0.13.0"
    acceptance.main()
