"""Run the offline community wizard from this checkout; no package installation required for help."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shadai.deploy.community import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(default_source_tree=ROOT))
