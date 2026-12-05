import json
import tempfile
from pathlib import Path

from compare_callback53_source_provenance import main


def main_test() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        current = root / "current.json"
        historical = root / "historical.json"
        current.write_text(json.dumps({"arg1": int("7004d1d8", 16), "arg2": int("126a1038", 16)}))
        historical.write_text(json.dumps([{"rows": [{
            "object_address": "0x7004d1d8",
            "source_address": "0x126a1330",
            "source_length": 32,
            "source_sha256": "a" * 64,
        }]}]))
        import subprocess, sys
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("compare_callback53_source_provenance.py")),
                                 str(current), str(historical)], capture_output=True, text=True)
        assert result.returncode == 0
        assert '"historical_source_reusable": false' in result.stdout
    print("callback53_source_non_reuse_guard=true")


if __name__ == "__main__":
    main_test()
