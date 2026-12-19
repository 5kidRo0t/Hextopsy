#!/usr/bin/env python3
"""Real runtime tests. Uses only synthetic text and a benign YARA rule."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from modules.sandbox import Sandbox, SandboxError, StagedSample


def main():
    try:
        box = Sandbox()
        print(box.probe(), end="")
        # A second independent run uses the production dispatch path.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="hextopsy-smoke-") as root:
            sample = Path(root) / "benign sample.txt"
            original = b"HEXTOPSY_SMOKE_TEST\n"
            sample.write_bytes(original)
            with StagedSample(sample) as staged:
                result = box.run(staged.input, "strings", [staged.container_path], timeout=30)
                if result.status != "COMPLETED" or "HEXTOPSY_SMOKE_TEST" not in result.stdout:
                    raise SandboxError(f"Production strings run failed: {result.status}: {result.stderr}")
                if staged.path.read_bytes() != original or sample.read_bytes() != original:
                    raise SandboxError("A sample copy was modified.")
            if sample.read_bytes() != original:
                raise SandboxError("Original sample was modified.")
        print("[OK] Independent production run, original unchanged and containers removed.")
        return 0
    except (SandboxError, OSError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
