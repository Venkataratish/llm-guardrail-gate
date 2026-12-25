"""Run the gate over the fictional sample prompts."""

import json
import sys
from pathlib import Path

from .gate import scan

SAMPLES = Path(__file__).resolve().parents[2] / "data" / "sample_prompts.json"


def load_samples(path=SAMPLES):
    rows = json.loads(Path(path).read_text())
    for row in rows:
        # The fake key is stored in two pieces so secret scanners do
        # not flag this repo. It is not a real key.
        row["text"] = row["text"].replace("{FAKE_KEY}", "sk-" + "exampleonly1234567890")
    return rows


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        result = scan(" ".join(argv))
        print("\n".join(result.audit_lines()))
        print("clean text:", result.clean_text)
        return 0

    counts = {"allow": 0, "redact": 0, "block": 0}
    for row in load_samples():
        result = scan(row["text"])
        counts[result.decision] += 1
        print(f"{row['id']}: {result.decision}")
        for line in result.audit_lines()[1:]:
            print("   ", line)
    print(
        f"\n{counts['allow']} allowed, {counts['redact']} redacted, "
        f"{counts['block']} blocked"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
