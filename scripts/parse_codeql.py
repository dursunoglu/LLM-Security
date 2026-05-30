import argparse
import json
from pathlib import Path
import pandas as pd

def main():
    parser = argparse.ArgumentParser(description="Parse CodeQL SARIF output into CSV.")
    parser.add_argument("--input", required=True, help="CodeQL SARIF file.")
    parser.add_argument("--output", required=True, help="CSV output.")
    args = parser.parse_args()

    data = json.loads(Path(args.input).read_text())
    rows = []
    for run in data.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            msg = result.get("message", {}).get("text", "")
            rows.append({"rule_id": rule_id, "message": msg, "rule_name": rules.get(rule_id, {}).get("name", "")})

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(out, index=False)
    print(f"Wrote {out}")

if __name__ == "__main__":
    main()
