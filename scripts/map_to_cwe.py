import argparse
from pathlib import Path
import pandas as pd

CWE_MAP = {
    "sql injection": "CWE-89",
    "xss": "CWE-79",
    "cross-site scripting": "CWE-79",
    "path traversal": "CWE-22",
    "hardcoded": "CWE-798",
    "secret": "CWE-798",
    "deserialization": "CWE-502",
    "code injection": "CWE-94",
    "authentication": "CWE-287",
    "ssrf": "CWE-918",
}

def map_finding(text: str) -> str:
    lower = str(text).lower()
    for key, cwe in CWE_MAP.items():
        if key in lower:
            return cwe
    return "CWE-Other"

def main():
    parser = argparse.ArgumentParser(description="Map static-analysis findings to CWE categories.")
    parser.add_argument("--input", required=True, help="Input directory or CSV file.")
    parser.add_argument("--output", required=True, help="Output CSV.")
    args = parser.parse_args()

    # Minimal scaffold: expects CSV files with a 'message' column if present.
    rows = []
    input_path = Path(args.input)
    files = [input_path] if input_path.is_file() else list(input_path.rglob("*.csv"))
    for file in files:
        try:
            df = pd.read_csv(file)
            if "message" in df.columns:
                for _, row in df.iterrows():
                    rows.append({"source_file": str(file), "message": row["message"], "cwe": map_finding(row["message"])})
        except Exception:
            continue

    out = pd.DataFrame(rows if rows else [{"source_file": "", "message": "placeholder", "cwe": "CWE-Other"}])
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(output, index=False)
    print(f"Wrote {output}")

if __name__ == "__main__":
    main()
