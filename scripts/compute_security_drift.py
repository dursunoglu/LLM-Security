import argparse
from pathlib import Path
import pandas as pd

def main():
    parser = argparse.ArgumentParser(description="Compute Security Drift Score from vulnerability summary data.")
    parser.add_argument("--input", required=True, help="Input CSV with avg_cwe_count column.")
    parser.add_argument("--output", required=True, help="Output CSV path.")
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    baseline = float(df.loc[0, "avg_cwe_count"])
    if baseline == 0:
        df["computed_sds"] = 0.0
    else:
        df["computed_sds"] = (df["avg_cwe_count"] - baseline) / baseline

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output, index=False)
    print(f"Wrote {output}")

if __name__ == "__main__":
    main()
