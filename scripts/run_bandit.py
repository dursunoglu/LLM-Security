import argparse
import subprocess
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description="Run Bandit on Python generated code.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "bandit_results.json"

    cmd = ["bandit", "-r", args.input, "-f", "json", "-o", str(out_file)]
    subprocess.run(cmd, check=False)

    print(f"Wrote {out_file}")

if __name__ == "__main__":
    main()
