import argparse
import subprocess
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description="Run Semgrep on generated code.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "semgrep_results.json"

    cmd = ["semgrep", "--config", "auto", "--json", args.input]
    with out_file.open("w") as f:
        subprocess.run(cmd, stdout=f, check=False)

    print(f"Wrote {out_file}")

if __name__ == "__main__":
    main()
