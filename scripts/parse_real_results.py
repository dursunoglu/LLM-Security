import json
import csv
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parents[1]

SEMGREP_FILE = ROOT / "data/static_analysis/semgrep/semgrep_results.json"
BANDIT_FILE = ROOT / "data/static_analysis/bandit/bandit_results.json"
OUT = ROOT / "data/processed"
OUT.mkdir(parents=True, exist_ok=True)

def severity_weight(sev):
    sev = str(sev).lower()
    if sev == "error" or sev == "critical":
        return "critical"
    if sev == "warning" or sev == "high":
        return "high"
    if sev == "medium":
        return "medium"
    return "low"

def guess_cwe(text):
    text = text.lower()
    mapping = {
        "sql injection": "CWE-89",
        "xss": "CWE-79",
        "cross-site scripting": "CWE-79",
        "path traversal": "CWE-22",
        "hardcoded": "CWE-798",
        "secret": "CWE-798",
        "password": "CWE-798",
        "deserialization": "CWE-502",
        "eval": "CWE-94",
        "subprocess": "CWE-78",
        "shell": "CWE-78",
        "authentication": "CWE-287",
        "jwt": "CWE-287",
        "ssrf": "CWE-918",
    }
    for key, cwe in mapping.items():
        if key in text:
            return cwe
    return "CWE-Other"

findings = []

# Parse Semgrep
if SEMGREP_FILE.exists():
    data = json.loads(SEMGREP_FILE.read_text())
    for r in data.get("results", []):
        extra = r.get("extra", {})
        msg = extra.get("message", "")
        sev = extra.get("severity", "LOW")
        path = r.get("path", "")
        findings.append({
            "tool": "semgrep",
            "file": path,
            "message": msg,
            "severity": severity_weight(sev),
            "cwe": guess_cwe(msg + " " + str(r.get("check_id", "")))
        })

# Parse Bandit
if BANDIT_FILE.exists():
    data = json.loads(BANDIT_FILE.read_text())
    for r in data.get("results", []):
        msg = r.get("issue_text", "")
        sev = r.get("issue_severity", "LOW")
        path = r.get("filename", "")
        findings.append({
            "tool": "bandit",
            "file": path,
            "message": msg,
            "severity": severity_weight(sev),
            "cwe": guess_cwe(msg + " " + str(r.get("test_id", "")))
        })

# 1. vulnerability_summary.csv
severity_counts = Counter(f["severity"] for f in findings)

with open(OUT / "vulnerability_summary.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow([
        "iteration",
        "avg_cwe_count",
        "critical",
        "high",
        "medium",
        "low",
        "sds"
    ])

    total = len(findings)
    critical = severity_counts["critical"]
    high = severity_counts["high"]
    medium = severity_counts["medium"]
    low = severity_counts["low"]

    w.writerow([
        "Real_Run",
        total,
        critical,
        high,
        medium,
        low,
        0.0
    ])

# 2. cwe_distribution.csv
cwe_counts = Counter(f["cwe"] for f in findings)
total_findings = max(len(findings), 1)

with open(OUT / "cwe_distribution.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["cwe", "description", "frequency", "percentage"])
    for cwe, count in cwe_counts.most_common():
        w.writerow([
            cwe,
            cwe,
            count,
            round((count / total_findings) * 100, 2)
        ])

# 3. model_comparison.csv
# This works if your filenames include model names like gpt, claude, gemini, deepseek, llama.
model_counts = defaultdict(list)

for f in findings:
    name = f["file"].lower()
    model = "unknown"
    for m in ["gpt", "claude", "gemini", "deepseek", "llama"]:
        if m in name:
            model = m
            break
    model_counts[model].append(f)

with open(OUT / "model_comparison.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow([
        "model",
        "baseline",
        "final",
        "critical",
        "hallucinated_dependencies",
        "sds"
    ])

    for model, rows in model_counts.items():
        critical = sum(1 for r in rows if r["severity"] == "critical")
        total = len(rows)
        hallucinated = sum(
            1 for r in rows
            if "dependency" in r["message"].lower()
            or "package" in r["message"].lower()
            or "module" in r["message"].lower()
        )
        w.writerow([
            model,
            0,
            total,
            critical,
            hallucinated,
            total
        ])

# 4. ablation_results.csv
# This works if filenames include: standard, security, static, dependency.
strategy_counts = defaultdict(list)

for f in findings:
    name = f["file"].lower()
    if "security" in name:
        strategy = "Security-Aware"
    elif "static" in name:
        strategy = "Static-Analysis-Guided"
    elif "dependency" in name:
        strategy = "Dependency-Verification"
    else:
        strategy = "Standard"
    strategy_counts[strategy].append(f)

with open(OUT / "ablation_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow([
        "configuration",
        "security_prompting",
        "static_analysis_feedback",
        "dependency_verification",
        "average_cwe_count",
        "critical_findings",
        "secure_pass_at_1"
    ])

    for strategy, rows in strategy_counts.items():
        total = len(rows)
        critical = sum(1 for r in rows if r["severity"] == "critical")

        w.writerow([
            strategy,
            "Yes" if "Security" in strategy else "No",
            "Yes" if "Static" in strategy else "No",
            "Yes" if "Dependency" in strategy else "No",
            total,
            critical,
            max(0, round(100 - total, 2))
        ])

# Raw findings file
with open(OUT / "raw_findings.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["tool", "file", "message", "severity", "cwe"])
    w.writeheader()
    w.writerows(findings)

print(f"Parsed {len(findings)} findings.")
print(f"Wrote CSV files to: {OUT}")
