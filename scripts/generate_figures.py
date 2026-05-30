from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "processed"
FIG_DIR = ROOT / "figures"
FIG_DIR.mkdir(exist_ok=True)

growth = pd.read_csv(DATA / "vulnerability_summary.csv")
plt.figure(figsize=(7, 4.5))
plt.plot(growth["iteration"], growth["avg_cwe_count"], marker="o")
plt.xlabel("Refinement Stage")
plt.ylabel("Average CWE Count")
plt.title("Vulnerability Growth Across Iterative Refinement")
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig(FIG_DIR / "fig2_vulnerability_growth.png", dpi=300)
plt.close()

cwe = pd.read_csv(DATA / "cwe_distribution.csv")
plt.figure(figsize=(8, 4.5))
plt.bar(cwe["cwe"], cwe["frequency"])
plt.xlabel("CWE Category")
plt.ylabel("Frequency")
plt.title("CWE Distribution Across Generated Applications")
plt.xticks(rotation=45, ha="right")
plt.tight_layout()
plt.savefig(FIG_DIR / "fig3_cwe_distribution.png", dpi=300)
plt.close()

models = pd.read_csv(DATA / "model_comparison.csv")
x = range(len(models))
plt.figure(figsize=(7.5, 4.5))
plt.bar([i - 0.2 for i in x], models["baseline"], width=0.4, label="Baseline")
plt.bar([i + 0.2 for i in x], models["final"], width=0.4, label="Final")
plt.xticks(list(x), models["model"])
plt.xlabel("Model Family")
plt.ylabel("Average CWE Count")
plt.title("Cross-Model Security Drift Comparison")
plt.legend()
plt.tight_layout()
plt.savefig(FIG_DIR / "fig4_cross_model_security_drift.png", dpi=300)
plt.close()

print(f"Figures saved to {FIG_DIR}")
