# LLM Security Drift Study

This repository supports the paper:

**Security Weaknesses in LLM-Generated Source Code: An Empirical Vulnerability Analysis of Iterative AI-Assisted Development**

The project studies how vulnerabilities emerge, persist, and amplify during iterative AI-assisted software development. It provides prompt banks, generated-code storage structure, static-analysis parsing scripts, reproducible figure generation, and documentation for the SecureIterate framework.

## Repository Status

The included CSV tables and scripts provide the reproducibility scaffold. The numerical values currently represent pilot/placeholder data and should be replaced with results from actual generated code and static-analysis outputs before journal submission.

## Repository Structure

```text
llm-security-drift-study/
├── data/
│   ├── prompts/
│   ├── raw_outputs/
│   ├── static_analysis/
│   └── processed/
├── generated_code/
├── scripts/
├── figures/
├── paper/
└── docs/
```

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python scripts/generate_figures.py
python scripts/compute_security_drift.py --input data/processed/vulnerability_summary.csv --output data/processed/security_drift.csv
```

## Static Analysis Workflow

```bash
python scripts/run_semgrep.py --input generated_code --output data/static_analysis/semgrep
python scripts/run_bandit.py --input generated_code/python --output data/static_analysis/bandit
python scripts/map_to_cwe.py --input data/static_analysis --output data/processed/vulnerability_summary.csv
python scripts/compute_security_drift.py --input data/processed/vulnerability_summary.csv --output data/processed/security_drift.csv
python scripts/generate_figures.py
```

## Dataset Fields

Each generated artifact should be tracked using:

- model_family
- language
- application_type
- prompt_strategy
- iteration
- prompt_id
- file_path
- loc
- cwe_count
- critical_count
- high_count
- medium_count
- low_count
- hallucinated_dependency_count

## Ethical Use

This repository is intended for defensive security research, secure software engineering education, and reproducible empirical analysis. Do not use generated vulnerable code in production systems.
