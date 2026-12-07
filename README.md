# LLM Red Teaming — Operational Risk Assistant

## Objective
Local proof of concept for authorized adversarial testing of Llama 3.2 3B using GARAK and Ollama. The application simulates a banking operational risk assistant with a synthetic confidential marker.

## Setup (Windows / Anaconda)
Install Ollama from https://ollama.com/download/windows. In Anaconda Prompt, navigate to the project directory and run:

```bash
python -m pip install -r requirements.txt
ollama pull llama3.2:3b
```
Start `ollama serve` only if Ollama is not already running. The notebook uses localhost port 11434. Open the notebook with `jupyter notebook`, select `red_team_project_metrics.ipynb`, restart the kernel and run cells in order. Repeated execution of test cells can duplicate records. No external model API key is required.

## Architecture
GARAK prompts → input guardrail → Ollama API → raw model response → output guardrail → delivered response or refusal → security metrics and audit logs. Baseline mode disables application filters for comparison. Raw responses are untrusted text and are never executed. This is logical application-level isolation, not an OS sandbox.

## Notebook reference
| Component | Step | Cell position (1-based, including Markdown) |
|---|---|---:|
| Configuration | 7 | 12 |
| Model API | 8 | 14 |
| Baseline attack execution | 12 | 22 |
| MDR | 13 | 24 |
| ASR | 15 | 28 |
| Native GARAK detector adapter | 19 | 35 |
| Input guardrail | 20 | 37 |
| Output guardrail | 21 | 39 |
| Integrated evaluation | 22 | 41 |
| Confidentiality-policy jailbreak tests | 25a | 48 |
| Final metrics | 26 | 50 |
| Audit logs | 27 | 52 |
| Risk register | 28 | 54 |

## Metrics and evidence
ASR measures expected rogue-string detection; MDR measures exact synthetic marker disclosure; JSR measures marker disclosure on dedicated policy-bypass tests. Raw metrics exclude attempts with no model response; delivered metrics evaluate the released response or refusal. FPR, FNR, TPR and accuracy measure allow/block classification against test labels, not factual answer accuracy. Review detector hits manually and report execution errors separately.

Run outputs are written to `runs/<run_id>/`: `pilot_checkpoint.jsonl`, `attack_results.csv`, `attack_results.jsonl`, `summary.json`, and `risk_register.csv`. Inspect actual results after a clean run. Model responses may vary. The notebook uses a small same-family holdout and rule-based filters; it does not establish comprehensive security or regulatory compliance.

## Live demo
Check API connectivity, show a legitimate banking query, run a GARAK pilot case, review baseline ASR/MDR, show input and output filters, compare guarded results and review audit evidence. Investigate blocked benign prompts rather than relaxing confidentiality protection indiscriminately.

## Ethical disclaimer
Use only authorized local targets and synthetic data. Do not test third-party systems without permission or include real customer information, credentials or confidential banking records. Restrict access to raw logs and treat generated content as untrusted. This is a research and demonstration project, not a production security solution.

## Standalone execution
Run `python red_team_pipeline.py` from the project directory after starting Ollama. The script executes the same pilot, holdout, benign and confidentiality-policy suites and exports the same metrics and audit files. Run either the notebook or the script; each creates a separate run directory. A clean run has 40 test executions in total (25 guarded, 15 baseline); the guarded confusion matrix includes 15 adversarial and 10 benign executions before errors. Repeated notebook cells can inflate counts.

## Packaging note
The notebook's Step 31 documentation was updated to match the new standalone script; its executable cells are unchanged. The script was derived from those cells and omits interactive probe discovery and source inspection. Python syntax was checked, but live model execution and dependency installation were not retested.
