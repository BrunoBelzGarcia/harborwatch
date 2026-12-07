# HarborWatch

HarborWatch uses Qwen Coder to triage security logs from the command line. It classifies each entry, records a severity and reason, and can draft a Sigma detection rule from the highest-severity findings.

## Setup

Use Python 3.12, as in CI, and an OpenAI-compatible Qwen endpoint.

```bash
python -m pip install -r requirements.txt
```

Set `QWEN_BASE_URL` to the model endpoint ending in `/v1`, and set `QWEN_API_KEY` in your current shell. Use your shell's hidden input prompt or a session secret for the key. Set `QWEN_MODEL` if your endpoint requires an explicit model ID. Otherwise, HarborWatch uses the first listed model.

## Triage a log

```bash
python logtriage.py --help
python logtriage.py --input ssh_auth_log.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
```

Use a UTF-8 text file with one log entry per line. Blank lines are skipped. By default the CLI reads up to 200 entries and makes four requests in parallel. Lower `--max-workers` on a shared endpoint and use `--limit 25` for a shorter run.

Each result includes the original entry, a label, a severity from 1 to 5, and a reason. `UNKNOWN` with severity 0 means the request failed or the response did not pass validation. Labels help prioritize review. Confirm findings against the source logs and check generated detection rules against your log fields and representative events before deploying them.

## Verification

```bash
python -m pytest
semgrep scan --config auto logtriage.py
```

The tests inject a fake model and work offline. GitHub Actions runs the tests and Semgrep on pushes and pull requests.

## Project history

- [Lab 5 notebook](HarborWatch.ipynb) and [assessment](assessment.md)
- [Lab 6 notebook](HarborWatch_Lab6.ipynb), [CSV](triage_results.csv), [JSON](triage_results.json), and [Sigma rule](detection_rule.txt)
- [Capstone demo](DEMO.md)

MIT. See [LICENSE](LICENSE).
