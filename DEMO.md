# HarborWatch demo

HarborWatch sends one log entry at a time to Qwen Coder, validates the classifications, and writes a draft detection rule from flagged entries. This walkthrough uses 200 entries from the course SSH dataset.

## CLI options

![CLI help and options](demo/01-help.jpg)

## Analyze the logs

The live run classified 126 entries as benign, 68 as suspicious, and 6 as malicious. It wrote [CSV](capstone-results/results.csv) and [JSON](capstone-results/results.json) output.

![Live Qwen run, label counts, and output files](demo/02-live-run.jpg)

## Read the Sigma draft

[Open the generated rule](capstone-results/rule.txt).

![Generated Sigma detection rule](demo/03-sigma.jpg)

## Run the offline tests

![Five pytest tests passed](demo/04-pytest.jpg)

Next, I would test the generated rule in a real logging backend against events that should and should not match.
