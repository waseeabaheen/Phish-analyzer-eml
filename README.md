# Phish Analyzer (EML)

A lightweight phishing triage tool that parses `.eml` files and produces a SOC-style markdown report:
- extracts key headers and Received IPs
- parses `Authentication-Results` for SPF/DKIM/DMARC when present
- extracts URLs and flags common indicators

## Install
```bash
pip install -r requirements.txt
```

## Run
```bash
python -m phish_analyzer.cli sample_phish.eml --output sample_phish_report.md
```

## Output
See `outputs/sample_report.md` for an example report format.
