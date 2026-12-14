# JRBA Cybersecurity Analyst Assessment

## How to Run

| Command | Purpose |
|---|---|
| python triage.py | Run log triage and generate the incident timeline |
| python detections.py | Run security detections and generate alerts |
| python phishing.py | Analyze phishing emails and extract IOCs |
| python vulnreview.py | Review SSH/Nginx security configuration and risk |
| python -m pytest | Run the automated test suite |

## Requirements

- Python 3.10+
- pytest

Install dependencies:

    pip install -r requirements.txt

## Project Structure

- triage.py - Log parsing and incident triage
- detections.py - Security detections and ATT&CK mapping
- phishing.py - Phishing analysis and IOC extraction
- vulnreview.py - Vulnerability and configuration review
- sec_utils.py - Security utility functions
- rules/ - Sigma detection rules
- tests/ - Automated tests
- data/ - Assessment data
- config/ - Security configuration files
