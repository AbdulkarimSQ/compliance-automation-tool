# Compliance Automation Tool

Automated security policy compliance checker for enterprise environments.

[![Tests](https://github.com/AbdulkarimSQ/compliance-automation-tool/actions/workflows/tests.yml/badge.svg)](https://github.com/AbdulkarimSQ/compliance-automation-tool/actions/workflows/tests.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Automated compliance checking framework that validates security configurations against industry standards (ISO 27001, NIST CSF, CIS Controls).**

Developed by **Abdulkarim Alqahtani** as part of MSc Computer Science coursework at Queen Mary University of London.

---

## Overview

This tool automates the assessment of security policies and configurations against compliance requirements. It evaluates:

- **Password Policies** - Length, complexity, expiration, lockout settings
- **Access Controls** - MFA, session management, user permissions
- **System Configurations** - Encryption, logging, updates, backups

### Why This Tool?

Manual compliance audits are:
- Time-consuming and error-prone
- Inconsistent across assessors
- Difficult to track over time
- Not scalable for large environments

This tool provides:
- Automated, consistent checks
- Quantitative compliance scores
- Prioritized remediation plans
- Multiple export formats (JSON, CSV, HTML)

---

## Features

- **Multi-Framework Support** - ISO 27001, NIST CSF, CIS Controls, NCA ECC
- **Password Policy Checker** - Validates password requirements
- **Access Control Auditor** - Audits user accounts and permissions
- **System Config Reviewer** - Checks system security settings
- **Compliance Scoring** - 0-100% scores per category
- **Remediation Plans** - Prioritized by severity
- **Multiple Export Formats** - JSON, CSV, HTML reports

---

## Installation

### Prerequisites

- Python 3.11+
- pip package manager

### Setup

```bash
# Clone the repository
git clone https://github.com/AbdulkarimSQ/compliance-automation-tool.git
cd compliance-automation-tool

# Install dependencies
pip install -r requirements.txt

# Run the tool
python main.py
```

---

## Usage

### Basic Usage

```bash
python main.py
```

This loads sample data and runs a compliance assessment.

### Programmatic Usage

```python
from src.password_checker import PasswordChecker, PasswordPolicy
from src.access_auditor import AccessAuditor, UserAccount
from src.config_reviewer import ConfigReviewer, SystemConfig
from src.compliance_engine import ComplianceEngine

# Create a password policy to check
policy = PasswordPolicy(
    min_length=8,
    require_uppercase=True,
    require_numbers=True,
    max_age_days=90
)

# Check password policy
checker = PasswordChecker()
results = checker.check_policy(policy)
score = checker.get_compliance_score(results)

print(f"Password Policy Score: {score}%")
```

### Full Assessment

```python
from src.compliance_engine import ComplianceEngine

engine = ComplianceEngine(framework='ISO27001')
report = engine.run_full_assessment(
    password_policy=policy,
    access_config=access_config,
    users=users,
    system_configs=systems,
    organization="My Company"
)

print(f"Overall Score: {report.overall_score}%")
```

---

## Compliance Checks

### Password Policy (9 checks)

| Check ID | Check Name | Severity |
|----------|------------|----------|
| PWD-001 | Minimum Password Length | HIGH |
| PWD-002 | Uppercase Requirement | MEDIUM |
| PWD-003 | Lowercase Requirement | MEDIUM |
| PWD-004 | Numeric Requirement | MEDIUM |
| PWD-005 | Special Character Requirement | MEDIUM |
| PWD-006 | Password Maximum Age | HIGH |
| PWD-007 | Password History | MEDIUM |
| PWD-008 | Account Lockout Threshold | HIGH |
| PWD-009 | Account Lockout Duration | MEDIUM |

### Access Control (6 checks)

| Check ID | Check Name | Severity |
|----------|------------|----------|
| ACC-001 | Multi-Factor Authentication | CRITICAL |
| ACC-002 | Session Timeout | HIGH |
| ACC-003 | Failed Login Limit | MEDIUM |
| USR-001 | User MFA Status | HIGH/CRITICAL |
| USR-002 | Account Activity | MEDIUM |
| USR-003 | Privileged Access Review | CRITICAL |

### System Configuration (10 checks)

| Check ID | Check Name | Severity |
|----------|------------|----------|
| CFG-001 | Encryption at Rest | HIGH |
| CFG-002 | Encryption in Transit | HIGH |
| CFG-003 | TLS Version | HIGH |
| CFG-004 | Logging Enabled | HIGH |
| CFG-005 | Log Retention | MEDIUM |
| CFG-006 | Antivirus | HIGH |
| CFG-007 | Firewall | HIGH |
| CFG-008 | Backup Configuration | HIGH |
| CFG-009 | Pending Updates | HIGH |
| CFG-010 | Unnecessary Services | MEDIUM |

---

## Project Structure

```
compliance-automation-tool/
├── src/
│   ├── __init__.py
│   ├── password_checker.py    # Password policy checks
│   ├── access_auditor.py      # Access control audits
│   ├── config_reviewer.py     # System config reviews
│   ├── compliance_engine.py   # Main orchestration
│   └── report_generator.py    # Report generation
├── tests/
│   ├── conftest.py
│   ├── test_password_checker.py
│   ├── test_access_auditor.py
│   └── test_config_reviewer.py
├── data/
│   ├── sample_users.json
│   └── sample_systems.json
├── policies/                   # Framework policies (future)
├── main.py
├── config.py
├── requirements.txt
└── README.md
```

---

## Supported Frameworks

| Framework | Description |
|-----------|-------------|
| **ISO 27001** | Information Security Management System |
| **NIST CSF** | Cybersecurity Framework |
| **CIS Controls** | Center for Internet Security Controls v8 |
| **NCA ECC** | Saudi National Cybersecurity Authority Controls |

---

## Output Formats

### JSON Export
```json
{
  "report_id": "CR-20250205120000",
  "overall_score": 72.5,
  "findings_by_severity": {
    "critical": 2,
    "high": 5,
    "medium": 8,
    "low": 3
  }
}
```

### HTML Report
Beautiful, shareable HTML reports with:
- Visual compliance scores
- Color-coded findings
- Detailed remediation steps

---

## Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=src --cov-report=html

# Run specific test file
pytest tests/test_password_checker.py
```

---

## Related Projects

- [Risk Assessment Tool](https://github.com/AbdulkarimSQ/Risk-assessment-tool) - Cybersecurity risk assessment for critical infrastructure

---

## Author

**Abdulkarim Alqahtani**
- MSc Computer Science - Queen Mary University of London
- MA National Security - King's College London
- LinkedIn: [linkedin.com/in/abdulkarim-saad-7a8b05214](https://www.linkedin.com/in/abdulkarim-saad-7a8b05214/)

---

## License

This project is licensed under the MIT License.

---

## Roadmap

- [ ] PDF report generation
- [ ] Active Directory integration
- [ ] Cloud provider checks (AWS, Azure, GCP)
- [ ] API endpoint for CI/CD integration
- [ ] Dashboard web interface
- [ ] SCAP/OVAL integration
