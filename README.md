# AWS EC2 Security Group IP Automation

**Developed by R Lakshman Kumar**

*Python | AWS EC2 | Boto3 | Linux | GitHub Actions | DevOps*

A Python-based DevOps automation project that dynamically manages SSH access in an Amazon EC2 Security Group by detecting the connecting client's public IPv4 address.

[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white)](https://www.python.org/)
[![AWS](https://img.shields.io/badge/AWS-EC2-orange?logo=amazonaws&logoColor=white)](https://aws.amazon.com/ec2/)
[![Boto3](https://img.shields.io/badge/AWS-Boto3-orange)](https://boto3.amazonaws.com/)
[![Tests](https://img.shields.io/badge/Tests-16%20Passed-success)](https://pytest.org/)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue?logo=githubactions)](https://github.com/features/actions)

---

**Author:** R Lakshman Kumar  
**GitHub:** [@r-lakshman](https://github.com/r-lakshman)  
**Repository:** [aws-ec2-security-group-automation](https://github.com/r-lakshman/aws-ec2-security-group-automation)

---

## Key Features

- Detects the SSH client's IPv4 address (with public IP fallback).
- Retrieves and updates EC2 Security Group ingress rules using Boto3.
- Restricts SSH access to a single IPv4 address using a `/32` CIDR rule.
- Verifies the updated rule and removes only stale rules carrying the project's management marker.
- Preserves manually created Security Group rules.
- Authenticates via EC2 IAM Role (no hardcoded credentials).
- Includes structured logging, exception handling, 16 `pytest` unit tests, and GitHub Actions CI.

## Architecture & Workflow

1. Detect the connecting SSH client IPv4 address.
2. Load runtime settings from `config.json`.
3. Authenticate to AWS via the attached EC2 IAM Role (`EC2SecurityGroupIPAutomationRole`).
4. Retrieve existing inbound rules for the target Security Group.
5. Check whether the current IP already has SSH access.
6. Authorize a `/32` SSH ingress rule if missing.
7. Verify the new rule exists on the Security Group.
8. Revoke outdated project-managed rules while leaving unmanaged rules untouched.
9. Write execution details and duration to `logs/automation.log`.

## Repository Structure

```text
aws-ec2-security-group-automation/
├── .github/workflows/python-tests.yml
├── src/
│   ├── __init__.py
│   ├── config_loader.py
│   └── update_security_group.py
├── tests/
│   ├── __init__.py
│   └── test_ip_detection.py
├── docs/
├── logs/
├── .gitignore
├── config.example.json
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Prerequisites

- Python 3.11+
- AWS account with an existing EC2 Security Group
- EC2 instance running Amazon Linux 2023 with an attached IAM role (least-privilege permissions below)
- IMDSv2 enabled (recommended)
- Git and Linux terminal

## Step-by-Step Setup & Execution

### 1. Clone the repository
```bash
git clone https://github.com/r-lakshman/aws-ec2-security-group-automation.git
cd aws-ec2-security-group-automation
```

### 2. Create and activate a virtual environment
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

### 4. Configure the application
```bash
cp config.example.json config.json
```
Edit `config.json` with your AWS region (e.g., `ap-south-2`) and target Security Group ID.  
> **Note:** `config.json` is excluded via `.gitignore`—never commit it to GitHub.

### 5. Attach Least-Privilege IAM Role
Attach an IAM role to the EC2 instance with only the required actions:

- `ec2:DescribeSecurityGroups`
- `ec2:AuthorizeSecurityGroupIngress`
- `ec2:RevokeSecurityGroupIngress`

Scope write permissions to the target Security Group ARN wherever possible. Do not store AWS access keys or secret keys in the repository.

### 6. Run the automation
Execute from the project root:
```bash
python -m src.update_security_group
```

### 7. Run automated tests
```bash
python -m pytest -v
```
Runs 16 unit tests covering IP detection, Security Group retrieval, rule management, duplicate handling, and stale-rule cleanup. GitHub Actions (`.github/workflows/python-tests.yml`) executes this suite automatically on push/PR without requiring AWS credentials.

## Logging

All runs are recorded in `logs/automation.log`, capturing detected IP, Security Group lookups, rule additions/removals, verification status, exceptions, and execution duration.

## Security Considerations

- Restricts SSH exclusively via `/32` CIDR blocks (never `0.0.0.0/0`).
- Uses IAM role-based authentication with IMDSv2 required.
- Revokes only rules matching the project's exact management description.
- Excludes local configuration, credentials, and logs from version control.

## Troubleshooting

| Issue | Likely Cause | Resolution |
| --- | --- | --- |
| `ClientError: UnauthorizedOperation` | Missing IAM permission or wrong instance role attached | Verify the EC2 instance's IAM role includes `ec2:DescribeSecurityGroups`, `ec2:AuthorizeSecurityGroupIngress`, and `ec2:RevokeSecurityGroupIngress` for the target Security Group. |
| `InvalidGroup.NotFound` | Wrong Security Group ID or region mismatch in `config.json` | Confirm the Security Group ID exists in the AWS region specified in `config.json`. |
| `FileNotFoundError: config.json` | Local config file was not created or script was run outside repo root | Run `cp config.example.json config.json`, populate values, and execute `python -m src.update_security_group` from the project root. |
| `ModuleNotFoundError: No module named 'src'` | Executed as a script path instead of a Python module | Run `python -m src.update_security_group` from the repository root with `.venv` activated. |
| Stale rule not removed | Old rule description does not match the project's exact management marker | Check the Security Group inbound rule description in the AWS Console; unmanaged rules are intentionally preserved. |
| IP detection fails or returns wrong IP | Running outside an SSH session or outbound firewall blocking fallback check | Verify `SSH_CLIENT` / `SSH_CONNECTION` environment variables or ensure outbound HTTPS is permitted for the fallback IP lookup. |
| Inspecting runtime errors | Unclear failure during execution | Review the latest entries with `tail -n 50 logs/automation.log`. |

