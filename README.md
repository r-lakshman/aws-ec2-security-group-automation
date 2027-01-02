# AWS EC2 Security Group IP Automation

**Developed by R Lakshman Kumar**

*Python | AWS EC2 | Boto3 | Windows/Linux | GitHub Actions | DevOps*

A Python-based automation project that manages SSH access in an Amazon EC2 Security Group using the public IPv4 address visible to the updater. On Windows, a scheduled task can refresh the rule after network connections and periodically.

[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white)](https://www.python.org/)
[![AWS](https://img.shields.io/badge/AWS-EC2-orange?logo=amazonaws&logoColor=white)](https://aws.amazon.com/ec2/)
[![Boto3](https://img.shields.io/badge/AWS-Boto3-orange)](https://boto3.amazonaws.com/)
[![Tests](https://img.shields.io/badge/Tests-19%20Passed-success)](https://pytest.org/)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue?logo=githubactions)](https://github.com/features/actions)

---

**Author:** R Lakshman Kumar  
**GitHub:** [@r-lakshman](https://github.com/r-lakshman)  
**Repository:** [aws-ec2-security-group-automation](https://github.com/r-lakshman/aws-ec2-security-group-automation)

---

## Key Features

- Detects the SSH client's IPv4 address (with public IP fallback).
- Retrieves and updates EC2 Security Group ingress rules using Boto3.
- Creates an automation-managed SSH `/32` rule for the detected IPv4 address.
- Verifies the updated rule and removes only stale rules carrying the project's management marker.
- Preserves manually created Security Group rules.
- Uses Boto3's standard AWS credential chain, including EC2 IAM roles and local AWS profiles.
- Supports Windows scheduled updates after network connections, at logon, and every five minutes.
- Includes structured logging, exception handling, 19 `pytest` unit tests, and GitHub Actions CI.

## Architecture & Workflow

1. Detect the SSH client IPv4 address from `SSH_CONNECTION`, or use the public IPv4 address visible to the process via ipify.
2. Load runtime settings from `config.json`.
3. Authenticate with Boto3's credential chain (an EC2 IAM role or local AWS profile).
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
├── scripts/
│   ├── register_windows_task.ps1
│   └── run_update_hidden.ps1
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
- AWS credentials with the required EC2 permissions (least-privilege permissions below)
- Windows 10/11 for the optional scheduled-task setup, or Linux for manual execution

## Step-by-Step Setup & Execution

### 1. Clone the repository
```bash
git clone https://github.com/r-lakshman/aws-ec2-security-group-automation.git
cd aws-ec2-security-group-automation
```

### 2. Create and activate a virtual environment
Windows PowerShell:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux:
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
Windows PowerShell:
```powershell
Copy-Item .\config.example.json .\config.json
notepad .\config.json
```

Linux:
```bash
cp config.example.json config.json
```
Replace the example `aws_region` and `YOUR_SECURITY_GROUP_ID` with your real values, then save the copy as `config.json`. Keep `config.example.json` as the reusable template. The `_comment` field in the JSON example is informational and ignored by the loader.
> **Note:** `config.json` is excluded via `.gitignore`—never commit it to GitHub.

### 5. Configure AWS credentials
Use an IAM role when running on EC2, or a local AWS profile when running on your Windows/Linux workstation. For example, configure an AWS CLI profile or sign in with your organization's AWS identity provider. The identity needs only these actions:

- `ec2:DescribeSecurityGroups`
- `ec2:AuthorizeSecurityGroupIngress`
- `ec2:RevokeSecurityGroupIngress`

Scope write permissions to the target Security Group ARN wherever possible. Do not store AWS access keys or secret keys in the repository. For scheduled Windows runs, configure credentials for the same Windows user that registers the task; Boto3 uses its normal credential chain.

### 6. Run the automation
Execute from the project root:
```bash
python -m src.update_security_group
```
This updates the live Security Group. It does not require logging into the EC2 instance, but it does require valid AWS credentials on the machine running the command.

### 7. Automatically refresh the rule on Windows
The JSON config contains the AWS region and Security Group ID; it does not hold a fixed IP. From the repository root, register a task that runs after Windows reports a network connection, at user logon, and every five minutes as a fallback:

```powershell
.\scripts\register_windows_task.ps1
```

The task uses the repository's `.venv` Python and `config.json`, under the Windows user who registers it. It launches hidden in the background and waits 15 seconds after a network-connected event. Keep that user logged in, the PC awake and online, and their AWS credentials valid. The task detects the IP visible to Python; if browser and command-line requests use different VPN/proxy routes, the IPs can differ. Check the value with:

```powershell
python -c "from src.update_security_group import get_public_ip; print(get_public_ip())"
```

The updater adds and verifies that `/32` rule, then removes older SSH rules carrying this project's management description. Manually created rules are preserved.

#### Test after a network reconnect
1. Stay signed into the Windows account that registered the task and keep the PC awake.
2. Record the public IP detected by Python:
   ```powershell
   python -c "from src.update_security_group import get_public_ip; print(get_public_ip())"
   ```
3. Disconnect this PC from Wi-Fi/internet briefly, then reconnect. Do not stop the EC2 instance. Wait about 20 seconds for the Windows network event; if it is not reported, the five-minute fallback will check later.
4. Run the Python IP command again. This is the address the updater uses; a browser-based IP check can differ if it uses another network route.
5. Check the task result:
   ```powershell
   Get-ScheduledTaskInfo -TaskName "AWS EC2 Security Group IP Automation" |
     Format-List LastRunTime, LastTaskResult, NextRunTime
   ```
   `LastTaskResult` of `0` indicates success. In the Security Group's inbound rules, verify TCP port 22 allows Python's detected IP as `/32`; the old automation-managed IP should be removed. If the public IP did not change, the rules may remain unchanged.

#### Test SSH access to the instance
After the Security Group allows the detected client IP, connect to the EC2 instance using its public IPv4 address or public DNS name:

```powershell
ssh -i "C:\path\to\your-key.pem" -p 22 ec2-user@EC2_PUBLIC_IP
```

Port 22 is the default, so `-p 22` is optional. Replace the key path and `EC2_PUBLIC_IP` with your values. Use the AMI's login name (`ec2-user` for Amazon Linux; `ubuntu` for Ubuntu). Keep the private key out of the repository.

To remove the task:

```powershell
Unregister-ScheduledTask -TaskName "AWS EC2 Security Group IP Automation" -Confirm:$false
```

### 8. Run automated tests
```bash
python -m pytest -v
```
Runs 19 unit tests covering IP detection, Security Group retrieval, rule management, duplicate handling, and stale-rule cleanup. GitHub Actions (`.github/workflows/python-tests.yml`) executes this suite automatically on push/PR without requiring AWS credentials.

## Logging

All runs are recorded in `logs/automation.log`, capturing detected IP, Security Group lookups, rule additions/removals, verification status, exceptions, and execution duration.

## Security Considerations

- Rules created by this automation are restricted to `/32` CIDR blocks (never `0.0.0.0/0`).
- Uses the standard Boto3 credential chain; prefer IAM roles on EC2 and securely managed AWS profiles on workstations.
- Revokes only rules matching the project's exact management description.
- Excludes local configuration, credentials, and logs from version control.

## Troubleshooting

| Issue | Likely Cause | Resolution |
| --- | --- | --- |
| `ClientError: UnauthorizedOperation` | Missing EC2 permission or incorrect AWS identity | Verify the active IAM role/profile has `ec2:DescribeSecurityGroups`, `ec2:AuthorizeSecurityGroupIngress`, and `ec2:RevokeSecurityGroupIngress` for the target Security Group. |
| `InvalidGroup.NotFound` | Wrong Security Group ID or region mismatch in `config.json` | Confirm the Security Group ID exists in the AWS region specified in `config.json`. |
| `FileNotFoundError: config.json` | Local config file was not created | Copy `config.example.json` to `config.json`, fill in the region and Security Group ID, and run the module from the repository root. |
| `ModuleNotFoundError: No module named 'src'` | Executed as a script path instead of a Python module | Run `python -m src.update_security_group` from the repository root with `.venv` activated. |
| Stale rule not removed | Old rule description does not match the project's exact management marker | Check the Security Group inbound rule description in the AWS Console; unmanaged rules are intentionally preserved. |
| IP detection returns a different address than a browser | Browser and command-line process may use different VPN/proxy routes | Run `get_public_ip()` from the same environment as the scheduled task. The updater uses the address returned to Python; align network routes if it differs from the SSH client's egress IP. |
| Scheduled task does not run | User is logged out, PC is asleep, or AWS credentials are expired | Check `Get-ScheduledTaskInfo -TaskName "AWS EC2 Security Group IP Automation"`; keep the registering user logged in and refresh credentials. |
| An old manual SSH rule remains | Cleanup intentionally preserves rules without the project's management description | Remove that specific rule in the AWS Console or mark only rules intended for automation management. |
| Inspecting runtime errors | Unclear failure during execution | Review `logs/automation.log` (PowerShell: `Get-Content .\logs\automation.log -Tail 50`; Linux: `tail -n 50 logs/automation.log`). |

