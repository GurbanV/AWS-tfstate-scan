# AWS-tfstate-scan

**AWS-tfstate-scan** is a tool to automatically scan **AWS S3**, find `terraform.tfstate` files and detect **private SSH key leaks**.

## Possibilities:
- Automatically scans **all S3 buckets** 
- Checks files **inside nested directories**
- Looks for private SSH keys (`private_key_pem`) in `terraform.json`
- Logs found leaks and saves them in `leaked_keys.json`
- Works with AWS IAM Credentials (uses `boto3`)

## Installation
### 1. Install dependencies:
```sh
pip3 install -r requirements.txt
```

## Requirements
- Python 3.x
- AWS credentials (IAM user/role with read access to S3)
- Installed dependencies from requirements.txt

## Usage
```sh
python3 tfstate-scan.py
```

## Output
- Found leaks are saved in `leaked_keys.json` in the format:
```json
[
    {
        "aws_account": "123456789",
        "bucket": "my-tfstate-bucket",
        "file": "*/terraform.tfstate",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\n...",
        "timestamp": "2025-03-19T10:00:00"
    }
]
```
- Logs are saved in `tfstate_scan.log`


## Output example
```
===================
⚠️ Private key found!
Timestamp: 2025-05-05 10:00:00
AWS Account ID: 123456789
Bucket: my-tfstate-bucket
File: terraform.tfstate
Private Key:
-----BEGIN RSA PRIVATE KEY-----
...
-----END RSA PRIVATE KEY-----
===================
```