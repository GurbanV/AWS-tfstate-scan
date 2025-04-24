import boto3
import json
import logging
import asyncio
from typing import List, Optional, Dict, Any, Set
from dataclasses import dataclass
from datetime import datetime
from botocore.exceptions import NoCredentialsError, PartialCredentialsError
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import os


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("tfstate_scan.log")
    ]
)

@dataclass
class TfStateKey:
    aws_account: str
    bucket: str
    file: str
    private_key: str
    timestamp: datetime

@dataclass
class AwsCredentials:
    aws_account: str
    bucket: str
    file: str
    access_key_id: str
    secret_access_key: str
    timestamp: datetime


class AwsScanner:
    def __init__(self, max_workers: int = 10):
        self.session = boto3.Session()
        self.s3_client = self.session.client("s3")
        self.sts_client = self.session.client("sts")
        self.found_keys: List[TfStateKey] = []
        self.found_credentials: List[AwsCredentials] = []
        self.max_workers = max_workers
        self.processed_files: Set[str] = set()
        self._load_processed_files()
        self.executor = ThreadPoolExecutor(max_workers=max_workers)


    def _load_processed_files(self):
        """Loading already processed files from cache"""
        if os.path.exists("processed_files.json"):
            try:
                with open("processed_files.json", "r") as f:
                    self.processed_files = set(json.load(f))
            except Exception as e:
                logging.error(f"Error loading cache: {e}")


    def _save_processed_files(self):
        """Saving processed files to cache"""
        try:
            with open("processed_files.json", "w") as f:
                json.dump(list(self.processed_files), f)
        except Exception as e:
            logging.error(f"Error saving cache: {e}")


    @lru_cache(maxsize=1000)
    def list_s3_buckets(self) -> List[str]:
        """Getting a list of all S3 buckets with caching"""
        try:
            response = self.s3_client.list_buckets()
            return [bucket["Name"] for bucket in response.get("Buckets", [])]
        except (NoCredentialsError, PartialCredentialsError) as e:
            logging.error(f"AWS credentials error: {e}")
            return []


    def find_tfstate_buckets(self) -> List[str]:
        """Returns all buckets"""
        return self.list_s3_buckets()


    def _list_files_sync(self, bucket_name: str) -> List[str]:
        """Synchronous retrieval of all files"""
        try:
            objects = []
            paginator = self.s3_client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket_name):
                if "Contents" in page:
                    objects.extend([obj["Key"] for obj in page["Contents"]])
            return objects
        except Exception as e:
            logging.error(f"Error accessing to {bucket_name}: {e}")
            return []


    async def list_files_recursively(self, bucket_name: str) -> List[str]:
        """Async fetch all files via ThreadPoolExecutor"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(self.executor, self._list_files_sync, bucket_name)


    def _download_file_sync(self, bucket_name: str, file_key: str) -> Optional[str]:
        """Synchronous file download from S3"""
        try:
            response = self.s3_client.get_object(Bucket=bucket_name, Key=file_key)
            return response["Body"].read().decode("utf-8")
        except Exception as e:
            logging.error(f"Loading error {file_key} from {bucket_name}: {e}")
            return None


    async def download_file(self, bucket_name: str, file_key: str) -> Optional[str]:
        """Async downloading a file from S3 via ThreadPoolExecutor"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(self.executor, self._download_file_sync, bucket_name, file_key)


    def extract_private_keys(self, json_data: str) -> List[str]:
        """Extracting private keys from Terraform state"""
        try:
            data: Dict[str, Any] = json.loads(json_data)
            private_keys = []

            for resource in data.get("resources", []):
                for instance in resource.get("instances", []):
                    if private_key := instance.get("attributes", {}).get("private_key_pem"):
                        private_keys.append(private_key)

            return private_keys
        except json.JSONDecodeError:
            logging.error("JSON parsing error")
            return []


    def extract_aws_credentials(self, json_data: str) -> List[tuple[str, str]]:
        """Extracting AWS Credentials from Terraform State"""
        try:
            data: Dict[str, Any] = json.loads(json_data)
            credentials = []

            for resource in data.get("resources", []):
                for instance in resource.get("instances", []):
                    attributes = instance.get("attributes", {})
                    if access_key := attributes.get("access_key_id"):
                        if secret_key := attributes.get("secret_access_key"):
                            credentials.append((access_key, secret_key))

            return credentials
        except json.JSONDecodeError:
            logging.error("JSON parsing error")
            return []


    def get_aws_account_id(self) -> str:
        """Getting AWS Account ID"""
        try:
            return self.sts_client.get_caller_identity()["Account"]
        except Exception as e:
            logging.error(f"Error getting AWS Account ID: {e}")
            return "Unknown"


    async def process_tfstate_file(self, bucket: str, file_key: str, aws_account: str) -> None:
        """Async processing of one tfstate file"""
        if file_key in self.processed_files:
            return

        if not (json_content := await self.download_file(bucket, file_key)):
            return

        # Search for private keys
        private_keys = self.extract_private_keys(json_content)
        if private_keys:
            for private_key in private_keys:
                self.found_keys.append(TfStateKey(
                    aws_account=aws_account,
                    bucket=bucket,
                    file=file_key,
                    private_key=private_key,
                    timestamp=datetime.now()
                ))

        # Search for AWS credentials
        aws_credentials = self.extract_aws_credentials(json_content)
        if aws_credentials:
            for access_key, secret_key in aws_credentials:
                self.found_credentials.append(AwsCredentials(
                    aws_account=aws_account,
                    bucket=bucket,
                    file=file_key,
                    access_key_id=access_key,
                    secret_access_key=secret_key,
                    timestamp=datetime.now()
                ))

        self.processed_files.add(file_key)


    def print_found_key(self, key: TfStateKey) -> None:
        """Output information about the found key"""
        print("\n" + "="*50)
        print(f"⚠️ Private key found!")
        print(f"Timestamp: {key.timestamp}")
        print(f"AWS Account ID: {key.aws_account}")
        print(f"Bucket: {key.bucket}")
        print(f"File: {key.file}")
        print(f"Private Key:\n{key.private_key}")
        print("="*50 + "\n")


    def print_found_credentials(self, credentials: AwsCredentials) -> None:
        """Output information about the credentials found"""
        print("\n" + "="*50)
        print(f"⚠️ AWS credentials found!")
        print(f"Timestamp: {credentials.timestamp}")
        print(f"AWS Account ID: {credentials.aws_account}")
        print(f"Bucket: {credentials.bucket}")
        print(f"File: {credentials.file}")
        print(f"Access Key ID: {credentials.access_key_id}")
        print(f"Secret Access Key: {credentials.secret_access_key}")
        print("="*50 + "\n")


    def save_results(self) -> None:
        """Saving results to JSON"""
        results = {
            "private_keys": [
                {
                    "aws_account": key.aws_account,
                    "bucket": key.bucket,
                    "file": key.file,
                    "private_key": key.private_key,
                    "timestamp": key.timestamp.isoformat()
                }
                for key in self.found_keys
            ],
            "aws_credentials": [
                {
                    "aws_account": cred.aws_account,
                    "bucket": cred.bucket,
                    "file": cred.file,
                    "access_key_id": cred.access_key_id,
                    "secret_access_key": cred.secret_access_key,
                    "timestamp": cred.timestamp.isoformat()
                }
                for cred in self.found_credentials
            ]
        }

        with open("leaked_credentials.json", "w") as f:
            json.dump(results, f, indent=4)
        logging.info(f"✅ Results are saved in leaked_credentials.json")


    async def process_bucket(self, bucket: str, aws_account: str) -> None:
        """Async processing of one bucket"""
        files = await self.list_files_recursively(bucket)
        if not files:
            logging.info(f"   - Files not found in bucket {bucket}")
            return

        tfstate_files = [f for f in files if f.endswith(".tfstate")]
        if not tfstate_files:
            return

        tasks = []
        for file_key in tfstate_files:
            if file_key not in self.processed_files:
                tasks.append(self.process_tfstate_file(bucket, file_key, aws_account))
                if len(tasks) >= self.max_workers:
                    await asyncio.gather(*tasks)
                    tasks = []

        if tasks:
            await asyncio.gather(*tasks)


    async def scan_async(self) -> None:
        """Async scanning method"""
        aws_account = self.get_aws_account_id()
        logging.info(f"AWS Account ID: {aws_account}")

        buckets = self.find_tfstate_buckets()
        if not buckets:
            logging.warning("No S3 buckets found.")
            return

        logging.info(f"Found {len(buckets)} buckets")

        tasks = []
        for bucket in buckets:
            tasks.append(self.process_bucket(bucket, aws_account))
            if len(tasks) >= self.max_workers:
                await asyncio.gather(*tasks)
                tasks = []

        if tasks:
            await asyncio.gather(*tasks)

        if self.found_keys or self.found_credentials:
            print(f"\nFound:")
            print(f"- {len(self.found_keys)} private keys in {len(set(k.file for k in self.found_keys))} files")
            print(f"- {len(self.found_credentials)} AWS credentials in {len(set(c.file for c in self.found_credentials))} files")
            
            for key in self.found_keys:
                self.print_found_key(key)
            for cred in self.found_credentials:
                self.print_found_credentials(cred)
                
            self.save_results()
            self._save_processed_files()
        else:
            print("\nNo credentials in files")


    def scan(self) -> None:
        """Main scanning method"""
        try:
            asyncio.run(self.scan_async())
        finally:
            self.executor.shutdown()


def main():
    scanner = AwsScanner(max_workers=5)  # For faster work
    scanner.scan()


if __name__ == "__main__":
    main()