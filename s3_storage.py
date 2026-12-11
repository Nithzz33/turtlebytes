"""Private, optional S3 storage for applicant resume files."""
from __future__ import annotations

import os
import re
import uuid
import gzip


def _config():
    bucket=os.environ.get("PEOPLECORE_S3_BUCKET","").strip()
    if not bucket:
        return None
    return {
        "bucket":bucket,
        "region":os.environ.get("PEOPLECORE_S3_REGION",os.environ.get("AWS_REGION","us-east-1")),
        "prefix":re.sub(r"[^A-Za-z0-9/_-]","",os.environ.get("PEOPLECORE_S3_PREFIX","peoplecore").strip("/")) or "peoplecore",
        "endpoint":os.environ.get("PEOPLECORE_S3_ENDPOINT_URL") or None,
    }


def status() -> dict:
    config=_config()
    if not config:
        return {"enabled":False,"provider":"none","message":"S3 is not configured; resume files will be stored in MySQL."}
    try:
        import boto3  # noqa: F401
    except ImportError:
        return {"enabled":False,"provider":"s3","message":"Install the optional AWS SDK to enable resume uploads."}
    return {"enabled":True,"provider":"s3","message":"Private S3 resume storage is configured."}


def _client():
    config=_config()
    if not config:
        raise RuntimeError("S3 resume storage is not configured.")
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("Install boto3 from requirements.txt to enable S3 resume storage.") from exc
    args={"region_name":config["region"]}
    if config["endpoint"]:
        args["endpoint_url"]=config["endpoint"]
    return boto3.client("s3",**args),config


def upload_resume(payload: bytes, extension: str, content_type: str) -> str:
    client,config=_client()
    key=f"{config['prefix']}/resumes/{uuid.uuid4().hex}{extension}"
    client.put_object(Bucket=config["bucket"],Key=key,Body=gzip.compress(payload,compresslevel=6,mtime=0),ContentType=content_type,ContentEncoding="gzip",ServerSideEncryption="AES256")
    return key


def read_resume(key: str) -> tuple[bytes,str]:
    client,config=_client()
    prefix=f"{config['prefix']}/resumes/"
    if not key.startswith(prefix) or ".." in key:
        raise RuntimeError("Resume object is outside the configured application prefix.")
    response=client.get_object(Bucket=config["bucket"],Key=key)
    try:
        payload=response["Body"].read()
        if response.get("ContentEncoding")=="gzip" or payload.startswith(b"\x1f\x8b"):
            payload=gzip.decompress(payload)
        return payload,response.get("ContentType","application/octet-stream")
    finally:
        response["Body"].close()


def delete_resume(key: str) -> None:
    client,config=_client()
    prefix=f"{config['prefix']}/resumes/"
    if key.startswith(prefix) and ".." not in key:
        client.delete_object(Bucket=config["bucket"],Key=key)
