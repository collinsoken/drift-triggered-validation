"""aws.py — the injected AWS client bundle the parameterised validators act through.

Validators never call boto3 directly; they call this bundle (`aws.assume(...)`, `aws.client(...)`,
`aws.anonymous_client(...)`). That keeps the validator logic decoupled and offline-testable with a
fake bundle (see verification/verify_agent3_validators.py), and keeps all real-AWS specifics here.

This is the ONLY module in Agent 3 that imports boto3, so importing the validators for an offline
test does not require boto3 or credentials.
"""
from __future__ import annotations

from typing import Optional

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError


class AwsClients:
    """Wraps boto3 for one region. `assume` turns the base (sandbox-admin) creds into temporary
    creds for a named role; `client` builds a client with base or temporary creds; `anonymous_client`
    builds an unsigned (no-credentials) client for the public-read probe."""

    def __init__(self, region: str, session: Optional[boto3.session.Session] = None, *,
                 connect_timeout: float = 10, read_timeout: float = 30, max_attempts: int = 3):
        self.region = region
        self._session = session or boto3.session.Session()
        # Bound every AWS call so a severed network (e.g. the laptop sleeping mid-run) fails fast
        # instead of hanging indefinitely: a short connect timeout, a read timeout comfortably above
        # the probe Lambda's synchronous runtime (so a legitimate invoke isn't cut off), and a small
        # bounded retry count — botocore's default retries can turn one hung read into minutes.
        self._config = Config(connect_timeout=connect_timeout, read_timeout=read_timeout,
                              retries={"max_attempts": max_attempts, "mode": "standard"})

    def assume(self, role_arn: str, external_id: Optional[str] = None,
               session_name: str = "drift-agent-validator") -> Optional[dict]:
        """Base creds -> temporary creds for `role_arn`, or None if the assume is denied."""
        sts = self._session.client("sts", region_name=self.region, config=self._config)
        kwargs = dict(RoleArn=role_arn, RoleSessionName=session_name[:64], DurationSeconds=900)
        if external_id is not None:
            kwargs["ExternalId"] = external_id
        try:
            return sts.assume_role(**kwargs)["Credentials"]
        except ClientError:
            return None

    def client(self, service: str, creds: Optional[dict] = None):
        """A client with base creds (creds=None) or with temporary creds from `assume`."""
        if creds is None:
            return self._session.client(service, region_name=self.region, config=self._config)
        return self._session.client(
            service, region_name=self.region, config=self._config,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

    def anonymous_client(self, service: str):
        """An UNSIGNED client — genuinely no credentials attached (the public-read probe)."""
        return self._session.client(service, region_name=self.region,
                                    config=self._config.merge(Config(signature_version=UNSIGNED)))
