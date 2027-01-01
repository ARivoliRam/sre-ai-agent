"""AWS Signature Version 4 for httpx: the AWS-hosted EKS MCP server authenticates every request with IAM."""

from __future__ import annotations

from typing import Any, Callable, Iterator

import httpx


class SigV4Auth(httpx.Auth):
    """Signs each request with the default AWS credential chain (Pod Identity inside the cluster)."""

    requires_request_body = True

    def __init__(self, *, service: str, region: str, credentials: Callable[[], Any] | None = None) -> None:
        self._service = service
        self._region = region
        self._credentials = credentials or _default_credentials()

    def auth_flow(self, request: httpx.Request) -> Iterator[httpx.Request]:
        from botocore.auth import SigV4Auth as Signer
        from botocore.awsrequest import AWSRequest

        headers = {key: value for key, value in request.headers.items() if key.lower() != "connection"}
        signed = AWSRequest(method=request.method, url=str(request.url), data=request.content, headers=headers)
        Signer(self._credentials(), self._service, self._region).add_auth(signed)
        request.headers.update(dict(signed.headers.items()))
        yield request


def _default_credentials() -> Callable[[], Any]:
    session: list[Any] = []

    def frozen() -> Any:
        from botocore.session import Session

        if not session:
            session.append(Session())
        credentials = session[0].get_credentials()
        if credentials is None:
            raise RuntimeError("no AWS credentials are available to sign the EKS MCP request")
        return credentials.get_frozen_credentials()

    return frozen
