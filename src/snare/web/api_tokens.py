"""Validate operator-issued bearer tokens for the local JSON API."""

import re
import tomllib
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import Field, model_validator

from snare.models import Artifact

Scope = Literal["runs:read", "evidence:read", "markers:write"]
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
MAX_TOKEN_FILE_BYTES = 64 * 1024
BEARER = HTTPBearer(auto_error=False, scheme_name="SnareToken")


class ApiToken(Artifact):
    sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    scopes: Annotated[frozenset[Scope], Field(min_length=1)]


class ApiTokenFile(Artifact):
    tokens: Annotated[list[ApiToken], Field(min_length=1, max_length=128)]

    @model_validator(mode="after")
    def check_tokens(self) -> Self:
        if len({token.sha256 for token in self.tokens}) != len(self.tokens):
            raise ValueError("Token digests must be unique.")
        return self

    def require(self, *scopes: Scope) -> Callable[..., None]:
        registry = {token.sha256: token.scopes for token in self.tokens}
        needed = frozenset(scopes)

        def authenticate(
            request: Request,
            credentials: Annotated[
                HTTPAuthorizationCredentials | None, Depends(BEARER)
            ],
        ) -> None:
            challenge = 'Bearer realm="Snare"'
            headers = {"Cache-Control": "no-store", "WWW-Authenticate": challenge}
            if (
                credentials is None
                or len(request.headers.getlist("authorization")) != 1
            ):
                raise HTTPException(401, "Send a single bearer token.", headers=headers)
            presented = credentials.credentials
            granted = (
                registry.get(sha256(presented.encode("ascii")).hexdigest())
                if TOKEN_PATTERN.fullmatch(presented)
                else None
            )
            if granted is None:
                headers["WWW-Authenticate"] += ', error="invalid_token"'
                raise HTTPException(401, "Invalid bearer token.", headers=headers)
            if not needed <= granted:
                headers["WWW-Authenticate"] += (
                    ', error="insufficient_scope", scope="' + " ".join(scopes) + '"'
                )
                raise HTTPException(403, "Insufficient token scope.", headers=headers)

        return authenticate


def load_api_tokens(path: Path) -> ApiTokenFile:
    if not path.is_file():
        raise ValueError("Token configuration must be a regular file.")
    with path.open("rb") as source:
        raw = source.read(MAX_TOKEN_FILE_BYTES + 1)
    if len(raw) > MAX_TOKEN_FILE_BYTES:
        raise ValueError("Token configuration exceeds 64 KiB.")
    return ApiTokenFile.model_validate(tomllib.loads(raw.decode("utf-8-sig")))
