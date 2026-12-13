"""Domain errors rendered as a stable JSON envelope."""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse


class IamError(Exception):
    """Business failure carrying the HTTP status and machine readable code."""

    def __init__(self, status_code: int, error: str, message: str, **extra: object) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error = error
        self.message = message
        self.extra = extra


async def iam_error_handler(_request: Request, exc: IamError) -> JSONResponse:
    body: dict[str, object] = {"error": exc.error, "message": exc.message}
    body.update(exc.extra)
    return JSONResponse(status_code=exc.status_code, content=body)
