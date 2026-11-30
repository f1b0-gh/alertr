"""Invoke the pinned WASI HTTP guest for the optional Foundation-Sec consultation."""

import hashlib
import ipaddress
import subprocess
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from assess import parse

Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class Disabled(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: Literal[False]


class FoundationExecutor(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, hide_input_in_errors=True
    )
    enabled: Literal[True]
    runtime: str
    runtime_sha256: Digest
    component: str
    component_sha256: Digest
    endpoint: str

    @field_validator("runtime", "component")
    @classmethod
    def absolute_file(cls, value):
        if not Path(value).is_absolute():
            raise ValueError("expected an absolute executor path")
        return value

    @field_validator("endpoint")
    @classmethod
    def endpoint_is_private_or_tls(cls, value):
        url = urlsplit(value)
        if (
            url.scheme not in {"https", "http"}
            or not url.hostname
            or url.port == 0
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or not url.path.startswith("/")
            or any(c.isspace() for c in value)
        ):
            raise ValueError("invalid Foundation-Sec endpoint")
        if (
            url.scheme == "http"
            and url.hostname != "localhost"
            and not ipaddress.ip_address(url.hostname).is_loopback
        ):
            raise ValueError("plain HTTP requires a local GPU tunnel")
        return value

    def consult(self, payload, timeout):
        # The descriptors bind verification and execution to the same provisioned files.
        # Wasmtime gets no guest environment or filesystem preopens.
        with (
            Path(self.runtime).open("rb") as runtime,
            Path(self.component).open("rb") as component,
        ):
            for stream, expected in (
                (runtime, self.runtime_sha256),
                (component, self.component_sha256),
            ):
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise OSError("executor pin mismatch")
                stream.seek(0)
            # Component-model binary preamble; reject core modules before issuing a call.
            if component.read(8) != b"\x00asm\x0d\x00\x01\x00":
                raise OSError("expected a WebAssembly component")
            component.seek(0)
            runtime_fd, component_fd = runtime.fileno(), component.fileno()
            run = subprocess.run(
                [
                    f"/proc/self/fd/{runtime_fd}",
                    "run",
                    "-Scli",
                    "-Shttp",
                    "-Sp3",
                    f"/proc/self/fd/{component_fd}",
                    self.endpoint,
                ],
                pass_fds=(runtime_fd, component_fd),
                env={},
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=True,
            )
        if len(run.stdout) > 32768:
            raise ValueError("oversized WASI response")
        return parse(run.stdout)


def load_executor(path):
    if path is None:
        return None
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError("oversized executor configuration")
    return parse_executor(raw)


def parse_executor(raw):
    data = parse(raw)
    if isinstance(data, dict) and data.get("enabled") is False:
        Disabled.model_validate(data)
        return None
    if not isinstance(data, dict) or data.get("enabled") is not True:
        raise ValueError("expected a boolean executor enabled setting")
    return FoundationExecutor.model_validate(data)
