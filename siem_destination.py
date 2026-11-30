"""The deployment-wide destination configuration shared with pipelinr-alerts."""

import os
import stat
from pathlib import Path
from typing import Annotated, Literal

import psycopg
from pydantic import Field, SecretStr, TypeAdapter, model_validator

from assess import Contract, parse
from elastic_sink import ClientConfig

DEFAULT_DESTINATION = Path("/etc/pipelinr/alerts.json")


class DeliveryLimits(Contract):
    timeout_ms: int = Field(ge=1, le=120_000)
    max_in_flight: int = Field(ge=1, le=64)


class PostgreSQLDestination(DeliveryLimits):
    destination: Literal["postgresql"]
    connection_string: SecretStr

    @model_validator(mode="after")
    def check_address(self):
        params = psycopg.conninfo.conninfo_to_dict(
            self.connection_string.get_secret_value()
        )
        if not (
            (params.get("host") or params.get("hostaddr"))
            and params.get("dbname")
            and params.get("user")
        ):
            raise ValueError("the destination must specify host, database and user")
        if params.get("sslmode") not in (None, "disable", "prefer"):
            raise ValueError(
                "the shared PostgreSQL destination requires a protected connection"
            )
        return self


class ElasticsearchDestination(DeliveryLimits):
    destination: Literal["elasticsearch"]
    index: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,127}$")
    endpoint: str
    api_key: SecretStr | None = None

    def client_config(self):
        return ClientConfig(endpoint=self.endpoint, api_key=self.api_key)

    @model_validator(mode="after")
    def check_origin(self):
        self.client_config()
        return self


Profile = Annotated[
    PostgreSQLDestination | ElasticsearchDestination, Field(discriminator="destination")
]
PROFILES = TypeAdapter(Profile)


def read_destination(path):
    try:
        # Match the finite host command's regular-file and size limits, including on FIFOs.
        with open(
            path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)
        ) as src:
            if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                raise ValueError("expected a regular file")
            data = src.read(65537)
        if len(data) > 65536:
            raise ValueError("oversized destination configuration")
        return PROFILES.validate_python(parse(data))
    except (ValueError, OSError, psycopg.Error, RecursionError):
        raise ValueError(
            "invalid or unreadable SIEM destination configuration"
        ) from None
