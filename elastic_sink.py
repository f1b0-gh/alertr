"""Synchronize one tenant/site's committed PostgreSQL alerts to Elasticsearch."""

import argparse
import http.client
import json
import os
import re
import ssl
import stat
import sys
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
from pydantic import SecretStr

from assess import Contract, compact, parse


class DeliveryError(ValueError):
    """An operator-visible error containing no credentials or alert content."""


class ClientConfig(Contract):
    endpoint: str
    api_key: SecretStr | None = None
    ca_file: str | None = None


def load_config(path):
    try:
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise DeliveryError(
                    "client configuration must be a private regular file"
                )
            data = stream.read(65537)
            if len(data) > 65536:
                raise DeliveryError("client configuration exceeds 64 KiB")
            config = ClientConfig.model_validate(parse(data))
        endpoint = urlsplit(config.endpoint)
        if (
            endpoint.scheme not in {"https", "http"}
            or not endpoint.hostname
            or endpoint.username is not None
            or endpoint.password is not None
            or endpoint.query
            or endpoint.fragment
            or endpoint.path not in ("", "/")
            or endpoint.port == 0
            or (config.api_key and endpoint.scheme != "https")
        ):
            raise ValueError
        return config
    except DeliveryError:
        raise
    except (ValueError, OSError):
        raise DeliveryError("invalid Elasticsearch client configuration") from None


class ElasticIndex:
    def __init__(self, config, index):
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,254}", index):
            raise DeliveryError(
                "expected a concrete lowercase Elasticsearch index name"
            )
        self.index = index
        self.endpoint = urlsplit(config.endpoint)
        self.headers = {"Content-Type": "application/json"}
        if config.api_key:
            self.headers["Authorization"] = (
                "ApiKey " + config.api_key.get_secret_value()
            )
        self.tls = (
            ssl.create_default_context(cafile=config.ca_file)
            if self.endpoint.scheme == "https"
            else None
        )

    def request(self, method, suffix="", payload=None):
        host, port = self.endpoint.hostname, self.endpoint.port
        connection = (
            http.client.HTTPSConnection(host, port, context=self.tls, timeout=30)
            if self.tls
            else http.client.HTTPConnection(host, port, timeout=30)
        )
        with closing(connection):
            connection.request(
                method,
                f"/{self.index}{suffix}",
                body=compact(payload) if payload is not None else None,
                headers=self.headers,
            )
            response = connection.getresponse()
            return response.status, json.load(response)

    def ensure_index(self):
        definition = parse(
            (Path(__file__).parent / "schema/elastic-index.json").read_bytes()
        )
        status, result = self.request("GET", "?flat_settings=true")
        if status == 404:
            status, result = self.request("PUT", payload=definition)
            if (
                status != 200
                and result.get("error", {}).get("type")
                != "resource_already_exists_exception"
            ):
                raise DeliveryError(
                    f"Elasticsearch index creation returned HTTP {status}"
                )
            # Read back the effective mapping, including settings inherited from templates.
            status, result = self.request("GET", "?flat_settings=true")
        if status != 200:
            raise DeliveryError(f"Elasticsearch index lookup returned HTTP {status}")
        target = result.get(self.index, {})
        settings = target.get("settings", {})
        if (
            set(result) != {self.index}
            or target.get("mappings") != definition["mappings"]
            or settings.get("index.mapping.source.mode", "stored") != "stored"
            or settings.get("index.final_pipeline", "_none") != "_none"
        ):
            raise DeliveryError(
                "Elasticsearch index differs from the canonical alert mapping"
            )

    def deliver(self, generation, alert):
        finding = alert["event"]["id"]
        if not re.fullmatch(r"[0-9a-f]{64}", finding) or generation < 1:
            raise DeliveryError("invalid committed alert identity or generation")
        path = f"/_doc/{finding}"
        status, result = self.request(
            "PUT",
            f"{path}?version_type=external&version={generation}&pipeline=_none",
            alert,
        )
        if status in {200, 201}:
            return "indexed"
        if (
            status != 409
            or result.get("error", {}).get("type")
            != "version_conflict_engine_exception"
        ):
            raise DeliveryError(f"Elasticsearch document write returned HTTP {status}")
        # A concurrent delivery may also advance the version between the conflict and this GET.
        status, stored = self.request("GET", path)
        if status != 200:
            raise DeliveryError(f"Elasticsearch conflict read returned HTTP {status}")
        if stored["_version"] > generation:
            return "stale"
        if stored["_version"] == generation and compact(
            stored["_source"], sort=True
        ) == compact(alert, sort=True):
            return "replayed"
        raise DeliveryError(
            "Elasticsearch content conflicts with the committed generation"
        )


def sync(db, index, tenant, site):
    counts = {"indexed": 0, "replayed": 0, "stale": 0}
    index.ensure_index()
    with db.cursor(name="alertr_elastic_delivery") as rows:
        rows.execute(
            """SELECT generation, alert FROM alertr.current_alert
               WHERE tenant=%s AND site_id=%s ORDER BY finding_id""",
            (tenant, site),
        )
        for generation, alert in rows:
            counts[index.deliver(generation, alert)] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-service", help="libpq service name")
    parser.add_argument(
        "--config", type=Path, required=True, help="private Elasticsearch client JSON"
    )
    parser.add_argument("--index", required=True, help="concrete alert index")
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--site", required=True)
    args = parser.parse_args()
    try:
        index = ElasticIndex(load_config(args.config), args.index)
        with psycopg.connect(
            **({"service": args.pg_service} if args.pg_service else {})
        ) as db:
            counts = sync(db, index, args.tenant, args.site)
        print(compact(counts).decode())
    except DeliveryError as exc:
        sys.exit(f"Delivery failed: {exc}")
    except (
        psycopg.Error,
        OSError,
        http.client.HTTPException,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        sys.exit(f"Delivery failed: {type(exc).__name__}")


if __name__ == "__main__":
    main()
