"""Publish site-bound alerts using Elasticsearch as the only persistence service."""

import re
from contextlib import nullcontext

from assess import Binding, compact, key, parse, require, sha
from elastic_sink import ClientConfig, DeliveryError, ElasticIndex


def _same(left, right):
    # JSON booleans and numbers are distinct, including inside nested evidence.
    return compact(left, sort=True) == compact(right, sort=True)


def _identity(result, index, doc_id):
    require(
        result.get("_index") == index.index and result.get("_id") == doc_id,
        "unexpected Elasticsearch document identity",
    )


def _read(index, doc_id):
    status, result = index.request("GET", f"/_doc/{doc_id}")
    if status == 404 and result.get("found") is False:
        _identity(result, index, doc_id)
        return None
    if status != 200:
        raise DeliveryError(f"Elasticsearch document lookup returned HTTP {status}")
    _identity(result, index, doc_id)
    return result


def _write(index, doc_id, source, before=None):
    if before is None:
        path = f"/_create/{doc_id}?pipeline=_none"
    else:
        path = (
            f"/_doc/{doc_id}?pipeline=_none&if_seq_no={before['_seq_no']}"
            f"&if_primary_term={before['_primary_term']}"
        )
    status, result = index.request("PUT", path, source)
    if status in {200, 201}:
        _identity(result, index, doc_id)
        return True
    if (
        status == 409
        and result.get("error", {}).get("type") == "version_conflict_engine_exception"
    ):
        return False
    raise DeliveryError(f"Elasticsearch conditional write returned HTTP {status}")


def _claim(index, doc_id, source):
    """Select an immutable value, or confirm the identical existing selection."""
    if _write(index, doc_id, source):
        return True
    current = _read(index, doc_id)
    return current is not None and _same(current["_source"], source)


def _object_id(binding):
    return "object-" + key(
        binding.tenant,
        binding.endpoint,
        binding.bucket,
        binding.object_key,
        binding.version_id,
    )


def _receipt_id(binding):
    return "receipt-" + key(
        binding.tenant, binding.endpoint, binding.receipt_sha256, binding.site_id
    )


class ElasticStore:
    transaction = staticmethod(nullcontext)

    def __init__(
        self, client_config: ClientConfig, custody_index: str, timeout_ms=30000
    ):
        self.raw = ElasticIndex(client_config, custody_index, timeout_ms)
        self.alerts = ElasticIndex(client_config, custody_index + "-alertr", timeout_ms)
        self.state = ElasticIndex(
            client_config, custody_index + "-alertr-state", timeout_ms
        )
        self.bindings = ElasticIndex(
            client_config, custody_index + "-alertr-bindings", timeout_ms
        )
        self._verified = set()

    def _verify_index(self, index, *, create=False):
        if create or index not in self._verified:
            schema = (
                "elastic-siem-index.json"
                if index is self.alerts
                else "elastic-state.json"
            )
            index.ensure_index(schema, create=create)
            self._verified.add(index)

    def init(self):
        for index in (self.alerts, self.state, self.bindings):
            self._verify_index(index, create=True)

    def register(self, binding: Binding):
        self._verify_index(self.bindings)
        source = {"binding": binding.model_dump()}
        object_id = _object_id(binding)
        existing = _read(self.bindings, _receipt_id(binding))
        require(
            existing is None or existing["_source"] == source,
            "receipt already bound to another ingest object",
        )
        while True:
            obj = _read(self.bindings, object_id)
            if obj is None:
                if not _write(self.bindings, object_id, source):
                    continue
                candidate = binding
            else:
                candidate = Binding.model_validate(obj["_source"]["binding"])

            # Completing either writer's receipt claim also recovers a crash
            # between the object reservation and the immutable receipt selection.
            selected = _claim(
                self.bindings,
                _receipt_id(candidate),
                {"binding": candidate.model_dump()},
            )
            if selected:
                require(candidate == binding, "ingest object already bound")
                return
            require(
                candidate != binding, "receipt already bound to another ingest object"
            )
            # This reservation cannot be admitted: its immutable receipt selected
            # a different object. An unadmitted reservation can safely be replaced.
            _write(self.bindings, object_id, source, before=obj)

    def admitted(self, binding: Binding):
        self._verify_index(self.bindings)
        expected = {"binding": binding.model_dump()}
        for doc_id in (_object_id(binding), _receipt_id(binding)):
            stored = _read(self.bindings, doc_id)
            require(
                stored is not None and stored["_source"] == expected,
                "binding absent or differs from trusted ingest",
            )

    def findings(self, tenant: str, ids: list[str]):
        require(
            re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", tenant)
            and isinstance(ids, list)
            and len(ids) <= 4096
            and all(
                isinstance(i, str) and re.fullmatch(r"[0-9a-f]{64}", i) for i in ids
            )
            and len(set(ids)) == len(ids),
            "invalid Pipelinr tenant or finding IDs",
        )
        rows = []
        for offset in range(0, len(ids), 64):
            batch = ids[offset : offset + 64]
            keys = [f"{tenant}:{i}" for i in batch]
            status, result = self.raw.request(
                "POST", "/_mget", {"ids": keys}, max_bytes=4 << 20
            )
            require(
                status == 200 and len(result.get("docs", [])) == len(batch),
                "invalid Pipelinr custody response",
            )
            for publication, doc_id, doc in zip(
                batch, keys, result["docs"], strict=True
            ):
                require(
                    doc.get("found") is True, "Pipelinr finding missing in this tenant"
                )
                _identity(doc, self.raw, doc_id)
                envelope = doc["_source"]
                require(
                    set(envelope) == {"tenant", "id", "payload"}
                    and envelope["tenant"] == tenant
                    and envelope["id"] == publication
                    and isinstance(envelope["payload"], str)
                    and len(envelope["payload"].encode()) <= 8192,
                    "invalid Pipelinr custody envelope",
                )
                value = parse(envelope["payload"])
                require(
                    isinstance(value, dict)
                    and value.get("publication_id") == publication
                    and value.get("tenant") == tenant,
                    "Pipelinr identity mismatch",
                )
                rows.append(value)
        return rows

    def _handoff(self, receipt):
        """Reserve the job and compare its immutable input binding on every read."""
        self._verify_index(self.state)
        doc_id = "handoff-" + receipt["ack"]["handoff_id"]
        initial = {"generation": 0, "validated_with": receipt}
        doc = _read(self.state, doc_id)
        if doc is None:
            _write(self.state, doc_id, initial)
            doc = _read(self.state, doc_id)
        require(
            doc is not None and _same(doc["_source"]["validated_with"], receipt),
            "handoff identity already bound to different inputs",
        )
        require(doc["_source"]["generation"] in (0, 1, 2), "invalid handoff state")
        return doc

    def recover_handoff(self, receipt, native):
        job = receipt["ack"]["handoff_id"]
        doc = self._handoff(receipt)
        phase = doc["_source"]["generation"]
        if phase == 0:
            return False
        if phase == 1:
            # Every selected outcome exists before phase 1 becomes visible. Reuse
            # those outcomes even if the caller lost the previous write's reply.
            for finding in sorted(native):
                plan = _read(self.state, f"plan-{job}-{finding}")
                require(plan is not None, "missing prepared handoff revision")
                selected = plan["_source"]
                item = selected["alert"]
                require(
                    item["event"]["id"] == finding
                    and item["tenant"] == receipt["tenant"]
                    and item["site"]["id"] == receipt["site_id"],
                    "invalid prepared handoff identity",
                )
                self.persist(
                    item, selected["validated_with"], selected["previous_revision"]
                )
            if not _write(
                self.state, doc["_id"], doc["_source"] | {"generation": 2}, before=doc
            ):
                require(
                    self._handoff(receipt)["_source"]["generation"] == 2,
                    "handoff completion conflict",
                )
        return True

    def commit_handoff(self, receipt, items, report, previous, native):
        doc = self._handoff(receipt)
        if doc["_source"]["generation"] == 0:
            job = receipt["ack"]["handoff_id"]
            for item in items:
                finding = item["event"]["id"]
                # First create wins a nondeterministic provider race. The selected
                # document is immutable and the recovery path always reads it back.
                _write(
                    self.state,
                    f"plan-{job}-{finding}",
                    {
                        "alert": item,
                        "validated_with": report,
                        "previous_revision": previous.get(finding),
                    },
                )
            _write(
                self.state, doc["_id"], doc["_source"] | {"generation": 1}, before=doc
            )
        require(self.recover_handoff(receipt, native), "incomplete handoff preparation")

    def persist(self, alert, report, previous: str | None):
        finding = alert["event"]["id"]
        assessment = alert["alertr"]
        revision = assessment["revision"]
        binding = Binding.model_validate(assessment["evidence"]["ingest"])
        require(
            isinstance(finding, str)
            and re.fullmatch(r"[0-9a-f]{64}", finding)
            and alert["tenant"] == binding.tenant
            and alert["site"]["id"] == binding.site_id
            and alert["event"]["kind"] == "alert"
            and assessment["format"] == "alertr.alert/1"
            and alert["ecspect"] == {"class": "detection", "activity": "alert"},
            "invalid canonical alert identity or site",
        )
        unsigned = alert | {
            "alertr": {k: v for k, v in assessment.items() if k != "revision"}
        }
        require(
            revision == sha(compact(unsigned, sort=True)),
            "alert revision differs from content",
        )
        self.admitted(binding)

        self._verify_index(self.state)
        self._verify_index(self.alerts)
        head_id = "head-" + finding
        while True:
            head = _read(self.state, head_id)
            current = head["_source"] if head else None
            if current is not None:
                latest = current["alert"]
                require(
                    latest["tenant"] == binding.tenant
                    and latest["site"]["id"] == binding.site_id,
                    "finding belongs to a different tenant or site",
                )
                if latest["alertr"]["revision"] == revision:
                    require(_same(latest, alert), "revision collision")
                    break

            history = _read(self.state, "revision-" + revision)
            if history is not None:
                # Archives only contain previously selected heads. An old replay
                # reconciles the *current* projection, even after an interruption.
                require(_same(history["_source"]["alert"], alert), "revision collision")
                # The initial GET can predate the creation of this archive or
                # even this finding. The head read after the archive must exist.
                selected = _read(self.state, head_id)
                require(selected is not None, "archived revision has no head")
                current = selected["_source"]
                break
            expected = current["alert"]["alertr"]["revision"] if current else None
            require(previous == expected, "stale predecessor or site conflict")
            if current is not None:
                require(
                    _claim(self.state, "revision-" + expected, current),
                    "archived revision collision",
                )
            selection = {
                "generation": current["generation"] + 1 if current else 1,
                "previous_revision": previous,
                "alert": alert,
                "validated_with": report,
            }
            if _write(self.state, head_id, selection, before=head):
                current = selection
                break
            # Another writer selected a head; check again for replay or staleness.
        while self.alerts.deliver(current["generation"], current["alert"]) == "stale":
            # A higher external version is legitimate only if another selected
            # head overtook this write. Reconcile that selection and its content.
            latest = _read(self.state, head_id)
            require(
                latest is not None
                and latest["_source"]["generation"] > current["generation"],
                "canonical Elasticsearch version exceeds the selected head",
            )
            current = latest["_source"]
