"""Generate blind total forecasts and the corresponding historical block counts."""
import argparse
import hashlib
import json
from zipfile import ZipFile
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as csv

HERE = Path(__file__).resolve().parent
START = pd.Timestamp("2024-06-03", tz="UTC")
SLOT = 1_800_000
ARCHIVE_SHA256 = "23ea64ee8f950c77142935064b3e515f3be1e17120bc229233d932ed4a079ed3"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def first_observations(archive, member):
    columns = {"OrgId": pa.uint32(), "IncidentId": pa.uint32(), "Timestamp": pa.timestamp("ms", tz="UTC")}
    chunks = []
    with archive.open(member) as stream:
        batches = csv.open_csv(
            stream, read_options=csv.ReadOptions(block_size=8 << 20),
            convert_options=csv.ConvertOptions(include_columns=list(columns), column_types=columns),
        )
        for batch in batches:
            org = batch.column("OrgId").to_numpy().astype("uint64")
            incident = batch.column("IncidentId").to_numpy().astype("uint64")
            first = batch.column("Timestamp").to_numpy().astype("datetime64[ms]").astype("int64")
            chunks.append(pd.Series(first, index=(org << 32) | incident).groupby(level=0).min())
    return pd.concat(chunks).groupby(level=0).min()


def openings(path):
    if digest(path) != ARCHIVE_SHA256:
        raise ValueError("Expected the Microsoft GUIDE version 2 archive")
    with ZipFile(path) as archive:
        train = first_observations(archive, "GUIDE_Train.csv")
        test = first_observations(archive, "GUIDE_Test.csv")
    both = pd.concat([train, test]).groupby(level=0).min()
    return both, dict(official_train=len(train), official_test=len(test), unique=len(both))


def save(name, value):
    path = HERE / name
    path.write_text(json.dumps(value, separators=(",", ":"), allow_nan=False) + "\n")
    return digest(path)


def main(path):
    openings_by_id, source = openings(path)
    slots = (openings_by_id.to_numpy() - START.value // 1_000_000) // SLOT
    orgs = openings_by_id.index.to_numpy(dtype="uint64") >> 32
    traffic = Counter(map(int, orgs[(slots >= 0) & (slots < 96)]))
    ranking = sorted(traffic, key=lambda org: (-traffic[org], org))
    sites = ranking[128:192]
    assert len(sites) == 64 and set(sites).isdisjoint(ranking[:128])
    sites.sort(key=lambda org: hashlib.sha256(f"workload-panel/{org}".encode()).digest())
    total_inputs, block_history, truth = [], [], []
    for site, org in enumerate(sites):
        site_slots = slots[(orgs == org) & (slots >= 0) & (slots < 14 * 48)]
        counts = np.bincount(site_slots, minlength=14 * 48).reshape(56, 12)
        history, blocks = [], []
        for day in range(1, 14):
            queries, outcomes = [], []
            for shift in range(4):
                pos = day * 4 + shift
                early = counts[pos, :3]
                yesterday = counts[pos - 4]
                angle = shift * np.pi / 2
                features = [*map(float, early), float(early.sum()), np.sin(angle), np.cos(angle),
                            float((START + pd.Timedelta(days=day)).day_of_week >= 5),
                            float(counts[pos - 1].sum()), float(yesterday[:3].sum()), float(yesterday[3:].sum())]
                queries.append(features)
                outcomes.append(counts[pos, 3:].reshape(3, 3).sum(1).tolist())
            if day >= 5:
                total_inputs.append(dict(context_x=history.copy(), context_y=list(map(sum, blocks)), queries=queries))
                block_history.append(blocks.copy())
                truth.append(dict(site=site, day=day + 3, panel=site % 2, scale=max(1, traffic[org] / 8),
                                  actual=list(map(sum, outcomes))))
            history.extend(queries)
            blocks.extend(outcomes)
    assert len(total_inputs) == len(block_history) == len(truth) == 576
    source.update(archive_sha256=ARCHIVE_SHA256,
                  sites=64, rank_first=129, rank_last=192, previous_panel_overlap=0,
                  enrollment_min=traffic[ranking[191]], enrollment_max=traffic[ranking[128]],
                  protocol_sha256=digest(HERE / "protocol.md"), inputs_sha256=save("inputs.json", total_inputs),
                  block_history_sha256=save("block-history.json", block_history),
                  key_sha256=save("grading-key.json", truth))
    save("source.json", source)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path, help="Microsoft GUIDE version 2 ZIP file")
    main(cli.parse_args().archive)
