# Assigning site.id from the incoming S3 bucket

**The static bucket mapping passed the synthetic test. The current pipeline still needs that mapping at its production ingestion boundary.** Two buckets under one tenant contained the same object key and identical Windows event bytes. One signed S3 client read both buckets. The test adapter used the bucket addressed by GetObject to select the configured site before handing the bytes to Pipelinr's native raw archive.

| S3 input under tenant `acme` | Mapping in force at admission | Stored `site.id` |
| --- | --- | --- |
| Original version in `incoming-acme-a` | First configuration | `north` |
| Original version in `incoming-acme-b` | First configuration | `south` |
| Replay of the original version from bucket A | Original receipt after reassignment | `north` |
| New version at the same key in bucket A, identical bytes | Second configuration | `south` |

One raw object contained two Windows service installations and their two SCM process launches. The source was the independently witnessed Scenar office 9325011. Each bucket produced four fixture findings. The experimental Alertr dispatch committed eight findings and their memberships in four site-local cases to PostgreSQL. All eight memberships matched the independent witness pairs. Zero crossed sites. This narrow test covers case membership. Top-k ranking and false-positive closure need separate qualification.

The experiment rejected an unmapped bucket, duplicate bucket assignments, an event that claimed the other bucket and site, replay with a conflicting site, and a direct cross-site membership write. After a mapping change, retrying the old object version as a new admission failed. Receipt replay recovered its original bytes and site with zero new S3 reads. A new object version used the new map. The exact authority tested was the bucket of a version-pinned S3 read within one configured endpoint and tenant. Other S3 endpoints and unversioned buckets were outside this run.

RustFS served real versioned S3 requests. Pipelinr's native `NormalizationStore` archived and verified the raw bytes and receipt. PostgreSQL 19 enforced the experimental scope constraints. The bucket lookup and finding dispatch were test adapters. The earlier component control found that a tenant-only Pipelinr job could produce a detection and that Lookout's existing projector could store a site-less Detectr v1 finding. Production integration requires carrying the ingest binding through the Detectr publication to the PostgreSQL writer. The local Alertr bookmarks `experiment/raw-bucket-site` and `experiment/ingest-site-contract` retain both experiments.

The bucket trial ran from Jujutsu workspace `qualify-raw-bucket-site-v1`, based on commit `16cd390a0bdfc777bbe69de47acccfbc8ba33b7f`. The protocol is at `58a5290c43865cf9e3b4c2fb09f8ec4f97e78f03`. To inspect the test inputs, hashes and aggregate results, run the following in the Alertr repository.

```sh
jj file show -r experiment/raw-bucket-site experiments/bucket-site/README.md
jj file show -r experiment/raw-bucket-site experiments/bucket-site/result.json
```
