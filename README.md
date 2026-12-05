# Alertr

Alertr helps security analysts decide which detections need a response. A rule that flags a new Windows service can fire during routine maintenance or when an intruder installs software. Alertr checks each match from Detectr, the rule engine, against the original event. The analyst gets one alert in Lookout or Elastic Security with the verified facts, their sources, and the questions still open.

## What an analyst can learn from an alert

**What happened?** Windows recorded the installation of the `AshLogRotate` service on `FILE-01.office.example`. The alert identifies the registered executable as `C:\Windows\System32\ashlogrotate.exe` and names the rule that matched. The line number and checksum let an analyst trace the finding back to the source record. [Read the example alert](qualification/alert-example.json)

**Was this planned maintenance?** If change-ticket lookup is enabled, Alertr can suggest a **Possible related change** and quote the relevant ticket passage. Two jobs can update the same service on the same host. Authorization stays **unresolved** until independent evidence, such as a deployment receipt, ties this installation to an approved work order. [How ticket suggestions are checked](docs/foundation-executor.md#what-the-analyst-sees)

**What changes when more evidence arrives?** Consider a diagnostic tool accessing the Windows authentication process (`lsass.exe`). In the worked example, Detectr requests more evidence when the tool's approval record is missing and calls for escalation when a record explicitly denies that access. Alertr can publish each assessment and its citations under the same finding ID, so the analyst can see why the decision changed. [Worked LSASS example](docs/design.md#publishing-an-lsass-access-assessment)

Analysts can export the facts for a specific alert revision, inspect its cited review after newer evidence arrives, and look up its metered ticket consultations. [Investigate a published revision](docs/investigation.md)

Grouping related findings into cases, prioritizing the review queue, and automatically closing false positives are planned capabilities. [Investigation roadmap](docs/design.md#preparing-investigations)

## How an alert reaches the analyst

1. **The ingest component assigns the site.** When it reads an incoming S3 object, it looks up the bucket in the tenant's configured site map. The finding keeps that site assignment on replay.
2. **Detectr matches a rule.** It produces a finding that identifies the rule and the source event. The calling application hands the findings and supporting evidence to Alertr.
3. **Alertr verifies and publishes.** It checks each finding against the original records and includes the results of any enabled checks. It writes the resulting alert to **PostgreSQL 19** for Lookout or **Elasticsearch** for Elastic Security, then acknowledges the batch so the caller can mark the job complete.

[Site assignment](docs/raw-bucket-site.md) · [Alert fields and delivery](docs/first-processing.md) · [End-to-end delivery results](qualification/README.md)

## Run Alertr

On Linux, install Rust, `pkg-config`, and the OpenSSL development headers. Check out Detectr at `../detectr` for its finding contract. From the Alertr checkout, build the binaries and list the commands.

```sh
cargo build --locked --bins
target/debug/alertr --help
```

For a deployment, select one destination in `/etc/alertr/alerts.json`, initialize it with `alertr init`, and register the trusted site binding before submitting the first batch. The standard processor runs without a model or GPU. [Configure a destination](docs/first-processing.md#choose-the-deployment-siem) · [Publish findings from Detectr](docs/first-processing.md#publish-findings-from-detectr)

Rust callers can use the handoff client to publish an immutable stream message and check whether Alertr stored its exact payload after an interrupted call. [Rust handoff client](crates/alertr-handoff) · [Stream delivery protocol](docs/stream-delivery.md)

Alertr also supports [sandboxed triage policies](docs/triage.md).

## How Costr accounts for model calls

Costr tracks the cost of Alertr’s optional change-ticket lookup. To enable metering, point the Foundation executor at Costr’s `/v1/consultations` endpoint. Costr checks the tenant and agent budgets and reserves the call before the Foundation-Sec GPU worker runs. When the worker reports its input and output token counts, Costr applies the configured rates and signs a receipt. Alertr stores the consultation ID and request hash in the alert revision. If publication is interrupted, retrying the same handoff reuses the original consultation. [Configure a metered ticket lookup](docs/foundation-executor.md#metered-consultations-through-costr)

To find the metered consultations for a published revision, run this command on the Alertr host with the authorized tenant, site and audience scope. It reads the stored revision, including one that a newer revision has superseded.

```sh
alertr --destination /etc/alertr/alerts.json investigation cost-links \
  --scope-file /etc/alertr/scopes/north-analysts.json \
  --finding-id "$finding_id" --source-revision "$revision"
```

Opening that revision in Ladyness is model-free. If the Ladyness host enables model assistance for the investigation, Costr meters each model turn separately. Its spend report matches the original consultation and those turns to receipts in the tenant’s signed statement. In a test with fixture rates, one ticket lookup accounted for 39 cents and two investigation turns for 56 cents, totaling 95 cents. Calls the statement does not cover are listed with an unknown amount. [Investigate a revision](docs/investigation.md) · [Run the Costr spend report](https://github.com/f1b0-gh/costr/blob/main/qualification/billing/README.md#spend-for-one-published-alertr-revision)

## What the change-ticket trial established

The optional change-ticket lookup uses Foundation-Sec-1.1-8B-Instruct. We tested 64 synthetic Scenar alerts with four candidate tickets each. In the first trial, dates helped distinguish some unrelated tickets. After giving every candidate the actual installation date, the model found the originating ticket and quoted supporting text in **13 of the 40** cases where that ticket was present. BM25 keyword search found **9**. When the ticket described the work in different words from the operator, the model found **5 of 24** and BM25 found **0**.

When the originating ticket was missing, the model suggested a different ticket in **22 of 24** cases. Its other two replies had an invalid format. An analyst can use the quoted passage to investigate a lead. Confirming authorization still requires independent evidence linking the change to this installation. [GPU replay and examples](qualification/model-replay.md) · [Evaluated prompt](capabilities/change-ticket/prompt.txt)

## How many incident reviews should the duty team reserve?

In a GUIDE replay, seven incidents had opened by 01:30. The local rule projected 23 more review slots through 06:00. Combining it with Kumo suggested 27, giving the duty lead a reason to free four more slots or ask for backup. Thirty incidents arrived in that window. In that shift, reserving those four extra slots would reduce the number above capacity from seven to three. Across 1,792 shifts at 64 sites, the rule plus Kumo left **242 fewer incidents above planned capacity** and **1,832 fewer review slots unused** than the rule alone. That gives the duty lead a way to cover incoming work while keeping time available for investigations already underway. GUIDE measures arrivals. Actual time saved depends on the team's handling times and staffing. [Worked example and Kumo replay](qualification/shift-capacity/README.md)
