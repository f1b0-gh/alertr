# Alertr design

The first processor publishes Windows alerts with their verified raw evidence to the deployment's PostgreSQL or Elasticsearch destination. Case management, queue ranking and automated closure below describe planned capabilities. [Processor contract and example](first-processing.md)

## Place in the investigation workflow

Pipelinr schedules each step and checks its acknowledgment before continuing. Detectr owns the findings and evidence references it produces. Alertr manages those findings and prepares investigations for Lookout. It uses the finding, the decision time, and context the investigating team may read. Its capabilities return evidence and proposed decisions. Alertr consolidates them before dispatching the results to the configured SIEM. In the PostgreSQL deployment, Lookout can read them alongside the original findings.

For each capability it runs, Alertr defines the investigation question, the inputs a provider may see, and the checks applied to its output. A provider is an implementation of one capability. A deterministic matcher, an instruction model and a future relational model can each be evaluated for a particular task. A good result on ticket retrieval qualifies only that task. An alert ranking or similar-case capability would need its own target and evidence.

### Rule-specific evidence and decisions

Start with the claim the finding asks an analyst to investigate. The Detectr package identifies the required facts, the subjects they must describe and the sources that can establish them. Pipelinr admits the sources and retains their evidence. Detectr checks whether that evidence applies to the occurrence at the evaluation cutoff and, for a supported profile, evaluates the reviewed decision policy. Its `GuardedDecision` records the disposition and reason, the policy and source versions, citations, and any outstanding evidence requests. [Detectr guarded decisions](https://github.com/f1b0-gh/detectr/blob/225804a7aba60b31aabacf5847ca22f9b75e1571/docs/decisions.md#results-and-proposal-verification)

| Investigation question | Evidence and scope of the decision |
| --- | --- |
| Did this installed service execute without authorization? | The Scenar replay checked for a launch or explicit block attributable to this installation and a trusted change decision covering the same operation. A block settles the execution question. The attempted installation can still matter to a persistence investigation. A launch with unknown approval remains open for review. |
| Was this LSASS access an approved diagnostic operation? | Detectr's diagnostic profile checks the accessing process, approval of its binary for diagnostic use, the asset's criticality and authorization for this exact access. [Worked LSASS example](#publishing-an-lsass-access-assessment) |

**Current service-install assessment.** Alertr verifies the Windows 4697 registration, can publish a cited **Possible related change**, and records authorization as `unresolved`. The execution and authorization checks above ran against archived Scenar sources. Production integration requires a reviewed Detectr service policy, execution evidence attributable to the installation, and a trusted link from that operation to its work order and effective change decision. [Current alert contract](first-processing.md#object-and-identity) · [Authorization evidence](#what-can-establish-authorization)

**Guarded decision handoff.** A trusted caller can supply Alertr with a decision bundle and the digest from the workflow's admission record. Alertr checks the finding identity, tenant, ingest-bound site and evidence cutoff before including the decision and its citations in an alert revision. A later assessment can produce a successor revision. Lookout could show what was observed, which facts support or contradict the policy requirements, and what remains unknown. Closing a case is a separate action with its own qualification. [Processor contract](first-processing.md#attach-a-guarded-decision)

#### Publishing an LSASS access assessment

In Detectr's synthetic fixture for tenant `acme`, process `process-1` on asset `asset-1` accessed `lsass.exe`. The fixture uses `e1` as the event ID, the event's `activity.id` and the subject of the approval record. The end-to-end Alertr test uses the occurrence ID derived from the ingest binding and raw line number in all three places and runs Detectr's existing diagnostic policy. Alertr checks that the decision names the published finding's source occurrence and attaches the decision and its citations to that finding's revision. The same check applies to other single-occurrence rules. [Alertr integration test](../tests/guarded_decision.rs) · [Source event](https://github.com/f1b0-gh/detectr/blob/225804a7aba60b31aabacf5847ca22f9b75e1571/examples/process-pivot-batch.json) · [Alertr alert identity](first-processing.md#object-and-identity)

For the approved fixture, Lookout could show **LSASS access observed · Approved diagnostic exception**. At the fixture's evaluation cutoff of `20`, Detectr returned `dismiss` under revision `1` of the `reviewed-process-pivot` policy. Alertr preserves four citations with that disposition. An analyst could follow `process-record` to the executable hash, `binary-record` to the diagnostic approval for that hash, `asset-record` to the required criticality of 3, and `activity-record` to the authorization for `e1`. [Reviewed fixture policy](https://github.com/f1b0-gh/detectr/blob/225804a7aba60b31aabacf5847ca22f9b75e1571/examples/guidance/lsass/policy.json) · [Cited source records](https://github.com/f1b0-gh/detectr/blob/225804a7aba60b31aabacf5847ca22f9b75e1571/examples/decision-snapshots.json)

The same observed access yields different assessments when one piece of evidence changes.

| Change to the fixture | Detectr disposition | What Alertr would publish for the analyst |
| --- | --- | --- |
| The binary approval source is missing | `needs_evidence` | Binary approval is outstanding. The pending request identifies the hash established by the process record. |
| The activity approval names another occurrence | `inconclusive` | Authorization for `e1` is unresolved. The available approval applies to a different access. |
| The authority explicitly denies activity `e1` | `escalate` | Authorization was denied for this access. The decision cites the contrary activity record. |

These are alternative fixture cases for one observation. In each, Alertr's role would be to publish the finding, the scoped disposition and its evidence. A SIEM case closure would require a separately qualified action. [Executable LSASS cases and expected outcomes](https://github.com/f1b0-gh/detectr/blob/225804a7aba60b31aabacf5847ca22f9b75e1571/examples/guidance/lsass/qualification.md)

### Site identity at ingest

Within the tenant's configured S3 endpoint, Pipelinr must assign `site.id` by exact lookup of the incoming bucket in a static, operator-managed map. The acquisition reads the bucket from the S3 request it actually makes. One collector may read several buckets, and identical keys and bytes can arrive from different sites. A bucket with no assignment or conflicting assignments fails admission. Event fields cannot override the assigned site. [Bucket identity and replay qualification](raw-bucket-site.md)

Retain the tenant, endpoint, bucket, object key and immutable object version, the mapping revision, the assigned `site.id` and the raw receipt. Detectr must carry that binding into its finding. Alertr checks the delivered finding against the retained binding before triage. A replay uses the original site even after a bucket is reassigned. A new object version uses the mapping in force when it is accepted.

## Preparing investigations

- **Group alerts into cases.** Link findings within one site when the evidence identifies the same operation. Keep the original findings and the reason for each link.
- **Select the top k for review.** From the site's eligible open alerts or cases, return up to the requested review budget with a reason for their order. Evaluate this separately from retrieving the top k similar earlier cases.
- **Close a false positive.** Record which rule assertion the evidence disproves, the affected finding, and the analyst or approved policy responsible for closure. A correctly detected but authorized action can have a benign disposition. Qualify automated closure separately and measure genuine detections closed in error. Keep closures auditable and reversible.

## Several capabilities can process one finding

For each finding, Alertr selects the enabled, validated capabilities whose input requirements the finding satisfies. A capability declares the question it answers, the finding types and evidence it accepts, the result it produces, and the provider versions covered by its evaluation. Validation makes a capability eligible for use. The deployment chooses which eligible capabilities to enable.

For example, a service installation could receive a possible change ticket and, once a separate retrieval capability qualifies, a list of similar earlier investigations. Both can run against the original finding. A later queue-ranking capability could consume their results if it explicitly declares and has been validated with those inputs. Its behavior when a dependency is missing must be part of that evaluation.

Each result carries the tenant, ingest-bound site, finding reference, run identity, capability and version, provider and revision, evidence cutoff, outcome, and source references. Alertr collects these results internally. If ticket retrieval is unavailable, an independent earlier-case lookup can still produce its answer.

Adding a validated capability adds a new processing step and result type. Admitting another provider for the same question keeps the existing capability and result contract. This lets Alertr grow both ways without making every alert pass through a fixed chain of models.

## Consolidation and publication

Capabilities return results to Alertr. After consolidation, a single publisher dispatches the applicable revisions to the deployment SIEM. Each finding has its assessment. Case membership references its contributing findings, a ranked list records its site, cutoff and review budget, and a closure references the finding and evidence behind the decision. Lookout reads the committed results. Related changes that must be visible together belong in the same transaction, and retrying a dispatch must preserve the original revisions.

1. **Close the run.** At the start, record the tenant, ingest-bound site, original Detectr finding publication, evidence cutoff, selected capabilities and consolidation policy version. Consolidate when all selected capabilities finish or the run reaches its deadline. Abstention is a completed answer. Failed, invalid or timed-out capabilities make the assessment partial, and their names and outcomes travel with it. If no capability applies, record that explicitly.
2. **Reconcile the evidence.** Accept results bound to this run and finding. Group claims by the question and operation they concern. When several capabilities cite the same observation, show it once and retain every contributing reference. Keep verified facts, candidate links and unresolved questions distinguishable. If applicable trusted sources disagree, surface the conflict with both references and leave the question unresolved. Agreement among models cannot verify a fact. Include a review priority only when a qualified ranking capability or an explicit triage rule supplies it, with its rationale.
3. **Publish one assessment revision.** The publisher writes to the configured destination. The assessment binds its revision, predecessor, tenant, site, finding publication and cutoff to the consolidated claims, capability outcomes and supporting references. The proposed store contract checks the tenant and site against the original finding's ingest binding, then records the revision and advances the current assessment atomically. Retrying identical content for the same revision is idempotent. Conflicting content for that revision is rejected. Advance the current assessment only when its revision matches the proposed predecessor. A competing update must reconcile with the current revision before publishing its successor. Lookout reads the current revision as a unit and can trace individual claims back to their contributors.

A late result can produce a new consolidated revision that incorporates the other applicable results. Evidence that became available after the original cutoff belongs to a later assessment with its own cutoff. Record what the earlier revision showed so an investigation can reconstruct what was known at the time.

For example, execution telemetry might verify that a service ran, the ticket provider might quote a plausible work order, and the earlier-case search might time out. Lookout would receive a single partial assessment showing **Execution verified**, **Possible related change** with the ticket and passage, and **Authorization unresolved**. The assessment also identifies the unavailable earlier-case search. The ticket suggestion alone changes neither the authorization state nor the review priority.

### Case membership within a site

Each case belongs to one tenant and one site. Use the finding's ingest-bound tenant and site to select candidate cases and other findings the investigating team may read. Different sites can reuse hostnames, addresses and work-order numbers.

Within that scope, require evidence linking each finding to the operation under investigation. Record the finding reference and the evidence for its membership. During consolidation, check every member against the case's tenant and site. The selected publisher must enforce the same check when it writes a membership revision, including on replay.

The Scenar qualification test should run two sites under one tenant with overlapping timestamps and reused host and work-order identifiers. Exercise missing, ambiguous and conflicting site assignments at ingest and verify that rejection produces zero Alertr runs. For accepted events, require zero cross-site memberships, including on replay after a bucket reassignment. Verify that findings for one witnessed operation at one site group together and concurrent unrelated jobs stay separate.

## First capability — originating change ticket

When a Windows service installation is observed, the question is which change ticket, if any, describes that particular maintenance job. The originating ticket can be approved, denied, pending or expired. Its identity and the operation's authorization answer different questions.

1. **Prepare the candidates.** Select ticket text available to the tenant by the decision time. Bind the finding and each candidate to a stable source reference and revision. Include the observed host, service, executable, event time and any independently sourced deployment context. Retain the origin of that context. The synthetic trial used four candidates and one selected-ticket verification per alert.
2. **Ask for a nomination.** When enabled in the operator configuration, the WASI component calls the Foundation-Sec-1.1-8B-Instruct service running on the GPU. It receives the alert and locally scoped candidate labels and text. The prompt asks for one label and a contiguous quotation, or an explicit abstention. The caller supplies the candidate set and performs source lookups. [Evaluated prompt](../capabilities/change-ticket/prompt.txt)
3. **Check the response.** Resolve the label against the candidates actually supplied. Check the quote against that exact ticket revision. A valid quotation can support a *possible link*. Its presence alone cannot establish that the quoted job produced this installation. Preserve an explicit abstention separately from a malformed response, an unverifiable quote or an unavailable provider.
4. **Return the suggestion to consolidation.** Supply the finding reference, ticket revision, quoted passage, provider and model revision, prompt version, and checks performed. The consolidated assessment can then show **Possible related change** in Lookout. A missing suggestion leaves the alert available for review.

### What can establish authorization

Suppose two jobs on the same host update the same service during the same window. One job was approved. A model can quote its ticket accurately even when the observed install came from the other job. The synthetic trial reproduced this error with an exact service-name match.

A verified authorization would require both an independent operation-to-work-order binding and an applicable decision from the trusted change authority. One example is a deployment receipt that identifies the observed operation and names its work order. Check tenant, asset, service, executable, action, effective time window, publication time and final disposition. If the operation binding or authority evidence is missing, the card can show the candidate alongside **Authorization unresolved**. Whether a real deployment system supplies this binding is an open integration question.

## How a provider earns a place

Compare the provider with a deterministic baseline using the same alert evidence, candidates, cutoff, lookup budget and queue budget. Use fresh offices and wording, including benign maintenance, wrong-host and stale changes, overlapping jobs, and cases where the right ticket is absent. Retain invalid responses and abstentions in the denominator. Measure correct cited links, wrong nominations on absent tickets, false or misattributed approvals, and confirmed unauthorized executions found within a fixed number of reviews.

The first comparison used exact matching and BM25. Standalone Instruct recovered ten of 24 paraphrased tickets; BM25 recovered none. Instruct also nominated a ticket on 21 of 24 absent-origin alerts. The model belongs in the candidate-suggestion evaluation. The measured errors make abstention and independent work-order binding priorities for the next evaluation. Further providers require a defined capability and a baseline to beat.

## First integration decisions

Lookout already identifies a Detectr finding by the pair `(tenant, publication_id)` in `lookout.detectr_finding`. Keep that key and carry the ingest-bound site alongside it so the store can verify each assessment's scope. Before adopting a production interface, identify the ticket source and its versioned references, the decision-time access rules, and any independent work-order binding. Those choices determine which evidence Alertr can return and which statements Lookout can display. The model name belongs in result provenance, so changing providers does not rename the capability.
