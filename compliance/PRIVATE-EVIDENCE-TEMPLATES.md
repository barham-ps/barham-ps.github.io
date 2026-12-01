# Restricted evidence workbooks — blank schemas only
2026-12-01. Copy to a private, access-controlled workspace. Never fill these in the public repository. These are original templates, not licensed standard clause text, completed assessments or audit results. Each record should identify accountable owner, dated evidence, reviewer, decision and next review.

| Gate | Private records to complete | Acceptance evidence |
|---|---|---|
| IS01 | Scope, asset list (ID, category, location, owner, classification, criticality), risk (likelihood, impact, treatment, residual decision), SoA (licensed control reference, applicable, rationale, implementation, evidence, approval) | Approved scope, complete mapping and residual risk sign-off |
| IS02 | Release ID, commit, immutable digest, check, result, environment, exception | Successful CI and provenance matched to deployed release; findings resolved or approved |
| IS03 | Access review by role, MFA/recovery, two test identities, incident exercise (timeline, actions, decision, corrective action) | Objective repeat tests with synthetic identities, no actual member access |
| PI01 | Processing activity, purpose, categories, vulnerable populations, recipients, location, retention trigger/period, obligation, deletion exception, owner | Approved data inventory and retention schedule |
| PI02 | Request reference, type, verified identity decision, intake date, deadline, disposition, reviewer, notification date | Synthetic access, correction, deletion and rejected-identity scenarios, no real data |
| PI03 | Processor role, agreement/version, transfers, security responsibility, review date, breach escalation/decision | Confirmed agreements, assessed obligations and incident exercise |
| BC01 | Service, owner, dependency, disruption scenario, impact by time, priority, recovery target, fallback, communications | Approved impact analysis and continuity priorities |
| BC02 | Backup manifest ID, database/object scope, encryption/key custody, isolation, retention, integrity, backup/restore dates | Actual isolated production backup restore verified by authorized reviewer |
| BC03 | Start/end UTC, last recoverable point UTC, measured RTO/RPO, target comparison, lessons | Document measured duration/loss, corrective action and repeat verification |
| QM01 | Service ID, user need, expected acceptance, accessibility/language requirements, reviewer | Approved service catalogue and test cases |
| QM02 | Change ID, acceptance criteria, test and feedback record, result, incident/complaint, closure | Evidence-bound release and feedback loop |
| QM03 | Objective, metric definition, baseline, target, observed value and time window, owner, actions | Actual measurements and management approval, no invented metrics |
| CL01 | Supplier, service, owner, customer/provider responsibilities, locations, contract, access, exit | Private dependency and supplier review |
| CL02 | Origin/service, identity/role, policy, environment, tested behavior, evidence | Verify isolated roles and live provider controls independently |
| CL03 | Origin, backup/storage/export, privilege expiry/rotation, monitoring, change/exit drill | Verify provider-specific configuration/exit evidence |

## Management review record
Date, attendees/authority, approved scope, previous actions, audit findings, incidents, privacy requests, availability, quality objectives, supplier changes, recovery tests and resources; decisions, owners, deadlines, verification and next review. Blank template only.

## Internal audit / corrective actions
Audit ID, reviewer independence, scope, criteria (licensed clause/control reference), sample, evidence ID/date, outcome, limitation, severity, root cause, immediate correction, systemic corrective action, owner, deadline, retest evidence, reviewer and closure. Do not close any gate on a mere configuration, missing evidence or failed CI.

## Evidence ledger
Gate | artifact ID | observation UTC | exact version/environment | reviewer | result (pass/fail/pending/not applicable with rationale) | limitation | action | due date | authorized closure. Public evidence can link to CI; sensitive findings, recipient identities, records, contracts and raw logs must remain private.
