# Changelog

## Unreleased

- Move the site to https://anasemble.deliberium.ai/ with legacy URL redirects.
- Refresh dependencies, use the AWS SDK for bounded S3 operations and AWS-LC
  for rustls. Pin source-built MinIO fixtures for local recovery gates.

- Raise the rustls minimum and locked version to 0.23.45 to fix
  RUSTSEC-2026-0285, which allowed TLS 1.3 handshake messages at the wrong
  encryption level.

- Rewrite the website around code loss, saved behaviour records, the recovery
  steps, and supported environments so visitors can understand the use case
  and preparation requirements without internal terminology.

## 0.1.0-rc.3 - 2026-08-25

- Add `anasemble-trace`, `anasemble-semantic`, `anasemble-contract`, and `anasemble-verification` for replayable traces, content-addressed snapshots and diffs, contract versions, and signed verification certificates. Existing fragment files and JSON certificate digests remain unchanged.

## 0.1.0-rc.2 - 2026-08-25

- Extract `anasemble-core`, `anasemble-evidence`, and `anasemble-events` for the generic EvidenceEnvelopeV1 protocol and gap-closed reconstruction events. Existing fragment files and JSON certificate digests remain unchanged.


## 0.1.0-rc.1 - 2026-08-11

- Prepare a static TailwindCSS GitHub Pages product foundation, record its bounded
  build-time web exception, refresh publication-date name diligence, define the
  first binary artifact contract, and reconcile release notes with supported
  AWS recovery profiles.

- Enforce PostgreSQL stream, S3 object and listing, and Redis preflight resource
  bounds before remote state can exceed the declared in-memory recovery ceiling.

- Add fail-closed rustls transport profiles for remote PostgreSQL and Redis,
  including DNS identity, explicit PostgreSQL CA trust, authenticated URIs,
  bounded connection and operation timeouts, short-lived S3 session credentials,
  and retained destructive AWS state, native Linux, and EKS+CNI evidence.

- Correct architecture-diagram labels that touched or crossed component borders
  under GitHub's rendered font metrics.

- Replace the isolated README mark and detached promise with a compact,
  theme-safe Semantic Fit hero that preserves the accessible product H1.

- Add a branded, accessible architecture illustration to the README that shows
  independent evidence, bounded reconstruction, independent certification,
  explicit refusal, operator approval, activation, acceptance, and rollback.

- Replace the research-led README with a product-first entry point covering the
  recovery outcome, workflow, supported profiles, evaluation path, and safety
  boundaries, with repository validation to preserve that presentation.

- Prepare the Apache-2.0 public source candidate with licence and notice files,
  dependency licence policy, release metadata, community governance, security
  reporting, support boundaries, contribution templates and a fail-closed public
  opening runbook while retaining private local-CI policy.

- Replaced the preliminary fragment ring with the owner-selected Semantic Fit
  identity and added its complete vector family, accessible tokens, templates,
  provenance, deterministic exports, digest manifest and Rust validation.

- Seal and cross-validate integrated recovery receipts, preserve restored state
  across uncertain Kubernetes switch outcomes, enforce loopback-only PostgreSQL
  and Redis transports, constrain S3 schemes, and add adversarial receipt tests.
- Complete the operator lifecycle with preflight-verified recovery acceptance
  that retires PostgreSQL, S3, Redis and Kubernetes rollback resources.

- Add a public reference workflow that prepares PostgreSQL, S3 and Redis state,
  reconstructs after declared loss, publishes a plan-bound OCI image, performs
  operator-approved Kubernetes activation, and rolls the deployment and all
  state back through one retained receipt.
- Add digest-pinned clean-clone Linux arm64 and emulated x86_64 local validation,
  plus an evidence-linked evaluation quickstart and compatibility update.

- Replace the list-shaped compatibility contract with an evidence-linked matrix
  that independently records implementation, validation, and support status;
  pin destructive-test container images by digest, and bound transient
  operations-lock retries so runner heartbeats cannot spuriously fail a batch.
- Add the Rust M0 executable research contract, bounded finite-state
  reconstruction, independent certification, loss attestation, deterministic
  CLI, and private repository local CI.
- Add the M1 generalized enumerative loop, checker-private binary parsing,
  capability-empty WebAssembly sandbox, immutable evidence ledger, executable
  negative and metamorphic obligations, and registered stateless corpus.
- Add M2 modeled-state transformation, atomic deployment and rollback, matched
  baseline and metric campaigns, freshness enforcement, retained adversarial
  results, and public campaign evaluation.
- Record M3 diligence, matched comparison and cost evidence, the internal TCB and security review, the independent reproduction packet, and the decision to continue into production engineering.
- Define the production-complete roadmap and reclassify independent reproduction and external review as optional post-release assurance.
- Add a certificate-bound `service-v1` HTTP contract and a content-addressed filesystem state snapshot, restore, rollback, and commit workflow with fail-closed public CLI tests.
- Add the P1 Ed25519 identity lifecycle, signed local and HTTPS fragment stores, bounded quorum retrieval, encrypted evidence retention, explicit deletion workflows, provenance receipts, and adversarial multi-domain drills.
- Complete P2 stateful recovery with Rust PostgreSQL, S3-compatible object-store, and Redis Stream adapters, evidence-bound migration plans, verified rollback, and a destructive three-backend local drill.
- Complete P3 isolated activation with plan-bound OCI artifacts, bounded Docker execution, operator-approved Docker and Kubernetes orchestration, secret references, leases, interruption reconciliation, and rollback drills.
- Complete P4 product readiness with durable bounded recovery jobs, restart reconciliation, audit and operational evidence, redacted support bundles, compatibility and lifecycle contracts, exact-prefix installation and removal, sustained scheduling tests, supply-chain checks, brand assets, and curated release-candidate presentation.
