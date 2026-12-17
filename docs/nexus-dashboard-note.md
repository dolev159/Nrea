# Private Nexus proof — builder worksheet

**Owner action, not submitted.** Each builder must supply their own proof privately. Never put
screenshots, account data, prompts, billing details or full session exports in the public repository.
Check the [official rules](https://ultra-fast-buildathon.fireworks.ai/rules) and
[video instructions](https://ultra-fast-buildathon.fireworks.ai/what-to-submit) before submission.

## Connect a specific contribution to the project

Pick work that your own dashboard and project records support. A repository example to check:

- **Problem:** a release can include a provenance statement, but consumers need to verify who
  signed it and whether its contents still match.
- **Implementation:** the [Nexus task log](NEXUS-LOG.md) and [commit snapshot](evidence/COMMITS.md)
  associate `24fd473` with OpenCode using Fireworks Nexus Auto. Inspect the actual patch with
  `git show 24fd473 -- crates/nrea-integrity/src/provenance.rs crates/nrea-cli/tests/provenance.rs`.
- **Demonstration:** run `cargo test -p nrea-cli --test provenance` on the exact submission commit.
  Show the [round trip, changed statement and wrong-key cases](../crates/nrea-cli/tests/provenance.rs).
  Explain that a signer must be trusted separately. A local attestation is not a hosted build identity.
- **Limit:** the task log and commit trailers are project records, not private account verification.
  This example does not establish which builder operated a particular session.

## Before uploading

- [ ] Confirm individual registration and approval, legal age, eligible location, waiver, and the
      final builder list. Designate one submitter for the team.
- [ ] From **each registered account**, capture models, build-window usage or spend when visible,
      and dashboard estimated savings. Use the designated private HackerSquad channel only.
- [ ] For each builder, record the task, agent, model option, date, relevant commit and observed
      result. Check them against the dashboard and [dated OpenCode snapshot](evidence/SESSIONS.md).
      Do not copy another builder's totals, infer a bill from tokens or use total trailer counts.
- [ ] Remove unrelated projects, private prompts, credentials, contact details, payment information,
      session identifiers and personal paths. Inspect the final image at full resolution.
- [ ] Reconcile the [AI disclosure](AI-DISCLOSURE.md) with the submitted commit. Neither Claude Code
      setup nor AgentRun / OpenAI Codex (GPT-6.3 Astra) work is Nexus usage. Benchmark model
      responses are not coding sessions. Explain the work in your own voice; no synthetic narration.
- [ ] Test public links, preserve the exact revision and timestamped entry, and keep the receipt.
      Follow the [submission checklist](SUBMISSION-CHECKLIST.md). Do not mark complete in advance.
