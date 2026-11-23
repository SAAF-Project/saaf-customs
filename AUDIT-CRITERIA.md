# SAAF Customs: inspectable evidence

These criteria describe the current pre-install scanner and proposed acceptance
evidence. They supplement the existing nine repository standards; they do not
establish a new SAAF norm or grant installation approval. Owner acceptance is
pending. An unexecuted or human/model criterion is **not assessed**.

Run `python3 -I -m unittest discover -s saaf-customs/tests -v` from repository root.
CI runs the same standard-library tests on Python 3.9 and 3.12. Record the commit,
run URL, interpreter and result when relying on evidence. Fixtures are synthetic;
remote registry, provider and real customer behavior are not covered.

| ID | Criterion | Evidence / current boundary |
|---|---|---|
| SC-01 [code] | Existing malicious skill, plugin, MCP, npm and look-alike fixtures produce the expected rule IDs and BLOCK; the clean skill is ALLOW. | `test_customs.Customs`, original eight tests. Heuristic findings still need validation. |
| SC-02 [code] | Empty, missing, unsupported-only, skipped-only, file and symlink targets cannot masquerade as completed source inspection. | `test_incomplete_scan.Coverage`; exit 3 even with `--fail-on never`. |
| SC-03 [code] | Walk/read/UTF-8 errors, special files, source size and file count limits cannot silently produce a clean report. | `Coverage`; synthetic permission failures and POSIX FIFO, no external input. |
| SC-04 [code] | Invalid/non-object/duplicate-key inspected JSON manifests and non-finite numbers stop processing. | `Coverage.test_unparseable_security_manifests_are_unknown`; not complete semantic validation of every JSON field or YAML/TOML schema. |
| SC-05 [code] | Tar/zip extraction rejects traversal including prefix siblings, links/devices and expansion limits; normal source archives remain inspectable. | `Archives`; in-memory archives, no registry call. Git subdirectory boundary tested with a fake git result. |
| SC-06 [code] | Exit thresholds preserve reported ALLOW/REVIEW/BLOCK; incomplete scans write no new report and leave old results clearly separate. | `Coverage.test_exit_thresholds_preserve_verdict_and_never_execute_target` and failure helper assertions. `--fail-on never` deliberately tolerates known findings, never missing evidence. |
| SC-07 [code] | A target containing executable-looking instructions is read as bytes; its sentinel side effect never runs. | `Coverage` synthetic target; does not establish a production process sandbox. |
| SC-08 [code] | Mandate conflicts, explicit egress allowlists and high-level guardrail references retain their tested behavior. | `Customs.test_evil_mcp_blocked_and_mandate`, allowlist and reference tests. Mandate loader is a limited pattern parser, not a canonical schema validator. |
| SC-09 [llm] | Optional host-model review validates each hit against source and treats source instructions as data. | **Not assessed**: no provider evaluation, model/version or evaluation set approved in this batch. |
| SC-10 [human] | An authorized owner accepts interpretation, installation permissions, provider data terms, retained reports and source/version identity. | **Not assessed**: accepted owner/CODEOWNERS, dedicated security contact and repository license remain unresolved. |

Known limits: unsupported extensions and configured generated/dependency directories
are outside detection; regex false positives/negatives, long-line truncation,
doc/test severity downgrades and incomplete mandate parsing remain. No transitive
dependency resolution, remote MCP behavior, automatic remediation or independent
assurance. An ALLOW result is only a static finding outcome for the inspected
scope, not general safety certification or a permission decision.
