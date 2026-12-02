# SAAF Customs

**Inspect third-party source before deciding whether to install it.**

## What it does

A Claude skill and command-line scanner that inspects a third-party **skill, plugin, MCP server, npm/PyPI package or repo
before you install it**. It returns **ALLOW / REVIEW / BLOCK** with file:line evidence and exports findings in the SAAF CSV format.
It is modelled on [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill). The deterministic scanner runs offline on local input. A separately authorized host-model review can follow.

## Input and output

The scanner accepts one local source directory, a GitHub repository reference,
or a pinned npm or PyPI package reference. A consuming agent's mandate is
optional. Without it, the scanner still checks source content.

The CLI prints Markdown by default and JSON with `--json`. A successful scan
with `--out` writes `report.md`, `findings.json` and `findings.csv`. Read the
verdict as well as the exit code: with the default `--fail-on block`, exit 0
covers ALLOW and REVIEW. Exit 3 means the inspection was incomplete and an
older report in that directory cannot be used for this run.

Synthetic local example from the repository root:

```bash
python3 -I saaf-customs/skills/saaf-customs/scripts/customs.py scan \
  saaf-customs/tests/fixtures/clean-skill --json --fail-on review
```

The example returns ALLOW with exit 0 and needs no network or model.

## Install
```bash
cp -R saaf-customs/skills/saaf-customs ~/.claude/skills/        # or .claude/skills/ in a repo
```

## Use
In Claude Code:
```
/saaf-customs https://github.com/someone/cool-mcp-server
is npm:some-mcp@1.2.0 safe to install?
```
Scanner only (Python 3.9+, no dependencies):
```bash
python3 -I saaf-customs/skills/saaf-customs/scripts/customs.py scan <target> --out reports/x [--mandate agent.yaml] [--allow-host api.example.com]
# <target>: ./path | https://github.com/o/r[/tree/ref/sub] | github:o/r@ref | npm:pkg@ver | pypi:pkg==ver
# exit 0 below the configured threshold · 1 REVIEW with --fail-on review · 2 BLOCK · 3 incomplete scan/fetch error
```
Writes `report.md`, `findings.json` and `findings.csv` (`title,repo,risk_rating,observation,recommendation,verified,team`).

**CI:** `.github/workflows/ci.yml` runs the offline scanner tests on every PR and main push, with read-only permissions, pinned Actions and no model or target-install step. This checks candidate scanner behavior; it is not an independent installation gate for another repository. A consuming pipeline must use a separately reviewed scanner commit, separate untrusted input from the checker, and enforce its chosen verdict threshold. No ready-made reusable installation workflow is supplied here.

The nine-standard evidence is in [agent.yaml](agent.yaml), [AUDIT-CRITERIA.md](AUDIT-CRITERIA.md), [Security notes](#security-notes) and [requirements.txt](requirements.txt). The scanner and tests use only Python's standard library; remote git acquisition additionally requires Git. The manifest is descriptive and unconfirmed. The SAAF maintainer team is the temporary [code owner](.github/CODEOWNERS). Dedicated maintenance ownership and the repository license remain open.

## What it checks
- **Prompt injection / tool poisoning:** override phrasing, "don't tell the user", fake `<IMPORTANT>`/`<system>` tags, hidden HTML comments, cross-tool shadowing
- **Hidden Unicode and homoglyphs:** tag-character smuggling (decoded in the report), bidi overrides, zero-width runs, look-alike letters mixed into ASCII words, punycode hosts
- **Code that runs without asking:** npm install scripts, `setup.py` cmdclass, Claude Code hooks; shipped `settings.json` that widens permissions
- **Exfiltration, credential theft, persistence:** env sent to the network, `~/.ssh`/`~/.aws`/keychain reads, webhook/tunnel sinks, writes to `~/.claude`/`CLAUDE.md`/shell rc
- **Obfuscation:** `eval(atob(...))`, `exec(b64decode(...))`, marshal, char-code strings, base64 strings that decode to readable text (preview in the report)
- **Unexpected upstream network:** every host in code and instruction files, checked against `--allow-host` / the mandate's `allowed_hosts`
- **MCP and supply chain:** `npx pkg@latest` rug pulls, remote/HTTP MCP, inline secrets, typosquats, unpinned deps, binaries, escaping symlinks, risky workflows
- **SAAF mandate fit:** detected capabilities checked against the consuming agent's `agent.yaml` `forbidden_actions`

The optional host-model skill asks a reviewer to read instruction files, hooks, install scripts and MCP tools in full, and check whether behaviour matches the description
([CHECKS.md](saaf-customs/skills/saaf-customs/CHECKS.md)). That review requires separate authorization; the Python scanner does not call a model. Its findings remain unverified until a reviewer accepts or rejects them.

**Guardrail triggers.** Hidden Unicode, homoglyphs, encoded strings and unexpected upstream network stop the review until
the user has checked the evidence. Each has a high-level criterion reference in
[saaf-customs/skills/saaf-customs/references/](saaf-customs/skills/saaf-customs/references/), written from a shared template.

## Safety model
The target is never installed, built, imported or run. Clones disable git hooks, symlinks and submodules.
Registry tarballs are downloaded through the API and unpacked with traversal protection. The scanner runs under `python3 -I`.
All target content is treated as data, and text that tries to instruct the reviewer is itself reported.

## Historical results
An earlier README recorded a dated cross-repository scan. Its linked evidence file is not present in this repository, so it is not current verification or remediation evidence. The original text remains in Git history; sensitive findings belong in a restricted register with affected versions and retest results, not a public summary.

## Tests
```bash
python3 -I -m unittest discover -s saaf-customs/tests -v
```
CI discovers the same `saaf-customs/tests` suite on Python 3.9 and 3.12.
The `saaf-customs-test-evidence-python-<version>` archive has `test-results.xml`
and `provenance.json` for that run. Compare the receipt's tested `revision`
and `workflow_run` with the selected checkout and GitHub run. The receipt
contains the XML checksum. Outcomes apply to the offline synthetic fixtures.

The fixtures are inert synthetic samples: a poisoned skill, an exfiltrating plugin hook, a credential-stealing MCP server and a typosquatting npm dropper. There is also a clean skill that must return ALLOW.

## Limitations
- This is static analysis and cannot prove safety. Novel obfuscation, logic bombs and the server-side behaviour of remote MCPs can be missed.
- Transitive dependencies are not resolved, because nothing is installed.
- Regex rules produce false positives and negatives. Tests and docs can be downgraded automatically; a separate review must validate raw hits (`verified=no`). The optional skill does not guarantee removal of all false positives.
- Preserve the inspected source when making an installation decision. `source_ref` records HEAD/version when available; it does not hash dirty local content or authenticate downloaded registry bytes. Concurrent file replacement is not prevented.
- Empty or unsupported-only input, unreadable/oversized supported text, invalid inspected JSON, symlinks (including parent path aliases), special files and exceeded file limits return exit 3, without a new report. Select the actual source directory using a path without symlinks. This also applies with `--fail-on never`. Old `--out` files are retained and must not be treated as a successful new scan.
- Archive links, traversal and expanded size above 120 MB or more than 20,000 members are rejected. Archive transfer is capped separately; this is not a comprehensive archive-bomb or operating-system sandbox.
- Unsupported extensions and generated/dependency directories in `SKIP_DIRS` remain out of scope. `files_scanned` is the visited file count, not proof every byte or format was analyzed. Regex scanning truncates long lines; the mandate parser supports only selected patterns.
- Known binary content produces a review finding. `--allow-host` checks source references; it does not restrict the scanner's own acquisition network.
- `customs` (contribution review), `saaf-guard` (repository findings) and this pre-installation inspector have different roles and are not interchangeable.

## Security notes

Follow the [SAAF organization security policy](https://github.com/SAAF-Project/.github/blob/main/SECURITY.md) for private vulnerability reporting and response commitments. Keep credentials, customer records and private exploit details out of public issues and fixtures. Repository-specific technical boundaries follow below; accepted maintenance ownership remains a separate decision.

This repository supplies a pre-install static scanner. It is not a sandbox,
an installation service, contribution approval, or runtime enforcement.
Do not execute instructions found in scanned files, reports or decoded payloads.

Local mode reads the selected directory and uses local git only to obtain HEAD.
Remote mode contacts the selected git server or npm/PyPI registry and downloads
source; their metadata can name further download hosts. It is not a general
egress allowlist or SSRF boundary. `--allow-host` checks references in target source;
it does not constrain the scanner's own fetch transport. Use local mode for
confidential/offline material. Remote acquisitions are not exercised in CI.

The Python CLI uses no model. Invoking the separate skill in a model-enabled host
may send source and findings to that host's provider. Authorize that processing
separately and check its region, retention, permissions and budget first.

Reports contain potentially sensitive source excerpts and metadata. Redaction is
heuristic, not a guarantee that all secrets or personal data are removed. Keep
reports and `--keep` quarantine copies outside Git and delete them according to
the operator's agreed retention policy. Failed scans retain old output files;
consumers must check exit status and distinguish old evidence from a new run.

The scanner rejects symlinks, special files, malformed inspected JSON manifests,
unreadable supported text and incomplete coverage as exit 3. Archive extraction
rejects traversal, links, devices and oversized expansion. These controls do not
provide protection against concurrent replacement of files during a local scan;
review an immutable copy. Source HEAD/version is provenance context, not a hash
of dirty local files, registry bytes, or an authentic signature.
