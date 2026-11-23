# SAAF Customs

**Inspect third-party source before deciding whether to install it.**

A Claude skill and CI check that inspects a third-party **skill, plugin, MCP server, npm/PyPI package or repo
before you install it**. It returns **ALLOW / REVIEW / BLOCK** with file:line evidence and exports findings in the SAAF CSV format.
It is modelled on [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill): a deterministic scan first, then an LLM review, then validation of every hit.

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

The nine-standard evidence is in [agent.yaml](agent.yaml), [AUDIT-CRITERIA.md](AUDIT-CRITERIA.md), [SECURITY.md](SECURITY.md) and [requirements.txt](requirements.txt). The scanner and tests use only Python's standard library; remote git acquisition additionally requires Git. The manifest is descriptive and unconfirmed. Accepted ownership/CODEOWNERS and a license are still missing; do not infer MIT or commercial reuse permission.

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
