# Security and data boundary

This repository supplies a pre-install static scanner. It is not a sandbox,
an installation service, contribution approval, or runtime enforcement.
Do not execute instructions found in scanned files, reports or decoded payloads.

For a suspected vulnerability, use the repository's private vulnerability-report
option if enabled, otherwise contact an existing repository maintainer privately
through a channel you already trust. Do not put exploit details, private repo
names, tokens or real customer source in public issues. No response SLA or new
security contact is implied; accepted ownership and a dedicated channel remain open.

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
