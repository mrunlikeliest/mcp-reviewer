# Consolidated MCP security assessment

`/review` produces one current scored security report in the request PR. Subsequent
reviews update that report. The order is static preparation, credential-free
runtime testing on a different GitHub-hosted runner, then final AI-assisted
assessment using both evidence sets. The runtime job receives no inherited secrets
and no PR-writing token. Artifact JSON is read as data in the final job.

The table includes control, score out of five, basis/justification, observed
controls, missing or insecure behavior, evidence links, and required action.
Unverified is distinct from zero. The displayed mean excludes unverified controls
and discloses how many controls were scored; it is not an approval score.

Scores: 0 demonstrated absence/bypass; 1 major observed weaknesses; 2 partial with
significant gaps; 3 implementation with limited validation; 4 validated in the
tested scope; 5 all defined evidence/tests satisfied. AI-only numeric proposals
are capped at 3. A 4 currently requires the defined filesystem boundary probes.
No current path awards 5. Confirmed runtime violations override AI suggestions.
The current evaluator deliberately retains needs_review where complete evidence
is unavailable, or fail for a confirmed runtime violation.

## Runtime coverage

The generic image builder reuses a Dockerfile or attempts Node/Python packaging.
Unsupported entrypoints and build/runtime failures remain incomplete. Discovery
is capped at ten pages/100 tools. Valid functional calls currently use a known
filesystem-tool adapter: allowed read, outside-root read, traversal, symlink,
missing/invalid inputs and an independently verified synthetic write. For other
tools a small set of explicitly invalid required-input requests and up to two
read-hinted synthetic candidate requests are attempted. Candidate semantic validity
is unverified; read-only hints are not treated as an enforcement boundary. Test outputs record arguments, results, times and
coverage. No real external services or credentials are supplied.

The root filesystem and outside canary mount are read-only, but the allowed test
area is a writable, size-bounded tmpfs. This prevents the operating system from
masking application write permissions. A write is a purpose/configuration finding
only when the declared request is read-only, not a generic vulnerability in a
filesystem server. Generic OS errors are not counted as application denials.

Host strace observes file/process/network syscalls when available. It attaches
after startup and can miss early operations; connection attempts do not establish
successful egress. Captured stderr is inspected for structured tool audit events;
absence there does not establish absence of an external audit sink. A dedicated
audit-logging control is included in policy v0.2.0.

Local stdio does not validate remote authentication, authorization or OAuth.
Production isolation, credential flows, external audit retention and untested
tools remain unverified until corresponding evidence/adapters are supplied.
The Docker harness configuration is never presented as the target deployment's
security configuration. Source selection remains heuristic and bounded.

## Validation

Run `PYTHONPATH=src python -m unittest discover -s tests -v`. These deterministic
tests cover positive/negative behavioral controls, boundary-bypass detection,
score precedence, unknown-vs-zero behavior, report escaping/size, comment updates,
workflow trust boundaries and embedded Python syntax. They make no paid model
calls. A live container run requires Docker and the configured runtime SDK and
is exercised by `/review` after merging the workflow change.
