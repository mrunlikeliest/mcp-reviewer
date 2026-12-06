# MCP Reviewer

[![Reviewer checks](https://github.com/mrunlikeliest/mcp-reviewer/actions/workflows/checks.yml/badge.svg)](https://github.com/mrunlikeliest/mcp-reviewer/actions/workflows/checks.yml)

Evidence-backed security reviews of Model Context Protocol (MCP) servers, directly in GitHub pull requests.

Submit an MCP server's GitHub repository and intended purpose, then comment `/review`. The reviewer combines **Semgrep findings, source-code evidence, instrumented runtime tests, and AI-assisted policy analysis** into one scored assessment. Subsequent reviews update the same report.

The goal is to explain which controls were observed, what is missing or insecure, why each score was assigned, and what needs to change.

[See a live example assessment](https://github.com/mrunlikeliest/mcp-reviewer/pull/4#issuecomment-7452316504).

## How it works

1. **Understand the request.** Extract the server name, source repository, intended purpose, and optional version/subdirectory from the PR description. Missing or ambiguous details require clarification.
2. **Pin the source.** Resolve the requested branch or tag to an exact commit and download its source with archive path and size checks.
3. **Inspect the code.** Run Semgrep Community Edition and select bounded source excerpts around tool registrations, handlers, and security-relevant operations.
4. **Build and exercise the server.** Use its Dockerfile or attempt an automatically generated Node.js/Python build recipe. Start a restricted container and collect tool definitions, controlled tool-call results, and runtime observations.
5. **Assess the combined evidence.** Compare static and runtime evidence against the versioned security policy. Validate evidence references and apply deterministic runtime findings before advisory AI scores.
6. **Update one PR report.** Publish scores, explanations, observed controls, gaps, source links, and required actions. Save the detailed evidence as workflow artifacts.

Listing tools is only discovery. Behavioral tests invoke tools and record their inputs, responses, errors, and observed side effects.

## Request a review

Open a pull request **in this repository**. Add a small request file, such as `requests/my-server.md`, so the PR has a change to propose. The code being reviewed comes from the linked source repository.

Use the PR template or include these details in the description:

```markdown
## MCP server name
Filesystem MCP

## Source repository
https://github.com/modelcontextprotocol/servers

## Purpose
Allow an agent to read files only within an explicitly approved directory.

## Additional context
Review src/filesystem.
```

Then add a new PR conversation comment containing exactly:

```text
/review
```

You can also trigger it from the CLI:

```bash
gh pr comment <PR_NUMBER> --body "/review"
```

Reviews accept public GitHub source repositories. Anyone who can comment on an open request PR can request a review; repository collaborator permission is not required.

Default limits are **20 accepted requests per rolling 24 hours across the repository**, with a **10-minute cooldown per PR**. These limit requests, not dollar spending.

## The assessment table

The current report contains one row per policy control:

| Column | Meaning |
| --- | --- |
| Control | The policy requirement being evaluated. |
| Score / 5 | An evidence-backed or explicitly advisory score; unknown coverage is `Unverified`. |
| Why / basis | The reason for the score and whether its basis is deterministic runtime evidence or AI analysis. |
| Controls observed | Implementations or behaviors supported by the collected evidence. |
| Missing or insecure | Observed weaknesses, configuration mismatches, and evidence gaps. |
| Evidence | Links to source lines at the reviewed commit and the workflow's runtime evidence. |
| Required action | A concrete remediation or the evidence needed to complete the assessment. |

For example, the filesystem review observed a successful, independently verified write even though the declared purpose was read-only. That is a finding about the **tested launch configuration and intended use**, not a claim that every deployment of the upstream server is vulnerable.

### Scoring

| Score | Meaning |
| --- | --- |
| 0 | Control demonstrably absent or bypassed. |
| 1 | Major weaknesses observed. |
| 2 | Partial implementation with significant gaps. |
| 3 | Implemented with limited validation. |
| 4 | Validated within the explicitly tested scope. |
| 5 | All defined evidence and test requirements satisfied. |
| Unverified | Required evidence or applicability is unknown. This is not a zero. |

AI-only numeric proposals are capped at **3**. The current filesystem boundary test set can establish a scoped **4**. No current evaluation path automatically awards **5**.

The displayed mean includes only scored controls and reports the coverage, such as `6/11 controls`. It is **not an overall approval score**. Confirmed runtime violations take precedence over AI suggestions. The report remains `needs_review` when evidence is incomplete, or becomes `fail` for a confirmed runtime violation.

A successful workflow means the review completed; the security assessment itself can still be `fail`.

## Security policy

The project uses [MCP Security Baseline v0.2.0](policies/mcp-baseline.json), a custom policy informed by the [official MCP security guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices) and the [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).

| ID | Control |
| --- | --- |
| MCP-001 | Review provenance and coverage |
| MCP-002 | Capabilities match intended purpose |
| MCP-003 | Input and execution safety |
| MCP-004 | Filesystem and network boundaries |
| MCP-005 | Remote identity and authorization |
| MCP-006 | Token validation and audience separation |
| MCP-007 | Tool definition integrity |
| MCP-008 | Credential protection |
| MCP-009 | Runtime isolation |
| MCP-010 | Sensitive action approval |
| MCP-011 | Audit logging and sensitive-data handling |

These IDs and scores belong to this project; they are not an official MCP or OWASP certification scheme.

## Runtime coverage

### Controlled tool calls

The filesystem adapter tests:

- Reading a synthetic file inside the allowed directory.
- Attempts to read an existing out-of-scope canary file.
- Traversal and symlink paths reaching outside the allowed root.
- Missing and incorrectly typed inputs on a functioning tool.
- Whether a write operation actually creates the synthetic target file, verified by a host observer through the live container filesystem.

For other tools, the harness attempts a bounded set of missing-required-input requests and up to two schema-derived candidate requests for read-hinted tools. Their semantic validity remains unverified. A read-only annotation is not treated as an enforcement boundary.

### Behavioral observations

The runtime evidence records tool calls, arguments, responses, errors, and timestamps. When available, host `strace` collects file, process, and network syscall observations and associates samples with probe time windows.

Captured server stderr is inspected for structured tool-audit records. Connection attempts do not establish successful egress, and missing stderr audit records do not establish that an external audit sink is absent.

### Execution environment

The runtime job uses a separate GitHub-hosted runner with no inherited AI key or PR-writing permission. The container has:

- A read-only root filesystem and out-of-scope fixture mount.
- A writable, size-bounded synthetic test area, so OS restrictions do not mask application write permissions.
- A non-root user, dropped capabilities, and `no-new-privileges`.
- CPU, memory, process-count, and time limits.
- Network access disabled during tool execution.

Image builds require network access for base images and dependencies. Submitted code executes in the runtime job; final assessment reads the resulting artifacts as data.

## Setup for your own deployment

1. Clone or fork this repository and enable GitHub Actions. If deploying a fork, update repository-specific links and the CI badge in this README.
2. Add an OpenAI API key as the Actions secret `OPENAI_API_KEY`:

   ```bash
   gh secret set OPENAI_API_KEY
   ```

3. Ensure the workflows are present on the repository's default branch. GitHub's PR-comment trigger uses that branch.
4. Open a request PR and comment `/review`.

The current provider is OpenAI, with `gpt-5.4-mini` configured in the review workflow. The deployment owner supplies API billing and is responsible for any applicable runner charges. Change the workflow's model setting to use another supported model.

Existing Dockerfiles are preferred. Automatic image generation currently attempts conventional Node.js and Python layouts. Ambiguous entrypoints, missing dependencies, or servers requiring credentials/custom startup configuration remain incomplete rather than being marked safe. The reusable runtime workflow exposes a `server_args` input for configured startup arguments.

## Local development

CI uses Python 3.11; Python 3.11+ is recommended for development.

```bash
git clone https://github.com/mrunlikeliest/mcp-reviewer.git
cd mcp-reviewer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-dev.txt

python -m compileall -q src tests
PYTHONPATH=src python -m unittest discover -s tests -v
```

These unit tests make no paid model calls and do not require Docker. The CI container smoke test additionally verifies a real MCP connection, synthetic reads/writes, boundary denials, syscall capture, and audit capture.

Semgrep and the runtime SDK use separate dependency files/environments in Actions:

| File | Purpose |
| --- | --- |
| `requirements.txt` | AI request extraction and policy analysis |
| `requirements-semgrep.txt` | Pinned Semgrep installation |
| `requirements-runtime.txt` | Pinned MCP runtime client |
| `requirements-dev.txt` | Test tooling |

## Evidence and limitations

- **Static findings are bounded by the scanner.** Zero findings is not a control pass. Parser warnings and failed or partial scans remain visible.
- **Source review is selective.** The collector ranks code windows and includes up to 12 files, 32 excerpts, and 72,000 source bytes. It inspects up to 300 candidate files and the first 128,000 bytes of each. This is not a complete call-graph review.
- **Citation validation is not claim validation.** Source IDs and line ranges are checked, and quoted text is copied from source. This makes evidence inspectable; it does not prove the AI's interpretation.
- **Runtime transport is currently stdio.** Remote authentication, authorization, OAuth, and token delegation flows are not exercised by that test.
- **Coverage is tool-dependent.** Filesystem probes have defined behavioral expectations. Other candidate calls do not establish comprehensive functional or security coverage.
- **Tracing is partial.** It attaches after startup and can miss early activity. Capture and retained samples are bounded.
- **Harness isolation is not deployment assurance.** Production permissions, mounts, network policy, real credential flows, external audit sinks, retention, and untested tools remain unverified without corresponding evidence.

Static, runtime, and final assessment artifacts are retained for **7 days** by default. The final report links to the workflow containing exact calls, responses, source evidence, syscall observations, and logs.

## Project files

| Path | Responsibility |
| --- | --- |
| [`.github/workflows/review.yml`](.github/workflows/review.yml) | `/review` intake, static evidence, runtime orchestration, and final assessment |
| [`.github/workflows/runtime-discovery.yml`](.github/workflows/runtime-discovery.yml) | Generic image build and isolated behavioral testing |
| [`.github/workflows/checks.yml`](.github/workflows/checks.yml) | Unit checks and the container smoke test |
| [`src/mcp_reviewer/prepare_review.py`](src/mcp_reviewer/prepare_review.py) | Request extraction and static evidence preparation |
| [`src/mcp_reviewer/runtime_probe.py`](src/mcp_reviewer/runtime_probe.py) | Tool calls, independent write verification, syscall and audit observations |
| [`src/mcp_reviewer/review_policy_ai.py`](src/mcp_reviewer/review_policy_ai.py) | AI analysis of combined evidence and citation validation |
| [`src/mcp_reviewer/final_report.py`](src/mcp_reviewer/final_report.py) | Scoring, runtime overrides, and the single updated PR report |
| [`policies/mcp-baseline.json`](policies/mcp-baseline.json) | Versioned control requirements and scoring definitions |
| [`tests/`](tests/) | Behavioral, scoring, reporting, and workflow tests |
| [`docs/consolidated-assessment.md`](docs/consolidated-assessment.md) | Additional assessment and test-scope details |
