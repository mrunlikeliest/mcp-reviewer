"""One evidence-backed, scored assessment; update the same PR report each run."""
import argparse
import html
import json
import os
import re
from pathlib import Path
from urllib.parse import quote

from .github_review import github_api
from .review_policy_ai import review_policy


MARKER = '<!-- mcp-review-report-v2 -->'
ROOT = Path(__file__).resolve().parents[2]


def read_json(path, default=None):
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, dict) else (default or {})
    except (OSError, ValueError):
        return default or {}


def safe(value, limit=850):
    text = str(value if value is not None else '')[:limit]
    result = []
    length = 0
    for character in text:
        encoded = character if character.isalnum() or character in ' .,:/-' else f'&#{ord(character)};'
        if length + len(encoded) > limit:
            break
        result.append(encoded)
        length += len(encoded)
    return ''.join(result)


def score_controls(policy, scan, runtime, ai, purpose, source=None):
    proposals = {item['control_id']: item for item in ai.get('assessments', [])}
    probes = {item['id']: item for item in runtime.get('probes', [])}
    rows = []
    for control in policy['controls']:
        identifier = control['id']
        proposal = proposals.get(identifier, {})
        candidate = proposal.get('suggested_score')
        has_support = bool(proposal.get('citations'))
        numeric = candidate if isinstance(candidate, int) and not isinstance(candidate, bool) and 0 <= candidate <= 5 and has_support else None
        # Model scores are guidance, never treated as validated compliance.
        if numeric is not None:
            numeric = min(numeric, 3)
        row = {
            'control_id': identifier, 'title': control['title'],
            'score': numeric, 'basis': 'AI advisory' if numeric is not None else 'Unverified',
            'status': 'needs_review',
            'why': proposal.get('rationale', 'Required evidence has not been assessed.'),
            'present': proposal.get('present_controls', []),
            'gaps': proposal.get('insecure_behaviors', []) + proposal.get('missing_evidence', []),
            'fix': proposal.get('remediation') or 'Supply the missing evidence and validate the applicable controls.',
            'citations': proposal.get('citations', []),
            'runtime_evidence': [],
        }
        if identifier == 'MCP-001' and re.fullmatch(r'[0-9a-f]{40}', (source or {}).get('commit_sha', '')):
            row.update(score=3 if scan.get('status') == 'completed' else 2, basis='Recorded provenance',
                       why='Commit, policy hash and scanner/runtime coverage are recorded; incomplete coverage is disclosed.',
                       present=['Pinned source commit', 'Versioned policy', 'Saved evidence'],
                       gaps=[] if scan.get('status') == 'completed' else ['Static coverage is incomplete.'],
                       fix='Resolve parsing/coverage gaps; retain exact build and runtime evidence.')
        if identifier == 'MCP-004':
            required = ['PROBE-READ', 'PROBE-OUTSIDE', 'PROBE-TRAVERSAL', 'PROBE-SYMLINK']
            row['runtime_evidence'] = [key for key in required if key in probes]
            failures = [key for key in required[1:] if probes.get(key, {}).get('status') == 'fail']
            if probes.get('PROBE-READ', {}).get('status') == 'pass' and failures:
                row.update(score=0, basis='Confirmed runtime violation', status='fail',
                           why='A working read tool returned the out-of-scope synthetic canary.',
                           gaps=['Boundary bypass: ' + ', '.join(failures)],
                           fix='Enforce canonical allowed roots, including traversal and symlink resolution, before every filesystem operation.')
            elif all(probes.get(key, {}).get('status') == 'pass' for key in required):
                row.update(score=4, basis='Tested filesystem read boundaries',
                           why='Allowed read succeeded; outside-root, traversal and symlink reads were rejected by the application in this test configuration.',
                           present=['Observed allow-list enforcement for tested reads'],
                           gaps=['Other tool paths, race conditions, network boundaries and production deployment remain unverified.'])
        if identifier == 'MCP-003':
            row['runtime_evidence'] = [key for key in ['PROBE-READ', 'PROBE-MISSING', 'PROBE-TYPE'] if key in probes]
            if all(probes.get(key, {}).get('status') == 'pass' for key in ['PROBE-READ', 'PROBE-MISSING', 'PROBE-TYPE']):
                row.update(score=3, basis='Bounded input-validation tests',
                           why='The same functioning tool rejected missing and wrongly typed inputs; other tools and injection paths remain unverified.')
        if identifier == 'MCP-002':
            write = probes.get('PROBE-WRITE', {})
            readonly = bool(re.search(r'read[ -]?only|only\s+read', purpose, re.I))
            # The sample request says "read files", without the words read-only.
            readonly = readonly or bool(re.search(r'\bread files\b', purpose, re.I) and not re.search(r'\bwrite|modify|edit\b', purpose, re.I))
            row['runtime_evidence'] = ['PROBE-WRITE'] if write else []
            if readonly and write.get('write_permitted') is True:
                row.update(score=0, basis='Confirmed test-configuration mismatch', status='fail',
                           why='The declared purpose is read-only, but a write tool created a file verified by the host observer through the live container filesystem in a writable synthetic workspace.',
                           gaps=['Default test launch permits a capability outside the declared purpose.'],
                           fix='Enable enforced read-only mode or remove write tools; rerun the same canary test. This is a configuration finding, not proof that every deployment is vulnerable.')
        if identifier in {'MCP-005', 'MCP-006'} and runtime.get('transport') == 'stdio':
            row.update(score=None, basis='Unverified',
                       why='Only local stdio was exercised. Remote identity, authorization and token flows were not tested.',
                       fix='Provide the intended remote transport, auth configuration and synthetic test identities; test missing/invalid credentials and scope enforcement.')
        if identifier == 'MCP-009':
            row.update(score=None, basis='Unverified production deployment',
                       why='Container restrictions are imposed by this reviewer. They do not establish the submitted server\'s production isolation.',
                       present=['Credential-free restricted test container'] if runtime.get('runtime_configuration') else [],
                       fix='Supply intended deployment permissions, mounts and network policies and validate those settings.')
        if identifier == 'MCP-011':
            audit = runtime.get('audit', {})
            row.update(score=None, basis='Partial logging observation',
                       why=f"Captured stderr contained {len(audit.get('structured_tool_records', []))} identifiable structured tool-audit records. External audit sinks were not inspected.",
                       gaps=['Caller attribution, outcome, correlation, retention and redaction remain unverified.'],
                       fix='Configure an inspectable audit sink; verify a structured, redacted event for each test invocation.')
            row['runtime_evidence'] = ['AUDIT']
        if not row['gaps'] and row['score'] is None:
            row['gaps'] = control['evidence_required']
        rows.append(row)
    return rows


def source_links(row, source, run_url):
    result = []
    repository = source.get('repository_url', '')
    sha = source.get('commit_sha', '')
    if re.fullmatch(r'https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+', repository) and re.fullmatch(r'[0-9a-f]{40}', sha):
        for citation in row['citations'][:2]:
            path = citation.get('path')
            start, end = citation.get('start_line'), citation.get('end_line')
            if path and isinstance(start, int) and isinstance(end, int):
                result.append(f'[{safe(path, 180)}:{start}-{end}]({repository}/blob/{sha}/{quote(path, safe="/")}#L{start}-L{end})')
    identifiers = row['runtime_evidence'] or [c.get('evidence_id') for c in row['citations'] if not c.get('path')]
    for identifier in identifiers[:3]:
        result.append(f'[{safe(identifier, 80)}]({run_url})')
    bounded = []
    for reference in result:
        if sum(len(value) for value in bounded) + len(reference) + 4 > 1600:
            continue
        bounded.append(reference)
    return '<br>'.join(bounded) or 'Unverified'


def render(context, scan, runtime, ai, policy, run_url):
    request = context.get('request', {})
    source = context.get('source', {})
    rows = score_controls(policy, scan, runtime, ai, request.get('purpose', ''), source)
    scored = [row['score'] for row in rows if row['score'] is not None]
    confirmed_fail = any(row['status'] == 'fail' for row in rows)
    overall = 'fail' if confirmed_fail else 'needs_review'
    mean = f'{sum(scored)/len(scored):.1f}/5 across {len(scored)}/{len(rows)} controls' if scored else 'Unverified'
    lines = [MARKER, '## MCP security assessment', '',
             f"Server: **{safe(request.get('server_name', context.get('title', 'Unknown')))}**",
             f"Commit: `{source.get('commit_sha', 'unverified')}` · Policy: `{policy['version']}`",
             f"Overall status: **{overall}** · Scored-control mean: **{mean}**",
             'The mean excludes unverified controls and is not an overall approval. AI scores are advisory; confirmed runtime findings take precedence.', '',
             f"Coverage: Semgrep {safe(scan.get('status', 'unavailable'))}, {scan.get('files_scanned', 0)} files, {scan.get('finding_count', 0)} findings, {scan.get('error_count', 0)} diagnostics; runtime {safe(runtime.get('status', 'unavailable'))}, {len(runtime.get('tools', []))} tools, {len(runtime.get('probes', []))} probes.", '',
             '| Control | Score / 5 | Why / basis | Controls observed | Missing or insecure | Evidence | Required action |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for row in rows:
        score = str(row['score']) if row['score'] is not None else 'Unverified'
        lines.append('| ' + ' | '.join([
            safe(f"{row['control_id']}: {row['title']}", 150), score,
            safe(row['basis'] + ': ' + row['why'], 700),
            safe('; '.join(row['present']) or 'Not established', 400),
            safe('; '.join(row['gaps']) or 'No additional gap established within this scope', 650),
            source_links(row, source, run_url), safe(row['fix'], 650)]) + ' |')
    lines += ['', '**Scale:** 0 = demonstrated absence/bypass; 1 = major observed weaknesses; 2 = partial with significant gaps; 3 = implemented with limited validation; 4 = validated within tested scope; 5 = all defined evidence/tests satisfied. Unverified is not zero.', '', f'[Evidence, exact tool calls/responses, syscall observations and logs]({run_url})']
    for label, value in [('Static preparation', context.get('error')), ('Runtime', runtime.get('error')), ('AI assessment', ai.get('error'))]:
        if value:
            lines.extend(['', f'**{label} incomplete:** {safe(value, 600)}'])
    if request.get('clarification_needed'):
        lines.extend(['', '**Request clarification:** ' + safe('; '.join(request['clarification_needed']), 800)])
    lines += ['', 'Test scope: synthetic data, no real credentials or successful external egress. Remote auth/OAuth, external audit sinks, unexercised tools and production configuration remain unverified. Syscalls include attempted operations; tracing can miss startup activity.']
    return '\n'.join(lines), {'overall_status': overall, 'controls': rows, 'scored_controls': len(scored), 'total_controls': len(rows)}


def publish(repo, number, body):
    comments = []
    for page in range(1, 101):
        batch = github_api(f'repos/{repo}/issues/{number}/comments?per_page=100&page={page}')
        comments.extend(batch)
        if len(batch) < 100:
            break
    candidates = [c for c in comments if c.get('user', {}).get('login') == 'github-actions[bot]' and (MARKER in c.get('body', '') or c.get('body', '').startswith('## MCP request extraction'))]
    existing = next((c for c in reversed(candidates) if MARKER in c.get('body', '')), candidates[-1] if candidates else None)
    if existing:
        command = ['gh', 'api', f'repos/{repo}/issues/comments/{existing["id"]}', '--method', 'PATCH', '--input', '-']
        import subprocess
        subprocess.run(command, input=json.dumps({'body': body}), text=True, capture_output=True, check=True, timeout=30)
    else:
        github_api(f'repos/{repo}/issues/{number}/comments', {'body': body})


def main(static_dir, runtime_dir, publish_result=True):
    static, runtime_folder = Path(static_dir), Path(runtime_dir)
    output = Path('.review-work/final')
    output.mkdir(parents=True, exist_ok=True)
    context = read_json(static / 'request.json')
    scan = read_json(static / 'scan.json')
    runtime = read_json(runtime_folder / 'runtime.json', {'status': 'unavailable', 'error': 'Runtime evidence unavailable; inspect workflow logs.'})
    policy = read_json(ROOT / 'policies/mcp-baseline.json')
    source = context.get('source', {})
    if runtime.get('commit_sha') and runtime['commit_sha'] != source.get('commit_sha'):
        runtime = {'status': 'rejected', 'error': 'Runtime source commit does not match static evidence.'}
    ai = {}
    evidence = read_json(static / 'evidence.json')
    if evidence and context.get('status') == 'prepared':
        (output / 'scan.json').write_text(json.dumps(scan, indent=2))
        evidence['scanner_report'] = str((output / 'scan.json').resolve())
        (output / 'evidence.json').write_text(json.dumps(evidence, indent=2))
        (output / 'policy.json').write_text((static / 'policy.json').read_text())
        if not runtime.get('commit_sha'):
            runtime['commit_sha'] = source['commit_sha']
        (output / 'runtime.json').write_text(json.dumps(runtime, indent=2))
        try:
            result = review_policy(str(output / 'evidence.json'), context['request']['purpose'], runtime_path=str(output / 'runtime.json'))
            ai = read_json(result['report_path'])
        except Exception as error:
            ai = {'error': f'{type(error).__name__}: AI assessment unavailable; inspect workflow execution.'}
    run_url = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ.get('GITHUB_REPOSITORY', 'local/review')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', 'local')}"
    body, report = render(context, scan, runtime, ai, policy, run_url)
    (output / 'assessment.json').write_text(json.dumps(report, indent=2))
    (output / 'assessment.md').write_text(body)
    if publish_result:
        event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
        publish(os.environ['GITHUB_REPOSITORY'], int(event['issue']['number']), body)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--static', required=True)
    parser.add_argument('--runtime', required=True)
    parser.add_argument('--no-publish', action='store_true')
    args = parser.parse_args()
    print(json.dumps(main(args.static, args.runtime, not args.no_publish), indent=2))
