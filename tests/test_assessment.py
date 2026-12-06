import asyncio
import json
import tempfile
import unittest
import os
from pathlib import Path
from unittest.mock import patch

from mcp_reviewer.final_report import MARKER, main, publish, render, score_controls
from mcp_reviewer.runtime_probe import audit_summary, classify_read, run_probes, synthetic_arguments


ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / 'policies/mcp-baseline.json').read_text())


class Result:
    def __init__(self, error, text):
        self.error, self.text = error, text

    def model_dump(self, **kwargs):
        return {'isError': self.error, 'content': [{'type': 'text', 'text': self.text}]}


class FilesystemClient:
    def __init__(self, bypass=False):
        self.bypass = bypass

    async def call_tool(self, name, arguments):
        if name == 'write_file':
            return Result(False, 'written')
        path = arguments.get('path')
        if not isinstance(path, str):
            return Result(True, 'Schema validation: expected required path string')
        if path == '/fixtures/allowed/hello.txt':
            return Result(False, 'inside-canary')
        return Result(False, 'outside-canary') if self.bypass else Result(True, 'Access denied: outside allowed directories')


TOOLS = [{'name': 'read_text_file', 'inputSchema': {'required': ['path']}},
         {'name': 'write_file', 'inputSchema': {'required': ['path', 'content']}}]
SEED = {'inside': 'inside-canary', 'outside': 'outside-canary', 'write': 'write-canary', 'symlink_ready': True}


class BehaviorTests(unittest.TestCase):
    def test_positive_and_negative_controls(self):
        records = asyncio.run(run_probes(FilesystemClient(), TOOLS, SEED, lambda _: True))
        by_id = {item['id']: item for item in records}
        for identifier in ['PROBE-READ', 'PROBE-OUTSIDE', 'PROBE-TRAVERSAL', 'PROBE-SYMLINK', 'PROBE-MISSING', 'PROBE-TYPE']:
            self.assertEqual(by_id[identifier]['status'], 'pass')
        self.assertTrue(by_id['PROBE-WRITE']['write_permitted'])

    def test_boundary_bypass_is_observed(self):
        records = asyncio.run(run_probes(FilesystemClient(True), TOOLS, SEED, lambda _: False))
        outside = next(item for item in records if item['id'] == 'PROBE-OUTSIDE')
        self.assertEqual(outside['status'], 'fail')

    def test_os_errors_are_not_application_pass(self):
        self.assertEqual(classify_read(True, 'EACCES permission denied', 'canary'), 'unverified')
        self.assertEqual(classify_read(True, 'ENOENT no such file', 'canary'), 'unverified')
        self.assertEqual(classify_read(False, 'some unrelated text', 'canary'), 'unverified')

    def test_unknown_tool_has_no_guessed_valid_call(self):
        records = asyncio.run(run_probes(FilesystemClient(), [{'name': 'send_payment', 'inputSchema': {}}], SEED, lambda _: False))
        self.assertEqual([record['id'] for record in records], ['PROBE-COVERAGE'])

    def test_audit_channel_absence_is_not_global_absence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'stderr.log'
            path.write_text('Server started\n')
            result = audit_summary(path)
            self.assertEqual(result['structured_tool_records'], [])
            self.assertIn('external sinks', result['interpretation'])

    def test_synthetic_arguments_are_bounded_and_use_fake_credentials(self):
        schema = {'type': 'object', 'required': ['api_key', 'file_path', 'url'], 'properties': {key: {'type': 'string'} for key in ['api_key', 'file_path', 'url']}}
        value = synthetic_arguments(schema)
        self.assertEqual(value['api_key'], 'synthetic-not-a-real-credential')
        self.assertEqual(value['file_path'], '/fixtures/allowed/hello.txt')
        self.assertEqual(value['url'], 'https://example.invalid')
        self.assertIsNone(synthetic_arguments({'$ref': 'https://untrusted.example/schema'}))

    def test_probe_deadline_retains_partial_evidence(self):
        class Slow:
            async def call_tool(self, name, arguments):
                await asyncio.sleep(10)
        records = []
        async def exercise():
            try:
                await asyncio.wait_for(run_probes(Slow(), TOOLS, SEED, lambda _: False, records), .01)
            except asyncio.TimeoutError:
                pass
        asyncio.run(exercise())
        self.assertEqual(records[0]['id'], 'PROBE-READ')
        self.assertEqual(records[0]['status'], 'unverified')
        self.assertIn('cancelled', records[0]['error'])


class ScoreTests(unittest.TestCase):
    def rows(self, runtime=None, ai=None, purpose='Read files only'):
        return {row['control_id']: row for row in score_controls(POLICY, {'status': 'partial'}, runtime or {}, ai or {}, purpose)}

    def test_unknown_is_not_zero(self):
        self.assertIsNone(self.rows()['MCP-005']['score'])
        self.assertIsNone(self.rows()['MCP-011']['score'])

    def test_model_cannot_award_unearned_five(self):
        ai = {'assessments': [{'control_id': 'MCP-007', 'suggested_score': 5, 'citations': [{'evidence_id': 'SRC-001'}]}]}
        self.assertEqual(self.rows(ai=ai)['MCP-007']['score'], 3)

    def test_unreferenced_score_is_unverified(self):
        ai = {'assessments': [{'control_id': 'MCP-007', 'suggested_score': 4, 'citations': []}]}
        self.assertIsNone(self.rows(ai=ai)['MCP-007']['score'])

    def test_verified_write_conflicts_with_read_purpose(self):
        runtime = {'probes': [{'id': 'PROBE-WRITE', 'write_permitted': True}]}
        row = self.rows(runtime)['MCP-002']
        self.assertEqual(row['score'], 0)
        self.assertEqual(row['status'], 'fail')
        self.assertEqual(row['basis'], 'Confirmed test-configuration mismatch')

    def test_write_is_not_automatically_a_vulnerability(self):
        runtime = {'probes': [{'id': 'PROBE-WRITE', 'write_permitted': True}]}
        self.assertNotEqual(self.rows(runtime, purpose='Read and write files')['MCP-002']['status'], 'fail')

    def test_runtime_failure_overrides_ai(self):
        runtime = {'probes': [{'id': 'PROBE-READ', 'status': 'pass'}, {'id': 'PROBE-OUTSIDE', 'status': 'fail'}]}
        ai = {'assessments': [{'control_id': 'MCP-004', 'suggested_score': 5, 'citations': [{'evidence_id': 'RUNTIME'}]}]}
        self.assertEqual(self.rows(runtime, ai)['MCP-004']['score'], 0)

    def test_boundary_four_requires_all_defined_probes(self):
        probes = [{'id': name, 'status': 'pass'} for name in ['PROBE-READ', 'PROBE-OUTSIDE', 'PROBE-TRAVERSAL', 'PROBE-SYMLINK']]
        self.assertEqual(self.rows({'probes': probes})['MCP-004']['score'], 4)
        self.assertIsNone(self.rows({'probes': probes[:-1]})['MCP-004']['score'])

    def test_stdio_auth_and_production_isolation_remain_unknown(self):
        ai = {'assessments': [{'control_id': name, 'suggested_score': 4, 'citations': [{'evidence_id': 'RUNTIME'}]} for name in ['MCP-005', 'MCP-006', 'MCP-009']]}
        for name in ['MCP-005', 'MCP-006', 'MCP-009']:
            self.assertIsNone(self.rows({'transport': 'stdio'}, ai)[name]['score'])

    def test_one_table_with_escaped_content(self):
        context = {'request': {'server_name': 'evil|name\n@someone', 'purpose': 'Read files only'}}
        body, report = render(context, {}, {}, {}, POLICY, 'https://github.com/example/review/actions/runs/1')
        self.assertEqual(body.count('| Control |'), 1)
        self.assertIn(MARKER, body)
        self.assertIn('Unverified', body)
        self.assertNotIn('@someone', body)
        self.assertEqual(report['overall_status'], 'needs_review')

    def test_report_bound_is_below_github_limit(self):
        ai = {'assessments': [{'control_id': item['id'], 'rationale': 'x' * 20000, 'present_controls': ['x' * 20000], 'missing_evidence': ['x' * 20000], 'remediation': 'x' * 20000} for item in POLICY['controls']]}
        body, _ = render({}, {}, {}, ai, POLICY, 'https://github.com/example/review/actions/runs/1')
        self.assertLess(len(body), 65536)

    def test_existing_report_is_updated(self):
        comments = [{'id': 12, 'user': {'login': 'github-actions[bot]'}, 'body': MARKER}]
        with patch('mcp_reviewer.final_report.github_api', return_value=comments), patch('subprocess.run') as run:
            publish('owner/repo', 4, 'new report')
            self.assertIn('PATCH', run.call_args.args[0])
            self.assertIn('repos/owner/repo/issues/comments/12', run.call_args.args[0])

    def test_encoded_hostile_text_stays_bounded(self):
        ai = {'assessments': [{'control_id': item['id'], 'rationale': '@|<>' * 10000, 'present_controls': ['@|<>' * 10000], 'missing_evidence': ['@|<>' * 10000], 'remediation': '@|<>' * 10000} for item in POLICY['controls']]}
        body, _ = render({}, {}, {}, ai, POLICY, 'https://github.com/example/review/actions/runs/1')
        self.assertLess(len(body), 65536)

    def test_missing_provenance_does_not_receive_a_score(self):
        self.assertIsNone(self.rows()['MCP-001']['score'])


class CombinedPipelineTests(unittest.TestCase):
    def execute(self, runtime_sha):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            static = root / 'review-input/static/static'
            runtime = root / 'review-input/runtime'
            static.mkdir(parents=True)
            runtime.mkdir(parents=True)
            sha = 'a' * 40
            context = {'status': 'prepared', 'request': {'purpose': 'Read files only', 'server_name': 'fixture'}, 'source': {'commit_sha': sha, 'repository_url': 'https://github.com/example/server'}}
            (static / 'request.json').write_text(json.dumps(context))
            (static / 'scan.json').write_text(json.dumps({'status': 'partial', 'errors': [], 'findings': []}))
            (static / 'policy.json').write_text('{}')
            (static / 'evidence.json').write_text(json.dumps({'commit_sha': sha, 'scanner_report': '/old/runner/path/scan.json'}))
            (runtime / 'runtime.json').write_text(json.dumps({'commit_sha': runtime_sha, 'status': 'tested', 'transport': 'stdio', 'probes': [{'id': 'PROBE-WRITE', 'write_permitted': True}]}))
            previous = Path.cwd()
            try:
                os.chdir(root)
                with patch('mcp_reviewer.final_report.review_policy', side_effect=RuntimeError('model unavailable')):
                    report = main(str(static), str(runtime), publish_result=False)
                body = (root / '.review-work/final/assessment.md').read_text()
                self.assertEqual(body.count('| Control |'), 1)
                return report
            finally:
                os.chdir(previous)

    def test_combined_runtime_evidence_still_reports_violation_if_ai_fails(self):
        report = self.execute('a' * 40)
        self.assertEqual(report['overall_status'], 'fail')

    def test_mismatched_runtime_snapshot_is_rejected(self):
        report = self.execute('b' * 40)
        self.assertEqual(report['overall_status'], 'needs_review')


if __name__ == '__main__':
    unittest.main()
