import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_review import review


class FixtureGitHub(review.GitHub):
    """Entirely fictional GitHub, using the production blob/snapshot validators."""
    writes = []

    def __init__(self, repository, token):
        super().__init__(repository, token)
        self.old = b'def divide(a, b):\n    return a / b\n'
        self.new = b'def divide(a, b):\n    return a * b\n'
        self.blobs = {}
        for data in (self.old, self.new):
            sha = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
            self.blobs[sha] = data

    def call(self, path, payload=None):
        if payload is not None:
            self.writes.append(payload)
            raise AssertionError('Fixture forbids GitHub writes')
        if path == '/user':
            return {'login': 'fixture-bot'}
        repo = {'private': False, 'visibility': 'public', 'full_name': 'example/vemi', 'id': 1}
        if path == self.repo:
            return repo
        if path.startswith(self.repo + '/pulls?'):
            return [{'number': 7}]
        if path.endswith('/requested_reviewers'):
            return {'users': [{'login': 'fixture-bot'}]}
        if '/reviews?' in path:
            return []
        if path == self.repo + '/pulls/7':
            return {'state': 'open', 'draft': False, 'user': {'login': 'fixture-author'},
                    'base': {'repo': repo, 'ref': 'main', 'sha': 'a' * 40},
                    'head': {'repo': repo, 'sha': 'b' * 40}}
        if '/compare/' in path:
            return {'merge_base_commit': {'sha': 'a' * 40}}
        if '/git/trees/' in path:
            data = self.old if '/'+ 'a' * 40 + '?' in path else self.new
            sha = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
            return {'truncated': False, 'tree': [{'path': 'math.py', 'mode': '100644',
                    'type': 'blob', 'size': len(data), 'sha': sha}]}
        if '/git/blobs/' in path:
            data = self.blobs[path.rsplit('/', 1)[1]]
            return {'encoding': 'base64', 'content': base64.b64encode(data).decode()}
        raise AssertionError('Unexpected fixture endpoint')


class MVPTest(unittest.TestCase):
    def settings(self):
        return {'repository': 'example/vemi', 'reviewer': 'fixture-bot', 'base_branch': 'main',
                'agent': 'codex', 'model': 'fixture-model',
                'publish_comments': False, 'allow_approve': False}

    def test_complete_dry_run_fetch_snapshot_agent_validate_display(self):
        def agent(settings, folder, token, broker):
            self.assertIs(broker, review.openai)
            self.assertEqual(token, 'fictional')
            self.assertEqual((folder / 'head/math.py').read_bytes(), FixtureGitHub('', '').new)
            self.assertEqual((folder / 'head/math.py').stat().st_mode & 0o222, 0)
            self.assertEqual(json.loads((folder / 'changes.json').read_text())[0]['id'], 1)
            return {'verdict': 'findings', 'findings': [{'file': 1, 'line': 2, 'kind': 'regression'}]}
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=self.settings()), \
                patch.object(review, 'secret', return_value='fictional'), \
                patch.object(review, 'GitHub', FixtureGitHub), patch.object(review, 'scan') as scan, \
                patch.object(review, 'review', side_effect=agent), contextlib.redirect_stdout(output):
            review.run(Path(temp))
            self.assertEqual(scan.call_count, 2)
        self.assertIn('dry run completed for PR #7 (codex, findings)', output.getvalue())
        self.assertIn('`math.py:2`', output.getvalue())
        self.assertEqual(FixtureGitHub.writes, [])

    def test_invalid_agent_result_blocks_display_and_write(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=self.settings()), \
                patch.object(review, 'secret', return_value='fictional'), \
                patch.object(review, 'GitHub', FixtureGitHub), patch.object(review, 'scan'), \
                patch.object(review, 'review', return_value={'verdict': 'clean', 'findings': [], 'prose': 'unsafe'}), \
                self.assertRaises(review.Blocked):
            review.run(Path(temp))
        self.assertEqual(FixtureGitHub.writes, [])

    def test_agy_blocks_before_credentials_or_github(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=self.settings()), \
                patch.object(review, 'secret') as secret, self.assertRaisesRegex(review.Blocked, 'agy blocked'):
            review.run(Path(temp), 'agy')
        secret.assert_not_called()

    def test_openai_fixed_endpoint_removes_tools_and_storage(self):
        message = {'id': 1, 'path': '/v1/responses', 'beta': '', 'body': base64.b64encode(json.dumps({
            'model': 'fixture-model', 'tools': [{'type': 'shell'}], 'tool_choice': 'auto', 'store': True,
        }).encode()).decode()}
        with patch.object(review, 'request', return_value=(200, 'application/json', b'{}')) as request:
            review.openai(message, 'fictional', 'fixture-model', 1)
            args = request.call_args.args
            self.assertEqual(args[:3], ('api.openai.com', 'POST', '/v1/responses'))
            payload = json.loads(args[4])
            self.assertEqual(payload['tools'], [])
            self.assertEqual(payload['tool_choice'], 'none')
            self.assertFalse(payload['store'])
        for path in ('https://example.invalid/', '/v1/responses?redirect=x', '/v1/files'):
            with patch.object(review, 'request') as request, self.assertRaises(review.Blocked):
                review.openai(dict(message, path=path), 'fictional', 'fixture-model', 1)
            request.assert_not_called()

    def test_openai_rejects_model_mismatch_and_tool_responses(self):
        message = {'id': 1, 'path': '/v1/responses', 'beta': '',
                   'body': base64.b64encode(b'{"model":"fixture-model"}').decode()}
        with patch.object(review, 'request') as request, self.assertRaises(review.Blocked):
            review.openai(message, 'fictional', 'other-model', 1)
        request.assert_not_called()
        with patch.object(review, 'request', return_value=(200, 'application/json',
                b'{"output":[{"type":"function_call"}]}')), self.assertRaises(review.Blocked):
            review.openai(message, 'fictional', 'fixture-model', 1)

    def test_scan_failure_stops_before_agent(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=self.settings()), \
                patch.object(review, 'secret', return_value='fictional'), \
                patch.object(review, 'GitHub', FixtureGitHub), \
                patch.object(review, 'scan', side_effect=review.Blocked('secret scan blocked review')), \
                patch.object(review, 'review') as agent, self.assertRaises(review.Blocked):
            review.run(Path(temp))
        agent.assert_not_called()

    def test_changed_pr_stops_before_agent(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=self.settings()), \
                patch.object(review, 'secret', return_value='fictional'), \
                patch.object(review, 'GitHub', FixtureGitHub), patch.object(review, 'scan'), \
                patch.object(review, 'eligible', side_effect=[('a' * 40, 'b' * 40, True), None]), \
                patch.object(review, 'review') as agent, self.assertRaisesRegex(review.Blocked, 'PR changed'):
            review.run(Path(temp))
        agent.assert_not_called()

    def test_agent_failure_cannot_publish(self):
        settings = self.settings()
        settings['publish_comments'] = True
        with tempfile.TemporaryDirectory() as temp, patch.object(review, 'config', return_value=settings), \
                patch.object(review, 'secret', return_value='fictional'), \
                patch.object(review, 'GitHub', FixtureGitHub), patch.object(review, 'scan'), \
                patch.object(review, 'review', side_effect=review.Blocked('runner failure')), \
                self.assertRaises(review.Blocked):
            review.run(Path(temp))
        self.assertEqual(FixtureGitHub.writes, [])

    def test_config_defaults_to_legacy_claude_and_rejects_unknown_agent(self):
        settings = json.loads((Path(__file__).parents[1] / 'review.example.json').read_text())
        settings.pop('agent', None)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'review.json'
            path.write_text(json.dumps(settings))
            path.chmod(0o600)
            self.assertEqual(review.config(Path(temp))['agent'], 'claude')
            settings['agent'] = 'unknown'
            path.write_text(json.dumps(settings))
            with self.assertRaises(review.Blocked):
                review.config(Path(temp))


if __name__ == '__main__':
    unittest.main()
