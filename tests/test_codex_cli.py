"""Opt-in real Codex CLI protocol check, with fictional data and local fake inference only."""
import base64
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get('VEMI_CODEX_BIN') and os.environ.get('VEMI_NODE_BIN'),
                     'set VEMI_CODEX_BIN and VEMI_NODE_BIN for real CLI protocol smoke test')
class CodexCLITest(unittest.TestCase):
    def test_real_cli_bridge_with_fake_inference(self):
        with tempfile.TemporaryDirectory(prefix='vemi-cli-fixture-') as temp:
            root = Path(temp)
            (root / 'head').mkdir()
            (root / 'before').mkdir()
            (root / 'head/math.py').write_text('def divide(a, b):\n    return a * b\n')
            (root / 'head/context.py').write_text('FIXTURE_CONTEXT = 42\n')
            (root / 'changes.json').write_text(json.dumps([
                {'id': 1, 'path': 'math.py', 'before': False, 'head': True}]))
            env = {'PATH': '/usr/bin:/bin', 'HOME': temp, 'TMPDIR': temp,
                   'VEMI_SNAPSHOT': temp, 'VEMI_CODEX_BIN': os.environ['VEMI_CODEX_BIN']}
            runner = Path(__file__).parents[1] / 'runner/codex.cjs'
            process = subprocess.Popen([os.environ['VEMI_NODE_BIN'], str(runner), 'fixture-model'],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=env, start_new_session=True)
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            try:
                self.assertTrue(selector.select(30), 'CLI did not request local fake inference')
                line = process.stdout.readline()
                if not line:
                    self.fail("runner exited before inference")
                message = json.loads(line)
                self.assertEqual(message['path'], '/v1/responses')
                request = json.loads(base64.b64decode(message['body']))
                self.assertEqual(request['model'], 'fixture-model')
                self.assertIn('FIXTURE_CONTEXT', json.dumps(request))
                result = {'verdict': 'clean', 'findings': []}
                text = json.dumps(result)
                item = {'id': 'msg_fixture', 'type': 'message', 'role': 'assistant',
                        'status': 'completed', 'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}
                response = {'id': 'resp_fixture', 'object': 'response', 'created_at': 1,
                            'status': 'completed', 'model': 'fixture-model', 'output': [item],
                            'usage': {'input_tokens': 1, 'output_tokens': 1, 'total_tokens': 2}}
                events = [
                    {'type': 'response.created', 'response': dict(response, status='in_progress', output=[])},
                    {'type': 'response.output_item.added', 'output_index': 0,
                     'item': dict(item, status='in_progress', content=[])},
                    {'type': 'response.output_text.delta', 'item_id': 'msg_fixture',
                     'output_index': 0, 'content_index': 0, 'delta': text},
                    {'type': 'response.output_item.done', 'output_index': 0, 'item': item},
                    {'type': 'response.completed', 'response': response},
                ]
                data = ''.join('event: ' + e['type'] + '\ndata: ' + json.dumps(e) + '\n\n' for e in events)
                reply = {'id': message['id'], 'status': 200, 'type': 'text/event-stream',
                         'body': base64.b64encode(data.encode()).decode()}
                process.stdin.write(json.dumps(reply).encode() + b'\n')
                process.stdin.flush()
                self.assertTrue(selector.select(30), 'CLI did not finish fake inference')
                final = process.stdout.readline()
                self.assertTrue(final, 'runner exited without result')
                self.assertEqual(json.loads(final), {'result': result})
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                selector.close()
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                process.stdin.close()
                process.stdout.close()
                process.stderr.close()
