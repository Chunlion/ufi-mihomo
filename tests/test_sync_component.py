import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('sync_component', ROOT / 'scripts' / 'sync_component.py')
SYNC = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(SYNC)


class Reply:
    def __init__(self, *, content=b'', payload=None):
        self.content = content
        self.payload = payload

    def json(self):
        return self.payload


class MirrorSyncTests(unittest.TestCase):
    def test_gitee_timeout_verifies_new_upload_before_removing_old(self):
        previous = [{'id': 11, 'name': SYNC.NAME}]
        after = previous + [{'id': 22, 'name': SYNC.NAME}]
        deleted = []

        def fake_request(step, method, url, **kwargs):
            if step == 'verify new attachment':
                return Reply(content=b'component')
            if method == 'DELETE':
                deleted.append(url)
                return Reply()
            raise AssertionError(f'unexpected request: {step} {method} {url}')

        with patch.object(SYNC, 'upload_gitee', side_effect=RuntimeError('timeout')), \
             patch.object(SYNC, 'list_gitee_attachments', return_value=after), \
             patch.object(SYNC, 'request', side_effect=fake_request):
            SYNC.sync_gitee('https://mirror.test/files', {}, previous, b'component', SYNC.digest(b'component'))

        self.assertEqual(deleted, ['https://mirror.test/files/11'])

    def test_gitee_ambiguous_upload_keeps_all_attachments(self):
        previous = [{'id': 11, 'name': SYNC.NAME}]
        after = previous + [
            {'id': 22, 'name': SYNC.NAME},
            {'id': 33, 'name': SYNC.NAME},
        ]
        with patch.object(SYNC, 'upload_gitee', side_effect=RuntimeError('timeout')), \
             patch.object(SYNC, 'list_gitee_attachments', return_value=after), \
             patch.object(SYNC, 'request') as request:
            with self.assertRaisesRegex(RuntimeError, 'cannot identify newly uploaded attachment'):
                SYNC.sync_gitee('https://mirror.test/files', {}, previous, b'component', SYNC.digest(b'component'))
        request.assert_not_called()

    def test_gitee_corrupt_new_attachment_is_removed_but_old_is_kept(self):
        previous = [{'id': 11, 'name': SYNC.NAME}]
        after = previous + [{'id': 22, 'name': SYNC.NAME}]
        deleted = []

        def fake_request(step, method, url, **kwargs):
            if step == 'verify new attachment':
                return Reply(content=b'corrupt')
            if step == 'remove corrupt upload':
                deleted.append(url)
                return Reply()
            raise AssertionError(f'unexpected request: {step} {method} {url}')

        with patch.object(SYNC, 'upload_gitee', side_effect=RuntimeError('timeout')), \
             patch.object(SYNC, 'list_gitee_attachments', return_value=after), \
             patch.object(SYNC, 'request', side_effect=fake_request):
            with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
                SYNC.sync_gitee('https://mirror.test/files', {}, previous, b'component', SYNC.digest(b'component'))

        self.assertEqual(deleted, ['https://mirror.test/files/22'])

    def test_gitcode_digest_mismatch_keeps_existing_attachment(self):
        deleted = []

        def fake_request(step, method, url, **kwargs):
            if step == 'get upload URL':
                return Reply(payload={'url': 'https://upload.test/ticket', 'headers': {}})
            if step == 'upload ZIP':
                raise RuntimeError('timeout')
            if step == 'verify GitCode attachment':
                return Reply(payload={'assets': [{'id': 'new', 'name': SYNC.NAME, 'digest': 'sha256:wrong'}]})
            if method == 'DELETE':
                deleted.append(url)
                return Reply()
            raise AssertionError(f'unexpected request: {step} {method} {url}')

        with patch.object(SYNC, 'request', side_effect=fake_request):
            with self.assertRaisesRegex(RuntimeError, 'cannot confirm GitCode attachment'):
                SYNC.sync_gitcode(
                    'https://api.gitcode.test/releases',
                    'https://api.gitcode.test/releases/v1/attach_files',
                    {},
                    {'id': 'old', 'digest': 'sha256:old'},
                    b'component',
                    SYNC.digest(b'component'),
                )

        self.assertEqual(deleted, [])


if __name__ == '__main__':
    unittest.main()
