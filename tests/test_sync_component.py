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

    def test_request_retries_transient_http_error_and_hides_token(self):
        import io
        import urllib.error

        class FakeRaw:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def getcode(self):
                return 200

            def read(self):
                return b'{"ok":true}'

        seen_urls = []

        def fake_urlopen(req, timeout=None):
            seen_urls.append((req.full_url, req.get_method(), timeout))
            if len(seen_urls) == 1:
                raise urllib.error.HTTPError(req.full_url, 503, 'Service Unavailable', {}, io.BytesIO(b'secret-body'))
            return FakeRaw()

        with patch.object(SYNC.urllib.request, 'urlopen', side_effect=fake_urlopen), \
             patch.object(SYNC.time, 'sleep') as sleep:
            res = SYNC.request('read v1', 'GET', 'https://gitee.com/api/v5/test',
                               params={'access_token': 'top-secret', 'page': 1}, timeout=(10, 45))

        self.assertEqual(res.json(), {'ok': True})
        self.assertEqual(len(seen_urls), 2)
        self.assertIn('access_token=top-secret', seen_urls[0][0])
        self.assertEqual(seen_urls[0][2], 45)
        sleep.assert_called_once_with(5)

    def test_request_error_never_leaks_authenticated_url(self):
        import io
        import urllib.error

        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 401, 'Unauthorized', {}, io.BytesIO(b'invalid token'))

        with patch.object(SYNC.urllib.request, 'urlopen', side_effect=fake_urlopen):
            with self.assertRaises(RuntimeError) as ctx:
                SYNC.request('read v1', 'GET', 'https://gitee.com/api/v5/test',
                             params={'access_token': 'secret-token-value'})

        self.assertEqual(str(ctx.exception), 'read v1: HTTP 401')
        self.assertNotIn('secret-token-value', str(ctx.exception))

    def test_build_multipart_form_encodes_fields_and_binary_payload(self):
        payload = b'PK\x03\x04binary-zip\r\n\x00'
        content_type, body = SYNC.build_multipart_form({'access_token': 'tok'}, 'file', SYNC.NAME, payload)
        self.assertTrue(content_type.startswith('multipart/form-data; boundary=----TproxyF50'))
        boundary = content_type.split('boundary=', 1)[1].encode('ascii')
        self.assertIn(b'name="access_token"\r\n\r\ntok\r\n', body)
        self.assertIn(b'name="file"; filename="tproxy-yq.zip"\r\nContent-Type: application/zip\r\n\r\n' + payload, body)
        self.assertTrue(body.endswith(b'\r\n--' + boundary + b'--\r\n'))


if __name__ == '__main__':
    unittest.main()
