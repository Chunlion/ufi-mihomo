"""Mirror only the published F50 component ZIP, keeping both v1 tags intact."""
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import zipfile

import requests

NAME = 'tproxy-yq.zip'
# At the measured ~15 kB/s, the 59 MB component needs about 65 minutes.
GITEE_UPLOAD_SECONDS = 7200


def request(step, method, url, *, timeout=(10, 30), **kwargs):
    # Never log authenticated API URLs, signed upload URLs or response bodies.
    attempts = 3 if method == 'GET' and url.startswith((
        'https://gitee.com/', 'https://api.gitcode.com/', 'https://gitcode.com/',
    )) else 1
    print(step, flush=True)
    for attempt in range(1, attempts + 1):
        try:
            response = requests.request(method, url, timeout=timeout, **kwargs)
        except requests.RequestException as error:
            reason = type(error).__name__
            transient = isinstance(error, (requests.Timeout, requests.ConnectionError))
        else:
            if response.ok:
                return response
            reason = f'HTTP {response.status_code}'
            transient = response.status_code in (502, 503, 504)
        if not transient or attempt == attempts:
            raise RuntimeError(f'{step}: {reason}')
        delay = 5 * attempt
        print(f'{step}: {reason}, retrying in {delay}s (attempt {attempt + 1}/{attempts})', flush=True)
        time.sleep(delay)


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def upload_gitee(files, auth, content):
    form = requests.Request('POST', files, data=auth,
                            files={'file': (NAME, content, 'application/zip')}).prepare()
    print(f'upload ZIP to Gitee ({len(content)} bytes)')
    result = subprocess.run([
        'curl', '--silent', '--show-error', '--fail', '--connect-timeout', '30',
        '--speed-limit', '1024', '--speed-time', '120',
        '--max-time', str(GITEE_UPLOAD_SECONDS), '--output', os.devnull,
        '--write-out', '%{http_code} %{size_upload} bytes in %{time_total}s',
        '-H', 'Content-Type: ' + form.headers['Content-Type'],
        '--data-binary', '@-', files,
    ], input=form.body, stdout=subprocess.PIPE)
    stats = result.stdout.decode()
    if result.returncode or not stats.startswith('2'):
        raise RuntimeError(f'upload ZIP: curl {result.returncode}, HTTP {stats}')
    print('Gitee HTTP', stats)


def list_gitee_attachments(files, auth):
    assets = []
    page = 1
    while True:
        batch = request('list attachments', 'GET', files,
                        params={**auth, 'page': page, 'per_page': 100}).json()
        assets.extend(batch)
        if len(batch) < 100:
            return assets
        page += 1


def sync_gitee(files, auth, assets, data, expected):
    previous = {str(a['id']) for a in assets if a['name'] == NAME}
    try:
        upload_gitee(files, auth, data)
    except RuntimeError as error:
        print(f'{error}; checking Gitee attachments before deciding')
    after = list_gitee_attachments(files, auth)
    new = [a for a in after if a['name'] == NAME and str(a['id']) not in previous]
    if len(new) != 1:
        raise RuntimeError('cannot identify newly uploaded attachment; no old attachment removed')
    asset = files + '/' + str(new[0]['id'])
    if digest(request('verify new attachment', 'GET', asset + '/download', params=auth, timeout=180).content) != expected:
        request('remove corrupt upload', 'DELETE', asset, params=auth)
        raise RuntimeError('new attachment SHA-256 mismatch; removed corrupt upload, old attachment kept')
    for attachment_id in previous:
        request('remove verified superseded ZIP', 'DELETE', files + '/' + attachment_id, params=auth)


def sync_gitcode(api, files, auth, current, data, expected):
    ticket = request('get upload URL', 'GET', api + '/v1/upload_url',
                     params={**auth, 'file_name': NAME}).json()
    try:
        request('upload ZIP', 'PUT', ticket['url'], headers=ticket['headers'], data=data, timeout=900)
    except RuntimeError as error:
        print(f'{error}; checking GitCode attachments before deciding')

    # The public URL is keyed by name, so verify the individual asset before cleanup.
    release = request('verify GitCode attachment', 'GET', api + '/tags/v1', params=auth).json()
    assets = {a['id']: a.get('digest') for a in release['assets'] if a['name'] == NAME}
    if list(assets.values()).count(expected) != 1:
        raise RuntimeError('cannot confirm GitCode attachment SHA-256; no attachment removed')
    if current and current['id'] in assets and assets[current['id']] == current.get('digest'):
        request('remove verified superseded ZIP', 'DELETE', files + '/' + str(current['id']), params=auth)


def sync(site, source):
    token = os.environ['MIRROR_TOKEN']
    if not token:
        raise RuntimeError('missing token')
    auth = {'access_token': token}
    gitcode = site == 'GitCode'
    repo = 'Cuty/tp-yq' if gitcode else 'womye/123'
    host = 'api.gitcode.com' if gitcode else 'gitee.com'
    api = f'https://{host}/api/v5/repos/{repo}/releases'
    public = f'https://{site.lower()}.com/{repo}/releases/download/v1/{NAME}'
    release = request('read v1', 'GET', api + '/tags/v1', params=auth).json()
    files = api + ('/v1' if gitcode else '/' + str(release['id'])) + '/attach_files'
    assets = release['assets'] if gitcode else list_gitee_attachments(files, auth)
    current = next((a for a in assets if a['name'] == NAME), None)
    expected = source['digest']
    if current and current.get('digest') == expected:
        print(site, 'unchanged', expected)
        return
    if current:
        old = request('read existing ZIP', 'GET', public, timeout=180).content
        if digest(old) == expected:
            print(site, 'unchanged', expected)
            return
        if len(old) != current['size'] or not zipfile.is_zipfile(io.BytesIO(old)):
            raise RuntimeError('existing download does not match attachment')

    data = request('download GitHub ZIP', 'GET', source['browser_download_url'], timeout=180).content
    if digest(data) != expected or not zipfile.is_zipfile(io.BytesIO(data)):
        raise RuntimeError('GitHub ZIP verification failed')

    if gitcode and current:
        # One-time recovery for v1: two same-name PUTs left the old asset unchanged.
        previous = 'sha256:7624410ab181d4642af8311a0d5c506deb8ca350fd838b2a6e02683dd0dcdbde'
        if (expected != 'sha256:0534585bb97bc0527fb2807dcbe3dab60a2d089f3bdbe714ca176d0517f81389'
                or current['id'] != 518753 or current.get('digest') != previous
                or digest(old) != previous or sum(a['name'] == NAME for a in assets) != 1):
            raise RuntimeError('unexpected GitCode attachment or backup; nothing removed')
        try:
            request('remove verified previous ZIP', 'DELETE', files + '/518753', params=auth)
            sync_gitcode(api, files, auth, None, data, expected)
        except Exception:
            state = request('check GitCode before restoring', 'GET', api + '/tags/v1', params=auth).json()
            if not any(a['name'] == NAME for a in state['assets']):
                sync_gitcode(api, files, auth, None, old, previous)
                print('Restored verified previous ZIP')
            raise
    elif gitcode:
        sync_gitcode(api, files, auth, current, data, expected)
    else:
        sync_gitee(files, auth, assets, data, expected)
    if digest(request('verify public download', 'GET', public, timeout=180).content) != expected:
        raise RuntimeError('public download SHA-256 mismatch')
    print(site, 'updated and verified', expected)


if __name__ == '__main__':
    with open(sys.argv[1]) as metadata:
        source = json.load(metadata)
    if source['name'] != NAME or not source['digest'].startswith('sha256:'):
        sys.exit('Missing published component ZIP or digest')
    site = sys.argv[2]
    if site not in ('GitCode', 'Gitee'):
        sys.exit('Unknown mirror')
    try:
        sync(site, source)
    except Exception as error:
        sys.exit(f'{site} {error if isinstance(error, RuntimeError) else type(error).__name__}')
