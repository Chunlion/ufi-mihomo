"""Mirror only the published F50 component ZIP, keeping both v1 tags intact."""
import hashlib
import io
import json
import os
import sys
import zipfile

import requests

NAME = 'tproxy-yq.zip'


def request(step, method, url, **kwargs):
    # Never log authenticated API URLs, signed upload URLs or response bodies.
    try:
        response = requests.request(method, url, timeout=180, **kwargs)
    except requests.RequestException as error:
        raise RuntimeError(f'{step}: {type(error).__name__}') from None
    if not response.ok:
        raise RuntimeError(f'{step}: HTTP {response.status_code}')
    return response


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def sync(site, source):
    token = os.environ[site.upper() + '_TOKEN']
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
    assets = release['assets'] if gitcode else request('list attachments', 'GET', files, params=auth).json()
    current = next((a for a in assets if a['name'] == NAME), None)
    expected = source['digest']
    if current and current.get('digest') == expected:
        print(site, 'unchanged', expected)
        return
    if current:
        old = request('read existing ZIP', 'GET', public).content
        if digest(old) == expected:
            print(site, 'unchanged', expected)
            return
        if len(old) != current['size'] or not zipfile.is_zipfile(io.BytesIO(old)):
            raise RuntimeError('existing download does not match attachment')

    data = request('download GitHub ZIP', 'GET', source['browser_download_url']).content
    if digest(data) != expected or not zipfile.is_zipfile(io.BytesIO(data)):
        raise RuntimeError('GitHub ZIP verification failed')

    def upload(content):
        if gitcode:
            ticket = request('get upload URL', 'GET', api + '/v1/upload_url',
                             params={**auth, 'file_name': NAME}).json()
            request('upload ZIP', 'PUT', ticket['url'], headers=ticket['headers'], data=content)
        else:
            request('upload ZIP', 'POST', files, data=auth,
                    files={'file': (NAME, content, 'application/zip')})

    if current:
        request('remove previous ZIP', 'DELETE', files + '/' + str(current['id']), params=auth)
    try:
        upload(data)
    except Exception:
        if current:
            print(site, 'upload failed, restoring previous ZIP')
            upload(old)
        raise
    if digest(request('verify public download', 'GET', public).content) != expected:
        raise RuntimeError('public download SHA-256 mismatch')
    print(site, 'updated and verified', expected)


if __name__ == '__main__':
    with open(sys.argv[1]) as metadata:
        source = json.load(metadata)
    if source['name'] != NAME or not source['digest'].startswith('sha256:'):
        sys.exit('Missing published component ZIP or digest')
    failed = False
    for site in ('GitCode', 'Gitee'):
        try:
            sync(site, source)
        except Exception as error:
            print(f'::error::{site} {error if isinstance(error, RuntimeError) else type(error).__name__}')
            failed = True
    sys.exit(failed)
