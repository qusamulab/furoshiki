import re
from http.client import HTTPConnection
from threading import Thread

from furoshiki.scan import ScanOptions
from furoshiki.web import create_server

from helpers import PE_FIXTURES


def test_upload_only_accepts_local_page(tmp_path):
    options = ScanOptions(cache_dir=tmp_path)
    with create_server(0, options, "ja") as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            host = f"127.0.0.1:{server.server_port}"

            def request(method, path, body=None, **headers):
                conn = HTTPConnection(host, timeout=5)
                try:
                    conn.request(method, path, body=body, headers=headers)
                    response = conn.getresponse()
                    return response.status, response.read().decode()
                finally:
                    conn.close()

            status, page = request("GET", "/")
            assert status == 200 and 'lang="ja"' in page
            token = re.search(r'<script nonce="([^"]+)"', page)[1]
            assert request("GET", "/README.md")[0] == 404
            assert request("GET", "/", Host="example.org")[0] == 404
            headers = {"X-Furoshiki": token, "X-Language": "ja", "X-Filename": "%3Cb%3E.exe"}
            data = (PE_FIXTURES / "cli-64.exe").read_bytes()
            assert request("POST", "/scan", data, **headers)[0] == 403
            headers["Origin"] = "http://" + host
            assert request("POST", "/scan", b"", **headers)[0] == 413
            assert request("POST", "/scan", b"unknown", **headers)[0] == 422
            status, report = request("POST", "/scan", data, **headers)
            assert status == 200 and "異常なし" in report and "&lt;b&gt;.exe" in report
            assert not list(tmp_path.iterdir())
        finally:
            server.shutdown()
            thread.join()
