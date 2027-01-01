"""Isolated virtual-host OBS verifier. Never proxy requests or print credential material."""
import base64
import email.utils
import hashlib
import hmac
import os
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit


class Verify(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", **headers):
        print(self.command, status, self.headers.get("Host", "").split(".")[0][:32], flush=True)
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        host = self.headers.get("Host", "")
        bucket, _, endpoint = host.partition(".")
        if bucket not in ("obs-one", "obs-two") or endpoint != "obs.cn-north-4.myhuaweicloud.com":
            return self.reply(400)
        url = urlsplit(self.path)
        key = unquote(url.path)
        query = sorted(parse_qsl(url.query, keep_blank_values=True))
        if key == "/" or any(not v or k not in ("versionId", "response-content-type") for k, v in query):
            return self.reply(400)
        resource = "/" + bucket + key
        if query:
            resource += "?" + "&".join(f"{k}={v}" for k, v in query)
        headers = {k.lower(): v.strip() for k, v in self.headers.items()}
        if any(k.startswith("x-amz-") for k in headers):
            return self.reply(400)
        token = headers.get("x-obs-security-token")
        if token != os.environ.get("OBS_TOKEN") or "authorization" not in headers:
            return self.reply(403)
        if set(k for k in headers if k.startswith("x-obs-")) - {"x-obs-security-token", "x-obs-date"}:
            return self.reply(400)
        date = headers.get("x-obs-date", headers.get("date", ""))
        if not date or abs(email.utils.parsedate_to_datetime(date).timestamp() - time.time()) > 900 or key.endswith("/skew"):
            return self.reply(403, X_Obs_Error_Code="RequestTimeTooSkewed")
        lines = [self.command, headers.get("content-md5", ""), headers.get("content-type", ""),
                 "" if "x-obs-date" in headers else date]
        lines.extend(f"{k}:{headers[k]}" for k in sorted(headers) if k.startswith("x-obs-"))
        lines.append(resource)
        text = "\n".join(lines).encode()
        valid = False
        for slot in ("1", "2"):
            signature = base64.b64encode(hmac.digest(os.environ["OBS_SK"+slot].encode(), text, hashlib.sha1)).decode()
            expected = "OBS " + os.environ["OBS_AK"+slot] + ":" + signature
            if hmac.compare_digest(expected, headers["authorization"]) and not os.path.exists("revoked"+slot):
                valid = True
        if not valid:
            return self.reply(403, X_Obs_Error_Code="SignatureDoesNotMatch")
        if key.endswith("/region"):
            return self.reply(301, X_Obs_Bucket_Region="cn-east-3")
        if key.endswith("/expired"):
            return self.reply(403, X_Obs_Error_Code="ExpiredToken")
        if key.endswith("/missing"):
            return self.reply(404)
        if key.endswith("/redirect"):
            return self.reply(302, Location="https://other.invalid/never")
        if key.endswith("/retry") and bucket == "obs-one":
            return self.reply(503)
        if headers.get("if-none-match") == '"v1"':
            return self.reply(304)
        body = (bucket + key + ":" + dict(query).get("versionId", "latest")).encode()
        meta = dict(ETag='"v1"', Cache_Control="public, max-age=300",
                    Content_Type=dict(query).get("response-content-type", "text/plain"), Accept_Ranges="bytes")
        if "range" in headers:
            if headers["range"] == "bytes=0-2":
                return self.reply(206, body[:3], Content_Range=f"bytes 0-2/{len(body)}", **meta)
            return self.reply(416, Content_Range=f"bytes */{len(body)}")
        self.reply(200, body, **meta)

    do_HEAD = do_GET


if __name__ == "__main__":
    server = ThreadingHTTPServer((os.environ["OBS_BIND"], 443), Verify)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("obs.crt", "obs.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
