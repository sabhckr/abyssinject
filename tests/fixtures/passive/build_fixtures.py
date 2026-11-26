"""Regenerates the synthetic offline capture fixtures in this directory.

All hosts use the reserved ``.example`` / ``.test`` domains; all credentials are
fake. Run: ``python tests/fixtures/passive/build_fixtures.py``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).parent
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.c2lnbmF0dXJlLW5vdC1yZWFs"
PRODUCT = lambda i: json.dumps({"id": i, "name": f"Item {i}", "price": 9.5, "tags": ["a", "b"]})  # noqa: E731
SQL_ERROR = (
    "<html><head><title>Error</title></head><body><h1>Internal error</h1>"
    "<p>You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near ''' LIMIT 1' at line 1</p>"
    "<p>contact admin@shop.example</p></body></html>"
)


def entry(
    i: int,
    method: str,
    url: str,
    status: int,
    body: str,
    *,
    mime: str = "application/json",
    req_headers: list | None = None,
    post: dict | None = None,
    resp_headers: list | None = None,
    ts: str = "2026-11-20T10:00:00.000Z",
    time: float = 40.0,
    wait: float = 30.0,
    b64: bool = False,
) -> dict:
    content: dict = {"size": len(body.encode()), "mimeType": mime, "text": body}
    if b64:
        content["text"] = base64.b64encode(body.encode()).decode()
        content["encoding"] = "base64"
    request: dict = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": req_headers
        or [
            {"name": "Host", "value": url.split("/")[2]},
            {"name": "Cookie", "value": "sessionid=abc123SESSION; theme=dark"},
            {"name": "Authorization", "value": f"Bearer {JWT}"},
            {"name": "User-Agent", "value": "Mozilla/5.0 (fixture)"},
        ],
        "queryString": [],
        "cookies": [],
        "headersSize": -1,
        "bodySize": -1,
    }
    if post is not None:
        request["postData"] = post
    return {
        "startedDateTime": ts,
        "time": time,
        "request": request,
        "response": {
            "status": status,
            "statusText": "OK" if status < 400 else "Error",
            "httpVersion": "HTTP/1.1",
            "headers": resp_headers
            or [
                {"name": "Content-Type", "value": mime},
                {"name": "Server-Timing", "value": 'db;dur=12.5;desc="query", app;dur=3'},
            ],
            "cookies": [],
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        },
        "cache": {},
        "timings": {
            "blocked": 1,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            "send": 0.5,
            "wait": wait,
            "receive": 2,
        },
        "serverIPAddress": "192.0.2.10",
        "connection": str(1000 + i),
    }


def capture_one() -> dict:
    base = "https://shop.example/api/products"
    entries = []
    for n, pid in enumerate(range(10, 18)):
        entries.append(
            entry(
                n,
                "GET",
                f"{base}?id={pid}&view=full",
                200,
                PRODUCT(pid),
                ts=f"2026-11-20T10:00:{n:02d}.000Z",
                time=40 + n,
            )
        )
    entries.append(
        entry(
            8,
            "GET",
            f"{base}?id=18%27&view=full",
            500,
            SQL_ERROR,
            mime="text/html",
            ts="2026-11-20T10:00:09.000Z",
            time=55,
        )
    )
    entries.append(
        entry(
            9,
            "GET",
            f"{base}?id=19&view=full&tag=a&tag=b",
            200,
            PRODUCT(19),
            ts="2026-11-20T10:00:10.000Z",
        )
    )
    entries.append(
        entry(
            10,
            "POST",
            "https://shop.example/login",
            302,
            "",
            mime="text/html",
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "text": "username=alice&password=hunter2&remember=on",
            },
            ts="2026-11-20T10:00:11.000Z",
        )
    )
    for n, uid in enumerate((42, 77, 1234)):
        entries.append(
            entry(
                11 + n,
                "GET",
                f"https://shop.example/api/users/{uid}/orders",
                200,
                json.dumps({"orders": [{"id": uid * 10, "total": 12.0}]}),
                ts=f"2026-11-20T10:00:{12 + n:02d}.000Z",
                b64=True,
            )
        )
    entries.append(
        entry(
            14,
            "POST",
            "https://shop.example/api/search",
            200,
            json.dumps({"results": [], "count": 0}),
            post={
                "mimeType": "application/json",
                "text": json.dumps(
                    {"query": "shoes", "filters": {"size": [42, 43]}, "api_key": "sk_test_fake_123"}
                ),
            },
            ts="2026-11-20T10:00:15.000Z",
        )
    )
    entries.append(
        entry(15, "GET", "wss://shop.example/socket", 101, "", ts="2026-11-20T10:00:16.000Z")
    )
    entries.append(
        entry(
            16,
            "GET",
            "https://cdn.other.example/lib.js",
            200,
            "console.log(1)",
            mime="application/javascript",
            ts="2026-11-20T10:00:17.000Z",
        )
    )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "fixture", "version": "1"},
            "entries": entries,
        }
    }


def capture_two() -> dict:
    base = "https://shop.example/api/products"
    entries = []
    for n, pid in enumerate(range(30, 34)):
        entries.append(
            entry(
                n,
                "GET",
                f"{base}?id={pid}&view=full",
                200,
                PRODUCT(pid),
                ts=f"2026-11-21T09:00:{n:02d}.000Z",
            )
        )
    entries.append(
        entry(
            4,
            "GET",
            f"{base}?id=34%27%29&view=full",
            500,
            SQL_ERROR,
            mime="text/html",
            ts="2026-11-21T09:00:05.000Z",
        )
    )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "fixture", "version": "1"},
            "entries": entries,
        }
    }


def burp_export() -> str:
    def item(path: str, status: int, body: str, ctype: str) -> str:
        req = (
            f"GET {path} HTTP/1.1\r\nHost: shop.example\r\nCookie: sessionid=burpSESSION\r\n\r\n"
        ).encode()
        resp = (
            f"HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}"
        ).encode()
        return (
            f"<item><time>Thu Nov 20 10:00:00 UTC 2026</time>"
            f"<url><![CDATA[https://shop.example{path}]]></url>"
            f'<host ip="192.0.2.10">shop.example</host><port>443</port><protocol>https</protocol>'
            f"<method><![CDATA[GET]]></method><path><![CDATA[{path}]]></path>"
            f'<request base64="true"><![CDATA[{base64.b64encode(req).decode()}]]></request>'
            f"<status>{status}</status><responselength>{len(resp)}</responselength>"
            f"<mimetype>JSON</mimetype>"
            f'<response base64="true"><![CDATA[{base64.b64encode(resp).decode()}]]></response>'
            f"<comment></comment></item>"
        )

    items = [item(f"/api/products?id={i}", 200, PRODUCT(i), "application/json") for i in (50, 51)]
    items.append(item("/api/products?id=52%27", 500, SQL_ERROR, "text/html"))
    return (
        '<?xml version="1.0"?>\n<items burpVersion="2025.1" exportTime="Thu Nov 20 10:00:00 UTC 2026">'
        + "".join(items)
        + "</items>\n"
    )


def zap_messages() -> str:
    return (
        "==== 1 ==========\n"
        "GET https://shop.example/api/products?id=60 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{PRODUCT(60)}\n"
        "==== 2 ==========\n"
        "POST /api/search HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 13\r\n\r\nq=red+shoes&p\r\n"
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"results": []}\n'
    )


def access_log() -> str:
    return (
        "".join(
            f'198.51.100.{i} - - [20/Nov/2026:10:00:{i:02d} +0000] "GET /api/products?id={i} HTTP/1.1" '
            f'200 {500 + i} "-" "Mozilla/5.0" 0.0{40 + i}\n'
            for i in range(1, 6)
        )
        + "garbage line that is not a log entry\n"
    )


def _edge_entry(
    url: str,
    *,
    method: str = "GET",
    headers: list | None = None,
    post: dict | None = None,
    status: object = 200,
    text: object = "ok",
    mime: str = "text/plain",
    encoding: str | None = None,
    ts: object = "2026-11-20T10:00:00Z",
    timings: object = None,
    time: object = 5,
) -> dict:
    content: dict = {"size": 2, "mimeType": mime}
    if text is not None:
        content["text"] = text
    if encoding:
        content["encoding"] = encoding
    request: dict = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/2",
        "headers": headers if headers is not None else [],
        "bodySize": -1,
    }
    if post is not None:
        request["postData"] = post
    return {
        "startedDateTime": ts,
        "time": time,
        "request": request,
        "response": {
            "status": status,
            "statusText": "S",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Content-Type", "value": mime}],
            "content": content,
        },
        "timings": timings if timings is not None else {"wait": 1},
    }


def parity_edge_cases() -> bytes:
    """Edge cases for the Python ⇄ Go conformance test (no real data, no live hosts)."""
    nested = json.dumps(
        {
            "user": {"name": "o'brien -- x", "tags": ["a", 1, -0.0, True, None]},
            "ids": [[1, 2], [3]],
            "ünï": "héllo",
            "n": 1.5e3,
        }
    )
    dup_keys = '{"a": 1, "a": "two", "b": {"c": [1E400, 12345678901234567890123]}}'
    deep = "[" * 200 + "]" * 200
    many = "&".join(f"p{i}={i}" for i in range(1005))
    multipart = (
        "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello 'world'\r\n"
        '--XyZ\r\nContent-Disposition: form-data; name="upload"; filename="a.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n\x00\x01binary\r\n"
        "--XyZ\r\nContent-Type: text/plain\r\n\r\nunnamed\r\n"
        "--XyZ\r\nno separator here\r\n"
        '--XyZ\nContent-Disposition: form-data; NAME="password"\n\nhunter2\n'
        "--XyZ--\r\n"
    )
    values = [
        "TRUE",
        "-12",
        "1.5",
        "123e4567-e89b-12d3-a456-426614174000",
        "2026-01-01",
        "2026-01-01 10:00",
        "a@b.example",
        "HTTP://x.example/y",
        '{"a":1}',
        "[1,2",
        "deadbeef",
        "QUJDRA==",
        "/etc/passwd",
        "abc",
        "a_b.c-d",
        "x\x01y",
        "héllo",
        "z" * 300,
        "007",
        "-3.5",
        "&amp;",
        "\\u0041",
        "4111 1111 1111 1111",
        "",
        "a;b(c)",
    ]
    form = (
        "&".join(f"v{i}={quote(v)}" for i, v in enumerate(values))
        + "&&noeq&pw=%2527x&card=4111111111111111"
    )
    timing_hdr = ", ".join(f"m{i};dur={i}.5" for i in range(40))
    sql = (
        "Grüße — ünïcödé prefix " * 6
        + "ORA-00933: SQL command not properly ended "
        + "at com.shop.Dao.find(Dao.java:42) "
        + "suffix ü " * 20
    )
    entries: list = [
        _edge_entry(
            "https://shop.example/api/items",
            method="POST",
            headers=[{"name": "Content-Type", "value": "application/json; charset=utf-8"}],
            post={"mimeType": "application/json", "text": nested},
        ),
        _edge_entry(
            "https://shop.example/api/dup",
            method="POST",
            post={"mimeType": "application/json", "text": dup_keys},
        ),
        _edge_entry(
            "https://shop.example/api/deep",
            method="POST",
            post={"mimeType": "application/json", "text": deep},
        ),
        _edge_entry(
            "https://shop.example/api/bad-json",
            method="PUT",
            post={"mimeType": "application/json", "text": '{"a": NaN}'},
        ),
        _edge_entry(
            "https://shop.example/form",
            method="post",
            post={"mimeType": "application/x-www-form-urlencoded", "text": form},
        ),
        _edge_entry("https://shop.example/many?" + many),
        _edge_entry(
            "https://shop.example/upload",
            method="POST",
            post={"mimeType": 'multipart/form-data; boundary="XyZ"', "text": multipart},
        ),
        _edge_entry(
            "https://shop.example/upload2",
            method="POST",
            post={"mimeType": "multipart/form-data", "text": "x"},
        ),
        _edge_entry(
            "https://shop.example/params-only",
            method="POST",
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "q%20x", "value": "a+b"}, {"name": 1, "value": "x"}],
            },
        ),
        _edge_entry(
            "HTTPS://user:pw@SHOP.Example.:8443/a/42/123e4567-e89b-12d3-a456-426614174000/"
            "deadbeef00/2026-01-01/a%40b.example/QUJDRA==/x?y=1#frag"
        ),
        _edge_entry("http://[2001:db8::1]:8080/v6?x=%25252F"),
        _edge_entry("http://\u0130stanbul.example/"),
        _edge_entry("ftp://files.example/x"),
        _edge_entry("ws://shop.example/socket"),
        _edge_entry("no-scheme.example/path"),
        _edge_entry("http://shop.example:70000/"),
        _edge_entry("http://[2001:db8::1/"),
        _edge_entry("http://shop.example:12x/"),
        _edge_entry("https://shop.example/m", method=" get\x1c "),
        _edge_entry("https://shop.example/m", method="stre\u00df"),
        _edge_entry("https://shop.example/m", method="G E T"),
        5,
        {"response": {}},
        {"request": {"method": 7, "url": "https://shop.example/"}},
        {"request": {"method": "GET"}},
        _edge_entry(
            "https://shop.example/b64",
            text=base64.b64encode(b'{"ok": 1}').decode(),
            encoding="base64",
            mime="application/json",
        ),
        _edge_entry("https://shop.example/b64bad", text="QQ=", encoding="base64"),
        _edge_entry("https://shop.example/b64pad", text="QUI=", encoding="base64"),
        _edge_entry("https://shop.example/b64pad2", text="QUJDRA", encoding="base64"),
        _edge_entry("https://shop.example/b64ws", text="QUJD\nRA==", encoding="base64"),
        _edge_entry(
            "https://shop.example/bin",
            text=base64.b64encode(b"\x00\x01\x02").decode(),
            encoding="base64",
            mime="application/octet-stream",
        ),
        _edge_entry(
            "https://shop.example/badutf8",
            text=base64.b64encode(b"abc\xff\xfe def").decode(),
            encoding="base64",
        ),
        _edge_entry(
            "https://shop.example/xml",
            mime="application/xml",
            text='<?xml version="1.0"?><r><a x="1"/><b><c>1</c><c>2</c></b></r>',
        ),
        _edge_entry(
            "https://shop.example/html",
            mime="text/html",
            text="<!DOCTYPE html><HTML><head><TITLE> Login  </title><meta charset=utf-8>"
            "</head><body><div><br><p>x</span></p></div><img src=a /></body></html>",
        ),
        _edge_entry("https://shop.example/sqlerr", mime="text/plain", text=sql),
        _edge_entry("https://shop.example/text", text="line 1\r\nline 22 abc\n\nLast 333"),
        _edge_entry("https://shop.example/empty", text=""),
        _edge_entry("https://shop.example/notext", text=None),
        _edge_entry(
            "https://shop.example/json-in-text", mime="text/plain", text=' [1, {"a": null}]'
        ),
        _edge_entry("https://shop.example/deep-resp", mime="application/json", text=deep),
        _edge_entry("https://shop.example/ts1", ts="2026-02-30T00:00:00Z"),
        _edge_entry("https://shop.example/ts2", ts="2026-01-01T00:00:00+05:75"),
        _edge_entry("https://shop.example/ts3", ts="0001-01-01T00:00:00+01:00"),
        _edge_entry("https://shop.example/ts4", ts=" 2026-01-01T10:00:00.1234567891Z "),
        _edge_entry("https://shop.example/ts5", ts="2026-01-01T10:00:00+2400"),
        _edge_entry("https://shop.example/ts6", ts="2026-01-01T10:00:00.5-0130"),
        _edge_entry("https://shop.example/ts7", ts=12),
        _edge_entry("https://shop.example/ts8", ts=""),
        _edge_entry("https://shop.example/st1", status=10**30),
        _edge_entry("https://shop.example/st2", status="200"),
        _edge_entry("https://shop.example/st3", status=1000),
        _edge_entry("https://shop.example/st4", status=-5),
        _edge_entry("https://shop.example/st5", status=200.0),
        _edge_entry(
            "https://shop.example/tm",
            time=-1,
            timings={
                "blocked": -1,
                "dns": 1e308,
                "connect": 10**400,
                "ssl": True,
                "send": "3",
                "wait": 0,
                "receive": 2.25,
            },
        ),
        _edge_entry(
            "https://shop.example/hdr",
            headers=[
                {"name": "Server-Timing", "value": timing_hdr},
                {"name": "X-" + "h" * 300, "value": "v"},
                {"name": "Authorization", "value": "Basic dXNlcjpwYXNz"},
                {
                    "name": "Cookie",
                    "value": "theme=dark; ; novalue; JSESSIONID=  abc  ; csrftoken=zz",
                },
                {"name": "X-Api-Key", "value": "AKIAABCDEFGHIJKLMNOP"},
                {
                    "name": "X-Trace",
                    "value": "token=abc123 and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
                },
                "not-a-dict",
                {"name": "X-Missing-Value"},
            ],
        ),
        _edge_entry(
            "https://shop.example/auth-only",
            headers=[{"name": "authorization", "value": "Bearer abc.def"}],
        ),
        _edge_entry("https://shop.example/INVALIDBYTE/x?q=INVALIDBYTE"),
        # Hosts a browser would read differently: both ingesters skip them (invalid_url).
        _edge_entry("https://evil.test\\@shop.example/backslash-userinfo"),
        _edge_entry("https://evil.test\\.shop.example/backslash-host"),
        _edge_entry("https://evil.test%40shop.example/percent-host"),
        _edge_entry("https://shop.example\t/tab-host"),
        _edge_entry("http://[::1%25en0]/zone-id"),
        _edge_entry("https://SHOP.Example./ok-host"),
        _edge_entry("https://b\u00fccher.example/idn-host"),
        # Lone UTF-16 surrogates escaped in JSON (json.dumps writes them as \\udXXX);
        # both ingesters must turn each into U+FFFD. The emoji is a valid pair.
        _edge_entry(
            "https://shop.example/surrogate?q=\ud800x&e=\U0001f600",
            headers=[{"name": "X-S\udc00", "value": "a\ud83db"}],
            mime="text/\udfff",
            text="body \ud800",
        ),
    ]
    resp_timing = _edge_entry("https://shop.example/srv")
    resp_timing["response"]["headers"].append(
        {
            "name": "Server-Timing",
            "value": 'db;dur=1e3;desc="token=abc123", ;dur=1, app;desc=plain;dur=2',
        }
    )
    entries.append(resp_timing)
    # Integers beyond int64 (one longer than Python's 4300-digit conversion limit) are
    # read as missing values by both ingesters; they must not reject the document.
    huge = _edge_entry("https://shop.example/huge-sizes")
    huge["request"]["bodySize"] = -987654321
    huge["response"]["bodySize"] = -987654322
    huge["response"]["status"] = -987654323
    entries.append(huge)
    doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "fixture", "version": "1"},
            "entries": entries,
        }
    }
    raw = json.dumps(doc, indent=1).encode()
    raw = raw.replace(b"-987654321", b"9" * 5000).replace(b"-987654322", str(2**64).encode())
    raw = raw.replace(b"-987654323", b"200" + b"0" * 30)
    return b"\xef\xbb\xbf" + raw.replace(b"INVALIDBYTE", b"\xff\xfe")


def main() -> None:
    (HERE / "shop_capture_1.har").write_text(json.dumps(capture_one(), indent=1) + "\n")
    (HERE / "shop_capture_2.har").write_text(json.dumps(capture_two(), indent=1) + "\n")
    (HERE / "parity_edge_cases.har").write_bytes(parity_edge_cases())
    (HERE / "burp_export.xml").write_text(burp_export())
    (HERE / "zap_messages.txt").write_text(zap_messages())
    (HERE / "access.log").write_text(access_log())


if __name__ == "__main__":
    main()
