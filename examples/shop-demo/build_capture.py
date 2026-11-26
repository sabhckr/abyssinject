"""Regenerate capture.har for the shop-demo example (deterministic; standard library only).

    python3 -I build_capture.py

The capture is synthetic: every host is under the reserved ``.example`` domain and
every credential-looking value is a placeholder. It records traffic a tester's
browser could have produced while using a small shop: product searches, product
pages, an order listing, a login and some third-party assets. Nothing here was
sent anywhere; AbyssInject only reads the file.
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
START = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)
WORDS = ["lamp", "chair", "desk", "mug", "pen", "shelf", "rug", "clock", "vase", "frame"]
MYSQL_ERROR = (
    "<html><head><title>500 Internal Server Error</title></head><body><h1>Error</h1>"
    "<p>You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near 'reilly%'' at line 1</p>"
    "</body></html>"
)
SESSION = "demo-session-placeholder-0000"  # redacted at import (cookie)


def entry(
    i: int,
    url: str,
    *,
    status: int = 200,
    body: str = "",
    mime: str = "application/json",
    method: str = "GET",
    wait: float = 40.0,
    post: dict[str, str] | None = None,
) -> dict[str, object]:
    request: dict[str, object] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": [
            {"name": "Host", "value": url.split("/")[2]},
            {"name": "User-Agent", "value": "Mozilla/5.0 (demo)"},
            {"name": "Cookie", "value": f"session={SESSION}"},
        ],
        "queryString": [],
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(post["text"]) if post else 0,
    }
    if post:
        request["postData"] = post
    return {
        "startedDateTime": (START + timedelta(seconds=7 * i)).isoformat().replace("+00:00", "Z"),
        "time": round(wait + 3.0, 3),
        "request": request,
        "response": {
            "status": status,
            "statusText": "OK" if status == 200 else "Internal Server Error",
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": mime}],
            "cookies": [],
            "content": {"size": len(body.encode()), "mimeType": mime, "text": body},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(body.encode()),
        },
        "cache": {},
        "timings": {"send": 1.0, "wait": round(wait, 3), "receive": 2.0},
    }


def build() -> dict[str, object]:
    rng = random.Random(20261120)
    entries = []
    i = 0
    for n in range(36):
        word = WORDS[n % len(WORDS)] + ("s" if n % 3 == 0 else "")
        items = [{"id": 100 + k, "name": f"{word} {k}"} for k in range(rng.randint(0, 6))]
        entries.append(
            entry(
                i,
                f"https://shop.example/products/search?q={word}",
                body=json.dumps({"items": items}),
                wait=rng.gauss(42, 4),
            )
        )
        i += 1
    entries.append(
        entry(
            i,
            "https://shop.example/products/search?q=o%27reilly",
            status=500,
            body=MYSQL_ERROR,
            mime="text/html",
            wait=55.0,
        )
    )
    i += 1
    for n in range(24):
        pid = 100 + n
        entries.append(
            entry(
                i,
                f"https://shop.example/products/{pid}",
                body=json.dumps({"id": pid, "name": f"item {pid}", "price": 10 + n}),
                wait=rng.gauss(30, 3),
            )
        )
        i += 1
    for n in range(16):
        sort = ["id", "total", "created", "id"][n % 4]
        entries.append(
            entry(
                i,
                f"https://shop.example/orders?sort={sort}",
                body=json.dumps({"orders": [{"id": k, "total": 9.5 * k} for k in range(1, 4)]}),
                wait=rng.gauss(60, 6),
            )
        )
        i += 1
    entries.append(
        entry(
            i,
            "https://shop.example/login",
            method="POST",
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "text": "user=demo&password=placeholder-not-a-real-password",
            },
            body='{"ok": true}',
        )
    )
    i += 1
    for n in range(4):
        entries.append(
            entry(
                i,
                f"https://cdn.partner.example/assets/app.{n}.js",
                body="console.log('asset');",
                mime="application/javascript",
                wait=8.0,
            )
        )
        i += 1
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "abyssinject-example", "version": "1"},
            "pages": [],
            "entries": entries,
        }
    }


if __name__ == "__main__":
    (HERE / "capture.har").write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8")
