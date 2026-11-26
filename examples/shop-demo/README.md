# Example: shop-demo (offline dataset)

A small, fully synthetic dataset for trying AbyssInject end to end without any
network access, AI or cloud service. Everything is under the reserved `.example`
domain; every credential-looking value is a placeholder.

| File | What it is |
|---|---|
| `capture.har` | 82 captured exchanges: product searches, product pages, an order list, a login, and 4 third-party assets. One search (`q=o'reilly`) returned a MySQL error page. |
| `source/shop/` | The shop's Python handlers: two queries built from request input, one parameterized query. |
| `build_capture.py` | Regenerates `capture.har` byte for byte (`python3 -I build_capture.py`). |
| `expected.json` | The stable results below, checked by `tests/integration/test_examples.py`. |

## Walkthrough

Run from this directory, using a throwaway workspace:

```bash
export ABYSS_WORKSPACE="$PWD/.abyss-demo"
```

```bash
abyss init
```

Declare what is in scope. Only `shop.example` is; the CDN host stays `unknown` and is
not analysed:

```bash
abyss policy scope add --program shop --host shop.example
```

Import and analyse the capture and the source in one job (passive import, source
import, passive analysis, taint analysis, timing statistics, evidence verification,
correlation). No request is sent anywhere:

```bash
abyss analysis run --capture capture.har --source source
```

Look at what each engine found:

```bash
abyss source findings --all
```

```bash
abyss passive anomalies
```

```bash
abyss review queue
```

What you should see:

* `shop/db.py:7` (`search_products`): **UNSANITIZED_FLOW**. `request.args.get("q")`
  reaches `cursor.execute` through string concatenation.
* `shop/db.py:21` (`list_orders`): **UNSANITIZED_FLOW**. The `sort` parameter is
  formatted into `ORDER BY`.
* `shop/db.py:14` (`product_by_id`): **NO_PATH_FOUND**. The value is a bound
  parameter.
* `GET /products/search`, parameter `query:q`: a `database_error_fragment`
  anomaly classified **CANDIDATE**, not confirmed. A database error string alone is
  never evidence of SQL injection.
* The anomaly and the `search_products` flow share a correlation group. That raises
  the pair's priority in the review queue; it does not confirm anything.
* The timing statistics report `NO_SIGNAL` or `INSUFFICIENT_DATA`. This capture has
  too few samples per endpoint for a timing conclusion, and the report says so.

Only a person can confirm a finding. For example:

```bash
abyss review decide <srcfind_id> --status CONFIRMED --rationale "search term reaches the query by concatenation; the error page shows it breaks the SQL"
```

Write a reproducible report: the same workspace state gives byte-identical files.

```bash
abyss report generate --out report
```

```bash
abyss report verify report/report.json
```

Check the installation and the workspace:

```bash
abyss doctor
```

The session cookie (`demo-session-placeholder-0000`) and the login password are
redacted at import. They appear in no table, report or command output; only the
original capture in the private evidence store holds them.

## Clean up

```bash
rm -rf .abyss-demo report
```
