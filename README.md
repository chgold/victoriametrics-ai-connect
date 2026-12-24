# VictoriaMetrics AI Connect (2.0.0)

Servio sidecar that lets an AI agent (goldnat, Claude, ChatGPT ...) **read** a self-hosted [VictoriaMetrics](https://github.com/VictoriaMetrics/VictoriaMetrics) (single-node, v1.159.0) through its Prometheus-compatible HTTP API (`/api/v1`).
Free core = **13 read-only tools** (`victoriametrics.*`): server info, my profile (limits and hide-list counts), storage stats, instant query, range query, series, label names, label values, jobs, targets, metric search, top metrics by series (cardinality) and metric metadata. Queries are PromQL or MetricsQL.
Importing samples, deleting series, snapshots, export, reload and every other change belong to the Pro package (user confirmation needed there). There is no write path in this client.

## Security
- Inbound: OAuth 2 + PKCE and a scope check (servio-sidecar-kit 1.2.0), per-user rate limit, binds `127.0.0.1` (put a TLS reverse proxy in front).
- Upstream: **GET only**, 8 allow-listed paths, final URL re-checked, redirects refused, answers size-capped. The optional login is kept in memory and sent only as the Basic header to `VICTORIAMETRICS_URL`. No tool takes a URL, so there is no outbound fetch of caller-supplied addresses.
- **Isolation (verified live): VictoriaMetrics has no roles.** The login can query every series, also inside aggregates. There is no `/api/v1/parse_query` either, so a query rewrite cannot be verified (and is unsafe in MetricsQL: `or` filter groups, WITH templates, `label_set`). The sidecar enforces an operator hide-list with the server's own filter:
  - `VICTORIAMETRICS_HIDDEN_JOBS=a,b` - series, targets and metadata of these jobs are invisible. VictoriaMetrics' own pool metric `vm_promscrape_scrape_pool_targets{scrape_job=...}` names every job; that label is covered too.
  - `VICTORIAMETRICS_HIDDEN_PAIRS=team=finance` - series carrying the label value are invisible.
  - `VICTORIAMETRICS_HIDDEN_LABELS=customer_email` - the label's values are removed from every answer and queries that mention the name (also as `"customer\x5femail"`) are refused.
  - Every data call carries ONE `extra_filters[]={job!="a",scrape_job!="a",team!="finance"}` that VictoriaMetrics applies to every selector of the expanded query. The caller cannot send or change it (`extra_filters`, `extra_label`, `timeout`, `limit` are not parameters). A **canary** proves at start and every 5 minutes that the server really honours the filter (an old build would silently ignore it); if not, every call is refused (`hide_list_error`). Results are filtered and stripped again.
  - Refused (422): WITH templates, string concatenation, range selectors in odd forms (`[5i]`, variables), queries over 600 tokens.
  - Built in: the `flag` metric (command line flags and paths) is hidden and the `path` label (data directory) is removed from the disk metrics.
- **Cost caps** (operator tunable): window 24 h (`VICTORIAMETRICS_MAX_RANGE_HOURS`), step 15 s (`VICTORIAMETRICS_MIN_STEP_SECONDS`), 1000 points per series (`VICTORIAMETRICS_MAX_POINTS`), 200 series (`VICTORIAMETRICS_MAX_SERIES`), query timeout 10 s (`VICTORIAMETRICS_QUERY_TIMEOUT_SECONDS`), range selectors / subqueries longer than the window refused.
- Never returned: `/api/v1/export` (raw samples of any series), `/api/v1/admin/tsdb/delete_series`, `/snapshot/*`, `/-/reload`, `/api/v1/import*`, `/flags`, `/metrics`, `/api/v1/status/tsdb` (ignores the filter without `match[]`), `active_queries` / `top_queries` (queries of other users), `/api/v1/series/count`, scrape URLs, discovered labels, vmui.
- Give the sidecar its own login if VictoriaMetrics runs with `-httpAuth.*` (rotate it independently).

## Run
```
VICTORIAMETRICS_URL=http://127.0.0.1:8428 [VICTORIAMETRICS_USERNAME=service VICTORIAMETRICS_PASSWORD=...] [VICTORIAMETRICS_HIDDEN_JOBS=payroll VICTORIAMETRICS_HIDDEN_PAIRS=team=finance VICTORIAMETRICS_HIDDEN_LABELS=customer_email] SERVIO_PUBLIC_URL=https://your-host/sidecars/victoriametrics-ai-connect SERVIO_USERS_FILE=users.json node src/index.js
```
Listens on `127.0.0.1:3284`. `npm test` runs the unit tests against a fake VictoriaMetrics. v1 env names (`VICTORIAMETRICS_BASE_URL`; `VM_USER` / `VM_PASSWORD` are no longer read) - use `VICTORIAMETRICS_USERNAME` / `_PASSWORD`.
