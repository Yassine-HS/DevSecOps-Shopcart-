# Incident Response: Replayed SQL Injection (incident-0002)

## Summary

A single client sent four search requests to `/api/products`, tagged with request ID `incident-0002`. One was a normal search (control). Three contained SQL injection payloads. The hardened app detected all three, did not execute any of them, and kept the product data intact.

## Timeline (from pod logs)

| Time (UTC) | Event | Detail |
|---|---|---|
| 17:24:12.176 | request, status 200 | `mouse`, control, no alert |
| 17:24:12.179 | sqli_suspected | `' OR 1=1 --`, rules: quote, comment, boolean_tautology |
| 17:24:12.183 | sqli_suspected | `' UNION SELECT id,email,role,0 FROM users --`, rules: quote, comment, union_select |
| 17:24:12.188 | sqli_suspected | `'; DROP TABLE users; --`, rules: quote, comment, stacked_query |

## Phases

**Detect.** Three alerts arrived within 13 ms from one request ID and one source address. The normal control request produced no alert, so the rules are not firing on every request. Detection is pattern-based and only writes to the log. It does not block.

**Contain.** The injected input reached the application but was passed to PostgreSQL as a bound parameter, so it was treated as a search string and never run as SQL. Each attack request returned status 200 with no injected rows. Containment came from the parameterized query, not from an active response. A production response would also block or rate-limit the source after repeated alerts. This is not implemented in the lab.

**Eradicate.** The root cause is string concatenation in the vulnerable commit (flaw 1). The hardened commit replaces it with a `$1` placeholder. Verified: the same payload returns all four products on the vulnerable app (port 3001) and zero rows on the hardened app (port 3000), with a positive control returning one row.

**Recover.** After the replay, `/api/products` still returns all four products (Wireless Mouse, Mechanical Keyboard, USB-C Hub, 27in Monitor). No restore was needed. The database uses emptyDir, so this check only covers live data, and a pod recreation would reset it.

## Lessons and limitations

- The `quote` rule matches ordinary searches such as "men's watch". Expect false positives, and tune the rules or move detection to a web application firewall.
- Alerts are written to stdout only. Nobody is notified, so a person must read the logs. Production needs an alert route.
- Logs live only in the pod. They are lost when the pod is recreated. Production would ship them to a central store such as Loki or Elasticsearch.
- The `input` field logs what was typed, truncated to 100 characters. This is what makes the incident traceable, but it is a privacy trade-off.
- Health-check requests fill the log every five seconds. Filtering them belongs in the log pipeline.
- The source address in the lab is `::ffff:127.0.0.1`, which identifies nothing about an attacker. It only proves the test came from the local machine.

## Evidence

- `evidence/incident-0002.log`: filtered pod log for the replay
- Product list before and after the replay (in the report)
