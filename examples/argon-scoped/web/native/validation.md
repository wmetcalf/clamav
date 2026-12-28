# Validation scope

Both HTTP implementations evaluated the same twelve rules. Each test
server runs [the same transaction assertions](../transactions.py). The
52 cases exercise all 12 rule IDs through observable outcomes, including
indirect hits used for correlation. We check the expected status,
approved body bytes, cookie transitions and absence of selected origin
markers and headers on denial. This compares externally observable
decisions. It does not assert internal match ordering or identical error
page HTML. The earlier proxy-only report used 20 cases.

* An origin counter stays untouched when a blocked request targets
  /never. A separate request checks the counter.
* A marker after 65,530 bytes exercises a buffer boundary in both directions.
  Fixed-length and chunked 72,000-byte echoes verify body replay. Responses over 8 MiB
  produce 502. The suite includes encoded request rejection.
* A request hit and response content must coincide in the same transaction.
  The same response content is allowed on a different route.
* Both request and response markers establish sessions. Wrong, missing
  and duplicate tokens, unrelated cookies and repeated requests check
  isolation and token stripping. A separate GET test records worker IDs.
* [22 upload checks](../../verify.py) per stack include single and multipart
  submissions. The warm scanner also compares 20 archives in both orders
  against the original CLI for ordered join records, completion and the
  native alert flag. This does not compare all native signature names.

The timed traffic is synthetic and uses fresh connections. It does not
measure a production traffic mix or sustained session churn.

## Original socket build outcomes at 36aabdb7b

See the [shared-memory recovery tests](recovery/README.md) for the current tests.

Both suites completed with zero unexpected statuses across 241,200 timed
requests, including 3,600 upload denials and 12,000 session denials.
Each HTTP-enabled stack on each server passed all 49 transaction checks
and all 22 upload checks. All three Rust tests passed, covering session
expiry, cookie handling and segmented body limits.

[Cross-worker checks](../cross_worker.py) recorded two NGINX workers and
three Apache child processes blocking the same token. Each server returned
80 expected denials and 80 successful cookie-free controls.
[Outage checks](../failures.py) returned 503 for native lookup and commit
with the session service stopped. Ordinary requests still returned 204 and
the header deny still returned 403. With the upload worker stopped both
proxy stacks rejected the upload with 403. With Hyper stopped NGINX
returned 502 and Apache returned 503.
