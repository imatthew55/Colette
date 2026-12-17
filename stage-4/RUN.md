# Exposure — stage 4

From this directory, build and start a fresh service with Docker:

```sh
docker build -t exposure-stage-4 . && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -fsS http://localhost:8080/health
```

The container uses no outbound connections. Set `PORT` and the container side of the port mapping together. Restart the same container with `docker restart exposure-stage-4` to retain its data. Removing the container also removes its writable layer; mount a persistent volume at `/data` if you need to replace it.

Open `http://localhost:8080/dashboard` and enter the operations token. The embedded page fetches only the local API, keeps the token in memory and shows the first 50 matching open exposures. Refresh retains the filter. Fleet totals always cover all ecosystems.

Initialize with `POST /_test/reset`, passing teams, deployments, `feed_token`, `scanner_token` and `ops_token` as JSON. Use `Authorization: Bearer <token>` on regular endpoints and a fresh `Idempotency-Key` for each new write. The unauthenticated `/_test/` endpoints are for an isolated test network only. Exports contain sensitive state, including token history. The checksum detects damage, not malicious forgery.

## Local checks

Go 1.23 or later, standard library only:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o /tmp/exposure-stage-4 .
PORT=8080 EXPOSURE_FILE=/tmp/exposure-stage-4.journal /tmp/exposure-stage-4
```

Use a distinct `EXPOSURE_FILE` for each process. The service serializes operations, appends each new validated command (including refusals) to a synced journal before responding, and reconstructs state and original responses by deterministic replay. Reset and import validate a replacement before atomic rename. Import accepts stage 1 through 4 export envelopes, with a compressed event history capped at 768 MiB after decompression. To migrate, send the earlier service’s `GET /_test/export` response unchanged to stage 4 `POST /_test/import`. Do not share journals.

Version boundaries preserve original responses and planners. A stage 2 transfer sets the earliest `as_of` to that export’s highest accepted day. A stage 3 transfer sets the earliest scan and `known` dates to its own highest accepted day, without raising the inherited `as_of` floor. A stage 4 transfer or restart preserves these limits. A fresh reset starts at day zero.

The planner skips frozen and out-of-window deployments and yanked targets. It sweeps affected release intervals to score risk removed minus risk opened, retaining existing deadlines where an advisory still applies. A plain package uses one slot per deployment, choosing the highest reduction, then most closures, then oldest target. Other ecosystems aggregate each package and target across eligible deployments. Groups rank by total reduction, closures and deterministic identity, skipping already covered pairs. Even zero or negative reductions fill slots when required. This is a greedy policy, not a forecast or a global optimum.

## Dependencies and history

Releases accept up to ten `requires` entries, each with a distinct other `package` in the same ecosystem and a `range` containing `introduced` and `fixed`. The release response always includes the list. Scans may report missing or incompatible dependencies. Exposure `via` lists the distinct installed roots reaching the affected package, following installed edges even when their version ranges do not hold.

For packages with dependencies the planner tries the ranked closing targets, including alternatives when a preferred target is blocked. It holds already selected upgrades fixed. On each violated requirement touching a changed package, the other endpoint must move: a missing package or two fixed endpoints rule the branch out. The search tries the smallest forced domain first, preferring shared targets already paid for. It prunes impossible slot budgets, tests both directions after each choice and backtracks without a search cutoff. It repeats until full or no closing addition fits. Search can be exponential for adversarial constraints.

Each step carries forward unresolved constraints and checks only edges incident on the latest change. When an outgoing requirement conflicts with a fixed version or an absent package, the entire run of releases with those same requirements is incompatible. After a helper choice fails deeper in the search, alternatives must also have equal slot cost and no intervening bound from any possible parent to be skipped. Within a ranked target, a failed search also applies to an identical installed inventory and identical fixed choices until the plan changes. These comparisons use normalized versions, not scan spellings.

Use `?as_of=7` on `GET /deployments/{deployment_id}`, `GET /exposures` or `GET /summary` for an end-of-day view including later corrections. On exposures and summaries, `?as_of=7&known=9` limits this to information accepted before the service first advanced past day 9. Both dates must be at most the highest accepted day, with `known` no earlier than `as_of`. Historical queries use the current caller’s authorization and do not move the clock. The dashboard shows the current fleet.

Scans can arrive up to 14 days late. The scan response shows the current deployment, not necessarily the submitted inventory. Each scan records the highest accepted day at arrival. Effective histories order scans and advisory revisions by day and then acceptance sequence, preserving same-day closures and reopenings. Late writes repair affected histories on that deployment. For an earlier knowledge date, a prefix index identifies where to merge only the visible scans with the advisory edits. Plans never change inventories: a failed upgrade needs no rollback.

Each scan records a bit per advisory covered at that moment and its position among the feed’s coverage changes. Cold summaries walk visible scans in effective order, applying intervening edits to the last visible inventory. Skipping a hidden scan extends that inventory’s interval; it never exposes a later correction to an earlier reader. The service caches edit outcomes per inventory, not per query. Journal replay rebuilds the scan masks and edit positions.

For each severity band at the requested date, an exposure is overdue only if it was open before the strict fix-by cutoff and never closed after that. Bit masks track that continuity across scans and edits, including same-day closures. Exploitation uses the knowledge date; acceptance suppresses only risk and overdue counts. Summary work depends on visible scans, intervening edits and active exposures, not on matching advisory definitions.

The feed can POST `amendments`, `withdrawal` or `exploited` under `/advisories/{advisory_id}/`. Amending severity changes the deadline from the existing opening day. Changing coverage can close or reopen an exposure. Withdrawal ends coverage; a flag’s optional `since` affects earlier risk only once the flag is known.

Teams for their own deployments and operations can `POST /acceptances` with `deployment_id`, `advisory_id`, `day` and `until`. Overlapping acceptances use the greatest applicable inclusive end day, even across reopenings. Accepted exposures still count as open and, if applicable, exploited. They contribute no risk or overdue count and do not trigger upgrades, though their packages may be required as helpers. The dashboard shows acceptance separately from the exposure state.
