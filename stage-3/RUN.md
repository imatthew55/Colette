# Exposure — stage 3

From this directory, build and start a fresh service with Docker:

```sh
docker build -t exposure-stage-3 . && docker run -d --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
curl -fsS http://localhost:8080/health
```

The container uses no outbound connections. Set `PORT` and the container side of the port mapping together. Restart the same container with `docker restart exposure-stage-3` to retain its data. Removing the container also removes its writable layer; mount a persistent volume at `/data` if you need to replace it.

Open `http://localhost:8080/dashboard` and enter the operations token. The embedded page fetches only the local API, keeps the token in memory and shows the first 50 matching open exposures. Refresh retains the filter. Fleet totals always cover all ecosystems.

Initialize with `POST /_test/reset`, passing teams, deployments, `feed_token`, `scanner_token` and `ops_token` as JSON. Use `Authorization: Bearer <token>` on regular endpoints and a fresh `Idempotency-Key` for each new write. The unauthenticated `/_test/` endpoints are for an isolated test network only. Exports contain sensitive state, including token history. The checksum detects damage, not malicious forgery.

## Local checks

Go 1.23 or later, standard library only:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o /tmp/exposure-stage-3 .
PORT=8080 EXPOSURE_FILE=/tmp/exposure-stage-3.journal /tmp/exposure-stage-3
```

Use a distinct `EXPOSURE_FILE` for each process. The service serializes operations, appends each new validated command (including refusals) to a synced journal before responding, and reconstructs state and original responses by deterministic replay. Reset and import validate a replacement before atomic rename. Import accepts stage 1, 2 and 3 export envelopes, with a compressed event history capped at 768 MiB after decompression. To migrate, send the earlier service’s `GET /_test/export` response unchanged to stage 3 `POST /_test/import`. Do not share journals. Version boundaries preserve original responses and planners. After importing stage 2 the history floor is the highest accepted day of that export, retained through later stage 3 transfers and restarts. A fresh reset and direct stage 1 transfer start at day zero.

The planner skips frozen and out-of-window deployments and yanked targets. It sweeps affected release intervals to score risk removed minus risk opened, retaining existing deadlines where an advisory still applies. A plain package uses one slot per deployment, choosing the highest reduction, then most closures, then oldest target. Other ecosystems aggregate each package and target across eligible deployments. Groups rank by total reduction, closures and deterministic identity, skipping already covered pairs. Even zero or negative reductions fill slots when required. This is a greedy policy, not a forecast or a global optimum.

## Dependencies and history

Releases accept up to ten `requires` entries, each with a distinct other `package` in the same ecosystem and a `range` containing `introduced` and `fixed`. The release response always includes the list. Scans may report missing or incompatible dependencies. Exposure `via` lists the distinct installed roots reaching the affected package, following installed edges even when their version ranges do not hold.

For packages with dependencies the planner tries the ranked closing targets, including alternatives when a preferred target is blocked. It holds already selected upgrades fixed. On each violated requirement touching a changed package, the other endpoint must move: a missing package or two fixed endpoints rule the branch out. The search tries the smallest forced domain first, preferring shared targets already paid for. It prunes impossible slot budgets, tests both directions after each choice and backtracks without a search cutoff. It repeats until full or no closing addition fits. Search can be exponential for adversarial constraints.

Each step carries forward unresolved constraints and checks only edges incident on the latest change. When an outgoing requirement conflicts with a fixed version or an absent package, the entire run of releases with those same requirements is incompatible. After a helper choice fails deeper in the search, alternatives must also have equal slot cost and no intervening bound from any possible parent to be skipped. Within a ranked target, a failed search also applies to an identical installed inventory and identical fixed choices until the plan changes. These comparisons use normalized versions, not scan spellings.

Use `?as_of=7` on `GET /deployments/{deployment_id}`, `GET /exposures` or `GET /summary` for an end-of-day view. The service records the final inventory and settings for each day they change, plus ordered exposure openings and closings, including multiple transitions on the same day. Historical queries use the current caller’s authorization and do not move the clock. The dashboard continues to show the current fleet.
