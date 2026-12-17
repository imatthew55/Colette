# Exposure — stage 2

From this directory, build and start a fresh service with Docker:

```sh
docker build -t exposure-stage-2 . && docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
curl -fsS http://localhost:8080/health
```

The container uses no outbound connections. Set `PORT` and the container side of the port mapping together. Restart the same container with `docker restart exposure-stage-2` to retain its data. Removing the container also removes its writable layer; mount a persistent volume at `/data` if you need to replace it.

Open `http://localhost:8080/dashboard` and enter the operations token. The embedded page fetches only the local API, keeps the token in memory and shows the first 50 matching open exposures. Refresh retains the filter. Fleet totals always cover all ecosystems.

Initialize with `POST /_test/reset`, passing teams, deployments, `feed_token`, `scanner_token` and `ops_token` as JSON. Use `Authorization: Bearer <token>` on regular endpoints and a fresh `Idempotency-Key` for each new write. The unauthenticated `/_test/` endpoints are for an isolated test network only. Exports contain sensitive state, including token history. The checksum detects damage, not malicious forgery.

## Local checks

Go 1.23 or later, standard library only:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o /tmp/exposure-stage-2 .
PORT=8080 EXPOSURE_FILE=/tmp/exposure-stage-2.journal /tmp/exposure-stage-2
```

Use a distinct `EXPOSURE_FILE` for each process. The service serializes operations, appends each new validated command (including refusals) to a synced journal before responding, and reconstructs state and original responses by deterministic replay. Reset and import validate a replacement before atomic rename. Import accepts stage 1 and stage 2 export envelopes, with a compressed event history capped at 768 MiB after decompression. To migrate, send the stage 1 `GET /_test/export` response unchanged to stage 2 `POST /_test/import`. Do not share journals. A migration boundary preserves previous responses while new reads include `plain`.

The planner skips frozen and out-of-window deployments and yanked targets. It sweeps affected release intervals to score risk removed minus risk opened, retaining existing deadlines where an advisory still applies. A plain package uses one slot per deployment, choosing the highest reduction, then most closures, then oldest target. Other ecosystems aggregate each package and target across eligible deployments. Groups rank by total reduction, closures and deterministic identity, skipping already covered pairs. Even zero or negative reductions fill slots when required. This is a greedy policy, not a forecast or a global optimum.
