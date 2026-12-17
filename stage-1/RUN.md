# Exposure — stage 1

From this directory, build and start a fresh service with Docker:

```sh
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
curl -fsS http://localhost:8080/health
```

The container uses no outbound connections. Set `PORT` and the container side of the port mapping together. Restart the same container with `docker restart exposure-stage-1` to retain its data. Removing the container also removes its writable layer; mount a persistent volume at `/data` if you need to replace it.

Initialize with `POST /_test/reset`, passing teams, deployments, `feed_token`, `scanner_token` and `ops_token` as JSON. Use `Authorization: Bearer <token>` on regular endpoints and a fresh `Idempotency-Key` for each new write. The unauthenticated `/_test/` endpoints are for an isolated test network only. Exports contain sensitive state, including token history. The checksum detects damage, not malicious forgery.

## Local checks

Go 1.23 or later, standard library only:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o /tmp/exposure-stage-1 .
PORT=8080 EXPOSURE_FILE=/tmp/exposure-stage-1.journal /tmp/exposure-stage-1
```

Use a distinct `EXPOSURE_FILE` for each process. The service serializes operations, appends each new validated command (including refusals) to a synced journal before responding, and reconstructs state and original responses by deterministic replay. Reset and import validate a replacement before atomic rename. Import accepts the stage 1 export envelope, with a compressed event history capped at 768 MiB after decompression.

The planner considers only newer releases that close at least one current exposure. It sweeps disjoint affected release intervals to score the risk removed minus the risk opened, retaining existing deadlines where an advisory still applies. It chooses the greatest reduction per deployment/package, then most closures, then oldest target; it ranks these choices by reduction, closures, deployment and package. Even zero or negative reductions fill slots when required. It does not predict future releases, exploit flags or scans.
