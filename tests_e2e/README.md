# Container HTTP tests

These tests call a real running transmitter over HTTP. They create and delete streams, so use a disposable local container, never production.

Install Python 3.14 and uv. From the repository root, prepare the host test environment, then build and start the test image:

```bash
uv sync --locked --all-extras
docker build -t ssf-transmitter:e2e .
docker run -d --rm --name ssf-e2e -p 127.0.0.1:18000:8000 \
  -e SSF_CONTAINER_PORT=8000 \
  -e SSF_ISSUER=https://ssf.ci.invalid \
  -e SSF_BASE_URL=https://ssf.ci.invalid \
  -e SSF_WEBHOOK_AUTH_MODE=bearer \
  -e SSF_WEBHOOK_TOKEN=ci-smoke-test-webhook-token-000000 \
  -e SSF_MANAGEMENT_TOKEN=ci-smoke-test-mgmt-token-0000000 \
  ssf-transmitter:e2e
```

Wait for the container to become healthy, then run the suite and remove it:

```bash
E2E_BASE_URL=http://localhost:18000 uv run --no-sync pytest tests_e2e/ --no-cov
# Remove the container even if tests fail.
docker stop ssf-e2e
```

Use `--no-cov` because the application runs in the container, outside host pytest coverage. [conftest.py](conftest.py) defines the test-only tokens and optional `E2E_MANAGEMENT_TOKEN` / `E2E_WEBHOOK_TOKEN` overrides. No live Apple credentials are needed. Plain `pytest` runs only [the application suite](../tests/README.md).

## Published image upgrade and restore rehearsal

The [Upgrade rehearsal](../.github/workflows/upgrade-rehearsal.yml) workflow exercises
the pinned v0.6.1 and candidate image manifests on native AMD64 and ARM64
runners. After the rehearsal, the existing HTTP E2E suite and graceful shutdown
check run on fresh containers from the same immutable candidate on both native
architectures. The workflow can also be dispatched with an explicit
`candidate_image` digest instead of its PR default. The fixture creates a synthetic receiver, signing key, pending and
blocked signed SETs, and an Apple grant with the old image. It starts the old
service, copies the stopped database and key volumes, starts and restarts the
candidate, then restores the matching backup into fresh volumes and starts
the old image again. It checks retained state, signatures, SQLite integrity
and absence of plaintext migrated credentials. Both derived and dedicated
encryption key configurations are exercised.

To repeat manually, use a native Docker host and the exact immutable image
digests recorded for the intended release candidate:

```bash
bash scripts/check-upgrade.sh "$OLD_IMAGE" "$CANDIDATE_IMAGE" "$ARCH"
```

Set `OLD_IMAGE` and `CANDIDATE_IMAGE` to the two
`docker.io/solarssk/ssf-transmitter@sha256:...` references,
and `ARCH` to `amd64` or `arm64`. The rehearsal uses only uniquely named
disposable Docker volumes, with container networking disabled. It never uses
a deployed service or live Apple credentials. The backup contains synthetic
legacy plaintext credentials, is not uploaded, and is removed with the
test volumes. The rehearsal is not an Apple interoperability test and does
not certify a real receiver or device.
