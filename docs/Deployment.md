# Deployment

SSF Transmitter runs as a single Docker container next to Authentik. TLS terminates at your reverse proxy; the container listens on port 8000 internally.

## Image

Published to two registries, built for both `linux/amd64` and `linux/arm64` (e.g. Synology DS220+/DS920+ vs. Apple Silicon/ARM NAS):

```text
ghcr.io/solarssk/ssf-transmitter:0.6.1     # pinned release
ghcr.io/solarssk/ssf-transmitter:latest      # latest stable release

docker.io/solarssk/ssf-transmitter:0.6.1   # same image, Docker Hub
docker.io/solarssk/ssf-transmitter:latest
```

GHCR's package is private — `docker pull ghcr.io/...` requires `docker login ghcr.io` first with a GitHub PAT (`read:packages`). The Docker Hub image is public, so `docker.io/solarssk/ssf-transmitter` needs no login at all; use it if you'd rather not manage a GitHub PAT just to pull images. Both are built from the same source in the same CI run.

## Minimal compose service

Before deploying to an Apple custom IdP connection, verify the expected issuer
using [Apple issuer validation](Apple-SSF-Validation.md). A healthy container
and reachable JWKS do not prove Apple accepts its SETs.

See [docker-compose.snippet.yml](../docker-compose.snippet.yml) in the repository root.

```yaml
ssf-transmitter:
  image: ghcr.io/solarssk/ssf-transmitter:0.6.1
  container_name: authentik-ssf
  restart: unless-stopped
  env_file:
    - stack.env
  ports:
    - "127.0.0.1:${SSF_HOST_PORT:-62107}:${SSF_CONTAINER_PORT:-8000}"
  environment:
    SSF_ISSUER: "${SSF_ISSUER:?required}"
    SSF_BASE_URL: "${SSF_BASE_URL:?required}"
    SSF_ROOT_PATH: "${SSF_ROOT_PATH:-/shared-signals}"
    SSF_CONTAINER_PORT: "${SSF_CONTAINER_PORT:-8000}"
    SSF_LOG_LEVEL: "${SSF_LOG_LEVEL:-INFO}"
    SSF_WEBHOOK_AUTH_MODE: "${SSF_WEBHOOK_AUTH_MODE:-bearer}"
    SSF_WEBHOOK_TOKEN: "${SSF_WEBHOOK_TOKEN:?required}"
    SSF_MANAGEMENT_TOKEN: "${SSF_MANAGEMENT_TOKEN:?required}"
    SSF_FORWARDED_ALLOW_IPS: "${SSF_FORWARDED_ALLOW_IPS:-127.0.0.1}"
  volumes:
    - ./ssf-keys:/app/keys
    - ./ssf-data:/app/data
  networks:
    - authentik_network
```

Swap `image:` to `docker.io/solarssk/ssf-transmitter:0.6.1` to pull from Docker Hub instead — skips the `docker login` GHCR needs.

Set `SSF_FORWARDED_ALLOW_IPS` to your **reverse proxy Docker subnet** when using Nginx Proxy Manager or similar. See [Configuration](Configuration.md).

## `stack.env` minimum

```env
SSF_ISSUER=https://idp.example.com/shared-signals
SSF_BASE_URL=https://idp.example.com/shared-signals
SSF_ROOT_PATH=/shared-signals
SSF_MANAGEMENT_TOKEN=<openssl rand -hex 32>
SSF_WEBHOOK_AUTH_MODE=bearer
SSF_WEBHOOK_TOKEN=<openssl rand -hex 32>
SSF_LOG_LEVEL=INFO
SSF_FORWARDED_ALLOW_IPS=172.16.3.0/24
```

## Reverse proxy (Nginx Proxy Manager)

Add a location block on your IdP hostname:

```nginx
location ^~ /shared-signals/ {
    limit_req zone=ssf_api burst=10 nodelay;
    proxy_pass http://127.0.0.1:62107/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Rate-limit zone (in `http` block):

```nginx
limit_req_zone $binary_remote_addr zone=ssf_api:10m rate=30r/m;
```

Match `SSF_FORWARDED_ALLOW_IPS` to the Docker bridge subnet NPM uses.

## Authentik webhook

1. Under **Customization → Property Mappings**, create a **Webhook Mapping** for the header. Its expression returns a dictionary:

   ```python
   return {"Authorization": "Bearer <SSF_WEBHOOK_TOKEN>"}
   ```

2. Create a second Webhook Mapping with the contents of [webhook-body.py.txt](../integrations/authentik/webhook-body.py.txt).
3. Under **Events → Notification Transports**, create a transport:

   | Field | Value |
   |---|---|
   | Mode | Webhook (generic) |
   | Webhook URL | `http://authentik-ssf:8000/webhook/authentik` |
   | Webhook Header Mapping | The mapping from step 1 |
   | Webhook Body Mapping | The mapping from step 2 |
   | Send once | Enabled, so each event is sent once however many recipients the rule has |

4. Under **Events → Notification Rules**, create a rule that uses the transport. Give it a recipient, a **Group** or **Send notification to event user**: a rule with neither sends nothing.
5. Bind event matcher policies to the rule: `model_updated` for the model `authentik_core.user` (user disablement) and `password_set` (password change). See [Event Mapping](Event-Mapping.md).

Use the Docker service name (`authentik-ssf`) so traffic stays on the internal network.

If you are upgrading an older deployment that still uses `X-Authentik-Signature`, keep `SSF_WEBHOOK_AUTH_MODE=hmac` and `SSF_WEBHOOK_SECRET` in `stack.env` until you intentionally migrate the transport to bearer auth.

## Register stream with receiver

After the container is healthy, register the SSF stream with your receiver (e.g. Apple Business Manager) using:

- **SSF Config URL:** `https://idp.example.com/shared-signals/.well-known/ssf-configuration`
- **Management API:** `POST /ssf/streams` with `Authorization: Bearer <SSF_MANAGEMENT_TOKEN>`

One active stream is supported. A second registration returns HTTP 409 and leaves the existing stream unchanged; change it with [`PATCH /ssf/streams`](API.md).

A **stream** is the receiver-side registration stored in SQLite: receiver URL, receiver bearer token, requested events, and status (`enabled`, `paused`, `disabled`).

## Synology step-by-step

See [synology-authentik-compose.md](synology-authentik-compose.md) for a full Authentik stack integration guide.

## Upgrading

Follow the [current upgrade and rollback procedure](Upgrading.md). Preserve your existing volumes and encryption settings.
