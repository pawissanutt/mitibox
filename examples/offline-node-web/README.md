# Offline Node.js Web Example

This example runs cleanly inside MitiBox's offline (`--network=none`) rootless Podman runtime with
no host bind mounts and no network downloads.

It binds exclusively to `127.0.0.1:${PORT:-3000}` inside the environment's private network
namespace and persists hit counts atomically to `${MITIBOX_DATA_DIR:-/data}/hits.json`.

Endpoints on `server.js`:
- `GET /health` — plain-text `ok`
- `GET /` — JSON instance metadata and persistent hit counter
- `POST /echo` — JSON echoing `{ instance, port, body }`
- `GET /ws` — zero-dependency RFC 6455 WebSocket upgrade echoing text (`echo:<instance>:<payload>`), binary (`<instance>:<bytes>`), Ping/Pong, and Close frames

Optional TCP half-close fixture (`halfclose.js`):
- Listens on `127.0.0.1:${HALFCLOSE_PORT:-3001}` with `allowHalfOpen: true`
- Buffers all client bytes until client sends write-side EOF (`FIN`), then replies `HALFCLOSE_OK:<instance>:<bytes>:<payload>\n` and closes its write side

## Preparing Dependencies Offline

MitiBox environments default to offline networking and set `NPM_CONFIG_OFFLINE=true` and
`NPM_CONFIG_CACHE=/home/mitibox/.npm`. Host npm caches are never mounted into containers.

Choose one of these reproducible approaches before packing a project snapshot (`mitibox snapshot import --from-dir`):

1. **Vendor or pre-bundle dependencies (used here)**
   - Keep local packages under `vendor/` (for example `vendor/counter`) and install their concrete
     files under `node_modules/` (avoid symlinks outside the snapshot root — `mitibox.snapshot.v1`
     rejects absolute and escaping symlinks).
   - Single-file bundlers (such as `esbuild`) also minimize archive entry counts and keep snapshot
     imports well below `max_entry_count = 50,000` and `max_archive_bytes = 256 MiB`.

2. **Pre-populated offline npm cache (when installing inside an environment)**
   - On a connected build host, populate a project-local cache:
     ```bash
     npm ci --cache .npm-cache --prefer-offline
     ```
   - Pack the project directory (including `package-lock.json` and `.npm-cache/`) as a snapshot,
     then inside the offline environment run:
     ```bash
     npm ci --offline --cache /workspace/.npm-cache
     ```
   - Ensure the environment's `writable_disk_mib` is large enough for the unpacked snapshot plus
     installed `node_modules/`.
