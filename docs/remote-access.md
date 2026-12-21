# Self-Hosted Remote Access (Tailscale Serve)

Nirmata binds to `127.0.0.1:7742` by default so your daemon is never exposed to the public internet. To reach your Mac/Linux/Windows bots from your phone or another device on your private tailnet, run **Tailscale Serve** in front of the local daemon **with `NIRMATA_DAEMON_TOKEN` explicitly configured and verified**.

> **Important**: Nirmata refuses to bind a non-loopback address without `NIRMATA_DAEMON_TOKEN`, but **loopback binds (`127.0.0.1:7742`) are allowed without a token** for local single-user development (emitting a startup warning). Because `tailscale serve` proxies tailnet requests to `127.0.0.1:7742`, forgetting to set `NIRMATA_DAEMON_TOKEN` before starting the daemon will expose an **unauthenticated** daemon to your entire tailnet. Always set and verify the token below.

## 1. Set a Strong Bearer Token

```bash
export NIRMATA_DAEMON_TOKEN="$(openssl rand -hex 32)"
```

## 2. Start the Local Daemon on Loopback

Keep the bind address strictly on loopback (`127.0.0.1:7742`). **Never bind `0.0.0.0`.**

```bash
nirmata-cli daemon --bots-dir ./bots --bind 127.0.0.1:7742
```

## 3. Verify Bearer Authentication Before Exposing

Confirm that unauthenticated requests are rejected with `401 Unauthorized` and that your bearer token is accepted:

```bash
# Must return HTTP 401:
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:7742/api/bots

# Must return HTTP 200:
curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer ${NIRMATA_DAEMON_TOKEN}" \
  http://127.0.0.1:7742/api/bots
```

Do **not** proceed to step 4 if the first command returns `200`.

## 4. Expose Over HTTPS on Your Tailnet

```bash
tailscale serve --bg http://127.0.0.1:7742
```

Access your instance from any authenticated device on your tailnet at:

```text
https://<your-machine>.<your-tailnet>.ts.net
```

## 5. Security Notes

- Do **not** use `tailscale funnel` (public internet exposure). Use `tailscale serve` (tailnet-only).
- Never bind `0.0.0.0`; keep the daemon bound to `127.0.0.1:7742` behind Tailscale Serve.
- Never embed `NIRMATA_DAEMON_TOKEN` in URL query parameters or share it in chat.
- Rotate `NIRMATA_DAEMON_TOKEN` immediately if a device is lost or compromised, and restart the daemon.
