# Self-Hosted Remote Access (Tailscale Serve)

Nirmata binds to `127.0.0.1:7742` by default so your daemon is never exposed to the public internet. To reach your Mac/Linux/Windows bots from your phone or another device on your private tailnet, run **Tailscale Serve** in front of the local daemon with mandatory bearer-token authentication.

## 1. Set a Strong Bearer Token

```bash
export NIRMATA_DAEMON_TOKEN="$(openssl rand -hex 32)"
```

Nirmata **refuses to bind any non-loopback address** unless `NIRMATA_DAEMON_TOKEN` is set.

## 2. Start the Local Daemon

```bash
nirmata-cli daemon --bots-dir ./bots --bind 127.0.0.1:7742
```

## 3. Expose Over HTTPS on Your Tailnet

```bash
tailscale serve --bg http://127.0.0.1:7742
```

Access your instance from any authenticated device on your tailnet at:

```text
https://<your-machine>.<your-tailnet>.ts.net
```

## 4. Security Notes

- Do **not** use `tailscale funnel` (public internet exposure). Use `tailscale serve` (tailnet-only).
- Never embed `NIRMATA_DAEMON_TOKEN` in URL query parameters or share it in chat.
- Rotate the token immediately if a device is lost or compromised, and restart the daemon.
