---
name: phishing-infra
description: "Phishing: gophish campaigns, evilginx2 AiTM session capture."
license: "Original work, no third-party content"
---

# Phishing infrastructure (gophish, evilginx2)

Both tools are servers. They only make sense when the target user can reach them
and when a mailbox provider sends to them — settle both before building a
campaign.

## Which of the two

| Need | Tool |
| --- | --- |
| Credentials of many users, statistics per mail | `gophish` (campaign, template, landing page, groups) |
| Session of one privileged user, 2FA bypass | `evilginx2` (AiTM proxy with cookie capture) |
| Trained users, simple lure | `gophish` with a static landing page |
| A real login session on an M365/Google account | `evilginx2` with the provider's phishlet |

## gophish

```bash
gophish -config /opt/gophish/config.json -p 3333 -P 8080   # admin UI :3333, phish server :8080
```

- Default config listens on `127.0.0.1:3333` with **self-signed TLS**. For a
  campaign the mail links must point at the phish server; set `phish_server`
  `listen_url` to the address the victim reaches (`0.0.0.0:80` inside).
- State lives in `gophish.db` next to the working directory; the wrapper seeds
  `.gophish/` in the caller's directory with config and migrations, so a second
  start finds the same campaign.
- Admin password is in the first run's console output; write it down.
- Build a campaign in this order: **Sending profile → Template → Landing page →
  Group → Campaign**. `Import Email` takes an `.eml` as template.
- SMTP: use an account that may send (`save_task_credential` the values). Test
  with a send to yourself before the campaign starts.
- Tracking: `{{.URL}}` must be in the template, otherwise gophish counts
  nothing. The `?rid=` in the landing URL identifies the recipient.

## evilginx2

```bash
evilginx2 -p phishlets/            # wrapper passes the installed phishlets itself
config domain example.com
config ipv4 203.0.113.9
config external_ipv4 203.0.113.9
phishlets hostname o365 login.example.com
phishlets enable o365
lures create o365
lures get-url 0
sessions
```

- Needs **root-bound ports 443/80**. Agents run as uid 10001: `evilginx2` uses
  the ports itself only when it can — otherwise start it once per task with the
  operator's help (`artex` runs a root shell inside the container if needed).
- A phishlet's `hostname` must be a subdomain of a domain you control, with DNS
  pointing at the external IP. TLS certificates come from Let's Encrypt and
  need port 80 reachable: in this network only with a public address or a tunnel.
- `sessions` lists captured sessions; `sessions <id>` shows the cookie jar. The
  cookie is the point: import it into the browser (`/app/skills/playwright-cli`)
  and continue in the authenticated application.
- `lures get-url` prints the link; the `rid` cookie ties the session to a lure.

## Recording

- Domain/subdomain of the phishing host as assets, the sending mailbox as a fact.
- A confirmed session takeover is a finding — with the captured cookie as
  evidence text (truncate it, but keep enough for identification).
- A campaign without confirmed clicks is a fact, not a finding.

## Traps

- gophish's phish server on port 80 collides with evilginx2's ACME listener: run
  them on different hosts or move gophish to 8080 and rewrite the URL.
- Both write relative to the working directory. Start each in its own directory,
  or the second run overwrites the first campaign's database.
- A self-signed certificate reduces click-through to zero in every browser that
  warns; gophish's default config has `use_tls: true` for the admin server, leave
  that on loopback and put the phish server behind the real domain.
- Any mail gateway rewrites links: check the rendered mail yourself with a test
  recipient before the campaign.
