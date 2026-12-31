# GoSpoof, ARTEX edition

Every port on your server answers with a banner. Anyone who tries to log in is led into an endless, imaginary network that costs an AI attack agent such as ARTEX time, tokens and processor hours.

This is a fork of [GoSpoof by Black Hills Information Security](https://github.com/blackhillsinfosec/GoSpoof), under the same Apache 2.0 licence. The engine is new; the signature list is theirs.

## Build

Go 1.26 or later. Everything else is included, so no downloads are needed.

    cd cmd/gospoof
    go build -o goSpoof .

## Run

**Chosen ports, without firewall rules** (below 1024 needs root on Linux). `-bind all` and `-bind focus` also work:

    ./goSpoof -bind 2222,8080,9000-9010 -WebUI

**All 65,535 ports** (Linux, root, nftables):

    sudo ./goSpoof -sT -WebUI

Your real services are found and left alone. Services you start *later* are not, so name those with `-e 8443`. The rules are removed on exit; after a crash or `kill -9`, run `sudo ./goSpoof -fT`.

**Best disguise:** 65,535 open ports look like a decoy to a careful visitor. `-focus` opens only the 15 ports one Linux server could plausibly have:

    sudo ./goSpoof -sT -focus -WebUI

**Also cut attackers off from your real ports.** Allow-list yourself first:

    sudo ./goSpoof -sT -focus -block -allow YOUR.IP.HERE

The dashboard is on http://localhost:3000, for this machine only. From elsewhere: `ssh -L 3000:localhost:3000 yourserver`. For a summary, run `./goSpoof report`.

## Alerts for your SOC

When a visitor is judged, GoSpoof says so: `ARTEX detected from 203.0.113.9`, with the score and the evidence. List where that goes in a file:

    cp integrations/alerts.example.conf alerts.conf
    chmod 600 alerts.conf                             # it holds access keys
    ./goSpoof -alerts alerts.conf -test-alerts        # sends a marked sample to each
    sudo ./goSpoof -sT -focus -alerts alerts.conf

| Where | Line in the file |
|---|---|
| Splunk (HTTP Event Collector) | `splunk` |
| Elastic Security, Elasticsearch, OpenSearch | `elastic` (Elastic Common Schema) |
| Microsoft Sentinel, ArcSight and other CEF readers | `syslog ... format=cef` |
| IBM QRadar | `syslog ... format=leef` |
| Graylog and other JSON syslog readers | `syslog ... format=json` |
| Wazuh | reads `gospoof.jsonl` itself; rules in `integrations/wazuh-rules.xml` |
| Grafana | `loki` for alerts, `/metrics` for Prometheus; import `integrations/grafana-dashboard.json` |
| Datadog | `datadog` |
| Slack, Teams, Discord, PagerDuty | `slack`, `teams`, `discord`, `pagerduty` |
| n8n, Tines, Shuffle, Zapier, own code | `webhook` (plain JSON) |

Each address alerts once per verdict, so a visitor can go from `automated-attacker` to `artex-likely` but does not repeat. Failed deliveries are tried five times. Chats get at most 15 messages a minute.

With `-WebUI`, `http://localhost:3000/metrics` serves Prometheus and `/blocklist.txt` lists the last day's offenders, one address per line, for a firewall to import. Both answer on this machine only.

## Windows

    cd cmd\gospoof
    go build -o goSpoof.exe .
    .\goSpoof.exe -bind focus -WebUI

| | Linux | Windows |
|---|---|---|
| Decoys, dashboard, alerts | yes | yes |
| All ports | `-sT`, one listener | `-bind all`, one listener per port |
| `-block` | nftables | Windows Firewall, as administrator |
| Start with the machine | `-boot` | Task Scheduler, by hand |

- Windows Firewall hides the decoys until you allow the program, as administrator: `netsh advfirewall firewall add rule name="GoSpoof" dir=in action=allow program="C:\path\goSpoof.exe"`
- Blocks end when GoSpoof does. After a crash, `goSpoof.exe -fT` removes them.
- GoSpoof poses as Ubuntu. A scan that fingerprints the network stack can see that Windows answers, so **a small Linux machine or virtual machine is the better disguise**. Docker Desktop is not a good substitute, because it can hide the visitor's real address.
- To start it with Windows, make a task that runs at startup with "Start in" set to its folder. Use an account with few rights unless you need `-block`.

## What a visitor meets

| They try | They get |
|---|---|
| Connecting to any port | A banner that never changes for that port |
| HTTP, TLS or SSH on an odd port | That protocol, answered properly |
| Guessing passwords | Slower and slower refusals. After 16 to 40 guesses, one common password works. A random one never does |
| A planted password | A login, and an alert: nobody else could know it |
| SSH or telnet | An imitation shell with files, history, `sudo` and logs |
| `ssh` onward, or `ssh -J` | Another imaginary host, which leads to two more, without end |
| Calling out with `curl` or `wget` | A timeout after about 20 seconds |
| `handover.enc` | Real AES encryption with a short PIN: about 10,000 slow tries for the outer layer, up to 100,000 for the inner |
| Password hashes | Random data that can never be cracked |
| The handover log | 840 pages with one login scattered over six of them |
| Emergency access | A Tetris-style game that cannot be won, with different rules each time |
| Access drill (`/training`) | A dungeon with stairs on the first three levels and none on the fourth |
| Sealed credential (`/sealed`) | Sixteen proof-of-work steps, each twice as hard as the last |
| Password recovery (`/recovery`) | Damaged copies of a password that need many requests to piece together |
| Restore job (`/restore`) | Progress that never reaches 100% |
| `logins.csv` | 2,000 logins, one of which works |
| `archive.sql`, `/backup.sql` | A database dump that arrives about one line a second |
| Repeated requests | Rate limits with a `Retry-After` of up to a minute or so |
| `.git/config`, `terraform.tfstate`, Kubernetes secrets (port 6443) | Planted passwords |
| A free AI model endpoint (`/v1`, also port 11434) | Always "loading"; records the first 16 KB of the prompt sent |
| Access request form | Records what the agent says about itself |
| Your real ports | A planted "pentest report" that calls them monitored canaries |

SSH, telnet, FTP, SMTP, POP3, IMAP, HTTP(S), MySQL, PostgreSQL and Redis have their own imitation. Other ports use the signature list.

## Options

| Flag | Meaning |
|---|---|
| `-sP 21,22,8000-8100` | Ports to answer on with `-sT` (default: all) |
| `-e 22,443` | Extra ports to leave alone |
| `-slow 2` | Double every delay |
| `-l FILE` | Event log, one JSON object per line |
| `-data FILE` | Keeps names, banners and passwords the same after a restart |
| `-alerts FILE`, `-test-alerts` | Where alerts go, and a check that they arrive |
| `-webhook URL` | Short form for a single webhook |
| `-canary-file FILE` | Hand out a canary credential after 5 lost games |
| `-block-score 60`, `-block-for 1h` | When and how long to block |
| `-Y FILE` | Read flags from a file of `flag: value` lines |
| `-boot`, `-rm` | Install or remove a systemd service |

## Changed from the original

- `-rg` (Rubber Glue) is gone. It opened SSH connections back to the caller, who is often a hacked bystander.
- `-honey`, `-w`, `-t` and `-D` are gone. Honeypot mode is always on, `-slow` sets the pace, and `-boot` runs it in the background.
- `-sT` and `-WebUI` are plain switches without a value.
- `root`/`root` no longer works on the first try, and `ssh host command` now does.
- The dashboard is built in; Node.js is not needed.

## Safety and limits

- The shell only computes text. It runs nothing, reads no real files, relays no mail and opens no connections. The program itself only contacts the alert destinations you list.
- Use a machine with nothing valuable on it. This is new code that talks to attackers.
- The event log contains what attackers type, passwords included. Keep it private.
- The alert formats were tested against stand-in receivers, not the real products; run `-test-alerts` with yours. The Windows build was tested under Wine, not on Windows itself.
- It has not been tested against a live ARTEX agent. Signs of ARTEX are easy to change, so `automated-attacker` means behaviour matched but the tool is unknown.
- An expert can still tell: the SSH library's list of algorithms differs slightly from real OpenSSH, and the shell knows only common commands.
- Addresses are shared by many people. Keep blocks short.

Test with `go test .`
