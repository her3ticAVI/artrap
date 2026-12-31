# GoSpoof, ARTEX edition

Every port on your server answers with a banner. Anyone who tries to log in is led into an endless, imaginary network that costs an AI attack agent such as ARTEX time, tokens and processor hours.

This is a fork of [GoSpoof by Black Hills Information Security](https://github.com/blackhillsinfosec/GoSpoof), under the same Apache 2.0 licence. The engine is new; the signature list is theirs.

## Build

Go 1.26 or later. Everything else is included, so no downloads are needed.

    cd cmd/gospoof
    go build -o goSpoof .

## Run

**Any port, no root** (ports below 1024 still need it):

    ./goSpoof -bind 2222,8080,9000-9010 -WebUI

**All 65,535 ports** (Linux, root, nftables):

    sudo ./goSpoof -sT -WebUI

Your real services are found and left alone. Services you start *later* are not, so name those with `-e 8443`. The rules are removed on exit; after a crash or `kill -9`, run `sudo ./goSpoof -fT`.

**Best disguise:** 65,535 open ports look like a decoy to a careful visitor. `-focus` opens only the 15 ports one Linux server could plausibly have:

    sudo ./goSpoof -sT -focus -WebUI

**Also cut attackers off from your real ports.** Allow-list yourself first:

    sudo ./goSpoof -sT -focus -block -allow YOUR.IP.HERE

The dashboard is on http://localhost:3000, for this machine only. From elsewhere: `ssh -L 3000:localhost:3000 yourserver`. For a summary, run `./goSpoof report`.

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
| `-webhook URL` | POST each alert as JSON |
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

- The shell only computes text. It runs nothing, reads no real files, relays no mail and opens no connections. The program itself only contacts your `-webhook`.
- Use a machine with nothing valuable on it. This is new code that talks to attackers.
- The event log contains what attackers type, passwords included. Keep it private.
- It has not been tested against a live ARTEX agent. Signs of ARTEX are easy to change, so `automated-attacker` means behaviour matched but the tool is unknown.
- An expert can still tell: the SSH library's list of algorithms differs slightly from real OpenSSH, and the shell knows only common commands.
- Addresses are shared by many people. Keep blocks short.

Test with `go test .`
