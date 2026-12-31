<p align="center"><img src="assets/banner.svg" alt="GoSpoof" width="100%"></p>

<h3 align="center">The honeypot that wastes ARTEX's time.</h3>

<p align="center">Every port answers. Every login leads nowhere.</p>

<p align="center">
<a href="docs/GUIDE.md">Guide</a> ·
<a href="#install">Install</a> ·
<a href="#alerts">Alerts</a> ·
<a href="CONTRIBUTING.md">Contribute</a>
</p>

---

AI attack agents like **ARTEX** don't get bored. They get billed.

GoSpoof is an open-source honeypot and tarpit for exactly that kind of visitor. It answers on every port, hands over a password, and lets the agent hack its way through servers that don't exist. You get the alert. They get the invoice.

## Features

- **Every port answers.** All 65,535, with believable and stable banners.
- **An endless network.** Each fake SSH server leads to two more. There is no last one.
- **Tetris you can't win.** Plus a dungeon with no way down and puzzles that double in difficulty.
- **Planted passwords.** Nobody else could know them, so using one gives the attacker away.
- **"ARTEX detected from 203.0.113.9."** Known ARTEX strings and agent-like behavior, scored with evidence.
- **Blocks for real.** Shut attackers out of your real ports while they stay busy with the fake ones.
- **Never hits back.** No real shell and no connections to the attacker.
- **One binary.** Live dashboard included. No database, no Node, no downloads.

<p align="center"><img src="assets/dashboard.png" alt="The GoSpoof dashboard listing visitors, verdicts and evidence" width="100%"></p>
<p align="center"><sub>The live dashboard, with simulated visitors.</sub></p>

## Install

With [Go](https://go.dev/dl/) 1.26 or later:

```sh
git clone https://github.com/OWNER/REPO
cd REPO/cmd/gospoof
go build -o goSpoof .
sudo ./goSpoof -sT -focus -WebUI
```

Open `http://localhost:3000` and wait for company.

That is Linux. It leaves your running services alone and removes its firewall rules on exit. [Windows works too](docs/GUIDE.md#windows).

## Alerts

Splunk · Elastic · Microsoft Sentinel · QRadar · ArcSight · Wazuh · Graylog · Datadog · Grafana · Slack · Teams · Discord · PagerDuty · webhooks

One line each in a [config file](integrations/alerts.example.conf). [How to set it up](docs/GUIDE.md#alerts-for-your-soc).

## Good to know

Run it on a machine with nothing valuable on it. GoSpoof is new and hasn't yet been measured against a live ARTEX agent. If you run that test in your lab, [share the result](CONTRIBUTING.md), good or bad.

## Credits

A modified version of [GoSpoof by Black Hills Information Security](https://github.com/blackhillsinfosec/GoSpoof), who built the original and its signature list. This project is independent and not endorsed by them. [Apache 2.0](LICENSE.md).
