# SYNTRAF

**Know how your network feels to your users — before they call the help desk.**

SYNTRAF continuously measures the quality of the connections between your sites: packet loss, jitter, latency and
the voice quality your calls actually get. Small agents (*probes*) placed in your offices, data centers and remote
sites exchange light test traffic around the clock; a central server collects the results, shows them on dashboards
and a live map, and raises an alert as soon as a link behaves worse than usual.

[**Download**](https://github.com/lbsou/syntraf/releases/latest) ·
[**Installation guide**](https://lbsou.github.io/syntraf-web/) ·
[**Documentation**](docs/html/index.html) ·
[**Technical guide**](docs/TECHNICAL.md)

![SYNTRAF live map: the sites and the quality of every link](docs/html/img/livemap.png)

## Why SYNTRAF

- **Calls and video meetings break up, but every monitoring screen is green.** Bandwidth graphs show how full a link
  is, not how well it carries a conversation. SYNTRAF measures what users experience: loss, jitter, delay and a voice
  quality score (MOS) per link and per direction.
- **"Is it the network?"** Every site is measured against every other one, all the time, so the answer is already
  there — with the history to show when it started and which links are affected.
- **Hold your carriers to their commitments.** Weeks of measurements per link and per direction give you factual
  evidence when you discuss a contract or a service level with a provider.
- **See a problem before it becomes an outage.** Alerts compare each link with its own normal behavior: a link that
  is suddenly worse than usual is flagged, even if it is still "up".

## What you get

**See**
- A **live map** of your sites and their links, colored by loss, voice quality, latency or jitter, that you can
  replay to any moment in the past.
- Ready-made **Grafana dashboards** per group of sites, with the configuration changes shown on the timeline.
- **Tests toward the services your users rely on** (web sites, DNS, Microsoft Teams relays, any server), from every
  site.

**Be alerted**
- **Alerts** when a link leaves its usual behavior, opened and closed automatically, quiet during **maintenance
  windows**.
- **Logs** of every site in one searchable view, forwarded to your **SIEM** (syslog or CEF) if you wish.

**Diagnose**
- The **route between two sites, hop by hop**, as it was at the moment of a problem, and the comparison of two routes.
- A **probe diagnosis** that explains in plain words why a site does not report.
- **Losses inside the probe host itself** told apart from the network: drops of the network card, the kernel and
  the UDP buffers of the measurement sockets, and a **host self-test** (UDP over the probe's own loopback, bandwidth
  and duration of your choice up to an hour, losses second by second, history of every probe).
- A **correlation** of the links that degrade together, pointing to a shared link or bottleneck.

## How it works

```mermaid
flowchart TB
    subgraph sites["Your sites — the probes exchange light test traffic"]
        direction LR
        A["Probe<br/>Head office"] <--> B["Probe<br/>Branch"] <--> C["Probe<br/>Data center"]
    end
    sites -- "results and logs, encrypted" --> S["SYNTRAF server<br/>(on your premises)"]
    S --> D["Dashboards"]
    S --> M["Live map"]
    S --> L["Alerts"]
```

1. **Install the server** on one machine (Linux, Windows or macOS). It comes complete: web interface, database and
   dashboards, already connected together.
2. **Install a probe** at each site — a small service on any Linux, Windows or Mac computer or virtual machine.
3. **Approve the probes** in the web interface and choose which sites measure which. Measurements start at once.

The test traffic is light and configurable (a voice call profile uses about 87 Kbps in each direction of a link), and everything is
managed from the web interface: no file to edit on the sites.

## Built for enterprise IT

- **On your premises.** Server, database and dashboards run on your own infrastructure; no data leaves your network
  and no cloud account is needed. Packages install **without Internet access**.
- **Secure by design.** Encrypted and mutually authenticated connections between probes and server, probes approved
  one by one, HTTPS, administrator and **read-only** roles, API tokens, and an **audit log** of every change.
- **Signed updates, rolled out in stages.** The server updates its probes remotely, in waves (pilot first), and a
  probe that does not come back is rolled back automatically. Every release is signed.
- **Fits your network as it is.** Probes connect outbound to the server; a site behind NAT or a firewall that refuses
  inbound connections is still measured in both directions.
- **Light on the sites.** A probe is a small background service; on Windows it can run without administrator rights
  and shows its state in the notification area.
- **Controlled changes.** Every configuration change is validated and previewed (what changes, which sites are
  affected) before it is applied, and previous configurations can be compared and restored.
- **Scales with you.** From a handful of sites in full mesh to hub-and-spoke designs for large networks, with
  guardrails that refuse a change that would multiply the test traffic.
- **Interface in English and French**, and a complete REST API for automation.

| Overview | Choosing a topology | Dashboards |
| --- | --- | --- |
| ![Dashboard](docs/html/img/home.png) | ![Topology](docs/html/img/topology.png) | ![Grafana](docs/html/img/grafana.png) |

## Getting started

1. Open the [**installation guide**](https://lbsou.github.io/syntraf-web/), choose *server* or *probe* and your
   platform: it gives the download and the exact commands.
2. Install the server, sign in, and create your first group of sites.
3. Install a probe on two or more sites, approve them on the **Clients** page: the first measurements appear within
   a minute.

The [documentation](docs/html/index.html) covers each page of the interface, alerts, security, NAT, logs, remote
updates and the API. Engineers will find the architecture, manual installation, sizing and the test lab in the
[technical guide](docs/TECHNICAL.md).

## Contact

SYNTRAF is developed in the open, and contributions and feedback are welcome: open an
[issue](https://github.com/lbsou/syntraf/issues) or write to louis-berthier.soulliere @ hotmail [dot] com.
