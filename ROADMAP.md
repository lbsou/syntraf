# SYNTRAF roadmap

`[X]` done, `[~]` partly done, `[ ]` to do. Updated 2026-12-07 (version 0.45.202).

## Done

v0.2 - Getting things done aka ANT
 [X] Multiple topologies (full mesh, hub & spoke, dual hub)
 [X] iperf3 test
 [X] TOML config file with validation of every field
 [X] Saving metrics to InfluxDB 2, then VictoriaMetrics (recommended)
 [X] Viewing metrics in Grafana dashboards
 [X] Dynamic IP client
 [X] 1 sec resolution
 [X] Basic webui with:
    [X] Clients system stats, system infos and status
    [X] Remote action: reconnect

v0.3 - A step back aka MOONWALK
 [X] Run as a service: systemd, launchd, Windows scheduled task (offline install packages)
 [X] Restart compatibility (Windows and Linux): supervisor, restart from the webui, rollback of a failed update
 [X] Fix high loss stability (db insertion not regular)

v0.4 - The makeover aka CINDERELLA
 [X] Edit clients, mesh groups, profiles, databases, tokens and server settings from the webui (no TOML editing)
 [X] Description field for group and client
 [X] Show in webui the potential and actual client bandwidth usage
 [X] Capacity guardrails: a change that multiplies the flows is refused or asks for confirmation
 [X] Live map of probes and links (loss, MOS, latency, jitter, out-of-order, path MTU, host load) with time replay
 [X] Flows disabled from the map: per direction and per test (echo, iperf3 UDP, iperf3 TCP), with a reason
 [ ] Map editing beyond flows: add or remove a member of a mesh group from the map
 [X] Remote action: pause (the probe stays connected, nobody measures it)
 [X] Fix memory leak in client status webui [FIXED 2022-07-13 - LBS]

v0.5 - On the other side lies the truth - SUBMARINE
 [X] UDP ping: round-trip latency with TWAMP-Light, behind a NAT too
 [X] Voice quality score (MOS, ITU-T E-model, with half the round trip as delay), loss bursts, correlation matrix
 [X] Scheduled TCP throughput tests (auto window from the bandwidth-delay product)
 [X] DSCP marking check (rewrite detected in each direction)
 [X] Clients behind a NAT or a firewall (iperf3 --bidir, NAT detection and keepalive)
 [X] Inbound reachability test: peers try to reach the ports of a probe (firewall, NAT), automatic and on demand
 [X] Pairs left unmeasured (both probes outbound only) shown in the topology summary
 [X] Probe addresses: interfaces learned at each connection, same-network address chosen per pair, address forced
     per peer, preferred address per probe for all its peers (PREFERRED_ADDRESS, 0.45.187)

v0.6 - Better understanding of what's going on - PULSAR
 [X] Alerts: robust baseline per flow and metric, out-of-baseline alerts in the webui and Grafana
 [X] Probe health alerts (disconnected, buffered measurements) and clock offset / drift alerts
 [X] Maintenance windows per probe or mesh group (once or weekly)
 [X] Network path (MTR-like traceroute) on demand and automatically when an alert opens
 [X] SYNTRAF health on /metrics (Prometheus format), health dashboard, Zabbix template
 [X] Restarts, updates and rollbacks as annotations on the Grafana graphs
 [X] Save client logs to server, search, syslog / CEF forwarding to a SIEM
 [X] Probe system stats (CPU, busiest core, memory, interface rx / tx) kept in VictoriaMetrics, scraped from /metrics
 [X] Probe system stats in the Grafana health dashboard and on the live map

v0.7 - Add security aka K9
 [X] User login and user management
 [X] API security (API tokens, CSRF, security headers, HTTPS)
 [X] Client auth: enrollment approval, pinned keys, per-client tokens, proof of possession
 [X] Server pinned by the probes, signed releases, CSR and certificates from your CA
 [ ] Roles and SSO: moved to v1.2 (read only) and v1.6 (operator / admin, per mesh group, SSO, MFA)

v0.8 - Governance
 [X] Database retention status, VictoriaMetrics snapshots, purge of orphan data
 [X] Audit log, configuration versions (compare, restore)
 [X] Rename a probe without losing its history

v0.9 - Updates
 [X] Update clients remotely (light probe package, rollback, deployment groups / waves)
 [X] Offline install packages: Debian, RHEL, Alpine, Windows, macOS; server with VictoriaMetrics and Grafana

v0.91 - Translation
 [X] Translation framework (English, French)

v1.0
 [X] MTR extension (see network path, v0.6)
 [X] Documentation (docs/html/index.html)

## Next

v1.1 - See further aka LENS (finish what is started)
 [X] Out-of-order packets (iperf3v reports them at every interval since 3.22.1-v4; Grafana and live map)
 [X] Remote updates deliver iperf3v too (bundle per platform, in the folder of each release, catch-up at connection)
 [X] iperf3v 3.22.1-v5: two ESnet fixes from after 3.22.1 (RSA token that fails to decrypt, unterminated cookie)
 [X] Path MTU discovery, alert when it drops (echo with DF, both directions; drop and fragmentation alerts)
 [X] One-way latency: probes keep a SYNTRAF clock synchronized on the server, the echo timestamps with it;
     each direction with its error bound in Grafana and on the live map, alerts, MOS from its own direction

v1.2 - Find the cause aka STETHOSCOPE
 [X] Detect a probe that answers by another interface: the reachability test sees UDP received by the probe whose
     replies never come back ("replies lost", not "blocked"); a probe health alert names the address and the probe's
     other addresses and proposes PREFERRED_ADDRESS; retested after 30 min so the alert closes once fixed (0.45.196)
 [X] Replies leave by the address that received the request (echo reflector, iperf3 listeners with -B, the
     reachability listener), instead of listening on 0.0.0.0 and letting the routing table choose (B200, W34650;
     lab: c3 with a second address its peers use, 0 % loss on echo and iperf3)
 [X] Interface used by the measurements reported by the probe and kept: name, type (Ethernet, Wi-Fi, VPN) and, for
     Wi-Fi, SSID, BSSID, signal and link rate (per peer, every 30 s; /metrics and the live map; Windows Wi-Fi not yet
     seen on a real Wi-Fi probe)
 [ ] (Postponed 2026-12-07) Inbound connections per address and per peer, direction chosen per pair (design of
     2026-11-26; done when: a pair where only one side can be reached is measured in both directions by that side)
 [X] "No data" alert: an expected flow without any measurement for 10 minutes, both probes connected, opens a health
     alert naming the pair (silent during a maintenance)
 [X] Probe diagnosis, "why does this probe receive nothing": one page per probe that runs the existing checks in
     order (session, clock, address used by each peer, reachability, iperf3 processes and port holders, disabled
     flows, pause, maintenance) and ends with a cause and an action
 [X] Diagnostic bundle: one download (configuration without secrets, status, addresses, reachability, last logs)
     to hand to someone else without giving any access
 [X] Read-only access: API tokens with a read scope and a read-only user role (done when: a read token gets 403
     on every change and cannot reveal a token)

v1.3 - Tell someone aka HERALD
 [ ] Alert notifications by email (SMTP relay), at opening and closing, silent during a maintenance window (done
     when: an alert of the lab reaches a mailbox through an SMTP relay, with a test button)
 [ ] Webhook notifications (Teams, Slack, ntfy), on the same rules as email
 [ ] Acknowledge, comment or mute an alert (who, when, cause), in the audit log; a muted alert stays visible but
     notifies nobody
 [ ] Absolute thresholds (SLO) per profile beside the baseline: a flow that has always been bad must alert too
 [ ] Group simultaneous alerts into one incident (same probe or common link, from the correlation)

v1.4 - Show the boss aka LEDGER
 [ ] Site investigation report (HTML / PDF): one probe over a period against the rest of the mesh (loss, jitter,
     MOS, latency, path and MTU changes, alerts)
 [ ] Periodic SLA report (PDF / HTML): availability, loss / jitter / MOS percentiles, worst links, trend
 [ ] Export an incident's data (CSV / JSON around an alert)
 [ ] Tags on probes (site, region, provider, link type): kept in the configuration, published as one info series
     per probe and joined at query time; filters in the live map, the dashboards and the reports (done when:
     changing a tag needs no rewrite of the stored measurements)

v1.5 - Reach out aka SONAR
 [x] Targets outside the mesh: ping, TCP connect, DNS resolution, HTTP(S) (TTFB, TLS), iperf3 to an outside server;
     per mesh group or per probe, synchronized or spread (page Targets, dashboard 5 · External targets)
 [x] Teams path from a probe (STUN type; the MNAT type runs the Network Assessment Tool on Windows probes, still to be
     validated on a real Windows probe running as SYSTEM): round trip and loss toward the Teams transport relays (UDP 3478) with STUN binding
     requests, and HTTPS to the Teams endpoints, beside the mesh measurements of the same probe. No Microsoft API
     generates synthetic Teams media (only the Network Assessment Tool, Windows): to verify first, the relays answer
     an unauthenticated STUN binding request
 [ ] Real Teams call quality per site from Microsoft Graph (callRecords: loss, jitter, network MOS per stream; needs
     the CallRecords.Read.All consent of the tenant), beside the mesh measurements of the probes of the same site
 [ ] MOS for the codecs of Teams (Opus and SILK use the G.711 values today)
 [ ] IPv6 flows, side by side with IPv4

v1.6 - Automate aka GEARS
 [ ] Declarative configuration: export / import everything in one file, idempotent API (Ansible, Terraform)
 [ ] Scheduled changes (apply a change at a given time, with the existing preview and diff)
 [ ] Roles operator and admin, access restricted per mesh group
 [ ] SSO (OIDC, LDAP / AD) and MFA (TOTP) for local accounts
 [ ] Docker images of the server and the probe
 [ ] Compress config before sending to client (only if a configuration becomes too large for the channel)

## Project hygiene

 [ ] CI: run the unit tests (lab/tests) and a linter on each push to master (latest.yml only tags; bundle-versions.yml
     runs two test files, weekly)
 [ ] Linux probes on RHEL, Debian and Alpine, each one tested at each release (others best effort)
 [X] Remove the old web interfaces (lib/web_ui, lib/webui_kindafixed, lib/st_webui.py1)
 [X] Rename lib/web_ui_kindafixed2 → lib/webui
 [X] Remove debug files from the repository root (thread_status.txt, threads.txt, client_status.txt, fake_data/)
 [ ] Remove the dead modules: lib/st_map.py and lib/st_covariance.py (fully commented out), lib/st_latency.py
     (old UDP / TCP ping, only imported)
 [ ] Split the large modules (st_mesh.py, st_conf_validation.py, st_mesh_group_ops.py)
 [ ] Finish the validation of listeners (TODO in st_conf_validation.py)
