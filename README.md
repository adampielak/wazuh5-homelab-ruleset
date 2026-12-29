# wazuh5-homelab-ruleset

Detection content for Wazuh 5 aimed at the usual homelab stack: MikroTik RouterOS, Proxmox VE and
Linux hosts. Decoders are Wazuh engine YAML, rules are Sigma YAML, thresholds are Alerting monitors.
Everything is deployed through the Content Manager API and covered by test cases that run on the
Wazuh engine itself.

The rules cover what the content shipped with Wazuh 5.0.0 does not: RouterOS and Proxmox VE have
no vendor decoders, and the vendor Linux rules are either generic (any file created, modified or
deleted; any sudo call) or depend on Sysmon for Linux. The articles in the
[wazuh.blog](https://wazuh.blog) series explain each file.

Tested on Wazuh 5.0.0 (all-in-one, Ubuntu 24.04 agent), RouterOS 7.26, Proxmox VE 9.3.

## Articles

English, with the Polish version in brackets:

- [Wazuh 5 custom ruleset as code: decoders, Sigma, tests and detectors](https://wazuh.blog/en/blog/wazuh-5-custom-ruleset/) ([PL](https://wazuh.blog/blog/wazuh-5-wlasny-ruleset/))
- [Wazuh 5 and MikroTik RouterOS: decoder, Sigma rules and tests](https://wazuh.blog/en/blog/wazuh-5-mikrotik-routeros/) ([PL](https://wazuh.blog/blog/wazuh-5-mikrotik-routeros/))
- [Wazuh 5 and Proxmox VE: journald decoder, Sigma rules and tests](https://wazuh.blog/en/blog/wazuh-5-proxmox-ve/) ([PL](https://wazuh.blog/blog/wazuh-5-proxmox-ve/))
- [Wazuh 5 and Linux: Sigma rules for sudo, SSH and FIM without a custom decoder](https://wazuh.blog/en/blog/wazuh-5-linux-sudo-ssh-fim/) ([PL](https://wazuh.blog/blog/wazuh-5-linux-sudo-ssh-fim/))
- [Wazuh 5 and Windows: what the vendor rules catch and how to add your own](https://wazuh.blog/en/blog/wazuh-5-windows-detection/) ([PL](https://wazuh.blog/blog/wazuh-5-windows-detekcja/))
- [Wazuh 5 and nginx: what the vendor rules detect and what they miss](https://wazuh.blog/en/blog/wazuh-5-nginx-detection/) ([PL](https://wazuh.blog/blog/wazuh-5-nginx-detekcja/))
- [Wazuh 5: event correlation and thresholds in Alerting monitors](https://wazuh.blog/en/blog/wazuh-5-event-correlation-alerting/) ([PL](https://wazuh.blog/blog/wazuh-5-korelacja-zdarzen-alerting/))
- [Wazuh 5 Case Management: how cases work and what they lack](https://wazuh.blog/en/blog/wazuh-5-case-management/) ([PL](https://wazuh.blog/blog/wazuh-5-sprawy-case-management/))
- [Wazuh 5 in CI/CD: ruleset tests on the real engine, promotion and rollback](https://wazuh.blog/en/blog/wazuh-5-ruleset-ci-cd-testing/) ([PL](https://wazuh.blog/blog/wazuh-5-testowanie-rulesetu-ci-cd/))

## Contents

| Integration | Category (index) | Decoder | Rules |
|---|---|---|---|
| `homelab-core` | unclassified | root decoder of the custom space | none |
| `mikrotik-routeros` | network-activity | RouterOS 7 syslog with topics | 8 |
| `proxmox-ve` | system-activity | pvedaemon, pveproxy, pvescheduler, qm, pct, vzdump from journald | 8 |
| `linux-homelab` | system-activity | none: uses the standard space decoders (wazuh-fim, system-auth) | 8 |
| `windows-homelab` | system-activity | none: uses the standard space decoders (windows, EventChannel) | 2 |
| `nginx-homelab` | applications | none: uses the standard space decoders (apache-access for the access log, nginx-error) | 9 |

Rules per integration:

- **mikrotik-routeros**: login from a public address, login over a clear-text service (telnet, ftp,
  http, api), a clear-text service enabled, user created in or moved to the full group, logging
  configuration changed, input-chain accept rule added, dst-nat rule added, script that downloads code.
- **proxmox-ve**: login failure for root@pam, login failure from a public address, node shell opened
  from the web UI, guest destroyed, hookscript or QEMU args set, snapshot rolled back, snapshot
  deleted, backup failed.
- **linux-homelab**: sudoers changed, systemd unit created in /etc, cron job created or changed,
  /etc/ld.so.preload created or changed, PAM configuration changed, SSH authorized_keys changed,
  interactive root shell through sudo, SSH login accepted from a public address.
- **windows-homelab**: PowerShell started with an encoded command (Sysmon 1, Security 4688), service
  installed from outside the Windows and Program Files folders or from a Temp folder (System 7045,
  high; the standard `normalized-host` rule reports every new service at low). Defender 1116 and
  1117 need no rule here: the standard `normalized-threats` rule covers them. The Sysmon and Defender
  channels need collectors/windows-homelab/agent.conf.
- **nginx-homelab**: encoded path traversal, JNDI lookup string in the request, request for a
  secret or credentials file, such a file served with status 200, PHP file requested from an upload
  directory, CONNECT request (access log); basic authentication failure, rate limit rejection,
  ModSecurity denial (error log). The standard space decodes the nginx access log with the
  apache-http integration (`event.dataset: apache-access`) and applies its rules; these rules cover
  what those do not. The standard nginx integration only decodes the error log and ships disabled:
  `standard_enable` in ruleset.yml makes `cm.ts deploy` enable it.

Monitors (`monitors/`):

| File | Type | Alerts on |
|---|---|---|
| `auth-failures-per-source.json` | bucket-level | 10 authentication failures from one address in 10 minutes, any integration |
| `login-after-failures.json` | bucket-level | 5 failures in the 10 minutes before a successful login, from one address |
| `new-critical-finding.json` | doc-level | a new finding with rule level critical that has no case |
| `cases-unacknowledged.json` | bucket-level | a case with severity high or critical, or priority high or urgent, still `active` 30 minutes after it was opened |
| `cases-stale.json` | bucket-level | an `active` or `acknowledged` case without an update for 24 hours |
| `web-findings-per-source.json` | bucket-level | 5 findings in `wazuh-findings-v5-applications` from one address in 10 minutes |
| `web-errors-per-source.json` | bucket-level | 50 web responses with status 4xx to one address in 5 minutes |

## Layout

```
ruleset.yml                          custom space settings and integration order
ci/                                  compose override and certificate nodes for the engine workflow
integrations/<name>/integration.yml  integration metadata and category
integrations/<name>/decoders/*.yml   engine decoders, one per file
integrations/<name>/rules/*.yml      Sigma rules, one per file
tests/<name>/*.yml                   test cases: raw event, expected fields, expected rule titles
collectors/<name>/                   agent, rsyslog and RouterOS configuration the integration needs
monitors/*.json                      Alerting monitors for thresholds and cases
scripts/cm.ts                        deploy, promote, test, detectors and monitors
scripts/cases.ts                     list, open and export cases
reproducers/*.ts                     scripts that show the Wazuh and Alerting problems described below
```

## Requirements

- Wazuh 5.0.0 indexer reachable over HTTPS, and a user allowed to use the Content Manager,
  Security Analytics and Alerting APIs.
- [Bun](https://bun.com) 1.2.21 or later (`scripts/cm.ts` uses `Bun.YAML`; no other dependencies).

## Usage

```bash
export WAZUH_INDEXER_URL=https://indexer.example.com:9200
export WAZUH_INDEXER_USER=admin
export WAZUH_INDEXER_PASSWORD_FILE=$HOME/.config/wazuh/indexer-password   # mode 0600
export WAZUH_INDEXER_CA=$HOME/.config/wazuh/root-ca.pem

bun scripts/cm.ts deploy             # create or update everything in the draft space
bun scripts/cm.ts promote draft      # draft -> test
bun scripts/cm.ts test               # run tests/ against the test space
bun scripts/cm.ts promote test       # test -> custom: the manager loads it within a few minutes
bun scripts/cm.ts detector           # one Security Analytics detector per integration
bun scripts/cm.ts monitor            # create or update the monitors in monitors/
bun scripts/cm.ts status             # content per space
bun scripts/cm.ts wait 900           # wait until the engine has the standard space (fresh install, CI)
```

`deploy` and `test` take integration names to limit the run (`bun scripts/cm.ts test proxmox-ve`).
`deploy` matches existing rules by title, and a renamed rule by its unchanged `detection` block.

Then set up log collection on the agents from `collectors/<name>/`. A rule produces findings only
when a detector includes it; `cm.ts detector` creates the detectors with an empty trigger list, so
add triggers or notification channels in the dashboard if you want alerts sent somewhere.

## Monitors

The monitors have no actions. Add a notification channel to the trigger, or the alerts are visible
only under **Explore > Alerting**. The Alerting plugin allows 10 monitors by default
(`plugins.alerting.monitor.max_monitors`).

All bucket-level monitors here group with a `composite` aggregation, like the Wazuh documentation.
Do not mix them with monitors that group with `terms` or `multi_terms`: every monitor writes to the
same index, `.opendistro-alerting-alerts`, and the first stored alert decides whether
`agg_alert_content.bucket.key` is text or an object. Alerts of the other kind are then rejected. The
monitor reports no error, shows the trigger as met, and sends no notification. The first version of
`auth-failures-per-source.json` and `login-after-failures.json` (commit a499a2f) used `terms`.

Check an existing installation:

```
GET .opendistro-alerting-alerts/_mapping/field/agg_alert_content.bucket.key*
```

A `key` of type `text` means that composite monitors store nothing. The mapping stays after the
`terms` monitors are changed or deleted; it goes away only with the index, which is a system index
(admin certificate needed) and holds the current alerts. `cm.ts monitor` checks the
mapping first and prints a warning in this case.

`new-critical-finding.json` lists the data streams one by one because doc-level monitors accept no
index patterns. Keep its `NOT _exists_:wazuh.case.status` condition: a doc-level monitor evaluates a
finding again after every change of its case.

`login-after-failures.json` counts the failures before each successful login in a `scripted_metric`.
The order comes from `event.start`, the time in the log, and falls back to `@timestamp`, the time the
event arrived. The query window is 30 minutes of arrival time, so failures that arrive a little after
the login still count; the 10 minutes before the login are a separate parameter, `window_ms`. Up to
commit c51a9da the monitor only counted both kinds of events, in any order.

The `reduce_script` sorts the failures and the logins of an address and walks both lists once. The
first version compared every login with every failure. Painless stops a script after about 1,000,000
loop statements, so at about 1000 failures and 1000 logins of one address the whole search failed:
the monitor reported an input error with an empty message, created no alert, and no other address
got an alert in that run either. `reproducers/loop-limit.ts` shows both scripts on the same events.
The loop limit applies to the sorted version too, but its loops grow with the number of events of an
address, not with their product. It still keeps the time of every failure and login of an address from
the window in memory.

The threshold `params.n >= 5` is in two places: the `bucket_selector` that drops addresses below it
and the trigger. Change both together; `bun test` rejects a monitor where the two scripts differ.

Keep `size` of the `composite` aggregations at 1000 or more. Every page of a monitor is one compilation
of a script template, and OpenSearch allows 75 of them in 5 minutes for all monitors of a node. Above
that a run stops with `Empty list doesn't contain element at index 0.`: addresses on later pages
get no alert, and active alerts are not completed.

An address has one open alert per trigger. Later attacks from it do not create another one, also when
the alert is already acknowledged, until a run no longer finds the address in the window.

## Cases

In Wazuh 5 a case is the `wazuh.case` object inside one finding document. `scripts/cases.ts` covers
what the dashboard does not: the list across all findings regardless of the time picker, one case
text for many findings, and an export that outlives the findings retention.

```bash
bun scripts/cases.ts list --status active,acknowledged
bun scripts/cases.ts set --query 'wazuh.rule.title:"Example rule" AND wazuh.agent.name:agent-01' \
  --status error --severity low --title "Known backup job" --comment "Expected, see change 1234"
bun scripts/cases.ts export closed-cases.ndjson
```

`set` is a dry run until `--apply` is given, skips findings that already have a case and sends at
most 10 findings per request, the default limit of the endpoint. `export` writes whole findings to a
new file with mode 0600.

## Tests

Each case in `tests/<name>/*.yml` is a raw event as the agent sends it, the fields the decoder must
produce and the exact list of rule titles that must match (`rules: []` means none). Cases run
through the Content Manager logtest API on the test space. Files with `decode_space: standard`
decode the event with the Wazuh standard space first and then evaluate this integration's rules on
the result, which is how `linux-homelab` is tested against the vendor decoders.

`bun test` needs no installation. It checks the monitors and rules for the mistakes listed in this file
(a `terms` aggregation, small `composite` pages, a doc-level query without the case condition, a space or slash in `|re`, a rule without
a matching test) and runs `cases.ts` against a fake indexer. It does not evaluate decoders or rules.

The `engine` workflow (`.github/workflows/engine.yml`) evaluates them. On every pull request that
touches `integrations/`, `tests/`, `ruleset.yml`, `scripts/cm.ts` or `ci/`, it starts the Wazuh
indexer and manager 5.0.0 from [wazuh-docker](https://github.com/wazuh/wazuh-docker) (single-node,
without the dashboard) on a GitHub-hosted runner, then runs `cm.ts wait`, `deploy`, `promote draft`
and `test`. Content goes no further than the test space. The first green run took about two minutes
([run 50564420150](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50564420150)). A fresh
indexer loads the standard space into the engine about half a minute after the standard decoders
are indexed; before that, logtest answers `The 'standard' environment does not exist.`, which is
what `cm.ts wait` waits out. A decoder the engine rejects fails `deploy` with the engine's message;
a wrong decoder mapping, rule or expected value fails `test`, which prints the field or rule that
differs.

The manual `promotion-lab` workflow (`ci/promotion-lab.ts`) measures what CI does not do: promotion
test -> custom and rollback. On the same throwaway stack it promotes the repository content (A),
then three times releases a faulty decoder (B) and rolls back to A, sending a Proxmox VE probe
event into the manager's engine every 5 seconds. In
[run 50575297834](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50575297834)
the release commands (`deploy`, `promote draft`, `promote test`) took 3.5–5.8 s, while the manager
started decoding with the new version 81–102 s after `promote test` returned, for releases and
rollbacks alike; the manager log shows the custom space synced on a fixed two-minute cycle
(`analysisd.cm_sync_interval`, 120 s by default in the 5.0.0 source). The first promotion into an
empty custom space applied within about 5 s. All 71 probes decoded by A once the detector existed had a finding, none of the
69 decoded by B. The lab runs the indexer with a 3 GB heap: with 1 GB the parent circuit breaker
rejects searches with HTTP 429 about five minutes after start, when the manager downloads IOC lists.

The manual `windows-lab` workflow (`ci/windows-lab.ts`, events in `ci/windows-events.ts`) checks
how the standard space handles Windows EventChannel events before any custom rule is written. It
sends ten synthetic events (Security 4625, 4688, 4720; Sysmon 1, 3, 11, 13; PowerShell 4104;
System 7045; Defender 1116) as the 5.0.0 agent does: the event XML on one line, queue 102 (`f`,
the EventChannel queue byte) and location `EventChannel`. In
[run 50617775497](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50617775497)
queue and location made no difference: 4625 and Sysmon 1 sent with queue 102, 49 or 1 and location
`EventChannel`, `windows-eventlog` or a file path went through the same decoders
(`windows-event`, then the channel decoder) with the same result, because `windows-event` checks
only that the raw event starts with `<Event xmlns=` and names the Microsoft event schema. In
[run 50621183659](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50621183659)
the same 4625 with a leading space, without `xmlns` or with another attribute before it stopped at
`core-wazuh-message`; single or double quotes around `xmlns` made no difference.

All ten events were normalized. Checked against all 135 standard integrations
([run 50622770054](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50622770054)),
six matched a standard rule: 4625 and 4104 in their Windows integrations, the Sysmon 13 Run key in
three integrations, and 4720, 7045 and Defender 1116 only through the cross-source `normalized-*`
integrations, which match ECS fields from any source (`New user account created`, low;
`System service installed`, low; `Malware file detected`, high). Sysmon 3 and 11 matched nothing
with the made-up process and path, and the Sysmon 1 and 4688 rules describe specific tools, so an
encoded PowerShell command line matched none of them. A coverage check that runs detection only
against the source's own integrations misses the `normalized-*` rules. The lab runs the indexer
with a 3 GB heap (`ci/windows-lab-compose.yml`) and retries on HTTP 429.

All examples use documentation addresses (RFC 5737) and made-up names.

## Known limits of Wazuh 5.0.0

- Sigma aggregation (`count() by`, `count(*)`) fails in the custom space: thresholds are Alerting
  monitors instead of rules.
- In a Sigma `|re` pattern a slash never matches, whether written as `/`, `\/` or `[/]`, and the rule
  fails silently. Write it as `.` or as the range `[.-0]`, which covers `.`, `/` and `0`. A space does
  match: the backend turns it into `_ws_` and the detector's keyword normalizer turns it back. An
  earlier version of this file said that a space never matches; that was wrong. The rules here still
  write a space as `.`, which also works, and `bun test` keeps asking for it
  ([details](https://wazuh.blog/en/blog/wazuh-5-custom-ruleset/)).
- A Sigma `|re` pattern matches anywhere in the value: `-[eE]` matches `-ExecutionPolicy`, and the
  standard rule pattern for `dism.exe` matches `notdism.exe` and `dism.exe.bak`
  ([run 50621333881](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50621333881)).
  Anchor patterns with `^` and `$`.
- The Windows lab rules avoid a backslash in `|re` and bound a folder name with
  `[^a-zA-Z0-9._]` instead of a backslash: `C:\WindowsOld\` does not count as the Windows folder,
  but `C:\Windows Old\` and `C:\Windows-old\` still do, and a file name such as
  `temp-helper.exe` counts as a Temp folder.
- Sigma `contains` is case-sensitive in the detector: `${JNDI:` gives no finding for a
  `${jndi:` list ([run 50632367285](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50632367285)).
  Use `|re` with character classes such as `[jJ][nN][dD][iI]` where the attacker controls case.
- In the nginx lab the standard `nginx` integration, once enabled, decodes the error log as
  `nginx.error` in logtest, but no error line reached any `wazuh-events-v5-*` index within
  15 minutes of the enable, nor after a manager restart
  ([run 50633965559](https://github.com/adampielak/wazuh5-homelab-ruleset/actions/runs/50633965559)).
  Cause unknown. The error-log rules of `nginx-homelab` pass the logtest suite only; check for
  `event.dataset: nginx.error` documents before relying on them.
- The indexer accepts only fields defined in the Wazuh Common Schema templates
  (`dynamic: strict_allow_templates`), so decoders map to existing fields only.
- Events that reach the manager before it loads newly promoted content are decoded by the old
  version.
- The Alerting and case problems have runnable scripts in [reproducers/](reproducers/README.md).
- FIM watches a path in real time only if it exists; a listed file that is created later is
  reported by the next scheduled scan.

## License

MIT, see [LICENSE](LICENSE).
