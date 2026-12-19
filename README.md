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

## Contents

| Integration | Category (index) | Decoder | Rules |
|---|---|---|---|
| `homelab-core` | unclassified | root decoder of the custom space | none |
| `mikrotik-routeros` | network-activity | RouterOS 7 syslog with topics | 8 |
| `proxmox-ve` | system-activity | pvedaemon, pveproxy, pvescheduler, qm, pct, vzdump from journald | 8 |
| `linux-homelab` | system-activity | none: uses the standard space decoders (wazuh-fim, system-auth) | 8 |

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

Monitors (`monitors/`): authentication failures per source address (10 in 10 minutes, any
integration) and a successful login after failures from the same address (5 failures and a login
in 30 minutes).

## Layout

```
ruleset.yml                          custom space settings and integration order
integrations/<name>/integration.yml  integration metadata and category
integrations/<name>/decoders/*.yml   engine decoders, one per file
integrations/<name>/rules/*.yml      Sigma rules, one per file
tests/<name>/*.yml                   test cases: raw event, expected fields, expected rule titles
collectors/<name>/                   agent, rsyslog and RouterOS configuration the integration needs
monitors/*.json                      Alerting monitors for thresholds
scripts/cm.ts                        deploy, promote, test, detectors and monitors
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
```

`deploy` and `test` take integration names to limit the run (`bun scripts/cm.ts test proxmox-ve`).
`deploy` matches existing rules by title, and a renamed rule by its unchanged `detection` block.

Then set up log collection on the agents from `collectors/<name>/`. A rule produces findings only
when a detector includes it; `cm.ts detector` creates the detectors with an empty trigger list, so
add triggers or notification channels in the dashboard if you want alerts sent somewhere.

## Tests

Each case in `tests/<name>/*.yml` is a raw event as the agent sends it, the fields the decoder must
produce and the exact list of rule titles that must match (`rules: []` means none). Cases run
through the Content Manager logtest API on the test space. Files with `decode_space: standard`
decode the event with the Wazuh standard space first and then evaluate this integration's rules on
the result, which is how `linux-homelab` is tested against the vendor decoders.

All examples use documentation addresses (RFC 5737) and made-up names.

## Known limits of Wazuh 5.0.0

- Sigma aggregation (`count() by`, `count(*)`) fails in the custom space: thresholds are Alerting
  monitors instead of rules.
- In a Sigma `|re` pattern a space becomes the literal `_ws_` and `\/` breaks the `/.../`
  delimiter, so the rule silently never matches. Write spaces and slashes as `.`.
- The indexer accepts only fields defined in the Wazuh Common Schema templates
  (`dynamic: strict_allow_templates`), so decoders map to existing fields only.
- Events that reach the manager before it loads newly promoted content are decoded by the old
  version.
- FIM watches a path in real time only if it exists; a listed file that is created later is
  reported by the next scheduled scan.

## License

MIT, see [LICENSE](LICENSE).
