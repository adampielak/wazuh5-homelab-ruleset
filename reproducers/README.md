# Reproducers

Each script shows one behavior of Wazuh 5.0.0 or of the OpenSearch 3.6.0 Alerting plugin it ships,
on synthetic data. A run prints every step with the expected and the observed value.

| Script | Shows | Runs on |
|---|---|---|
| `alerting-bucket-key.ts` | `terms` and `composite` bucket-level monitors cannot share the alert index: alerts of the second kind are lost without an error | OpenSearch 3.6.0 |
| `doc-level-refire.ts` | a doc-level monitor raises its alert again after every update of the document, which includes every change of a case | OpenSearch 3.6.0 |
| `login-order.ts` | which orders of failed and successful logins raise an alert: counting both, the example of the Wazuh documentation, and `monitors/login-after-failures.json` | OpenSearch 3.6.0 |
| `composite-pages.ts` | a bucket-level monitor with many small pages runs into the script compilation limit and misses addresses | OpenSearch 3.6.0 |
| `alert-lifecycle.ts` | a new attack from an address with an open alert creates no new alert, also when the alert is acknowledged | OpenSearch 3.6.0 |
| `loop-limit.ts` | a `reduce_script` that compares every login with every failure of an address stops at the Painless loop limit; the whole search fails and no address gets an alert. The linear script of `monitors/login-after-failures.json` handles the same events | OpenSearch 3.6.0 |
| `case-lost-comment.ts` | two analysts comment on one case, both saves return 200, one comment is gone | Wazuh 5.0.0 |
| `active-response-case-edit.ts` | an Active Response monitor creates no request for a finding that has a case, and reports no error | Wazuh 5.0.0 |

Exit codes: `0` the behavior is as described, `1` it is different (for example fixed in a newer
version), `2` nothing was tested because the environment does not fit or a request failed,
`3` the cleanup was incomplete; the script lists what to remove by hand.

## On OpenSearch

The scripts delete the alert index, so they refuse a cluster that has Wazuh indices, monitors or
stored alerts. Start a new container for each script:

```bash
docker run --rm -d --name reproducer -p 127.0.0.1:19200:9200 \
  -e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
  opensearchproject/opensearch:3.6.0
until curl -fs http://127.0.0.1:19200/_cluster/health; do sleep 2; done
OPENSEARCH_URL=http://127.0.0.1:19200 bun reproducers/alerting-bucket-key.ts
docker stop reproducer
```

The `checks` workflow runs all six scripts this way. `login-order.ts` raises
`script.max_compilations_rate` of the container, because it evaluates many monitors in a short time.

## On Wazuh

Use a test installation only. The scripts write findings, and `active-response-case-edit.ts` also a
notification channel, a monitor and Active Response requests. They remove what they created. The
requests name an agent and an executable that do not exist.

```bash
# WAZUH_INDEXER_URL, _USER, _PASSWORD_FILE and _CA as for scripts/cm.ts
export REPRODUCER_CONFIRM=test-installation
bun reproducers/case-lost-comment.ts
bun reproducers/active-response-case-edit.ts
```

Last run by hand: 2026-12-19, Wazuh 5.0.0, both exit 0. What an agent does with a request is not
covered.
