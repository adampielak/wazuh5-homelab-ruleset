#!/usr/bin/env bun
/**
 * A scripted_metric that compares every login with every failure stops at the Painless loop limit,
 * and the whole monitor run fails with it.
 *
 * Painless allows about 1,000,000 loop statements per script execution
 * ("The maximum number of statements that can be executed in a loop has been reached.").
 * A reduce_script with nested loops over logins and failures of one address reaches that at about
 * 1000 failures and 1000 logins in the window. The error fails the search, so the monitor sees no
 * address in that run, and the dry run reports an empty error string. The repository monitor sorts
 * both lists and walks them once, so the same data and far larger amounts give the right count.
 *
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/loop-limit.ts
 */
import { createIndex, dryRun, failures, load, login, repositoryMonitor, clear } from "./auth-events";
import { check, reproduce, throwawayOpenSearch } from "./lib";

const OTHER = "198.51.100.7"; // an ordinary attack from another address in the same run
const busy = (f: number, l: number) => [
  ...failures(f, 0).map((e, k) => ({ ...e, at: -590 + (k % 580) })),
  ...Array.from({ length: l }, (_, k) => login(-5 - (k % 5))),
];
const attack = [...failures(5, -300, { ip: OTHER }), login(-200, { ip: OTHER })];

/** The first version of the monitor: every login against every failure. */
function nested() {
  const m = repositoryMonitor();
  m.inputs[0].search.query.aggregations.by_source.aggs.failures_before_login.scripted_metric.reduce_script =
    "int most = 0; for (a in states) { if (a == null) continue; for (login in a.logins) { int n = 0; for (b in states) { if (b == null) continue; for (failure in b.failures) { if (failure <= login && failure >= login - params.window_ms) { n++ } } } if (n > most) { most = n } } } return most;";
  return m;
}

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  await createIndex(api);

  await load(api, [...busy(1000, 900), ...attack]);
  check("900 logins x 1000 failures, nested loops", await dryRun(api, nested(), 0), { error: null, buckets: ["192.0.2.10", OTHER].sort() });

  await clear(api);
  await load(api, [...busy(1000, 1000), ...attack]);
  check("1000 logins x 1000 failures, nested loops: the run fails and the other attack is missed", await dryRun(api, nested(), 0), { error: "", buckets: [] });
  check("the same events, repository monitor", await dryRun(api, repositoryMonitor(), 0), { error: null, buckets: ["192.0.2.10", OTHER].sort() });

  await clear(api);
  await load(api, [...busy(100000, 10000), ...attack]);
  check("10000 logins x 100000 failures, repository monitor", await dryRun(api, repositoryMonitor(), 0), { error: null, buckets: ["192.0.2.10", OTHER].sort() });
});
