#!/usr/bin/env bun
/**
 * A bucket-level monitor stops half way through its pages when there are many of them.
 *
 * Alerting puts the key of the last bucket into the query text of the next page and compiles that
 * text as a script template. Templates may compile 75 times in 5 minutes
 * (script.context.template.max_compilations_rate). After that the run ends with the error
 * "Empty list doesn't contain element at index 0.", sources on later pages get no alert, and
 * active alerts are not completed. The next runs repeat it.
 *
 * Needs a freshly started throwaway OpenSearch: the limit counts everything the node compiled.
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/composite-pages.ts
 */
import { createIndex, crowd, execute, failures, load, login, removeAlerts, repositoryMonitor, store } from "./auth-events";
import { check, must, reproduce, throwawayOpenSearch } from "./lib";

const FIRST = "10.0.0.1"; // sorts before the crowd, on the first page
const LAST = "192.0.2.250"; // sorts after it, on the last page
const attack = (ip: string) => [...failures(5, -300, { ip }), login(-200, { ip })];

const paged = (size: number) => {
  const m = repositoryMonitor();
  m.name = `pages of ${size}`;
  m.inputs[0].search.query.aggregations.by_source.composite.size = size;
  return m;
};

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  const stats = async () => {
    const { nodes } = await must(api, "GET", "/_nodes/stats/script");
    return Object.values<any>(nodes)[0].script as { compilation_limit_triggered: number };
  };
  removeAlerts(api);
  await createIndex(api);

  const run = async (id: string, second: number) => {
    const before = await stats();
    const { error, alerts } = await execute(api, id, second);
    return {
      error,
      limit_hit: (await stats()).compilation_limit_triggered > before.compilation_limit_triggered,
      alerts: alerts.map((a) => `${a.agg_alert_content.bucket_keys} ${a.state}`).sort(),
    };
  };
  const bothActive = [`${FIRST} ACTIVE`, `${LAST} ACTIVE`];
  const stopped = "Empty list doesn't contain element at index 0.";

  await load(api, [...attack(FIRST), ...attack(LAST)]);
  const early = await store(api, paged(10));
  check("2 sources, pages of 10", await run(early, 0), { error: null, limit_hit: false, alerts: bothActive });

  // 1000 quiet addresses: seen by the runs at 0 and at 1700 seconds, when the attacks have left the window
  await load(api, crowd(1000, -10));
  const large = await store(api, paged(1000));
  check("1002 sources, pages of 1000", await run(large, 0), { error: null, limit_hit: false, alerts: bothActive });
  const small = await store(api, { ...paged(10), name: "pages of 10, second monitor" });
  check("1002 sources, pages of 10", await run(small, 0), { error: stopped, limit_hit: true, alerts: [`${FIRST} ACTIVE`] });
  check("the same monitor again", await run(small, 60), { error: stopped, limit_hit: true, alerts: [`${FIRST} ACTIVE`] });
  check("attacks left the window, pages of 10", await run(early, 1700), { error: stopped, limit_hit: true, alerts: bothActive });
});
