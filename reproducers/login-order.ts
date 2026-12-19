#!/usr/bin/env bun
/**
 * Which orders of failed and successful logins raise an alert under three trigger conditions.
 *
 *   counts      at least 5 failures and a login in 30 minutes
 *   first-last  the example of the Wazuh documentation: 10 minutes, per address and agent, last login after first failure
 *   before      monitors/login-after-failures.json: at least 5 failures in the 10 minutes before a login
 *
 * Needs a throwaway OpenSearch.
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/login-order.ts
 */
import { clear, crowd, createIndex, dryRun, failures, load, login, repositoryMonitor, type Event } from "./auth-events";
import { check, must, reproduce, throwawayOpenSearch, type Doc } from "./lib";

const FAILED = { filter: { term: { "event.action": "authentication-failure" } } };
const SUCCEEDED = { filter: { term: { "event.action": "logged-in" } } };

/** The repository monitor with another time window, grouping and condition. */
function variant(window: string, sources: Doc[], aggs: Doc, condition: Doc): Doc {
  const m = repositoryMonitor();
  const query = m.inputs[0].search.query;
  query.query.bool.filter[0].range["@timestamp"].gte = `{{period_end}}||-${window}`;
  query.aggregations = { by_source: { composite: { size: 1000, sources }, aggs } };
  m.triggers[0].bucket_level_trigger.condition = { parent_bucket_path: "by_source", ...condition };
  return m;
}
const ip = { source_ip: { terms: { field: "source.ip" } } };
const agent = { agent_name: { terms: { field: "wazuh.agent.name" } } };

const MONITORS = {
  counts: variant("30m", [ip], { failed: FAILED, succeeded: SUCCEEDED }, {
    buckets_path: { f: "failed._count", s: "succeeded._count" },
    script: { source: "params.f >= 5 && params.s >= 1", lang: "painless" },
  }),
  "first-last": variant(
    "10m",
    [ip, agent],
    {
      failed: { ...FAILED, aggs: { first_failure: { min: { field: "@timestamp" } } } },
      succeeded: { ...SUCCEEDED, aggs: { last_success: { max: { field: "@timestamp" } } } },
    },
    {
      buckets_path: { f: "failed._count", s: "succeeded._count", first: "failed>first_failure", last: "succeeded>last_success" },
      script: { source: "params.f >= 5 && params.s >= 1 && params.last > params.first", lang: "painless" },
      gap_policy: "skip",
    },
  ),
  before: repositoryMonitor(),
};

// name, events, and whether counts, first-last and before raise an alert. Monitors run at second 0.
const SCENARIOS: [string, Event[], [boolean, boolean, boolean]][] = [
  ["5 failures, login", [...failures(5, -300), login(-200)], [true, true, true]],
  ["login, 5 failures", [login(-300), ...failures(5, -200)], [true, false, false]],
  ["1 failure, login, 4 failures", [...failures(1, -300), login(-250), ...failures(4, -200)], [true, true, false]],
  ["4 failures, login", [...failures(4, -300), login(-200)], [false, false, false]],
  ["4 failures, login, 1 failure", [...failures(4, -300), login(-200), ...failures(1, -100)], [true, true, false]],
  ["3 failures, login, 2 failures, login", [...failures(3, -300), login(-250), ...failures(2, -200), login(-150)], [true, true, true]],
  ["5 failures and login in the same second", [...Array(5).fill(failures(1, -200)).flat(), login(-200)], [true, false, true]],
  ["6 failures, login 25 minutes later", [...failures(6, -1600), login(-100)], [true, false, false]],
  ["6 failures, no login", failures(6, -300), [false, false, false]],

  ["failures on one agent, login on another", [...failures(5, -300), login(-200, { agent: "agent-02" })], [true, false, true]],
  ["failures in one integration, login in another", [...failures(5, -300, { integration: "mikrotik-routeros" }), login(-200)], [true, true, true]],
  ["100 addresses with one failure each, login", [...crowd(100, -300), login(-200)], [false, false, false]],
  ["no source address", [...failures(5, -300, { ip: undefined }), login(-200, { ip: undefined })], [false, false, false]],

  ["failures from 5 hours arrive together, login", [...[0, 1, 2, 3, 4].flatMap((i) => failures(1, -18000 + i * 3000, { arrived: -100 })), login(-60)], [true, true, false]],
  ["5 failures, login, failures arrive after it", [...failures(5, -300, { arrived: -50 }), login(-200)], [true, false, true]],
  ["5 failures, login, no event.start", [...failures(5, -300, { noStart: true }), login(-200, { noStart: true })], [true, true, true]],
];

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  // many different monitors in a short time: composite-pages.ts shows the limit that this would hit
  await must(api, "PUT", "/_cluster/settings", { transient: { "script.max_compilations_rate": "10000/1m" } });
  await createIndex(api);
  for (const [name, events, expected] of SCENARIOS) {
    await clear(api);
    await load(api, events);
    const actual: boolean[] = [];
    for (const monitor of Object.values(MONITORS)) {
      const { error, buckets } = await dryRun(api, monitor, 0);
      if (error) throw new Error(`${name}: ${error}`);
      actual.push(buckets.length > 0);
    }
    check(`${name} (${Object.keys(MONITORS).join(", ")})`, actual, expected);
  }

  // How long one attack stays visible: the last event is 200 seconds before zero, the window is 30 minutes.
  await clear(api);
  await load(api, [...failures(5, -300), login(-200)]);
  const seen: boolean[] = [];
  for (const second of [-201, -200, 1495, 1505]) seen.push((await dryRun(api, MONITORS.before, second)).buckets.length > 0);
  check("before the login, at the login, 5 s before and after the window leaves the first failure", seen, [false, true, true, false]);
});
