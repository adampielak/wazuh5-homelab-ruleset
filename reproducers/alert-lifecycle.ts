#!/usr/bin/env bun
/**
 * One address has at most one open alert per trigger, whatever happens in the meantime.
 *
 * A second attack while the alert is active creates no new alert. An acknowledged alert stays
 * acknowledged through later attacks. A new alert appears only after the old one was completed,
 * which takes a run without the bucket.
 *
 * Needs a throwaway OpenSearch.
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/alert-lifecycle.ts
 */
import { createIndex, execute, failures, load, login, removeAlerts, repositoryMonitor, store } from "./auth-events";
import { check, must, reproduce, throwawayOpenSearch } from "./lib";

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  removeAlerts(api);
  await createIndex(api);
  const id = await store(api, repositoryMonitor());
  const attack = (at: number) => load(api, [...failures(5, at), login(at + 10)]);
  const known: string[] = [];
  const run = async (second: number) => {
    const { error, alerts } = await execute(api, id, second);
    if (error) throw new Error(error);
    for (const a of alerts) if (!known.includes(a.id)) known.push(a.id);
    return alerts.map((a) => `alert ${known.indexOf(a.id) + 1} ${a.state}`).sort();
  };

  await attack(0);
  check("attack", await run(60), ["alert 1 ACTIVE"]);
  check("next run, same attack", await run(360), ["alert 1 ACTIVE"]);
  await attack(400);
  check("second attack", await run(460), ["alert 1 ACTIVE"]);
  const [first] = known;
  await must(api, "POST", `/_plugins/_alerting/monitors/${id}/_acknowledge/alerts`, { alerts: [first] });
  await attack(700);
  check("third attack after the acknowledgement", await run(760), ["alert 1 ACKNOWLEDGED"]);
  check("30 minutes without events", await run(2600), ["alert 1 COMPLETED"]);
  await attack(3000);
  check("fourth attack", await run(3060), ["alert 1 COMPLETED", "alert 2 ACTIVE"]);
});
