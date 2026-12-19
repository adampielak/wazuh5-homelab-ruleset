#!/usr/bin/env bun
/**
 * A doc-level monitor evaluates a document again after every update of that document.
 *
 * In Wazuh 5 a case is stored inside the finding, so opening or changing a case raises the alert of
 * the finding again. `NOT _exists_:wazuh.case.status` stops the repetition, with two side effects:
 * removing the case raises the alert once more, and a finding whose case was opened before the first
 * run of the monitor raises none.
 *
 * The documents only copy the shape of a finding, so a throwaway OpenSearch is enough.
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/doc-level-refire.ts
 */
import { check, must, reproduce, throwawayOpenSearch } from "./lib";

const INDEX = "repro-refire-findings";
const keyword = { type: "keyword" };

const monitor = (name: string, query: string) => ({
  type: "monitor",
  monitor_type: "doc_level_monitor",
  name,
  enabled: false,
  schedule: { period: { interval: 1, unit: "DAYS" } },
  inputs: [{ doc_level_input: { description: "", indices: [INDEX], queries: [{ id: "q", name: "q", query, fields: [], tags: [] }] } }],
  triggers: [
    {
      document_level_trigger: {
        name: "match",
        severity: "1",
        condition: { script: { source: "query[name=q]", lang: "painless" } },
        actions: [],
      },
    },
  ],
});

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  const ids: Record<string, string> = {};
  try {
    await must(api, "PUT", `/${INDEX}`, {
      settings: { number_of_shards: 1, number_of_replicas: 0 },
      mappings: { properties: { wazuh: { properties: { rule: { properties: { level: keyword } }, case: { properties: { status: keyword } } } } } },
    });
    const level = 'wazuh.rule.level:"critical"';
    for (const [name, query] of [["plain", level], ["guarded", `${level} AND NOT _exists_:wazuh.case.status`]])
      ids[name] = (await must(api, "POST", "/_plugins/_alerting/monitors", monitor(`repro ${name}`, query)))._id;

    const alerts = async () => {
      const total: Record<string, number> = {};
      for (const [name, id] of Object.entries(ids)) {
        await must(api, "POST", `/_plugins/_alerting/monitors/${id}/_execute?dryrun=false`);
        total[name] = (await must(api, "GET", `/_plugins/_alerting/monitors/alerts?monitorId=${id}`)).totalAlerts;
      }
      return total;
    };
    const finding = { wazuh: { rule: { level: "critical" } } };
    const withCase = (status: string) => ({ wazuh: { ...finding.wazuh, case: { status } } });
    const write = (id: string, doc: unknown) => must(api, "PUT", `/${INDEX}/_doc/${id}?refresh=true`, doc);

    check("no finding yet", await alerts(), { plain: 0, guarded: 0 });
    await write("f1", finding);
    check("new finding", await alerts(), { plain: 1, guarded: 1 });
    check("monitor runs again, nothing changed", await alerts(), { plain: 1, guarded: 1 });
    await write("f1", withCase("active"));
    check("case opened", await alerts(), { plain: 2, guarded: 1 });
    await write("f1", withCase("acknowledged"));
    check("case status changed", await alerts(), { plain: 3, guarded: 1 });
    await write("f1", finding);
    check("case removed (Clean case)", await alerts(), { plain: 4, guarded: 2 });
    await write("f2", finding);
    await write("f2", withCase("active"));
    check("second finding, case opened before the monitor ran", await alerts(), { plain: 5, guarded: 2 });
  } finally {
    for (const id of Object.values(ids)) await api("DELETE", `/_plugins/_alerting/monitors/${id}`);
    for (const i of [INDEX, ".opendistro-alerting-alerts", ".opensearch-alerting-finding*", ".opensearch-alerting-queries*"])
      await api("DELETE", `/${i}`);
  }
});
