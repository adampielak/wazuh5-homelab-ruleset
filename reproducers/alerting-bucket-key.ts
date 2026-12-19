#!/usr/bin/env bun
/**
 * Bucket-level monitors that group with `terms` and with `composite` cannot share an alert index.
 *
 * All monitors write to .opendistro-alerting-alerts. The first stored bucket alert decides whether
 * agg_alert_content.bucket.key is text (terms) or an object (composite), and every alert of the
 * other kind is then rejected. The monitor run reports no error and shows the trigger as met.
 *
 * Needs a throwaway OpenSearch: the alert index is deleted between the runs.
 * Usage: OPENSEARCH_URL=http://127.0.0.1:9200 bun reproducers/alerting-bucket-key.ts
 */
import { check, must, remove, reproduce, throwawayOpenSearch, type Client, type Doc } from "./lib";

const INDEX = "repro-bucket-key-events";
const ALERTS = ".opendistro-alerting-alerts";

const GROUPING: Record<string, Doc> = {
  terms: { terms: { field: "source_ip", size: 10 } },
  composite: { composite: { size: 10, sources: [{ source_ip: { terms: { field: "source_ip" } } }] } },
};

const monitor = (name: string, grouping: string) => ({
  type: "monitor",
  monitor_type: "bucket_level_monitor",
  name,
  enabled: false,
  schedule: { period: { interval: 1, unit: "DAYS" } },
  inputs: [{ search: { indices: [INDEX], query: { size: 0, query: { match_all: {} }, aggregations: { by_source: GROUPING[grouping] } } } }],
  triggers: [
    {
      bucket_level_trigger: {
        name: "any bucket",
        severity: "1",
        condition: {
          buckets_path: { n: "_count" },
          parent_bucket_path: "by_source",
          script: { source: "params.n >= 1", lang: "painless" },
        },
        actions: [],
      },
    },
  ],
});

async function run(api: Client, groupings: string[]) {
  const ids: string[] = [];
  try {
    const result = [];
    for (const [i, grouping] of groupings.entries()) {
      const created = await must(api, "POST", "/_plugins/_alerting/monitors", monitor(`repro ${i + 1} ${grouping}`, grouping));
      ids.push(created._id);
      const r = await must(api, "POST", `/_plugins/_alerting/monitors/${created._id}/_execute?dryrun=false`);
      const trigger = Object.values<Doc>(r.trigger_results)[0];
      const alerts = await must(api, "GET", `/_plugins/_alerting/monitors/alerts?monitorId=${created._id}`);
      result.push({
        grouping,
        error: r.error ?? trigger.error ?? null,
        buckets_over_threshold: Object.keys(trigger.agg_result_buckets).length,
        stored_alerts: alerts.totalAlerts,
      });
    }
    return result;
  } finally {
    for (const id of ids) await remove(api, "DELETE", `/_plugins/_alerting/monitors/${id}`);
    await remove(api, "DELETE", `/${ALERTS}`);
  }
}

await reproduce(async () => {
  const api = await throwawayOpenSearch();
  try {
    await must(api, "PUT", `/${INDEX}`, { mappings: { properties: { source_ip: { type: "ip" } } } });
    await must(api, "POST", `/${INDEX}/_doc?refresh=true`, { source_ip: "192.0.2.10" });

    const row = (grouping: string, stored_alerts: number) => ({ grouping, error: null, buckets_over_threshold: 1, stored_alerts });
    check("terms first", await run(api, ["terms", "composite"]), [row("terms", 1), row("composite", 0)]);
    check("composite first", await run(api, ["composite", "terms"]), [row("composite", 1), row("terms", 0)]);
    check("composite only", await run(api, ["composite", "composite"]), [row("composite", 1), row("composite", 1)]);
  } finally {
    await remove(api, "DELETE", `/${INDEX}`);
  }
});
