#!/usr/bin/env bun
/**
 * An Active Response monitor raises an alert for every change of a case, but creates no request.
 *
 * The monitor copies the whole wazuh object of the finding into the request, and the mapping of
 * wazuh-active-responses is strict without the case field. The alert shows no error. Without a
 * case the request is created, so:
 * - a finding whose case is opened before the monitor runs gets no response at all,
 * - removing the case (Clean case) sends the response a second time.
 *
 * This counts alerts and requests in the index. It does not cover the execution on an agent: the
 * requests name an agent and an executable that do not exist.
 *
 * Needs a Wazuh 5 test installation. Creates and removes a notification channel, a monitor, two
 * synthetic findings and their requests.
 * Usage: the WAZUH_INDEXER_* variables of scripts/cm.ts and REPRODUCER_CONFIRM=test-installation,
 *        bun reproducers/active-response-case-edit.ts
 */
import { check, must, reproduce, sleep, syntheticFinding, wazuhIndexer, type Doc } from "./lib";

await reproduce(async () => {
  const api = await wazuhIndexer();
  const run = `reproducer-ar-${Date.now()}`;
  const cleanup: (() => Promise<unknown>)[] = [];
  try {
    const monitorWith = async (id: string) => {
      await must(api, "POST", "/_plugins/_notifications/configs", {
        config_id: id,
        config: {
          name: id,
          description: "synthetic",
          config_type: "active_response",
          is_enabled: true,
          active_response: { type: "stateless", executable: "reproducer-does-not-exist", location: "local" },
        },
      });
      cleanup.unshift(() => api("DELETE", `/_plugins/_notifications/configs/${id}`));
      const monitor = await must(api, "POST", "/_plugins/_alerting/monitors", {
        type: "monitor",
        monitor_type: "active_response_monitor",
        name: id,
        enabled: false,
        schedule: { period: { interval: 1, unit: "MINUTES" } },
        inputs: [
          {
            doc_level_input: {
              description: "",
              indices: ["wazuh-findings-v5-other"],
              queries: [{ id: "q", name: "q", query: `wazuh.rule.id:"${id}"`, fields: [], tags: [] }],
            },
          },
        ],
        triggers: [
          {
            document_level_trigger: {
              name: "match",
              severity: "1",
              condition: { script: { source: "query[name=q]", lang: "painless" } },
              actions: [
                {
                  name: "respond",
                  destination_id: id,
                  message_template: { source: "{{ctx.alerts.0.related_doc_ids}}", lang: "mustache" },
                  throttle_enabled: false,
                  action_execution_policy: { action_execution_scope: { per_alert: { actionable_alerts: ["DEDUPED", "NEW"] } } },
                },
              ],
            },
          },
        ],
      });
      cleanup.unshift(() => api("DELETE", `/_plugins/_alerting/monitors/${monitor._id}`));
      const requests = { query: { term: { "wazuh.rule.id": id } } };
      cleanup.unshift(() => api("POST", "/wazuh-active-responses/_delete_by_query?refresh=true", requests));

      /** Run the monitor once and return the totals so far. */
      return async () => {
        await must(api, "POST", `/_plugins/_alerting/monitors/${monitor._id}/_execute?dryrun=false`);
        const alerts = await must(api, "GET", `/_plugins/_alerting/monitors/alerts?monitorId=${monitor._id}&size=100`);
        // the request is written after the run has returned; the control rows below show that 10 s is enough
        await sleep(10);
        await must(api, "POST", "/wazuh-active-responses/_refresh");
        const found = await must(api, "POST", "/wazuh-active-responses/_count", requests);
        return {
          alerts: alerts.totalAlerts,
          alerts_with_error: alerts.alerts.filter((a: Doc) => a.state === "ERROR" || a.error_message).length,
          requests: found.count,
        };
      };
    };
    const finding = async (id: string) => {
      const f = await syntheticFinding(api, id);
      cleanup.unshift(f.remove);
      return f;
    };
    const row = (alerts: number, requests: number) => ({ alerts, alerts_with_error: 0, requests });
    const opened = { title: "Synthetic", status: "active", severity: "low" };

    const first = await monitorWith(`${run}-1`);
    check("no finding yet", await first(), row(0, 0));
    const a = await finding(`${run}-1`);
    check("new finding", await first(), row(1, 1));
    await a.updateCase(opened);
    check("case opened after the first run", await first(), row(2, 1));
    await a.updateCase({ status: "acknowledged" });
    check("case status changed", await first(), row(3, 1));
    await a.removeCase();
    check("case removed (Clean case)", await first(), row(4, 2));

    const second = await monitorWith(`${run}-2`);
    check("second monitor, no finding yet", await second(), row(0, 0));
    const b = await finding(`${run}-2`);
    await b.updateCase(opened);
    check("case opened before the first run", await second(), row(1, 0));
    await b.removeCase();
    check("control: the same finding without the case", await second(), row(2, 1));
  } finally {
    for (const undo of cleanup) await undo();
  }
});
