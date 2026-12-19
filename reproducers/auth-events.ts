/** Synthetic logins for the reproducers that run monitors/login-after-failures.json. */
import { readFileSync } from "node:fs";
import { must, removeAtEnd, type Client, type Doc } from "./lib";

export const INDEX = "repro-auth-events";
/** Time zero of every scenario. Monitors run with an explicit period_end, so the clock does not matter. */
export const ZERO = Date.parse("2026-01-01T12:00:00Z");

/** `at` is the time in the log and `arrived` the time the engine received the event, in seconds from ZERO. */
export type Event = { ip?: string; at: number; arrived?: number; action: "failure" | "login"; agent?: string; integration?: string; noStart?: boolean };

export const ATTACKER = "192.0.2.10";
export const failures = (n: number, at: number, more: Partial<Event> = {}): Event[] =>
  Array.from({ length: n }, (_, i) => ({ ip: ATTACKER, at: at + i, action: "failure", ...more }));
export const login = (at: number, more: Partial<Event> = {}): Event => ({ ip: ATTACKER, at, action: "login", ...more });
/** n different addresses with one failure each. */
export const crowd = (n: number, at: number): Event[] =>
  Array.from({ length: n }, (_, i) => ({ ip: `10.${1 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}`, at, action: "failure" }));

const iso = (s: number) => new Date(ZERO + s * 1000).toISOString();

/** The fields and types are those of wazuh-events-v5-* in Wazuh 5.0.0. Three shards, because the script merges shard results. */
export async function createIndex(api: Client) {
  const keyword = { type: "keyword" };
  await must(api, "PUT", `/${INDEX}`, {
    settings: { number_of_shards: 3, number_of_replicas: 0 },
    mappings: {
      properties: {
        "@timestamp": { type: "date_nanos" },
        event: { properties: { action: keyword, start: { type: "date" } } },
        source: { properties: { ip: { type: "ip" } } },
        user: { properties: { name: keyword } },
        wazuh: { properties: { agent: { properties: { name: keyword } }, integration: { properties: { name: keyword } } } },
      },
    },
  });
  removeAtEnd(api, "DELETE", `/${INDEX}`);
}

export const clear = (api: Client) => must(api, "POST", `/${INDEX}/_delete_by_query?refresh=true`, { query: { match_all: {} } });

export async function load(api: Client, events: Event[]) {
  for (let i = 0; i < events.length; i += 5000) {
    const lines = events.slice(i, i + 5000).flatMap((e) => [
      { index: { _index: INDEX } },
      {
        "@timestamp": iso(e.arrived ?? e.at),
        event: { action: e.action === "failure" ? "authentication-failure" : "logged-in", ...(e.noStart ? {} : { start: iso(e.at) }) },
        ...(e.ip ? { source: { ip: e.ip } } : {}),
        user: { name: "anna" },
        wazuh: { agent: { name: e.agent ?? "agent-01" }, integration: { name: e.integration ?? "system-auth" } },
      },
    ]);
    const res = await fetch(`${process.env.OPENSEARCH_URL!.replace(/\/$/, "")}/_bulk?refresh=true`, {
      method: "POST",
      headers: { "Content-Type": "application/x-ndjson" },
      body: lines.map((l) => JSON.stringify(l)).join("\n") + "\n",
    });
    const body: any = await res.json();
    if (!res.ok || body.errors) throw new Error(`bulk: ${JSON.stringify(body).slice(0, 400)}`);
  }
}

/** The monitor of this repository, pointed at the synthetic index and never scheduled. */
export function repositoryMonitor(): Doc {
  const m = JSON.parse(readFileSync(new URL("../monitors/login-after-failures.json", import.meta.url), "utf8"));
  m.enabled = false;
  m.inputs[0].search.indices = [INDEX];
  return m;
}

const at = (seconds: number) => `period_end=${ZERO + seconds * 1000}ms`;

function result(r: Doc) {
  const trigger = Object.values<Doc>(r.trigger_results ?? {})[0];
  return { error: (r.error ?? r.input_results?.error ?? trigger?.error ?? null) as string | null, buckets: Object.keys(trigger?.agg_result_buckets ?? {}).sort() };
}

/** Evaluate a monitor without storing it. */
export const dryRun = async (api: Client, monitor: Doc, seconds: number) =>
  result(await must(api, "POST", `/_plugins/_alerting/monitors/_execute?dryrun=true&${at(seconds)}`, monitor));

export async function store(api: Client, monitor: Doc): Promise<string> {
  const { _id } = await must(api, "POST", "/_plugins/_alerting/monitors?refresh=wait_for", monitor);
  removeAtEnd(api, "DELETE", `/_plugins/_alerting/monitors/${_id}`);
  return _id;
}

/** Run a stored monitor as the schedule would at that time, and list its alerts. */
export async function execute(api: Client, id: string, seconds: number) {
  const { error } = result(await must(api, "POST", `/_plugins/_alerting/monitors/${id}/_execute?dryrun=false&${at(seconds)}`));
  await must(api, "POST", "/_refresh");
  const { alerts } = await must(api, "GET", `/_plugins/_alerting/monitors/alerts?monitorId=${id}&size=100`);
  return { error, alerts: alerts as Doc[] };
}

/** The alert index outlives the monitors, so it goes last. */
export const removeAlerts = (api: Client) => removeAtEnd(api, "DELETE", "/.opendistro-alerting-alerts");
