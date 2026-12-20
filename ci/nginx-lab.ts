#!/usr/bin/env bun
/**
 * nginx-lab.ts: how the Wazuh 5.0.0 standard space handles nginx access and error log lines, on the
 * throwaway single-node stack of the engine workflow. Events: ci/nginx-events.ts (synthetic).
 *
 * Part 1, inventory: every standard integration whose title names a web server, proxy or WAF, and
 * the normalized-* ones, with their full decoder and rule documents and the enabled flag.
 * Part 2, queue x location: one access and one error line with queue 49 ('1' LOCALFILE_MQ) and 1,
 * and locations an agent would send (file paths) plus a non-path label.
 * Part 3, decoding: every event with queue 49 and the location of its file, full output and the
 * decoder trace.
 * Part 4, detection: every decoded event against every standard integration.
 *
 * Output: $RUNNER_TEMP/nginx-lab.json (or ./nginx-lab.json); a summary goes to stdout.
 * Environment: the same WAZUH_INDEXER_* variables as scripts/cm.ts.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { EVENTS } from "./nginx-events";

const CM = "/_plugins/_content_manager";
const BASE = process.env.WAZUH_INDEXER_URL!.replace(/\/$/, "");
const AUTH =
  "Basic " +
  Buffer.from(`${process.env.WAZUH_INDEXER_USER}:${readFileSync(process.env.WAZUH_INDEXER_PASSWORD_FILE!, "utf8").trim()}`).toString("base64");
const CA = readFileSync(process.env.WAZUH_INDEXER_CA!, "utf8");
const OUT = join(process.env.RUNNER_TEMP ?? ".", "nginx-lab.json");
type Doc = Record<string, any>;

async function api(method: string, path: string, body?: unknown, attempt = 0): Promise<{ status: number; json: any }> {
  const res = await fetch(BASE + path, {
    method,
    headers: { Authorization: AUTH, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    tls: { ca: CA },
  } as RequestInit);
  const text = await res.text();
  if (res.status === 429 && attempt < 8) { await Bun.sleep(2000 * (attempt + 1)); return api(method, path, body, attempt + 1); }
  try { return { status: res.status, json: JSON.parse(text) }; } catch { return { status: res.status, json: text }; }
}

async function standardDocs(kind: string): Promise<Doc[]> {
  const r = await api("POST", `/wazuh-threatintel-${kind}/_search`, { size: 10000, query: { term: { "space.name": "standard" } } });
  if (r.status !== 200) throw new Error(`${kind}: HTTP ${r.status} ${JSON.stringify(r.json).slice(0, 500)}`);
  return r.json.hits.hits.map((h: Doc) => h._source.document);
}

const pick = (o: any, p: string) => p.split(".").reduce((a, k) => (a == null ? undefined : a[k]), o);
const FIELDS = ["event.dataset", "event.module", "event.kind", "event.category", "event.type", "event.outcome", "wazuh.integration.name", "wazuh.integration.decoders", "wazuh.decoders",
  "source.ip", "source.address", "client.ip", "http.request.method", "http.response.status_code", "url.original", "url.path", "url.query", "user_agent.original", "user.name", "log.level", "message", "error.message"];
const summary = (out: Doc) => Object.fromEntries(FIELDS.map((f) => [f, pick(out, f)]).filter(([, v]) => v !== undefined));

async function normalize(event: string, queue: number, location: string, trace = "ASSET_ONLY"): Promise<Doc> {
  const r = await api("POST", `${CM}/logtest/normalization`, { space: "standard", queue, location, event, trace_level: trace });
  const m = r.json?.message;
  return { http: r.status, error: m?.error ?? (r.status !== 200 ? r.json : undefined), output: m?.output, traces: m?.asset_traces ?? m?.traces };
}
const locationOf = (kind: string) => (kind === "error" ? "/var/log/nginx/error.log" : kind === "access" ? "/var/log/nginx/access.log" : "/var/log/apache2/access.log");

const result: Doc = { started: new Date().toISOString(), inventory: {}, queueLocation: [], decoding: [], detection: [] };

const integrations = await standardDocs("integrations");
const decoders = await standardDocs("decoders");
const rules = await standardDocs("rules");
const decById = new Map(decoders.map((d) => [d.id, d]));
const ruleById = new Map(rules.map((d) => [d.id, d]));
const WEB = /nginx|apache|httpd|modsecurity|iis|haproxy|squid|traefik|envoy|caddy|tomcat|web|http|waf|proxy|normalized/i;
console.log(`standard: ${integrations.length} integrations, ${decoders.length} decoders, ${rules.length} rules`);
for (const i of integrations.filter((x) => WEB.test(x.metadata?.title ?? ""))) {
  const { decoders: d, rules: r, kvdbs, ...rest } = i;
  result.inventory[i.metadata.title] = {
    integration: rest,
    kvdbs,
    decoders: (d ?? []).map((id: string) => decById.get(id) ?? { id, missing: true }),
    rules: (r ?? []).map((id: string) => ruleById.get(id) ?? { id, missing: true }),
  };
  console.log(`  ${i.metadata.title} enabled=${i.enabled} category=${i.category}: ${d?.length ?? 0} decoders, ${r?.length ?? 0} rules`);
}
// decoders whose check or parse mentions nginx, wherever they live
result.nginxDecoders = decoders.filter((d) => /nginx/i.test(JSON.stringify(d))).map((d) => d.name ?? d.id);
console.log(`decoders mentioning nginx: ${JSON.stringify(result.nginxDecoders)}`);

console.log("\nPart 2: queue x location");
for (const ev of EVENTS.filter((e) => e.matrix)) {
  for (const queue of [49, 1]) {
    for (const location of ["/var/log/nginx/access.log", "/var/log/nginx/error.log", "/var/log/syslog", "nginx"]) {
      const n = await normalize(ev.line, queue, location);
      const s = n.output ? summary(n.output) : {};
      result.queueLocation.push({ event: ev.name, queue, location, http: n.http, error: n.error, summary: s });
      console.log(`  ${ev.name} q=${queue} ${location}: HTTP ${n.http} ${n.error ? JSON.stringify(n.error).slice(0, 200) : JSON.stringify(s).slice(0, 300)}`);
    }
  }
}

console.log("\nPart 3 and 4: decoding and detection");
for (const ev of EVENTS) {
  const n = await normalize(ev.line, 49, locationOf(ev.kind));
  result.decoding.push({ event: ev.name, kind: ev.kind, note: ev.note, line: ev.line, ...n });
  const matches: Doc = {};
  if (n.output && typeof n.output === "object") {
    for (const i of integrations) {
      const d = await api("POST", `${CM}/logtest/detection`, { space: "standard", integration: i.id, input: n.output });
      const list = d.json?.message?.matches ?? [];
      if (d.status !== 200 || d.json?.message?.status !== "success") matches[i.metadata?.title] = { http: d.status, message: d.json?.message ?? d.json };
      else if (list.length) matches[i.metadata?.title] = list.map((m: Doc) => ({ title: m.rule?.title ?? m.title, level: m.rule?.level ?? m.level }));
    }
  }
  result.detection.push({ event: ev.name, matches });
  console.log(`  ${ev.name}: ${JSON.stringify(n.output ? summary(n.output) : n.error).slice(0, 400)}`);
  console.log(`    matches: ${JSON.stringify(matches).slice(0, 500)}`);
}

result.finished = new Date().toISOString();
writeFileSync(OUT, JSON.stringify(result, null, 1));
console.log(`\nwrote ${OUT}`);
