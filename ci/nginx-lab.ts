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
 * Part 5, end to end: deploy and promote the repository content (which enables the standard nginx
 * integration), the nginx-homelab detector and the Web monitors; every event through the manager's
 * event socket; indexed events, findings and a monitor dry run.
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

// Part 5, end to end: the repository content on top of the standard space, as a manager runs it.
// deploy (which also enables the standard nginx integration), promote draft and test, a detector
// for nginx-homelab, the monitors; then every event goes through the manager's event socket, like
// an agent's log line, and the lab reads what reached wazuh-events-v5-applications and which
// findings (standard apache-http detector and the custom one) came out of it.
console.log("\nPart 5: end to end");
try {
const ROOT = join(import.meta.dir, "..");
const MANAGER = process.env.LAB_MANAGER_CONTAINER ?? "single-node-wazuh.manager";
function run(cmd: string[], stdin?: string, check = true): string {
  const p = Bun.spawnSync(cmd, { cwd: ROOT, stdin: stdin === undefined ? "ignore" : Buffer.from(stdin), stdout: "pipe", stderr: "pipe" });
  const out = p.stdout.toString() + p.stderr.toString();
  if (check && p.exitCode !== 0) throw new Error(`${cmd.join(" ")} -> exit ${p.exitCode}\n${out}`);
  return out;
}
const e2e: Doc = { steps: [] };
result.e2e = e2e;
for (const args of [["deploy"], ["promote", "draft"], ["test", "nginx-homelab"], ["promote", "test"], ["detector", "nginx-homelab"], ["monitor", "web-findings-per-source.json", "web-errors-per-source.json"]]) {
  const t = Date.now();
  const p = Bun.spawnSync(["bun", "scripts/cm.ts", ...args], { cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const out = p.stdout.toString() + p.stderr.toString();
  e2e.steps.push({ args, exit: p.exitCode, seconds: (Date.now() - t) / 1000, out: out.slice(-6000) });
  console.log(`  cm.ts ${args.join(" ")}: exit ${p.exitCode}, ${((Date.now() - t) / 1000).toFixed(1)} s`);
  if (args[0] === "test") console.log(out.split("\n").filter((l) => /^FAIL|^  |passed/.test(l)).join("\n"));
  else if (p.exitCode !== 0) throw new Error(`cm.ts ${args.join(" ")}:\n${out}`);
}

// The standard nginx integration is enabled now: how long until logtest decodes the error log as
// nginx.error, and what the error and main-format lines look like then.
const probeErr = EVENTS.find((e) => e.name === "error-open-failed")!;
const enabledAt = Date.now();
for (;;) {
  const n = await normalize(probeErr.line, 49, locationOf("error"), "NONE");
  if (pick(n.output, "event.dataset") === "nginx.error") { e2e.nginxErrorDecodedAfterSeconds = (Date.now() - enabledAt) / 1000; break; }
  if (Date.now() - enabledAt > 600_000) { e2e.nginxErrorDecodedAfterSeconds = null; break; }
  await Bun.sleep(5000);
}
console.log(`  error log decoded as nginx.error ${e2e.nginxErrorDecodedAfterSeconds} s after the enable call (polled after the cm.ts steps)`);
e2e.decodingEnabled = [];
for (const ev of EVENTS.filter((e) => e.kind === "error" || e.name.startsWith("main-format"))) {
  const n = await normalize(ev.line, 49, locationOf(ev.kind));
  e2e.decodingEnabled.push({ event: ev.name, ...n });
  console.log(`  ${ev.name}: ${JSON.stringify(n.output ? summary(n.output) : n.error).slice(0, 400)}`);
}

// Ingest. A burst of 60 404 answers to one address feeds the 4xx monitor.
const FIND = "find / \\( -path /proc -o -path /sys \\) -prune -o -type s";
const socket = run(["docker", "exec", MANAGER, "sh", "-c", `${FIND} -name engine-ingest-http.sock -print 2>/dev/null | head -1`]).trim();
if (!socket) throw new Error("engine-ingest-http.sock not found in the manager container");
const burst = Array.from({ length: 60 }, (_, i) => ({ name: `burst-404-${i}`, kind: "access" as const, note: "4xx burst", line: `198.51.100.40 - - [20/Dec/2026:10:16:${String(i).padStart(2, "0")} +0000] "GET /wp-admin/x${i}.php HTTP/1.1" 404 153 "-" "Mozilla/5.0"` }));
const sent = [...EVENTS, ...burst];
const ingestStart = Date.now();
for (const ev of sent) {
  const body = `H {"wazuh":{"agent":{"id":"001","name":"lab-nginx"}}}\nE 1:${locationOf(ev.kind)}:${ev.line}\n`;
  const code = run(["docker", "exec", "-i", MANAGER, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--unix-socket", socket,
    "-X", "POST", "http://localhost/events/enriched", "--data-binary", "@-"], body).trim();
  if (code !== "200") throw new Error(`ingest ${ev.name}: ${code}`);
}
console.log(`  ingested ${sent.length} lines in ${((Date.now() - ingestStart) / 1000).toFixed(1)} s`);

// Monitors: a dry run 170 s after the ingest, so the 4xx burst is still inside the 5 minute window
// and the detectors (2 minute schedule) have written findings. The raw trigger and input results are
// kept, the bucket shapes differ between bucket-level monitor versions.
await Bun.sleep(Math.max(0, 170_000 - (Date.now() - ingestStart)));
const mons = await api("POST", "/_plugins/_alerting/monitors/_search", { size: 20, query: { prefix: { "monitor.name.keyword": "Web: " } } });
e2e.monitors = [];
for (const h of mons.json?.hits?.hits ?? []) {
  const r = await api("POST", `/_plugins/_alerting/monitors/${h._id}/_execute?dryrun=true`);
  e2e.monitors.push({ name: h._source?.name, http: r.status, secondsAfterIngest: (Date.now() - ingestStart) / 1000,
    trigger_results: r.json?.trigger_results, input_results: r.json?.input_results, error: r.json?.error });
  console.log(`  monitor ${h._source?.name}: HTTP ${r.status} ${JSON.stringify(r.json?.trigger_results ?? r.json).slice(0, 1500)}`);
}
console.log("  waiting until 300 s after the ingest for indexing and detector runs");
await Bun.sleep(Math.max(0, 300_000 - (Date.now() - ingestStart)));

async function all(index: string): Promise<Doc[]> {
  await api("POST", `/${index}/_refresh`);
  const r = await api("POST", `/${index}/_search`, { size: 2000, query: { match_all: {} } });
  if (r.status === 404) return [];
  if (r.status !== 200) throw new Error(`${index}: ${r.status} ${JSON.stringify(r.json).slice(0, 500)}`);
  return r.json.hits.hits.map((h: Doc) => ({ _index: h._index, ...h._source }));
}
const events = await all("wazuh-events-v5-*");
const findings = await all("wazuh-findings-v5-*");
e2e.indexCounts = Object.fromEntries([...events, ...findings].reduce((m, d) => m.set(d._index, (m.get(d._index) ?? 0) + 1), new Map<string, number>()));
e2e.sampleEvent = events.find((d) => pick(d, "event.original")?.includes("/blog/wazuh-5/"));
e2e.sampleFinding = findings[0];
const byOriginal = (docs: Doc[], line: string) => docs.filter((d) => pick(d, "event.original") === line);
const det = await api("POST", "/_plugins/_security_analytics/detectors/_search", { size: 100, query: { match_all: {} } });
e2e.detectors = (det.json?.hits?.hits ?? []).map((h: Doc) => ({ name: h._source?.name, type: h._source?.detector_type, enabled: h._source?.enabled,
  indices: h._source?.inputs?.[0]?.detector_input?.indices, custom: h._source?.inputs?.[0]?.detector_input?.custom_rules?.length, prepackaged: h._source?.inputs?.[0]?.detector_input?.pre_packaged_rules?.length }));
console.log(`  indices: ${JSON.stringify(e2e.indexCounts)}`);
console.log(`  detectors: ${JSON.stringify(e2e.detectors.filter((d: Doc) => /apache|nginx/.test(d.name ?? "")))}`);
e2e.events = EVENTS.map((ev) => {
  const ix = byOriginal(events, ev.line);
  const f = byOriginal(findings, ev.line);
  const row = { event: ev.name, indexed: ix.map((d) => `${d._index}:${pick(d, "event.dataset")}`), findings: f.map((d) => pick(d, "wazuh.rule.title") ?? pick(d, "rule.title")) };
  console.log(`  ${ev.name}: ${JSON.stringify(row.indexed)} ${JSON.stringify(row.findings)}`);
  return row;
});
e2e.burstIndexed = burst.filter((b) => byOriginal(events, b.line).length).length;

// Error log lines decode as nginx.error in logtest right after the enable, but none of them was
// indexed in run 3. Send one uniquely marked error line per minute and look for each in every
// events index until 12 minutes after the enable; if none is indexed, restart the manager once and
// probe again.
async function errorProbe(label: string, until: number, sock: string): Promise<boolean> {
for (let i = 0; Date.now() < until || i < 2; i++) {
  const marker = `probe${i}x${Date.now()}`;
  const line = `2026/12/20 10:17:00 [error] 1234#1234: *9${i} open() "/usr/share/nginx/html/${marker}" failed (2: No such file or directory), client: 192.0.2.77, server: example.test, request: "GET /${marker} HTTP/1.1", host: "example.test"`;
  const body = `H {"wazuh":{"agent":{"id":"001","name":"lab-nginx"}}}\nE 1:${locationOf("error")}:${line}\n`;
  const sentAt = Date.now();
  run(["docker", "exec", "-i", MANAGER, "curl", "-sS", "-o", "/dev/null", "--unix-socket", sock, "-X", "POST", "http://localhost/events/enriched", "--data-binary", "@-"], body);
  await Bun.sleep(45_000);
  await api("POST", "/wazuh-events-v5-*/_refresh");
  const r = await api("POST", "/wazuh-events-v5-*/_search", { size: 5, query: { wildcard: { "event.original": `*${marker}*` } } });
  const hits = (r.json?.hits?.hits ?? []).map((h: Doc) => `${h._index}:${pick(h._source, "event.dataset")}`);
  const row = { phase: label, probe: i, secondsAfterEnable: Math.round((sentAt - enabledAt) / 1000), indexed: hits };
  e2e.errorIndexProbe.push(row);
  console.log(`  error probe ${JSON.stringify(row)}`);
  if (hits.length) return true;
  await Bun.sleep(15_000);
}
return false;
}
e2e.errorIndexProbe = [];
e2e.errorIndexedWithoutRestart = await errorProbe("after enable", enabledAt + 720_000, socket);
if (!e2e.errorIndexedWithoutRestart) {
  // Not indexed 12 minutes after the enable: restart the manager once and probe again.
  run(["docker", "restart", MANAGER]);
  const restartAt = Date.now();
  let sock2 = "";
  while (!sock2 && Date.now() - restartAt < 300_000) {
    await Bun.sleep(10_000);
    try { sock2 = run(["docker", "exec", MANAGER, "sh", "-c", `${FIND} -name engine-ingest-http.sock -print 2>/dev/null | head -1`]).trim(); } catch { sock2 = ""; }
  }
  await Bun.sleep(30_000);
  e2e.managerRestartSeconds = (Date.now() - restartAt) / 1000;
  e2e.errorIndexedAfterRestart = sock2 ? await errorProbe("after manager restart", Date.now() + 180_000, sock2) : null;
}
console.log(`  error log indexed without restart: ${e2e.errorIndexedWithoutRestart}, after restart: ${e2e.errorIndexedAfterRestart}`);

} catch (e) {
  result.e2eError = String((e as Error)?.stack ?? e);
  console.error(`Part 5 failed: ${result.e2eError}`);
  process.exitCode = 1;
}

result.finished = new Date().toISOString();
writeFileSync(OUT, JSON.stringify(result, null, 1));
console.log(`\nwrote ${OUT}`);
