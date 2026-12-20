#!/usr/bin/env bun
/**
 * windows-lab.ts: how the Wazuh 5.0.0 standard space handles Windows EventChannel events, on the
 * throwaway single-node stack of the engine workflow.
 *
 * The events in ci/windows-events.ts are synthetic: written by hand in the shape the 5.0.0 agent
 * sends (EvtRenderEventXml, newlines replaced by spaces, src/logcollector/src/read_win_event_channel.c),
 * with documentation addresses and made-up host and user names. No event comes from a real system.
 *
 * Part 1, queue and location: one Security and one Sysmon event go to /logtest/normalization on the
 * standard space with every combination of queue (102 = 'f' WIN_EVT_MQ, 49 = '1' LOCALFILE_MQ, 1) and
 * location ("EventChannel" as the agent sends it, "windows-eventlog" as engine-test sends it, a file path).
 * Part 2, coverage: every event with queue 102 and location "EventChannel", then /logtest/detection
 * against each standard Windows integration.
 * Part 4, the decoder check: one 4625 event with a leading space, without the xmlns attribute, with the
 * attribute in double quotes and after another attribute.
 * Part 5: standard rules on Defender 1116/1117 in every integration, the Defender event against every
 * standard integration, and whether an unanchored |re in a standard rule matches inside or at the end of a value.
 * Part 6: every event against every standard integration, not only the Windows ones.
 * Part 7: the rules of the normalized-* integrations, which match on ECS fields from any source.
 * Part 3, inventory: the standard Windows integrations with their decoders and rules, and the event IDs
 * the rules select, so the Sysmon event IDs without a rule can be listed offline.
 *
 * Everything goes to $RUNNER_TEMP/windows-lab.json (or ./windows-lab.json); a summary goes to stdout.
 * Environment: the same WAZUH_INDEXER_* variables as scripts/cm.ts.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { EVENTS } from "./windows-events";

const CM = "/_plugins/_content_manager";
const BASE = process.env.WAZUH_INDEXER_URL!.replace(/\/$/, "");
const AUTH =
  "Basic " +
  Buffer.from(`${process.env.WAZUH_INDEXER_USER}:${readFileSync(process.env.WAZUH_INDEXER_PASSWORD_FILE!, "utf8").trim()}`).toString("base64");
const CA = readFileSync(process.env.WAZUH_INDEXER_CA!, "utf8");
const OUT = join(process.env.RUNNER_TEMP ?? ".", "windows-lab.json");

type Doc = Record<string, any>;

// The indexer answers 429 when its circuit breaker trips; wait and retry instead of recording a gap.
async function api(method: string, path: string, body?: unknown, attempt = 0): Promise<{ status: number; json: any }> {
  const res = await fetch(BASE + path, {
    method,
    headers: { Authorization: AUTH, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    tls: { ca: CA },
  } as RequestInit);
  const text = await res.text();
  if (res.status === 429 && attempt < 8) {
    await Bun.sleep(2000 * (attempt + 1));
    return api(method, path, body, attempt + 1);
  }
  try {
    return { status: res.status, json: JSON.parse(text) };
  } catch {
    return { status: res.status, json: text };
  }
}

async function standardDocs(kind: string): Promise<Doc[]> {
  const r = await api("POST", `/wazuh-threatintel-${kind}/_search`, { size: 10000, query: { term: { "space.name": "standard" } } });
  if (r.status !== 200) throw new Error(`${kind}: HTTP ${r.status} ${JSON.stringify(r.json).slice(0, 500)}`);
  return r.json.hits.hits.map((h: Doc) => h._source.document);
}

const pick = (o: any, p: string) => p.split(".").reduce((a, k) => (a == null ? undefined : a[k]), o);
const FIELDS = ["event.dataset", "event.module", "event.code", "event.kind", "event.category", "event.action", "wazuh.integration.name", "wazuh.decoders", "host.name", "user.name", "process.executable", "process.command_line"];

function summary(out: Doc): Doc {
  const s: Doc = {};
  for (const f of FIELDS) {
    const v = pick(out, f);
    if (v !== undefined) s[f] = v;
  }
  return s;
}

async function normalize(event: string, queue: number, location: string): Promise<Doc> {
  const r = await api("POST", `${CM}/logtest/normalization`, { space: "standard", queue, location, event, trace_level: "ASSET_ONLY" });
  const m = r.json?.message;
  return {
    http: r.status,
    error: m?.error ?? (r.status !== 200 ? r.json : undefined),
    output: m?.output,
    traces: m?.asset_traces ?? m?.traces,
    raw_message_keys: m && typeof m === "object" ? Object.keys(m) : undefined,
  };
}

const result: Doc = { started: new Date().toISOString(), queueLocation: [], coverage: [], inventory: {} };

// Part 3 first: the integration ids are needed for detection.
const integrations = (await standardDocs("integrations")).filter((i) => /windows/i.test(i.metadata?.title ?? ""));
const decoders = await standardDocs("decoders");
const rules = await standardDocs("rules");
const byId = (docs: Doc[]) => new Map(docs.map((d) => [d.id, d]));
const decById = byId(decoders);
const ruleById = byId(rules);
console.log(`standard: ${decoders.length} decoders, ${rules.length} rules; Windows integrations: ${integrations.length}`);
for (const i of integrations) {
  const ruleDocs = (i.rules ?? []).map((id: string) => ruleById.get(id)).filter(Boolean);
  const eventIds = new Set<string>();
  for (const r of ruleDocs) {
    const text = JSON.stringify(r.detection ?? r);
    for (const m of text.matchAll(/"(?:event\.code|EventID|event_id|winlog\.event_id)[^"]*"\s*:\s*(\[[^\]]*\]|"[^"]*"|\d+)/g)) {
      for (const n of m[1].matchAll(/\d+/g)) eventIds.add(n[0]);
    }
  }
  result.inventory[i.metadata.title] = {
    id: i.id,
    decoders: (i.decoders ?? []).map((id: string) => decById.get(id) ?? { id, missing: true }),
    rules: ruleDocs,
    missingRules: (i.rules ?? []).filter((id: string) => !ruleById.has(id)),
    ruleEventIds: [...eventIds].sort((a, b) => Number(a) - Number(b)),
  };
  console.log(`  ${i.metadata.title} ${i.id}: ${i.decoders?.length ?? 0} decoders, ${ruleDocs.length} rules, event ids in rules: ${[...eventIds].length}`);
}

console.log("\nPart 1: queue x location (standard space)");
for (const ev of EVENTS.filter((e) => e.matrix)) {
  for (const queue of [102, 49, 1]) {
    for (const location of ["EventChannel", "windows-eventlog", "C:\\logs\\events.xml"]) {
      const n = await normalize(ev.xml, queue, location);
      const s = n.output ? summary(n.output) : {};
      result.queueLocation.push({ event: ev.name, queue, location, ...n, summary: s });
      console.log(`  ${ev.name} queue=${queue} location=${location}: HTTP ${n.http} ${n.error ? `error=${JSON.stringify(n.error).slice(0, 200)}` : JSON.stringify(s)}`);
    }
  }
}

console.log("\nPart 2: coverage, queue 102, location EventChannel");
for (const ev of EVENTS) {
  const n = await normalize(ev.xml, 102, "EventChannel");
  const matches: Doc = {};
  if (n.output && typeof n.output === "object") {
    for (const [title, inv] of Object.entries<Doc>(result.inventory)) {
      const d = await api("POST", `${CM}/logtest/detection`, { space: "standard", integration: inv.id, input: n.output });
      const list = d.json?.message?.matches ?? [];
      if (d.status !== 200 || d.json?.message?.status !== "success") matches[title] = { http: d.status, message: d.json?.message ?? d.json };
      else if (list.length) matches[title] = list.map((m: Doc) => m.rule?.title ?? m.title);
    }
  }
  result.coverage.push({ event: ev.name, expectation: ev.note, ...n, summary: n.output ? summary(n.output) : {}, matches });
  console.log(`  ${ev.name}: ${JSON.stringify(n.output ? summary(n.output) : n.error).slice(0, 300)}`);
  console.log(`    matches: ${JSON.stringify(matches).slice(0, 600)}`);
}

console.log("\nPart 4: the windows-event/0 check, variants of one 4625 event");
const base = EVENTS.find((e) => e.name === "security-4625-failed-logon")!.xml;
const NS = base.match(/^<Event( xmlns=(['"])[^'"]+\2)>/)![1];
const variants: Record<string, string> = {
  "as sent": base,
  "leading space": " " + base,
  "no xmlns attribute": base.replace(NS, ""),
  "xmlns in double quotes": base.replace(NS, NS.replaceAll("'", '"')),
  "another attribute before xmlns": base.replace("<Event" + NS, '<Event lang="en"' + NS),
};
result.xmlnsGate = [];
for (const [variant, xml] of Object.entries(variants)) {
  const n = await normalize(xml, 102, "EventChannel");
  const s = n.output ? summary(n.output) : {};
  result.xmlnsGate.push({ variant, ...n, summary: s });
  console.log(`  ${variant}: HTTP ${n.http} decoders=${JSON.stringify(s["wazuh.decoders"] ?? pick(n.output, "wazuh.integration.decoders"))} event.code=${s["event.code"]}`);
}

console.log("\nPart 5a: standard rules on Defender 1116/1117 or malware, in every integration");
const allIntegrations = await standardDocs("integrations");
const integrationOf = new Map<string, string>();
for (const i of allIntegrations) for (const id of i.rules ?? []) integrationOf.set(id, i.metadata?.title);
result.malwareRules = rules
  .filter((r) => /malware/i.test(r.metadata?.title ?? "") || /"(1116|1117)"|malware-(detected|quarantined)/.test(JSON.stringify(r.detection ?? {})))
  .map((r) => ({ integration: integrationOf.get(r.id) ?? null, id: r.id, title: r.metadata?.title, detection: r.detection }));
for (const r of result.malwareRules) console.log(`  ${r.integration} | ${r.title} | ${JSON.stringify(r.detection).slice(0, 300)}`);

console.log("\nPart 5b: the Defender 1116 event against every standard integration");
const defender = await normalize(EVENTS.find((e) => e.name.startsWith("defender-1116"))!.xml, 102, "EventChannel");
result.defenderAll = {};
for (const i of allIntegrations) {
  const d = await api("POST", `${CM}/logtest/detection`, { space: "standard", integration: i.id, input: defender.output });
  const list = d.json?.message?.matches ?? [];
  if (d.status !== 200 || d.json?.message?.status !== "success") result.defenderAll[i.metadata?.title] = { http: d.status, message: d.json?.message ?? d.json };
  else if (list.length) result.defenderAll[i.metadata?.title] = list.map((m: Doc) => m.rule?.title ?? m.title);
}
console.log(`  ${allIntegrations.length} integrations, matches: ${JSON.stringify(result.defenderAll).slice(0, 800)}`);

console.log("\nPart 5c: |re semantics, the standard rule on dism.exe /Get-Intl (unanchored [dD][iI][sS][mM][.][eE][xX][eE])");
const sysmon1 = EVENTS.find((e) => e.name === "sysmon-1-process-create")!.xml;
const dism = (image: string, name: string) =>
  sysmon1
    .replace(/<Data Name='Image'>[^<]*</, `<Data Name='Image'>C:\\Windows\\System32\\${image}<`)
    .replace(/<Data Name='OriginalFileName'>[^<]*</, `<Data Name='OriginalFileName'>${name}<`)
    .replace(/<Data Name='CommandLine'>[^<]*</, `<Data Name='CommandLine'>${image} /online /Get-Intl<`);
const sysmonInt = allIntegrations.find((i) => i.metadata?.title === "windows-sysmon");
result.reSemantics = [];
for (const [variant, image, name] of [
  ["dism.exe (control)", "Dism.exe", "DISM.EXE"],
  ["prefix: notdism.exe", "notdism.exe", "notdism.exe"],
  ["suffix: dism.exe.bak", "dism.exe.bak", "dism.exe.bak"],
]) {
  const n = await normalize(dism(image, name), 102, "EventChannel");
  const d = await api("POST", `${CM}/logtest/detection`, { space: "standard", integration: sysmonInt.id, input: n.output });
  const titles = (d.json?.message?.matches ?? []).map((m: Doc) => m.rule?.title ?? m.title);
  result.reSemantics.push({ variant, processName: pick(n.output, "process.name"), args: pick(n.output, "process.args"), http: d.status, titles });
  console.log(`  ${variant}: process.name=${pick(n.output, "process.name")} matches=${JSON.stringify(titles)}`);
}

console.log("\nPart 7: rules of the cross-source normalized-* integrations");
result.normalized = {};
for (const i of allIntegrations.filter((x) => /^normalized-/.test(x.metadata?.title ?? ""))) {
  const list = (i.rules ?? []).map((id: string) => ruleById.get(id)).filter(Boolean);
  result.normalized[i.metadata.title] = list.map((r: Doc) => ({ id: r.id, title: r.metadata?.title, level: r.level, status: r.status, detection: r.detection }));
  console.log(`  ${i.metadata.title}: ${list.length} rules`);
  for (const r of list) {
    const d = JSON.stringify(r.detection ?? {});
    if (/service-installed|7045|4697|4720|user-created|creation|EncodedCommand|powershell/i.test(d + (r.metadata?.title ?? ""))) console.log(`    ${r.level} | ${r.metadata?.title} | ${d.slice(0, 400)}`);
  }
}

console.log("\nPart 6: every event against every standard integration, queue 102, location EventChannel");
result.coverageAll = [];
for (const ev of EVENTS) {
  const n = await normalize(ev.xml, 102, "EventChannel");
  const matches: Doc = {};
  for (const i of allIntegrations) {
    const d = await api("POST", `${CM}/logtest/detection`, { space: "standard", integration: i.id, input: n.output });
    const list = d.json?.message?.matches ?? [];
    if (d.status !== 200 || d.json?.message?.status !== "success") matches[i.metadata?.title] = { http: d.status };
    else if (list.length) matches[i.metadata?.title] = list.map((m: Doc) => m.rule?.title ?? m.title);
  }
  result.coverageAll.push({ event: ev.name, matches });
  console.log(`  ${ev.name}: ${JSON.stringify(matches).slice(0, 700)}`);
}

result.finished = new Date().toISOString();
writeFileSync(OUT, JSON.stringify(result, null, 1));
console.log(`\nwrote ${OUT}`);
