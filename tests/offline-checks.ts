/**
 * Checks that need no indexer. Each function returns the problems it found, so that
 * offline.test.ts can run it on this repository and on content that must be rejected.
 */
type Doc = Record<string, any>;

/** plugins.alerting.monitor.max_monitors */
const MAX_MONITORS = 10;
/** Every page of a composite aggregation is one script compilation, and 75 in 5 minutes is the limit. */
const MIN_PAGE = 1000;
/** Fields that only change with the case, so a query on them cannot match an untouched finding. */
const CASE_GUARD = /\bNOT\s+_exists_:wazuh\.case\.status\b/;

export function monitorProblems(m: Doc): string[] {
  const out: string[] = [];
  if (m.monitor_type === "bucket_level_monitor") {
    for (const input of m.inputs) {
      const aggs: Doc = input.search.query.aggregations ?? input.search.query.aggs ?? {};
      for (const [name, agg] of Object.entries<Doc>(aggs))
        if (agg.composite && !(agg.composite.size >= MIN_PAGE)) out.push(`aggregation ${name} needs composite size ${MIN_PAGE} or more: small pages run into the script compilation limit`);
        else if (!agg.composite) out.push(`aggregation ${name} must be composite: other kinds break the shared alert index`);
      for (const t of m.triggers) {
        const condition = t.bucket_level_trigger.condition;
        const parent = condition.parent_bucket_path;
        if (!aggs[parent]) out.push(`parent_bucket_path ${parent} is not a top-level aggregation`);
        // A bucket_selector drops the buckets the trigger never sees: the same threshold must be in both places
        for (const [name, sub] of Object.entries<Doc>(aggs[parent]?.aggs ?? aggs[parent]?.aggregations ?? {})) {
          const sel = sub.bucket_selector;
          if (sel && JSON.stringify(sel.buckets_path) === JSON.stringify(condition.buckets_path) && String(sel.script?.source ?? sel.script) !== String(condition.script?.source))
            out.push(`bucket_selector ${name} and the trigger use different conditions: ${sel.script?.source ?? sel.script} vs ${condition.script?.source}`);
        }
      }
      // A reduce_script that walks states inside a loop over states compares every pair of events
      // and fails the whole search at the Painless loop limit (about 1,000,000 statements)
      const visit = (node: unknown): void => {
        if (!node || typeof node !== "object") return;
        const reduce = (node as Doc).scripted_metric?.reduce_script;
        if (typeof reduce === "string" && (reduce.match(/\bin\s+states\b/g) ?? []).length > 1)
          out.push("reduce_script loops over states more than once: nested loops hit the Painless loop limit");
        Object.values(node as Doc).forEach(visit);
      };
      visit(aggs);
    }
  } else if (m.monitor_type === "doc_level_monitor" || m.monitor_type === "active_response_monitor") {
    for (const { doc_level_input: input } of m.inputs) {
      for (const i of input.indices) if (/[*?]/.test(i)) out.push(`doc-level monitors accept no index pattern: ${i}`);
      if (input.indices.some((i: string) => i.includes("wazuh-findings")))
        for (const q of input.queries)
          if (!CASE_GUARD.test(q.query)) out.push(`query ${q.name} needs NOT _exists_:wazuh.case.status: case changes raise the finding again`);
    }
  } else {
    out.push(`unknown monitor_type ${m.monitor_type}`);
  }
  return out;
}

export function monitorSetProblems(monitors: Doc[]): string[] {
  const out: string[] = [];
  if (monitors.length > MAX_MONITORS) out.push(`${monitors.length} monitors, the default limit is ${MAX_MONITORS}`);
  const names = monitors.map((m) => m.name);
  for (const n of new Set(names)) if (names.indexOf(n) !== names.lastIndexOf(n)) out.push(`duplicate monitor name: ${n}`);
  return out;
}

export function ruleProblems(rule: Doc, integration: string): string[] {
  const out: string[] = [];
  if (rule.logsource?.product !== integration) out.push(`logsource.product must be ${integration}`);
  if (/\||\bcount\s*\(/.test(String(rule.detection?.condition))) out.push("aggregations do not work in the custom space, use a monitor");
  const visit = (node: unknown, key: string) => {
    if (Array.isArray(node)) node.forEach((v) => visit(v, key));
    else if (node && typeof node === "object") for (const [k, v] of Object.entries(node)) visit(v, k);
    else if (/\|re\b/.test(key) && /\s|\//.test(String(node))) out.push(`write spaces and slashes as "." in ${key}: ${node}`);
  };
  visit(rule.detection, "");
  return out;
}

/** Every rule has a test that it matches, and tests name only rules that exist. */
export function coverageProblems(titles: string[], cases: Doc[]): string[] {
  const expected = new Set(cases.flatMap((c) => c.rules ?? []));
  return [
    ...titles.filter((t, i) => titles.indexOf(t) !== i).map((t) => `duplicate rule title: ${t}`),
    ...titles.filter((t) => !expected.has(t)).map((t) => `no test matches the rule: ${t}`),
    ...[...expected].filter((t) => !titles.includes(t)).map((t) => `a test expects an unknown rule: ${t}`),
  ];
}

/** Public addresses must come from the documentation ranges (RFC 5737). */
export function addressProblems(text: string): string[] {
  const allowed =
    /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/;
  return (text.match(/(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g) ?? [])
    .filter((ip) => !allowed.test(ip))
    .map((ip) => `address outside the documentation and private ranges: ${ip}`);
}
