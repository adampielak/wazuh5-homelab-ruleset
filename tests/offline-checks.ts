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

/**
 * Painless source as tokens: comments dropped, string literals kept whole, words and operators.
 * Spacing outside literals does not matter; inside a literal every character counts.
 */
/** Painless operators of two or more characters, longest first, so that `a++ + b` and `a + ++b` differ. */
const OPERATORS = [">>>=", "===", "!==", ">>>", "<<=", ">>=", "==~", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "->", "::", "?.", "?:", "=~"];

function tokens(source: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < source.length; ) {
    const ch = source[i];
    if (/\s/.test(ch)) i++;
    else if (source.startsWith("//", i)) i = source.indexOf("\n", i) < 0 ? source.length : source.indexOf("\n", i);
    else if (source.startsWith("/*", i)) i = source.indexOf("*/", i + 2) < 0 ? source.length : source.indexOf("*/", i + 2) + 2;
    else if (ch === "'" || ch === '"') {
      let j = i + 1;
      while (j < source.length && source[j] !== ch) j += source[j] === "\\" ? 2 : 1;
      out.push(source.slice(i, j + 1));
      i = j + 1;
    } else if (/\w/.test(ch)) {
      const m = /^\w+/.exec(source.slice(i))![0];
      out.push(m);
      i += m.length;
    } else {
      const op = OPERATORS.find((o) => source.startsWith(o, i)) ?? source[i];
      out.push(op);
      i += op.length;
    }
  }
  return out;
}

/** A script is a string or an object with source, lang and params. */
function script(s: unknown): { source: string; lang: string; params: unknown } {
  const o: Doc = typeof s === "string" ? { source: s } : (s ?? {});
  return { source: tokens(String(o.source ?? "")).join(" "), lang: o.lang ?? "painless", params: o.params ?? {} };
}

/** JSON with sorted object keys, so that key order does not make two values differ. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as Doc)[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

/** Start of a loop header `for (x in states)` at token i. */
function statesLoop(t: string[], i: number): boolean {
  return t[i] === "for" && t[i + 1] === "(" && /^\w+$/.test(t[i + 2] ?? "") && t[i + 3] === "in" && t[i + 4] === "states" && t[i + 5] === ")";
}

/** True when a loop over states sits inside the body of another loop over states. */
function nestedStatesLoop(source: string): boolean {
  const t = tokens(source);
  for (let i = 0; i < t.length; i++) {
    if (!statesLoop(t, i) || t[i + 6] !== "{") continue;
    for (let j = i + 7, depth = 1; j < t.length && depth; j++) {
      depth += t[j] === "{" ? 1 : t[j] === "}" ? -1 : 0;
      if (depth && statesLoop(t, j)) return true;
    }
  }
  return false;
}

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
          if (!sel || canonical(sel.buckets_path) !== canonical(condition.buckets_path)) continue;
          if (canonical(script(sel.script)) !== canonical(script(condition.script)))
            out.push(`bucket_selector ${name} and the trigger need the same script, lang and params: ${canonical(script(sel.script))} vs ${canonical(script(condition.script))}`);
        }
      }
      // Guard against the first version of login-after-failures: a loop over states inside a loop over states
      // compares every pair of events and fails the whole search at the Painless loop limit (about 1,000,000
      // statements). Other quadratic scripts are not detected.
      const visit = (node: unknown): void => {
        if (!node || typeof node !== "object") return;
        const reduce = (node as Doc).scripted_metric?.reduce_script;
        if (reduce !== undefined && nestedStatesLoop(script(reduce).source))
          out.push("reduce_script loops over states inside a loop over states: such scripts hit the Painless loop limit, sort the lists and walk them once");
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
