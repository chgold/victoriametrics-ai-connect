'use strict';
/**
 * MetricsQL guard for the operator hide-list.
 *
 * VictoriaMetrics has NO /api/v1/parse_query (verified live: 400 "unsupported path requested") and /prettify-query returns only text, so there is no AST to verify. The sidecar therefore does NOT rewrite
 * the query (a rewrite is unsafe in MetricsQL: `{a="b" or c="d"}` filter groups, WITH templates, label_set, union ...). The hide filter is applied by VictoriaMetrics ITSELF, server side, to every selector of
 * the expanded query (WITH templates included) through the native `extra_filters[]` parameter (verified live against 36 adversarial queries, see the curl-verify file). This module only does what the server cannot:
 *   - refuse constructs whose meaning the sidecar cannot check (WITH templates, string concatenation that could build a hidden label name),
 *   - refuse queries that name a label the operator hid,
 *   - enforce the cost caps on range selectors / subquery steps (there is no AST, so every [...] of the token stream is parsed strictly; anything odd is refused - fail closed).
 * It is not a trust anchor for the hide-list: vmApi.js runs a canary at start that proves the server really honours extra_filters (otherwise every query is refused).
 */
const bad = (m) => Object.assign(new Error(m), { code: 'validation_error', statusCode: 422 });
const MAX_TOKENS = 600;

/** -> [{t:'id'|'str'|'num'|'br'|'op', v, s, e}] comments and white space dropped */
function tokenize(q) {
  const out = []; let i = 0; const n = q.length;
  while (i < n) {
    const c = q[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '#') { while (i < n && q[i] !== '\n') i++; continue; }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1; while (j < n && q[j] !== c) { if (q[j] === '\\' && c !== '`') j++; j++; }
      if (j >= n) throw bad('unterminated string in the query');
      out.push({ t: 'str', v: unescape(q.slice(i + 1, j), c), s: i, e: j + 1 }); i = j + 1; continue;
    }
    if (c === '[') { const j = q.indexOf(']', i); if (j < 0) throw bad('unterminated [ in the query'); out.push({ t: 'br', v: q.slice(i + 1, j), s: i, e: j + 1 }); i = j + 1; continue; }
    if (/[A-Za-z_:.]/.test(c) && !(c === '.' && /[0-9]/.test(q[i + 1] || ''))) { let j = i + 1; while (j < n && /[A-Za-z0-9_:.]/.test(q[j])) j++; out.push({ t: 'id', v: q.slice(i, j), s: i, e: j }); i = j; continue; }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(q[i + 1] || ''))) {
      let j = i + 1; while (j < n && (/[0-9A-Za-z_.]/.test(q[j]) || ((q[j] === '+' || q[j] === '-') && /[eE]/.test(q[j - 1]) && !/^0[xX]/.test(q.slice(i, j))))) j++;
      out.push({ t: 'num', v: q.slice(i, j), s: i, e: j }); i = j; continue;
    }
    out.push({ t: 'op', v: c, s: i, e: i + 1 }); i++;
  }
  return out;
}

/** decode the escapes a Go-style string accepts (\xNN \uNNNN \UNNNNNNNN \n \t \\ \" octal) so that "customer\x5femail" cannot hide a label name */
function unescape(s, quote) {
  if (quote === '`') return s;
  return s.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3}|[abfnrtv\\'"`])/g, (m, e) => {
    if (e[0] === 'x' || e[0] === 'u' || e[0] === 'U') { try { return String.fromCodePoint(parseInt(e.slice(1), 16)); } catch (_e) { return m; } }
    if (/^[0-7]{3}$/.test(e)) return String.fromCharCode(parseInt(e, 8));
    return { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }[e] || e;
  });
}

const UNIT = { ms: 0.001, s: 1, m: 60, h: 3600, d: 86400, w: 604800, y: 31536000 };
/** "5m", "1h30m", "300" (seconds) -> seconds; anything else (variables, 5i, expressions) -> NaN */
function seconds(t) {
  const x = t.trim(); if (!x) return NaN;
  if (/^\d+(\.\d+)?$/.test(x)) return Number(x);
  if (!/^(\d+(\.\d+)?(ms|s|m|h|d|w|y))+$/.test(x)) return NaN;
  let sum = 0; for (const m of x.matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h|d|w|y)/g)) sum += Number(m[1]) * UNIT[m[2]];
  return sum;
}

/** every string / identifier of the query, decoded (to refuse hidden label names) */
function words(q) { return tokenize(q).filter((x) => x.t === 'id' || x.t === 'str').map((x) => x.v); }

/**
 * check(query) -> {tokens, maxRangeSec, minSubStepSec}; throws a 422 for anything the sidecar cannot vouch for.
 * - WITH templates and string concatenation are refused (they can assemble a label name the operator hid, or hide a selector from a reader of the text).
 * - every [...] must be a plain duration or duration:duration (subquery); odd forms (`5i`, variables, expressions) are refused.
 */
function check(q) {
  const toks = tokenize(q);
  if (toks.length > MAX_TOKENS) throw bad(`the query is too complex (more than ${MAX_TOKENS} tokens)`);
  let maxRangeSec = 0; let minSubStepSec = Infinity;
  for (let k = 0; k < toks.length; k++) {
    const x = toks[k]; const nx = toks[k + 1]; const pv = toks[k - 1];
    if (x.t === 'id' && x.v.toLowerCase() === 'with' && nx && nx.t === 'op' && nx.v === '(') throw bad('WITH templates are not supported');
    if (x.t === 'str' && ((nx && nx.t === 'op' && nx.v === '+') || (pv && pv.t === 'op' && pv.v === '+'))) throw bad('string concatenation is not supported');
    if (x.t === 'br') {
      const parts = x.v.split(':'); if (parts.length > 2) throw bad('unsupported range selector');
      const win = seconds(parts[0]); if (!Number.isFinite(win) || win <= 0) throw bad('unsupported range selector (use a plain duration such as 5m)');
      if (win > maxRangeSec) maxRangeSec = win;
      if (parts.length === 2) { if (parts[1].trim() !== '') { const st = seconds(parts[1]); if (!Number.isFinite(st) || st <= 0) throw bad('unsupported subquery step'); if (st < minSubStepSec) minSubStepSec = st; } }
    }
  }
  return { tokens: toks.length, maxRangeSec, minSubStepSec };
}

module.exports = { tokenize, words, check, seconds, unescape };
