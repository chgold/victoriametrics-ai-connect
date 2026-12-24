'use strict';
// node --test test/  - the MetricsQL guard (no network)
const test = require('node:test');
const assert = require('node:assert');
const { check, words, seconds, tokenize } = require('../src/services/metricsql');

test('range selectors and subqueries are measured', () => {
  assert.deepStrictEqual(check('up'), { tokens: 1, maxRangeSec: 0, minSubStepSec: Infinity });
  assert.strictEqual(check('rate(up[5m])').maxRangeSec, 300);
  assert.strictEqual(check('rate(up[1h30m]) + rate(x[10m])').maxRangeSec, 5400);
  assert.strictEqual(check('rate(up[300])').maxRangeSec, 300);
  const s = check('max_over_time(rate(up[1m])[2h:30s])'); assert.strictEqual(s.maxRangeSec, 7200); assert.strictEqual(s.minSubStepSec, 30);
  assert.strictEqual(check('max_over_time(up[1h:])').minSubStepSec, Infinity);
  assert.strictEqual(check('up[3d]').maxRangeSec, 259200);
});

test('anything the sidecar cannot vouch for is refused (fail closed)', () => {
  for (const q of ['rate(up[5i])', 'rate(up[$__interval])', 'rate(up[1h:2h:3h])', 'rate(up[])', 'rate(up[abc])', 'rate(up[-5m])', 'rate(up[1h*2])',
    'WITH (x = up) x', 'with(f(x)=x) f(up)', 'WITH(a=1) a', 'up{a="x" + "y"}', 'label_join(up, "a", ",", "cus" + "tomer")', '"a" + "b"', 'x[5m', 'up{a="unterminated}']) {
    assert.throws(() => check(q), (e) => e.statusCode === 422 && e.code === 'validation_error', q);
  }
  assert.throws(() => check('up + '.repeat(400) + 'up'), /too complex/);
});

test('words decodes escapes so a hidden label name cannot hide in a string', () => {
  assert.ok(words('sort_by_label(x, "customer\\x5femail")').includes('customer_email'));
  assert.ok(words('sort_by_label(x, "customer\\u005Femail")').includes('customer_email'));
  assert.ok(words('sort_by_label(x, "customer\\137email")').includes('customer_email'));
  assert.ok(words("sum by (customer_email) (x)").includes('customer_email'));
  assert.ok(words('{"customer_email"="a"}').includes('customer_email'));
  assert.ok(words('x # customer_email in a comment').indexOf('customer_email') < 0);
});

test('durations', () => {
  assert.strictEqual(seconds('5m'), 300); assert.strictEqual(seconds('1d'), 86400); assert.strictEqual(seconds('1.5h'), 5400); assert.strictEqual(seconds('1h30m'), 5400);
  assert.ok(Number.isNaN(seconds('5i'))); assert.ok(Number.isNaN(seconds('')));
});

test('tokenizer keeps dotted metric names and numbers apart', () => {
  assert.deepStrictEqual(tokenize('foo.bar{a="b"} > 0.5').map((x) => x.t), ['id', 'op', 'id', 'op', 'str', 'op', 'op', 'num']);
});
