// Run with node --test tests/portal-navigation.test.mjs (Node 22+).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../sw.js', import.meta.url), 'utf8');
const origin = 'https://portal.example';
function navigate(path, network, overrides = {}) {
  const events = {};
  const self = {
    location: { origin },
    registration: { scope: origin + '/' },
    addEventListener(name, handler) { events[name] = handler; }
  };
  runInNewContext(source, { self, URL, Headers, Response, fetch: network });
  let result;
  events.fetch({
    request: { method: 'GET', mode: 'navigate', url: origin + path, ...overrides },
    respondWith(value) { result = value; }
  });
  return result;
}

function documentResponse(path, status = 200, type = 'text/html; charset=utf-8', redirected = false) {
  const response = new Response('آل برهم', { status, headers: {
    'Content-Type': type, 'Content-Security-Policy': "default-src 'self'"
  } });
  return Object.defineProperties(response, {
    url: { value: origin + path }, redirected: { value: redirected }
  });
}

for (const path of ['/', '/index.html?lang=ar', '/en/', '/en/index.html']) {
  test('portal navigation ' + path, async () => {
    const response = await navigate(path, async () => documentResponse(path));
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'آل برهم');
    const h = response.headers;
    assert.equal(h.get('content-security-policy'), "default-src 'self', frame-ancestors 'none'");
    assert.equal(h.get('x-frame-options'), 'DENY');
    assert.equal(h.get('x-content-type-options'), 'nosniff');
    assert.equal(h.get('referrer-policy'), 'no-referrer');
    assert.equal(h.get('cache-control'), 'no-store');
  });
}

test('leave other projects, errors, non-HTML and redirected responses intact', async () => {
  for (const args of [['/project/'], ['/', 404], ['/', 200, 'application/json'],
    ['/', 200, 'text/html', true]]) {
    const original = documentResponse(...args);
    assert.equal(await navigate(args[0], async () => original), original);
  }
});

test('ignore non-navigation, POST and foreign requests', () => {
  for (const options of [{ mode: 'cors' }, { method: 'POST' }, { url: 'https://other.example/' }]) {
    assert.equal(navigate('/', () => assert.fail('unexpected fetch'), options), undefined);
  }
});

test('network failure returns a private offline document', async () => {
  const response = await navigate('/', async () => { throw new Error('offline'); });
  assert.equal(response.status, 503);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
});
