import test from 'node:test';
import assert from 'node:assert/strict';
import {projectForm, projectPayload} from '../src/project-config.js';
import {latestRequest} from '../src/latest-request.js';
import {toCurl, curlUnavailable, hostOf, pathOf, fmtPacket, statusText} from '../src/util.js';
import {api} from '../src/api.js';

test('editing retains raw overrides and preserves inheritance', () => {
  const project = {name: 'test', http_port: 18080, username: 'user',
    bind: '0.0.0.0', host: 'global.test', bind_addr: null, connect_host: null};
  let payload = projectPayload({...projectForm(project), name: 'renamed'});
  assert.equal(payload.bind, '');
  assert.equal(payload.connect_host, '');
  assert.equal('connectHost' in payload, false);
  assert.equal('password' in payload, false);
  payload = projectPayload(projectForm({...project, bind_addr: '127.0.0.1', connect_host: 'custom.test'}));
  assert.equal(payload.bind, '127.0.0.1');
  assert.equal(payload.connect_host, 'custom.test');
});

test('superseded and closed requests cannot commit late responses', () => {
  const requests = latestRequest();
  const first = requests.start();
  const second = requests.start();
  assert.equal(first.signal.aborted, true);
  assert.equal(first.isCurrent(), false);
  assert.equal(second.isCurrent(), true);
  requests.cancel();
  assert.equal(second.signal.aborted, true);
  assert.equal(second.isCurrent(), false);
});

test('cURL removes framing, proxy and connection-nominated headers while preserving bytes and duplicates', () => {
  const raw = "POST / HTTP/1.1\r\nHost: old.test\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\nConnection: X-Hop, keep-alive\r\nX-Hop: omit\r\nProxy-Authorization: Basic secret\r\nX-Keep: a\r\nX-Keep: b\r\n\r\nline1\r\nit's line2";
  const command = toCurl('http://fixture/', raw);
  assert.doesNotMatch(command, /Host:|Content-Length:|Transfer-Encoding:|Connection:|X-Hop:|secret/);
  assert.match(command, /X-Keep: a/);
  assert.match(command, /X-Keep: b/);
  assert.ok(command.includes("--data-binary 'line1\r\nit'\\''s line2'"));
  assert.ok(command.includes(' \\\n'));
  assert.match(command, /Content-Type:/);
});

test('cURL blocks incomplete and binary requests but permits response-only truncation', () => {
  const flow = {url: 'http://fixture/', method: 'GET', state: 'completed', request: 'GET / HTTP/1.1\n\n', request_utf8: true};
  assert.equal(curlUnavailable(flow), '');
  assert.ok(curlUnavailable({...flow, request_truncated: true}));
  assert.ok(curlUnavailable({...flow, truncated: true}));
  assert.equal(curlUnavailable({...flow, truncated: true, response_truncated: true}), '');
  assert.ok(curlUnavailable({...flow, request_utf8: false}));
  assert.throws(() => toCurl(flow.url, flow.request + '\0'));
});

test('401 notifies the app while incorrect login stays in the form', async () => {
  const previousFetch = globalThis.fetch, previousWindow = globalThis.window;
  const target = new EventTarget();
  let expired = 0;
  target.addEventListener('tg-session-expired', () => expired++);
  globalThis.window = target;
  globalThis.fetch = async () => new Response(JSON.stringify({error: '请先登录'}), {status: 401});
  try {
    await assert.rejects(api('/projects'), e => e.status === 401);
    assert.equal(expired, 1);
    await assert.rejects(api('/login'));
    assert.equal(expired, 1);
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.window = previousWindow;
  }
});

test('tunnel addresses and descriptions are not parsed as HTTP packets', () => {
  for (const target of ['cip.cc:80', '127.0.0.1:8080', '[::1]:443']) {
    assert.equal(hostOf(target), target);
    assert.equal(pathOf(target), '');
  }
  assert.equal(hostOf('https://example.test/api?q=1'), 'example.test');
  assert.equal(pathOf('https://example.test/api?q=1'), '/api?q=1');
  assert.doesNotMatch(fmtPacket('TCP 转发，仅连接记录'), /HTTP\/1.1/);
  assert.equal(statusText({method:'SOCKS5',status:200}), '连接成功');
  assert.equal(statusText({method:'SOCKS5',status:502}), '连接异常');
  assert.equal(statusText({method:'GET',status:200}), 200);
});
