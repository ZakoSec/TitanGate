export function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
// 将保存的原始报文渲染为带高亮的 HTML：请求/状态行、头部键值、正文。
// 优先按空行分隔头部与正文；旧格式无空行时按「头部行特征」推断正文起点。
export function fmtPacket(t) {
  if (!t) return '<span class="dim">（空）</span>';
  let head = t, body = '';
  const sep = t.search(/\r?\n\r?\n/);
  if (sep >= 0) {
    head = t.slice(0, sep);
    body = t.slice(sep).replace(/^\r?\n\r?\n/, '');
  } else {
    const lines = t.split(/\r?\n/);
    let split = lines.length;
    for (let i = 1; i < lines.length; i++) {
      if (!/^[\x21-\x39\x3b-\x7e]+:( |$)/.test(lines[i])) { split = i; break; }
    }
    if (split < lines.length) {
      head = lines.slice(0, split).join('\n');
      body = lines.slice(split).join('\n');
    }
  }
  const headHtml = head.split(/\r?\n/).map((ln, idx) => {
    if (idx === 0) {
      // 旧数据请求行可能缺协议版本，显示侧补全（响应行以 HTTP 开头，不在此列）
      if (/^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK) \S+$/.test(ln)) ln += ' HTTP/1.1';
      return '<span class="pl">' + esc(ln) + '</span>';
    }
    const m = ln.match(/^([^\s:]+)(: ?)(.*)$/);
    if (m) return '<span class="ph">' + esc(m[1]) + '</span>' + esc(m[2]) + '<span class="pv">' + esc(m[3]) + '</span>';
    return esc(ln);
  }).join('\n');
  // 头部与正文之间自然空行分隔（Yakit 风格），不做额外装饰。
  return body ? headHtml + '\n\n' + esc(body) : headHtml;
}
export function mcls(m) {
  return 'mt-' + String(m || '').toUpperCase().replace(/[^A-Z0-9]+/g, '-');
}
export function scls(s) {
  return s >= 200 && s < 300 ? 'st-2' : s >= 300 && s < 400 ? 'st-3' : s >= 400 && s < 500 ? 'st-4' : s >= 500 ? 'st-5' : 'st-0';
}
export const STATE_TXT = {connecting: '连接中', active: '进行中', completed: '已结束', interrupted: '已中断'};
export function copyText(text, ok, fail) {
  const legacy = () => {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let done = false;
    try { done = document.execCommand('copy'); } catch { done = false; }
    document.body.removeChild(ta);
    done ? (ok && ok()) : (fail && fail());
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => ok && ok(), legacy);
  } else legacy();
}
export function curlUnavailable(flow) {
  if (!flow || flow.request === undefined) return '请等待请求报文加载完成';
  if (!/^https?:\/\//.test(flow.url || '') || ['CONNECT', 'SOCKS5'].includes(flow.method)) return '隧道记录不能导出 cURL';
  if (flow.state !== 'completed') return '请求尚未完成';
  if (flow.request_truncated || (flow.truncated && !flow.response_truncated)) return '请求正文已截断，无法导出完整 cURL';
  if (flow.request_utf8 === false || flow.request.includes('\0')) return '二进制请求不支持文本 cURL 导出';
  return '';
}
export function toCurl(url, raw) {
  if (raw.includes('\0')) throw new Error('二进制请求不支持文本 cURL 导出');
  const i = raw.search(/\r?\n\r?\n/);
  const head = (i >= 0 ? raw.slice(0, i) : raw).split(/\r?\n/);
  const body = i >= 0 ? raw.slice(i).replace(/^\r?\n\r?\n/, '') : '';
  const verb = ((head[0] || '').trim().split(/\s+/)[0]) || 'GET';
  const target = url || (head[0] || '').trim().split(/\s+/)[1] || '';
  const q = s => "'" + String(s).replace(/'/g, "'\\''") + "'";
  const headers = head.slice(1).map(line => line.match(/^([^\s:]+):\s?(.*)$/)).filter(Boolean);
  const omit = new Set(['host', 'content-length', 'connection', 'proxy-connection',
    'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'transfer-encoding',
    'te', 'trailer', 'upgrade']);
  for (const [, name, value] of headers) {
    if (name.toLowerCase() === 'connection') {
      for (const token of value.split(',')) omit.add(token.trim().toLowerCase());
    }
  }
  const lines = ['curl -i -X ' + q(verb) + ' ' + q(target)];
  for (const [, name, value] of headers) {
    if (!omit.has(name.toLowerCase())) lines.push('  -H ' + q(name + ': ' + value));
  }
  if (body) {
    if (!headers.some(([, name]) => name.toLowerCase() === 'content-type')) lines.push("  -H 'Content-Type:'");
    lines.push('  --data-binary ' + q(body));
  }
  return lines.join(' \\\n');
}
const p2 = n => String(n).padStart(2, '0');
export function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
}
export function fmtDate(ts) {
  const d = new Date(ts * 1000);
  return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + fmtTime(ts);
}
export function hostOf(u) {
  if (!/^https?:\/\//i.test(u || '')) return u || '';
  try { return new URL(u).host; } catch { return u; }
}
export function pathOf(u) {
  if (!/^https?:\/\//i.test(u || '')) return '';
  try { return new URL(u).pathname + (new URL(u).search || ''); } catch { return ''; }
}
export function parseCred(u) {
  try {
    const x = new URL(u);
    return {base: x.protocol + '//' + x.host, user: decodeURIComponent(x.username), pass: decodeURIComponent(x.password)};
  } catch { return {base: u || '', user: '', pass: ''}; }
}

export function isTunnel(flow) {
  return ['SOCKS5', 'CONNECT'].includes(flow?.method);
}
export function statusText(flow) {
  if (!isTunnel(flow)) return flow.status || '—';
  if (flow.error || flow.status >= 400) return '连接异常';
  return flow.status === 200 ? '连接成功' : '—';
}
