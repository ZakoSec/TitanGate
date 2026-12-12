export async function api(path, opts = {}) {
  const r = await fetch('/api' + path, {...opts, headers: {'Content-Type': 'application/json', ...(opts.headers || {})}});
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const error = new Error(d.error || '请求失败');
    error.status = r.status;
    if (r.status === 401 && !['/login', '/logout', '/me'].includes(path)) {
      window.dispatchEvent(new Event('tg-session-expired'));
    }
    throw error;
  }
  return d;
}
