import {ref, computed, watch, onMounted, onUnmounted} from 'vue';
import {api} from './api.js';
import {latestRequest} from './latest-request.js';
import {fmtPacket, mcls, scls, STATE_TXT, copyText, toCurl, curlUnavailable, fmtTime, fmtDate, hostOf, pathOf, parseCred, isTunnel, statusText} from './util.js';

export const FlowView = {
  props: {project: Object, notify: Function, mitmBusy: Boolean, runBusy: Boolean},
  emits: ['toggle-run', 'set-mitm'],
  template: `
<div class="flow-view">
  <div class="head-card">
    <div class="page-head">
      <div class="ph-left">
        <span class="run-badge" :class="project.running ? 'on' : 'off'">{{project.running ? '运行中' : '已停止'}}</span>
        <div class="ph-title">
          <h2>{{project.name}}</h2>
          <p>{{project.description || '代理项目'}} · {{project.bind || '0.0.0.0'}}:{{project.http_port}} · HTTP / HTTPS / SOCKS5 通用</p>
        </div>
      </div>
      <div class="ph-actions">
        <label class="switch" :class="{on: project.mitm}" title="解密 HTTPS 需要客户端先导入并信任网关根证书（右上角「CA 证书」）">
          <input type="checkbox" :checked="project.mitm" :disabled="mitmBusy" @change="$emit('set-mitm', $event.target.checked)">
          <span class="sw-track"><span class="sw-dot"></span></span>
          <span class="sw-text">{{mitmBusy ? '保存中…' : 'HTTPS 解密'}}</span>
        </label>
        <button class="btn" @click="openConn">⛓ 连接配置</button>
        <button class="btn" :class="project.running ? 'danger' : 'acc'" :disabled="runBusy" @click="$emit('toggle-run')">{{project.running ? '■ 停止代理' : '▶ 启动代理'}}</button>
      </div>
    </div>
    <div class="toolbar">
      <div class="tb-left">
        <div class="search"><span class="s-ico">⌕</span><input v-model="q" placeholder='多维搜索：u"…" t"标题" h"头" b"正文" m"方法" s"状态"，支持 && || !，回车应用' @keyup.enter="apply"></div>
        <select v-model="fMethod" @change="apply">
          <option value="">全部方法</option>
          <option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option>
          <option>DELETE</option><option>HEAD</option><option>OPTIONS</option>
          <option>CONNECT</option><option>SOCKS5</option>
        </select>
        <select v-model="fStatus" @change="apply">
          <option value="">全部状态码</option>
          <option value="2xx">2xx 成功</option><option value="3xx">3xx 重定向</option>
          <option value="4xx">4xx 客户端错误</option><option value="5xx">5xx 服务端错误</option>
          <option value="200">200</option><option value="301">301</option><option value="302">302</option>
          <option value="403">403</option><option value="404">404</option><option value="500">500</option>
        </select>
        <select v-model="fState" @change="apply">
          <option value="">全部情况</option>
          <option value="connecting">连接中</option><option value="active">进行中</option>
          <option value="completed">已结束</option><option value="interrupted">已中断</option>
        </select>
        <button v-if="hasFilter" class="btn sm ghost" @click="clearFilters">✕ 清除筛选</button>
      </div>
      <div class="tb-right">
        <span class="live-ind" :class="{on: live}" :title="live ? '实时推送已连接，新流量自动出现' : '实时推送未连接，正在自动重连；可点「⟳ 刷新」手动拉取'"><span class="live-dot"></span>{{live ? '实时' : '离线'}}</span>
        <span class="chip">全部 <b>{{stats.total}}</b></span>
        <span class="chip c-blue">进行中 <b>{{stats.active}}</b></span>
        <span class="chip c-red">异常 <b>{{stats.errors}}</b></span>
        <span class="tb-sep"></span>
        <button class="btn sm" :class="auto ? 'acc-o' : 'ghost'" @click="toggleAuto" title="仅暂停列表刷新，后台继续采集">{{auto ? '⏸ 暂停刷新' : '▶ 恢复刷新'}}</button>
        <button class="btn sm ghost" @click="backLatest" title="载入最新数据">⟳ 刷新</button>
      </div>
    </div>
  </div>

  <div v-if="listError" class="alert err">⚠ {{listError}}<button class="alert-x" @click="listError = ''">✕</button></div>
  <div v-if="!auto" class="note">列表刷新已暂停，后台仍在采集流量。</div>
  <div v-if="alertMsg" class="alert err">⚠ {{alertMsg}}<button class="alert-x" @click="alertMsg = ''">✕</button></div>

  <div class="flow-split" :class="{sel: !!detail}">
    <div class="flow-list">
      <div class="tbl-wrap">
        <table class="tbl">
          <thead><tr>
            <th class="c-time">时间</th><th class="c-meth">方法</th><th>URL</th><th class="c-title">标题</th>
            <th class="c-st">状态</th><th class="c-dur">耗时</th><th class="c-state">情况</th><th class="c-act"></th>
          </tr></thead>
          <tbody>
            <tr v-if="!items.length && !loading"><td colspan="8"><div class="tbl-empty">
              <div class="te-glyph">◌</div>
              <p v-if="hasFilter">没有匹配筛选条件的流量</p>
              <p v-else>暂无流量记录</p>
              <p class="dim">启动代理并在测试工具中配置代理地址后，请求会实时出现在这里</p>
            </div></td></tr>
            <tr v-if="loading && !items.length"><td colspan="8" class="dim tbl-loading">加载中…</td></tr>
            <tr v-for="f in items" :key="f.id" :class="{on: detail && detail.id === f.id, failed: f.error}" @click="show(f)">
              <td class="c-time mono" :title="fmtDate(f.created_at)">{{fmtTime(f.created_at)}}</td>
              <td class="c-meth"><span class="mtag" :class="mcls(f.method)">{{f.method}}</span></td>
              <td class="c-url mono" :title="f.url"><span class="u-host">{{hostOf(f.url)}}</span><span class="u-path">{{pathOf(f.url)}}</span></td>
              <td class="c-title" :title="f.title || ''">{{f.title}}</td>
              <td class="c-st"><span class="mono bold" :class="scls(f.status)">{{statusText(f)}}</span></td>
              <td class="c-dur mono" :class="{slow: f.duration_ms > 3000}">{{f.duration_ms}} ms</td>
              <td class="c-state"><span class="sdot" :class="'sd-' + f.state"></span>{{STATE_TXT[f.state] || f.state}}</td>
              <td class="c-act"><button class="rowbtn" :disabled="!replayable(f)" title="发送到重放器" @click.stop="openReplay(f)">↻</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="pager">
        <span class="pg-info">共 {{total}} 条 · 第 {{page}} / {{pages}} 页</span>
        <div class="pg-ctl">
          <select v-model.number="limit" @change="apply" title="每页条数">
            <option :value="20">20 条/页</option><option :value="50">50 条/页</option>
            <option :value="100">100 条/页</option><option :value="200">200 条/页</option>
          </select>
          <button class="btn sm ghost" :disabled="page <= 1" @click="go(page - 1)">‹ 上一页</button>
          <span class="pg-cur">{{page}}</span>
          <button class="btn sm ghost" :disabled="page >= pages" @click="go(page + 1)">下一页 ›</button>
        </div>
      </div>
    </div>

    <div v-if="detail" class="detail">
      <div class="d-head">
        <span class="mtag" :class="mcls(detail.method)">{{detail.method}}</span>
        <span class="d-url mono" :title="detail.url">{{detail.url}}</span>
        <span class="mono bold" :class="scls(detail.status)">{{statusText(detail)}}</span>
        <span class="d-dur mono">{{detail.duration_ms}} ms</span>
        <div class="d-actions">
          <button class="btn sm" :class="{on: view === 'pkt'}" @click="view = 'pkt'">{{isTunnel(detail) ? '连接详情' : '流量报文'}}</button>
          <button class="btn sm" :class="{on: view === 'info'}" @click="view = 'info'">概览</button>
          <button class="btn sm acc-o" :disabled="!replayable(detail) || detailLoading" @click="openReplay(detail)">↻ 重放</button>
          <button class="btn sm ghost" :disabled="detailLoading || !!curlUnavailable(detail)" :title="curlUnavailable(detail) || '复制可执行的 cURL 命令'" @click="copyCurl">cURL</button>
          <button class="btn sm ghost" @click="closeDetail">✕</button>
        </div>
      </div>
      <div v-if="detail.error" class="d-err mono" :title="detail.error">⚠ {{detail.error}}</div>
      <div v-if="detailLoading" class="note" role="status">正在加载报文…</div>
      <div v-if="detail.truncated && !detail.request_truncated && !detail.response_truncated" class="note">旧版记录存在截断，无法确定截断方向。</div>
      <div class="d-body">
        <div v-if="view === 'info' || isTunnel(detail)" class="d-info">
          <div v-if="isTunnel(detail)" class="note">{{detail.response || '该连接仅记录连接信息，未采集 HTTP 报文'}}</div>
          <div class="di-row"><span>时间</span><b>{{fmtDate(detail.created_at)}}</b></div>
          <div class="di-row"><span>方法</span><b>{{detail.method}}</b></div>
          <div class="di-row"><span>URL</span><b class="mono">{{detail.url}}</b></div>
          <div class="di-row"><span>{{isTunnel(detail) ? '连接结果' : '状态码'}}</span><b>{{statusText(detail)}}</b></div>
          <div class="di-row"><span>耗时</span><b>{{detail.duration_ms}} ms</b></div>
          <div class="di-row"><span>情况</span><b>{{STATE_TXT[detail.state] || detail.state}}</b></div>
          <div class="di-row"><span>错误</span><b>{{detail.error || '无'}}</b></div>
          <div class="di-row"><span>记录 ID</span><b class="mono">{{detail.id}}</b></div>
        </div>
        <template v-else>
        <div class="pkt-split" ref="pktSplitEl">
          <div class="pkt-sec" :style="{flexBasis: pktRatio + '%'}">
            <div class="pkt-sec-head">
              <span class="pkt-title">请求报文</span>
              <span v-if="detail.request_truncated" class="d-trunc">请求正文已截断，仅保留前 1 MiB</span>
              <span v-if="detail.request_utf8 === false" class="d-trunc">非 UTF-8，当前为文本预览</span>
              <button class="pkt-act" :disabled="detailLoading || detail.request === undefined" @click="copyIt(detail.request, '请求报文预览已复制')">复制</button>
            </div>
            <pre v-html="requestHtml"></pre>
          </div>
          <div class="pkt-grip" @pointerdown="gripStart" title="拖动调整请求/响应报文高度"><span></span></div>
          <div class="pkt-sec">
            <div class="pkt-sec-head">
              <span class="pkt-title">响应报文</span>
              <span v-if="detail.response_truncated" class="d-trunc">响应正文已截断，仅保留前 1 MiB</span>
              <span v-if="detail.response_utf8 === false" class="d-trunc">非 UTF-8，当前为文本预览</span>
              <button class="pkt-act" :disabled="detailLoading || detail.response === undefined" @click="copyIt(detail.response, '响应报文预览已复制')">复制</button>
            </div>
            <pre v-html="responseHtml"></pre>
          </div>
        </div>
        </template>
      </div>
    </div>
  </div>

  <div v-if="rp.open" class="mask" @click.self="rp.open = false">
    <div class="modal wide">
      <div class="m-head"><b>↻ 重放请求</b><span class="dim mono">flow {{rp.sourceId.slice(0, 8)}}</span><button class="btn sm ghost" @click="rp.open = false">✕</button></div>
      <div class="m-body">
        <label class="lab">目标 URL</label>
        <input class="inp mono" v-model="rp.url" spellcheck="false">
        <label class="lab">请求报文<span class="dim">（可直接编辑，首行为请求行）</span></label>
        <textarea class="rp-req" v-model="rp.request" spellcheck="false"></textarea>
        <div v-if="rp.error" class="alert err">⚠ {{rp.error}}</div>
        <template v-if="rp.result">
          <div class="rp-resbar">
            <span class="mono bold" :class="scls(rp.result.status)">HTTP {{rp.result.status}}</span>
            <span class="mono dim">{{rp.result.duration_ms}} ms</span>
            <span v-if="rp.result.error" class="err-txt mono">{{rp.result.error}}</span>
            <span class="ok-tag">✓ 已写入流量历史</span>
          </div>
          <pre class="rp-res" v-html="fmtPacket(rp.result.response)"></pre>
        </template>
      </div>
      <div class="m-foot">
        <span class="dim hint">发送时将自动移除 Host、Content-Length 与逐跳头部</span>
        <button class="btn ghost" @click="rp.open = false">关闭</button>
        <button class="btn acc" :disabled="rp.busy" @click="sendReplay">{{rp.busy ? '发送中…' : '发送请求'}}</button>
      </div>
    </div>
  </div>

  <div v-if="conn.open" class="mask" @click.self="conn.open = false">
    <div class="modal">
      <div class="m-head"><b>⛓ 代理连接配置</b><span class="dim">{{project.name}}</span><button class="btn sm ghost" @click="conn.open = false">✕</button></div>
      <div class="m-body">
        <p v-if="conn.busy" class="dim">读取凭据中…</p>
        <template v-if="conn.data">
          <div class="cred-row"><span class="cred-k">HTTP / HTTPS 代理</span><code>{{httpBase}}</code><button class="btn sm ghost" @click="copyIt(conn.data.http, 'HTTP 代理地址已复制')">复制</button></div>
          <div class="cred-row"><span class="cred-k">SOCKS5 代理</span><code>{{socksBase}}</code><button class="btn sm ghost" @click="copyIt(conn.data.socks, 'SOCKS5 代理地址已复制')">复制</button></div>
          <div class="cred-row"><span class="cred-k">用户名</span><code>{{credUser}}</code><button class="btn sm ghost" @click="copyIt(credUser, '用户名已复制')">复制</button></div>
          <div class="cred-row"><span class="cred-k">密码</span><code>{{conn.showPw ? credPass : '••••••••••'}}</code><button class="btn sm ghost" @click="conn.showPw = !conn.showPw">{{conn.showPw ? '隐藏' : '显示'}}</button><button class="btn sm ghost" @click="copyIt(credPass, '密码已复制')">复制</button></div>
          <div class="note" v-if="project.mitm">HTTPS 解密已开启：请确认客户端已导入并信任根证书（右上角「CA 证书」），内层报文将解密记录。</div>
          <div class="note" v-else>HTTPS 流量经 CONNECT 隧道端到端加密转发，网关不解密正文；可在上方开启「HTTPS 解密」。</div>
          <div class="note">两种协议共用同一端口与凭据。curl 可直接使用 <code>-x</code> 加上方完整地址。</div>
        </template>
      </div>
      <div class="m-foot">
        <button class="btn ghost" @click="conn.open = false">关闭</button>
        <button v-if="conn.data" class="btn ghost" @click="copyIt(conn.data.instructions, '完整连接说明已复制')">复制完整说明</button>
        <button v-if="conn.data" class="btn acc" @click="copyIt(conn.data.prompt, 'Agent 接入提示词已复制')">复制提示词</button>
      </div>
    </div>
  </div>
</div>`,
  setup(props) {
    const items = ref([]), total = ref(0), stats = ref({total: 0, active: 0, errors: 0});
    const page = ref(1), limit = ref(50);
    const pages = computed(() => Math.max(1, Math.ceil(total.value / limit.value)));
    const q = ref(''), fMethod = ref(''), fStatus = ref(''), fState = ref('');
    const auto = ref(true), loading = ref(false), alertMsg = ref(''), listError = ref('');
    let snap = null, debounce = null;
    const listRequests = latestRequest(), detailRequests = latestRequest();

    const detail = ref(null), detailLoading = ref(false);
    const requestHtml = computed(() => fmtPacket(detail.value?.request));
    const responseHtml = computed(() => fmtPacket(detail.value?.response));
    // 报文分区拖拽：请求区占比（%），持久化到 localStorage
    const pktSplitEl = ref(null);
    const pktRatio = ref(Number(localStorage.getItem('tg-pkt-ratio')) || 50);
    function gripStart(e) {
      e.preventDefault();
      const el = pktSplitEl.value;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const move = ev => {
        const pct = ((ev.clientY - rect.top) / rect.height) * 100;
        pktRatio.value = Math.min(85, Math.max(15, Math.round(pct)));
      };
      const up = () => {
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
        localStorage.setItem('tg-pkt-ratio', String(pktRatio.value));
        document.body.classList.remove('dragging-ew');
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
      document.body.classList.add('dragging-ew');
    }
    const view = ref('pkt');
    const conn = ref({open: false, data: null, showPw: false, busy: false});
    const rp = ref({open: false, url: '', request: '', busy: false, error: '', result: null, sourceId: ''});

    const hasFilter = computed(() => !!(q.value.trim() || fMethod.value || fStatus.value || fState.value));

    function params() {
      const p = new URLSearchParams();
      if (q.value.trim()) p.set('q', q.value.trim());
      if (fMethod.value) p.set('method', fMethod.value);
      if (fStatus.value) p.set('status', fStatus.value);
      if (fState.value) p.set('state', fState.value);
      p.set('page', page.value);
      p.set('limit', limit.value);
      // 翻页时固定快照，避免新流量插入导致行错位；第 1 页不固定以实时跟踪最新。
      if (snap != null && page.value > 1) p.set('snapshot', snap);
      return p.toString();
    }
    async function load() {
      const request = listRequests.start();
      loading.value = true;
      try {
        const res = await api('/projects/' + props.project.id + '/history?' + params(), {signal: request.signal});
        if (!request.isCurrent()) return;
        items.value = res.items;
        total.value = res.total;
        stats.value = res.stats;
        snap = res.snapshot;
        listError.value = '';
        syncDetail();
      } catch (e) {
        if (request.isCurrent() && e.name !== 'AbortError') listError.value = e.message;
      } finally {
        if (request.isCurrent()) loading.value = false;
      }
    }
    function syncDetail() {
      if (!detail.value || rp.value.open || detailLoading.value) return;
      const row = items.value.find(f => f.id === detail.value.id);
      if (!row || (row.state === detail.value.state && row.status === detail.value.status)) return;
      readDetail(row, false);
    }
    async function readDetail(f, select) {
      const request = detailRequests.start();
      if (select) { detail.value = {...f}; view.value = 'pkt'; }
      detailLoading.value = true;
      try {
        const result = await api('/projects/' + props.project.id + '/flows/' + f.id, {signal: request.signal});
        if (!request.isCurrent() || detail.value?.id !== f.id) return null;
        detail.value = result;
        return result;
      } catch (e) {
        if (request.isCurrent() && e.name !== 'AbortError') alertMsg.value = e.message;
        return null;
      } finally {
        if (request.isCurrent()) detailLoading.value = false;
      }
    }
    function closeDetail() {
      detailRequests.cancel();
      detail.value = null;
      detailLoading.value = false;
    }
    function copyCurl() {
      const reason = curlUnavailable(detail.value);
      if (reason) { alertMsg.value = reason; return; }
      try { copyIt(toCurl(detail.value.url, detail.value.request), 'cURL 已复制'); }
      catch (e) { alertMsg.value = e.message; }
    }
    function toggleAuto() {
      auto.value = !auto.value;
      if (auto.value) backLatest();
      else {
        clearTimeout(pendingLoad);
        pendingLoad = null;
        listRequests.cancel();
        loading.value = false;
      }
    }
    function apply() {
      clearTimeout(debounce);
      page.value = 1;
      snap = null;
      load();
    }
    function go(p) { if (p < 1 || p > pages.value) return; page.value = p; load(); }
    function backLatest() { snap = null; page.value = 1; load(); }
    function clearFilters() { q.value = ''; fMethod.value = ''; fStatus.value = ''; fState.value = ''; apply(); }

    watch(q, () => { clearTimeout(debounce); debounce = setTimeout(apply, 350); });

    function show(f) {
      alertMsg.value = '';
      return readDetail(f, true);
    }
    function replayable(f) {
      return f.request_utf8 !== false && f.state === 'completed' && !f.truncated && !['CONNECT', 'SOCKS5'].includes(f.method) && /^https?:\/\//.test(f.url);
    }
    async function openReplay(f) {
      let d = detail.value && detail.value.id === f.id && detail.value.request !== undefined ? detail.value : null;
      if (!d) d = await readDetail(f, true);
      if (!d || detail.value?.id !== d.id) return;
      if (!replayable(d)) { alertMsg.value = '仅支持重放已完成、完整保存的 UTF-8 HTTP 请求'; return; }
      rp.value = {open: true, url: d.url || '', request: d.request || '', busy: false, error: '', result: null, sourceId: d.id};
    }
    async function sendReplay() {
      const r = rp.value;
      if (r.busy) return;
      if (!/^https?:\/\/.+/.test(r.url.trim())) { r.error = '目标 URL 需以 http:// 或 https:// 开头'; return; }
      r.busy = true;
      r.error = '';
      r.result = null;
      try {
        r.result = await api('/projects/' + props.project.id + '/flows/' + r.sourceId + '/replay', {
          method: 'POST',
          body: JSON.stringify({url: r.url.trim(), request: r.request}),
        });
        load();
      } catch (e) { r.error = e.message; }
      finally { r.busy = false; }
    }
    async function openConn() {
      conn.value.open = true;
      conn.value.showPw = false;
      conn.value.busy = true;
      conn.value.data = null;
      try { conn.value.data = await api('/projects/' + props.project.id + '/credentials', {method: 'POST'}); }
      catch (e) { conn.value.open = false; props.notify && props.notify(e.message, 'err'); }
      finally { conn.value.busy = false; }
    }
    const httpC = computed(() => parseCred(conn.value.data && conn.value.data.http));
    const socksC = computed(() => parseCred(conn.value.data && conn.value.data.socks));
    function copyIt(text, msg) {
      copyText(text, () => props.notify && props.notify(msg), () => props.notify && props.notify('浏览器不允许自动复制，请手动选择复制', 'err'));
    }
    function onKey(e) { if (e.key === 'Escape') { rp.value.open = false; conn.value.open = false; } }
    // WebSocket 实时刷新：服务端推送流量事件，前端合并突发后拉取一次；
    // 断线按指数退避重连；暂停/翻页时忽略事件；标签页切回时补拉一次。
    const live = ref(false);
    let ws = null, wsAlive = false, wsRetry = null, wsDelay = 1000, pendingLoad = null;
    function wantLive() {
      return auto.value && page.value === 1 && !document.hidden;
    }
    function scheduleLoad() {
      // 请求在飞也不丢事件：250ms 后再拉，reqId 保护下并发安全。
      if (pendingLoad) return;
      pendingLoad = setTimeout(() => {
        pendingLoad = null;
        if (!wantLive()) return;
        if (loading.value) { scheduleLoad(); return; }
        load();
      }, 250);
    }
    function connectWs() {
      if (!wsAlive) return;
      try {
        const proto = location.protocol === 'https:' ? 'wss' : 'ws';
        ws = new WebSocket(proto + '://' + location.host + '/api/projects/' + props.project.id + '/ws');
      } catch { scheduleReconnect(); return; }
      ws.onopen = () => { wsDelay = 1000; live.value = true; };
      ws.onclose = () => { live.value = false; scheduleReconnect(); };
      ws.onerror = () => { live.value = false; };
      ws.onmessage = () => {
        if (!wantLive()) return;
        scheduleLoad();
      };
    }
    function scheduleReconnect() {
      if (!wsAlive || wsRetry) return;
      wsRetry = setTimeout(() => { wsRetry = null; connectWs(); }, wsDelay);
      wsDelay = Math.min(wsDelay * 2, 15000);
    }
    function onVisibility() {
      // 切回标签页时补拉，避免后台期间错过的推送造成「看起来没刷新」。
      if (!document.hidden && wantLive()) scheduleLoad();
    }
    // 兜底轮询：WebSocket 未连接（被环境拦截等）时退回 2 秒轮询，保证仍然实时。
    let pollTimer = null;
    onMounted(() => {
      load();
      wsAlive = true;
      connectWs();
      pollTimer = setInterval(() => {
        if (!live.value && wantLive() && !loading.value && !pendingLoad) scheduleLoad();
      }, 2000);
      window.addEventListener('keydown', onKey);
      document.addEventListener('visibilitychange', onVisibility);
    });
    onUnmounted(() => {
      listRequests.cancel();
      detailRequests.cancel();
      wsAlive = false;
      if (ws) { ws.onclose = null; ws.close(); ws = null; }
      clearInterval(pollTimer);
      clearTimeout(wsRetry);
      clearTimeout(pendingLoad);
      clearTimeout(debounce);
      window.removeEventListener('keydown', onKey);
      document.removeEventListener('visibilitychange', onVisibility);
    });
    return {
      live,
      items, total, stats, page, pages, limit, q, fMethod, fStatus, fState, auto, loading, alertMsg, listError, hasFilter,
      detail, detailLoading, requestHtml, responseHtml, view, pktSplitEl, pktRatio, gripStart, conn, rp, httpBase: computed(() => httpC.value.base), socksBase: computed(() => socksC.value.base),
      credUser: computed(() => httpC.value.user), credPass: computed(() => httpC.value.pass),
      load, apply, go, backLatest, toggleAuto, clearFilters, show, closeDetail, copyCurl, curlUnavailable, replayable, openReplay, sendReplay, openConn, copyIt,
      fmtPacket, mcls, scls, STATE_TXT, toCurl, fmtTime, fmtDate, hostOf, pathOf, isTunnel, statusText,
    };
  },
};
