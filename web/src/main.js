import {createApp, ref, onMounted, onUnmounted} from 'vue/dist/vue.esm-bundler.js';
import './style.css';
import {api} from './api.js';
import {FlowView} from './flows.js';
import {copyText} from './util.js';
import {projectForm, projectPayload} from './project-config.js';

createApp({
  components: {FlowView},
  setup() {
    const user = ref(null), projects = ref([]), selected = ref(null);
    const toast = ref(null);
    let toastTimer = null;
    const login = ref({username: 'admin', password: ''}), loginBusy = ref(false), loginErr = ref('');
    const projModal = ref({open: false, mode: 'create', id: '', busy: false});
    const form = ref({name: '', description: '', port: '', bind: '', connectHost: '', username: '', password: ''}), formErr = ref('');
    const del = ref({open: false, project: null, busy: false});
    const sideMini = ref(localStorage.getItem('tg-side') === '1');
    const toggling = ref(false), mitmBusy = ref(false);
    let resumeProjectId = null;
    const ca = ref({open: false, data: null, busy: false});

    function notify(msg, kind = 'ok') {
      toast.value = {msg, kind};
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => (toast.value = null), 2600);
    }
    async function loadProjects() {
      projects.value = await api('/projects');
      const id = selected.value?.id || resumeProjectId;
      selected.value = id ? projects.value.find(p => p.id === id) || null : null;
      resumeProjectId = null;
    }
    async function signin() {
      loginErr.value = '';
      loginBusy.value = true;
      try {
        user.value = await api('/login', {method: 'POST', body: JSON.stringify(login.value)});
        login.value.password = '';
        await loadProjects();
      } catch (e) { loginErr.value = e.message; }
      finally { loginBusy.value = false; }
    }
    function openCreate() {
      form.value = {name: '', description: '', port: '', bind: '', connectHost: '', username: '', password: ''};
      formErr.value = '';
      projModal.value = {open: true, mode: 'create', id: '', busy: false};
    }
    function startEdit(p) {
      form.value = projectForm(p);
      formErr.value = '';
      projModal.value = {open: true, mode: 'edit', id: p.id, busy: false};
    }
    async function submitProject() {
      const m = projModal.value;
      if (!form.value.name.trim()) { formErr.value = '请输入项目名称'; return; }
      m.busy = true;
      formErr.value = '';
      if (m.mode === 'edit' && !form.value.port.trim()) {
        formErr.value = '请填写代理端口'; m.busy = false; return;
      }
      const port = Number(form.value.port);
      if (form.value.port.trim() && (!Number.isInteger(port) || port < 1 || port > 65535)) {
        formErr.value = '端口需为 1-65535 的数字';
        m.busy = false;
        return;
      }
      try {
        if (m.mode === 'create') {
          const p = await api('/projects', {method: 'POST', body: JSON.stringify({
            ...projectPayload(form.value),
          })});
          await loadProjects();
          selected.value = p;
          notify('项目已创建：' + p.name);
        } else {
          // 编辑：密码留空表示不修改，监听地址留空表示跟随全局，其余字段原样提交
          await api('/projects/' + m.id + '/settings', {method: 'POST', body: JSON.stringify({
            ...projectPayload(form.value),
          })});
          await loadProjects();
          notify('项目已更新');
        }
        m.open = false;
      } catch (e) { formErr.value = e.message; }
      finally { m.busy = false; }
    }
    function askDelete(p) { del.value = {open: true, project: p, busy: false}; }
    async function confirmDelete() {
      const d = del.value;
      d.busy = true;
      try {
        await api('/projects/' + d.project.id, {method: 'DELETE'});
        if (selected.value && selected.value.id === d.project.id) selected.value = null;
        await loadProjects();
        d.open = false;
        notify('项目已删除：' + d.project.name);
      } catch (e) { notify(e.message, 'err'); }
      finally { d.busy = false; }
    }
    function toggleSide() {
      sideMini.value = !sideMini.value;
      localStorage.setItem('tg-side', sideMini.value ? '1' : '0');
    }
    async function toggleRun() {
      if (!selected.value || toggling.value) return;
      toggling.value = true;
      const id = selected.value.id, wasRunning = selected.value.running;
      try {
        await api('/projects/' + id + '/' + (wasRunning ? 'stop' : 'start'), {method: 'POST'});
        await loadProjects();
        notify(wasRunning ? '代理已停止' : '代理已启动');
      } catch (e) { notify(e.message, 'err'); }
      finally { toggling.value = false; }
    }
    async function setMitm(on) {
      const id = selected.value && selected.value.id;
      if (!id || mitmBusy.value) return;
      mitmBusy.value = true;
      try {
        await api('/projects/' + id + '/settings', {method: 'POST', body: JSON.stringify({mitm: on})});
        await loadProjects();
        notify(on ? 'HTTPS 解密已开启，请确认客户端已导入 CA 证书' : 'HTTPS 解密已关闭，恢复 CONNECT 隧道');
      } catch (e) {
        await loadProjects().catch(() => {});
        notify(e.message, 'err');
      } finally { mitmBusy.value = false; }
    }
    async function openCa() {
      ca.value.open = true;
      if (ca.value.data) return;
      ca.value.busy = true;
      try { ca.value.data = await api('/ca'); }
      catch (e) { ca.value.open = false; notify(e.message, 'err'); }
      finally { ca.value.busy = false; }
    }
    // —— 存储切换 —— //
    const dbModal = ref({open: false, busy: false, info: null, result: null});
    const dbForm = ref({kind: 'sqlite', path: '', url: ''});
    async function openDb() {
      dbModal.value.open = true;
      dbModal.value.result = null;
      dbForm.value = {kind: 'sqlite', path: '', url: ''};
      dbModal.value.busy = true;
      try {
        const r = await fetch('/health');
        dbModal.value.info = await r.json();
      } catch (e) { dbModal.value.open = false; notify('无法读取当前数据库状态', 'err'); }
      finally { dbModal.value.busy = false; }
    }
    async function submitDbSwitch() {
      const m = dbModal.value;
      const body = {
        kind: dbForm.value.kind,
        ...(dbForm.value.kind === 'postgres'
          ? {url: dbForm.value.url.trim()}
          : {path: dbForm.value.path.trim()}),
      };
      if (body.kind === 'postgres' && !body.url) {
        notify('请填写 PostgreSQL 连接串', 'err');
        return;
      }
      m.busy = true;
      try {
        m.result = await api('/system/database', {method: 'POST', body: JSON.stringify(body)});
        notify(m.result.locked
          ? '已切换（启动参数指定了数据库，重启后将恢复）'
          : '已切换数据库');
      } catch (e) { notify(e.message, 'err'); }
      finally { m.busy = false; }
    }
    async function afterDbSwitch() {
      location.reload(); // 刷新以加载新库的项目列表
    }
    function copyDbCreds() {
      const r = dbModal.value.result;
      copyText('username: ' + r.admin_username + '\npassword: ' + r.admin_password,
        () => notify('新库管理员凭据已复制'), () => notify('浏览器不允许自动复制', 'err'));
    }
    function downloadCa() {
      const blob = new Blob([ca.value.data.pem], {type: 'application/x-pem-certificate'});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'titangate-ca.pem';
      a.click();
      URL.revokeObjectURL(a.href);
      notify('证书已下载：titangate-ca.pem');
    }
    function copyFp() {
      copyText(ca.value.data.fingerprint, () => notify('指纹已复制'), () => notify('浏览器不允许自动复制', 'err'));
    }
    function sessionExpired() {
      if (!user.value) return;
      resumeProjectId = selected.value?.id || null;
      login.value.username = user.value.username || login.value.username;
      login.value.password = '';
      user.value = null;
      selected.value = null;
      projects.value = [];
      projModal.value.open = del.value.open = ca.value.open = dbModal.value.open = false;
      ca.value.data = null;
      dbModal.value.info = dbModal.value.result = null;
      loginErr.value = '登录已失效，请重新登录';
    }
    async function logout() {
      try { await api('/logout', {method: 'POST'}); } catch { /* 会话可能已失效 */ }
      user.value = null;
      selected.value = null;
      projects.value = [];
      resumeProjectId = null;
    }
    function onKey(e) {
      if (e.key === 'Escape') {
        projModal.value.open = false;
        del.value.open = false;
        ca.value.open = false;
        if (!dbModal.value.result) dbModal.value.open = false;
      }
    }
    onMounted(() => {
      window.addEventListener('keydown', onKey);
      window.addEventListener('tg-session-expired', sessionExpired);
      (async () => {
        try { user.value = await api('/me'); await loadProjects(); }
        catch { user.value = null; }
      })();
    });
    onUnmounted(() => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('tg-session-expired', sessionExpired);
      clearTimeout(toastTimer);
    });
    return {
      user, projects, selected, toast, login, loginBusy, loginErr,
      projModal, form, formErr, del, sideMini, toggling, mitmBusy, ca, dbModal, dbForm,
      notify, signin, openCreate, startEdit, submitProject, askDelete, confirmDelete, toggleSide,
      toggleRun, setMitm, openCa, downloadCa, copyFp, openDb, submitDbSwitch, afterDbSwitch, copyDbCreds,
      logout, open: p => (selected.value = p),
    };
  },
  template: `
<div class="app">
  <transition name="pop">
    <div v-if="toast" class="toast" :class="toast.kind">{{toast.msg}}</div>
  </transition>

  <div v-if="!user" class="login-wrap">
    <div class="login-card">
      <div class="lg-logo">◈</div>
      <h1>TitanGate</h1>
      <p class="lg-sub">渗透测试流量代理网关</p>
      <div v-if="loginErr" class="alert err">{{loginErr}}</div>
      <form @submit.prevent="signin">
        <label class="lab">用户名</label>
        <input class="inp" v-model="login.username" autocomplete="username" required>
        <label class="lab">密码</label>
        <input class="inp" type="password" v-model="login.password" autocomplete="current-password" required>
        <button class="btn acc block" :disabled="loginBusy">{{loginBusy ? '登录中…' : '登 录'}}</button>
      </form>
      <p class="lg-hint">管理员凭据保存在数据目录 .env（ADMIN_USERNAME / ADMIN_PASSWORD）</p>
    </div>
  </div>

  <template v-else>
    <header class="topbar">
      <div class="brand">
        <button class="btn sm ghost side-toggle" @click="toggleSide" :title="sideMini ? '展开项目栏' : '收起项目栏'">{{sideMini ? '»' : '«'}}</button>
        <span class="logo">◈</span><b>TitanGate</b><span class="tagline">渗透测试流量代理网关</span>
      </div>
      <div class="tb-user"><button class="btn ghost" @click="openDb">🗄 存储</button><button class="btn ghost" @click="openCa">🛡 CA 证书</button><span class="uchip">◍ {{user.username}}</span><button class="btn ghost" @click="logout">退出</button></div>
    </header>
    <div class="shell">
      <aside class="side" :class="{mini: sideMini}">
        <div class="side-head">
          <b>代理项目</b><span class="cnt">{{projects.length}}</span>
          <button class="btn sm acc-o" @click="openCreate">＋ 新建</button>
        </div>
        <div class="side-list">
          <div v-for="p in projects" :key="p.id" class="proj-item" :class="{on: selected && selected.id === p.id}">
            <button class="proj" @click="open(p)" :title="p.name + ' · 端口 ' + p.http_port + (p.running ? ' · 运行中' : '')">
              <span class="p-dot" :class="{run: p.running}"></span>
              <span class="p-name">{{p.name}}</span>
              <span class="p-state" :class="p.running ? 'grn' : 'dim2'">{{p.running ? '运行' : '停止'}}</span>
              <span class="p-ports mono">{{p.http_port}} · {{p.bind || '0.0.0.0'}} · HTTP/HTTPS/SOCKS5</span>
            </button>
            <span class="p-act">
              <button class="ibtn" title="编辑项目" @click.stop="startEdit(p)">✎</button>
              <button class="ibtn red" title="删除项目" @click.stop="askDelete(p)">🗑</button>
            </span>
          </div>
          <div v-if="!projects.length" class="side-empty">还没有项目<br>点击「＋」创建第一个代理项目</div>
        </div>
        <div class="side-foot">本地管理 · SQLite 单文件存储</div>
      </aside>
      <main class="content">
        <FlowView v-if="selected" :key="selected.id" :project="selected" :notify="notify" :mitm-busy="mitmBusy" :run-busy="toggling" @toggle-run="toggleRun" @set-mitm="setMitm"></FlowView>
        <div v-else class="placeholder">
          <div class="ph-glyph">◈</div>
          <h2>让测试流量有迹可循</h2>
          <p>创建代理项目，复制接入配置，实时查看、筛选并重放 HTTP 流量</p>
        </div>
      </main>
    </div>

    <div v-if="projModal.open" class="mask" @click.self="projModal.open = false">
      <div class="modal slim">
        <div class="m-head"><b>{{projModal.mode === 'create' ? '＋ 新建代理项目' : '✎ 编辑项目'}}</b><button class="btn sm ghost" @click="projModal.open = false">✕</button></div>
        <div class="m-body">
          <label class="lab">项目名称</label>
          <input class="inp" v-model="form.name" maxlength="100" placeholder="例如：内网渗透-一期">
          <label class="lab">描述（可选）</label>
          <input class="inp" v-model="form.description" maxlength="4000" placeholder="用途、归属、注意事项…">
          <div class="form-sec">
            <div class="fs-title">{{projModal.mode === 'create' ? '接入自定义' : '接入配置'}}<span>{{projModal.mode === 'create' ? '留空则自动分配' : '密码留空表示不修改'}}</span></div>
            <div class="fs-grid">
              <div><label class="lab">代理端口</label><input class="inp mono" v-model="form.port" inputmode="numeric" :placeholder="projModal.mode === 'create' ? '如 8080' : '当前端口'" maxlength="5"></div>
              <div><label class="lab">监听地址</label><input class="inp mono" v-model="form.bind" maxlength="45" placeholder="默认 0.0.0.0，留空跟随全局"></div>
              <div><label class="lab">接入地址</label><input class="inp mono" v-model="form.connectHost" maxlength="253" placeholder="如 192.168.1.10，留空跟随全局" title="复制代理配置时使用的地址（IP 或域名），不影响实际监听"></div>
              <div><label class="lab">用户名</label><input class="inp mono" v-model="form.username" maxlength="64" :placeholder="projModal.mode === 'create' ? 'tg_ 前缀自动生成' : '当前用户名'"></div>
              <div><label class="lab">密码</label><input class="inp mono" v-model="form.password" maxlength="128" :placeholder="projModal.mode === 'create' ? '随机生成' : '不修改'"></div>
            </div>
            <p class="fs-hint">监听地址填合法 IP（0.0.0.0 对外、127.0.0.1 仅本机）；接入地址是复制配置时展示给工具的主机（IP/域名，留空跟随全局）；用户名限字母数字与 . _ -；密码为可见字符且不含 : @ / \。端口同时服务 HTTP(S) 代理与 SOCKS5。{{projModal.mode === 'edit' ? '运行中的项目保存后将自动重启监听。' : ''}}</p>
          </div>
          <div v-if="formErr" class="alert err">{{formErr}}</div>
        </div>
        <div class="m-foot">
          <button class="btn ghost" @click="projModal.open = false">取消</button>
          <button class="btn acc" :disabled="projModal.busy" @click="submitProject">{{projModal.busy ? '保存中…' : (projModal.mode === 'create' ? '创建项目' : '保存修改')}}</button>
        </div>
      </div>
    </div>

    <div v-if="del.open" class="mask" @click.self="del.open = false">
      <div class="modal slim" style="width: 440px">
        <div class="m-head"><b>🗑 删除项目</b><button class="btn sm ghost" @click="del.open = false">✕</button></div>
        <div class="m-body">
          <p style="margin: 4px 0 10px">确定删除项目「{{del.project && del.project.name}}」？</p>
          <p class="dim">将停止其代理监听，并删除全部流量记录与报文正文；已配置该代理的工具会立即失联。此操作不可恢复。</p>
        </div>
        <div class="m-foot">
          <button class="btn ghost" @click="del.open = false">取消</button>
          <button class="btn danger" :disabled="del.busy" @click="confirmDelete">{{del.busy ? '删除中…' : '确认删除'}}</button>
        </div>
      </div>
    </div>

    <div v-if="ca.open" class="mask" @click.self="ca.open = false">
      <div class="modal">
        <div class="m-head"><b>🛡 根证书（HTTPS 解密）</b><button class="btn sm ghost" @click="ca.open = false">✕</button></div>
        <div class="m-body">
          <p v-if="ca.busy" class="dim">读取证书中…</p>
          <template v-if="ca.data">
            <div class="ca-row"><span class="cred-k">SHA-256 指纹</span><code class="ca-fp mono">{{ca.data.fingerprint}}</code><button class="btn sm ghost" @click="copyFp">复制</button></div>
            <p class="dim ca-tip">客户端导入并信任该 CA 后，开启「HTTPS 解密」的项目即可解密记录 HTTPS 报文。仅在你授权的测试环境使用，切勿在长期生产环境信任。</p>
            <div class="ca-steps">
              <p><b>macOS</b>：下载后双击导入「钥匙串访问」，找到 TitanGate Root CA，双击设为「始终信任」</p>
              <p><b>Windows</b>：双击下载的证书 → 安装证书 → 存储位置选「本地计算机」→「受信任的根证书颁发机构」</p>
              <p><b>Firefox</b>：设置 → 隐私与安全 → 证书 → 导入 → 勾选「信任由此证书颁发机构来标识网站」</p>
              <p><b>curl</b>：<code>curl --cacert titangate-ca.pem -x 代理地址 https://目标</code></p>
              <p><b>Python</b>：<code>REQUESTS_CA_BUNDLE=titangate-ca.pem</code></p>
            </div>
          </template>
        </div>
        <div class="m-foot">
          <button class="btn ghost" @click="ca.open = false">关闭</button>
          <button v-if="ca.data" class="btn acc" @click="downloadCa">下载 titangate-ca.pem</button>
        </div>
      </div>
    </div>

    <div v-if="dbModal.open" class="mask" @click.self="!dbModal.result && (dbModal.open = false)">
      <div class="modal slim">
        <div class="m-head"><b>🗄 存储切换</b><button v-if="!dbModal.result" class="btn sm ghost" @click="dbModal.open = false">✕</button></div>
        <div class="m-body">
          <template v-if="!dbModal.result">
            <div class="db-cur">
              <span>当前数据库</span>
              <b>{{dbModal.info ? (dbModal.info.database === 'postgres' ? 'PostgreSQL' : 'SQLite') : '…'}}</b>
              <code class="mono">{{dbModal.info ? dbModal.info.target : ''}}</code>
            </div>
            <div class="form-sec">
              <div class="fs-title">切换目标<span>SQLite 可新建或指向既有文件</span></div>
              <label class="lab"><input type="radio" value="sqlite" v-model="dbForm.kind"> SQLite 单文件</label>
              <template v-if="dbForm.kind === 'sqlite'">
                <input class="inp mono" v-model="dbForm.path" placeholder="文件路径，留空使用数据目录默认库">
                <p class="fs-hint">填写新路径即新建数据库；填写既有路径即切换回历史库（凭据与流量随之恢复）。</p>
              </template>
              <label class="lab"><input type="radio" value="postgres" v-model="dbForm.kind"> PostgreSQL</label>
              <template v-if="dbForm.kind === 'postgres'">
                <input class="inp mono" v-model="dbForm.url" placeholder="postgres://user:pass@host:5432/titangate">
                <p class="fs-hint">连接信息同时写入数据目录 .env 的 DATABASE_URL（启动参数 --database 优先于 .env）。</p>
              </template>
            </div>
            <div class="alert warn">⚠ 切换将停止全部代理监听并中断所有活动连接；期望运行的项目会在切换完成后自动恢复。</div>
            <div v-if="dbModal.info && dbModal.info.locked" class="alert warn">⚠ 启动参数 --database 指定了数据库：切换仅本次运行有效，重启后恢复为启动参数指定的库。</div>
          </template>
          <template v-else>
            <p style="margin: 4px 0 10px">已切换至 <b>{{dbModal.result.database === 'postgres' ? 'PostgreSQL' : 'SQLite'}}</b>：<code class="mono">{{dbModal.result.target}}</code></p>
            <template v-if="dbModal.result.bootstrap_kind === 'generated'">
              <p class="dim">目标库为空库且 .env 未配置管理员密码，已随机生成并写回 .env：</p>
              <div class="cred-row"><span class="cred-k">用户名</span><code>{{dbModal.result.admin_username}}</code></div>
              <div class="cred-row"><span class="cred-k">密码</span><code>{{dbModal.result.admin_password}}</code></div>
              <p class="dim">请立即复制保存，下次登录该库时使用。</p>
            </template>
            <p v-else-if="dbModal.result.bootstrap_kind === 'env'" class="dim">目标库为空库，管理员沿用 .env 配置的 ADMIN_USERNAME / ADMIN_PASSWORD，无需额外操作。</p>
            <p v-else class="dim">目标库已有账号，登录凭据不变。</p>
            <p class="dim">当前登录在新库中保持有效（会话由本机密钥签发，不随数据库切换失效）。</p>
          </template>
        </div>
        <div class="m-foot">
          <template v-if="!dbModal.result">
            <button class="btn ghost" @click="dbModal.open = false">取消</button>
            <button class="btn danger" :disabled="dbModal.busy" @click="submitDbSwitch">{{dbModal.busy ? '切换中…' : '停止代理并切换'}}</button>
          </template>
          <template v-else>
            <button v-if="dbModal.result.bootstrap_kind === 'generated'" class="btn ghost" @click="copyDbCreds">复制凭据</button>
            <button class="btn acc" @click="afterDbSwitch">完成</button>
          </template>
        </div>
      </div>
    </div>
  </template>
</div>`,
}).mount('#app');
