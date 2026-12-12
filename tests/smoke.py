"""End-to-end smoke test; runs only local fixture servers and disposable data."""
import base64, http.cookiejar, http.server, json, os, pathlib, shutil, socket, socketserver, sqlite3, ssl, struct, subprocess, tempfile, threading, time, urllib.request, urllib.error

# 自签测试证书（含 127.0.0.1 SAN，有效期至 2046），仅用于本地 HTTPS 夹具，验证 MITM 链路。
CERT = '-----BEGIN CERTIFICATE-----\nMIIBmTCCAT+gAwIBAgIULN+3WaZurgb2vHxvdV/sYSXEq34wCgYIKoZIzj0EAwIw\nFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTEyNDE2MzYxM1oXDTQ2MTExOTE2\nMzYxM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAEFNSoHzOn21QVzn76V09vyCpiHlASV9ytYr0RpONuvRbTFJsO/ZoZ0B8o\nnPrdHdiaJ5e6vJFuS+o3YuNeD3nwo6NvMG0wHQYDVR0OBBYEFKzJvDfhBvg8s21E\nVlcx+FpjXFh2MB8GA1UdIwQYMBaAFKzJvDfhBvg8s21EVlcx+FpjXFh2MA8GA1Ud\nEwEB/wQFMAMBAf8wGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAoGCCqGSM49\nBAMCA0gAMEUCIQD+pGNIioRbiAeudNVnmt/U6F9wR2s27Z2Ud5bP4gfbagIgRfzJ\nTFZD6BtwV1L4XEcVryym1TVbPQW7wAZu8wkrdlc=\n-----END CERTIFICATE-----'
KEY = '-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZtYdaW55Wgdzcp9L\n9xBu2Qfjro/+ajbdViy4Rf5w6TWhRANCAAQU1KgfM6fbVBXOfvpXT2/IKmIeUBJX\n3K1ivRGk4269FtMUmw79mhnQHyic+t0d2Jonl7q8kW5L6jdi414PefCj\n-----END PRIVATE KEY-----'
def read_env(path):
    """读取 .env 的 KEY=VALUE（忽略注释与空行）。"""
    out = {}
    for line in pathlib.Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out
ROOT = pathlib.Path(__file__).resolve().parents[1]
BINARY = pathlib.Path(os.environ.get('TITANGATE_TEST_BINARY', ROOT / 'target/release/titangate'))
def ws_collect(port, cookie, pid, trigger, match, timeout=6):
    """最小 RFC6455 客户端：完成升级握手后执行 trigger，读取文本帧直到 match 命中或超时。"""
    key = base64.b64encode(os.urandom(16)).decode()
    s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    try:
        s.sendall((f'GET /api/projects/{pid}/ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                   'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                   f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
                   f'Cookie: {cookie}\r\n\r\n').encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = s.recv(4096)
            assert chunk, 'ws handshake closed'
            buf += chunk
        head, _, data = buf.partition(b'\r\n\r\n')
        assert b' 101 ' in head.split(b'\r\n')[0], head
        trigger()
        deadline = time.time() + timeout
        while time.time() < deadline:
            while len(data) < 2:
                data += s.recv(4096)
            opcode, length, off = data[0] & 0xf, data[1] & 0x7f, 2
            if length == 126:
                while len(data) < 4: data += s.recv(4096)
                length, off = struct.unpack('>H', data[2:4])[0], 4
            elif length == 127:
                while len(data) < 10: data += s.recv(4096)
                length, off = struct.unpack('>Q', data[2:10])[0], 10
            while len(data) < off + length:
                data += s.recv(4096)
            payload, data = data[off:off+length], data[off+length:]
            if opcode == 1:
                event = json.loads(payload.decode())
                if match(event):
                    return event
            elif opcode == 8:
                break
        raise AssertionError('expected ws event not received')
    finally:
        s.close()
def wait_flows(finder, tries=30):
    """等待批量落库（500ms 拍）后流量可见。"""
    for _ in range(tries):
        rows = finder()
        if rows:
            return rows
        time.sleep(.2)
    return finder()

class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        assert 'Proxy-Authorization' not in self.headers
        if self.path == '/html':
            content = b'<html><head><title>Smoke Title</title></head><body>hello html body keyword</body></html>'
        elif self.path == '/binary-response':
            content = bytes(range(256))
        elif self.path == '/large-response':
            content = b'y' * (1024*1024+17)
        elif self.path == '/unicode':
            content = '<html><head><title>Übung Café</title></head><body>unicode ok</body></html>'.encode()
        else:
            content = b'titangate-fixture-response'
        is_html = self.path in ('/html','/unicode')
        self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8' if is_html else 'text/plain'); self.send_header('Content-Length', str(len(content))); self.end_headers(); self.wfile.write(content)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        content = body if self.path.startswith('/echo') else b'ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    def log_message(self,*args): pass
server = http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)
threading.Thread(target=server.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory(prefix='titangate-smoke-') as directory:
    proc = None
    def launch():
        global proc
        # TITANGATE_TEST_DATABASE 指向 postgres:// 时，同一套用例改跑 PostgreSQL 模式。
        extra=[]
        db=os.environ.get('TITANGATE_TEST_DATABASE')
        if db: extra+=['--database',db]
        proc=subprocess.Popen([str(BINARY),'--listen','127.0.0.1:21488','--data-dir',directory,*extra],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                urllib.request.urlopen('http://127.0.0.1:21488/health',timeout=1); return
            except Exception: time.sleep(.1)
        raise AssertionError('application failed to start')
    cookies=http.cookiejar.CookieJar(); client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))
    def api(path,data=None,method=None):
        req=urllib.request.Request('http://127.0.0.1:21488/api'+path,data=None if data is None else json.dumps(data).encode(),headers={'Content-Type':'application/json'},method=method)
        return json.load(client.open(req,timeout=10))
    try:
        # .env：管理员账密唯一来源（不再生成 bootstrap/admin.txt）
        (pathlib.Path(directory)/'.env').write_text('ADMIN_USERNAME=admin\nADMIN_PASSWORD=env-smoke-pass-9\n')
        launch()
        html=urllib.request.urlopen('http://127.0.0.1:21488/').read(); assert b'assets/' in html
        env_creds=read_env(pathlib.Path(directory)/'.env')
        admin={'username':env_creds['ADMIN_USERNAME'],'password':env_creds['ADMIN_PASSWORD']}
        assert not (pathlib.Path(directory)/'bootstrap/admin.txt').exists(), '不应再生成 bootstrap/admin.txt'
        assert admin['password']=='env-smoke-pass-9', admin  # .env 指定的密码生效
        assert oct((pathlib.Path(directory)/'.env').stat().st_mode & 0o777)=='0o600', '.env 应 0600' 
        api('/login',admin)
        project=api('/projects',{'name':'Smoke project','description':'local fixture','port':18350})
        pid=project['id']
        assert project['mitm'] is True and project['socks_port']==project['http_port'], project  # 解密默认开启；单端口
        # 自定义端口与账号密码
        custom=api('/projects',{'name':'Custom','port':18222,'username':'smoke_user','password':'smoke-Pass-9'})
        assert custom['http_port']==18222 and custom['username']=='smoke_user', custom
        custom_cred=api(f'/projects/{custom["id"]}/credentials',{})
        assert ':18222' in custom_cred['http'] and 'smoke_user' in custom_cred['http'] and 'smoke-Pass-9' in custom_cred['instructions'], custom_cred
        try:
            api('/projects',{'name':'Dup port','port':18222}); raise AssertionError('duplicate port accepted')
        except urllib.error.HTTPError as e: assert e.code==409
        try:
            api('/projects',{'name':'Bad user','username':'a:b'}); raise AssertionError('bad username accepted')
        except urllib.error.HTTPError as e: assert e.code==400
        api(f'/projects/{custom["id"]}/start',{})
        target0=f'http://127.0.0.1:{server.server_port}/custom'
        assert subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',custom_cred['http'],target0],capture_output=True,check=True).stdout==b'titangate-fixture-response'
        # 接入地址：项目级 connect_host 决定复制地址与提示词
        chost=api('/projects',{'name':'CustomHost','port':18224,'connect_host':'10.10.0.8'})
        chc=api(f'/projects/{chost["id"]}/credentials',{})
        assert ':18224' in chc['http'] and '@10.10.0.8:18224' in chc['http'], chc['http']
        assert '@10.10.0.8:18224' in chc['socks'], chc['socks']
        assert 'export http_proxy=' in chc['prompt'] and '10.10.0.8' in chc['prompt'], chc['prompt'][:120]
        api(f'/projects/{chost["id"]}/settings',{'connect_host':'pve.lan.example'})
        chc2=api(f'/projects/{chost["id"]}/credentials',{})
        assert '@pve.lan.example:18224' in chc2['http'], chc2['http']
        lst=next(p for p in api('/projects') if p['id']==chost['id'])
        assert lst['host']=='pve.lan.example' and lst['connect_host']=='pve.lan.example', lst
        try:
            api('/projects',{'name':'BadHost','connect_host':'bad host!'}); raise AssertionError('bad connect_host accepted')
        except urllib.error.HTTPError as e: assert e.code==400
        # 页面标题、报文头原始大小写与多维搜索（u/t/h/b/m/s，&& || !）
        subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',custom_cred['http'],f'http://127.0.0.1:{server.server_port}/html'],capture_output=True,check=True)
        time.sleep(.3)
        cflows=wait_flows(lambda: [f for f in api(f'/projects/{custom["id"]}/flows') if f['url'].endswith('/html')])
        titled=cflows[0]
        assert titled['title']=='Smoke Title', titled
        assert wait_flows(lambda: [f for f in api(f'/projects/{custom["id"]}/flows') if f['url'].endswith('/custom')]), 'custom 流量应已落库'
        detail=api(f'/projects/{custom["id"]}/flows/{titled["id"]}')
        assert 'User-Agent: curl' in detail['request'], detail['request'][:200]
        # 报文格式对齐抓包工具：请求行含协议版本、头/正文恰好一个空行、响应行含原因短语
        assert detail['request'].split('\n')[0].endswith(' HTTP/1.1'), detail['request'][:80]
        assert '\n\n\n' not in detail['request'].split('\n\n',1)[0]+'\n', '请求头与正文间应恰一个空行'
        assert detail['response'].startswith('HTTP/1.1 200 OK\n'), detail['response'][:60]
        assert 'Proxy-Authorization' not in detail['request'], 'proxy credentials leaked into request view'
        import urllib.parse
        def search(expr): return api(f'/projects/{custom["id"]}/history?q='+urllib.parse.quote(expr,safe=''))['total']
        assert search('u"/html"')==1, search('u"/html"')
        assert search('t"smoke title"')==1
        assert search('b"hello html body"')==1
        assert search('h"basehttp"')==2
        assert search('h"text/html"')==1
        assert search('h"text/plain"')==1
        assert search('m"GET"')==2
        assert search('s"200"')==2
        assert search('s"2xx"')==2
        assert search('u"/html" && s"404"')==0
        assert search('u"/custom" && !b"keyword"')==1
        assert search('fixture')==1
        assert search('no-such-word-xyz')==0
        # 请求头原文与正文边界：multipart 正文内含 \r\n\r\n，且管线化跟随一个请求；
        # 两条流量的原文头必须各自正确，不得串头。
        up=urllib.parse.urlsplit(custom_cred['http'])
        auth_b64=base64.b64encode(f'{up.username}:{up.password}'.encode()).decode()
        fx=server.server_port
        mbody=(b'--X\r\nContent-Disposition: form-data; name="f"\r\n'
               b'X-Payload-Header: sentinel\r\n\r\nVALUE-SENTINEL\r\n--X--\r\n')
        mreq=(f'POST http://127.0.0.1:{fx}/upload HTTP/1.1\r\nHost: 127.0.0.1:{fx}\r\n'
              f'Proxy-Authorization: Basic {auth_b64}\r\nContent-Length: {len(mbody)}\r\n\r\n').encode()+mbody
        mreq+=(f'GET http://127.0.0.1:{fx}/after-multipart HTTP/1.1\r\nHost: 127.0.0.1:{fx}\r\n'
               f'Proxy-Authorization: Basic {auth_b64}\r\nConnection: close\r\n\r\n').encode()
        ms=socket.create_connection(('127.0.0.1',up.port),timeout=5)
        ms.sendall(mreq)
        while ms.recv(65536): pass
        ms.close()
        # Wait for committed records, not a delay shorter than the 500ms flush tick.
        def multipart_flows():
            rows=api(f'/projects/{custom["id"]}/flows')
            complete={f['url'].rsplit('/',1)[-1] for f in rows if f['state']=='completed'}
            return rows if {'upload','after-multipart'} <= complete else []
        mflows=wait_flows(multipart_flows)
        assert mflows, 'multipart and pipelined requests were not committed'
        pdet=api(f'/projects/{custom["id"]}/flows/'+next(f for f in mflows if f['url'].endswith('/upload'))['id'])
        assert pdet['request'].startswith(f'POST http://127.0.0.1:{fx}/upload HTTP/1.1'), pdet['request'][:120]
        phead=pdet['request'].split('\n\n')[0]
        assert 'X-Payload-Header: sentinel' not in phead, 'multipart 正文伪头部混入了请求头原文'
        assert 'X-Payload-Header: sentinel' in pdet['request'], 'multipart 正文未如实保留'
        gdet=api(f'/projects/{custom["id"]}/flows/'+next(f for f in mflows if f['url'].endswith('/after-multipart'))['id'])
        assert gdet['request'].startswith(f'GET http://127.0.0.1:{fx}/after-multipart HTTP/1.1'), gdet['request'][:120]
        # 非 ASCII 检索：走 Rust 小写副本列，两种后端结果一致（SQLite 的 SQL lower 仅 ASCII）
        subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',custom_cred['http'],f'http://127.0.0.1:{server.server_port}/unicode'],capture_output=True,check=True)
        # 批量落库（500ms 拍）后轮询等待 title 派生
        def _uni_total():
            return search('t"übung café"')
        for _ in range(30):
            if _uni_total()==1: break
            time.sleep(.2)
        assert _uni_total()==1, _uni_total()
        assert search('u"/UNICODE"')==1  # URL 检索词大小写不敏感（Rust 小写后匹配）
        # Byte fidelity: forwarding and persisted base64 must retain arbitrary binary.
        def post_capture(path, payload):
            target = f'http://127.0.0.1:{server.server_port}{path}'
            result = subprocess.run(['curl','--silent','--show-error','--max-time','10',
                '--noproxy','','--proxy',custom_cred['http'],'--data-binary','@-',target],
                input=payload,capture_output=True,check=True)
            rows = wait_flows(lambda: [f for f in api(f'/projects/{custom["id"]}/flows')
                if f['url']==target and f['state']=='completed'])
            assert rows, path
            detail = api(f'/projects/{custom["id"]}/flows/{rows[0]["id"]}')
            return result.stdout, detail
        binary = bytes(range(256)) * 4
        output, bd = post_capture('/echo-binary', binary)
        assert output == binary
        assert base64.b64decode(bd['request_base64']).split(b'\n\n',1)[1] == binary
        assert base64.b64decode(bd['response_base64']).split(b'\n\n',1)[1] == binary
        assert bd['request_utf8'] is False and not bd['truncated']
        try:
            api(f'/projects/{custom["id"]}/flows/{bd["id"]}/replay',
                {'url':bd['url'],'request':bd['request']})
            raise AssertionError('binary request accepted by text replay')
        except urllib.error.HTTPError as e: assert e.code==400
        # Oversized request with a small response must be marked truncated.
        output, big = post_capture('/large-upload', b'x' * (1024*1024+17))
        assert output == b'ok'
        assert big['truncated'] and big['request_truncated'] and not big['response_truncated'], big.keys()
        assert len(base64.b64decode(big['request_base64']).split(b'\n\n',1)[1]) == 1024*1024
        try:
            api(f'/projects/{custom["id"]}/flows/{big["id"]}/replay',
                {'url':big['url'],'request':big['request']})
            raise AssertionError('truncated request accepted by replay')
        except urllib.error.HTTPError as e: assert e.code==400
        # Text replay persists response bytes and derives searchable URL metadata.
        replay = api(f'/projects/{custom["id"]}/flows/{titled["id"]}/replay',
            {'url':f'http://127.0.0.1:{server.server_port}/echo-replayed',
             'request':'POST /echo-replayed HTTP/1.1\nContent-Type: text/plain\n\nhello'})
        assert replay['response'].endswith('hello')
        assert search('u"/echo-replayed"') == 1
        replay_binary = api(f'/projects/{custom["id"]}/flows/{titled["id"]}/replay',
            {'url':f'http://127.0.0.1:{server.server_port}/binary-response',
             'request':'GET /binary-response HTTP/1.1\n\n'})
        assert base64.b64decode(replay_binary['response_base64']).split(b'\n\n',1)[1] == bytes(range(256))
        subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',custom_cred['http'],
            f'http://127.0.0.1:{server.server_port}/large-response'],capture_output=True,check=True)
        large_res = wait_flows(lambda: [f for f in api(f'/projects/{custom["id"]}/flows')
            if f['url'].endswith('/large-response') and f['state']=='completed'])[0]
        assert large_res['truncated'] and large_res['response_truncated'] and not large_res['request_truncated']
        # Deleting a project immediately after forwarding cannot leave queued orphan rows.
        disposable=api('/projects',{'name':'queued-delete','port':18225})
        dp=disposable['id']
        dc=api(f'/projects/{dp}/credentials',{})
        api(f'/projects/{dp}/start',{})
        subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',dc['http'],
            f'http://127.0.0.1:{server.server_port}/queued-delete'],capture_output=True,check=True)
        api(f'/projects/{dp}',method='DELETE')
        time.sleep(.6)
        if not os.environ.get('TITANGATE_TEST_DATABASE'):
            with sqlite3.connect(pathlib.Path(directory)/'db/titangate.sqlite') as check_db:
                assert check_db.execute('SELECT COUNT(*) FROM flows WHERE project=?',(dp,)).fetchone()[0] == 0
                assert check_db.execute('SELECT COUNT(*) FROM bodies WHERE flow_id NOT IN (SELECT id FROM flows)').fetchone()[0] == 0
        # 编辑：运行中改名/换端口/换账密/换监听地址，监听自动重启到新端口
        assert custom['bind_addr'] is None and custom['connect_host'] is None, custom
        assert custom['bind']=='0.0.0.0', custom  # 默认监听 0.0.0.0
        try:
            api('/projects',{'name':'Bad bind','bind':'not-an-ip'}); raise AssertionError('bad bind accepted')
        except urllib.error.HTTPError as e: assert e.code==400
        api(f'/projects/{custom["id"]}/settings',{'name':'Custom2','port':18223,'username':'smoke_user2','password':'smoke-Pass-10','mitm':False,'bind':'127.0.0.1'})
        edited=next(p for p in api('/projects') if p['id']==custom['id'])
        assert edited['bind_addr']=='127.0.0.1' and edited['connect_host'] is None, edited
        assert edited['name']=='Custom2' and edited['http_port']==18223 and edited['username']=='smoke_user2' and not edited['mitm'] and edited['bind']=='127.0.0.1', edited
        c2=api(f'/projects/{custom["id"]}/credentials',{})
        assert ':18223' in c2['http'] and 'smoke_user2:P' not in c2['http'] and 'smoke_user2' in c2['http'], c2
        assert subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',c2['http'],target0],capture_output=True,check=True).stdout==b'titangate-fixture-response'
        reused=api('/projects',{'name':'Reuse','port':18222})  # 旧端口改走后可被新项目占用
        # 删除：监听停止、流量与正文一并清除
        api(f'/projects/{reused["id"]}/start',{})
        rc=api(f'/projects/{reused["id"]}/credentials',{})
        assert subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',rc['http'],target0],capture_output=True,check=True).stdout==b'titangate-fixture-response'
        # 等批量落库（500ms 拍）后取 flow id
        for _ in range(30):
            flows_now=api(f'/projects/{reused["id"]}/flows')
            if flows_now: break
            time.sleep(.2)
        rid_flow=flows_now[0]['id']
        api(f'/projects/{reused["id"]}',method='DELETE')
        try:
            api(f'/projects/{reused["id"]}/flows/{rid_flow}'); raise AssertionError('已删项目流量仍可读')
        except urllib.error.HTTPError as e: assert e.code==404
        try:
            api(f'/projects/{reused["id"]}/credentials',{}); raise AssertionError('deleted project resolvable')
        except urllib.error.HTTPError as e: assert e.code==404
        assert all(p['id']!=reused['id'] for p in api('/projects'))
        freed=api('/projects',{'name':'Port freed','port':18222})  # 删除后端口可复用
        assert freed['http_port']==18222
        # 关闭解密以验证默认隧道行为
        api(f'/projects/{pid}/settings',{'mitm':False})
        cred=api(f'/projects/{pid}/credentials',{})
        assert cred['socks'].endswith(':'+str(project['http_port'])), cred  # SOCKS5 与 HTTP 同端口
        api(f'/projects/{pid}/start',{})
        target=f'http://127.0.0.1:{server.server_port}/hello'
        def curl(proxy,*extra):
            return subprocess.run(['curl','--silent','--show-error','--max-time','5','--noproxy','','--proxy',proxy,*extra,target],capture_output=True,check=True).stdout
        assert curl(cred['http'])==b'titangate-fixture-response'
        denied=curl(f'http://127.0.0.1:{project["http_port"]}','-o','/dev/null','-w','%{http_code}')
        assert denied==b'407'
        assert curl(cred['socks'])==b'titangate-fixture-response'
        def recv_exact(stream, length):
            data=b''
            while len(data)<length:
                chunk=stream.recv(length-len(data))
                assert chunk, 'unexpected EOF'
                data+=chunk
            return data
        def socks_open(host, port, *, wrong_password=False):
            proxy=urllib.parse.urlsplit(cred['socks'])
            stream=socket.create_connection(('127.0.0.1',proxy.port),timeout=5)
            stream.sendall(b'\x05\x01\x02')
            assert recv_exact(stream,2)==b'\x05\x02'
            username=urllib.parse.unquote(proxy.username).encode()
            password=b'wrong' if wrong_password else urllib.parse.unquote(proxy.password).encode()
            stream.sendall(bytes([1,len(username)])+username+bytes([len(password)])+password)
            if wrong_password:
                assert recv_exact(stream,2)==b'\x01\x01'
                stream.close(); return None
            assert recv_exact(stream,2)==b'\x01\x00'
            try:
                addr=socket.inet_pton(socket.AF_INET,host)
                address=b'\x01'+addr
            except OSError:
                address=b'\x03'+bytes([len(host)])+host.encode()
            stream.sendall(b'\x05\x01\x00'+address+struct.pack('!H',port))
            assert recv_exact(stream,10)[1]==0
            return stream
        def read_all(stream):
            result=b''
            while True:
                chunk=stream.recv(65536)
                if not chunk: break
                result+=chunk
            stream.close()
            return result
        assert socks_open('127.0.0.1',server.server_port,wrong_password=True) is None
        # Fragmented request line, domain SOCKS target, binary POST, and a Host
        # pointing elsewhere: upstream routing must remain pinned to the SOCKS target.
        s=socks_open('localhost',server.server_port)
        payload=bytes(range(256))*4
        s.sendall(b'PO');time.sleep(.05)
        s.sendall((f'ST /echo-socks?q=1 HTTP/1.1\r\nHost: unused.invalid:9\r\n'
            f'X-MiXeD: retained\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n').encode()+payload)
        response=read_all(s)
        assert response.startswith(b'HTTP/1.1 200'),response[:80]
        def socks_post():
            return [f for f in api(f'/projects/{pid}/flows') if f['url'].endswith('/echo-socks?q=1') and f['state']=='completed']
        posted=wait_flows(socks_post)[0]
        pd=api(f'/projects/{pid}/flows/{posted["id"]}')
        assert pd['method']=='POST' and pd['url'].startswith('http://localhost:'),pd['url']
        assert 'X-MiXeD: retained' in pd['request']
        assert base64.b64decode(pd['request_base64']).split(b'\n\n',1)[1]==payload
        assert base64.b64decode(pd['response_base64']).split(b'\n\n',1)[1]==payload
        assert not any(f['method']=='SOCKS5' and f['url']==f'localhost:{server.server_port}' for f in api(f'/projects/{pid}/flows'))
        # More than one HTTP transaction can share a SOCKS connection.
        s=socks_open('127.0.0.1',server.server_port)
        s.sendall((f'GET /socks-one HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n\r\n'
            f'GET /socks-two HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\nConnection: close\r\n\r\n').encode())
        assert read_all(s).count(b'titangate-fixture-response')==2
        for path in ['/socks-one','/socks-two']:
            assert wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if f['url'].endswith(path) and f['state']=='completed'])
        # Non-HTTP traffic remains lossless, including server-first protocols.
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(b'SSH-2.0-fixture\r\n')
                while True:
                    data=self.request.recv(4096)
                    if not data: break
                    self.request.sendall(data)
        echo=socketserver.ThreadingTCPServer(('127.0.0.1',0),Echo)
        threading.Thread(target=echo.serve_forever,daemon=True).start()
        try:
            s=socks_open('127.0.0.1',echo.server_address[1])
            assert recv_exact(s,len(b'SSH-2.0-fixture\r\n'))==b'SSH-2.0-fixture\r\n'
            raw=b'\x00\xffraw-payload';s.sendall(raw)
            assert recv_exact(s,len(raw))==raw
            s.shutdown(socket.SHUT_WR);read_all(s)
            tunnels=wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if f['method']=='SOCKS5' and f['state']=='completed'])
            assert tunnels
        finally:
            echo.shutdown();echo.server_close()
        # CONNECT tunnel test with an HTTP fixture behind it.
        assert curl(cred['http'],'--proxytunnel')==b'titangate-fixture-response'
        for _ in range(30):
            records=api(f'/projects/{pid}/flows')
            if {r['method'] for r in records}>={'GET','CONNECT','SOCKS5'}:break
            time.sleep(.1)
        assert {r['method'] for r in records}>={'GET','CONNECT','SOCKS5'},records
        record=next(r for r in records if r['method']=='GET')
        detail=api(f'/projects/{pid}/flows/{record["id"]}')
        assert 'titangate-fixture-response' in detail['response']
        assert 'Proxy-Authorization' not in detail['request']
        # 正文入库：captured 流量详情可读且不产生 captures 文件
        cap_dir=pathlib.Path(directory)/'captures'
        assert not cap_dir.exists(), '新版不应创建 captures 目录'
        # WebSocket 实时推送：订阅后经代理发一条请求，应收到对应流量事件。
        ws_cookie='; '.join(f'{c.name}={c.value}' for c in cookies)
        event=ws_collect(21488,ws_cookie,pid,lambda: curl(cred['http']),lambda e: e.get('url')==target)
        assert event and event.get('method')=='GET', event
        assert api(f'/projects/{pid}/flows/{event["id"]}')["id"] == event["id"]
        api(f'/projects/{pid}/stop',{})
        assert not next(p for p in api('/projects') if p['id']==pid)['running']
        api(f'/projects/{pid}/start',{})
        shutdown_url=f'http://127.0.0.1:{server.server_port}/before-shutdown'
        subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',cred['http'],shutdown_url],capture_output=True,check=True)
        # Retired migration must not scan, import or delete leftover legacy files.
        cap_dir.mkdir()
        (cap_dir/'legacy-orphan.json').write_bytes(b'legacy-sentinel')
        (cap_dir/'legacy-partial.tmp').write_bytes(b'partial-sentinel')
        proc.terminate();proc.wait(timeout=10);launch()
        assert (cap_dir/'legacy-orphan.json').read_bytes()==b'legacy-sentinel'
        assert (cap_dir/'legacy-partial.tmp').read_bytes()==b'partial-sentinel'
        shutdown_rows=[f for f in api(f'/projects/{pid}/flows') if f['url']==shutdown_url and f['state']=='completed']
        assert shutdown_rows, 'SIGTERM must flush completed captures before exiting'
        assert next(p for p in api('/projects') if p['id']==pid)['running']
        assert api(f'/projects/{pid}/credentials',{})==cred
        assert 'titangate-fixture-response' in api(f'/projects/{pid}/flows/{record["id"]}')['response']
        assert curl(cred['http'])==b'titangate-fixture-response'
        # HTTPS MITM：下载 CA、开启解密，curl 信任 CA 后经网关访问 HTTPS 目标。
        ca=json.load(client.open(urllib.request.Request('http://127.0.0.1:21488/api/ca')))
        assert ca['pem'].startswith('-----BEGIN CERTIFICATE-----') and len(ca['fingerprint'].split(':'))==32, ca
        (pathlib.Path(directory)/'ca.pem').write_text(ca['pem'])
        (pathlib.Path(directory)/'fixture-cert.pem').write_text(CERT)
        (pathlib.Path(directory)/'fixture-key.pem').write_text(KEY)
        sslctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sslctx.load_cert_chain(str(pathlib.Path(directory)/'fixture-cert.pem'), str(pathlib.Path(directory)/'fixture-key.pem'))
        tls=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)
        tls.socket=sslctx.wrap_socket(tls.socket,server_side=True)
        threading.Thread(target=tls.serve_forever,daemon=True).start()
        api(f'/projects/{pid}/settings',{'mitm':True})
        https_target=f'https://127.0.0.1:{tls.server_address[1]}/mitm'
        r=subprocess.run(['curl','--silent','--show-error','--max-time','5','--noproxy','','--proxy',cred['http'],'--cacert',str(pathlib.Path(directory)/'ca.pem'),https_target],capture_output=True)
        assert r.returncode==0 and b'SSL' not in r.stderr, r.stderr  # 客户端信任网关 CA；上游自签证书被网关按 502 记录
        mitm=[]
        for _ in range(30):
            mitm=[x for x in api(f'/projects/{pid}/flows') if x['url']==https_target]
            if mitm and mitm[0]['state']=='completed': break
            time.sleep(.1)
        assert mitm and mitm[0]['method']=='GET' and mitm[0]['status']==502 and 'certificate' in mitm[0]['error'], mitm
        inner=api(f'/projects/{pid}/flows/{mitm[0]["id"]}')
        assert inner['request'].startswith('GET /mitm HTTP/1.1'), inner['request'][:40]  # 解密后的明文请求已捕获（原始 origin-form，与抓包工具一致）
        assert not [x for x in api(f'/projects/{pid}/flows') if x['method']=='CONNECT' and str(tls.server_address[1]) in x['url']], 'MITM 的 CONNECT 包装行不应出现在列表'
        # SOCKS HTTPS: accept the gateway CA but keep upstream verification enabled.
        socks_https=f'https://127.0.0.1:{tls.server_address[1]}/socks-mitm'
        r=subprocess.run(['curl','--silent','--show-error','--max-time','5','--noproxy','','--proxy',cred['socks'],
            '--cacert',str(pathlib.Path(directory)/'ca.pem'),'--write-out','%{http_code}',socks_https],capture_output=True)
        assert r.returncode==0 and b'502' in r.stdout,r.stderr
        sr=wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if f['url']==socks_https and f['state']=='completed'])[0]
        assert sr['method']=='GET' and sr['status']==502 and 'certificate' in sr['error'],sr
        sd=api(f'/projects/{pid}/flows/{sr["id"]}')
        assert sd['request'].startswith('GET /socks-mitm HTTP/1.1')
        # SOCKS IP + SNI: the SNI name is deliberately unresolvable; the request must
        # still reach the selected local peer and fail on its certificate, not DNS.
        gateway_ctx=ssl.create_default_context(cafile=str(pathlib.Path(directory)/'ca.pem'))
        gateway_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        s=gateway_ctx.wrap_socket(socks_open('127.0.0.1',tls.server_address[1]),server_hostname='socks-sni.invalid')
        s.sendall(b'GET /socks-sni HTTP/1.1\r\nHost: socks-sni.invalid\r\nConnection: close\r\n\r\n')
        assert b'502' in read_all(s)
        sn=wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if '/socks-sni' in f['url'] and f['state']=='completed'])[0]
        assert sn['url']==f'https://socks-sni.invalid:{tls.server_address[1]}/socks-sni' and 'certificate' in sn['error'],sn
        # Clients without trust in the gateway CA get a visible TLS failure.
        rejected=False
        try:
            s=ssl.create_default_context().wrap_socket(socks_open('127.0.0.1',tls.server_address[1]),server_hostname='localhost')
            s.close()
        except ssl.SSLError:
            rejected=True
        assert rejected
        assert wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if f['method']=='SOCKS5' and 'TLS 握手失败' in f['error']])
        api(f'/projects/{pid}/settings',{'mitm':False})
        # 单端口：SOCKS5 与 HTTP 共用同一端口（首字节嗅探分流）。
        assert curl(cred['socks'])==b'titangate-fixture-response'
        # With decryption off, HTTPS remains end-to-end TLS and the original
        # upstream certificate is presented; no decrypted HTTP row is created.
        tunnel_url=f'https://127.0.0.1:{tls.server_address[1]}/socks-tls-tunnel'
        r=subprocess.run(['curl','--silent','--show-error','--max-time','5','--noproxy','','--proxy',cred['socks'],
            '--cacert',str(pathlib.Path(directory)/'fixture-cert.pem'),tunnel_url],capture_output=True)
        assert r.returncode==0 and r.stdout==b'titangate-fixture-response',r.stderr
        assert wait_flows(lambda:[f for f in api(f'/projects/{pid}/flows') if f['method']=='SOCKS5' and f['url']==f'127.0.0.1:{tls.server_address[1]}' and f['state']=='completed' and not f['error']])
        assert not any(f['url']==tunnel_url for f in api(f'/projects/{pid}/flows'))
        tls.shutdown()
        # 存储切换：停止代理 → 新 SQLite 文件（空库重建管理员）→ 旧会话失效 → 切回并恢复
        if not os.environ.get('TITANGATE_TEST_DATABASE'):
            def port_open(p):
                s=socket.socket(); s.settimeout(.5)
                try: s.connect(('127.0.0.1',p)); return True
                except OSError: return False
                finally: s.close()
            assert port_open(project['http_port']), '前置：项目代理应在监听'
            # 路径穿越防护：数据目录外（../ 与绝对路径）与 sqlite: 连接串一律拒绝
            for bad in ['../outside.sqlite','/tmp/titangate-escaped.sqlite','sqlite:/tmp/evil.sqlite']:
                try:
                    api('/system/database',{'kind':'sqlite','path':bad}); raise AssertionError(f'越界路径被接受: {bad}')
                except urllib.error.HTTPError as e: assert e.code==400, (bad, e.code)
            assert not (pathlib.Path(directory)/'../outside.sqlite').exists()
            # Simulate .env write failure after preparing an existing instance-owned DB.
            env_path = pathlib.Path(directory)/'.env'
            env_backup = pathlib.Path(directory)/'.env-backup'
            env_path.rename(env_backup)
            env_path.mkdir()
            try:
                try:
                    api('/system/database',{'kind':'sqlite','path':''})
                    raise AssertionError('switch ignored .env write failure')
                except urllib.error.HTTPError as e: assert e.code==500
                assert curl(cred['http'])==b'titangate-fixture-response', 'failed switch must restore proxies'
            finally:
                env_path.rmdir()
                env_backup.rename(env_path)
            alt=str(pathlib.Path(directory)/'alt.sqlite')
            queued_url=f'http://127.0.0.1:{server.server_port}/before-switch'
            subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',cred['http'],queued_url],capture_output=True,check=True)
            sw=api('/system/database',{'kind':'sqlite','path':alt})
            with sqlite3.connect(alt) as check_db:
                assert check_db.execute('SELECT COUNT(*) FROM flows').fetchone()[0] == 0
            with sqlite3.connect(pathlib.Path(directory)/'db/titangate.sqlite') as check_db:
                assert check_db.execute("SELECT COUNT(*) FROM flows WHERE url=? AND state='completed'",(queued_url,)).fetchone()[0] == 1
            assert sw['database']=='sqlite', sw
            # .env 已配置管理员密码：空库沿用，不生成新密码、不回显凭据
            assert sw['bootstrap_kind']=='env' and not sw['bootstrapped'] and sw['admin_password'] is None, sw
            for _ in range(30):
                if not port_open(project['http_port']): break
                time.sleep(.1)
            assert not port_open(project['http_port']), '切换后代理监听应已停止'
            assert api('/projects')==[], 'JWT 会话应跨库保持并看到空项目列表'  # 会话不落库，切换后保持登录
            env_text=(pathlib.Path(directory)/'.env').read_text()
            # 持久化为相对数据目录的路径（不依赖当前工作目录）
            tgt=read_env(pathlib.Path(directory)/'.env').get('DATABASE_URL','')
            assert tgt and (pathlib.Path(directory)/tgt).resolve()==pathlib.Path(alt).resolve(), env_text
            api('/projects',{'name':'alt-only','port':18441})
            # 切回默认库：项目与期望运行状态恢复，alt 库项目不在此库（会话全程未重建）
            sw2=api('/system/database',{'kind':'sqlite','path':''})
            assert sw2['bootstrap_kind']=='none' and not sw2['bootstrapped'], sw2
            # .env 未配置密码：空库随机生成并回显凭据
            envf=pathlib.Path(directory)/'.env'
            envf.write_text('\n'.join(l for l in envf.read_text().splitlines() if not l.startswith('ADMIN_PASSWORD='))+'\n')
            sw3=api('/system/database',{'kind':'sqlite','path':str(pathlib.Path(directory)/'gen.sqlite')})
            assert sw3['bootstrap_kind']=='generated' and sw3['admin_password'], sw3
            api('/system/database',{'kind':'sqlite','path':''})  # 复位到默认库
            assert any(p['id']==pid for p in api('/projects')), '复位后应回到默认库'
            plist=api('/projects')
            assert any(p['id']==pid for p in plist) and not any(p['name']=='alt-only' for p in plist), plist
            for _ in range(30):
                if port_open(project['http_port']): break
                time.sleep(.1)
            assert port_open(project['http_port']), '切回后期望运行的项目应自动恢复监听'
            assert read_env(pathlib.Path(directory)/'.env').get('DATABASE_URL','')=='', '切回默认库后应清空 DATABASE_URL'
        # 旧库升级：v0.1 schema（缺 mitm/bind_addr/state/wrapped，无迁移表）接管后应自动补列并完全可用
        if not os.environ.get('TITANGATE_TEST_DATABASE'):
            legacy_dir=tempfile.mkdtemp(prefix='titangate-legacy-')
            os.makedirs(f'{legacy_dir}/db'); os.makedirs(f'{legacy_dir}/keys'); os.makedirs(f'{legacy_dir}/bootstrap')
            pathlib.Path(f'{legacy_dir}/keys/master.key').write_bytes(os.urandom(32))
            pathlib.Path(f'{legacy_dir}/bootstrap/admin.txt').write_text('username: admin\npassword: legacy-admin-pass\n')
            pathlib.Path(f'{legacy_dir}/bootstrap/admin.txt').chmod(0o600)
            con=sqlite3.connect(f'{legacy_dir}/db/titangate.sqlite')
            con.executescript(
                'CREATE TABLE users(username TEXT PRIMARY KEY,password TEXT NOT NULL);'
                'CREATE TABLE sessions(token TEXT PRIMARY KEY,username TEXT NOT NULL,expires INTEGER NOT NULL);'
                'CREATE TABLE projects(id TEXT PRIMARY KEY,owner TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,http_port INTEGER UNIQUE NOT NULL,socks_port INTEGER UNIQUE NOT NULL,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,desired INTEGER NOT NULL DEFAULT 0);'
                'CREATE TABLE flows(id TEXT PRIMARY KEY,project TEXT NOT NULL,created_at INTEGER NOT NULL,method TEXT NOT NULL,url TEXT NOT NULL,status INTEGER NOT NULL,duration_ms INTEGER NOT NULL,error TEXT NOT NULL,truncated INTEGER NOT NULL);'
                "INSERT INTO projects VALUES('legacy-1','admin','旧版项目','',18370,19370,'legacy_user','legacy-cipher',0);"
                "INSERT INTO flows VALUES('legacy-flow-1','legacy-1',0,'GET','http://legacy.example/payload',200,5,'',0);")
            con.commit(); con.close()
            legacy=subprocess.Popen([str(BINARY),'--listen','127.0.0.1:21487','--data-dir',legacy_dir],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                for _ in range(100):
                    try:
                        urllib.request.urlopen('http://127.0.0.1:21487/health',timeout=1); break
                    except Exception: time.sleep(.1)
                lcookies=http.cookiejar.CookieJar(); lclient=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(lcookies))
                def lapi(path,data=None,method=None):
                    req=urllib.request.Request('http://127.0.0.1:21487/api'+path,data=None if data is None else json.dumps(data).encode(),headers={'Content-Type':'application/json'},method=method)
                    return json.load(lclient.open(req,timeout=10))
                lenv=read_env(pathlib.Path(legacy_dir)/'.env')
                assert lenv.get('ADMIN_PASSWORD')=='legacy-admin-pass', lenv  # 旧凭据已迁入 .env
                assert not (pathlib.Path(legacy_dir)/'bootstrap/admin.txt').exists(), '迁移后应移除旧文件'
                ladmin={'username':lenv['ADMIN_USERNAME'],'password':lenv['ADMIN_PASSWORD']}
                lapi('/login',ladmin)
                assert any(p['id']=='legacy-1' for p in lapi('/projects')), '旧库项目列表不可读（基线列未补齐）'
                lh=lapi('/projects/legacy-1/history?limit=10')
                assert lh['total']==1 and lh['items'][0]['url']=='http://legacy.example/payload' and lh['items'][0]['state']=='completed', lh
                lnew=lapi('/projects',{'name':'legacy-new','port':18371})
                lapi(f'/projects/{lnew["id"]}/start',{})
                lcred=lapi(f'/projects/{lnew["id"]}/credentials',{})
                assert subprocess.run(['curl','--silent','--max-time','5','--noproxy','','--proxy',lcred['http'],target0],capture_output=True,check=True).stdout==b'titangate-fixture-response'
                # 等批量落库（500ms 拍）
                for _ in range(30):
                    lnf=lapi(f'/projects/{lnew["id"]}/flows')
                    if lnf: break
                    time.sleep(.2)
                assert len(lnf)==1, lnf
            finally:
                legacy.terminate(); legacy.wait(timeout=10)
                shutil.rmtree(legacy_dir, ignore_errors=True)
            # --reset-admin：.env 密码与库内哈希不一致时重建管理员
            reset_dir=tempfile.mkdtemp(prefix='titangate-reset-')
            try:
                # 首启：生成初始密码并登录取一枚「旧 JWT」
                first=subprocess.Popen([str(BINARY),'--listen','127.0.0.1:21486','--data-dir',reset_dir],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                for _ in range(100):
                    try: urllib.request.urlopen('http://127.0.0.1:21486/health',timeout=1); break
                    except Exception: time.sleep(.1)
                envf=pathlib.Path(reset_dir)/'.env'
                old_pw=read_env(envf)['ADMIN_PASSWORD']
                old_jar=http.cookiejar.CookieJar(); old_client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(old_jar))
                lreq=urllib.request.Request('http://127.0.0.1:21486/api/login',data=json.dumps({'username':'admin','password':old_pw}).encode(),headers={'Content-Type':'application/json'})
                json.load(old_client.open(lreq,timeout=5))
                first.terminate(); first.wait(timeout=10)
                # --reset-admin：新 .env 密码重写库内哈希，并轮换 JWT epoch
                envf.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=reset-pass-42\n")
                second=subprocess.Popen([str(BINARY),'--listen','127.0.0.1:21486','--data-dir',reset_dir,'--reset-admin'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(100):
                        try: urllib.request.urlopen('http://127.0.0.1:21486/health',timeout=1); break
                        except Exception: time.sleep(.1)
                    # 旧密码失效，新密码可登录
                    bad=urllib.request.Request('http://127.0.0.1:21486/api/login',data=json.dumps({'username':'admin','password':old_pw}).encode(),headers={'Content-Type':'application/json'})
                    try: urllib.request.urlopen(bad,timeout=5); raise AssertionError('旧密码仍可登录')
                    except urllib.error.HTTPError as e: assert e.code==401
                    rr=urllib.request.Request('http://127.0.0.1:21486/api/login',data=json.dumps({'username':'admin','password':'reset-pass-42'}).encode(),headers={'Content-Type':'application/json'})
                    assert json.load(urllib.request.urlopen(rr,timeout=5))['username']=='admin', 'reset-admin 后应可用 .env 密码登录'
                    # epoch 轮换后，重置前签发的旧 JWT 必须失效
                    try:
                        old_client.open(urllib.request.Request('http://127.0.0.1:21486/api/projects'),timeout=5)
                        raise AssertionError('重置后旧 JWT 仍有效')
                    except urllib.error.HTTPError as e: assert e.code==401
                finally:
                    second.terminate(); second.wait(timeout=10)
            finally:
                shutil.rmtree(reset_dir, ignore_errors=True)
        req=urllib.request.Request('http://127.0.0.1:21488/api/projects',data=b'{}',headers={'Content-Type':'application/json','Origin':'http://evil.invalid'})
        try:client.open(req);raise AssertionError('foreign origin accepted')
        except urllib.error.HTTPError as e:assert e.code==403
        api('/logout',{})
        try:api('/projects');raise AssertionError('logout failed')
        except urllib.error.HTTPError as e:assert e.code==401
        print('PASS: embedded UI, login, .env bootstrap, project, encrypted credentials, HTTP auth/forwarding, CONNECT, SOCKS5, capture, raw-case request head, multipart/pipelined head fidelity, page title, multi-dim search (u/t/h/b/m/s + && || !), binary fidelity, upload truncation, replay, committed WebSocket events, queue drain on delete/switch/SIGTERM, HTTPS MITM with CA import, single-port SOCKS multiplexing, stop/start, restart persistence, online DB switch (stop proxies + bootstrap + restore), legacy v0.1 DB upgrade, CSRF and logout')
    finally:
        if proc:proc.terminate();proc.wait(timeout=10)
        server.shutdown()
