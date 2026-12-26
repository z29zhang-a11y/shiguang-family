(() => {
  'use strict';

  const body = document.body;
  const bareMsg = document.getElementById('bareMsg');
  const panel = document.getElementById('panel');
  const statusEl = document.getElementById('status');
  const stampEl = document.getElementById('stamp');
  const enterBtn = document.getElementById('enter');
  const recheckBtn = document.getElementById('recheck');

  let cryptoKey = null;
  let busy = false;

  function AppError(code, message) {
    this.code = code;
    this.message = message;
  }

  function setStatus(code, cls, text) {
    body.dataset.state = code;
    statusEl.className = 'status ' + cls;
    statusEl.textContent = text;
    const ready = code === 'ready';
    enterBtn.disabled = !ready;
    stampEl.hidden = !ready;
  }

  function showBare() {
    body.classList.add('bare');
    bareMsg.hidden = false;
    panel.hidden = true;
    body.dataset.state = 'bare';
  }

  function showKeyed() {
    body.classList.remove('bare');
    bareMsg.hidden = true;
    panel.hidden = false;
  }

  function decodeBase64UrlKey(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(text)) return null;
    const pad = '='.repeat((4 - (text.length % 4)) % 4);
    const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + pad;
    let bin;
    try { bin = atob(b64); } catch (_) { return null; }
    if (bin.length !== 32) return null;
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function parseHash() {
    const hash = window.location.hash || '';
    if (hash === '' || hash === '#') return { kind: 'bare' };
    if (!hash.startsWith('#k=')) return { kind: 'invalid' };
    const value = hash.slice(3);
    const bytes = decodeBase64UrlKey(value);
    if (!bytes) return { kind: 'invalid' };
    return { kind: 'key', bytes };
  }

  function decodeBase64Strict(text) {
    if (typeof text !== 'string' || text.length === 0 || (text.length % 4) !== 0) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
    let bin;
    try { bin = atob(text); } catch (_) { return null; }
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function validateEndpointRecord(record) {
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      throw new AppError('corrupt-record', '入口记录损坏：格式不正确，未跳转。');
    }
    const keys = Object.keys(record).sort();
    if (record.version !== 1) {
      throw new AppError('corrupt-record', '入口记录损坏：版本不受支持，未跳转。');
    }
    if (record.status === 'offline') {
      if (keys.length !== 2 || keys[0] !== 'status' || keys[1] !== 'version') {
        throw new AppError('corrupt-record', '入口记录损坏：离线记录格式不正确，未跳转。');
      }
      throw new AppError('offline', '公网访问已停止（离线）。请在电脑上启动拾光家庭入口后，再点“重新检查”。');
    }
    if (record.status === 'unpublished') {
      if (keys.length !== 2 || keys[0] !== 'status' || keys[1] !== 'version') {
        throw new AppError('corrupt-record', '入口记录损坏：未发布记录格式不正确，未跳转。');
      }
      throw new AppError('unpublished', '尚未发布：家庭入口还没有当前地址，请稍后在电脑启动后再点“重新检查”。');
    }
    if (record.status !== 'online') {
      throw new AppError('corrupt-record', '入口记录损坏：状态无法识别，未跳转。');
    }
    if (keys.length !== 4 || keys[0] !== 'ciphertext' || keys[1] !== 'iv' || keys[2] !== 'status' || keys[3] !== 'version') {
      throw new AppError('corrupt-record', '入口记录损坏：字段不符合要求，未跳转。');
    }
    const iv = decodeBase64Strict(record.iv);
    const ciphertext = decodeBase64Strict(record.ciphertext);
    if (!iv || iv.length !== 12 || !ciphertext || ciphertext.length < 17) {
      throw new AppError('corrupt-record', '入口记录损坏：加密数据格式不正确，未跳转。');
    }
    return { iv, ciphertext };
  }

  function validateTarget(plain) {
    if (typeof plain !== 'string' || plain.length < 1 || plain.length > 200 || plain !== plain.trim()) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    const strict = /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.trycloudflare\.com\/?$/.exec(plain);
    if (!strict) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    const label = strict[1];
    if (label.length < 8 || label.length > 63 || label.indexOf('-') === -1) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    const blocked = ['api', 'www', 'developers', 'docs', 'help', 'support', 'cloudflare'];
    if (blocked.indexOf(label) !== -1) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    let url;
    try { url = new URL(plain); } catch (_) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    if (url.protocol !== 'https:' || url.username || url.password || url.port ||
        url.hostname !== label + '.trycloudflare.com' ||
        (url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
      throw new AppError('unsafe-target', '入口记录中的目标地址不符合安全规则，已拒绝跳转。');
    }
    return 'https://' + url.hostname + '/';
  }

  async function fetchEndpointRecord() {
    const url = new URL('./endpoint.json', window.location.href);
    url.search = 'ts=' + Date.now() + '-' + Math.floor(Math.random() * 1e9).toString(36);
    let response;
    try {
      response = await fetch(url.href, {
        method: 'GET',
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        headers: { 'Accept': 'application/json' }
      });
    } catch (_) {
      throw new AppError('network-error', '网络连接失败，无法读取入口记录。请检查网络后再点“重新检查”。');
    }
    if (response.status === 404) {
      throw new AppError('unpublished', '尚未发布：找不到家庭入口记录，请稍后在电脑启动后再试。');
    }
    if (!response.ok) {
      throw new AppError('network-error', '网络或服务器错误（HTTP ' + response.status + '），暂时无法读取入口记录。请稍后点“重新检查”。');
    }
    let text;
    try { text = await response.text(); } catch (_) {
      throw new AppError('network-error', '网络连接中断，无法读取入口记录。请检查网络后再点“重新检查”。');
    }
    let record;
    try { record = JSON.parse(text); } catch (_) {
      throw new AppError('corrupt-record', '入口记录损坏：内容不是有效 JSON，未跳转。');
    }
    return record;
  }

  async function decryptTarget(record) {
    const parsed = validateEndpointRecord(record);
    let plainBuffer;
    try {
      plainBuffer = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: parsed.iv, tagLength: 128 },
        cryptoKey,
        parsed.ciphertext
      );
    } catch (_) {
      throw new AppError('decrypt-failed', '解密失败：密钥无效或入口记录已损坏，未跳转。');
    }
    let plain;
    try {
      plain = new TextDecoder('utf-8', { fatal: true }).decode(plainBuffer);
    } catch (_) {
      throw new AppError('decrypt-failed', '解密失败：入口记录内容异常，未跳转。');
    }
    return validateTarget(plain);
  }

  async function evaluate() {
    setStatus('checking', 'info', '正在检查家庭入口…');
    let timer;
    try {
      const record = await Promise.race([
        fetchEndpointRecord(),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new AppError('network-error',
            '检查超时，请检查网络后点“重新检查”。')), 10000);
        })
      ]);
      const target = await decryptTarget(record);
      setStatus('ready', 'ok', '已就绪 · 上次启动时已验证');
      return { ok: true, target };
    } catch (err) {
      if (err && err.code) {
        const cls = (err.code === 'offline' || err.code === 'unpublished' || err.code === 'network-error') ? 'warn' : 'err';
        setStatus(err.code, cls, err.message);
      } else {
        setStatus('network-error', 'err', '检查失败，请稍后再点“重新检查”。');
      }
      return { ok: false };
    } finally {
      clearTimeout(timer);
    }
  }

  function setBusy(value) {
    busy = value;
    recheckBtn.disabled = value;
    if (value) enterBtn.disabled = true;
  }

  async function initialize() {
    const parsed = parseHash();
    if (parsed.kind === 'bare') {
      showBare();
      return;
    }
    showKeyed();
    if (parsed.kind !== 'key') {
      setStatus('invalid-key', 'err', '无效密钥：请使用家人发来的完整固定链接（包含 #k=…）。');
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      setStatus('network-error', 'err', '当前浏览器不支持安全解密，请换用手机自带浏览器或最新版微信浏览器打开完整链接。');
      return;
    }
    try {
      cryptoKey = await window.crypto.subtle.importKey(
        'raw', parsed.bytes, { name: 'AES-GCM' }, false, ['decrypt']
      );
    } catch (_) {
      setStatus('invalid-key', 'err', '无效密钥：请使用家人发来的完整固定链接（包含 #k=…）。');
      return;
    }
    setBusy(true);
    try { await evaluate(); } finally { setBusy(false); }
  }

  enterBtn.addEventListener('click', async () => {
    if (busy || !cryptoKey) return;
    setBusy(true);
    try {
      const result = await evaluate();
      if (!result.ok || !result.target) return;
      setStatus('ready', 'info', '正在打开修复站… 若未跳转，请重试或用系统浏览器打开完整链接。');
      window.location.assign(result.target);
    } catch (_) {
      setStatus('ready', 'warn', '浏览器未能打开修复站，请重试或用系统浏览器打开完整链接。');
    } finally {
      setBusy(false);
    }
  });

  recheckBtn.addEventListener('click', async () => {
    if (busy || !cryptoKey) return;
    setBusy(true);
    try { await evaluate(); } finally { setBusy(false); }
  });

  window.addEventListener('pageshow', event => {
    if (event.persisted && cryptoKey && !busy) recheckBtn.click();
  });
  initialize();
})();
