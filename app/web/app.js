/* App 隐私合规自查 · 正式前端（原生 JS，无构建、无外部依赖）
 * 所有来自服务端的字段在写入 DOM 前一律经 esc() 转义；不拼接未转义的 HTML。 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtPct = (v) => { const n = Number(v); return Number.isFinite(n) ? Math.round(Math.max(0, Math.min(1, n)) * 100) + '%' : '—'; };
  const enc = encodeURIComponent;

  const STAGES = [
    ['parsing', '解析安装包清单', '正在读取清单、权限、组件、SDK 包名与加固特征…'],
    ['locating_policy', '定位隐私政策文本', '正在按 assets / resources / strings 优先级查找政策全文…'],
    ['chunking', '政策条款分块', '正在按条款预算切分政策文本，准备取证窗口…'],
    ['extracting', '模型逐条抽取证据', '12 条条款各独立询问 3 次，只接受能逐字定位的引用…'],
    ['validating', '校验证据与投票一致性', 'Schema、原文对齐、否定句过滤、三次投票多数一致…'],
    ['judging', '规则引擎裁决', '纯函数把清单事实与有效证据映射为三态结论与线索…'],
    ['rendering', '生成双读者报告', '正在渲染普通用户摘要、开发者整改清单与 HTML/Markdown 报告…'],
  ];

  const VERDICT = {
    violation: { label: '不一致', cls: 'violation', kpi: 'bad' },
    compliant: { label: '一致', cls: 'compliant', kpi: 'ok' },
    undetermined: { label: '查不清', cls: 'undetermined', kpi: 'unknown' },
    clue_found: { label: '发现线索', cls: 'clue_found', kpi: 'clue' },
    clue_absent: { label: '无线索', cls: 'clue_absent', kpi: 'unknown' },
    not_covered: { label: '不覆盖', cls: 'not_covered', kpi: 'unknown' },
  };

  const SUBJECT_CN = {
    contacts: '通讯录', call_log: '通话记录', sms: '短信', location: '位置信息', location_coarse: '粗略位置', location_precise: '精确位置',
    camera: '相机', microphone: '麦克风', photos: '相册', storage: '存储', calendar: '日历', device_id: '设备标识',
    imei: 'IMEI', imsi: 'IMSI', mac_address: 'MAC 地址', phone_number: '手机号', installed_app_list: '已安装应用列表',
  };
  const subjCN = (s) => (SUBJECT_CN[s] ? SUBJECT_CN[s] + '（' + s + '）' : s);
  const EXCLUDE_CN = { NEGATED: '否定句，不构成肯定声明', NOT_FOUND: '引用未能在政策原文中逐字定位', QUALIFIER_DETECTED: '含限定语，仅作限定性线索' };
  const REASON_CN = { NOT_FOUND: '原文未逐字定位', NEGATED: '否定句', SCHEMA_INVALID: '输出不符合 Schema' };

  const state = { taskId: null, timer: null, result: null, health: null, pollFails: 0, view: 'upload' };

  // 上传上限由后端 /healthz 下发（环境变量 MAX_APK_MB，默认 500 MB），前端只做预检提示。
  function apkLimitBytes() {
    return state.health && Number.isFinite(state.health.max_apk_bytes) ? state.health.max_apk_bytes : 500 * 1024 * 1024;
  }
  function apkLimitMb() { return Math.round(apkLimitBytes() / 1024 / 1024); }
  function defaultDzHint() { return '最大 ' + apkLimitMb() + ' MB · 只做静态解析，不运行 App'; }

  // ------------------------------------------------------------ helpers
  async function api(url, opts) {
    let res;
    try { res = await fetch(url, opts); }
    catch (e) { const err = new Error('网络异常：无法连接服务端，请确认服务仍在运行。'); err.code = 'NETWORK'; throw err; }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      const err = new Error((data && (data.message || data.detail)) || ('请求失败（HTTP ' + res.status + '）'));
      err.code = (data && (data.error_code || data.error)) || ('HTTP_' + res.status);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  let toastTimer = null;
  function toast(msg) {
    const t = $('toast'); t.textContent = msg; t.classList.add('on');
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('on'), 2600);
  }

  function copyText(txt) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(txt).then(() => toast('已复制整改建议')).catch(() => fallbackCopy(txt));
    } else fallbackCopy(txt);
  }
  function fallbackCopy(txt) {
    const ta = document.createElement('textarea');
    ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast('已复制整改建议'); } catch (e) { toast('复制失败，请手动选择文本'); }
    document.body.removeChild(ta);
  }

  function showView(name) {
    ['upload', 'progress', 'result'].forEach((v) => { $('view-' + v).hidden = v !== name; });
    state.view = name;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // ------------------------------------------------------------ health & recent
  async function checkHealth() {
    const badge = $('healthBadge'); const text = $('healthText');
    try {
      const h = await api('/healthz');
      state.health = h;
      if (!$('apkInput').files[0]) $('dzHint').textContent = defaultDzHint();
      if (h.model_configured) {
        badge.className = 'health ok'; text.textContent = '服务正常 · 模型已配置';
        $('configBanner').hidden = true; $('startBtn').disabled = false;
      } else {
        badge.className = 'health bad'; text.textContent = '服务正常 · 模型未配置';
        $('configBanner').hidden = false; $('startBtn').disabled = true;
      }
    } catch (e) {
      badge.className = 'health bad'; text.textContent = '服务不可用';
      $('configBanner').hidden = false;
      $('configBanner').innerHTML = '<b>无法连接分析服务。</b> 请确认服务已启动后刷新页面。';
      $('startBtn').disabled = true;
    }
  }

  async function loadRecent() {
    try {
      const data = await api('/api/tasks?limit=8');
      const items = (data && data.items) || [];
      if (!items.length) { $('recentWrap').hidden = true; return; }
      $('recentWrap').hidden = false;
      const stLabel = { done: '已完成', failed: '失败', running: '分析中', pending: '排队中', cancelled: '已取消' };
      $('recentList').innerHTML = items.map((it) => {
        const st = ['done', 'failed', 'running', 'pending', 'cancelled'].includes(it.status) ? it.status : 'pending';
        return '<button type="button" class="recent-item" data-recent="' + esc(it.id) + '" data-status="' + esc(st) + '" title="' + esc(it.id) + '">' +
          '<span class="st ' + esc(st) + '"></span>' + esc(it.apk_filename || '未命名 APK') + ' · ' + esc(stLabel[st] || st) + '</button>';
      }).join('');
    } catch (e) { /* 最近任务只是便利入口，失败静默 */ }
  }

  // ------------------------------------------------------------ upload
  function humanSize(n) {
    if (!Number.isFinite(n)) return '';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(2) + ' MB';
  }
  function updateApkLabel() {
    const f = $('apkInput').files[0]; const dz = $('dropzone');
    if (f) {
      $('dzTitle').textContent = f.name;
      $('dzHint').textContent = humanSize(f.size) + ' · 点击可重新选择';
      dz.classList.add('has-file');
    } else {
      $('dzTitle').textContent = '点击选择或拖入 .apk 文件';
      $('dzHint').textContent = defaultDzHint();
      dz.classList.remove('has-file');
    }
  }
  function showFormError(msg) {
    const el = $('formError');
    if (!msg) { el.hidden = true; el.textContent = ''; return; }
    el.hidden = false; el.textContent = msg;
  }

  function onSubmit(ev) {
    ev.preventDefault();
    showFormError('');
    const file = $('apkInput').files[0];
    if (!file) { showFormError('请先选择一个 .apk 文件。'); return; }
    if (!/\.apk$/i.test(file.name)) { showFormError('只支持 .apk 文件。'); return; }
    if (file.size === 0) { showFormError('文件为空，请重新选择。'); return; }
    if (file.size > apkLimitBytes()) { showFormError('文件超过 ' + apkLimitMb() + ' MB 上限。'); return; }

    const fd = new FormData();
    fd.append('apk', file, file.name);
    const text = $('policyText').value.trim();
    if (text) fd.append('policy_text', text);
    const pf = $('policyFile').files[0];
    if (pf) fd.append('policy_file', pf, pf.name);
    const feats = $('features').value.trim();
    if (feats) fd.append('features', feats);

    const btn = $('startBtn'); const old = btn.textContent;
    btn.disabled = true; btn.textContent = '正在上传…';
    const prog = $('uploadProgress'); const bar = $('uploadBar'); const info = $('uploadText');
    prog.hidden = false; bar.style.width = '0%'; info.textContent = '正在上传 0% · 共 ' + humanSize(file.size);

    // 用 XHR 而不是 fetch：只有 XHR 能拿到上传进度事件（大文件上传需要进度反馈）。
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/tasks', true);
    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) { info.textContent = '正在上传…'; return; }
      const pct = Math.max(0, Math.min(100, Math.round(e.loaded / e.total * 100)));
      bar.style.width = pct + '%';
      info.textContent = '正在上传 ' + pct + '% · 已传 ' + humanSize(e.loaded) + ' / ' + humanSize(e.total);
    };
    const finish = () => { btn.disabled = !(state.health && state.health.model_configured); btn.textContent = old; };
    xhr.onerror = () => {
      prog.hidden = true; finish();
      showFormError('网络异常：无法连接服务端，请确认服务仍在运行。');
    };
    xhr.onabort = () => { prog.hidden = true; finish(); showFormError('上传已取消。'); };
    xhr.onload = () => {
      let data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { data = null; }
      if (xhr.status === 200 || xhr.status === 202) {
        bar.style.width = '100%'; info.textContent = '上传完成 ' + humanSize(file.size) + '，正在开始分析…';
        prog.hidden = true; finish();
        state.taskId = data.task_id; state.pollFails = 0; clearTimeout(state.timer);
        resetProgress(data.reused ? '已命中历史结果，正在读取…' : '正在分析…');
        showView('progress');
        poll();
        return;
      }
      prog.hidden = true; finish();
      const msg = (data && (data.message || data.detail)) || ('请求失败（HTTP ' + xhr.status + '）');
      const code = data && (data.error_code || data.error);
      showFormError(msg + (code && code !== 'NETWORK' ? '（' + code + '）' : ''));
    };
    xhr.send(fd);
  }

  // ------------------------------------------------------------ progress
  function resetProgress(sub) {
    $('progressTitle').textContent = '正在分析…';
    $('progressSub').textContent = sub || '全部在本机完成，关闭页面不会中断服务端任务。';
    $('progressError').hidden = true; $('backFromProgress').hidden = true;
    $('bar').style.width = '0%'; $('pct').textContent = '0%';
    $('stageList').innerHTML = STAGES.map(([key, label]) => '<li data-stage="' + esc(key) + '"><span class="sdot"></span><span>' + esc(label) + '</span></li>').join('');
  }

  function renderProgress(t) {
    const stage = t.stage || 'parsing';
    const done = t.status === 'done';
    const order = STAGES.map((s) => s[0]);
    let cur = order.indexOf(stage);
    if (done) cur = order.length;
    if (cur < 0) cur = 0;
    document.querySelectorAll('#stageList li').forEach((li, i) => {
      li.className = done || i < cur ? 'done' : (i === cur ? 'active' : '');
      const dot = li.querySelector('.sdot'); dot.textContent = (done || i < cur) ? '✓' : '';
    });
    const pct = done ? 100 : Math.max(0, Math.min(99, Number(t.progress) || 0));
    $('bar').style.width = pct + '%'; $('pct').textContent = pct + '%';
    if (!done) {
      const info = STAGES[cur] || STAGES[0];
      $('progressTitle').textContent = info[1] + '…';
      $('progressSub').textContent = info[2];
    } else {
      $('progressTitle').textContent = '正在呈现结论…';
    }
  }

  function showProgressError(title, msg) {
    $('progressTitle').textContent = title;
    const el = $('progressError'); el.hidden = false; el.textContent = msg;
    $('backFromProgress').hidden = false;
  }

  async function poll() {
    clearTimeout(state.timer);
    const id = state.taskId; if (!id) return;
    try {
      const t = await api('/api/tasks/' + enc(id));
      if (state.taskId !== id || state.view !== 'progress') return;
      state.pollFails = 0;
      renderProgress(t);
      if (t.status === 'done') { await openResult(id); return; }
      if (t.status === 'failed' || t.status === 'cancelled') {
        showProgressError(t.status === 'cancelled' ? '任务已取消' : '分析未完成',
          (t.error_message || '任务执行失败。') + (t.error_code ? '（' + t.error_code + '）' : ''));
        return;
      }
      state.timer = setTimeout(poll, 800);
    } catch (e) {
      if (state.taskId !== id || state.view !== 'progress') return;
      if (e.code === 'TASK_NOT_FOUND') { showProgressError('任务不存在', '找不到这个任务，可能已超过 7 天被清理。'); return; }
      state.pollFails += 1;
      if (state.pollFails >= 6) { showProgressError('连接中断', e.message); return; }
      state.timer = setTimeout(poll, 1500);
    }
  }

  // ------------------------------------------------------------ result
  async function openResult(id) {
    try {
      const data = await api('/api/tasks/' + enc(id) + '/result');
      state.result = data; state.taskId = id;
      renderResult(data);
      showView('result');
      loadRecent();
    } catch (e) {
      showProgressError('读取结论失败', e.message);
    }
  }

  function renderResult(data) {
    const meta = data.meta || {}; const counts = data.counts || {}; const manifest = data.manifest || {};
    const results = data.results || [];
    const policySrc = { auto: '自动定位（包内）', pasted: '用户粘贴文本', uploaded: '用户上传文件' }[meta.policy_source] || meta.policy_source || '—';
    $('resultMeta').textContent = '规则 ' + (meta.rule_version || '—') + ' · 提示词 ' + (meta.prompt_version || '—') + ' · 模型 ' + (meta.model_name || '—') + ' · 政策来源：' + policySrc;
    $('degradedBanner').hidden = !meta.degraded;
    if (meta.degraded) $('degradedBanner').innerHTML = '<b>本次分析有降级。</b> 部分条款的模型调用失败或三次投票不一致，对应结论标记为"查不清"，不会用推测补齐。其余条款照常给出结论。';

    const ps = data.plain_summary || {};
    $('summaryHeadline').textContent = ps.headline || '';
    $('summaryPoints').innerHTML = (ps.points || []).map((p) => '<li>' + esc(p) + '</li>').join('');
    $('summaryPoints').hidden = !(ps.points && ps.points.length);
    $('summaryBoundary').textContent = ps.boundary || '';

    const kpiDefs = [
      ['violation', '不一致', counts.violation || 0, 'bad'],
      ['compliant', '一致', counts.compliant || 0, 'ok'],
      ['undetermined', '查不清', counts.undetermined || 0, 'unknown'],
      ['clue', '发现线索', counts.clue_present || 0, 'clue'],
      ['not_covered', '明确不覆盖', counts.not_covered != null ? counts.not_covered : 19, 'unknown'],
      ['total', '检查总数', counts.total || 31, ''],
    ];
    $('kpis').innerHTML = kpiDefs.map(([k, label, val, cls]) => '<div class="kpi ' + cls + '"><b>' + esc(val) + '</b><span>' + esc(label) + '</span></div>').join('');

    const A = results.filter((r) => r.clause_class === 'A');
    const B = results.filter((r) => r.clause_class === 'B');
    const C = results.filter((r) => r.clause_class === 'C');
    $('cntA').textContent = A.length + ' 项'; $('cntB').textContent = B.length + ' 项';
    $('listA').innerHTML = A.map(cardHtml).join('') || '<div class="empty">没有 A 类结论。</div>';
    $('listB').innerHTML = B.map(cardHtml).join('') || '<div class="empty">没有 B 类线索。</div>';
    $('listC').innerHTML = C.map(compactCardHtml).join('') || '<div class="empty">没有 C 类条目。</div>';

    const perms = manifest.permissions_requested || [];
    $('permCount').textContent = perms.length + ' 项';
    const CN_PERM = { 'android.permission.INTERNET': '联网', 'android.permission.ACCESS_NETWORK_STATE': '网络状态', 'android.permission.READ_CONTACTS': '读取通讯录', 'android.permission.ACCESS_FINE_LOCATION': '精确位置', 'android.permission.ACCESS_COARSE_LOCATION': '粗略位置', 'android.permission.CAMERA': '相机', 'android.permission.RECORD_AUDIO': '麦克风', 'android.permission.READ_EXTERNAL_STORAGE': '读存储', 'android.permission.WRITE_EXTERNAL_STORAGE': '写存储', 'android.permission.READ_PHONE_STATE': '电话状态', 'android.permission.READ_SMS': '读取短信', 'android.permission.CALL_PHONE': '拨打电话', 'android.permission.POST_NOTIFICATIONS': '通知' };
    $('permChips').innerHTML = perms.length ? perms.map((p) => '<span class="chip" title="' + esc(p) + '">' + esc(CN_PERM[p] || p.replace(/^android\.permission\./, '')) + '</span>').join('') : '<span class="small muted">清单未声明任何权限。</span>';
    const sdkCats = manifest.sdk_categories || [];
    $('sdkCount').textContent = sdkCats.length + ' 类';
    $('sdkBox').innerHTML = sdkCats.length ? sdkCats.map((s) => '<div class="sdk-item"><b>' + esc(s.category || '未分类') + '</b><div class="pkgs">' + esc((s.packages || []).join('、') || '—') + '</div></div>').join('') : '<span class="small muted">未命中已知第三方 SDK 包名映射。</span>';

    const base = '/api/tasks/' + enc(data.task_id) + '/report/';
    $('downloadHtmlLink').href = base + 'html';
    $('downloadMdLink').href = base + 'md';
    $('reportStatus').textContent = '';
    renderAi(data);
  }

  // AI 证据抽取审计：每次模型调用的模型名、投票有效性、token 与耗时
  function renderAi(data) {
    const ai = data.ai || {};
    const votes = ai.votes || [];
    const byClause = {};
    votes.forEach((v) => { (byClause[v.clause_id] = byClause[v.clause_id] || []).push(v); });
    const ids = Object.keys(byClause).sort();
    const titles = {};
    (data.results || []).forEach((r) => { titles[r.clause_id] = r.title || ''; });
    const num = (n) => Number(n || 0).toLocaleString('zh-CN');
    const stats = [
      ['抽取模型', ai.model_name || '—'],
      ['提示词版本', ai.prompt_version || '—'],
      ['模型调用', (ai.calls || 0) + ' 次（' + (ai.clause_count || ids.length) + ' 条条款）'],
      ['Token 用量', '输入 ' + num(ai.tokens_in) + ' / 输出 ' + num(ai.tokens_out)],
      ['估算成本', '¥' + Number(ai.cost_estimate || 0).toFixed(4)],
      ['总耗时', ai.latency_ms != null ? (Number(ai.latency_ms) / 1000).toFixed(1) + ' s' : '—'],
    ];
    $('aiStats').innerHTML = stats.map(([k, v]) => '<div class="ai-stat"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('');
    const tbody = $('aiTable').querySelector('tbody');
    if (!ids.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="muted">本次没有模型调用记录（例如：安装包与输入中均未找到政策文本，未进入证据抽取）。</td></tr>';
      return;
    }
    tbody.innerHTML = ids.map((cid) => {
      const vs = byClause[cid].slice().sort((a, b) => a.vote_index - b.vote_index);
      const tin = vs.reduce((s, v) => s + Number(v.tokens_in || 0), 0);
      const tout = vs.reduce((s, v) => s + Number(v.tokens_out || 0), 0);
      const lats = vs.map((v) => v.latency_ms).filter((x) => x != null);
      const lat = lats.length ? (lats.reduce((s, x) => s + Number(x), 0) / 1000).toFixed(1) + ' s' : '—';
      const chips = vs.map((v) => {
        const txt = v.valid ? '✓ 有效' + (v.confidence != null ? ' ' + fmtPct(v.confidence) : '') : '✗ ' + (v.rule_failed || '无效');
        const tip = '第 ' + (Number(v.vote_index) + 1) + ' 票' + (v.rule_failed ? ' · ' + v.rule_failed : '') + (v.latency_ms != null ? ' · ' + (Number(v.latency_ms) / 1000).toFixed(1) + ' s' : '');
        return '<span class="vote-chip ' + (v.valid ? 'ok' : 'bad') + '" title="' + esc(tip) + '">' + esc(txt) + '</span>';
      }).join('');
      return '<tr><td><span class="clause-id">' + esc(cid) + '</span>' + esc(titles[cid] || '') + '</td>' +
        '<td class="votes">' + chips + '</td><td>' + num(tin) + ' / ' + num(tout) + '</td><td>' + esc(lat) + '</td></tr>';
    }).join('');
  }

  function tagsHtml(r) {
    let html = '';
    const ms = (r.missing_subjects || []).filter(Boolean);
    const mc = r.missing_categories || [];
    if (ms.length || mc.length) {
      html += '<div class="tags">';
      html += ms.map((s) => '<span class="tag">缺声明：' + esc(subjCN(typeof s === 'string' ? s : (s.subject || s.code || ''))) + '</span>').join('');
      html += mc.map((c) => {
        const label = (c && (c.category_label || c.category_id || c.name)) || (typeof c === 'string' ? c : '');
        return '<span class="tag cat">缺共享说明：' + esc(label) + '</span>';
      }).join('');
      html += '</div>';
    }
    return html;
  }

  function cardHtml(r) {
    const v = VERDICT[r.verdict] || { label: r.verdict || '—', cls: '', kpi: '' };
    const isViolation = r.verdict === 'violation';
    const refs = (r.evidence_refs || []).length;
    let html = '<article class="clause-card ' + esc(v.cls) + '" data-clause="' + esc(r.clause_id) + '">';
    html += '<div class="clause-top"><div class="clause-name"><span class="clause-id">' + esc(r.clause_id) + '</span><span class="clause-title">' + esc(r.title || '') + '</span></div><span class="badge ' + esc(v.cls) + '">' + esc(v.label) + '</span></div>';
    html += '<p class="clause-text">' + esc(r.display_text || '') + '</p>';
    html += tagsHtml(r);
    if (isViolation && r.remediation) {
      html += '<div class="remediation"><div class="remediation-head"><b>建议整改（模板拼装，请按实际业务核对）</b><button type="button" class="link-btn" data-action="copy-remediation" data-clause="' + esc(r.clause_id) + '">复制文字</button></div><p>' + esc(r.remediation) + '</p></div>';
    }
    html += '<div class="clause-foot"><span>置信度 ' + esc(fmtPct(r.confidence)) + (r.reason_code ? ' · 原因码 ' + esc(r.reason_code) : '') + '</span>';
    html += '<button type="button" class="ev-btn" data-evidence="' + esc(r.clause_id) + '">查看证据' + (refs ? '（' + esc(refs) + '）' : '') + '</button></div>';
    html += '</article>';
    return html;
  }

  function compactCardHtml(r) {
    const refs = (r.evidence_refs || []).length;
    return '<article class="clause-card not_covered"><div class="clause-top"><div class="clause-name"><span class="clause-id">' + esc(r.clause_id) + '</span><span class="clause-title">' + esc(r.title || '') + '</span></div><span class="badge undetermined">不覆盖</span></div>' +
      '<p class="clause-text">' + esc(r.display_text || '') + '</p>' +
      '<div class="clause-foot"><span>需运行 App 或抓包才能判断，本工具不作结论</span><button type="button" class="ev-btn" data-evidence="' + esc(r.clause_id) + '">查看证据' + (refs ? '（' + esc(refs) + '）' : '') + '</button></div></article>';
  }

  // ------------------------------------------------------------ evidence drawer
  function openDrawer() { $('drawer').hidden = false; $('drawerMask').hidden = false; }
  function closeDrawer() { $('drawer').hidden = true; $('drawerMask').hidden = true; }

  async function showEvidence(clauseId) {
    const r = (state.result && state.result.results || []).find((x) => x.clause_id === clauseId) || {};
    $('drawerClause').textContent = '条款 ' + clauseId + (state.taskId ? ' · 任务 ' + state.taskId.slice(0, 8) : '');
    $('drawerTitle').textContent = r.title || '证据引用';
    $('drawerBody').innerHTML = '<div class="empty">正在读取证据…</div>';
    openDrawer();
    try {
      const data = await api('/api/tasks/' + enc(state.taskId) + '/evidence?clause_id=' + enc(clauseId));
      const items = data.items || [];
      if (!items.length) { $('drawerBody').innerHTML = '<div class="empty">该条款没有落库的证据引用。<br>可能是：未调用模型（无政策文本或模型不可用）、模型未给出任何证据、或三次投票冲突被整体丢弃。</div>'; return; }
      const aiName = (state.result && state.result.ai && state.result.ai.model_name) || 'AI 模型';
      const note = '<div class="ev-ai-note">以下引用由模型 ' + esc(aiName) + ' 从政策原文中抽取，并经原文逐字定位校验；' +
        '标记为"有效证据"的引用才会进入规则裁决，"已排除"的保留供审计。</div>';
      $('drawerBody').innerHTML = note + items.map((ev) => {
        const excluded = !!ev.excluded;
        const stateTxt = excluded ? ('已排除' + (ev.exclude_reason ? ' · ' + (EXCLUDE_CN[ev.exclude_reason] || ev.exclude_reason) : '')) : '有效证据';
        const declaredTxt = ev.declared ? '肯定声明' : '否定 / 未声明';
        let html = '<div class="ev-card' + (excluded ? ' excluded' : '') + '">';
        html += '<div class="ev-top"><span class="ev-subject">' + esc(ev.ref || '证据') + ' · ' + esc(subjCN(ev.subject || '未指明')) + '</span><span class="ev-state">' + esc(stateTxt) + '</span></div>';
        html += '<blockquote>' + esc(ev.quote || '（无引用文本）') + '</blockquote>';
        html += '<div class="ev-meta"><span>' + esc(declaredTxt) + '</span><span>置信度 ' + esc(fmtPct(ev.confidence)) + '</span>' + (ev.section ? '<span>章节：' + esc(ev.section) + '</span>' : '') + (ev.char_start != null ? '<span>字符区间 [' + esc(ev.char_start) + ', ' + esc(ev.char_end) + ']</span>' : '') + (ev.chunk_id ? '<span>分块 ' + esc(ev.chunk_id) + '</span>' : '') + '</div>';
        html += '</div>';
        return html;
      }).join('');
    } catch (e) {
      $('drawerBody').innerHTML = '<div class="empty">读取证据失败：' + esc(e.message) + '</div>';
    }
  }

  // ------------------------------------------------------------ reports
  async function ensureReport() {
    return api('/api/tasks/' + enc(state.taskId) + '/report', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ formats: ['html', 'md'] }) });
  }
  async function onPreviewReport() {
    const id = state.taskId; if (!id) return;
    const win = window.open('about:blank', '_blank');
    const btn = $('openHtmlBtn'); btn.disabled = true;
    try {
      await ensureReport();
      const url = '/api/tasks/' + enc(id) + '/report/html?inline=1';
      if (win) win.location.href = url; else window.location.href = url;
      $('reportStatus').textContent = '报告已生成（report-1.0），哈希见 POST /report 响应。';
    } catch (e) {
      if (win) win.close();
      toast('报告生成失败：' + e.message);
    } finally { btn.disabled = false; }
  }

  // ------------------------------------------------------------ events
  function bind() {
    $('uploadForm').addEventListener('submit', onSubmit);
    $('apkInput').addEventListener('change', () => { updateApkLabel(); showFormError(''); });
    $('policyFile').addEventListener('change', () => {
      const f = $('policyFile').files[0]; $('policyFileName').textContent = f ? f.name + '（' + humanSize(f.size) + '）' : '未选择文件';
    });
    const dz = $('dropzone');
    ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
    dz.addEventListener('drop', (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) { $('apkInput').files = files; updateApkLabel(); showFormError(''); }
    });
    $('backFromProgress').addEventListener('click', () => { clearTimeout(state.timer); state.taskId = null; showView('upload'); });
    $('restartBtn').addEventListener('click', () => {
      state.taskId = null; state.result = null; clearTimeout(state.timer);
      $('apkInput').value = ''; $('policyFile').value = ''; $('policyFileName').textContent = '未选择文件';
      $('policyText').value = ''; $('features').value = ''; $('uploadProgress').hidden = true; $('uploadBar').style.width = '0%';
      updateApkLabel(); showFormError(''); showView('upload'); loadRecent();
    });
    $('drawerClose').addEventListener('click', closeDrawer);
    $('drawerMask').addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
    $('openHtmlBtn').addEventListener('click', onPreviewReport);

    $('recentList').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-recent]'); if (!btn) return;
      const id = btn.getAttribute('data-recent'); const st = btn.getAttribute('data-status');
      if (st === 'done') { openResult(id); }
      else if (st === 'running' || st === 'pending') { state.taskId = id; state.pollFails = 0; resetProgress('正在读取任务进度…'); showView('progress'); poll(); }
      else { toast('该任务' + (st === 'failed' ? '执行失败' : '已取消') + '，可重新提交。'); }
    });

    document.addEventListener('click', (e) => {
      const evBtn = e.target.closest('[data-evidence]');
      if (evBtn) { showEvidence(evBtn.getAttribute('data-evidence')); return; }
      const cpBtn = e.target.closest('[data-action="copy-remediation"]');
      if (cpBtn) {
        const cid = cpBtn.getAttribute('data-clause');
        const r = (state.result && state.result.results || []).find((x) => x.clause_id === cid);
        if (r && r.remediation) copyText(r.remediation);
        return;
      }
    });
  }

  bind();
  checkHealth();
  loadRecent();
})();
