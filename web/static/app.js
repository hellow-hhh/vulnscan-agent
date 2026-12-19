/* ==========================================================================
   VulnScan Agent · 前端交互
   - 提交扫描任务并按 800ms 轮询进度
   - 渲染风险概览、进度时间轴、发现清单（按严重度筛选）
   - 本地历史记录（localStorage）、报告导出、PoC 复制
   所有扫描结果文本均通过 textContent 写入，避免 HTML 注入。
   ========================================================================== */

(function () {
  'use strict';

  var STORAGE_KEY = 'vulnscan.history.v1';
  var HISTORY_MAX = 10;
  var POLL_MS = 800;
  var RING_CIRC = 2 * Math.PI * 78;

  var STATUS_TEXT = {
    queued: '排队中',
    scanning: '扫描中',
    analyzing: '分析中',
    reporting: '生成报告',
    done: '已完成',
    error: '失败'
  };

  var STATE_TEXT = {
    pending: '等待',
    running: '进行中',
    ok: '完成',
    failed: '失败',
    skipped: '跳过'
  };

  var SEV_TEXT = { high: '高危', medium: '中危', low: '低危', info: '信息' };
  var SEV_ORDER = ['high', 'medium', 'low', 'info'];

  var CATEGORY_TEXT = {
    http_probe: 'HTTP 探测',
    port_scan: '端口扫描',
    dir_scan: '目录扫描',
    xss_scan: 'XSS 检测',
    sqli_scan: 'SQL 注入'
  };

  var LEVEL_TEXT = { 严重: '严重', 高: '高风险', 中: '中风险', 低: '低风险', 信息: '信息级' };
  var LEVEL_KEY = { 严重: 'critical', 高: 'high', 中: 'medium', 低: 'low', 信息: 'info' };

  var LOCAL_STEPS = [
    { step: 'http_probe', label: 'HTTP 探测与响应头审计' },
    { step: 'port_scan', label: 'TCP 端口扫描' },
    { step: 'dir_scan', label: '敏感目录与文件探测' },
    { step: 'xss_scan', label: '反射型 XSS 检测' },
    { step: 'sqli_scan', label: 'SQL 注入检测' }
  ];

  var ICONS = {
    check: '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.4l4.3 4.3L19 7" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    cross: '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M7 7l10 10M17 7L7 17" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></svg>',
    chevron: '<svg class="f-chevron" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 9.5l6 6 6-6" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2.2" stroke="currentColor" stroke-width="1.7"/><path d="M15 9V6.2A2.2 2.2 0 0 0 12.8 4H6.2A2.2 2.2 0 0 0 4 6.2v6.6A2.2 2.2 0 0 0 6.2 15H9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>'
  };

  var state = {
    jobId: null,
    job: null,
    filter: 'all',
    timer: null,
    polling: false,
    submitting: false,
    history: [],
    tlKey: null,
    historyKey: null
  };

  var dom = {};

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function iconEl(name) {
    var host = document.createElement('span');
    host.className = 'icon-host';
    host.innerHTML = ICONS[name] || '';
    host.style.display = 'inline-flex';
    return host.firstChild ? host.firstChild : host;
  }

  function showToast(message, isError) {
    var toast = dom.toast;
    toast.textContent = message;
    toast.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(function () {
      toast.className = 'toast';
    }, 2600);
  }

  function isTerminal(status) {
    return status === 'done' || status === 'error';
  }

  function hostOf(url) {
    try {
      return new URL(url).host;
    } catch (err) {
      return String(url || '');
    }
  }

  function safeStorageGet() {
    try {
      var raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      var parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.filter(function (item) {
        return item && typeof item.job_id === 'string';
      }).slice(0, HISTORY_MAX) : [];
    } catch (err) {
      return [];
    }
  }

  function safeStorageSet(items) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
    } catch (err) {
      /* 隐私模式或存储已满时静默降级 */
    }
  }

  /* ------------------------------------------------------------------ */
  /* 请求封装                                                            */
  /* ------------------------------------------------------------------ */

  function requestJSON(url, options) {
    var opts = options || {};
    opts.cache = 'no-store';
    return fetch(url, opts).then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        if (text) {
          try {
            data = JSON.parse(text);
          } catch (err) {
            data = null;
          }
        }
        if (!response.ok) {
          var message = data && data.error ? data.error : 'HTTP ' + response.status;
          throw new Error(message);
        }
        if (data === null) throw new Error('服务返回内容无法解析');
        return data;
      });
    });
  }

  /* ------------------------------------------------------------------ */
  /* 渲染：风险概览                                                      */
  /* ------------------------------------------------------------------ */

  function setCounts(counts) {
    SEV_ORDER.forEach(function (key) {
      var node = $('count-' + key);
      if (node) node.textContent = String((counts && counts[key]) || 0);
    });
  }

  function renderOverview(job) {
    var overview = dom.overview;
    var ring = $('ring-value');
    var analysis = job && job.analysis;
    var scan = job && job.scan;

    ['risk-info', 'risk-low', 'risk-medium', 'risk-high', 'risk-critical'].forEach(function (cls) {
      overview.classList.remove(cls);
    });

    if (!analysis) {
      ring.style.strokeDashoffset = String(RING_CIRC);
      $('ring-score').textContent = '--';
      $('ring-level').textContent = job ? '分析中' : '未扫描';
      $('overview-target').textContent = job ? hostOf(job.url) : '等待扫描';
      $('highlights').textContent = '';
      $('highlights').hidden = true;
      var note = $('overview-empty');
      note.hidden = false;
      if (job && job.status === 'error') {
        note.textContent = '扫描未完成：' + (job.error || '未知错误');
      } else if (job && !isTerminal(job.status)) {
        note.textContent = '正在执行扫描与风险分析，评分将在完成后生成。';
      } else {
        note.textContent = '提交目标后，这里会展示风险评分、等级分布与关键结论。';
      }
      setCounts(scan ? scan.severity_counts : null);
      return;
    }

    var score = Math.max(0, Math.min(100, Number(analysis.risk_score) || 0));
    var level = analysis.risk_level || '信息';
    var levelKey = LEVEL_KEY[level] || 'info';

    overview.classList.add('risk-' + levelKey);
    ring.style.strokeDashoffset = String(RING_CIRC * (1 - score / 100));
    $('ring-score').textContent = String(score);
    $('ring-level').textContent = LEVEL_TEXT[level] || level;
    $('overview-target').textContent = hostOf(job.url);
    setCounts(analysis.counts);

    var list = $('highlights');
    list.textContent = '';
    var highlights = Array.isArray(analysis.highlights) ? analysis.highlights : [];
    highlights.forEach(function (text) {
      list.appendChild(el('li', '', text));
    });
    list.hidden = highlights.length === 0;

    var emptyNote = $('overview-empty');
    if (job.status === 'error') {
      emptyNote.hidden = false;
      emptyNote.textContent = '扫描未完全成功：' + (job.error || '未知错误') + '（已保留已完成的分析数据）';
    } else {
      emptyNote.hidden = true;
    }
  }

  /* ------------------------------------------------------------------ */
  /* 渲染：进度时间轴                                                    */
  /* ------------------------------------------------------------------ */

  function buildTimeline(progress) {
    var list = dom.timeline;
    list.textContent = '';
    progress.forEach(function (item, index) {
      var li = el('li', 'tl-item pending');
      li.dataset.status = 'pending';

      var node = el('span', 'tl-node', String(index + 1));
      li.appendChild(node);

      var label = el('span', 'tl-label', item.label || item.step || ('步骤 ' + (index + 1)));
      li.appendChild(label);

      var status = el('span', 'tl-state', STATE_TEXT.pending);
      li.appendChild(status);

      list.appendChild(li);
    });
  }

  function updateTimeline(progress, jobKey) {
    if (state.tlKey !== jobKey || dom.timeline.children.length !== progress.length) {
      buildTimeline(progress);
      state.tlKey = jobKey;
    }
    var nodes = dom.timeline.children;
    for (var i = 0; i < progress.length; i += 1) {
      var li = nodes[i];
      if (!li) continue;
      var item = progress[i] || {};
      var status = item.status || 'pending';
      var labelNode = li.querySelector('.tl-label');
      if (labelNode && labelNode.textContent !== (item.label || '')) {
        labelNode.textContent = item.label || item.step || ('步骤 ' + (i + 1));
      }
      if (li.dataset.status === status) continue;
      li.dataset.status = status;
      li.className = 'tl-item ' + status;

      var node = li.querySelector('.tl-node');
      if (node) {
        node.textContent = '';
        if (status === 'running') {
          var spinner = el('span', 'tl-mini-spinner');
          node.appendChild(spinner);
        } else if (status === 'ok') {
          node.appendChild(iconEl('check'));
        } else if (status === 'failed') {
          node.appendChild(iconEl('cross'));
        } else if (status === 'skipped') {
          node.textContent = '–';
        } else {
          node.textContent = String(i + 1);
        }
      }
      var stateNode = li.querySelector('.tl-state');
      if (stateNode) stateNode.textContent = STATE_TEXT[status] || status;
    }
  }

  function renderProgress(job) {
    var visible = !!job && ['queued', 'scanning', 'analyzing', 'reporting', 'error'].indexOf(job.status) >= 0;
    dom.progressCard.hidden = !visible;
    if (!visible) return;
    var tag = $('progress-status');
    tag.textContent = STATUS_TEXT[job.status] || job.status;
    tag.className = 'tag' + (job.status === 'error' ? ' is-error' : '');
    updateTimeline(job.progress || [], job.job_id);
  }

  /* ------------------------------------------------------------------ */
  /* 渲染：发现清单                                                      */
  /* ------------------------------------------------------------------ */

  function collectFindings(job) {
    if (!job) return [];
    if (job.analysis && Array.isArray(job.analysis.prioritized)) {
      return job.analysis.prioritized;
    }
    if (job.scan && Array.isArray(job.scan.findings)) {
      return job.scan.findings.map(function (item, index) {
        var copy = {};
        for (var key in item) {
          if (Object.prototype.hasOwnProperty.call(item, key)) copy[key] = item[key];
        }
        copy.index = index + 1;
        return copy;
      });
    }
    return [];
  }

  function countsOf(job, items) {
    if (job && job.analysis && job.analysis.counts) return job.analysis.counts;
    var counts = { high: 0, medium: 0, low: 0, info: 0 };
    items.forEach(function (item) {
      var key = SEV_ORDER.indexOf(item.severity) >= 0 ? item.severity : 'info';
      counts[key] += 1;
    });
    return counts;
  }

  function blockOf(labelText, contentNode) {
    var wrap = el('div', 'f-block');
    wrap.appendChild(el('div', 'f-block-label', labelText));
    wrap.appendChild(contentNode);
    return wrap;
  }

  function copyText(text, button, labelNode) {
    function done() {
      if (button) button.classList.add('done');
      if (labelNode) labelNode.textContent = '已复制';
      showToast('PoC 地址已复制到剪贴板');
      setTimeout(function () {
        if (button) button.classList.remove('done');
        if (labelNode) labelNode.textContent = '复制';
      }, 1800);
    }
    function fallback() {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', 'readonly');
      area.style.position = 'fixed';
      area.style.top = '-1000px';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand('copy');
      } catch (err) {
        /* 忽略，下方统一提示 */
      }
      document.body.removeChild(area);
      done();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else {
      fallback();
    }
  }

  function evidenceNode(text) {
    var wrap = el('div', 'evidence-wrap');
    var pre = el('pre', 'evidence', text);
    var trimmed = String(text).trim();
    var isUrl = /^https?:\/\/\S+$/i.test(trimmed);
    if (isUrl) pre.classList.add('is-url');
    wrap.appendChild(pre);

    if (isUrl) {
      var button = el('button', 'copy-btn');
      button.type = 'button';
      button.title = '复制 PoC 地址';
      button.appendChild(iconEl('copy'));
      var label = el('span', '', '复制');
      button.appendChild(label);
      button.addEventListener('click', function (event) {
        event.preventDefault();
        event.stopPropagation();
        copyText(trimmed, button, label);
      });
      wrap.appendChild(button);
    }
    return wrap;
  }

  function buildFinding(item, index) {
    var severity = SEV_ORDER.indexOf(item.severity) >= 0 ? item.severity : 'info';
    var details = el('details', 'finding sev-' + severity);

    var summary = document.createElement('summary');
    summary.appendChild(el('span', 'badge sev-' + severity, SEV_TEXT[severity]));

    var main = el('div', 'f-summary-main');
    main.appendChild(el('span', 'f-title', item.title || '未命名发现'));

    var meta = el('div', 'f-meta');
    var category = item.category || '';
    meta.appendChild(el('span', 'f-cat', CATEGORY_TEXT[category] || category || '未分类'));
    meta.appendChild(el('span', 'f-index', '#' + (item.index || index + 1)));
    main.appendChild(meta);
    summary.appendChild(main);
    summary.appendChild(iconEl('chevron'));
    details.appendChild(summary);

    var body = el('div', 'finding-body');
    if (item.detail) {
      body.appendChild(blockOf('问题详情', el('p', 'f-detail', item.detail)));
    }
    if (item.evidence) {
      body.appendChild(blockOf('证据 / PoC', evidenceNode(item.evidence)));
    }
    if (item.remediation) {
      body.appendChild(blockOf('修复建议', el('div', 'remedy', item.remediation)));
    }
    details.appendChild(body);
    return details;
  }

  function setEmptyState(title, desc, visible) {
    dom.stateEmpty.hidden = !visible;
    if (visible) {
      dom.stateEmpty.querySelector('.state-title').textContent = title;
      dom.stateEmpty.querySelector('.state-desc').textContent = desc;
    }
  }

  function renderFilters(counts, total) {
    $('result-total').textContent = String(total);
    $('f-all').textContent = String(total);
    SEV_ORDER.forEach(function (key) {
      $('f-' + key).textContent = String((counts && counts[key]) || 0);
    });
    var buttons = dom.filters.querySelectorAll('.filter');
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].classList.toggle('active', buttons[i].dataset.filter === state.filter);
    }
  }

  function renderResults(job) {
    var list = dom.findings;
    list.textContent = '';

    if (!job) {
      setEmptyState('尚未开始扫描',
        '在左侧填写目标地址，点击「开始扫描」，发现的问题会按严重度列在这里。', true);
      dom.stateError.hidden = true;
      dom.filters.hidden = true;
      dom.exportGroup.hidden = true;
      $('result-total').textContent = '0';
      return;
    }

    var items = collectFindings(job);
    var hasData = !!job.analysis || !!job.scan;
    var counts = countsOf(job, items);
    var total = job.analysis && typeof job.analysis.total === 'number'
      ? job.analysis.total
      : items.length;

    renderFilters(counts, total);

    dom.exportGroup.hidden = !(job.status === 'done' && job.report && job.report.html);
    if (!dom.exportGroup.hidden) {
      dom.exportHtml.href = job.report.html || '#';
      dom.exportMd.href = job.report.md || '#';
    }

    if (!hasData) {
      dom.filters.hidden = true;
      dom.stateError.hidden = job.status !== 'error';
      $('state-error-msg').textContent = job.error || '请求失败，请稍后重试。';
      setEmptyState(job.status === 'error' ? '扫描未完成' : '正在扫描目标',
        job.status === 'error'
          ? '任务执行失败，请检查目标是否可达或稍后重试。'
          : '扫描步骤完成后，发现的问题会自动按严重度列出。',
        job.status !== 'error');
      return;
    }

    dom.filters.hidden = false;
    dom.stateError.hidden = true;

    var filtered = items.filter(function (item) {
      if (state.filter === 'all') return true;
      var key = SEV_ORDER.indexOf(item.severity) >= 0 ? item.severity : 'info';
      return key === state.filter;
    });

    filtered.forEach(function (item, index) {
      list.appendChild(buildFinding(item, index));
    });

    if (filtered.length) {
      setEmptyState('', '', false);
    } else if (items.length === 0) {
      setEmptyState('未发现安全问题',
        '本次扫描未发现需要处置的问题，仍建议定期复扫并辅以人工逻辑漏洞复核。', true);
    } else {
      setEmptyState('该等级暂无发现', '切换上方的严重度筛选查看其他问题。', true);
    }

    if (job.status === 'error') {
      var note = el('p', 'findings-more', '注意：任务在中途失败，以下结果可能不完整（' + (job.error || '未知错误') + '）');
      list.appendChild(note);
    }
  }

  /* ------------------------------------------------------------------ */
  /* 渲染：历史记录                                                      */
  /* ------------------------------------------------------------------ */

  function renderHistory() {
    var list = dom.historyList;
    list.textContent = '';
    dom.historyEmpty.hidden = state.history.length > 0;
    dom.clearHistory.hidden = state.history.length === 0;

    state.history.forEach(function (item) {
      var li = document.createElement('li');
      var button = el('button', 'history-item' + (item.job_id === state.jobId ? ' is-active' : ''));
      button.type = 'button';
      button.title = '查看该次扫描结果';

      var main = el('div', 'hi-main');
      main.appendChild(el('span', 'hi-url', hostOf(item.url)));
      var stamp = String(item.created_at || '').slice(5, 16);
      main.appendChild(el('span', 'hi-time', stamp || '—'));
      button.appendChild(main);

      var risk = el('div', 'hi-risk');
      var key = LEVEL_KEY[item.risk_level] || 'info';
      var score = typeof item.risk_score === 'number' ? item.risk_score : '--';
      risk.appendChild(el('span', 'hi-score lv-' + key, score));
      risk.appendChild(el('span', 'hi-level', item.risk_level || '未评级'));
      button.appendChild(risk);

      button.addEventListener('click', function () {
        loadJob(item.job_id, true);
      });
      li.appendChild(button);
      list.appendChild(li);
    });
  }

  function saveHistory(job) {
    if (!job || job.status !== 'done') return;
    var analysis = job.analysis || {};
    var entry = {
      job_id: job.job_id,
      url: job.url,
      created_at: job.created_at,
      total: typeof analysis.total === 'number' ? analysis.total : 0,
      counts: analysis.counts || {},
      risk_score: typeof analysis.risk_score === 'number' ? analysis.risk_score : null,
      risk_level: analysis.risk_level || '信息'
    };
    state.history = [entry].concat(state.history.filter(function (item) {
      return item.job_id !== entry.job_id;
    })).slice(0, HISTORY_MAX);
    safeStorageSet(state.history);
    renderHistory();
  }

  /* ------------------------------------------------------------------ */
  /* 任务加载与轮询                                                      */
  /* ------------------------------------------------------------------ */

  function setScanBusy(busy) {
    var button = dom.scanBtn;
    button.classList.toggle('loading', busy);
    button.disabled = busy;
    button.querySelector('.btn-label').textContent = busy ? '扫描进行中' : '开始扫描';
  }

  function stopPolling() {
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
    }
    state.polling = false;
  }

  function startPolling(jobId) {
    stopPolling();
    state.timer = setInterval(function () {
      pollOnce(jobId);
    }, POLL_MS);
    pollOnce(jobId);
  }

  function pollOnce(jobId) {
    if (state.polling) return;
    state.polling = true;
    requestJSON('/api/jobs/' + encodeURIComponent(jobId)).then(function (job) {
      state.polling = false;
      if (!job || job.job_id !== state.jobId) return;
      applyJob(job);
      if (isTerminal(job.status)) {
        stopPolling();
        setScanBusy(false);
        if (job.status === 'done') {
          saveHistory(job);
          showToast('扫描完成，已生成报告');
        } else {
          showToast('扫描失败：' + (job.error || '未知错误'), true);
        }
      }
    }).catch(function (err) {
      state.polling = false;
      stopPolling();
      setScanBusy(false);
      showToast('获取任务状态失败：' + err.message, true);
    });
  }

  function applyJob(job) {
    state.job = job;
    state.jobId = job.job_id;
    renderOverview(job);
    renderProgress(job);
    renderResults(job);
    renderHistory();
    setScanBusy(!isTerminal(job.status));
  }

  function loadJob(jobId, fromHistory) {
    stopPolling();
    requestJSON('/api/jobs/' + encodeURIComponent(jobId)).then(function (job) {
      if (!job || !job.job_id) throw new Error('任务数据为空');
      state.filter = 'all';
      applyJob(job);
      if (fromHistory) {
        if (isTerminal(job.status)) showToast('已载入历史扫描结果');
        if (!isTerminal(job.status)) startPolling(job.job_id);
      } else if (!isTerminal(job.status)) {
        startPolling(job.job_id);
      }
    }).catch(function (err) {
      showToast('载入失败：' + err.message + '（服务重启后历史任务会失效）', true);
    });
  }

  /* ------------------------------------------------------------------ */
  /* 表单交互                                                            */
  /* ------------------------------------------------------------------ */

  function parsePorts(value) {
    return String(value || '')
      .split(',')
      .map(function (item) { return item.trim(); })
      .filter(function (item) { return item.length > 0; });
  }

  function syncPortChips() {
    var selected = parsePorts(dom.ports.value).map(function (item) { return item.split('-')[0]; });
    var chips = dom.portChips.querySelectorAll('.chip');
    for (var i = 0; i < chips.length; i += 1) {
      chips[i].classList.toggle('active', selected.indexOf(chips[i].dataset.port) >= 0);
    }
  }

  function togglePort(port) {
    var items = parsePorts(dom.ports.value);
    var index = items.indexOf(port);
    if (index >= 0) {
      items.splice(index, 1);
    } else {
      items.push(port);
    }
    dom.ports.value = items.join(',');
    syncPortChips();
  }

  function resetForNewScan(jobId, url) {
    state.jobId = jobId;
    state.filter = 'all';
    state.tlKey = null;
    state.job = {
      job_id: jobId,
      url: url,
      status: 'queued',
      progress: LOCAL_STEPS.map(function (item) {
        return { step: item.step, label: item.label, status: 'pending' };
      }),
      scan: null,
      analysis: null,
      error: null,
      report: null,
      created_at: '',
      finished_at: null
    };
    dom.timeline.textContent = '';
    dom.findings.textContent = '';
    renderOverview(state.job);
    renderProgress(state.job);
    renderResults(state.job);
    renderHistory();
    setScanBusy(true);
    if (window.innerWidth < 1080) {
      dom.progressCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  function submitScan(event) {
    event.preventDefault();
    if (state.submitting) return;
    var url = dom.url.value.trim();
    if (!url) {
      dom.urlShell.classList.add('invalid');
      showToast('请填写目标地址', true);
      dom.url.focus();
      return;
    }
    dom.urlShell.classList.remove('invalid');

    state.submitting = true;
    requestJSON('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: url,
        ports: dom.ports.value.trim(),
        allow_remote: dom.allowRemote ? dom.allowRemote.checked : false
      })
    }).then(function (data) {
      state.submitting = false;
      if (!data || !data.job_id) throw new Error('服务未返回任务编号');
      stopPolling();
      state.jobId = data.job_id;
      resetForNewScan(data.job_id, data.url || url);
      startPolling(data.job_id);
      showToast('扫描任务已提交');
    }).catch(function (err) {
      state.submitting = false;
      setScanBusy(false);
      showToast('提交失败：' + err.message, true);
    });
  }

  /* ------------------------------------------------------------------ */
  /* 初始化                                                              */
  /* ------------------------------------------------------------------ */

  function cacheDom() {
    dom.toast = $('toast');
    dom.form = $('scan-form');
    dom.url = $('target-url');
    dom.urlShell = dom.url.closest('.input-shell');
    dom.ports = $('target-ports');
    dom.allowRemote = $('allow-remote');
    dom.portChips = $('port-chips');
    dom.scanBtn = $('scan-btn');
    dom.overview = $('overview');
    dom.progressCard = $('progress-card');
    dom.timeline = $('timeline');
    dom.filters = $('filters');
    dom.findings = $('findings');
    dom.stateEmpty = $('state-empty');
    dom.stateError = $('state-error');
    dom.exportGroup = $('export-group');
    dom.exportHtml = $('export-html');
    dom.exportMd = $('export-md');
    dom.historyList = $('history-list');
    dom.historyEmpty = $('history-empty');
    dom.clearHistory = $('clear-history');
  }

  function bindEvents() {
    dom.form.addEventListener('submit', submitScan);

    dom.url.addEventListener('input', function () {
      dom.urlShell.classList.remove('invalid');
    });

    dom.ports.addEventListener('input', syncPortChips);

    dom.portChips.addEventListener('click', function (event) {
      var chip = event.target.closest('.chip');
      if (!chip) return;
      togglePort(chip.dataset.port);
    });

    dom.filters.addEventListener('click', function (event) {
      var button = event.target.closest('.filter');
      if (!button) return;
      state.filter = button.dataset.filter || 'all';
      renderResults(state.job);
    });

    dom.clearHistory.addEventListener('click', function () {
      state.history = [];
      safeStorageSet(state.history);
      renderHistory();
      showToast('已清空本地历史记录');
    });
  }

  function init() {
    cacheDom();
    bindEvents();
    state.history = safeStorageGet();
    renderHistory();
    renderOverview(null);
    renderProgress(null);
    renderResults(null);
    setScanBusy(false);
    syncPortChips();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
