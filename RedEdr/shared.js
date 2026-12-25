'use strict';

const AM_DETECTION_EVENT_IDS = [74, 113, 114];

function parseTraceInput(input) {
    if (typeof input !== 'string') return [];
    return input.split(/[,;]/).map(s => s.trim()).filter(s => s.length > 0);
}

function isNonZeroErrorCode(code) {
    if (code === null || code === undefined || code === '') return false;
    if (typeof code === 'number') return code !== 0;
    const s = String(code).trim().toLowerCase();
    return !/^(0x0+|0+)$/.test(s);
}

function buildDetectionView(events) {
    const list = Array.isArray(events) ? events : [];
    const rawDetections = [];
    const allActions = [];
    let actions1117Count = 0;
    let actionErrorCount = 0;
    const engineDetections = [];

    for (const e of list) {
        if (!e || typeof e !== 'object') continue;
        if (e.type === 'edr_event') {
            const id = Number(e.event_id);
            if (id === 1116) rawDetections.push(e);
            else if (id === 1117) { allActions.push(e); actions1117Count++; }
            else if (id === 1118 || id === 1119) { allActions.push(e); actionErrorCount++; }
        }
        const amId = Number(e.etw_event_id);
        if (e.am_detection_event === true ||
            (e.type === 'etw' && e.etw_provider_name === 'Microsoft-Antimalware-Engine' && AM_DETECTION_EVENT_IDS.includes(amId))) {
            engineDetections.push(e);
        }
    }

    const detectionIds = new Set();
    for (const e of rawDetections) {
        if (e.detection_id !== null && e.detection_id !== undefined && String(e.detection_id) !== '') {
            detectionIds.add(String(e.detection_id));
        }
    }

    const detections = rawDetections.map(e => {
        const dId = (e.detection_id !== null && e.detection_id !== undefined) ? String(e.detection_id) : '';
        const actions = dId === '' ? [] : allActions.filter(a => String(a.detection_id || '') === dId);
        const hasFailure = actions.some(a => {
            const aid = Number(a.event_id);
            return aid === 1118 || aid === 1119 || isNonZeroErrorCode(a.error_code);
        });
        const hasApplied = actions.some(a => Number(a.event_id) === 1117);
        const status = hasFailure ? 'action_failed' : (hasApplied ? 'action_applied' : 'no_action_recorded');
        return {
            recordId: e.record_id,
            detectionId: dId,
            threatName: e.threat_name || '',
            threatId: e.threat_id,
            severityId: e.severity_id,
            severityName: e.severity_name || '',
            categoryId: e.category_id,
            categoryName: e.category_name || '',
            path: e.path || '',
            processName: e.process_name || '',
            sourceId: e.source_id,
            sourceName: e.source_name || '',
            eventTime: e.event_time || 0,
            status: status,
            actions: actions
        };
    });

    detections.sort((a, b) => {
        const diff = Number(b.eventTime) - Number(a.eventTime);
        if (diff !== 0) return diff;
        return Number(b.recordId || 0) - Number(a.recordId || 0);
    });

    const orphanActions = allActions.filter(a => {
        const did = (a.detection_id !== null && a.detection_id !== undefined) ? String(a.detection_id) : '';
        return did === '' || !detectionIds.has(did);
    });

    const summaryMap = new Map();
    for (const d of detections) {
        const name = d.threatName || '<unknown>';
        const cur = summaryMap.get(name) || { threatName: name, count: 0, latestEventTime: 0 };
        cur.count += 1;
        if (Number(d.eventTime) > Number(cur.latestEventTime)) cur.latestEventTime = d.eventTime;
        summaryMap.set(name, cur);
    }
    const threatSummary = Array.from(summaryMap.values()).sort((a, b) => {
        if (b.count !== a.count) return b.count - a.count;
        return a.threatName < b.threatName ? -1 : (a.threatName > b.threatName ? 1 : 0);
    });

    return {
        detections,
        orphanActions,
        engineDetections,
        threatSummary,
        totals: {
            detections: detections.length,
            actions: actions1117Count,
            actionErrors: actionErrorCount,
            engineDetections: engineDetections.length,
            orphanActions: orphanActions.length
        }
    };
}

function filterEvents(events, filters) {
    const f = filters || {};
    const type = (f.type === undefined || f.type === null) ? 'all' : String(f.type);
    const provider = (f.provider || '').trim();
    const pid = (f.pid === undefined || f.pid === null) ? '' : String(f.pid).trim();
    const text = (f.text || '').toLowerCase();
    const list = Array.isArray(events) ? events : [];

    return list.filter(e => {
        if (!e || typeof e !== 'object') return false;
        if (type && type !== 'all' && String(e.type) !== type) return false;
        if (provider && provider !== 'all') {
            const ep = String(e.etw_provider_name || e.channel || '');
            if (ep !== provider) return false;
        }
        if (pid && pid !== 'all') {
            const n = Number(pid);
            if (!Number.isFinite(n)) return false;
            const pids = [e.pid, e.etw_pid, e.processid].filter(v => typeof v === 'number');
            if (!pids.includes(n)) return false;
        }
        if (text && JSON.stringify(e).toLowerCase().indexOf(text) === -1) return false;
        return true;
    });
}

function escapeHtml(value) {
    return String(value === undefined || value === null ? '' : value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function formatEventTime(ft) {
    const n = Number(ft);
    if (!isFinite(n) || n <= 0) return '';
    const ms = Math.floor(n / 10000) - 11644473600000;
    if (ms < 0 || ms > 4102444800000) return String(ft);
    return new Date(ms).toISOString().replace('T', ' ').replace('Z', ' UTC');
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { parseTraceInput, buildDetectionView, filterEvents, formatEventTime, escapeHtml };
}

if (typeof document !== 'undefined') {
    const MyData = {
        stats: {},
        events: [],
        lastId: 0,
        traceId: null,
        page: 0,
        pageSize: 100,
        activeTab: 'tab-detections',
        eventsLoading: false,
        lastEventsFetchAt: 0,
        eventsTimer: null
    };

    function el(id) {
        return document.getElementById(id);
    }

    function setStatus(id, text) {
        const node = el(id);
        if (node) node.textContent = text || '';
    }

    async function apiGetJson(url) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 20000);
        try {
            const res = await fetch(url, { cache: 'no-store', signal: controller.signal });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            return await res.json();
        } finally {
            clearTimeout(timer);
        }
    }

    async function apiPostJson(url, body) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 20000);
        try {
            const res = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: body === undefined ? '{}' : JSON.stringify(body),
                signal: controller.signal
            });
            const text = await res.text();
            let parsed = null;
            try { parsed = text ? JSON.parse(text) : {}; } catch (_) { parsed = { raw: text }; }
            if (!res.ok) throw new Error('HTTP ' + res.status + ': ' + (parsed.error || text));
            return parsed;
        } finally {
            clearTimeout(timer);
        }
    }

    function updateStatsDom(st) {
        el('stat-detection').textContent = st.num_detection || 0;
        el('stat-action').textContent = st.num_action || 0;
        el('stat-action-error').textContent = st.num_action_error || 0;
        el('stat-engine-detection').textContent = st.num_engine_detections || 0;
        el('num_etw').textContent = st.num_etw || 0;
        el('num_etwti').textContent = st.num_etwti || 0;
        el('num_kernel').textContent = st.num_kernel || 0;
        el('num_dll').textContent = st.num_dll || 0;
        el('num_process_cache').textContent = st.num_process_cache || 0;
        el('stats-counter').textContent = st.events_count || 0;

        const op = st.defender_operational || {};
        const badge = el('defender-op-health');
        if (op.enabled === false) {
            badge.textContent = 'Defender Log: 已关闭';
            badge.className = 'badge badge-gray';
        } else if (op.ok) {
            badge.textContent = 'Defender Log: 正常 (回填 ' + (op.backfilled || 0) + ' 条)';
            badge.className = 'badge badge-green';
        } else {
            badge.textContent = 'Defender Log: 异常 (err ' + (op.last_error || 0) + ')';
            badge.className = 'badge badge-red';
        }
    }

    function scheduleEventsRefresh() {
        if (MyData.eventsTimer) clearTimeout(MyData.eventsTimer);
        const elapsed = Date.now() - MyData.lastEventsFetchAt;
        const wait = Math.max(0, 2000 - elapsed);
        MyData.eventsTimer = setTimeout(refreshEvents, wait);
    }

    async function fetchStats() {
        try {
            const st = await apiGetJson('/api/stats');
            const prevLastId = MyData.lastId;
            const prevTraceId = MyData.traceId;
            MyData.stats = st;
            MyData.lastId = st.last_id || 0;
            MyData.traceId = st.trace_id;
            updateStatsDom(st);

            const traceChanged = prevTraceId !== null && st.trace_id !== prevTraceId;
            const countChanged = (st.last_id || 0) !== prevLastId;
            if (MyData.events.length === 0 || traceChanged || countChanged) {
                scheduleEventsRefresh();
            }
        } catch (err) {
            const badge = el('defender-op-health');
            badge.textContent = 'stats 获取失败: ' + err.message;
            badge.className = 'badge badge-red';
        }
    }

    async function refreshTraceInfo() {
        try {
            const info = await apiGetJson('/api/trace/info');
            const targets = Array.isArray(info.trace) ? info.trace : [];
            el('trace-info-label').textContent = targets.join(', ') || '(none)';
            if (document.activeElement !== el('trace')) {
                el('trace').value = targets.join(', ');
            }
        } catch (_) {
            el('trace-info-label').textContent = '读取失败';
        }
    }

    async function refreshEvents() {
        if (MyData.eventsLoading) return;
        MyData.eventsLoading = true;
        MyData.lastEventsFetchAt = Date.now();
        try {
            const data = await apiGetJson('/api/logs/rededr');
            MyData.events = Array.isArray(data) ? data : [];
            renderVisibleTab();
        } catch (err) {
            setStatus('action-status', '拉取事件失败: ' + err.message);
        } finally {
            MyData.eventsLoading = false;
        }
    }

    function statusBadge(status) {
        if (status === 'action_failed') return '<span class="badge badge-red">处置异常 (action_failed)</span>';
        if (status === 'action_applied') return '<span class="badge badge-green">已生成处置记录 (action_applied)</span>';
        return '<span class="badge badge-orange">暂无处置记录 (no action recorded)</span>';
    }

    function renderActionList(actions) {
        if (!actions.length) return '<div class="muted">未在已加载日志中找到同 Detection ID 的 1117–1119 记录</div>';
        return actions.map(a => {
            return '<div class="action-line">' +
                '<span class="highlight_b">ID ' + escapeHtml(a.event_id) + '</span> ' +
                '<b>' + escapeHtml(a.event || '') + '</b> ' +
                '动作: <b>' + escapeHtml(a.action_name || '') + '</b> (action_id=' + escapeHtml(a.action_id) + ') ' +
                '状态: ' + escapeHtml(a.status_code) + ' / state=' + escapeHtml(a.state) + ' ' +
                'error_code=' + escapeHtml(a.error_code) + ' ' + escapeHtml(a.error_description || '') +
                '<span class="muted"> ' + escapeHtml(formatEventTime(a.event_time)) + ' (record_id=' + escapeHtml(a.record_id) + ')</span>' +
                '</div>';
        }).join('');
    }

    function renderDetections() {
        const view = buildDetectionView(MyData.events);
        const textFilter = (el('det-text-filter').value || '').trim().toLowerCase();
        const onlyUnresolved = el('det-only-unresolved').checked;

        let cards = view.detections.filter(d => {
            if (onlyUnresolved && d.status !== 'no_action_recorded') return false;
            if (textFilter) {
                const hay = (d.threatName + ' ' + d.path + ' ' + d.processName + ' ' + d.detectionId).toLowerCase();
                if (hay.indexOf(textFilter) === -1) return false;
            }
            return true;
        });

        let sumHtml = '<table class="data-table"><thead><tr><th>威胁名称 (Threat Name)</th><th>1116 次数</th><th>最近检出时间 (UTC)</th><th></th></tr></thead><tbody>';
        if (!view.threatSummary.length) {
            sumHtml += '<tr><td colspan="4" class="muted">当前缓存中还没有 1116 检测判定记录</td></tr>';
        } else {
            for (const s of view.threatSummary) {
                sumHtml += '<tr><td><b>' + escapeHtml(s.threatName) + '</b></td><td>' + escapeHtml(s.count) + '</td><td>' +
                    escapeHtml(formatEventTime(s.latestEventTime)) + '</td><td><button type="button" class="btn-filter-threat" data-threat="' +
                    escapeHtml(s.threatName) + '">筛选</button></td></tr>';
            }
        }
        sumHtml += '</tbody></table>';
        el('threat-summary').innerHTML = sumHtml;

        let html = '<div class="panel"><p class="muted">显示 ' + cards.length + ' / ' + view.detections.length +
            ' 条 1116 检测判定；本层仅统计 Defender 真实检测事件，不把原始 ETW/Kernel 事件算作检测。</p>';
        for (const d of cards) {
            html += '<div class="det-card">' +
                '<div class="det-head"><span class="threat-name">' + escapeHtml(d.threatName || '(未提供威胁名)') + '</span> ' +
                statusBadge(d.status) + ' ' +
                '<span class="badge badge-gray">Severity ' + escapeHtml(d.severity_id) + ' ' + escapeHtml(d.severityName) + '</span>' +
                '</div>' +
                '<div class="kv-grid">' +
                '<div><b>时间</b>: ' + escapeHtml(formatEventTime(d.eventTime)) + '</div>' +
                '<div><b>Detection ID</b>: <code>' + escapeHtml(d.detectionId) + '</code></div>' +
                '<div><b>来源</b>: ' + escapeHtml(d.sourceName) + ' (id=' + escapeHtml(d.sourceId) + ')</div>' +
                '<div><b>类别</b>: ' + escapeHtml(d.categoryName) + ' (id=' + escapeHtml(d.categoryId) + ')</div>' +
                '<div class="span-2"><b>进程</b>: ' + escapeHtml(d.processName || '-') + '</div>' +
                '<div class="span-2"><b>路径</b>: <code>' + escapeHtml(d.path || '-') + '</code></div>' +
                '</div>' +
                '<div class="actions-box"><b>关联处置记录 (1117–1119，同 Detection ID)</b>' + renderActionList(d.actions) + '</div>' +
                '</div>';
        }
        html += '</div>';
        el('detection-cards').innerHTML = html;

        let engHtml = '';
        if (!view.engineDetections.length) {
            engHtml = '<div class="muted">暂无引擎检测 ETW 事件（未命中目标或本时段未产生）</div>';
        } else {
            for (const e of view.engineDetections.slice(0, 100)) {
                engHtml += '<div class="event-line"><span class="highlight_a">ETW id=' + escapeHtml(e.etw_event_id) + '</span> ' +
                    '<b>' + escapeHtml(e.threat_name || '') + '</b> ' +
                    'pid=' + escapeHtml(e.pid !== undefined ? e.pid : e.processid) + ' ' +
                    '<span class="muted">' + escapeHtml(formatEventTime(e.event_time)) + '</span></div>';
            }
        }
        el('engine-detections-panel').innerHTML = engHtml;

        let orphanHtml = '';
        if (!view.orphanActions.length) {
            orphanHtml = '<div class="muted">无</div>';
        } else {
            for (const a of view.orphanActions.slice(0, 100)) {
                orphanHtml += '<div class="event-line">' + renderActionList([a]) + '</div>';
            }
        }
        el('orphan-actions-panel').innerHTML = orphanHtml;
    }

    function renderEventCard(e) {
        const isEdr = e.type === 'edr_event';
        const title = isEdr
            ? ('<span class="highlight_b">' + escapeHtml(e.event || 'Defender event') + '</span> <span class="highlight_a">EventID=' + escapeHtml(e.event_id) + '</span>')
            : ('<span class="highlight_b">' + escapeHtml(e.event || e.func || e.type || '') + '</span> <span class="highlight_a">type=' + escapeHtml(e.type) + '</span>');
        let html = '<div class="event det-card"><div class="det-head">' + title + ' ' + escapeHtml(formatEventTime(e.event_time)) + '</div>';
        if (isEdr) {
            html += '<div class="kv-grid">' +
                (e.threat_name ? '<div class="span-2"><b>Threat</b>: <b>' + escapeHtml(e.threat_name) + '</b></div>' : '') +
                '<div><b>record_id</b>: ' + escapeHtml(e.record_id) + ' / id=' + escapeHtml(e.id) + '</div>' +
                '<div><b>detection_id</b>: <code>' + escapeHtml(e.detection_id || '') + '</code></div>' +
                '<div class="span-2"><b>path</b>: ' + escapeHtml(e.path || '') + '</div>' +
                '<div class="span-2"><b>process_name</b>: ' + escapeHtml(e.process_name || '') + '</div>' +
                (e.action_name ? '<div><b>action</b>: ' + escapeHtml(e.action_name) + ' (' + escapeHtml(e.action_id) + ')</div>' : '') +
                (e.error_code !== undefined ? '<div><b>error_code</b>: ' + escapeHtml(e.error_code) + '</div>' : '') +
                '</div>';
        } else {
            html += '<div class="kv-grid">';
            const skip = { callstack: 1, stack_trace: 1 };
            for (const k of Object.keys(e)) {
                if (skip[k]) continue;
                const v = e[k];
                if (v !== null && typeof v === 'object') continue;
                html += '<div><b>' + escapeHtml(k) + '</b>: ' + escapeHtml(v) + '</div>';
            }
            html += '</div>';
        }
        const stack = e.callstack || e.stack_trace;
        if (Array.isArray(stack) && stack.length) {
            html += '<details><summary>callstack (' + stack.length + ' frames)</summary><pre>' +
                escapeHtml(JSON.stringify(stack, null, 1)) + '</pre></details>';
        }
        html += '</div>';
        return html;
    }

    function renderEvents() {
        const filtered = filterEvents(MyData.events, {
            type: el('ev-type-filter').value,
            provider: el('ev-provider-filter').value,
            pid: el('ev-pid-filter').value,
            text: el('ev-text-filter').value
        }).slice().sort((a, b) => Number(a.id || 0) - Number(b.id || 0));

        const pageSize = MyData.pageSize;
        const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
        if (MyData.page >= totalPages) MyData.page = totalPages - 1;
        if (MyData.page < 0) MyData.page = 0;
        const start = MyData.page * pageSize;
        const pageItems = filtered.slice(start, start + pageSize);

        el('ev-count-label').textContent = '匹配 ' + filtered.length + ' / 总缓存 ' + MyData.events.length + ' 条';
        el('ev-page-info').textContent = (MyData.page + 1) + ' / ' + totalPages;
        el('btn-prev-page').disabled = MyData.page <= 0;
        el('btn-next-page').disabled = MyData.page >= totalPages - 1;
        el('eventContainer').innerHTML = pageItems.length
            ? pageItems.map(renderEventCard).join('')
            : '<div class="panel muted">没有匹配当前过滤条件的记录</div>';
    }

    async function refreshAgentLog() {
        try {
            const logs = await apiGetJson('/api/logs/agent');
            const lines = Array.isArray(logs) ? logs : [];
            el('agentLogContainer').innerHTML = '<div class="panel"><pre>' +
                escapeHtml(lines.slice(-500).join('\n')) + '</pre></div>';
        } catch (err) {
            el('agentLogContainer').innerHTML = '<div class="panel">读取失败: ' + escapeHtml(err.message) + '</div>';
        }
    }

    function renderVisibleTab() {
        if (MyData.activeTab === 'tab-detections') renderDetections();
        else if (MyData.activeTab === 'tab-events') renderEvents();
    }

    function switchTab(tabId) {
        MyData.activeTab = tabId;
        const tabs = document.querySelectorAll('.tab');
        for (const t of tabs) {
            t.classList.toggle('active', t.getAttribute('data-tab') === tabId);
        }
        const panels = document.querySelectorAll('.tab-content');
        for (const p of panels) {
            p.style.display = (p.id === tabId) ? 'block' : 'none';
        }
        if (tabId === 'tab-agentlog') refreshAgentLog();
        else renderVisibleTab();
    }

    async function applyTraceTargets() {
        const names = parseTraceInput(el('trace').value);
        if (!names.length) {
            setStatus('trace-status', '请输入至少一个进程名（多个用逗号分隔）');
            return;
        }
        setStatus('trace-status', '应用中...');
        try {
            await apiPostJson('/api/trace/start', { trace: names });
            setStatus('trace-status', '已应用: ' + names.join(', '));
            await refreshTraceInfo();
        } catch (err) {
            setStatus('trace-status', '应用失败: ' + err.message);
        }
    }

    async function clearEvents() {
        setStatus('action-status', '清空事件中...');
        try {
            await apiPostJson('/api/trace/reset');
            MyData.events = [];
            MyData.lastId = 0;
            setStatus('action-status', '已清空（后续新事件会自动刷新）');
            await fetchStats();
            await refreshEvents();
        } catch (err) {
            setStatus('action-status', '清空失败: ' + err.message);
        }
    }

    async function saveEvents() {
        try {
            await apiGetJson('/api/save');
            setStatus('action-status', '已保存快照到服务器 C:\\RedEdr\\Data\\');
        } catch (err) {
            setStatus('action-status', '保存失败: ' + err.message);
        }
    }

    function bindEvents() {
        const tabs = document.querySelectorAll('.tab');
        for (const t of tabs) {
            t.addEventListener('click', () => switchTab(t.getAttribute('data-tab')));
        }
        el('stat-detection').addEventListener('click', () => switchTab('tab-detections'));
        el('btn-apply-trace').addEventListener('click', applyTraceTargets);
        el('trace').addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') { ev.preventDefault(); applyTraceTargets(); }
        });
        el('btn-refresh').addEventListener('click', () => { fetchStats(); refreshEvents(); });
        el('btn-save').addEventListener('click', saveEvents);
        el('btn-clear').addEventListener('click', clearEvents);
        el('det-text-filter').addEventListener('input', renderDetections);
        el('det-only-unresolved').addEventListener('change', renderDetections);
        el('threat-summary').addEventListener('click', (ev) => {
            const target = ev.target;
            if (target && target.classList && target.classList.contains('btn-filter-threat')) {
                el('det-text-filter').value = target.getAttribute('data-threat') || '';
                renderDetections();
            }
        });
        for (const id of ['ev-type-filter', 'ev-provider-filter', 'ev-pid-filter', 'ev-text-filter']) {
            el(id).addEventListener('input', () => { MyData.page = 0; renderEvents(); });
            el(id).addEventListener('change', () => { MyData.page = 0; renderEvents(); });
        }
        el('btn-ev-reset').addEventListener('click', () => {
            el('ev-type-filter').value = 'all';
            el('ev-provider-filter').value = '';
            el('ev-pid-filter').value = '';
            el('ev-text-filter').value = '';
            MyData.page = 0;
            renderEvents();
        });
        el('btn-prev-page').addEventListener('click', () => { MyData.page -= 1; renderEvents(); });
        el('btn-next-page').addEventListener('click', () => { MyData.page += 1; renderEvents(); });
        el('ev-page-size').addEventListener('change', () => {
            MyData.pageSize = Number(el('ev-page-size').value) || 100;
            MyData.page = 0;
            renderEvents();
        });
        el('btn-refresh-agentlog').addEventListener('click', refreshAgentLog);
    }

    async function initDashboard() {
        bindEvents();
        await Promise.all([fetchStats(), refreshTraceInfo()]);
        await refreshEvents();
        setInterval(() => {
            if (document.hidden) return;
            fetchStats();
            if (MyData.activeTab === 'tab-agentlog') refreshAgentLog();
        }, 2000);
    }

    document.addEventListener('DOMContentLoaded', initDashboard);
}
