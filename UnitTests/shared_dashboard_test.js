'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const redDir = path.join(__dirname, '..', 'RedEdr');
const html = fs.readFileSync(path.join(redDir, 'index.html'), 'utf8');
const jsSource = fs.readFileSync(path.join(redDir, 'shared.js'), 'utf8');

// BUG-REDEDR-WEB-UI-01: every literal getElementById target must exist in index.html.
const missingIds = [];
const idRe = /getElementById\(\s*(['"])([^'"]+)\1\s*\)/g;
let match;
while ((match = idRe.exec(jsSource)) !== null) {
    const id = match[2];
    if (!html.includes(`id="${id}"`) && !html.includes(`id='${id}'`)) {
        missingIds.push(id);
    }
}
assert.deepStrictEqual(Array.from(new Set(missingIds)), [], 'shared.js references element IDs missing from index.html');

const tabRe = /data-tab\s*=\s*(['"])([^'"]+)\1/g;
const missingTabPanels = [];
while ((match = tabRe.exec(html)) !== null) {
    const panelId = match[2];
    if (!html.includes(`id="${panelId}"`) && !html.includes(`id='${panelId}'`)) {
        missingTabPanels.push(panelId);
    }
}
assert.deepStrictEqual(missingTabPanels, [], 'data-tab targets must exist in index.html');

// Requiring shared.js in Node must be side-effect free (no DOM access at module scope).
const ui = require(path.join(redDir, 'shared.js'));
assert(ui && typeof ui.parseTraceInput === 'function', 'shared.js must export parseTraceInput');
assert(typeof ui.buildDetectionView === 'function', 'shared.js must export buildDetectionView');
assert(typeof ui.filterEvents === 'function', 'shared.js must export filterEvents');

assert.deepStrictEqual(ui.parseTraceInput('cs45direct.exe, PING.EXE'), ['cs45direct.exe', 'PING.EXE']);
assert.deepStrictEqual(ui.parseTraceInput('  agent.exe  '), ['agent.exe']);
assert.deepStrictEqual(ui.parseTraceInput(''), []);
assert.deepStrictEqual(ui.parseTraceInput(null), []);

const fixture = [
    { type: 'meta', func: 'init' },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1116, record_id: 101,
        event_time: 1000, threat_name: 'Virus:DOS/EICAR_Test_File', threat_id: 2147519003,
        severity_id: 5, severity_name: '严重', category_id: 42, category_name: '病毒',
        detection_id: '{A1}', path: 'file:_C:\\Temp\\a.com', process_name: 'C:\\Windows\\powershell.exe',
        source_id: 3, source_name: '实时保护', action_id: 9, error_code: '0x00000000'
    },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1117, record_id: 102,
        event_time: 1100, threat_name: 'Virus:DOS/EICAR_Test_File', detection_id: '{A1}',
        action_id: 2, action_name: '隔离', error_code: '0x00000000', status_code: 3, state: 2
    },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1116, record_id: 103,
        event_time: 1200, threat_name: 'Virus:DOS/EICAR_Test_File', detection_id: '{C3}',
        path: 'file:_C:\\Temp\\c.com', process_name: 'powershell.exe', action_id: 9, error_code: '0x00000000'
    },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1118, record_id: 104,
        event_time: 1300, threat_name: 'Virus:DOS/EICAR_Test_File', detection_id: '{C3}',
        action_id: 2, action_name: '隔离', error_code: '0x80070005', status_code: 5
    },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1116, record_id: 105,
        event_time: 1400, threat_name: 'Behavior:Win32/Other', detection_id: '{B2}',
        path: 'CmdLine:_foo', process_name: 'cmd.exe', action_id: 9, error_code: '0x00000000'
    },
    {
        type: 'edr_event', source: 'defender_operational', event_id: 1117, record_id: 106,
        event_time: 1500, threat_name: 'Virus:Other/Orphan', detection_id: '{ORPHAN}',
        action_id: 3, action_name: '删除', error_code: '0x00000000'
    },
    {
        type: 'etw', etw_provider_name: 'Microsoft-Antimalware-Engine', etw_event_id: 113,
        am_detection_event: true, pid: 4242, etw_pid: 3964, threat_name: 'Behavior:Win32/EngineOnly'
    },
    { type: 'kernel', func: 'thread_create', pid: 4242 },
    { type: 'etw', etw_provider_name: 'Microsoft-Windows-Kernel-Network', etw_event_id: 42, pid: 4242 }
];

const view = ui.buildDetectionView(fixture);
assert.strictEqual(view.totals.detections, 3, 'only 1116 verdicts count as detections');
assert.strictEqual(view.totals.actions, 2, 'totals.actions counts 1117 input records');
assert.strictEqual(view.totals.actionErrors, 1, 'totals.actionErrors counts 1118/1119 input records');
assert.strictEqual(view.totals.engineDetections, 1, 'engine detections counted separately');
assert.strictEqual(view.engineDetections.length, 1);
assert.strictEqual(view.orphanActions.length, 1, 'unmatched 1117 goes to orphanActions');

const byId = {};
for (const d of view.detections) byId[d.detectionId] = d;
assert.strictEqual(byId['{A1}'].status, 'action_applied');
assert.strictEqual(byId['{A1}'].actions.length, 1);
assert.strictEqual(byId['{A1}'].actions[0].action_name, '隔离');
assert.strictEqual(byId['{C3}'].status, 'action_failed');
assert.strictEqual(byId['{B2}'].status, 'no_action_recorded');
assert.deepStrictEqual(view.detections.map(d => d.detectionId), ['{B2}', '{C3}', '{A1}'], 'sorted newest event_time first');

const eicarSummary = view.threatSummary.find(s => s.threatName === 'Virus:DOS/EICAR_Test_File');
assert(eicarSummary && eicarSummary.count === 2, 'threat summary aggregates 1116 counts by threat name');

assert.strictEqual(ui.filterEvents(fixture, { type: 'edr_event' }).length, 6, 'type filter matches edr_event');
assert.strictEqual(ui.filterEvents(fixture, { type: 'all' }).length, fixture.length);
assert.strictEqual(ui.filterEvents(fixture, { type: 'etw', provider: 'Microsoft-Antimalware-Engine' }).length, 1);
assert.strictEqual(ui.filterEvents(fixture, { pid: '4242' }).length, 3, 'pid filter matches pid across sources');
assert.strictEqual(ui.filterEvents(fixture, { text: 'eicar' }).length, 4, 'text filter is case-insensitive');

console.log('shared_dashboard_test.js: ALL CHECKS PASSED');
