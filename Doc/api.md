# RedEdr HTTP API Documentation

This document is AI generated but reviewed.

RedEdr provides a REST API through an embedded HTTP server for interacting with the EDR system. The web server listens on a configurable port and provides both a web UI and programmatic API access.

## Data definition

**Events** can be viewed as a dict (key value pair). It is mostly flat, but can contain arrays or further dicts: 
```

```


## HTTP UI

Provides a easy to use web interface for RedEdr on localhost.

### GET /
Serves the main web UI.
- **Response**: HTML content of the main interface

### GET /static/design.css
Serves the CSS stylesheet.
- **Response**: CSS content for styling

### GET /static/shared.js
Serves the JavaScript file.
- **Response**: JavaScript content for the web interface

### GET /api/stats
Returns system statistics and counters.
- **Response**: JSON object with event counts and statistics
- **Content-Type**: `application/json; charset=UTF-8`
- **Response Fields**:
  - `events_count` - Total number of events
  - `num_kernel` - Number of kernel events
  - `num_etw` - Number of ETW events
  - `num_etwti` - Number of ETW TI events
  - `num_dll` - Number of DLL events
  - `num_detection` - Number of real Windows Defender detection verdicts from local event log `Microsoft-Windows-Windows Defender/Operational` Event ID 1116
  - `detection_names` - Sorted unique `threat_name` values from those 1116 verdicts
  - `num_action` - Number of 1117 remediation action records
  - `num_action_error` - Number of 1118/1119 remediation error records (non-critical / critical action failure)
  - `num_engine_detections` - Number of `Microsoft-Antimalware-Engine` ETW detection-report events (Event IDs 74, 113, 114, flagged with `am_detection_event: true`); engine telemetry layer, reported separately from 1116 verdicts
  - `trace_id` - Current trace session id (changes on reset)
  - `defender_operational` - Health object for the local WinEvt subscription: `{"enabled": true, "ok": true, "last_error": 0, "backfilled": N}`
  - `num_process_cache` - Number of cached processes

### GET /api/save
Saves current events to a file.
- **Response**: Triggers save operation
- **Side Effect**: Events are saved to disk


## Defender local detection events

Enabled by default (`do_defenderop = true`); can be disabled with `--with-defender-events=false`. Uses only the local Windows event log on the host (no SaaS / cloud connectivity). On hosts without the Defender Operational channel, RedEdr keeps running and reports `defender_operational.ok = false` with the Windows error code in `last_error`.

## Enable Tracing and Payload Execution

Used to define what RedEdr will look at, and provides an option
to also execute the malware. Primarily used by Detonator. 


### GET /api/trace/info
Gets the current trace target executable names.
- **Response**: JSON object with current trace targets
- **Content-Type**: `application/json`
- **Response Format**: `{"trace": ["target1", "target2"]}`

### POST /api/trace/start
Sets the process name(s) to be observed.

Request: `application/json`
- `{"trace": ["executable1", "executable2"]}` - Multiple targets
- `{"trace": "executable1"}` or `{"trace": "executable1, executable2"}` - Single string or comma/semicolon-separated string

Response: `application/json`
- **Response**: `{"result": "ok", "trace": ["..."]}` on success
- **Error Responses** (always returns immediately with a JSON `error` field and never mutates targets on invalid input):
  - `400` - Invalid JSON, missing `trace` key, non-string array elements, or empty target list
  - `500` - Failed to apply targets to subsystems

### POST /api/trace/reset
Resets all captured events and system state.
- **Response**: `{"result": "ok"}` (`application/json`)
- **Side Effect**: Clears journal, raw telemetry counters, detection/action counters and generates a new `trace_id`. Subsequent new 1116-1119 events continue to arrive via the live subscription.


## Retrieve Log Results

Actually retrieve the recorded logs of all involved components. 


### GET /api/logs/rededr

Retrieves all captured events from the current session.
Events are things recorded by RedEdr, including ETW events, or DLL hooking events.

Local Windows Defender detection and remediation records are collected directly from the local Windows event log channel `Microsoft-Windows-Windows Defender/Operational` (no cloud access required, independent of the trace target filter). On startup, up to 500 most recent matching 1116-1119 records are backfilled (keeping their original `event_time` FILETIME ticks in UTC), then future events arrive via an `EvtSubscribe` subscription (deduplicated by `record_id`).

These records use `"type": "edr_event"`, `"source": "defender_operational"`, `event_id` (1116, 1117, 1118, 1119), `record_id`, `event_time`, and normalized fields:
`threat_name`, `threat_id`, `severity_id`, `severity_name`, `category_id`, `category_name`, `detection_id` (correlates a 1116 verdict with its 1117-1119 action records), `source_id`, `source_name`, `process_name`, `path`, `action_id`, `action_name` (locale string as logged by Defender), `status_code`, `state`, `error_code`, `error_description`.


Response: `application/json`
- Array of event objects

Response Example:
```json
[
    { 
        "date":"2025-07-20-10-36-24",
        "do_etw":false,
        "do_etwti":false,
        "do_hook":false,
        "do_hook_callstack": true,
        "func":"init",
        "target":"otepad",
        "trace_id":41,
        "type":"meta",
        "version":"0.4"
    }
]
```

### GET /api/logs/agent
Get the logging output of the agent itself (RedEdr and also RedEdrPplService).

Response: `application/json`
- Array of log strings

Response example:
```json
[ 
    "RedEdr 0.4",
    "Config: tracing otepad",
    "Permissions: Enabled PRIVILEGED & DEBUG"
]
```


## Lock Management

If RedEdr is used by multiple users, they can lock RedEdr for their
duration of use. If this is not being done, weird results will happen.

### POST /api/lock/acquire
Acquires a resource lock to prevent concurrent access.
- **Response**: `200 OK` if lock acquired successfully
- **Error Responses**:
  - `409 Conflict` - Resource is already in use
  - `{"status": "error", "message": "Resource is already in use"}`

### POST /api/lock/release
Releases the resource lock.
- **Response**: `200 OK` - Lock released

### GET /api/lock/status
Gets the current lock status.
- **Response**: JSON object with lock state
- **Response Format**: `{"in_use": true/false}`

