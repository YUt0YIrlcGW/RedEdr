#include <windows.h>
#include <winevt.h>

#include <algorithm>
#include <atomic>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

#include "defenderopreader.h"
#include "defenderop.h"
#include "event_aggregator.h"
#include "logging.h"
#include "config.h"

#pragma comment(lib, "wevtapi.lib")

namespace {

const wchar_t* const kDefenderChannel = L"Microsoft-Windows-Windows Defender/Operational";
const wchar_t* const kDefenderQuery = L"*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)]]";
const size_t kBackfillMaxRecords = 500;
const size_t kDedupCapacity = 8192;

HANDLE g_hStopEvent = NULL;
HANDLE g_hReadyEvent = NULL;
HANDLE g_hThread = NULL;

EVT_HANDLE g_hSubscription = NULL;
EVT_HANDLE g_hRenderContext = NULL;

std::atomic<bool> g_subOk{false};
std::atomic<bool> g_initDone{false};
std::atomic<DWORD> g_lastError{0};
std::atomic<int> g_backfilled{0};

std::mutex g_dedupMutex;
std::unordered_set<unsigned long long> g_seenIds;
std::deque<unsigned long long> g_seenOrder;

bool TryMarkEmitted(uint64_t recordId) {
    if (recordId == 0) {
        return true;
    }
    std::lock_guard<std::mutex> lock(g_dedupMutex);
    if (g_seenIds.find(recordId) != g_seenIds.end()) {
        return false;
    }
    g_seenIds.insert(recordId);
    g_seenOrder.push_back(recordId);
    while (g_seenOrder.size() > kDedupCapacity) {
        unsigned long long oldest = g_seenOrder.front();
        g_seenOrder.pop_front();
        g_seenIds.erase(oldest);
    }
    return true;
}

bool RenderDefenderRecord(EVT_HANDLE hEvent, nlohmann::json& outRecord) {
    if (hEvent == NULL || g_hRenderContext == NULL) {
        return false;
    }
    DWORD bufferSize = 0;
    DWORD valueCount = 0;
    if (EvtRender(g_hRenderContext, hEvent, EvtRenderEventValues, 0, NULL, &bufferSize, &valueCount)) {
        return false;
    }
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bufferSize == 0) {
        return false;
    }

    std::vector<EVT_VARIANT> storage((bufferSize + sizeof(EVT_VARIANT) - 1) / sizeof(EVT_VARIANT));
    if (!EvtRender(g_hRenderContext, hEvent, EvtRenderEventValues, static_cast<DWORD>(bufferSize),
                   storage.data(), &bufferSize, &valueCount)) {
        return false;
    }

    std::vector<EVT_VARIANT> values(static_cast<size_t>(kDefFieldCount));
    size_t copyCount = (valueCount < static_cast<DWORD>(kDefFieldCount)) ? valueCount : static_cast<size_t>(kDefFieldCount);
    for (size_t i = 0; i < copyCount; ++i) {
        values[i] = storage[i];
    }

    nlohmann::json fields = MapDefenderVariantsToFields(values);
    outRecord = BuildDefenderOperationalRecord(fields);
    return true;
}

void EmitLiveEvent(EVT_HANDLE hEvent) {
    nlohmann::json rec;
    if (!RenderDefenderRecord(hEvent, rec)) {
        return;
    }
    uint64_t recordId = 0;
    if (rec.contains("record_id") && rec["record_id"].is_number_unsigned()) {
        recordId = rec["record_id"].get<uint64_t>();
    }
    if (!TryMarkEmitted(recordId)) {
        return;
    }
    g_EventAggregator.NewEvent(rec.dump());
}

DWORD WINAPI DefenderSubscriptionCallback(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID context, EVT_HANDLE userData) {
    UNREFERENCED_PARAMETER(context);
    try {
        if (action == EvtSubscribeActionDeliver) {
            EmitLiveEvent(userData);
        } else if (action == EvtSubscribeActionError) {
            DWORD err = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(userData));
            g_lastError.store(err);
            LOG_A(LOG_WARNING, "DefenderOp: subscription error code %lu", err);
        }
    } catch (const std::exception& e) {
        LOG_A(LOG_ERROR, "DefenderOp: subscription callback exception: %s", e.what());
    } catch (...) {
        LOG_A(LOG_ERROR, "DefenderOp: subscription callback unknown exception");
    }
    return ERROR_SUCCESS;
}

void BackfillRecentEvents() {
    EVT_HANDLE hQuery = EvtQuery(NULL, kDefenderChannel, kDefenderQuery,
        EvtQueryChannelPath | EvtQueryTolerateQueryErrors | EvtQueryReverseDirection);
    if (hQuery == NULL) {
        LOG_A(LOG_WARNING, "DefenderOp: backfill query failed with error %lu", GetLastError());
        return;
    }

    std::vector<nlohmann::json> records;
    EVT_HANDLE batch[32];
    bool done = false;
    while (!done && records.size() < kBackfillMaxRecords) {
        DWORD returned = 0;
        if (!EvtNext(hQuery, 32, batch, 1000, 0, &returned)) {
            DWORD err = GetLastError();
            if (err != ERROR_NO_MORE_ITEMS) {
                LOG_A(LOG_WARNING, "DefenderOp: EvtNext backfill stopped with error %lu", err);
            }
            break;
        }
        for (DWORD i = 0; i < returned; ++i) {
            if (records.size() < kBackfillMaxRecords) {
                nlohmann::json rec;
                if (RenderDefenderRecord(batch[i], rec)) {
                    records.push_back(rec);
                }
            }
            EvtClose(batch[i]);
            batch[i] = NULL;
        }
        if (returned < 32) {
            done = true;
        }
    }
    EvtClose(hQuery);

    std::sort(records.begin(), records.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
        uint64_t ra = (a.contains("record_id") && a["record_id"].is_number_unsigned()) ? a["record_id"].get<uint64_t>() : 0;
        uint64_t rb = (b.contains("record_id") && b["record_id"].is_number_unsigned()) ? b["record_id"].get<uint64_t>() : 0;
        return ra < rb;
    });

    int emitted = 0;
    for (const auto& rec : records) {
        uint64_t recordId = (rec.contains("record_id") && rec["record_id"].is_number_unsigned())
            ? rec["record_id"].get<uint64_t>() : 0;
        if (TryMarkEmitted(recordId)) {
            g_EventAggregator.NewEvent(rec.dump());
            ++emitted;
        }
    }
    g_backfilled.store(emitted);
}

DWORD WINAPI DefenderOpReaderThread(LPVOID param) {
    UNREFERENCED_PARAMETER(param);
    std::vector<std::wstring> xpaths = GetDefenderRenderXPaths();
    std::vector<LPCWSTR> rawPaths;
    for (const auto& xp : xpaths) {
        rawPaths.push_back(xp.c_str());
    }

    EVT_HANDLE hContext = EvtCreateRenderContext(static_cast<DWORD>(rawPaths.size()), rawPaths.data(), EvtRenderContextValues);
    if (hContext == NULL) {
        DWORD err = GetLastError();
        g_lastError.store(err);
        LOG_A(LOG_ERROR, "DefenderOp: EvtCreateRenderContext failed with error %lu", err);
        g_initDone.store(true);
        if (g_hReadyEvent != NULL) SetEvent(g_hReadyEvent);
        return 1;
    }

    g_hRenderContext = hContext;

    EVT_HANDLE hSub = EvtSubscribe(NULL, NULL, kDefenderChannel, kDefenderQuery, NULL, NULL,
        DefenderSubscriptionCallback, EvtSubscribeToFutureEvents);
    if (hSub == NULL) {
        DWORD err = GetLastError();
        g_lastError.store(err);
        LOG_A(LOG_ERROR, "DefenderOp: EvtSubscribe failed with error %lu", err);
        g_hRenderContext = NULL;
        EvtClose(hContext);
        g_initDone.store(true);
        if (g_hReadyEvent != NULL) SetEvent(g_hReadyEvent);
        return 1;
    }

    g_hSubscription = hSub;

    BackfillRecentEvents();

    g_subOk.store(true);
    g_initDone.store(true);
    LOG_A(LOG_INFO, "DefenderOp: subscribed to %ls, backfilled %d records", kDefenderChannel, g_backfilled.load());
    if (g_hReadyEvent != NULL) SetEvent(g_hReadyEvent);

    if (g_hStopEvent != NULL) {
        WaitForSingleObject(g_hStopEvent, INFINITE);
    }

    if (g_hSubscription != NULL) {
        // EvtClose waits for in-flight subscription callbacks to return before we free the render context.
        EvtClose(g_hSubscription);
        g_hSubscription = NULL;
    }
    g_hRenderContext = NULL;
    EvtClose(hContext);
    LOG_A(LOG_INFO, "DefenderOp: reader thread exiting");
    return 0;
}

} // namespace

BOOL DefenderOpReaderInit(std::vector<HANDLE>& threads) {
    g_hStopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    g_hReadyEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (g_hStopEvent == NULL || g_hReadyEvent == NULL) {
        LOG_A(LOG_ERROR, "DefenderOp: failed to create sync events");
        if (g_hStopEvent != NULL) { CloseHandle(g_hStopEvent); g_hStopEvent = NULL; }
        if (g_hReadyEvent != NULL) { CloseHandle(g_hReadyEvent); g_hReadyEvent = NULL; }
        return FALSE;
    }

    HANDLE thread = CreateThread(NULL, 0, DefenderOpReaderThread, NULL, 0, NULL);
    if (thread == NULL) {
        LOG_A(LOG_ERROR, "DefenderOp: failed to create reader thread");
        CloseHandle(g_hStopEvent); g_hStopEvent = NULL;
        CloseHandle(g_hReadyEvent); g_hReadyEvent = NULL;
        return FALSE;
    }
    g_hThread = thread;
    threads.push_back(thread);

    DWORD waitRes = WaitForSingleObject(g_hReadyEvent, 20000);
    if (waitRes != WAIT_OBJECT_0 || !g_subOk.load()) {
        LOG_A(LOG_WARNING, "DefenderOp: reader init did not become ready (last_error=%lu)", g_lastError.load());
        return FALSE;
    }
    return TRUE;
}

void DefenderOpReaderShutdown() {
    if (g_hStopEvent != NULL) {
        SetEvent(g_hStopEvent);
    }

    if (g_hThread != NULL) {
        if (WaitForSingleObject(g_hThread, 10000) == WAIT_TIMEOUT) {
            LOG_A(LOG_WARNING, "DefenderOp: thread did not exit in time");
        }
        g_hThread = NULL; // Thread handle itself is owned and closed via the ManagerStart threads vector.
    }
    g_subOk.store(false);

    if (g_hStopEvent != NULL) { CloseHandle(g_hStopEvent); g_hStopEvent = NULL; }
    if (g_hReadyEvent != NULL) { CloseHandle(g_hReadyEvent); g_hReadyEvent = NULL; }
}

nlohmann::json GetDefenderOpStatus() {
    return {
        {"enabled", g_Config.do_defenderop},
        {"ok", g_subOk.load()},
        {"last_error", static_cast<uint32_t>(g_lastError.load())},
        {"backfilled", g_backfilled.load()}
    };
}
