#include <iostream>
#include <sstream>
#include <vector>
#include <algorithm>
#include <fstream>
#include <stdexcept>

#include "process_resolver.h"
#include "process_query.h"
#include "event_processor.h"
#include "event_aggregator.h"
#include "event_augmenter.h"
#include "utils.h"
#include "config.h"
#include "../Shared/common.h"
#include "logging.h"

/* event_processor.c: Gets new events from EventAggregator and processes them
 *   Keeps stats
 *   Journals all events to disk
 *   Augments events with additional information
 *   Query process for more information
 */


EventProcessor g_EventProcessor;


EventProcessor::EventProcessor() {
    //init();
}

void EventProcessor::init() {
    if (journal.is_open()) {
        journal.close();
    }
    journal_records = 0;
	num_kernel = 0;
	num_etw = 0;
	num_etwti = 0;
	num_dll = 0;
    num_detection = 0;
    num_action = 0;
    num_action_error = 0;
    num_engine_detections = 0;
    detection_names.clear();
    event_count = 0;
    GenerateNewTraceId();
    CreateDirectoryA("C:\\RedEdr", NULL);
    CreateDirectoryA("C:\\RedEdr\\Data", NULL);
    journal_path = "C:\\RedEdr\\Data\\trace_" + get_time_for_file() + "_" + std::to_string(trace_id) + ".events.json.part";
    journal.open(journal_path, std::ios::binary | std::ios::trunc);
    journal.put('[');
    journal.flush();
    if (!journal) {
        throw std::runtime_error("EventProcessor: cannot open event journal: " + journal_path);
    }

    // Add meta data
	nlohmann::json j;
	j["type"] = "meta";
    j["func"] = "init";
	j["event_time"] = get_time();
    j["version"] = REDEDR_VERSION;
	j["trace_id"] = trace_id;

	j["do_etw"] = g_Config.do_etw;
	j["do_etwti"] = g_Config.do_etwti;
	j["do_kernel"] = g_Config.do_kernel;
	j["do_hook"] = g_Config.do_hook;
	j["do_hook_callstack"] = g_Config.do_dllinjection_ucallstack;
	j["do_defendertrace"] = g_Config.do_defendertrace;
	j["do_antimalwareengine"] = g_Config.do_antimalwareengine;
	j["do_defenderop"] = g_Config.do_defenderop;
	    
	j["targets"] = g_Config.targetProcessNames;
    AppendToJournal(j);
}

void EventProcessor::AppendToJournal(const nlohmann::json& j) {
    if (journal_records != 0) {
        journal.put(',');
    }
    journal << j.dump();
    journal.flush();
    if (!journal) {
        throw std::runtime_error("EventProcessor: cannot append event journal: " + journal_path);
    }
    journal_records++;
}


void EventProcessor::LogInitialProcessInfo(Process *process) {
    // Log: Peb Info
    ProcessPebInfoRet processPebInfoRet = process->processPebInfoRet;
    if (!processPebInfoRet.image_path.empty()) {
        try {
            nlohmann::json j;
            j["pid"] = process->id;
            j["type"] = "process_query";
            j["func"] = "peb";
            j["event_time"] = get_time();
            j["id"] = process->id;
            j["parent_pid"] = processPebInfoRet.parent_pid;
            j["image_path"] = processPebInfoRet.image_path;
            j["commandline"] = processPebInfoRet.commandline;
            j["working_dir"] = processPebInfoRet.working_dir;
            j["is_debugged"] = processPebInfoRet.is_debugged;
            j["is_protected_process"] = processPebInfoRet.is_protected_process;
            j["is_protected_process_light"] = processPebInfoRet.is_protected_process_light;
            j["image_base"] = processPebInfoRet.image_base;
            g_EventAggregator.NewEvent(j.dump());
        }
        catch (const std::exception& e) {
            LOG_A(LOG_ERROR, "EventProcessor: Error creating PEB info JSON: %s", e.what());
        }
    }

    // Log: Loaded Modules Info
    try {
        std::vector<ProcessLoadedDll> processLoadedDlls = process->processLoadedDlls;
        if (!processLoadedDlls.empty()) {
            nlohmann::json jDlls;
            jDlls["func"] = "loaded_dll";
            jDlls["type"] = "process_query";
            jDlls["event_time"] = get_time();
            jDlls["pid"] = process->id;
            jDlls["process_name"] = process->processPebInfoRet.image_path;
            jDlls["dlls"] = {};
            for (auto dllEntry : processLoadedDlls) {
                jDlls["dlls"] += {
                    {"addr", dllEntry.dll_base},
                    {"size", dllEntry.size},
                    {"name", dllEntry.name}
                };
            }
            std::string jsonStr = jDlls.dump();
            remove_all_occurrences_case_insensitive(jsonStr, "C:\\\\Windows\\\\system32\\\\");
            g_EventAggregator.NewEvent(jsonStr);
        }
    }
    catch (const std::exception& e) {
        LOG_A(LOG_ERROR, "EventProcessor: Error enumerating modules: %s", e.what());
    }
}


void EventProcessor::AnalyzeEventJson(nlohmann::json& j) {
    std::lock_guard<std::mutex> lock(output_mutex);
    try {
        j["id"] = journal_records;
        j["trace_id"] = trace_id;

        // Sanity checks
        if (!j.contains("type")) {
            LOG_A(LOG_WARNING, "No type? %s", j.dump().c_str());
            return;
        }

        // Cleanup badly labeled
        if (j.contains("etw_provider_name") && j["etw_provider_name"] == "Microsoft-Windows-Kernel-Audit-API-Calls") {
            int etw_event_id = j.value("etw_event_id", -1);
            switch(etw_event_id) {
                case 3:
                    j["event"] = "NtCreateSymbolicLink";
                    break;
                case 4:
                    j["event"] = "PspSetContextThreadInternal";
                    break;
                case 5:
                    j["event"] = "PspLogAuditOpenProcessEvent";
                    break;
                case 6:
                    j["event"] = "PspLogAuditOpenThreadEvent";
                    break;
            }
        }

        // Stats (for UI)
        EventStats(j);

		// Resolve the source process for ETW and injected-DLL events.
        DWORD eventPid = 0;
        if (j.contains("etw_pid") && !j["etw_pid"].is_null()) {
            eventPid = j["etw_pid"].get<DWORD>();
        }
        else if (j["type"] == "dll" && j.contains("pid") && !j["pid"].is_null()) {
            eventPid = j["pid"].get<DWORD>();
        }
        if (eventPid != 0) {
            Process* process = g_ProcessResolver.getObject(eventPid);
            if (process == nullptr) {
                // Should not happen
                LOG_A(LOG_WARNING, "EventProcessor: Failed to get process object for pid %lu", eventPid);
                return;
            }

            // Check if we need to gather the detailed information about the process
            // If yes (not done before), do it and log it
            if (!process->augmented && !process->augmentationUnavailable) {
                process->augmented = process->AugmentInfo();
                if (process->augmented) {
                    LogInitialProcessInfo(process);
                }
            }

            // Augment the JSON Event with memory info
            AugmentEventWithMemAddrInfo(j, process);
            // BUG-REDEDR-CALLSTACK-CACHE-01: the first enumeration can precede DLL loader list insertion.
            if (process->augmented && !process->augmentationUnavailable &&
                HasUnresolvedImageCallstack(j) && process->AugmentInfo()) {
                process->augmented = TRUE;
                AugmentEventWithMemAddrInfo(j, process);
            }
        }

        // Handle process_modules event to update ProcessResolver
        if (j.contains("event") && j["event"] == "process_modules" && j.contains("pid") && j.contains("modules")) {
            DWORD pid = j["pid"];
            Process* process = g_ProcessResolver.getObject(pid);
            if (process) {
                process->processLoadedDlls.clear();
                process->memStatic.ResetData();
                for (const auto& mod : j["modules"]) {
                    ProcessLoadedDll dll;
                    dll.name = mod.value("name", "");
                    dll.dll_base = mod.value("base", (uint64_t)0);
                    dll.size = mod.value("size", (ULONG)0);
                    process->processLoadedDlls.push_back(dll);

                    // Populate memStatic so stack trace addresses can be resolved
                    if (dll.dll_base != 0 && dll.size != 0) {
                        MemoryRegion* memoryRegion = new MemoryRegion(
                            dll.name,
                            dll.dll_base,
                            dll.size,
                            "r-x");
                        process->memStatic.AddMemoryRegion(memoryRegion->addr, memoryRegion);
                    }
                }
                process->augmented = TRUE;
                LOG_A(LOG_INFO, "EventProcessor: Updated ProcessResolver with %zu modules for %s (PID: %lu)", process->processLoadedDlls.size(), process->name.c_str(), pid);
            }
        }

        // Print Event
        PrintEvent(j);

        AppendToJournal(j);
        if (j["type"] != "meta") {
            event_count++;
        }
    }
    catch (const nlohmann::json::exception& e) {
        LOG_A(LOG_ERROR, "JSON error in AnalyzeEventJson: %s", e.what());
    }
    catch (const std::exception& e) {
        LOG_A(LOG_ERROR, "Error in AnalyzeEventJson: %s", e.what());
    }

    return;
}


void EventProcessor::AnalyzeEventStr(std::string eventStr) {
    nlohmann::json j;
    try
    {
        j = nlohmann::json::parse(eventStr);
    }
    catch (const nlohmann::json::exception& e)
    {
        LOG_A(LOG_WARNING, "JSON Parser Exception msg: %s", e.what());
        LOG_A(LOG_WARNING, "JSON Parser Exception event: %s", eventStr.c_str());
        return;
    }

    AnalyzeEventJson(j);
}


void EventProcessor::AnalyzeNewEvents(std::vector<std::string> events) {
    for (std::string& entry : events) {
        AnalyzeEventStr(entry);
    }
}


void EventProcessor::PrintEvent(nlohmann::json j) {
    // Output accordingly
    if (g_Config.hide_full_output) {
        if (event_count >= 100) {
            if (event_count % 100 == 0) {
                std::cout << "O";
            }
        }
        else if (event_count >= 10) {
            if (event_count % 10 == 0) {
                std::cout << "o";
            }
        }
        else {
            std::cout << ".";
        }
    }
    else {
        std::cout << j.dump() << "\n";
    }
}


void EventProcessor::EventStats(nlohmann::json& j) {
    if (!j.contains("type") || !j["type"].is_string()) {
        return;
    }
    const std::string type = j["type"].get<std::string>();
    if (type == "edr_event") {
        if (!j.contains("source") || !j["source"].is_string() || j["source"] != "defender_operational") {
            return;
        }
        int eventId = (j.contains("event_id") && j["event_id"].is_number_integer())
            ? j["event_id"].get<int>() : -1;
        if (eventId == 1116) {
            num_detection += 1;
            if (j.contains("threat_name") && j["threat_name"].is_string()) {
                std::string name = j["threat_name"].get<std::string>();
                if (!name.empty()) {
                    detection_names.insert(name);
                }
            }
        } else if (eventId == 1117) {
            num_action += 1;
        } else if (eventId == 1118 || eventId == 1119) {
            num_action_error += 1;
        }
        return;
    }
    if (type == "kernel") {
        num_kernel += 1;
    }
    else if (type == "dll") {
        num_dll += 1;
    }
    else if (type == "etw") {
        if (j.contains("etw_provider_name") && j["etw_provider_name"].is_string() &&
            j["etw_provider_name"] == "Microsoft-Windows-Threat-Intelligence") {
            num_etwti += 1;
        }
        else {
            num_etw += 1;
        }
        if (j.contains("am_detection_event") && j["am_detection_event"].is_boolean() &&
            j["am_detection_event"].get<bool>()) {
            num_engine_detections += 1;
        }
    }
}


void EventProcessor::ResetData() {
    std::lock_guard<std::mutex> lock(output_mutex);
    init();
}


void EventProcessor::GenerateNewTraceId() {
    trace_id = rand();
}


std::string EventProcessor::GetAllAsJson() {
    std::ostringstream output;
    WriteEventsAsJson(output);
    return output.str();
}

std::pair<std::string, std::streamoff> EventProcessor::GetJournalSnapshot() {
    std::lock_guard<std::mutex> lock(output_mutex);
    journal.flush();
    if (!journal) {
        throw std::runtime_error("EventProcessor: event journal is not writable");
    }
    std::streamoff size = journal.tellp();
    if (size < 0) {
        throw std::runtime_error("EventProcessor: cannot determine event journal size");
    }
    return {journal_path, size};
}

std::pair<std::string, std::streamoff> EventProcessor::GetJournalSnapshot(size_t before_id) {
    std::string path;
    size_t records;
    {
        std::lock_guard<std::mutex> lock(output_mutex);
        journal.flush();
        if (!journal) {
            throw std::runtime_error("EventProcessor: event journal is not writable");
        }
        records = journal_records;
        path = journal_path;
        if (before_id >= records) {
            throw std::out_of_range("EventProcessor: before_id exceeds journal records");
        }
        if (before_id + 1 == records) {
            std::streamoff size = journal.tellp();
            if (size < 0) {
                throw std::runtime_error("EventProcessor: cannot determine event journal size");
            }
            return {path, size};
        }
    }

    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("EventProcessor: cannot read event journal: " + path);
    }
    size_t current = 0;
    size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    std::streamoff offset = 0;
    char buffer[64 * 1024];
    while (input) {
        input.read(buffer, sizeof(buffer));
        std::streamsize count = input.gcount();
        for (std::streamsize index = 0; index < count; index++) {
            char c = buffer[index];
            offset++;
            if (in_string) {
                if (escaped) {
                    escaped = false;
                }
                else if (c == '\\') {
                    escaped = true;
                }
                else if (c == '"') {
                    in_string = false;
                }
                continue;
            }
            if (c == '"') {
                in_string = true;
            }
            else if (c == '{' || c == '[') {
                depth++;
            }
            else if (c == '}' || c == ']') {
                if (depth == 0) {
                    throw std::runtime_error("EventProcessor: invalid journal structure");
                }
                depth--;
                if (depth == 1 && c == '}') {
                    current++;
                    if (current == before_id + 1) {
                        return {path, offset};
                    }
                }
            }
        }
    }
    throw std::out_of_range("EventProcessor: before_id exceeds journal records");
}

void EventProcessor::WriteEventsAsJson(std::ostream& output) {
    auto snapshot = GetJournalSnapshot();
    std::ifstream input(snapshot.first, std::ios::binary);
    if (!input) {
        throw std::runtime_error("EventProcessor: cannot read event journal: " + snapshot.first);
    }
    std::streamoff remaining = snapshot.second;
    char buffer[64 * 1024];
    while (remaining > 0) {
        std::streamsize count = static_cast<std::streamsize>(std::min<std::streamoff>(remaining, sizeof(buffer)));
        input.read(buffer, count);
        if (input.gcount() != count) {
            throw std::runtime_error("EventProcessor: truncated event journal read");
        }
        output.write(buffer, count);
        remaining -= count;
    }
    output.put(']');
    if (!output) {
        throw std::runtime_error("EventProcessor: cannot write event JSON");
    }
}

nlohmann::json EventProcessor::GetStats() {
    std::lock_guard<std::mutex> lock(output_mutex);
    nlohmann::json names = nlohmann::json::array();
    for (const auto& name : detection_names) {
        names.push_back(name);
    }
    return {
        {"events_count", event_count},
        {"last_id", journal_records > 0 ? journal_records - 1 : 0},
        {"num_kernel", num_kernel},
        {"num_etw", num_etw},
        {"num_etwti", num_etwti},
        {"num_dll", num_dll},
        {"num_detection", num_detection},
        {"detection_names", names},
        {"num_action", num_action},
        {"num_action_error", num_action_error},
        {"num_engine_detections", num_engine_detections},
        {"trace_id", trace_id}
    };
}


void EventProcessor::SaveToFile() {
    try {
        std::string filename = "C:\\RedEdr\\Data\\" + get_time_for_file() + ".events.json";
        std::ofstream output(filename, std::ios::binary | std::ios::trunc);
        if (!output) {
            throw std::runtime_error("cannot open destination");
        }
        WriteEventsAsJson(output);
        LOG_A(LOG_INFO, "EventProcessor: Saved events to %s", filename.c_str());
    }
    catch (const std::exception& e) {
        LOG_A(LOG_ERROR, "EventProcessor: Error saving events to file: %s", e.what());
    }
}


// Module functions
HANDLE EventProcessor_thread;
HANDLE hStopEventProcessor = NULL; // signaled to request thread stop


// Thread which retrieves and processes events from EventAggregator
DWORD WINAPI EventProcessorThread(LPVOID param) {
    try {
        size_t arrlen = 0;
        std::unique_lock<std::mutex> lock(g_EventAggregator.analyzer_shutdown_mtx);

        while (true) {
            // Block for new events
            g_EventAggregator.cv.wait(lock, [] { return g_EventAggregator.HasMoreEvents() || g_EventAggregator.done; });
            if (g_EventAggregator.done) {
                break;
            }
            // get em events
            std::vector<std::string> new_entries = g_EventAggregator.GetEvents();

            // process
            g_EventProcessor.AnalyzeNewEvents(new_entries);
        }
    }
    catch (const std::exception& e) {
        LOG_A(LOG_ERROR, "EventProcessorThread: Exception in main loop: %s", e.what());
    }
    catch (...) {
        LOG_A(LOG_ERROR, "EventProcessorThread: Unknown exception in main loop");
    }

    LOG_A(LOG_DEBUG, "!EventProcessor: Thread finished");
    return 0;
}


int InitializeEventProcessor(std::vector<HANDLE>& threads) {
    hStopEventProcessor = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (hStopEventProcessor == NULL) {
        LOG_A(LOG_ERROR, "EventProcessor: Failed to create stop event");
        return 1;
    }
    EventProcessor_thread = CreateThread(NULL, 0, EventProcessorThread, NULL, 0, NULL);
    if (EventProcessor_thread == NULL) {
        LOG_A(LOG_ERROR, "EventProcessor: Failed to create thread for EventProcessor");
        CloseHandle(hStopEventProcessor);
        hStopEventProcessor = NULL;
        return 1;
    }
    LOG_A(LOG_DEBUG, "!EventProcessor: Thread started");

    threads.push_back(EventProcessor_thread);
    return 0;
}


void StopEventProcessor() {
    // Signal stop
    if (hStopEventProcessor != NULL) {
        SetEvent(hStopEventProcessor);
    }

    if (EventProcessor_thread != NULL) {
        g_EventAggregator.Stop();

        if (WaitForSingleObject(EventProcessor_thread, 5000) == WAIT_TIMEOUT) {
            LOG_A(LOG_WARNING, "EventProcessor: Thread did not exit in time, force-terminating");
            TerminateThread(EventProcessor_thread, 1);
        }
        // handle ownership stays with the threads vector; do not close here
    }

    if (hStopEventProcessor != NULL) {
        CloseHandle(hStopEventProcessor);
        hStopEventProcessor = NULL;
    }
}

