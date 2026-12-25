#pragma once

#include <windows.h>
#include <vector>
#include <string>
#include <mutex>
#include <set>
#include <fstream>
#include <utility>

#include "json.hpp"
#include "myprocess.h"


class EventProcessor {
public:
	EventProcessor();
	void init();
	void LogInitialProcessInfo(Process* process);
	void AnalyzeNewEvents(std::vector<std::string> events);
	void SaveToFile();
	std::string GetAllAsJson();
	void WriteEventsAsJson(std::ostream& output);
	std::pair<std::string, std::streamoff> GetJournalSnapshot();
	std::pair<std::string, std::streamoff> GetJournalSnapshot(size_t before_id);
	nlohmann::json GetStats();
	void ResetData();
	void EventStats(nlohmann::json& j);

	int num_kernel = 0;
	int num_etw = 0;
	int num_etwti = 0;
	int num_dll = 0;

	void PrintEvent(nlohmann::json j);
	void AnalyzeEventJson(nlohmann::json& j);
	void AnalyzeEventStr(std::string eventStr);

private:
	void GenerateNewTraceId();
	void AppendToJournal(const nlohmann::json& j);

	int num_detection = 0;
	int num_action = 0;
	int num_action_error = 0;
	int num_engine_detections = 0;
	std::set<std::string> detection_names;
	std::mutex output_mutex;
	std::ofstream journal;
	std::string journal_path;
	size_t journal_records = 0;
	size_t trace_id = 0;
	size_t event_count = 0;
};


DWORD WINAPI EventProcessorThread(LPVOID param);
int InitializeEventProcessor(std::vector<HANDLE>& threads);
void StopEventProcessor();

extern EventProcessor g_EventProcessor;
