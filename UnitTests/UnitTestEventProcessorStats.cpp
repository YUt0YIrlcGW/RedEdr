#include "CppUnitTest.h"

#include "event_aggregator.h"
#include "event_processor.h"
#include "json.hpp"
#include "config.h"
#include "antimalware_match.h"
#include "trace_targets.h"
#include "defenderop.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace UnitTests
{
    TEST_CLASS(EventProcessorStatsTest)
    {
    public:
        TEST_METHOD(BugRededrStatsUsesProcessedEvents) {
            g_EventAggregator.ResetData();
            EventProcessor processor;
            processor.init();
            g_EventAggregator.NewEvent(R"({"type":"kernel"})");

            Assert::AreEqual(1u, g_EventAggregator.GetCount());
            nlohmann::json before = processor.GetStats();
            Assert::AreEqual(0, before["events_count"].get<int>());

            processor.AnalyzeNewEvents(g_EventAggregator.GetEvents());
            nlohmann::json after = processor.GetStats();
            nlohmann::json events = nlohmann::json::parse(processor.GetAllAsJson());
            size_t processed = 0;
            for (const auto& event : events) {
                if (event["type"] != "meta") {
                    processed++;
                }
            }
            Assert::AreEqual(1, after["events_count"].get<int>());
            Assert::AreEqual(1, after["num_kernel"].get<int>());
            Assert::AreEqual(processed, after["events_count"].get<size_t>());
            g_EventAggregator.ResetData();
        }

        TEST_METHOD(BugRededrStatsExcludesMetadata) {
            EventProcessor processor;
            processor.init();
            nlohmann::json metadata = {{"type", "meta"}, {"event", "ppl_start"}};
            processor.AnalyzeEventJson(metadata);
            Assert::AreEqual(0, processor.GetStats()["events_count"].get<int>());
            Assert::AreEqual(1, processor.GetStats()["last_id"].get<int>());
            Assert::AreEqual(1, metadata["id"].get<int>());
            nlohmann::json event = {{"type", "kernel"}, {"detail", "},{ \"not_json\": true}"}};
            processor.AnalyzeEventJson(event);
            Assert::AreEqual(1, processor.GetStats()["events_count"].get<int>());
            Assert::AreEqual(2, processor.GetStats()["last_id"].get<int>());
            Assert::AreEqual(2, event["id"].get<int>());
            auto initial = processor.GetJournalSnapshot(0);
            auto before_kernel = processor.GetJournalSnapshot(1);
            auto current = processor.GetJournalSnapshot(2);
            Assert::IsTrue(initial.second < before_kernel.second);
            Assert::IsTrue(before_kernel.second < current.second);
            Assert::AreEqual(static_cast<size_t>(3), nlohmann::json::parse(processor.GetAllAsJson()).size());
        }

        // BUG-REDEDR-DETECTION-STATS-01 / TC-REDEDR-DETECTION-STATS-01
        TEST_METHOD(BugRededrStatsCountsDefenderDetections) {
            EventProcessor processor;
            processor.init();
            processor.AnalyzeNewEvents({
                // Real Defender Operational 1116 detection verdicts (produced by the WinEvt reader)
                R"({"type":"edr_event","source":"defender_operational","event_id":1116,"threat_name":"Virus:DOS/EICAR_Test_File","detection_id":"{D-1}"})",
                R"({"type":"edr_event","source":"defender_operational","event_id":1116,"threat_name":"Behavior:Win32/LsassCodeInjector.A","detection_id":"{D-2}"})",
                R"({"type":"edr_event","source":"defender_operational","event_id":1116,"threat_name":"Virus:DOS/EICAR_Test_File","detection_id":"{D-3}"})",
                // Matching 1117 action records plus one 1118 remediation error
                R"({"type":"edr_event","source":"defender_operational","event_id":1117,"threat_name":"Virus:DOS/EICAR_Test_File","detection_id":"{D-1}","action_id":2})",
                R"({"type":"edr_event","source":"defender_operational","event_id":1117,"threat_name":"Behavior:Win32/LsassCodeInjector.A","detection_id":"{D-2}","action_id":3})",
                R"({"type":"edr_event","source":"defender_operational","event_id":1118,"threat_name":"Virus:DOS/EICAR_Test_File","detection_id":"{D-3}","action_id":2})",
                // Engine-level ETW detection telemetry (reported separately from 1116 verdicts)
                R"({"type":"etw","etw_provider_name":"Microsoft-Antimalware-Engine","etw_event_id":113,"am_detection_event":true,"threat_name":"Behavior:Win32/Test"})",
                R"({"type":"etw","etw_provider_name":"Microsoft-Antimalware-Engine","etw_event_id":74,"am_detection_event":true,"threatname":"Trojan:Win32/Test"})",
                // Non-detection AM engine ETW event and an ETW-TI event
                R"({"type":"etw","etw_provider_name":"Microsoft-Antimalware-Engine","etw_event_id":26,"event":"Behavior Monitoring BmProcessTerminate"})",
                R"({"type":"etw","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_event_id":14,"event":"THREATINT_WRITEVM_REMOTE"})"
            });
            auto stats = processor.GetStats();
            Assert::IsTrue(stats.contains("num_detection") && stats.contains("detection_names") &&
                stats.contains("num_action") && stats.contains("num_action_error") &&
                stats.contains("num_engine_detections"),
                L"defender detection, action and engine counters must be present");
            Assert::AreEqual(10, stats.value("events_count", -1));
            Assert::AreEqual(3, stats.value("num_detection", -1));
            Assert::AreEqual(2, stats.value("num_action", -1));
            Assert::AreEqual(1, stats.value("num_action_error", -1));
            Assert::AreEqual(2, stats.value("num_engine_detections", -1));
            Assert::AreEqual(3, stats.value("num_etw", -1));
            Assert::AreEqual(1, stats.value("num_etwti", -1));
            Assert::AreEqual(static_cast<size_t>(2), stats["detection_names"].size());
            Assert::AreEqual("Behavior:Win32/LsassCodeInjector.A", stats["detection_names"][0].get<std::string>().c_str());
            Assert::AreEqual("Virus:DOS/EICAR_Test_File", stats["detection_names"][1].get<std::string>().c_str());
            processor.ResetData();
            auto resetStats = processor.GetStats();
            Assert::AreEqual(0, resetStats.value("num_detection", -1));
            Assert::AreEqual(0, resetStats.value("num_action", -1));
            Assert::AreEqual(0, resetStats.value("num_action_error", -1));
            Assert::AreEqual(0, resetStats.value("num_engine_detections", -1));
            Assert::IsTrue(resetStats["detection_names"].empty());
        }

        // BUG-REDEDR-ANTIMALWARE-FILTER-01 / TC-REDEDR-ANTIMALWARE-FILTER-01
        TEST_METHOD(BugRededrAntimalwareFilterKeepsTargets) {
            const std::vector<std::string> targets = { "agent.exe" };
            auto isObserved = [](DWORD pid) { return pid == 4242; };

            nlohmann::json hasPid = nlohmann::json::parse(
                R"({"etw_event_id":26,"pid":"unsupported","filename":"C:\\Temp\\agent.exe"})");
            Assert::IsTrue(ShouldEmitAntimalwareEvent(hasPid, targets, isObserved),
                L"non-numeric pid field must not abort matching by filename");

            nlohmann::json actorPid = nlohmann::json::parse(
                R"({"etw_event_id":5,"pid":3964,"targetprocessid":4242,"filename":"C:\\Temp\\other.exe"})");
            Assert::IsTrue(ShouldEmitAntimalwareEvent(actorPid, targets, isObserved),
                L"targetprocessid must still be checked when actor pid is not observed");

            nlohmann::json processIdOnly = nlohmann::json::parse(
                R"({"etw_event_id":74,"processid":4242,"threatname":"Trojan:Win32/Test","realpath":"C:\\Temp\\sample.bin"})");
            Assert::IsTrue(ShouldEmitAntimalwareEvent(processIdOnly, targets, isObserved),
                L"Sense threat report (event 74) must match its processid field");

            nlohmann::json detectionNoPid = nlohmann::json::parse(
                R"({"etw_event_id":113,"detectionname":"Behavior:Win32/Test","filename":"C:\\Temp\\agent.exe"})");
            Assert::IsTrue(ShouldEmitAntimalwareEvent(detectionNoPid, targets, isObserved),
                L"detection event must match target filename without treating threat name as filename");

            nlohmann::json unrelated = nlohmann::json::parse(
                R"({"etw_event_id":26,"pid":3964,"filename":"C:\\Temp\\other.exe"})");
            Assert::IsFalse(ShouldEmitAntimalwareEvent(unrelated, targets, isObserved),
                L"unrelated process events must remain filtered out");

            Assert::IsTrue(IsAntimalwareDetectionEventId(74));
            Assert::IsTrue(IsAntimalwareDetectionEventId(113));
            Assert::IsTrue(IsAntimalwareDetectionEventId(114));
            Assert::IsFalse(IsAntimalwareDetectionEventId(26));
            Assert::AreEqual(std::string("Trojan:Win32/Test"),
                AntimalwareEventThreatName(processIdOnly).get<std::string>());
        }

        // BUG-REDEDR-TRACE-API-400-01 / TC-REDEDR-TRACE-API-400-01
        TEST_METHOD(BugRededrTraceTargetsParser) {
            std::vector<std::string> out;
            std::string err;

            Assert::IsTrue(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":["a.exe","b.exe"]})"), out, err));
            Assert::AreEqual(static_cast<size_t>(2), out.size());
            Assert::AreEqual(std::string("a.exe"), out[0]);

            Assert::IsTrue(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":"agent.exe"})"), out, err));
            Assert::AreEqual(static_cast<size_t>(1), out.size());
            Assert::AreEqual(std::string("agent.exe"), out[0]);

            Assert::IsTrue(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":" a.exe , b.exe "})"), out, err));
            Assert::AreEqual(static_cast<size_t>(2), out.size());
            Assert::AreEqual(std::string("b.exe"), out[1]);

            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":123})"), out, err));
            Assert::IsTrue(out.empty());
            Assert::IsFalse(err.empty());
            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":[1]})"), out, err));
            Assert::IsTrue(out.empty());
            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":[]})"), out, err));
            Assert::IsTrue(out.empty());
            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json::parse(R"({"trace":[" "]})"), out, err));
            Assert::IsTrue(out.empty());
            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json::parse(R"({})"), out, err));
            Assert::IsFalse(ParseTraceTargetsJson(nlohmann::json(), out, err));
        }

        // Feature: deterministic WinEvt EVT_VARIANT mapping for Defender Operational 1116-1119
        TEST_METHOD(BugRededrDefenderVariantMapping) {
            std::vector<EVT_VARIANT> values(static_cast<size_t>(kDefFieldCount));
            auto setStr = [&values](int idx, LPCWSTR text) {
                values[idx].Type = EvtVarTypeString;
                values[idx].StringVal = const_cast<LPWSTR>(text);
            };
            auto setU32 = [&values](int idx, ULONG num) {
                values[idx].Type = EvtVarTypeUInt32;
                values[idx].UInt32Val = num;
            };

            setU32(kDefEventId, 1116);
            values[kDefRecordId].Type = EvtVarTypeUInt64;
            values[kDefRecordId].UInt64Val = 999;
            values[kDefEventTime].Type = EvtVarTypeFileTime;
            values[kDefEventTime].FileTimeVal.QuadPart = 134426269283991611ULL;
            setStr(kDefThreatName, L"Virus:DOS/EICAR_Test_File");
            setStr(kDefDetectionId, L"{D3B3291E-24C1-4392-879F-B9477B0C498A}");
            setStr(kDefProcessName, L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
            setStr(kDefPath, L"file:_C:\\LabSubj\\eicar_ctrl.com");
            setStr(kDefSeverityName, L"\u4e25\u91cd");
            setStr(kDefActionName, L"\u9694\u79bb");
            setU32(kDefSeverityId, 5);
            setU32(kDefCategoryId, 42);
            setU32(kDefActionId, 2);

            nlohmann::json fields = MapDefenderVariantsToFields(values);
            nlohmann::json rec = BuildDefenderOperationalRecord(fields);
            Assert::AreEqual(std::string("edr_event"), rec["type"].get<std::string>());
            Assert::AreEqual(std::string("defender_operational"), rec["source"].get<std::string>());
            Assert::AreEqual(1116, rec["event_id"].get<int>());
            Assert::AreEqual(static_cast<uint64_t>(999), rec["record_id"].get<uint64_t>());
            Assert::AreEqual(static_cast<uint64_t>(134426269283991611ULL), rec["event_time"].get<uint64_t>());
            Assert::IsFalse(rec.contains("etw_pid"));
            Assert::AreEqual(2u, rec["action_id"].get<uint32_t>());
            std::string expectedActionUtf8 = "\xE9\x9A\x94\xE7\xA6\xBB";
            Assert::AreEqual(expectedActionUtf8, rec["action_name"].get<std::string>());

            EventProcessor processor;
            processor.init();
            processor.AnalyzeEventJson(rec);
            auto stats = processor.GetStats();
            Assert::AreEqual(1, stats.value("num_detection", -1));
            Assert::AreEqual(0, stats.value("num_action", -1));
            Assert::AreEqual(static_cast<size_t>(1), stats["detection_names"].size());

            EVT_VARIANT nullVal = {};
            nullVal.Type = EvtVarTypeNull;
            Assert::IsTrue(VariantToJsonScalar(nullVal).is_null());
        }
        TEST_METHOD(BugRededrJournalRetainsLargeHistory) {
            bool old_hide_full_output = g_Config.hide_full_output;
            g_Config.hide_full_output = true;
            EventProcessor processor;
            processor.init();
            for (int index = 0; index < 1024; index++) {
                nlohmann::json event = {{"type", "kernel"}, {"index", index}, {"detail", std::string(1024, 'x')}};
                processor.AnalyzeEventJson(event);
            }
            auto snapshot = processor.GetJournalSnapshot();
            Assert::AreEqual(1024, processor.GetStats()["events_count"].get<int>());
            Assert::IsTrue(snapshot.second > 1024 * 1024);
            nlohmann::json events = nlohmann::json::parse(processor.GetAllAsJson());
            Assert::AreEqual(static_cast<size_t>(1025), events.size());
            processor.ResetData();
            Assert::AreEqual(0, processor.GetStats()["events_count"].get<int>());
            Assert::AreEqual(static_cast<size_t>(1), nlohmann::json::parse(processor.GetAllAsJson()).size());
            std::ifstream previous(snapshot.first, std::ios::binary);
            Assert::IsTrue(previous.good());
            g_Config.hide_full_output = old_hide_full_output;
        }
    };
}
