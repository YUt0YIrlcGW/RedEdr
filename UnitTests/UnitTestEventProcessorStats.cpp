#include "CppUnitTest.h"

#include "event_aggregator.h"
#include "event_processor.h"
#include "json.hpp"
#include "config.h"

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
                R"({"type":1,"event":"Behavior Monitoring BmDetection","name":"Behavior:Win32/RemoteThreadCreateSystemRID"})",
                R"({"type":1,"event":"Behavior Monitoring BmDetection","name":"Behavior:Win32/PassTheHash"})",
                R"({"type":1,"event":"Behavior Monitoring BmDetection","name":"Behavior:Win32/LsassCodeInjector.A"})",
                R"({"type":1,"event":"Behavior Monitoring BmDetection","name":"Behavior:Win32/MimiTrigger.SA"})",
                R"({"type":1,"event":"Behavior Monitoring BmDetection","name":"Behavior:Win32/PassTheHash"})",
                R"({"type":"etw","etw_provider_name":"Microsoft-Antimalware-Engine","event":"Behavior Monitoring BmInternal"})"
            });
            const auto stats = processor.GetStats();
            Assert::IsTrue(stats.contains("num_detection") && stats.contains("detection_names"),
                L"behavior detection count and names must be present");
            Assert::AreEqual(6, stats["events_count"].get<int>());
            Assert::AreEqual(5, stats["num_detection"].get<int>());
            Assert::AreEqual(1, stats["num_etw"].get<int>());
            Assert::AreEqual(static_cast<size_t>(4), stats["detection_names"].size());
            Assert::AreEqual("Behavior:Win32/LsassCodeInjector.A", stats["detection_names"][0].get<std::string>().c_str());
            Assert::AreEqual("Behavior:Win32/MimiTrigger.SA", stats["detection_names"][1].get<std::string>().c_str());
            Assert::AreEqual("Behavior:Win32/PassTheHash", stats["detection_names"][2].get<std::string>().c_str());
            Assert::AreEqual("Behavior:Win32/RemoteThreadCreateSystemRID", stats["detection_names"][3].get<std::string>().c_str());
            processor.ResetData();
            Assert::AreEqual(0, processor.GetStats()["num_detection"].get<int>());
            Assert::IsTrue(processor.GetStats()["detection_names"].empty());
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
