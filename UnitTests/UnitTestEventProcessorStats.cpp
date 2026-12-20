#include "CppUnitTest.h"

#include "event_aggregator.h"
#include "event_processor.h"
#include "json.hpp"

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
    };
}
