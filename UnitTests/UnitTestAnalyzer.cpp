//#include "pch.h"
#include <windows.h>
#include "CppUnitTest.h"

#include "event_processor.h"
#include "process_resolver.h"
#include "utils.h"
#include "json.hpp"
#include "logging.h"


using namespace Microsoft::VisualStudio::CppUnitTestFramework;


namespace UnitTests
{
    TEST_CLASS(AnalyzerTest)
    {
    public:
        TEST_METHOD(Test1)
        {
        }

        // BUG-REDEDR-CALLSTACK-DETAIL
        TEST_METHOD(DllEventPidAugmentsCallstack)
        {
            struct ResetCache {
                ~ResetCache() { g_ProcessResolver.ResetData(); }
            } resetCache;
            g_EventProcessor.ResetData();
            g_ProcessResolver.ResetData();
            Process* process = g_ProcessResolver.getObject(GetCurrentProcessId());
            Assert::IsNotNull(process);

            const uint64_t moduleBase = 0x140000000;
            process->memStatic.AddMemoryRegion(moduleBase,
                new MemoryRegion("ntdll.dll:.text", moduleBase, 0x2000, "R-X"));
            process->augmented = TRUE;

            nlohmann::json event;
            event["type"] = "dll";
            event["func"] = "NtProtectVirtualMemory";
            event["pid"] = GetCurrentProcessId();
            event["callstack"] = nlohmann::json::array({{{"addr", moduleBase + 0x123}}});
            g_EventProcessor.AnalyzeEventJson(event);

            const auto& frame = event["callstack"][0];
            Assert::IsTrue(frame.contains("addr_info"));
            std::string symbol = frame["addr_info"].get<std::string>();
            Assert::AreEqual("ntdll.dll:.text", symbol.c_str());
        }

    };
}
