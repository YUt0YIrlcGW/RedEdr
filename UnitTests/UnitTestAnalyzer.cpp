//#include "pch.h"
#include <windows.h>
#include "CppUnitTest.h"

#include "event_processor.h"
#include "event_augmenter.h"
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

        // BUG-REDEDR-CALLSTACK-CACHE-01 / TC-REDEDR-CALLSTACK-CACHE-01
        TEST_METHOD(DllEventRefreshesIncompleteImageCache)
        {
            struct ResetCache {
                ~ResetCache() { g_ProcessResolver.ResetData(); }
            } resetCache;
            g_EventProcessor.ResetData();
            g_ProcessResolver.ResetData();
            Process* process = g_ProcessResolver.getObject(GetCurrentProcessId());
            Assert::IsNotNull(process);
            process->processLoadedDlls.clear();
            process->memStatic.ResetData();
            process->augmented = TRUE;

            HMODULE module = GetModuleHandle(L"kernel32.dll");
            Assert::IsNotNull(module);
            nlohmann::json event;
            event["type"] = "dll";
            event["func"] = "NtProtectVirtualMemory";
            event["pid"] = GetCurrentProcessId();
            event["callstack"] = nlohmann::json::array({{
                {"addr", reinterpret_cast<uint64_t>(module) + 0x1123},
                {"type", "IMAGE"}
            }});
            g_EventProcessor.AnalyzeEventJson(event);

            const auto& frame = event["callstack"][0];
            Assert::IsTrue(frame.contains("addr_info"));
            std::string symbol = frame["addr_info"].get<std::string>();
            Assert::IsFalse(symbol.empty());
            Assert::AreNotEqual("NOT_IMAGE", symbol.c_str());
            event["callstack"][0]["type"] = "PRIVATE";
            event["callstack"][0]["addr_info"] = "NOT_IMAGE";
            Assert::IsFalse(HasUnresolvedImageCallstack(event));
        }

        // BUG-024: a target change must discover a process created after the initial cache.
        TEST_METHOD(RefreshTargetsIncludesProcessCreatedAfterInitialPopulation)
        {
            const auto previousTargets = g_ProcessResolver.GetTargetNames();
            struct ResetTargets {
                const std::vector<std::string>& targets;
                ~ResetTargets() {
                    g_ProcessResolver.ResetData();
                    g_ProcessResolver.SetTargetNames(targets);
                }
            } resetTargets{ previousTargets };

            g_ProcessResolver.ResetData();
            g_ProcessResolver.SetTargetNames({ "not-the-new-target.exe" });
            Assert::IsTrue(g_ProcessResolver.PopulateAllProcesses());

            STARTUPINFOA startup{};
            startup.cb = sizeof(startup);
            PROCESS_INFORMATION process{};
            std::string command = "cmd.exe /c ping -n 10 127.0.0.1";
            Assert::IsTrue(CreateProcessA(nullptr, command.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process));
            struct ChildProcess {
                PROCESS_INFORMATION& process;
                ~ChildProcess() {
                    if (process.hProcess) {
                        TerminateProcess(process.hProcess, 0);
                        CloseHandle(process.hProcess);
                    }
                    if (process.hThread) {
                        CloseHandle(process.hThread);
                    }
                }
            } child{ process };

            g_ProcessResolver.SetTargetNames({ "cmd.exe" });
            g_ProcessResolver.RefreshTargetMatching();

            Assert::IsTrue(g_ProcessResolver.containsObject(process.dwProcessId));
            Process* target = g_ProcessResolver.getObject(process.dwProcessId);
            Assert::IsNotNull(target);
            Assert::IsTrue(target->observe);
        }

    };
}
