#include <windows.h>
#include <dbghelp.h>
#include "CppUnitTest.h"

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "../RedEdrDll/dllhelper.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

BOOL HooksInitialized = TRUE;
extern BOOL IsSymInitialized;

namespace {
    std::atomic<int> activeWalks{ 0 };
    std::atomic<int> maximumWalks{ 0 };
    std::atomic<int> calls{ 0 };
    HANDLE secondWalk = nullptr;
    bool reenter = false;
    std::string nested;

    void RecordEntry() {
        const int active = ++activeWalks;
        int previous = maximumWalks.load();
        while (active > previous && !maximumWalks.compare_exchange_weak(previous, active)) {
        }
    }

    BOOL WINAPI ControlledStackWalk(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
        PREAD_PROCESS_MEMORY_ROUTINE64, PFUNCTION_TABLE_ACCESS_ROUTINE64,
        PGET_MODULE_BASE_ROUTINE64, PTRANSLATE_ADDRESS_ROUTINE64) {
        RecordEntry();
        ++calls;
        if (reenter) {
            if (activeWalks.load() == 1) {
                char buffer[256] = {};
                LogMyStackTrace(buffer, sizeof(buffer));
                nested = buffer;
            }
        }
        else if (calls.load() == 1) {
            WaitForSingleObject(secondWalk, 500);
        }
        else {
            SetEvent(secondWalk);
        }
        --activeWalks;
        return FALSE;
    }

    std::vector<std::string> RunWalks(StackWalk64Function walker, int count) {
        activeWalks = 0;
        maximumWalks = 0;
        calls = 0;
        nested.clear();
        IsSymInitialized = TRUE;
        SetStackWalk64ForTest(walker);
        std::vector<std::thread> threads;
        std::vector<std::string> results(count);
        for (int i = 0; i < count; ++i) {
            threads.emplace_back([&results, i]() {
                char buffer[256] = {};
                LogMyStackTrace(buffer, sizeof(buffer));
                results[i] = buffer;
            });
        }
        for (auto& thread : threads) {
            thread.join();
        }
        return results;
    }
}

namespace UnitTests {
    TEST_CLASS(CallstackTest) {
    public:
        // BUG-SLEEPMASK-REDEDR-HOOK / TC-REDEDR-HOOK-STACK-01
        TEST_METHOD(CallstackSerializesConcurrentDbgHelpCalls) {
            secondWalk = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            Assert::IsNotNull(secondWalk);
            reenter = false;
            const auto results = RunWalks(ControlledStackWalk, 2);
            CloseHandle(secondWalk);
            secondWalk = nullptr;
            Assert::AreEqual(1, maximumWalks.load());
            Assert::AreEqual(2, calls.load());
            for (const auto& result : results) {
                Assert::AreEqual("\"callstack\":[]", result.c_str());
            }
        }

        // BUG-SLEEPMASK-REDEDR-HOOK / TC-REDEDR-HOOK-STACK-02
        TEST_METHOD(CallstackDoesNotReenterDbgHelp) {
            reenter = true;
            const auto results = RunWalks(ControlledStackWalk, 1);
            reenter = false;
            Assert::AreEqual(1, maximumWalks.load());
            Assert::AreEqual(1, calls.load());
            Assert::AreEqual("\"callstack\":[]", nested.c_str());
            Assert::AreEqual("\"callstack\":[]", results[0].c_str());
        }
    };
}
