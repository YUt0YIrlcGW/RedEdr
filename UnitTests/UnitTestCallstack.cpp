#include <windows.h>
#include <dbghelp.h>
#include "CppUnitTest.h"

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "../RedEdrDll/dllhelper.h"
#include "../Shared/common.h"
#include "process_query.h"
#include "json.hpp"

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

    struct LocalReadState {
        bool readOk = false;
        bool functionTableOk = false;
        bool moduleBaseOk = false;
        bool unwindMatchesOs = false;
        bool dynamicUnwindOk = false;
        bool nonExecutableRejected = false;
    } localReadState;

    BOOL WINAPI CheckLocalReadCallbacks(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
        PREAD_PROCESS_MEMORY_ROUTINE64 readMemory, PFUNCTION_TABLE_ACCESS_ROUTINE64 functionTable,
        PGET_MODULE_BASE_ROUTINE64 moduleBase, PTRANSLATE_ADDRESS_ROUTINE64) {
        const uint64_t expected = 0x123456789abcdef0ULL;
        uint64_t actual = 0;
        DWORD bytes = 0;
        localReadState.readOk = readMemory && readMemory(GetCurrentProcess(),
            reinterpret_cast<DWORD64>(&expected), &actual, sizeof(actual), &bytes) &&
            bytes == sizeof(actual) && actual == expected;
        const auto address = reinterpret_cast<DWORD64>(&CheckLocalReadCallbacks);
        localReadState.functionTableOk = functionTable && functionTable(GetCurrentProcess(), address) != nullptr;
        HMODULE module = nullptr;
        Assert::IsTrue(GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(address), &module));
        localReadState.moduleBaseOk = moduleBase &&
            moduleBase(GetCurrentProcess(), address) == reinterpret_cast<DWORD64>(module);
        const auto entry = static_cast<PRUNTIME_FUNCTION>(functionTable(GetCurrentProcess(), address));
        DWORD64 osBase = 0;
        const auto osEntry = RtlLookupFunctionEntry(address, &osBase, nullptr);
        localReadState.unwindMatchesOs = entry && osEntry && osBase == reinterpret_cast<DWORD64>(module) &&
            entry->BeginAddress == osEntry->BeginAddress && entry->EndAddress == osEntry->EndAddress &&
            entry->UnwindInfoAddress == osEntry->UnwindInfoAddress;

        RUNTIME_FUNCTION dynamicEntry = {};
        dynamicEntry.BeginAddress = 0;
        dynamicEntry.EndAddress = 1;
        dynamicEntry.UnwindInfoAddress = 0;
        BYTE* code = static_cast<BYTE*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
        bool dynamicAdded = false;
        if (code) {
            code[0] = 0xC3;
            dynamicAdded = RtlAddFunctionTable(&dynamicEntry, 1, reinterpret_cast<DWORD64>(code)) != FALSE;
            if (dynamicAdded) {
                const auto dynamic = static_cast<PRUNTIME_FUNCTION>(functionTable(GetCurrentProcess(),
                    reinterpret_cast<DWORD64>(code)));
                localReadState.dynamicUnwindOk = dynamic && dynamic->BeginAddress == 0 && dynamic->EndAddress == 1 &&
                    moduleBase(GetCurrentProcess(), reinterpret_cast<DWORD64>(code)) == reinterpret_cast<DWORD64>(code);
            }
        }
        const auto dataAddress = reinterpret_cast<DWORD64>(&expected);
        localReadState.nonExecutableRejected = functionTable(GetCurrentProcess(), dataAddress) == nullptr &&
            moduleBase(GetCurrentProcess(), dataAddress) == 0;
        if (dynamicAdded) {
            Assert::IsTrue(RtlDeleteFunctionTable(&dynamicEntry) != FALSE);
        }
        if (code) {
            Assert::IsTrue(VirtualFree(code, 0, MEM_RELEASE) != FALSE);
        }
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
        // BUG-REDEDR-CALLSTACK-CRASH-01 / TC-REDEDR-CALLSTACK-CRASH-01
        TEST_METHOD(CallstackUsesOsBacktraceByDefault) {
            IsSymInitialized = TRUE;
            HooksInitialized = TRUE;
            SetStackWalk64ForTest(nullptr);
            struct ResetCapture {
                ~ResetCapture() { SetCaptureStackBackTraceForTest(nullptr); }
            } reset;
            static int calls;
            static USHORT WINAPI Capture(DWORD skip, DWORD count, PVOID* frames, PDWORD hash) {
                calls++;
                Assert::AreEqual(0UL, skip);
                Assert::AreEqual(static_cast<DWORD>(MAX_CALLSTACK_ENTRIES + 1), count);
                Assert::IsNull(hash);
                static char marker[64];
                for (DWORD index = 0; index < 3; ++index) {
                    frames[index] = marker + index * 8;
                }
                return 3;
            }
            calls = 0;
            SetCaptureStackBackTraceForTest(Capture);
            char buffer[8192] = {};
            LogMyStackTrace(buffer, sizeof(buffer));
            Assert::AreEqual(1, calls);
            const auto stack = nlohmann::json::parse("{" + std::string(buffer) + "}");
            Assert::AreEqual(static_cast<size_t>(3), stack["callstack"].size());
        }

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

        // BUG-SLEEPMASK-REDEDR-HOOK / TC-REDEDR-HOOK-STACK-03
        TEST_METHOD(CallstackUsesBoundedLocalReadsAndUnwindQueries) {
            IsSymInitialized = TRUE;
            SetStackWalk64ForTest(CheckLocalReadCallbacks);
            char buffer[256] = {};
            LogMyStackTrace(buffer, sizeof(buffer));
            SetStackWalk64ForTest(nullptr);
            Assert::IsTrue(localReadState.readOk, L"stack reads must be bounded local memory reads");
            Assert::IsTrue(localReadState.functionTableOk, L"unwind data must come from the OS function table");
            Assert::IsTrue(localReadState.moduleBaseOk, L"module bases must come from the loaded module");
            Assert::IsTrue(localReadState.unwindMatchesOs, L"PE unwind entries must match the OS function table");
            Assert::IsTrue(localReadState.dynamicUnwindOk, L"registered dynamic unwind entries must remain discoverable");
            Assert::IsTrue(localReadState.nonExecutableRejected, L"non-executable addresses must not be treated as code");
            Assert::AreEqual("\"callstack\":[]", buffer);
        }

        TEST_METHOD(CallstackCapturesRealFrames) {
            IsSymInitialized = FALSE;
            HooksInitialized = TRUE;
            SetStackWalk64ForTest(nullptr);
            Assert::IsTrue(InitProcessQuery());
            char buffer[8192] = {};
            const size_t written = LogMyStackTrace(buffer, sizeof(buffer));
            Logger::WriteMessage(std::to_string(written).c_str());
            Logger::WriteMessage(buffer);
            const auto stack = nlohmann::json::parse("{" + std::string(buffer) + "}");
            Assert::IsTrue(stack["callstack"].is_array());
            Assert::IsFalse(stack["callstack"].empty());
            Assert::IsTrue(stack["callstack"][0]["addr"].get<uint64_t>() != 0);
            SymCleanup(GetCurrentProcess());
            IsSymInitialized = FALSE;
        }

        // BUG-REDEDR-ALLOC-CALLSTACK-JSON-01 / TC-REDEDR-ALLOC-CALLSTACK-JSON-01
        TEST_METHOD(AllocationEventIsValidJson) {
            IsSymInitialized = TRUE;
            HooksInitialized = TRUE;
            SetStackWalk64ForTest(nullptr);
            Assert::IsTrue(InitProcessQuery());
            PVOID address = reinterpret_cast<PVOID>(0x20000);
            SIZE_T size = 0x4000;
            char buffer[8192] = {};
            const int written = FormatNtAllocateVirtualMemoryEvent(buffer, sizeof(buffer), 1234,
                reinterpret_cast<HANDLE>(-1), &address, 0, &size, MEM_COMMIT, PAGE_READWRITE,
                reinterpret_cast<PVOID>(0x10000), 0x3000, 0);
            Assert::IsTrue(written > 0);
            Logger::WriteMessage(buffer);
            const auto event = nlohmann::json::parse(std::string(buffer, written));
            Assert::AreEqual(std::string("NtAllocateVirtualMemory"), event["func"].get<std::string>());
            Assert::AreEqual(1234, event["time"].get<int>());
            Assert::AreEqual(0x20000ULL, event["addr"].get<uint64_t>());
            Assert::AreEqual(0x10000ULL, event["addr_req"].get<uint64_t>());
            Assert::AreEqual(0x4000ULL, event["size"].get<uint64_t>());
            Assert::AreEqual(0x3000ULL, event["size_req"].get<uint64_t>());
            Assert::AreEqual(0, event["return"].get<int>());
            Assert::IsTrue(event["callstack"].is_array());
            Assert::IsFalse(event["callstack"].empty());
        }

        // BUG-REDEDR-ALLOC-CALLSTACK-01 / TC-REDEDR-ALLOC-CALLSTACK-01
        TEST_METHOD(CallstackReachesApplicationFrames) {
            IsSymInitialized = FALSE;
            HooksInitialized = TRUE;
            SetStackWalk64ForTest(nullptr);
            Assert::IsTrue(InitProcessQuery());
            char buffer[8192] = {};
            const size_t written = LogMyStackTrace(buffer, sizeof(buffer));
            Logger::WriteMessage(std::to_string(written).c_str());
            Logger::WriteMessage(buffer);
            const auto stack = nlohmann::json::parse("{" + std::string(buffer) + "}");
            Assert::IsTrue(stack["callstack"].is_array());
            Assert::IsTrue(stack["callstack"].size() >= 12,
                L"Must retain enough frames to reach application code beyond the hook internals");
            SymCleanup(GetCurrentProcess());
            IsSymInitialized = FALSE;
        }
    };
}
