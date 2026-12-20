#include "CppUnitTest.h"

#define REDEDR_PROCESS_TARGET_TEST
#include "../RedEdrDriver/process_target.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace UnitTests {
    TEST_CLASS(ProcessTargetTest) {
    public:
        // BUG-REDEDR-TARGET-CACHE / TC-REDEDR-TARGET-CACHE-01
        TEST_METHOD(ReusedPidStartsWithEmptyInjectionState) {
            PROCESS_INFO process = {};
            process.ProcessId = reinterpret_cast<HANDLE>(42);
            wcscpy_s(process.name, L"C:\\Windows\\Temp\\cs45_p2p_release.exe");
            process.injected = 1;
            HANDLE tracePid = nullptr;

            PrepareProcessForCreation(&process, L"cs45_p2p_release.exe", &tracePid);

            Assert::AreEqual(1, process.observe);
            Assert::AreEqual(0L, static_cast<LONG>(process.injected));
            Assert::AreEqual(reinterpret_cast<HANDLE>(42), tracePid);
        }

        // BUG-REDEDR-TARGET-CACHE / TC-REDEDR-TARGET-CACHE-02
        TEST_METHOD(TargetRefreshClearsPreviousObservation) {
            PROCESS_INFO process = {};
            wcscpy_s(process.name, L"C:\\Windows\\Temp\\cs45_p2p_debug.exe");
            process.observe = 1;
            process.injected = 1;

            RefreshProcessTarget(&process, L"cs45_p2p_release.exe");

            Assert::AreEqual(0, process.observe);
            Assert::AreEqual(1L, static_cast<LONG>(process.injected));
        }

        // BUG-REDEDR-TARGET-CACHE / TC-REDEDR-TARGET-CACHE-03
        TEST_METHOD(TargetRefreshKeepsExistingInjection) {
            PROCESS_INFO process = {};
            wcscpy_s(process.name, L"C:\\Windows\\Temp\\cs45_p2p_release.exe");
            process.observe = 1;
            process.injected = 1;

            RefreshProcessTarget(&process, L"cs45_p2p_release.exe");

            Assert::AreEqual(1, process.observe);
            Assert::AreEqual(1L, static_cast<LONG>(process.injected));
        }
    };
}
