#include <windows.h>
#include "CppUnitTest.h"
#include "../RedEdrDll/dllhelper.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

static int initCalls;
static int createCalls;
static int closeCalls;

DWORD WINAPI InitHooksThread(LPVOID) {
    ++initCalls;
    return 0;
}

static HANDLE WINAPI CountCreateThread(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD) {
    ++createCalls;
    return reinterpret_cast<HANDLE>(0x1234);
}

static BOOL WINAPI CountCloseHandle(HANDLE) {
    ++closeCalls;
    return TRUE;
}

namespace UnitTests {
    TEST_CLASS(DllMainTest) {
    public:
        // BUG-REDEDR-CRT-STARTUP-01 / TC-REDEDR-CRT-STARTUP-01
        TEST_METHOD(ProcessAttachDoesNotInitializeInline) {
            initCalls = 0;
            createCalls = 0;
            closeCalls = 0;
            struct ResetCallbacks {
                ~ResetCallbacks() { SetThreadCreationCallbacksForTest(nullptr, nullptr); }
            } reset;
            SetThreadCreationCallbacksForTest(CountCreateThread, CountCloseHandle);
            Assert::IsTrue(InitializeHooksOnProcessAttach());
            Assert::AreEqual(1, createCalls);
            Assert::AreEqual(0, initCalls);
            Assert::AreEqual(1, closeCalls);
        }
    };
}
