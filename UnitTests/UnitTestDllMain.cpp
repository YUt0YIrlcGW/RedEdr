#include <windows.h>
#include "CppUnitTest.h"
#include "../RedEdrDll/dllhelper.h"
#ifdef _DEBUG
#include <crtdbg.h>
#endif

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

static int initCalls;
static int createCalls;
static int closeCalls;

#ifdef _DEBUG
static LONG formatAllocations;
static int __cdecl CountFormatAllocations(int blockType, void*, size_t, int, long, const unsigned char*, int) {
    if (blockType == _NORMAL_BLOCK) {
        InterlockedIncrement(&formatAllocations);
    }
    return TRUE;
}
#endif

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
        // BUG-REDEDR-FORMAT-CRT-01 / TC-REDEDR-FORMAT-CRT-01
        TEST_METHOD(NativeFormattingAvoidsCrtAllocations) {
#ifdef _DEBUG
            char buffer[256];
            formatAllocations = 0;
            _CRT_ALLOC_HOOK previousHook = _CrtSetAllocHook(CountFormatAllocations);
            int written = FormatBuffer(buffer, sizeof(buffer),
                "%s %d %i %u %x %ld %lld %lu %lx %llu %zu %ls %%",
                "abc", -1, -2, 3, 0xab, -4L, -5LL, 6UL, 0xcdUL, 8ULL, (size_t)9, L"wide");
            _CrtSetAllocHook(previousHook);
            Assert::AreEqual(0L, formatAllocations);
            Assert::IsTrue(written > 0);
            Assert::AreEqual("abc -1 -2 3 ab -4 -5 6 cd 8 9 wide %", buffer);
            Assert::AreEqual(-1, FormatBuffer(buffer, 4, "abcdef"));
            Assert::AreEqual(-1, FormatBuffer(buffer, sizeof(buffer), "%q", 1));
#else
            Assert::IsTrue(true);
#endif
        }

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
