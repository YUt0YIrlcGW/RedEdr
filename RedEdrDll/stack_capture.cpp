#include "dllhelper.h"
#include "../Shared/common.h"
#include "logging.h"
#include "process_query.h"
#include <atomic>
#include <cstring>
#ifdef _UNITTEST
#include <mutex>
#endif

namespace {
constexpr DWORD CAPTURE_STACK_BYTES = 32768;
constexpr char CAPTURE_PLACEHOLDER[] = "\"callstack\":[]";

struct StackCapture {
    StackCapture* next;
    DWORD threadId;
    CONTEXT context;
    DWORD64 stackBase;
    DWORD stackSize;
    BYTE stack[CAPTURE_STACK_BYTES];
    char event[DATA_BUFFER_SIZE];
#ifdef _DEBUG
    DWORD64 guard;
#endif
};

#ifdef _DEBUG
constexpr DWORD64 CAPTURE_GUARD = 0xC454A5ED5AFE1234ULL;
void ValidateCapture(StackCapture* capture, const char* phase) {
    if (!capture || capture->guard != CAPTURE_GUARD) {
        LOG_A(LOG_ERROR, "Capture ownership check failed: %s", phase);
    }
}
#else
#define ValidateCapture(capture, phase) ((void)0)
#endif

std::atomic<DWORD> CaptureGuards[64] = {};
#ifdef _DEBUG
std::atomic<StackCapture*> LiveCaptures[256] = {};

void RegisterCapture(StackCapture* capture) {
    for (auto& slot : LiveCaptures) {
        StackCapture* expected = nullptr;
        if (slot.compare_exchange_strong(expected, capture)) {
            return;
        }
    }
    LOG_A(LOG_ERROR, "Capture allocation registry is full");
}

void ReleaseCapture(StackCapture* capture, const char* phase) {
    for (auto& slot : LiveCaptures) {
        StackCapture* expected = capture;
        if (slot.compare_exchange_strong(expected, nullptr)) {
            HeapFree(GetProcessHeap(), 0, capture);
            return;
        }
    }
    LOG_A(LOG_ERROR, "Capture released without ownership: %s", phase);
    HeapFree(GetProcessHeap(), 0, capture);
}
#else
#define RegisterCapture(capture) ((void)0)
#define ReleaseCapture(capture, phase) HeapFree(GetProcessHeap(), 0, capture)
#endif

SRWLOCK CaptureQueueLock = SRWLOCK_INIT;
StackCapture* CapturePending = nullptr;
StackCapture* CaptureReady = nullptr;
StackCapture* CaptureReadyTail = nullptr;
StackCapture* CaptureWalking = nullptr;
DWORD CaptureWalkerThreadId = 0;
HANDLE CaptureReadyEvent = nullptr;
#ifdef _UNITTEST
StackWalk64Function StackWalkerForTest = nullptr;
std::mutex StackWalkerTestMutex;
#endif

BOOL IsStackCapturing(DWORD threadId) {
    for (const auto& guard : CaptureGuards) {
        if (guard.load(std::memory_order_acquire) == threadId) {
            return TRUE;
        }
    }
    return FALSE;
}

BOOL EnterStackWalk() {
    const DWORD threadId = GetCurrentThreadId();
    if (IsStackCapturing(threadId)) {
        return FALSE;
    }
    for (auto& guard : CaptureGuards) {
        DWORD expected = 0;
        if (guard.compare_exchange_strong(expected, threadId, std::memory_order_acq_rel)) {
            return TRUE;
        }
    }
    return FALSE;
}

void ExitStackWalk() {
    const DWORD threadId = GetCurrentThreadId();
    for (auto& guard : CaptureGuards) {
        DWORD expected = threadId;
        guard.compare_exchange_strong(expected, 0, std::memory_order_release);
    }
}

BOOL AppendText(char* buffer, size_t size, size_t* used, const char* text) {
    return FormatAppend(buffer, size, used, text, strlen(text));
}

size_t AppendEmptyStack(char* buffer, size_t size) {
    size_t used = 0;
    return AppendText(buffer, size, &used, CAPTURE_PLACEHOLDER) ? strlen(CAPTURE_PLACEHOLDER) : 0;
}

BOOL WINAPI ReadStackMemory(HANDLE process, DWORD64 address, PVOID buffer, DWORD size, LPDWORD bytesRead) {
    if (bytesRead) {
        *bytesRead = 0;
    }
    if (!buffer && size != 0) {
        return FALSE;
    }
    if (size == 0) {
        return TRUE;
    }
    if (process == GetCurrentProcess() && CaptureWalking && CaptureWalkerThreadId == GetCurrentThreadId() &&
        address >= CaptureWalking->stackBase) {
        const DWORD64 offset = address - CaptureWalking->stackBase;
        if (offset <= CaptureWalking->stackSize && size <= CaptureWalking->stackSize - offset) {
            memcpy(buffer, CaptureWalking->stack + offset, size);
            if (bytesRead) {
                *bytesRead = size;
            }
            return TRUE;
        }
    }
    if (process != GetCurrentProcess()) {
        SIZE_T read = 0;
        const BOOL result = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &read);
        if (bytesRead) {
            *bytesRead = static_cast<DWORD>(read);
        }
        return result;
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return FALSE;
    }
    const uintptr_t offset = static_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    if (offset > mbi.RegionSize || size > mbi.RegionSize - offset) {
        return FALSE;
    }
    __try {
        memcpy(buffer, reinterpret_cast<const void*>(static_cast<uintptr_t>(address)), size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
    if (bytesRead) {
        *bytesRead = size;
    }
    return TRUE;
}

DWORD64 WINAPI GetStackModuleBase(HANDLE process, DWORD64 address) {
    if (process != GetCurrentProcess()) {
        return 0;
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return 0;
    }
    if (mbi.Type == MEM_IMAGE) {
        return reinterpret_cast<DWORD64>(mbi.AllocationBase);
    }
    const DWORD protect = mbi.Protect & 0xFF;
    if (protect != PAGE_EXECUTE && protect != PAGE_EXECUTE_READ &&
        protect != PAGE_EXECUTE_READWRITE && protect != PAGE_EXECUTE_WRITECOPY) {
        return 0;
    }
    DWORD64 imageBase = 0;
    return RtlLookupFunctionEntry(address, &imageBase, nullptr) ? imageBase : 0;
}

PVOID WINAPI GetStackFunctionTable(HANDLE process, DWORD64 address) {
    if (process != GetCurrentProcess()) {
        return nullptr;
    }
    DWORD64 imageBase = 0;
    return reinterpret_cast<PVOID>(RtlLookupFunctionEntry(address, &imageBase, nullptr));
}

BOOL MapCaptureAddress(StackCapture* capture, DWORD64 original, DWORD64* mapped) {
    if (!capture || original < capture->stackBase) {
        return FALSE;
    }
    const DWORD64 offset = original - capture->stackBase;
    if (offset > capture->stackSize) {
        return FALSE;
    }
    *mapped = reinterpret_cast<DWORD64>(capture->stack + offset);
    return TRUE;
}

BOOL RestoreCaptureAddress(StackCapture* capture, DWORD64 mapped, DWORD64* original, BOOL optional) {
    const DWORD64 start = reinterpret_cast<DWORD64>(capture->stack);
    if (mapped < start || mapped > start + capture->stackSize) {
        return optional;
    }
    *original = capture->stackBase + (mapped - start);
    return TRUE;
}

BOOL UnwindNextFrame(HANDLE process, CONTEXT* context) {
    if (!context || !context->Rip) {
        return FALSE;
    }
    const DWORD64 previousRip = context->Rip;
    const DWORD64 previousRsp = context->Rsp;
    const DWORD64 imageBase = GetStackModuleBase(process, previousRip);
    PRUNTIME_FUNCTION entry = static_cast<PRUNTIME_FUNCTION>(GetStackFunctionTable(process, previousRip));
    if (entry && imageBase) {
        PVOID handlerData = nullptr;
        DWORD64 establisherFrame = 0;
        DWORD64 mappedRsp = 0;
        DWORD64 mappedRbp = 0;
        if (!MapCaptureAddress(CaptureWalking, previousRsp, &mappedRsp)) {
            return FALSE;
        }
        const BOOL mapRbp = MapCaptureAddress(CaptureWalking, context->Rbp, &mappedRbp);
        context->Rsp = mappedRsp;
        if (mapRbp) {
            context->Rbp = mappedRbp;
        }
        BOOL unwound = TRUE;
        __try {
            RtlVirtualUnwind(0, imageBase, previousRip, entry, context, &handlerData, &establisherFrame, nullptr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            unwound = FALSE;
        }
        if (!RestoreCaptureAddress(CaptureWalking, context->Rsp, &context->Rsp, FALSE)) {
            return FALSE;
        }
        if (mapRbp && !RestoreCaptureAddress(CaptureWalking, context->Rbp, &context->Rbp, TRUE)) {
            return FALSE;
        }
        if (!unwound) {
            return FALSE;
        }
    }
    else {
        DWORD64 returnAddress = 0;
        if (!ReadStackMemory(process, context->Rsp, &returnAddress, sizeof(returnAddress), nullptr)) {
            return FALSE;
        }
        context->Rip = returnAddress;
        context->Rsp += sizeof(returnAddress);
    }
    return context->Rip && context->Rsp >= previousRsp &&
        (context->Rip != previousRip || context->Rsp != previousRsp);
}

size_t WriteStackCapture(StackCapture* capture, char* buffer, size_t size) {
    if (!capture || !buffer || size < 16) {
        return 0;
    }
    if (!EnterStackWalk()) {
        return AppendEmptyStack(buffer, size);
    }
    struct Exit {
        ~Exit() { ExitStackWalk(); }
    } exit;
    CONTEXT context = capture->context;
    HANDLE process = GetCurrentProcess();
    size_t used = 0;
    if (!AppendText(buffer, size, &used, "\"callstack\":[")) {
        return 0;
    }
    int frames = 0;
    while (frames <= MAX_CALLSTACK_ENTRIES && UnwindNextFrame(process, &context)) {
        ProcessAddrInfoRet info = ProcessAddrInfo(process, (PVOID)context.Rip);
        size_t remaining = size - used;
        char* destination = buffer + used;
        const int written = FormatBuffer(destination, remaining,
            "%s{\"idx\":%i,\"addr\":%llu,\"page_addr\":%llu,\"size\":%zu,\"state\":%lu,\"protect\":\"%s\",\"type\":\"%s\"}",
            frames ? "," : "", frames, (unsigned long long)context.Rip,
            (unsigned long long)(UINT_PTR)info.base_addr, info.region_size, info.state,
            info.protectStr.c_str(), info.typeStr.c_str());
        if (written < 0 || static_cast<size_t>(written) >= remaining) {
            LOG_A(LOG_ERROR, "Snapshot frame formatting failed: written=%d used=%zu size=%zu", written, used, size);
            return 0;
        }
        used += static_cast<size_t>(written);
        ++frames;
    }
    if (!AppendText(buffer, size, &used, "]")) {
        return 0;
    }
    return used;
}

DWORD CaptureSnapshotBytes(DWORD64 address) {
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return 0;
    }
    const uintptr_t offset = static_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    if (offset > mbi.RegionSize) {
        return 0;
    }
    const SIZE_T available = mbi.RegionSize - offset;
    return static_cast<DWORD>(available < CAPTURE_STACK_BYTES ? available : CAPTURE_STACK_BYTES);
}

StackCapture* CreateCapture() {
    StackCapture* capture = static_cast<StackCapture*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(StackCapture)));
    if (!capture) {
        return nullptr;
    }
    RegisterCapture(capture);
    capture->threadId = GetCurrentThreadId();
#ifdef _DEBUG
    capture->guard = CAPTURE_GUARD;
#endif
    RtlCaptureContext(&capture->context);
    capture->stackBase = capture->context.Rsp;
    const DWORD snapshotBytes = CaptureSnapshotBytes(capture->stackBase);
    if (!snapshotBytes || !ReadStackMemory(GetCurrentProcess(), capture->stackBase, capture->stack,
        snapshotBytes, &capture->stackSize)) {
        LOG_A(LOG_ERROR, "Could not capture the current stack snapshot");
        ReleaseCapture(capture, "snapshot-read");
        return nullptr;
    }
    return capture;
}

void QueueCapture(StackCapture* capture) {
    AcquireSRWLockExclusive(&CaptureQueueLock);
    capture->next = CapturePending;
    CapturePending = capture;
    ReleaseSRWLockExclusive(&CaptureQueueLock);
}

DWORD WINAPI StackCaptureWorker(LPVOID) {
    for (;;) {
        AcquireSRWLockExclusive(&CaptureQueueLock);
        StackCapture* capture = CaptureReady;
        if (capture) {
            CaptureReady = capture->next;
            if (!CaptureReady) {
                CaptureReadyTail = nullptr;
            }
        }
        else {
            ResetEvent(CaptureReadyEvent);
        }
        ReleaseSRWLockExclusive(&CaptureQueueLock);
        if (!capture) {
            WaitForSingleObject(CaptureReadyEvent, INFINITE);
            continue;
        }
        char callstack[DATA_BUFFER_SIZE] = "";
        CaptureWalking = capture;
        CaptureWalkerThreadId = GetCurrentThreadId();
        ValidateCapture(capture, "before-unwind");
        const size_t written = WriteStackCapture(capture, callstack, sizeof(callstack));
        ValidateCapture(capture, "after-unwind");
        CaptureWalking = nullptr;
        CaptureWalkerThreadId = 0;
        if (!written) {
            LOG_A(LOG_WARNING, "Could not format deferred stack capture");
        }
        char* placeholder = written ? strstr(capture->event, CAPTURE_PLACEHOLDER) : nullptr;
        if (placeholder) {
            char event[DATA_BUFFER_SIZE] = "";
            size_t used = placeholder - capture->event;
            memcpy(event, capture->event, used);
            const char* suffix = placeholder + strlen(CAPTURE_PLACEHOLDER);
            if (AppendText(event, sizeof(event), &used, callstack) &&
                AppendText(event, sizeof(event), &used, suffix)) {
                SendDllPipe(event);
            }
            else {
                SendDllPipe(capture->event);
            }
        }
        else {
            SendDllPipe(capture->event);
        }
        ValidateCapture(capture, "before-free");
        ReleaseCapture(capture, "worker");
    }
}
}

BOOL StartStackCaptureWorker() {
    if (CaptureReadyEvent) {
        return TRUE;
    }
    CaptureReadyEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!CaptureReadyEvent) {
        return FALSE;
    }
    HANDLE thread = CreateThread(nullptr, 0, StackCaptureWorker, nullptr, 0, nullptr);
    if (!thread) {
        CloseHandle(CaptureReadyEvent);
        CaptureReadyEvent = nullptr;
        return FALSE;
    }
    CloseHandle(thread);
    return TRUE;
}

BOOL StackCaptureSend(const char* buffer) {
    if (!buffer || IsStackCapturing(GetCurrentThreadId())) {
        return FALSE;
    }
    AcquireSRWLockExclusive(&CaptureQueueLock);
    StackCapture** link = &CapturePending;
    while (*link && (*link)->threadId != GetCurrentThreadId()) {
        link = &(*link)->next;
    }
    StackCapture* capture = *link;
    if (capture) {
        ValidateCapture(capture, "before-queue");
        *link = capture->next;
    }
    if (capture && CaptureReadyEvent) {
        strncpy_s(capture->event, buffer, _TRUNCATE);
        capture->next = nullptr;
        if (CaptureReadyTail) {
            CaptureReadyTail->next = capture;
        }
        else {
            CaptureReady = capture;
        }
        CaptureReadyTail = capture;
        SetEvent(CaptureReadyEvent);
    }
    else if (capture) {
        ReleaseCapture(capture, "send-without-worker");
        capture = nullptr;
    }
    ReleaseSRWLockExclusive(&CaptureQueueLock);
    return capture != nullptr;
}

size_t LogMyStackTrace(char* buf, size_t buf_size) {
    if (!buf || buf_size < 16) {
        return 0;
    }
#ifdef _UNITTEST
    if (!EnterStackWalk()) {
        return AppendEmptyStack(buf, buf_size);
    }
    struct Exit {
        ~Exit() { ExitStackWalk(); }
    } exit;
    std::unique_lock<std::mutex> mockLock;
    if (StackWalkerForTest) {
        mockLock = std::unique_lock<std::mutex>(StackWalkerTestMutex);
    }
    HANDLE process = GetCurrentProcess();
    PVOID frames[MAX_CALLSTACK_ENTRIES + 1] = {};
    USHORT captured = 0;
#ifdef _UNITTEST
    if (StackWalkerForTest) {
        CONTEXT context;
        STACKFRAME64 stackFrame = {};
        RtlCaptureContext(&context);
        stackFrame.AddrPC.Offset = context.Rip;
        stackFrame.AddrFrame.Offset = context.Rbp;
        stackFrame.AddrStack.Offset = context.Rsp;
        stackFrame.AddrPC.Mode = AddrModeFlat;
        stackFrame.AddrFrame.Mode = AddrModeFlat;
        stackFrame.AddrStack.Mode = AddrModeFlat;
        while (StackWalkerForTest(IMAGE_FILE_MACHINE_AMD64, process, GetCurrentThread(), &stackFrame, &context,
            ReadStackMemory, GetStackFunctionTable, GetStackModuleBase, NULL)) {
            if (captured >= MAX_CALLSTACK_ENTRIES + 1) {
                break;
            }
            frames[captured++] = (PVOID)stackFrame.AddrPC.Offset;
        }
    }
    else
#endif
    {
        captured = CaptureStackBackTrace(0, MAX_CALLSTACK_ENTRIES + 1, frames, NULL);
    }
    size_t used = 0;
    if (!AppendText(buf, buf_size, &used, "\"callstack\":[")) {
        return 0;
    }
    for (USHORT n = 0; n < captured; ++n) {
        const DWORD64 address = (DWORD64)(UINT_PTR)frames[n];
        ProcessAddrInfoRet info = ProcessAddrInfo(process, (PVOID)address);
        char* destination = buf + used;
        const size_t remaining = buf_size - used;
        const int written = FormatBuffer(destination, remaining,
            "%s{\"idx\":%i,\"addr\":%llu,\"page_addr\":%llu,\"size\":%zu,\"state\":%lu,\"protect\":\"%s\",\"type\":\"%s\"}",
            n ? "," : "", n, address, (unsigned long long)(UINT_PTR)info.base_addr,
            info.region_size, info.state, info.protectStr.c_str(), info.typeStr.c_str());
        if (written < 0 || static_cast<size_t>(written) >= remaining) {
            return 0;
        }
        used += static_cast<size_t>(written);
    }
    return AppendText(buf, buf_size, &used, "]") ? used : 0;
#else
    if (!EnterStackWalk()) {
        return AppendEmptyStack(buf, buf_size);
    }
    struct Exit {
        ~Exit() { ExitStackWalk(); }
    } exit;
    StackCapture* capture = CreateCapture();
    if (!capture) {
        return 0;
    }
    const size_t written = AppendEmptyStack(buf, buf_size);
    if (!written) {
        ReleaseCapture(capture, "append");
        return 0;
    }
    QueueCapture(capture);
    return written;
#endif
}

#ifdef _UNITTEST
void SetStackWalk64ForTest(StackWalk64Function walker) {
    StackWalkerForTest = walker;
}

void* CreateCaptureForTest() {
    return CreateCapture();
}

void ReleaseCaptureForTest(void* capture) {
    ReleaseCapture(static_cast<StackCapture*>(capture), "test");
}

size_t CaptureSnapshotForTest(char* buffer, size_t size) {
    StackCapture* capture = CreateCapture();
    if (!capture) {
        return 0;
    }
    CaptureWalking = capture;
    CaptureWalkerThreadId = GetCurrentThreadId();
    const size_t written = WriteStackCapture(capture, buffer, size);
    CaptureWalking = nullptr;
    CaptureWalkerThreadId = 0;
    ReleaseCapture(capture, "test");
    return written;
}
#endif
