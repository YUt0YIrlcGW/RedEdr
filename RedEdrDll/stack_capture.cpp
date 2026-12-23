#include "dllhelper.h"
#include "../Shared/common.h"
#include "logging.h"
#include "process_query.h"
#include <atomic>
#include <cstring>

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
};

std::atomic<DWORD> StackWalkOwner{ 0 };
SRWLOCK CaptureQueueLock = SRWLOCK_INIT;
StackCapture* CapturePending = nullptr;
StackCapture* CaptureReady = nullptr;
StackCapture* CaptureReadyTail = nullptr;
StackCapture* CaptureWalking = nullptr;
DWORD CaptureWalkerThreadId = 0;
HANDLE CaptureReadyEvent = nullptr;
#ifdef _UNITTEST
StackWalk64Function StackWalkerForTest = nullptr;
#endif

BOOL EnterStackWalk() {
    const DWORD threadId = GetCurrentThreadId();
    for (;;) {
        DWORD expected = 0;
        if (StackWalkOwner.compare_exchange_weak(expected, threadId, std::memory_order_acquire)) {
            return TRUE;
        }
        if (expected == threadId) {
            return FALSE;
        }
        expected = 0;
        Sleep(0);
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
    const DWORD64 imageBase = GetStackModuleBase(process, address);
    if (!imageBase) {
        return nullptr;
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return nullptr;
    }
    if (mbi.Type != MEM_IMAGE) {
        DWORD64 dynamicBase = 0;
        return reinterpret_cast<PVOID>(RtlLookupFunctionEntry(address, &dynamicBase, nullptr));
    }
    IMAGE_DOS_HEADER dos = {};
    if (!ReadStackMemory(process, imageBase, &dos, sizeof(dos), nullptr) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 1024 * 1024) {
        return nullptr;
    }
    IMAGE_NT_HEADERS64 nt = {};
    if (!ReadStackMemory(process, imageBase + dos.e_lfanew, &nt, sizeof(nt), nullptr) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        return nullptr;
    }
    const IMAGE_DATA_DIRECTORY exception = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const DWORD64 imageSize = nt.OptionalHeader.SizeOfImage;
    const DWORD64 addressRva = address - imageBase;
    if (addressRva >= imageSize || exception.Size < sizeof(RUNTIME_FUNCTION) ||
        exception.Size % sizeof(RUNTIME_FUNCTION) != 0 || exception.VirtualAddress >= imageSize ||
        exception.Size > imageSize - exception.VirtualAddress) {
        return nullptr;
    }
    const DWORD count = exception.Size / sizeof(RUNTIME_FUNCTION);
    DWORD low = 0;
    DWORD high = count;
    while (low < high) {
        const DWORD middle = low + (high - low) / 2;
        RUNTIME_FUNCTION entry = {};
        if (!ReadStackMemory(process, imageBase + exception.VirtualAddress + middle * sizeof(entry),
            &entry, sizeof(entry), nullptr)) {
            return nullptr;
        }
        if (addressRva < entry.BeginAddress) {
            high = middle;
        }
        else {
            low = middle + 1;
        }
    }
    if (low == 0) {
        return nullptr;
    }
    static RUNTIME_FUNCTION result;
    if (!ReadStackMemory(process, imageBase + exception.VirtualAddress + (low - 1) * sizeof(result),
        &result, sizeof(result), nullptr)) {
        return nullptr;
    }
    return addressRva >= result.BeginAddress && addressRva < result.EndAddress ? &result : nullptr;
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
        ~Exit() { StackWalkOwner.store(0, std::memory_order_release); }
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
    capture->threadId = GetCurrentThreadId();
    RtlCaptureContext(&capture->context);
    capture->stackBase = capture->context.Rsp;
    const DWORD snapshotBytes = CaptureSnapshotBytes(capture->stackBase);
    if (!snapshotBytes || !ReadStackMemory(GetCurrentProcess(), capture->stackBase, capture->stack,
        snapshotBytes, &capture->stackSize)) {
        LOG_A(LOG_ERROR, "Could not capture the current stack snapshot");
        HeapFree(GetProcessHeap(), 0, capture);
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
        const size_t written = WriteStackCapture(capture, callstack, sizeof(callstack));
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
        HeapFree(GetProcessHeap(), 0, capture);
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
    if (!buffer || StackWalkOwner.load(std::memory_order_acquire) == GetCurrentThreadId()) {
        return FALSE;
    }
    AcquireSRWLockExclusive(&CaptureQueueLock);
    StackCapture** link = &CapturePending;
    while (*link && (*link)->threadId != GetCurrentThreadId()) {
        link = &(*link)->next;
    }
    StackCapture* capture = *link;
    if (capture) {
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
        HeapFree(GetProcessHeap(), 0, capture);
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
        ~Exit() { StackWalkOwner.store(0, std::memory_order_release); }
    } exit;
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
        ~Exit() { StackWalkOwner.store(0, std::memory_order_release); }
    } exit;
    StackCapture* capture = CreateCapture();
    if (!capture) {
        return 0;
    }
    const size_t written = AppendEmptyStack(buf, buf_size);
    if (!written) {
        HeapFree(GetProcessHeap(), 0, capture);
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
    HeapFree(GetProcessHeap(), 0, capture);
    return written;
}
#endif
