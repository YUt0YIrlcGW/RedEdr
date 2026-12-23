#include "dllhelper.h"
#include "../Shared/common.h"
#include <atomic>
#include <charconv>
#include <cstring>

#include "piping.h"
#include "logging.h"
#include "process_query.h"
#include "utils.h"

// Runtime config
// Taken from server on pipe connect
typedef struct __Config {
    BOOL do_stacktrace = true;
} config;

config Config;

// The pipe to RedEdr.exe
// Read first message as config,
// then send all the data
PipeClient pipeClient("RedEdrDll Emitter");

extern DWORD WINAPI InitHooksThread(LPVOID param);

#ifdef _UNITTEST
static CreateThreadForTestFn createThreadForTest;
static CloseHandleForTestFn closeHandleForTest;
void SetThreadCreationCallbacksForTest(CreateThreadForTestFn createThread, CloseHandleForTestFn closeHandle) {
    createThreadForTest = createThread;
    closeHandleForTest = closeHandle;
}
#endif

BOOL InitializeHooksOnProcessAttach() {
#ifdef _UNITTEST
    if (createThreadForTest) {
        HANDLE thread = createThreadForTest(NULL, 0, InitHooksThread, NULL, 0, NULL);
        if (thread == NULL) {
            return FALSE;
        }
        if (closeHandleForTest) {
            closeHandleForTest(thread);
        }
        return TRUE;
    }
#endif
    // BUG-REDEDR-CRT-STARTUP-01: initialization must run after CRT/loader startup completes.
    HANDLE thread = CreateThread(NULL, 0, InitHooksThread, NULL, 0, NULL);
    if (thread == NULL) {
        return FALSE;
    }
    CloseHandle(thread);
    return TRUE;
}

static bool FormatAppend(char* buffer, size_t size, size_t* used, const char* text, size_t length) {
    if (*used >= size || length >= size - *used) {
        return false;
    }
    if (length != 0) {
        memcpy(buffer + *used, text, length);
    }
    *used += length;
    buffer[*used] = '\0';
    return true;
}

static bool FormatAppendChar(char* buffer, size_t size, size_t* used, char value) {
    return FormatAppend(buffer, size, used, &value, 1);
}

static bool FormatAppendNumber(char* buffer, size_t size, size_t* used, long long value, int base = 10) {
    char text[32];
    auto result = std::to_chars(text, text + sizeof(text), value, base);
    if (result.ec != std::errc()) {
        return false;
    }
    return FormatAppend(buffer, size, used, text, static_cast<size_t>(result.ptr - text));
}

static bool FormatAppendNumber(char* buffer, size_t size, size_t* used, unsigned long long value, int base = 10) {
    char text[32];
    auto result = std::to_chars(text, text + sizeof(text), value, base);
    if (result.ec != std::errc()) {
        return false;
    }
    return FormatAppend(buffer, size, used, text, static_cast<size_t>(result.ptr - text));
}

static bool FormatAppendText(char* buffer, size_t size, size_t* used, const char* text) {
    if (text == NULL) {
        text = "(null)";
    }
    return FormatAppend(buffer, size, used, text, strlen(text));
}

static bool FormatAppendWide(char* buffer, size_t size, size_t* used, const wchar_t* text) {
    if (text == NULL) {
        return FormatAppendText(buffer, size, used, "(null)");
    }
    if (*used >= size) {
        return false;
    }
    int written = WideCharToMultiByte(CP_ACP, 0, text, -1, buffer + *used, static_cast<int>(size - *used), NULL, NULL);
    if (written <= 0) {
        return false;
    }
    *used += static_cast<size_t>(written - 1);
    return true;
}

int FormatBuffer(char* buffer, size_t size, const char* format, ...) {
    if (buffer == NULL || size == 0 || format == NULL) {
        return -1;
    }
    buffer[0] = '\0';
    size_t used = 0;
    const char* current = format;
    bool valid = true;
    va_list args;
    va_start(args, format);
    while (valid && *current != '\0') {
        if (*current != '%') {
            valid = FormatAppendChar(buffer, size, &used, *current);
            current++;
            continue;
        }
        if (current[1] == '%') {
            valid = FormatAppendChar(buffer, size, &used, '%');
            current += 2;
        }
        else if (strncmp(current, "%ls", 3) == 0) {
            valid = FormatAppendWide(buffer, size, &used, va_arg(args, wchar_t*));
            current += 3;
        }
        else if (strncmp(current, "%lld", 4) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, va_arg(args, long long));
            current += 4;
        }
        else if (strncmp(current, "%llu", 4) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, va_arg(args, unsigned long long));
            current += 4;
        }
        else if (strncmp(current, "%ld", 3) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<long long>(va_arg(args, long)));
            current += 3;
        }
        else if (strncmp(current, "%lu", 3) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<unsigned long long>(va_arg(args, unsigned long)));
            current += 3;
        }
        else if (strncmp(current, "%lx", 3) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<unsigned long long>(va_arg(args, unsigned long)), 16);
            current += 3;
        }
        else if (strncmp(current, "%zu", 3) == 0) {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<unsigned long long>(va_arg(args, size_t)));
            current += 3;
        }
        else if (current[1] == 'd' || current[1] == 'i') {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<long long>(va_arg(args, int)));
            current += 2;
        }
        else if (current[1] == 'u') {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<unsigned long long>(va_arg(args, unsigned int)));
            current += 2;
        }
        else if (current[1] == 'x') {
            valid = FormatAppendNumber(buffer, size, &used, static_cast<unsigned long long>(va_arg(args, unsigned int)), 16);
            current += 2;
        }
        else if (current[1] == 's') {
            valid = FormatAppendText(buffer, size, &used, va_arg(args, const char*));
            current += 2;
        }
        else {
            valid = false;
        }
    }
    va_end(args);
    if (!valid) {
        buffer[0] = '\0';
        return -1;
    }
    return static_cast<int>(used);
}

int FormatNtAllocateVirtualMemoryEvent(char* buf, size_t buf_size, uint64_t time,
    HANDLE ProcessHandle, const PVOID* BaseAddress, ULONG_PTR ZeroBits, const SIZE_T* RegionSize,
    ULONG AllocationType, ULONG Protect, PVOID addr_req, SIZE_T size_req, NTSTATUS ret) {
    if (buf == NULL || buf_size == 0) {
        return -1;
    }
    size_t offset = 0;
#define APPEND_EVENT(...) do { \
        int written = FormatBuffer(buf + offset, buf_size - offset, __VA_ARGS__); \
        if (written < 0) { \
            buf[0] = '\0'; \
            return -1; \
        } \
        offset += static_cast<size_t>(written); \
    } while (0)

    PVOID addr = (BaseAddress != NULL) ? *BaseAddress : NULL;
    SIZE_T size = (RegionSize != NULL) ? *RegionSize : 0;
    APPEND_EVENT("{");
    APPEND_EVENT("\"type\":\"dll\",");
    APPEND_EVENT("\"time\":%llu,", static_cast<unsigned long long>(time));
    APPEND_EVENT("\"pid\":%lu,", static_cast<DWORD>(GetCurrentProcessId()));
    APPEND_EVENT("\"tid\":%lu,", static_cast<DWORD>(GetCurrentThreadId()));
    APPEND_EVENT("\"func\":\"NtAllocateVirtualMemory\",");
    APPEND_EVENT("\"handle\":%lld,", reinterpret_cast<long long>(ProcessHandle));
    APPEND_EVENT("\"addr\":%llu,", reinterpret_cast<unsigned long long>(addr));
    if (addr_req != NULL && addr_req != addr) {
        APPEND_EVENT("\"addr_req\":%llu,", reinterpret_cast<unsigned long long>(addr_req));
    }
    APPEND_EVENT("\"zero\":%llu,", static_cast<unsigned long long>(ZeroBits));
    APPEND_EVENT("\"size\":%llu,", static_cast<unsigned long long>(size));
    APPEND_EVENT("\"size_req\":%llu,", static_cast<unsigned long long>(size_req));
    APPEND_EVENT("\"alloc_type\":%lu,", AllocationType);
    APPEND_EVENT("\"protect\":\"%s\",", getMemoryRegionProtect(Protect));
    APPEND_EVENT("\"return\":%ld,", ret);
    size_t written = LogMyStackTrace(buf + offset, buf_size - offset);
    if (written == 0) {
        buf[0] = '\0';
        return -1;
    }
    offset += written;
    APPEND_EVENT("}");
#undef APPEND_EVENT
    return static_cast<int>(offset);
}

typedef enum _MEMORY_INFORMATION_CLASS {
    MemoryBasicInformation
} MEMORY_INFORMATION_CLASS;


//----------------------------------------------------
// Pipe stuff

// Pipe Init
void InitDllPipe() {
    if (!pipeClient.Connect(DLL_PIPE_NAME)) {
        LOG_W(LOG_ERROR, L"Could not connect to RedEdr.exe at %s", DLL_PIPE_NAME);
        return;
    }

    // Retrieve config (first packet)
    //   this is the only time we read from this pipe
    LOG_A(LOG_INFO, "Waiting for config...");
    char buffer[DLL_CONFIG_LEN];
    if (pipeClient.Receive(buffer, DLL_CONFIG_LEN)) {
        if (strstr(buffer, "callstack:1") != NULL) {
            Config.do_stacktrace = true;
            LOG_W(LOG_INFO, L"Config: Callstack Enabled");
        }
        else {
            Config.do_stacktrace = false;
            LOG_W(LOG_INFO, L"Config: Callstack Disabled");
        }
    }
}


// Pipe send
void SendDllPipe(char* buffer) {
    pipeClient.Send(buffer);
}



/*************** Procinfo stuff ******************/

extern BOOL HooksInitialized;

static std::atomic<DWORD> StackWalkOwner{ 0 };

static BOOL EnterStackWalk() {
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

#ifdef _UNITTEST
static StackWalk64Function g_StackWalk64 = nullptr;
void SetStackWalk64ForTest(StackWalk64Function walker) {
    g_StackWalk64 = walker;
}
#endif

static BOOL WINAPI ReadStackMemory(HANDLE process, DWORD64 address, PVOID buffer, DWORD size, LPDWORD bytesRead) {
    if (bytesRead) {
        *bytesRead = 0;
    }
    if (process != GetCurrentProcess()) {
        SIZE_T read = 0;
        const BOOL result = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &read);
        if (bytesRead) {
            *bytesRead = static_cast<DWORD>(read);
        }
        return result;
    }
    if (!buffer && size != 0) {
        return FALSE;
    }
    if (size == 0) {
        return TRUE;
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

static DWORD64 WINAPI GetStackModuleBase(HANDLE process, DWORD64 address) {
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

static PVOID WINAPI GetStackFunctionTable(HANDLE process, DWORD64 address) {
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
    // StackWalkOwner serializes access to this short-lived callback result.
    static RUNTIME_FUNCTION result;
    if (!ReadStackMemory(process, imageBase + exception.VirtualAddress + (low - 1) * sizeof(result),
        &result, sizeof(result), nullptr)) {
        return nullptr;
    }
    return addressRva >= result.BeginAddress && addressRva < result.EndAddress ? &result : nullptr;
}

static BOOL UnwindNextFrame(HANDLE process, CONTEXT* context) {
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
        __try {
            RtlVirtualUnwind(0, imageBase, previousRip, entry, context, &handlerData, &establisherFrame, nullptr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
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

static BOOL AppendStackLiteral(char* buffer, size_t size, const char* text) {
    if (!buffer || !text || size == 0) {
        return FALSE;
    }
    size_t used = strlen(buffer);
    return FormatAppend(buffer, size, &used, text, strlen(text));
}

size_t LogMyStackTrace(char* buf, size_t buf_size) {
    if (!EnterStackWalk()) {
        const char* empty = "\"callstack\":[]";
        return AppendStackLiteral(buf, buf_size, empty) ? strlen(empty) : 0;
    }
    struct StackWalkExit {
        ~StackWalkExit() { StackWalkOwner.store(0, std::memory_order_release); }
    } stackWalkExit;

    CONTEXT context;
    HANDLE hProcess = GetCurrentProcess();
    size_t written = 0;

    RtlCaptureContext(&context);
#ifdef _UNITTEST
    STACKFRAME64 stackFrame = {};
    stackFrame.AddrPC.Offset = context.Rip;
    stackFrame.AddrFrame.Offset = context.Rbp;
    stackFrame.AddrStack.Offset = context.Rsp;
    stackFrame.AddrPC.Mode = AddrModeFlat;
    stackFrame.AddrFrame.Mode = AddrModeFlat;
    stackFrame.AddrStack.Mode = AddrModeFlat;
#endif

    char* begin_str = (char*) "\"callstack\":[";
    if (!AppendStackLiteral(buf, buf_size, begin_str)) {
        return 0;
    }
    buf_size -= strlen(begin_str);
    buf += strlen(begin_str);
    written += strlen(begin_str);

    int n = 0;
    int didWalk = 0;
    for (;;) {
#ifdef _UNITTEST
        if (g_StackWalk64) {
            if (!g_StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProcess, GetCurrentThread(), &stackFrame, &context,
                ReadStackMemory, GetStackFunctionTable, GetStackModuleBase, NULL)) {
                break;
            }
        }
        else
#endif
        if (!UnwindNextFrame(hProcess, &context)) {
            break;
        }
#ifdef _UNITTEST
        const DWORD64 address = g_StackWalk64 ? stackFrame.AddrPC.Offset : context.Rip;
#else
        const DWORD64 address = context.Rip;
#endif
        size_t w = 0;

        if (n > MAX_CALLSTACK_ENTRIES) {
            break;
        }

        didWalk = 1;
        ProcessAddrInfoRet processAddrInfoRet = ProcessAddrInfo(hProcess, (PVOID) address);
        w = FormatBuffer(buf, buf_size, "{\"idx\":%i,\"addr\":%llu,\"page_addr\":%llu,\"size\":%zu,\"state\":%lu,\"protect\":\"%s\",\"type\":\"%s\"},",
            n,
            address,
            (unsigned long long)(UINT_PTR)processAddrInfoRet.base_addr,
            processAddrInfoRet.region_size,
            processAddrInfoRet.state,
            processAddrInfoRet.protectStr.c_str(),
            processAddrInfoRet.typeStr.c_str());
        if (w == 0 || w >= buf_size) {
            return 0;
        }
        buf_size -= w;
        buf += w;
        written += w;
        n += 1;
    }

    if (didWalk) {
        buf[strlen(buf) - 1] = ']';
        buf[strlen(buf)] = '\0';
    }
    else if (!AppendStackLiteral(buf, buf_size, "]")) {
        return 0;
    }
    else {
        written += 1;
    }

    return written;
}

