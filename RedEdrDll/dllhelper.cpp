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

bool FormatAppend(char* buffer, size_t size, size_t* used, const char* text, size_t length) {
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
    if (!StackCaptureSend(buffer)) {
        pipeClient.Send(buffer);
    }
}
