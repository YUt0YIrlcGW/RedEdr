#include "dllhelper.h"
#include "../Shared/common.h"
#include <dbghelp.h>
#include <thread>
#include <mutex>

#include "piping.h"
#include "logging.h"
#include "process_query.h"

#pragma comment(lib, "dbghelp.lib")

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
BOOL IsSymInitialized = FALSE;

std::mutex InitSymMtx;
// DbgHelp is single-threaded; symbol work from a hook can also reenter this capture.
std::mutex StackWalkMtx;
static thread_local bool InStackWalk = false;
static StackWalk64Function g_StackWalk64 = StackWalk64;

#ifdef _UNITTEST
void SetStackWalk64ForTest(StackWalk64Function walker) {
    g_StackWalk64 = walker ? walker : StackWalk64;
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

static PVOID WINAPI GetStackFunctionTable(HANDLE process, DWORD64 address) {
    (void)process;
    return reinterpret_cast<PVOID>(RtlLookupFunctionEntry(address, nullptr, nullptr));
}

static DWORD64 WINAPI GetStackModuleBase(HANDLE process, DWORD64 address) {
    (void)process;
    HMODULE module = nullptr;
    if (!GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(address), &module)) {
        return 0;
    }
    return reinterpret_cast<DWORD64>(module);
}

void doInitSym(HANDLE hProcess) {
    // First thread gonna do the shit. 
    // All others gonna wait.
    std::lock_guard<std::mutex> lock(InitSymMtx);
    
    // Dont record all the stuff SymInitialize()
    // is doing (disable hooking output)
    HooksInitialized = FALSE;

    SymInitialize(hProcess, NULL, FALSE);

    // Re-enable hooking output
    HooksInitialized = TRUE;
}


size_t LogMyStackTrace(char* buf, size_t buf_size) {
    if (InStackWalk) {
        const char* empty = "\"callstack\":[]";
        return strcat_s(buf, buf_size, empty) == 0 ? strlen(empty) : 0;
    }
    std::lock_guard<std::mutex> stackWalkLock(StackWalkMtx);
    InStackWalk = true;
    struct StackWalkExit {
        ~StackWalkExit() { InStackWalk = false; }
    } stackWalkExit;

    CONTEXT context;
    STACKFRAME64 stackFrame;
    DWORD machineType;
    HANDLE hProcess = GetCurrentProcess();
    HANDLE hThread = GetCurrentThread();
    size_t written = 0;

    if (!IsSymInitialized) {
        doInitSym(hProcess);
        IsSymInitialized = TRUE;
    }

    RtlCaptureContext(&context);
    ZeroMemory(&stackFrame, sizeof(STACKFRAME64));
    machineType = IMAGE_FILE_MACHINE_AMD64;
    stackFrame.AddrPC.Offset = context.Rip;
    stackFrame.AddrFrame.Offset = context.Rbp;
    stackFrame.AddrStack.Offset = context.Rsp;
    stackFrame.AddrPC.Mode = AddrModeFlat;
    stackFrame.AddrFrame.Mode = AddrModeFlat;
    stackFrame.AddrStack.Mode = AddrModeFlat;

    // FUUUUU
    char* begin_str = (char*) "\"callstack\":[";
    int l = strcat_s(buf, buf_size, begin_str);
    buf_size -= strlen(begin_str);
    buf += strlen(begin_str);
    written += strlen(begin_str);

    MEMORY_BASIC_INFORMATION mbi;
    int n = 0;
    SIZE_T returnLength = 0;
    int didWalk = 0;
    while (g_StackWalk64(machineType, hProcess, hThread, &stackFrame, &context,
        ReadStackMemory, GetStackFunctionTable, GetStackModuleBase, NULL))
    {
        DWORD64 address = stackFrame.AddrPC.Offset;
        size_t w = 0;

        if (n > MAX_CALLSTACK_ENTRIES) {
            // dont go too deep
            break;
        }
        /*if (buf_size > DATA_BUFFER_SIZE - 2) { // -2 for ending ]
            // as buf_size is size_t, it will underflow when too much callstack is appended
            LOG_A(LOG_WARNING, "StackWalk: Not enough space for whole stack, stopped at %i", n);
            break;
        }*/

        didWalk = 1;
        ProcessAddrInfoRet processAddrInfoRet = ProcessAddrInfo(hProcess, (PVOID) address);
        w = sprintf_s(buf, buf_size, "{\"idx\":%i,\"addr\":%llu,\"page_addr\":%llu,\"size\":%zu,\"state\":%lu,\"protect\":\"%s\",\"type\":\"%s\"},",
            n, 
            address, 
            (unsigned long long)(UINT_PTR)processAddrInfoRet.base_addr,
            processAddrInfoRet.region_size,
            processAddrInfoRet.state,
            processAddrInfoRet.protectStr.c_str(),
            processAddrInfoRet.typeStr.c_str());
        if (w == 0) {
            LOG_A(LOG_ERROR, "Error writing callstack entry, not enough space? %d", buf_size);
            break;
        }
        buf_size -= w;
        buf += w;
        written += w;
        n += 1;
    }

    // remove last comma if we added at least one entry
    if (didWalk) {
        buf[strlen(buf) - 1] = ']';
        buf[strlen(buf) - 0] = '\x00';
    }
    else {
        strcat_s(buf, buf_size, "]");
        written += 1;
    }

    // We should have space...
    //l = wcscat_s(buf, buf_size, L"]");
    //written += 1;

    // Cleanup after stack walk
    //SymCleanup(hProcess);

    return written;
}

