#pragma once
#include <windows.h>
#include <winternl.h>  // needs to be on bottom?
#include <dbghelp.h>

typedef BOOL(WINAPI* StackWalk64Function)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
    PREAD_PROCESS_MEMORY_ROUTINE64, PFUNCTION_TABLE_ACCESS_ROUTINE64,
    PGET_MODULE_BASE_ROUTINE64, PTRANSLATE_ADDRESS_ROUTINE64);

#ifdef _UNITTEST
void SetStackWalk64ForTest(StackWalk64Function walker);
typedef HANDLE(WINAPI* CreateThreadForTestFn)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL(WINAPI* CloseHandleForTestFn)(HANDLE);
void SetThreadCreationCallbacksForTest(CreateThreadForTestFn createThread, CloseHandleForTestFn closeHandle);
#endif

BOOL InitializeHooksOnProcessAttach();
int FormatBuffer(char* buffer, size_t size, const char* format, ...);

// Pipe
void InitDllPipe();
void SendDllPipe(char* buffer);

// Proc
size_t LogMyStackTrace(char* buf, size_t buf_size);

// Utils
void Unicodestring2wcharAlloc(const UNICODE_STRING* ustr, wchar_t* dest, size_t destSize);

