#pragma once
#include <windows.h>
#include <winternl.h>  // needs to be on bottom?
#include <cstdint>

#ifdef _UNITTEST
#include <dbghelp.h>
typedef BOOL(WINAPI* StackWalk64Function)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
    PREAD_PROCESS_MEMORY_ROUTINE64, PFUNCTION_TABLE_ACCESS_ROUTINE64,
    PGET_MODULE_BASE_ROUTINE64, PTRANSLATE_ADDRESS_ROUTINE64);
void SetStackWalk64ForTest(StackWalk64Function walker);
void* CreateCaptureForTest();
void ReleaseCaptureForTest(void* capture);
void SetCaptureFailureForTest(BOOL fail);
size_t CaptureSnapshotForTest(char* buffer, size_t size);
typedef HANDLE(WINAPI* CreateThreadForTestFn)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL(WINAPI* CloseHandleForTestFn)(HANDLE);
void SetThreadCreationCallbacksForTest(CreateThreadForTestFn createThread, CloseHandleForTestFn closeHandle);
#endif

BOOL InitializeHooksOnProcessAttach();
BOOL StartStackCaptureWorker();
BOOL StackCaptureSend(const char* buffer);
bool FormatAppend(char* buffer, size_t size, size_t* used, const char* text, size_t length);
int FormatBuffer(char* buffer, size_t size, const char* format, ...);
int FormatNtAllocateVirtualMemoryEvent(char* buffer, size_t size, uint64_t time,
    HANDLE ProcessHandle, const PVOID* BaseAddress, ULONG_PTR ZeroBits, const SIZE_T* RegionSize,
    ULONG AllocationType, ULONG Protect, PVOID addr_req, SIZE_T size_req, NTSTATUS ret);

// Pipe
void InitDllPipe();
void SendDllPipe(char* buffer);

// Proc
size_t LogMyStackTrace(char* buf, size_t buf_size);

// Utils
void Unicodestring2wcharAlloc(const UNICODE_STRING* ustr, wchar_t* dest, size_t destSize);

