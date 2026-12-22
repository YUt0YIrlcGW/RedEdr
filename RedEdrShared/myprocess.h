#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <atomic>

#include "process_query.h"
#include "process_mem_static.h"


class Process {
public:
    Process();
    Process(DWORD _id);
    ~Process();  // Destructor to clean up all data

    // Owning type: no copies (MemStatic owns heap memory)
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    Process(Process&&) = default;
    Process& operator=(Process&&) = default;

    BOOL doObserve();

    bool ObserveIfMatchesTargets(const std::vector<std::string>& targetNames);
    bool AugmentInfo();

    BOOL OpenTarget();
    BOOL CloseTarget();
    HANDLE GetHandle();

public:
    DWORD id = 0;
    BOOL observe = FALSE;
    ULONGLONG creationTime = 0;  // FILETIME as an unsigned 64-bit value.
    ULONGLONG identityCheckTick = 0;

    std::atomic<BOOL> augmented{FALSE};
    std::atomic<BOOL> augmentationUnavailable{FALSE};

    std::string name;           // Just the filename (e.g., "notepad.exe")
    std::string image_path;     // Full path (e.g., "C:\\Windows\\System32\\notepad.exe")
    std::string commandline;

    // When augmented
    std::vector<ProcessLoadedDll> processLoadedDlls;
    ProcessPebInfoRet processPebInfoRet;
    MemStatic memStatic;

private:
    HANDLE hProcess = NULL;
};


Process* MakeProcess(DWORD pid, std::vector<std::string> targetNames);
BOOL GetProcessCreationTime(DWORD pid, ULONGLONG* creationTime);

#ifdef _UNITTEST
void ResetProcessOpenCallCountForTest();
int GetProcessOpenCallCountForTest();
#endif
