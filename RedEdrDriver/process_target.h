#pragma once

#ifdef REDEDR_PROCESS_TARGET_TEST
#include <windows.h>
typedef struct _PROCESS_INFO {
    HANDLE ProcessId;
    wchar_t name[600];
    int observe;
    volatile LONG injected;
} PROCESS_INFO, *PPROCESS_INFO;
#else
#include "hashcache.h"
#endif

#include <wchar.h>

static __inline int ProcessTargetMatches(const wchar_t* name, const wchar_t* target) {
    return name && target && target[0] != L'\0' && wcsstr(name, target) != NULL;
}

static __inline void PrepareProcessForCreation(PPROCESS_INFO process, const wchar_t* target, HANDLE* tracePid) {
    if (!process) {
        return;
    }
    InterlockedExchange(&process->injected, 0);
    process->observe = ProcessTargetMatches(process->name, target);
    if (process->observe && tracePid) {
        *tracePid = process->ProcessId;
    }
}

static __inline void RefreshProcessTarget(PPROCESS_INFO process, const wchar_t* target) {
    if (!process) {
        return;
    }
    process->observe = ProcessTargetMatches(process->name, target);
}
