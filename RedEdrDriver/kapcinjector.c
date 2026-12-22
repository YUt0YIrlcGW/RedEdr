
#include <ntifs.h>
#include <ntimage.h>
#include "utils.h"
#include "kapcinjector.h"
#include "../Shared/common.h"
// from https://github.com/0xOvid/RootkitDiaries/

NTKERNELAPI PPEB NTAPI PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI BOOLEAN NTAPI KeAlertThread(PKTHREAD Thread, KPROCESSOR_MODE AlertMode);
NTKERNELAPI NTSTATUS NTAPI MmCopyVirtualMemory(
	PEPROCESS SourceProcess,
	PVOID SourceAddress,
	PEPROCESS TargetProcess,
	PVOID TargetAddress,
	SIZE_T BufferSize,
	KPROCESSOR_MODE PreviousMode,
	PSIZE_T ReturnSize
);

// The driver is x64-only; these are the stable loader structures used by Windows Server 2019.
typedef struct _KAPC_PEB {
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR SpareBool;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PVOID Ldr;
} KAPC_PEB, *PKAPC_PEB;

typedef struct _KAPC_PEB_LDR_DATA {
	ULONG Length;
	BOOLEAN Initialized;
	PVOID SsHandle;
	LIST_ENTRY InLoadOrderModuleList;
	LIST_ENTRY InMemoryOrderModuleList;
	LIST_ENTRY InInitializationOrderModuleList;
} KAPC_PEB_LDR_DATA, *PKAPC_PEB_LDR_DATA;

typedef struct _KAPC_LDR_DATA_TABLE_ENTRY {
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
} KAPC_LDR_DATA_TABLE_ENTRY, *PKAPC_LDR_DATA_TABLE_ENTRY;

C_ASSERT(FIELD_OFFSET(KAPC_PEB, Ldr) == 0x18);
C_ASSERT(FIELD_OFFSET(KAPC_PEB_LDR_DATA, InMemoryOrderModuleList) == 0x20);
C_ASSERT(FIELD_OFFSET(KAPC_LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks) == 0x10);
C_ASSERT(FIELD_OFFSET(KAPC_LDR_DATA_TABLE_ENTRY, DllBase) == 0x30);
C_ASSERT(FIELD_OFFSET(KAPC_LDR_DATA_TABLE_ENTRY, BaseDllName) == 0x58);


// set dispach drivers

/*
PsSetLoadImageNotifyRoutine

check process
allocate memory for the KeInitializeApc and KeInsertQueueApc

KAPC *Alloc=(KAPC*)ExAllocatePool(NonPagedPool,sizeof(KAPC)


For another post, create and delete the same device
ObMakeTemporaryObject
*/


/*
Defining basic data structures
*/
typedef PVOID(*fnLoadLibraryExA)(
	LPCSTR lpLibFileName,
	HANDLE hFile,
	ULONG dwFlag
	);

static fnLoadLibraryExA ResolveLoadLibraryExA(HANDLE ProcessId, PVOID notificationImageBase, SIZE_T notificationImageSize);

typedef struct _INJECTION_DATA // _SIRIFEF_INJECTION_DATA in article
{
	BOOLEAN Executing;
	PEPROCESS Process;
	PETHREAD Ethread;
	KEVENT Event;
	WORK_QUEUE_ITEM WorkItem;
	ULONG ProcessId;
	PVOID NotificationImageBase;
	SIZE_T NotificationImageSize;
	fnLoadLibraryExA LoadLibraryExA;
} INJECTION_DATA, * P_INJECTION_DATA;

// Define undocumented structures
typedef enum _KAPC_ENVIRONMENT
{
	OriginalApcEnvironment,
	AttachedApcEnvironment,
	CurrentApcEnvironment,
	InsertApcEnvironment
}KAPC_ENVIRONMENT, * PKAPC_ENVIRONMENT;

typedef VOID(NTAPI* PKNORMAL_ROUTINE)(
	PVOID NormalContext,
	PVOID SystemArgument1,
	PVOID SystemArgument2
	);

typedef VOID KKERNEL_ROUTINE(
	PRKAPC Apc,
	PKNORMAL_ROUTINE* NormalRoutine,
	PVOID* NormalContext,
	PVOID* SystemArgument1,
	PVOID* SystemArgument2
);

typedef KKERNEL_ROUTINE(NTAPI* PKKERNEL_ROUTINE);

typedef VOID(NTAPI* PKRUNDOWN_ROUTINE)(
	PRKAPC Apc
	);

void KeInitializeApc(
	PRKAPC Apc,
	PRKTHREAD Thread,
	KAPC_ENVIRONMENT Environment,
	PKKERNEL_ROUTINE KernelRoutine,
	PKRUNDOWN_ROUTINE RundownRoutine,
	PKNORMAL_ROUTINE NormalRoutine,
	KPROCESSOR_MODE ProcessorMode,
	PVOID NormalContext
);

BOOLEAN KeInsertQueueApc(
	PRKAPC Apc,
	PVOID SystemArgument1,
	PVOID SystemArgument2,
	KPRIORITY Increment
);

VOID NTAPI APCKernelRoutine(PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2)
{
	UNREFERENCED_PARAMETER(Apc);
	UNREFERENCED_PARAMETER(NormalRoutine);
	UNREFERENCED_PARAMETER(NormalContext);
	UNREFERENCED_PARAMETER(SystemArgument1);
	UNREFERENCED_PARAMETER(SystemArgument2);
	LOG_A(LOG_INFO, "DllInject user APC delivered: tid=%u", (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
	ExFreePool(Apc);
	return;
}

static VOID KapcFreeRemoteMemory(HANDLE process, PVOID memory) {
	SIZE_T size = 0;
	ZwFreeVirtualMemory(process, &memory, &size, MEM_RELEASE);
}

NTSTATUS DllInject(PEPROCESS PeProcess, PETHREAD PeThread, fnLoadLibraryExA LoadLibraryExA)
{
	if (LoadLibraryExA == NULL) {
		return STATUS_INVALID_PARAMETER;
	}

	NTSTATUS status;


	// 3) open the target process using the id that we gather before	
	HANDLE hProcess; // The ZwOpenProcess routine writes the process handle to the 
	// variable that this parameter points to.
	OBJECT_ATTRIBUTES objectAttributes = { sizeof(OBJECT_ATTRIBUTES) };
	CLIENT_ID clientId;

	InitializeObjectAttributes(&objectAttributes,
		NULL,
		OBJ_KERNEL_HANDLE,
		NULL,
		NULL);
	clientId.UniqueProcess = PsGetProcessId(PeProcess);
	clientId.UniqueThread = (HANDLE)0;
	status = ZwOpenProcess(&hProcess,
		PROCESS_ALL_ACCESS,
		&objectAttributes,
		&clientId);
	// Check for successfull allocation
	if (!(NT_SUCCESS(status)))
	{
		KdPrint(("[ERROR] ZwOpenProcess Failed\n"));
		return STATUS_NO_MEMORY;
	}

	CHAR DllFormatPath[] = "C:\\RedEdr\\RedEdrDll.dll";
	// BUG-REDEDR-KAPC-COPY-SIZE-01: allocationSize is rounded to pages; copy only the path bytes.
	const SIZE_T pathSize = sizeof(DllFormatPath);
	SIZE_T allocationSize = pathSize;
	PVOID pvMemory = NULL;
	KdPrint(("[+] ZwOpenProcess!!!\n"));

	// 4) Allocate memory on the target process calling ZwAllocateVirtualMemory 
	// with the bytes of the string as the size for the allocation.
	status = ZwAllocateVirtualMemory(hProcess, &pvMemory, 0, &allocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	// check for successfull allocation
	if (!(NT_SUCCESS(status)))
	{
		KdPrint(("[ERROR] ZwAllocateVirtualMemory Failed\n"));
		ZwClose(hProcess);
		return STATUS_NO_MEMORY;
	}

	SIZE_T copied = 0;
	status = MmCopyVirtualMemory(IoGetCurrentProcess(), DllFormatPath, PeProcess, pvMemory, pathSize, KernelMode, &copied);
	if (!NT_SUCCESS(status) || copied != pathSize) {
		KapcFreeRemoteMemory(hProcess, pvMemory);
		ZwClose(hProcess);
		return NT_SUCCESS(status) ? STATUS_PARTIAL_COPY : status;
	}

	PKAPC Apc;
	// 8) Allocate memory again for an KAPC variable
	//Apc = (PKAPC)ExAllocatePool(NonPagedPool, sizeof(KAPC));
	Apc = (PKAPC)ExAllocatePoolZero(NonPagedPoolNx, sizeof(KAPC), 'Tag1');
	if (Apc == NULL) {
		KapcFreeRemoteMemory(hProcess, pvMemory);
		ZwClose(hProcess);
		return STATUS_NO_MEMORY;
	}

	KeInitializeApc(Apc,
		PeThread,
		0,
		(PKKERNEL_ROUTINE)APCKernelRoutine,
		0,
		(PKNORMAL_ROUTINE)LoadLibraryExA,
		UserMode,
		pvMemory);
	if (!KeInsertQueueApc(Apc, 0, 0, IO_NO_INCREMENT)) {
		ExFreePool(Apc);
		KapcFreeRemoteMemory(hProcess, pvMemory);
		ZwClose(hProcess);
		return STATUS_UNSUCCESSFUL;
	}
	BOOLEAN alerted = KeAlertThread(PeThread, UserMode);
	LOG_A(LOG_INFO, "DllInject user APC queued: tid=%u function=%p alerted=%u",
		(ULONG)(ULONG_PTR)PsGetThreadId(PeThread), (PVOID)LoadLibraryExA, alerted);
	ZwClose(hProcess);
	return STATUS_SUCCESS;
}

VOID WorkerRoutine(PVOID Context)
{
	P_INJECTION_DATA injection = (P_INJECTION_DATA)Context;
	LOG_A(LOG_INFO, "DllInject worker: target_tid=%u", (ULONG)(ULONG_PTR)PsGetThreadId(injection->Ethread));
	injection->LoadLibraryExA = ResolveLoadLibraryExA(
		(HANDLE)(ULONG_PTR)injection->ProcessId, injection->NotificationImageBase, injection->NotificationImageSize);
	NTSTATUS status = injection->LoadLibraryExA == NULL ? STATUS_NOT_FOUND :
		DllInject(injection->Process, injection->Ethread, injection->LoadLibraryExA);
	if (!NT_SUCCESS(status)) {
		LOG_A(LOG_ERROR, "DllInject failed: pid=%u status=0x%08X",
			injection->ProcessId, status);
		KapcInjectionFailed((HANDLE)(ULONG_PTR)injection->ProcessId);
	}
	KeSetEvent(&injection->Event, (KPRIORITY)0, FALSE);
	return;
}

// ExInitializeWorkItem and ExQueueWorkItem are deprecated. I dont care.
#pragma warning(push)
#pragma warning(disable: 4996)
VOID NTAPI APCInjectorRoutine(PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2)
{
	UNREFERENCED_PARAMETER(Apc);
	UNREFERENCED_PARAMETER(NormalRoutine);
	UNREFERENCED_PARAMETER(NormalContext);

	PVOID notificationBase = SystemArgument1 ? *SystemArgument1 : NULL;
	SIZE_T notificationSize = SystemArgument2 ? (SIZE_T)*SystemArgument2 : 0;
	LOG_A(LOG_INFO, "Kapc kernel APC entry: tid=%u base=0x%llx size=%llu irql=%u",
		(ULONG)(ULONG_PTR)PsGetCurrentThreadId(), (unsigned long long)(ULONG_PTR)notificationBase,
		(unsigned long long)notificationSize, (ULONG)KeGetCurrentIrql());
	if (notificationBase == NULL) {
		ExFreePool(Apc);
		KapcInjectionFailed(PsGetCurrentProcessId());
		return;
	}

	LOG_A(LOG_INFO, "Kapc kernel APC: tid=%u", (ULONG)(ULONG_PTR)PsGetCurrentThreadId());
	KdPrint(("[+] APCInjectorRoutine\n"));
	
	// The APCInjectorRoutine Initializes the SIRIFEF_INJECTION_DATA structure and frees the apc value everytime its called.
	INJECTION_DATA Sf;

	RtlSecureZeroMemory(&Sf, sizeof(INJECTION_DATA));
	ExFreePool(Apc);
	// 1) Pass the current thread memory to the structure
	Sf.Ethread = KeGetCurrentThread();
	// 2) Pass the the current process to the structure
	Sf.Process = IoGetCurrentProcess();
	Sf.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
	Sf.NotificationImageBase = notificationBase;
	Sf.NotificationImageSize = notificationSize;
	// Notification values are only an early-start fallback.
	// 4) Initialize the notification event
	KeInitializeEvent(&Sf.Event, NotificationEvent, FALSE);

	// 5) Initialize the WorkItem, queue the work item with type DelayedWorkItem
	ExInitializeWorkItem(&Sf.WorkItem, (PWORKER_THREAD_ROUTINE)WorkerRoutine, &Sf);  // deprecated
	// 6) Wait for the event object
	ExQueueWorkItem(&Sf.WorkItem, DelayedWorkQueue);  // deprecated
	KeWaitForSingleObject(&Sf.Event, Executive, KernelMode, FALSE, 0);
	
	/*
	// Alternative to the deprecated functions, untested
	// 4) Allocate and initialize the WorkItem using IoAllocateWorkItem
	Sf.WorkItem = IoAllocateWorkItem(Sf.Process);
	if (Sf.WorkItem == NULL) {
		// Handle allocation failure
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	// 5) Queue the work item with type DelayedWorkItem
	IoQueueWorkItem(Sf.WorkItem, (PIO_WORKITEM_ROUTINE)WorkerRoutine, DelayedWorkQueue, &Sf);
	// 6) Wait for the event object
	KeWaitForSingleObject(&Sf.Event, Executive, KernelMode, TRUE, 0);
	// 7) Free the work item after it has been processed
	IoFreeWorkItem(Sf.WorkItem);
	*/

	return;
}

static NTSTATUS KapcReadProcessMemory(PEPROCESS process, const VOID* address, VOID* buffer, SIZE_T size) {
	SIZE_T copied = 0;
	if (process == NULL || address == NULL || buffer == NULL || size == 0) {
		return STATUS_INVALID_PARAMETER;
	}
	NTSTATUS status = MmCopyVirtualMemory(process, (PVOID)address, IoGetCurrentProcess(), buffer, size, KernelMode, &copied);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	return copied == size ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
}

static NTSTATUS KapcFindLoadedKernel32(PEPROCESS process, PVOID* imageBase, SIZE_T* imageSize, BOOLEAN* canUseNotificationImage) {
	*imageBase = NULL;
	*imageSize = 0;
	*canUseNotificationImage = FALSE;

	PPEB peb = PsGetProcessPeb(process);
	if (peb == NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	KAPC_PEB pebData = { 0 };
	NTSTATUS status = KapcReadProcessMemory(process, peb, &pebData, sizeof(pebData));
	if (!NT_SUCCESS(status)) {
		LOG_A(LOG_WARNING, "Kapc PEB read failed: status=0x%08X address=%p", status, peb);
		return status;
	}
	if (pebData.Ldr == NULL) {
		*canUseNotificationImage = TRUE;
		return STATUS_SUCCESS;
	}

	KAPC_PEB_LDR_DATA ldr = { 0 };
	status = KapcReadProcessMemory(process, pebData.Ldr, &ldr, sizeof(ldr));
	if (!NT_SUCCESS(status)) {
		LOG_A(LOG_WARNING, "Kapc LDR read failed: status=0x%08X address=%p", status, pebData.Ldr);
		return status;
	}
	PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)pebData.Ldr + FIELD_OFFSET(KAPC_PEB_LDR_DATA, InMemoryOrderModuleList));
	PLIST_ENTRY current = ldr.InMemoryOrderModuleList.Flink;
	UNICODE_STRING kernel32Name;
	RtlInitUnicodeString(&kernel32Name, L"kernel32.dll");

	for (ULONG index = 0; index < 256 && current != NULL && current != head; ++index) {
		KAPC_LDR_DATA_TABLE_ENTRY entry = { 0 };
		PVOID entryAddress = (PUCHAR)current - FIELD_OFFSET(KAPC_LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
		status = KapcReadProcessMemory(process, entryAddress, &entry, sizeof(entry));
		if (!NT_SUCCESS(status)) {
			LOG_A(LOG_WARNING, "Kapc module entry read failed: status=0x%08X index=%lu", status, index);
			return status;
		}
		if (entry.BaseDllName.Length == sizeof(L"kernel32.dll") - sizeof(WCHAR) && entry.BaseDllName.Buffer != NULL) {
			WCHAR baseName[13] = { 0 };
			if (NT_SUCCESS(KapcReadProcessMemory(process, entry.BaseDllName.Buffer, baseName, sizeof(baseName) - sizeof(WCHAR)))) {
				UNICODE_STRING candidate;
				RtlInitUnicodeString(&candidate, baseName);
				if (RtlEqualUnicodeString(&candidate, &kernel32Name, TRUE)) {
					if (entry.DllBase == NULL || entry.SizeOfImage == 0) {
						return STATUS_INVALID_IMAGE_FORMAT;
					}
					*imageBase = entry.DllBase;
					*imageSize = entry.SizeOfImage;
					return STATUS_SUCCESS;
				}
			}
		}
		current = entry.InMemoryOrderLinks.Flink;
	}
	*canUseNotificationImage = TRUE;
	return STATUS_NOT_FOUND;
}

static BOOLEAN KapcRvaInImage(ULONG rva, SIZE_T length, SIZE_T imageSize) {
	return rva <= imageSize && length <= imageSize - rva;
}

static PVOID CustomGetProcAddress(PVOID pModuleBase, SIZE_T imageSize) {
	if (pModuleBase == NULL || imageSize < sizeof(IMAGE_DOS_HEADER)) {
		return NULL;
	}
	PIMAGE_DOS_HEADER ImageDosHeader = (PIMAGE_DOS_HEADER)pModuleBase;
	if (ImageDosHeader->e_magic != IMAGE_DOS_SIGNATURE ||
		ImageDosHeader->e_lfanew < 0 ||
		!KapcRvaInImage((ULONG)ImageDosHeader->e_lfanew, sizeof(IMAGE_NT_HEADERS), imageSize)) {
		return NULL;
	}
	PIMAGE_NT_HEADERS ImageNtHeaders = (PIMAGE_NT_HEADERS)RtlOffsetToPointer(pModuleBase, ImageDosHeader->e_lfanew);
	if (ImageNtHeaders->Signature != IMAGE_NT_SIGNATURE ||
		ImageNtHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
		ImageNtHeaders->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
		return NULL;
	}

	IMAGE_DATA_DIRECTORY directory = ImageNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
	if (!KapcRvaInImage(directory.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY), imageSize)) {
		return NULL;
	}
	PIMAGE_EXPORT_DIRECTORY ImageExport = (PIMAGE_EXPORT_DIRECTORY)RtlOffsetToPointer(pModuleBase, directory.VirtualAddress);
	if (ImageExport->NumberOfNames == 0 || ImageExport->NumberOfNames > 65536 ||
		ImageExport->NumberOfFunctions == 0 || ImageExport->NumberOfFunctions > 65536 ||
		ImageExport->NumberOfNames > ImageExport->NumberOfFunctions ||
		!KapcRvaInImage(ImageExport->AddressOfNames, ImageExport->NumberOfNames * sizeof(ULONG), imageSize) ||
		!KapcRvaInImage(ImageExport->AddressOfNameOrdinals, ImageExport->NumberOfNames * sizeof(USHORT), imageSize) ||
		!KapcRvaInImage(ImageExport->AddressOfFunctions, ImageExport->NumberOfFunctions * sizeof(ULONG), imageSize)) {
		return NULL;
	}

	PULONG AddressOfNames = (PULONG)RtlOffsetToPointer(pModuleBase, ImageExport->AddressOfNames);
	PULONG AddressOfFunctions = (PULONG)RtlOffsetToPointer(pModuleBase, ImageExport->AddressOfFunctions);
	PUSHORT AddressOfOrdinals = (PUSHORT)RtlOffsetToPointer(pModuleBase, ImageExport->AddressOfNameOrdinals);
	for (ULONG n = 0; n < ImageExport->NumberOfNames; ++n) {
		if (!KapcRvaInImage(AddressOfNames[n], sizeof("LoadLibraryExA"), imageSize)) {
			continue;
		}
		LPCSTR FunctionName = (LPCSTR)RtlOffsetToPointer(pModuleBase, AddressOfNames[n]);
		if (strncmp("LoadLibraryExA", FunctionName, sizeof("LoadLibraryExA")) == 0) {
			USHORT ordinal = AddressOfOrdinals[n];
			if (ordinal >= ImageExport->NumberOfFunctions) {
				return NULL;
			}
			ULONG functionRva = AddressOfFunctions[ordinal];
			if (!KapcRvaInImage(functionRva, 1, imageSize) ||
				(functionRva >= directory.VirtualAddress && functionRva < directory.VirtualAddress + directory.Size)) {
				return NULL;
			}
			return RtlOffsetToPointer(pModuleBase, functionRva);
		}
	}
	return NULL;
}

// BUG-UNHOOK-01: use the loaded module when present; only the first load uses the notification image.
static fnLoadLibraryExA ResolveLoadLibraryExA(HANDLE ProcessId, PVOID notificationImageBase, SIZE_T notificationImageSize) {
	PEPROCESS process = NULL;
	NTSTATUS status = PsLookupProcessByProcessId(ProcessId, &process);
	if (!NT_SUCCESS(status)) {
		LOG_A(LOG_WARNING, "Kapc process lookup failed: pid=%u status=0x%08X", (ULONG)(ULONG_PTR)ProcessId, status);
		return NULL;
	}

	PVOID imageBase = NULL;
	SIZE_T imageSize = 0;
	BOOLEAN canUseNotificationImage = FALSE;
	status = KapcFindLoadedKernel32(process, &imageBase, &imageSize, &canUseNotificationImage);
	if ((NT_SUCCESS(status) || status == STATUS_NOT_FOUND) && imageBase == NULL && canUseNotificationImage) {
		imageBase = notificationImageBase;
		imageSize = notificationImageSize;
	}

	fnLoadLibraryExA loadLibraryExA = NULL;
	NTSTATUS parseStatus = status;
	if (imageBase != NULL && imageSize >= PAGE_SIZE && imageSize <= 64 * 1024 * 1024) {
		KAPC_STATE attachState;
		KeStackAttachProcess(process, &attachState);
		__try {
			__try {
				ProbeForRead(imageBase, imageSize, 1);
				loadLibraryExA = (fnLoadLibraryExA)CustomGetProcAddress(imageBase, imageSize);
			}
			__except (EXCEPTION_EXECUTE_HANDLER) {
				parseStatus = GetExceptionCode();
				loadLibraryExA = NULL;
			}
		}
		__finally {
			KeUnstackDetachProcess(&attachState);
		}
		if (loadLibraryExA == NULL && NT_SUCCESS(parseStatus)) {
			parseStatus = STATUS_NOT_FOUND;
		}
	}
	else if (NT_SUCCESS(parseStatus)) {
		parseStatus = STATUS_INVALID_IMAGE_FORMAT;
	}
	if (loadLibraryExA == NULL && (imageBase != NULL || !NT_SUCCESS(status))) {
		LOG_A(LOG_WARNING, "Kapc resolve failed: pid=%u status=0x%08X base=%p size=%llu",
			(ULONG)(ULONG_PTR)ProcessId, parseStatus, imageBase, (unsigned long long)imageSize);
	}
	else {
		LOG_A(LOG_INFO, "Kapc LoadLibraryExA resolved: pid=%u base=%p function=%p",
			(ULONG)(ULONG_PTR)ProcessId, imageBase, (PVOID)loadLibraryExA);
	}
	ObDereferenceObject(process);
	return loadLibraryExA;
}


int KapcInjectDll(IN PUNICODE_STRING ImageName, IN HANDLE ProcessId, IN PIMAGE_INFO pImageInfo) {
	if (ImageName == NULL || pImageInfo == NULL) {
		return 0;
	}
	WCHAR kernel32mask[] = L"*\\KERNEL32.DLL";
	UNICODE_STRING kernel32unicodeString;
	RtlInitUnicodeString(&kernel32unicodeString, kernel32mask);
	if (!(FsRtlIsNameInExpression(&kernel32unicodeString, ImageName, TRUE, NULL))) {
		return 0;
	}

	PKAPC Apc = (PKAPC)ExAllocatePoolZero(NonPagedPoolNx, sizeof(KAPC), 'Tag1');
	if (Apc == NULL) {
		return 0;
	}
	KeInitializeApc(Apc, KeGetCurrentThread(), OriginalApcEnvironment, (PKKERNEL_ROUTINE)APCInjectorRoutine, 0, 0, KernelMode, 0);
	LOG_A(LOG_INFO, "Kapc queue kernel APC: pid=%u tid=%u base=0x%llx size=%llu irql=%u",
		(ULONG)(ULONG_PTR)ProcessId, (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
		(unsigned long long)(ULONG_PTR)pImageInfo->ImageBase, (unsigned long long)pImageInfo->ImageSize,
		(ULONG)KeGetCurrentIrql());
	if (!KeInsertQueueApc(Apc, pImageInfo->ImageBase, (PVOID)pImageInfo->ImageSize, IO_NO_INCREMENT)) {
		ExFreePool(Apc);
		return 0;
	}
	BOOLEAN alerted = KeAlertThread(KeGetCurrentThread(), UserMode);
	LOG_A(LOG_INFO, "Kapc kernel APC alert: tid=%u alerted=%u",
		(ULONG)(ULONG_PTR)PsGetCurrentThreadId(), alerted);
	return 1;
}
