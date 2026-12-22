//#include "pch.h"

#include <windows.h>
#include <tlhelp32.h>
#include <tchar.h>
#include <iostream>
#ifdef _DEBUG
#include <crtdbg.h>
#endif

#include "CppUnitTest.h"
#include "logging.h"
#include "config.h"
#include "utils.h"

#include "process_resolver.h"
#include "process_mem_static.h"
#include "process_query.h"
#include "process_resolver.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

#ifdef _DEBUG
static LONG processAddrAllocations = 0;

static int __cdecl CountProcessAddrAllocations(int blockType, void*, size_t, int, long, const unsigned char*, int) {
    if (blockType == _NORMAL_BLOCK) {
        InterlockedIncrement(&processAddrAllocations);
    }
    return TRUE;
}
#endif


namespace UnitTests
{
    TEST_CLASS(MemInfoTest)
    {
    public:

        TEST_METHOD(MemInfoBasics)
        {
            MemStatic memStatic = MemStatic();
			MemoryRegion* region = new MemoryRegion("test", 0x1000, 0x1000, "rwx");
			memStatic.AddMemoryRegion(0x1000, region);
			Assert::IsTrue(memStatic.ExistMemoryRegion(0x1000));
			Assert::IsFalse(memStatic.ExistMemoryRegion(0x2000));

			MemoryRegion* region2 = memStatic.GetMemoryRegion(0x1000);
			Assert::IsNotNull(region2);
			Assert::AreEqual(region2->name, region->name);
			Assert::AreEqual(region2->addr, region->addr);
			Assert::AreEqual(region2->size, region->size);
			Assert::AreEqual(region2->protection, region->protection);

			memStatic.RemoveMemoryRegion(0x1000, 0x1000);
			Assert::IsFalse(memStatic.ExistMemoryRegion(0x1000));
        }

        TEST_METHOD(MemInfoMultiple)
        {
			MemStatic memStatic = MemStatic();
			MemoryRegion* region = new MemoryRegion("test", 0x1000, 0x1000, "rwx");
			memStatic.AddMemoryRegion(0x1000, region);
			Assert::IsTrue(memStatic.ExistMemoryRegion(0x1000));
			Assert::IsFalse(memStatic.ExistMemoryRegion(0x2000));

			MemoryRegion* region2 = new MemoryRegion("test2", 0x2000, 0x1000, "rwx");
			memStatic.AddMemoryRegion(0x2000, region2);
			Assert::IsTrue(memStatic.ExistMemoryRegion(0x2000));
			Assert::IsFalse(memStatic.ExistMemoryRegion(0x3000));
                
			MemoryRegion* region3 = memStatic.GetMemoryRegion(0x2000);
			Assert::IsNotNull(region3);
			Assert::AreEqual(region3->name, region2->name);
			Assert::AreEqual(region3->addr, region2->addr);
        }

        TEST_METHOD(MemInfoUsage)
        {
            MemStatic memStatic = MemStatic();
            MemoryRegion* region = new MemoryRegion("test", 0x1000, 0x1000, "rwx");
            memStatic.AddMemoryRegion(0x1000, region);
            std::string resolved = memStatic.ResolveStr(0x1000);
			Assert::AreEqual(resolved.c_str(), "test");
        }
    };


    TEST_CLASS(ProcessInfoTest)
    {
    public:

        TEST_METHOD(TestProcessViaProcessCache)
        {
            Process* p;

            // PID 1 doesnt exist usually
            // But entry should still be created
            ProcessResolver processResolver;
            p = processResolver.getObject(1);
            Assert::IsNotNull(p);
            Assert::IsFalse(p->observe);
            Assert::IsTrue(processResolver.containsObject(1));

            // Great
			std::wstring processNameW = L"explorer.exe";
            std::string processName = "explorer.exe";

            DWORD pid = FindProcessIdByName(processNameW);
            Assert::IsTrue(pid > 0);
			processResolver.SetTargetNames({ processName });
            p = processResolver.getObject(pid);
            Assert::IsNotNull(p);
            Assert::IsTrue(p->observe);
            Assert::IsTrue(contains_case_insensitive(p->commandline, processName));
        }

        TEST_METHOD(TestProcessViaMakeProcess)
        {
            std::wstring processNameW = L"explorer.exe";
            std::string processName = "explorer.exe";

            DWORD pid = FindProcessIdByName(processNameW);
            Assert::IsTrue(pid > 0);

            Process* p = MakeProcess(pid, std::vector<std::string>{processName});
            Assert::IsNotNull(p);
            Assert::IsTrue(p->observe);
            Assert::IsTrue(contains_case_insensitive(p->commandline, processName));
        }

        TEST_METHOD(TestProcessNonObserverValidProcessViaMakeProcess)
        {
            std::wstring processNameW = L"explorer.exe";
            std::string processName_wrong = "explorer2.exe";

            DWORD pid = FindProcessIdByName(processNameW);
            Assert::IsTrue(pid > 0);

            Process* p = MakeProcess(pid, std::vector<std::string>{processName_wrong});
            Assert::IsNotNull(p);
            Assert::IsFalse(p->observe);
        }

        TEST_METHOD(TestProcessNonObserverInValidProcessViaMakeProcess)
        {
            std::wstring processNameW = L"explorer2.exe";
            std::string processName = "explorer2.exe";
            g_Config.targetProcessNames = {processName};
            DWORD pid = FindProcessIdByName(L"explorer3.exe");
            Process* p = MakeProcess(pid, std::vector<std::string>{processName});

            Assert::IsFalse(pid > 0);
            Assert::IsNotNull(p);
            Assert::IsFalse(p->observe);
        }
        // BUG-REDEDR-RESOLVER-IDENTITY / TC-REDEDR-RESOLVER-IDENTITY-01
        TEST_METHOD(ReusedPidRefreshesCachedIdentity)
        {
            Assert::IsTrue(InitProcessQuery() == TRUE);
            const DWORD pid = GetCurrentProcessId();
            std::unique_ptr<Process> current(MakeProcess(pid, {}));
            Assert::IsNotNull(current.get());
            const std::string currentName = current->name;
            Assert::IsFalse(currentName.empty());

            ProcessResolver resolver;
            resolver.SetTargetNames({ currentName });
            auto stale = std::make_unique<Process>(pid);
            stale->name = "stale-old.exe";
            stale->augmented = TRUE;
            resolver.SetProcessForTest(std::move(stale));

            Process* resolved = resolver.getObject(pid);
            Assert::IsNotNull(resolved);
            Assert::AreEqual(currentName, resolved->name);
            Assert::IsTrue(resolved->observe);
            Assert::IsFalse(resolved->augmented.load());

            Assert::IsTrue(current->creationTime != 0);
            auto reused = std::make_unique<Process>(pid);
            reused->name = currentName;
            reused->creationTime = current->creationTime - 1;
            reused->augmented = TRUE;
            resolver.SetProcessForTest(std::move(reused));
            resolved = resolver.getObject(pid);
            Assert::IsNotNull(resolved);
            Assert::AreEqual(current->creationTime, resolved->creationTime);
            Assert::IsTrue(resolved->observe);
            Assert::IsFalse(resolved->augmented.load());

            auto unnamed = std::make_unique<Process>(pid);
            unnamed->creationTime = current->creationTime;
            resolver.SetProcessForTest(std::move(unnamed));
            resolved = resolver.getObject(pid);
            Assert::IsNotNull(resolved);
            Assert::AreEqual(currentName, resolved->name);
            Assert::IsTrue(resolved->observe);
        }

        // BUG-REDEDR-AUGMENT-FAILURE-STORM-01 / TC-REDEDR-AUGMENT-FAILURE-STORM-01
        TEST_METHOD(FailedProcessOpenIsNotRepeated)
        {
            ResetProcessOpenCallCountForTest();
            Process process(0xFFFFFFFF);
            Assert::IsFalse(process.AugmentInfo());
            Assert::IsFalse(process.AugmentInfo());
            Assert::AreEqual(1, GetProcessOpenCallCountForTest());
        }

#ifdef _DEBUG
        // BUG-HOOK-PLUGIN-IO-01 / TC-HOOK-PLUGIN-IO-01
        TEST_METHOD(ProcessAddrInfoAvoidsDebugContainerAllocations)
        {
            Assert::IsTrue(InitProcessQuery() == TRUE);
            HMODULE module = GetModuleHandle(L"kernel32.dll");
            Assert::IsNotNull(module);

            processAddrAllocations = 0;
            _CRT_ALLOC_HOOK previousHook = _CrtSetAllocHook(CountProcessAddrAllocations);
            ProcessAddrInfoRet info = ProcessAddrInfo(GetCurrentProcess(), module);
            _CrtSetAllocHook(previousHook);

            Assert::AreEqual(0L, processAddrAllocations);
            Assert::AreEqual((DWORD)MEM_IMAGE, info.type);
            Assert::AreEqual("COMMIT", info.stateStr.c_str());
            Assert::AreEqual("IMAGE", info.typeStr.c_str());
        }
#endif

        // BUG-REDEDR-CALLSTACK-DETAIL
        TEST_METHOD(ProcessAddrInfoAcceptsCurrentProcessPseudoHandle)
        {
            Assert::IsTrue(InitProcessQuery() == TRUE);
            HMODULE module = GetModuleHandle(L"kernel32.dll");
            Assert::IsTrue(module != NULL);

            ProcessAddrInfoRet info = ProcessAddrInfo(GetCurrentProcess(), module);
            Assert::IsTrue(info.base_addr != NULL);
            Assert::AreEqual(reinterpret_cast<uint64_t>(module), reinterpret_cast<uint64_t>(info.base_addr));
            Assert::AreEqual((DWORD)MEM_COMMIT, info.state);
            Assert::AreEqual((DWORD)MEM_IMAGE, info.type);
            Assert::IsFalse(info.protectStr.empty());
            Assert::IsFalse(info.typeStr.empty());
        }
    };
}
