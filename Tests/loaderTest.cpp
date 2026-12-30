#include <krabs.hpp>
#include "catch.hpp"

#include <Windows.h>
#include <string>
#include <iostream>
#include <vector>
#include <thread>

#include "../InjectLoader/loaderUtils.h"
#include "../InjectLoader/injector.h"
#include "testUtils.h"


const std::string testDll = "TestDLL.dll";
const std::string testDllPath = GetCurrentExePath() + "TestDLL.dll"; // relative path to the DLL to inject
const std::string testExe = "TestEXE.exe";
const std::string mitigationsTestExe = "MitigationsTest.exe";
const std::string kduRelativePath = "tools\\kdu.exe";
const std::string kduPrvOpt = " -prv 65"; // 65 = RootLaser.sys

int t_yoloMode = 0;
bool t_debug = true;
bool t_noTimeout = false;

int testExeMagicNrThreads = 7; // somehow the TestEXE.exe has 7 threads

// used by the threadless injection technique
std::string g_libThreadlessHook = "ntdll";
std::string g_funcThreadlessHook = "NtDelayExecution";

class TestProcess {
private:
    DWORD explorerPid = GetProcessIdByName(L"explorer.exe");
	std::string szExplorerPid = std::to_string(explorerPid);
    HANDLE hTriggerEvent = CreateEventA(
        NULL, FALSE, FALSE, ("Local\\TestEXE_OpenProc_" + szExplorerPid).c_str()
    );

public:
    PROCESS_INFORMATION pi{ 0 };
    DWORD pid = 0;
    HANDLE hProcess = NULL;

    TestProcess() = default;

	// starts the TestEXE process and returns true if exe is running, false if failed
    bool Start(bool withSignal, bool withWorkers) {
        if (!hTriggerEvent) {
            std::cerr << "[!] TestProcess: Failed to create event signals. Error: " << GetLastError() << "\n";
            return false;
        }

        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        std::string szCmdLine = testExe;
        if (withSignal) szCmdLine += " " + szExplorerPid; else szCmdLine += " 0";
        if (withWorkers) szCmdLine += " 1";
        char* cmdLine = const_cast<char*>(szCmdLine.c_str());

        BOOL result = CreateProcessA(
            NULL,            // Application name
            cmdLine,         // Command line (use standard application search order, Tests.exe and TestEXE.exe in same dir)
            NULL,            // Process security attributes
            NULL,            // Thread security attributes
            FALSE,           // Inherit handles
            0,               // Creation flags
            NULL,            // Environment
            NULL,            // Current directory
            &si,             // Startup info
            &pi              // Process information (out)
        );
        if (result == FALSE) {
            std::cerr << "[!] TestProcess: Failed to start test process. Error: " << GetLastError() << "\n";
            return false;
        }

        pid = pi.dwProcessId;
        hProcess = pi.hProcess;
        Sleep(500); // let the new process cook for a while

        return true;
    }

    // Signals TestEXE to run OpenProcess and waits for the _done event
    bool TriggerAction(DWORD timeoutMs = 5000) {
        if (!hTriggerEvent) return false;
        SetEvent(hTriggerEvent);
        return true;
    }

    DWORD GetExplorerPid() {
        return explorerPid;
    }

    // RAII Destructor: Automatically terminates process on scope exit or REQUIRE failure
    ~TestProcess() {
        if (hProcess) {
            if (!TerminateProcess(hProcess, 0)) {
                std::cerr << "[!] TestProcess: Failed to stop test process. Error: " << GetLastError() << "\n";
            }
            CloseHandle(hProcess);
        }
        if (pi.hThread) {
            CloseHandle(pi.hThread);
        }
    }

    // Prevent accidental copying
    TestProcess(const TestProcess&) = delete;
    TestProcess& operator=(const TestProcess&) = delete;
};

class MitigationsTestProcess {
public:
    PROCESS_INFORMATION pi{ 0 };
    DWORD ppid = 0;
    HANDLE hPProcess = NULL;
    DWORD pid = 0;
    HANDLE hProcess = NULL;

    MitigationsTestProcess() = default;

    // starts the TestEXE process and returns the exit code of the process
    int Start(const char* signOpts, const char* mitigationOpts, const char* selfTestOpts) {
		if (!signOpts || !mitigationOpts || !selfTestOpts ||
            ((_stricmp(signOpts, "n") != 0 ) && (_stricmp(signOpts, "m") != 0 ) && (_stricmp(signOpts, "s") != 0 )) ||
            ((_stricmp(mitigationOpts, "n") != 0 ) && (_stricmp(mitigationOpts, "a") != 0 )) ||
            ((_stricmp(selfTestOpts, "n") != 0 ) && selfTestOpts[0] != 't')) {
			std::cerr << "[!] MitigationsTestProcess: Invalid mitigation or signing options provided.\n";
			return -1;
		}

        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        std::string szCmdLine = mitigationsTestExe + " " + signOpts + " " + mitigationOpts + " " + selfTestOpts;
        char* cmdLine = const_cast<char*>(szCmdLine.c_str());

        BOOL result = CreateProcessA(
            NULL,            // Application name
            cmdLine,         // Command line (use standard application search order, Tests.exe and MitigationsTest.exe in same dir)
            NULL,            // Process security attributes
            NULL,            // Thread security attributes
            FALSE,           // Inherit handles
            0,               // Creation flags
            NULL,            // Environment
            NULL,            // Current directory
            &si,             // Startup info
            &pi              // Process information (out)
        );
        if (result == FALSE) {
            std::cerr << "[!] MitigationsTestProcess: Failed to start mitigations test process. Error: " << GetLastError() << "\n";
            return -1;
        }

        ppid = pi.dwProcessId;
        hPProcess = pi.hProcess;

        // open a handle to the child process (even if already exited)
        DWORD64 startTime = GetTickCount64(); // and also poll for startup
        do {
            pid = GetChildProcessId(hPProcess);
            if (pid != 0) break;
            Sleep(50); // Wait 50ms before retrying
        } while (GetTickCount64() - startTime < 1000);
        if (pid == 0) {
            std::cerr << "[!] MitigationsTestProcess: Failed to get child process ID. Error: " << GetLastError() << "\n";
            return -1;
        }
        hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!hProcess) {
            std::cerr << "[!] MitigationsTestProcess: Failed to open child process handle. Error: " << GetLastError() << "\n";
            return -1;
        }

		// if self test, means the child proc will exit with a code indicating success or failure, so we wait for it and return the result
		if (selfTestOpts && selfTestOpts[0] == 't') {
			// wait for the child process to exit and return its exit code
			WaitForSingleObject(hProcess, INFINITE);
			DWORD exitCode = 0;
			if (!GetExitCodeProcess(hProcess, &exitCode)) {
				std::cerr << "[!] MitigationsTestProcess: Failed to get exit code of self-test. Error: " << GetLastError() << "\n";
				return -1;
			}
			std::cout << "[+] MitigationsTestProcess: Self-test exited with code: " << exitCode << "\n";
			return exitCode; // MitigationsTestProcess must return the exit code of the child proc
		}

		// else, wait for complete startup (before injections) and return 0 for success
        Sleep(500);
        return 0;
    }

    // RAII Destructor: Automatically terminates process on scope exit or REQUIRE failure
    ~MitigationsTestProcess() {
        // child
        if (hProcess) {
            if (!TerminateProcess(hProcess, 0)) {
                std::cerr << "[!] MitigatTestProcess: Failed to stop test process. Error: " << GetLastError() << "\n";
            }
            CloseHandle(hProcess);
        }

		// parent (current)
        if (hPProcess) {
            if (!TerminateProcess(hPProcess, 0)) {
                std::cerr << "[!] MitigatTestProcess: Failed to stop parent process. Error: " << GetLastError() << "\n";
            }
            CloseHandle(hPProcess);
        }
		if (pi.hThread) {
			CloseHandle(pi.hThread);
		}
    }

    // Prevent accidental copying
    MitigationsTestProcess(const MitigationsTestProcess&) = delete;
    MitigationsTestProcess& operator=(const MitigationsTestProcess&) = delete;
};


TEST_CASE("FindProcHandle: Query Process Handle Table", "[utils][handles]") {

    SECTION("Returns NULL when no matching handle exists in local process") {
		SUCCEED("Starting FindProcHandle negative test..."); // forces the section header to print)

        // Querying for an invalid/non-existent PID returns NULL
        HANDLE hFound = FindProcHandle(3, FALSE);
        REQUIRE(hFound == NULL);
    }

    SECTION("Finds a valid handle to explorer.exe in the local handle table") {
        // 1. Locate explorer.exe (running on almost all Windows desktop sessions)
        DWORD explorerPid = GetProcessIdByName(L"explorer.exe");
        REQUIRE(explorerPid != 0);

        // 2. Open a handle to explorer.exe to populate it in OUR handle table
        HANDLE hExplorer = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, explorerPid);
        REQUIRE(hExplorer != NULL);

        // 3. Verify FindProcHandle locates the handle pointing to explorer.exe
        HANDLE hFound = FindProcHandle(static_cast<int>(explorerPid), FALSE);
		REQUIRE(hFound == hExplorer);

        // Clean up
        CloseHandle(hExplorer);
    }
}

TEST_CASE("GetThreadForExecutor: Get best thread for Hijacking", "[hooker][getthread]") {
    SUCCEED("Starting TestEXE..."); // force print of test headers

    // start test process
    TestProcess p;
    REQUIRE(p.Start(false, true));

	std::vector<HANDLE> hThreads = GetFullAccessThreads(p.pid);
	REQUIRE(hThreads.size() == testExeMagicNrThreads);

    HANDLE hOptimalThread = FindOptimalThread(hThreads, HIJACK_THREAD);
    REQUIRE(hOptimalThread != NULL);
}

TEST_CASE("GetThreadForExecutor: Get best thread for QueueAPC2", "[hooker][getthread]") {
    SUCCEED("Starting TestEXE..."); // force print of test headers

    // start test process
    TestProcess p;
    REQUIRE(p.Start(false, true));

    std::vector<HANDLE> hThreads = GetFullAccessThreads(p.pid);
    REQUIRE(hThreads.size() == testExeMagicNrThreads);

	HANDLE hOptimalThread = FindOptimalThread(hThreads, QUEUE_USER_APC2);
	REQUIRE(hOptimalThread != NULL);
}

TEST_CASE("MitigationsTest: Signing levels behaviour", "[mitigations][signing]") {

    SECTION("Check MicrosoftSignedOnly mitigations") {
        // start mitigations test process with MicrosoftSignedOnly
        MitigationsTestProcess p;
        REQUIRE(p.Start("m", "n", "n") == 0);

        // verify that the child process has the expected mitigations and signing level
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY signaturePolicy = { 0 };
        REQUIRE(GetProcessMitigationPolicy(p.hProcess, ProcessSignaturePolicy, &signaturePolicy, sizeof(signaturePolicy)));
        REQUIRE(signaturePolicy.MicrosoftSignedOnly == 1);
        REQUIRE(signaturePolicy.StoreSignedOnly == 0);
        REQUIRE(signaturePolicy.MitigationOptIn == 1);
        REQUIRE(signaturePolicy.AuditMicrosoftSignedOnly == 0);
        REQUIRE(signaturePolicy.AuditStoreSignedOnly == 0);

        // check dll loading with LoadLibrary does NOT work
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == false);

        // check dll loading with HostMapped or ReflectiveInjection DOES work
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, HOSTMAPPED_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, REFLECTIVE_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check StoreSignedOnly mitigations") {
        // start mitigations test process with StoreSignedOnly
        MitigationsTestProcess p;
        REQUIRE(p.Start("s", "n", "n") == 0);

        // verify that the child process has the expected mitigations and signing level
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY signaturePolicy = { 0 };
        REQUIRE(GetProcessMitigationPolicy(p.hProcess, ProcessSignaturePolicy, &signaturePolicy, sizeof(signaturePolicy)));
        REQUIRE(signaturePolicy.MicrosoftSignedOnly == 0);
        REQUIRE(signaturePolicy.StoreSignedOnly == 1);
        REQUIRE(signaturePolicy.MitigationOptIn == 1);
        REQUIRE(signaturePolicy.AuditMicrosoftSignedOnly == 0);
        REQUIRE(signaturePolicy.AuditStoreSignedOnly == 0);

        // check dll loading with LoadLibrary does NOT work
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == false);

        // check dll loading with HostMapped or ReflectiveInjection DOES work
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, HOSTMAPPED_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, REFLECTIVE_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }
}

TEST_CASE("MitigationsTest: Signing level stripping", "[bypass][signing]") {

    SECTION("Check Signing mitigations stripping") {
        // start mitigations test process with MicrosoftSignedOnly
        MitigationsTestProcess p;
        REQUIRE(p.Start("m", "n", "n") == 0);

        // verify that the child process has the expected mitigations and signing level
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY signaturePolicy = { 0 };
        REQUIRE(GetProcessMitigationPolicy(p.hProcess, ProcessSignaturePolicy, &signaturePolicy, sizeof(signaturePolicy)));
        REQUIRE(signaturePolicy.MicrosoftSignedOnly == 1);
        REQUIRE(signaturePolicy.StoreSignedOnly == 0);
        REQUIRE(signaturePolicy.MitigationOptIn == 1);

        // check dll loading with LoadLibrary does NOT work (due to signing levels)
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == false);

        // start kdu -pss to strip signing level requirements
        std::string szCmdLine = kduRelativePath + kduPrvOpt + " -pss " + std::to_string(p.pid);
        char* cmdLine = const_cast<char*>(szCmdLine.c_str());
        printf("[+] MitigationsTest: Starting KDU to strip signing levels with command: %s\n", cmdLine);

        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{ 0 };

        REQUIRE(CreateProcessA(
            NULL,            // Application name
            cmdLine,         // Command line (use standard application search order, Tests.exe and kdu.exe in same dir)
            NULL,            // Process security attributes
            NULL,            // Thread security attributes
            FALSE,           // Inherit handles
            0,               // Creation flags
            NULL,            // Environment
            NULL,            // Current directory
            &si,             // Startup info
            &pi              // Process information (out)
        ) == TRUE);

        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode = 0;
        REQUIRE(GetExitCodeProcess(pi.hProcess, &exitCode) != FALSE);

        if (pi.hProcess) { CloseHandle(pi.hProcess); }
        if (pi.hThread) { CloseHandle(pi.hThread); }

		REQUIRE(exitCode == TRUE); // kdu returns (exists) with TRUE (1) if it successfully stripped the mitigations

        // check dll loading with LoadLibrary DOES work (stripped signing levels)
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }
}

TEST_CASE("MitigationsTest: ACG process mitigation behaviour", "[mitigations][acg]") {
    SUCCEED("Starting MitigationsTestExe..."); // force print of test headers
    MitigationsTestProcess p;
    REQUIRE(p.Start("n", "a", "n") == 0);

    SECTION("Check ACG mitigations external alloc") {
        // verify that RW->RX works from external even with ACG
        LPVOID remoteAddr = VirtualAllocEx(p.hProcess, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        REQUIRE(remoteAddr != NULL);
        DWORD lpOldProtect = 0;
        REQUIRE(VirtualProtectEx(p.hProcess, remoteAddr, 0x1000, PAGE_EXECUTE_READ, &lpOldProtect) == TRUE);

        // verify that RWX works from external even with ACG
        REQUIRE(VirtualAllocEx(p.hProcess, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) != NULL);
    }

    SECTION("Check ACG mitigations with LoadLibrary and CreateRemoteThread") {
        SUCCEED("About to inject DLL..."); // force print of test headers
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check ACG mitigations with LoadLibrary and HijackThread") {
        SUCCEED("About to inject DLL..."); // force print of test headers
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, HIJACK_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check ACG mitigations with LoadLibrary and QueueUserAPC2") {
        SUCCEED("About to inject DLL..."); // force print of test headers
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, QUEUE_USER_APC2, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check ACG mitigations with LoadLibrary and Threadless") {
        SUCCEED("About to inject DLL..."); // force print of test headers
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, LOADLIBRARY_INJECTION, THREADLESS_INJECTION, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check ACG mitigations with HostMapped and CreateRemoteThread") {
        SUCCEED("About to inject DLL..."); // force print of test headers
        REQUIRE(InjectDll(p.pid, testDllPath, NULL, HOSTMAPPED_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }

    SECTION("Check ACG mitigations with Reflective and CreateRemoteThread") {
        SUCCEED("About to inject DLL..."); // force print of test headers
		REQUIRE(InjectDll(p.pid, testDllPath, NULL, REFLECTIVE_INJECTION, CREATE_REMOTE_THREAD, t_yoloMode, t_debug, t_noTimeout) == true);
    }
}

TEST_CASE("MitigationsTest: ACG process mitigation and bypass behaviour", "[bypass][acg]") {
    SECTION("Check ACG mitigations internal alloc") {
        MitigationsTestProcess p;
        REQUIRE(p.Start("n", "a", "t3") == ERROR_DYNAMIC_CODE_BLOCKED);
    }

    SECTION("Check ACG mitigations stripped") {
        MitigationsTestProcess p;

        DWORD exitCodeKDU = -1;
        std::thread tKDUstripper([&exitCodeKDU, &p]() {
            while (p.pid == 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(32)); // wait until p.pid is captured from the actual mitigated proc
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(500)); // Give A 500ms to finish initialize before actually starting KDU

            // start kdu -pm to strip any mitigations
            std::string szCmdLine = kduRelativePath + kduPrvOpt + " -pm " + std::to_string(p.pid);
            char* cmdLine = const_cast<char*>(szCmdLine.c_str());
            printf("[+] MitigationsTest: Starting KDU to strip process mitigations with command: %s\n", cmdLine);

            STARTUPINFOA si = { 0 };
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{ 0 };

            BOOL ret = CreateProcessA(
                NULL,            // Application name
                cmdLine,         // Command line (use standard application search order, Tests.exe and kdu.exe in same dir)
                NULL,            // Process security attributes
                NULL,            // Thread security attributes
                FALSE,           // Inherit handles
                0,               // Creation flags
                NULL,            // Environment
                NULL,            // Current directory
                &si,             // Startup info
                &pi              // Process information (out)
            );
            if (ret) {
                WaitForSingleObject(pi.hProcess, INFINITE);
                GetExitCodeProcess(pi.hProcess, &exitCodeKDU); // this assumes GetExitCodeProcess works

                if (pi.hProcess) { CloseHandle(pi.hProcess); }
                if (pi.hThread) { CloseHandle(pi.hThread); }
            }
        });
        // the thread is automatically started but waits 1 sec for the mitigated proc to start

        // start the actual process with acg mitigations
        int mitigProcExit = p.Start("n", "a", "t5");

        REQUIRE(tKDUstripper.joinable());
        tKDUstripper.join();
        REQUIRE(mitigProcExit == 0); // the self check must succeed and not throw ERROR_DYNAMIC_CODE_BLOCKED as above
		REQUIRE(exitCodeKDU == TRUE); // kdu returns (exists) with TRUE (1) if it successfully stripped the mitigations
    }
}

enum DllLoadedVerification {
    TOOLHELP_MODULE_SNAPSHOT,
	MEMORY_PARSING
 };

void ResetEtwEvent() {
    g_lastEvent = { "", 0, 0 };
    if (g_hEtwEvent) {
        ResetEvent(g_hEtwEvent);
    }
}

void TestDllInjection(Injection injectionType, Executor execType) {
    SUCCEED("Starting TestEXE..."); // force print of test headers

    DllLoadedVerification verificationType = DllLoadedVerification::TOOLHELP_MODULE_SNAPSHOT;
    bool testUnloading = false;
    switch (injectionType) {
    case Injection::LOADLIBRARY_INJECTION:
        verificationType = TOOLHELP_MODULE_SNAPSHOT;
        testUnloading = true;
        break;
    case Injection::HOSTMAPPED_INJECTION:
    case Injection::REFLECTIVE_INJECTION:
        verificationType = MEMORY_PARSING;
        testUnloading = false;
        break;
    default:
        FAIL("Unknown injection type.\n");
    }

	// start test process and reset event
	TestProcess p;
	REQUIRE(p.Start(true, true));
    ResetEtwEvent();

	// inject the test DLL into the current process
	bool injected = InjectDll(p.pid, testDllPath, NULL, injectionType, execType, t_yoloMode, t_debug, t_noTimeout);
	Sleep(100); // wait for prints
	REQUIRE(injected == true);

	// verify that the startup event is caught
	REQUIRE(WaitForEtwEvent(3000, p.pid, "Hooks installed"));

	// also verify also that the DLL it is loaded
    switch (verificationType) {
    case TOOLHELP_MODULE_SNAPSHOT:
        REQUIRE(GetRemoteModuleHandle(p.pid, testDll) != NULL);
        break;
    case MEMORY_PARSING:
        REQUIRE(GetRemoteManualMappedModule(p.hProcess, testDll) != NULL);
        break;
    default:
        FAIL("Unknown verification type.\n");
        break;
    }

    Sleep(100); // wait a bit for reset
    ResetEtwEvent();
    Sleep(100); // wait a bit for reset

	// send the OpenProcess signal and verify that the NtOpenProcess hook was triggered and captured
	p.TriggerAction();
	const std::string expectedEventMessage = "NtOpenProcess " + std::to_string(p.pid) + "->" + std::to_string(p.GetExplorerPid()) + " with access 0x1fffff";
    REQUIRE(WaitForEtwEvent(3000, p.GetExplorerPid(), expectedEventMessage));

    if (testUnloading) {
        if (injectionType != LOADLIBRARY_INJECTION) {
            FAIL("Cannot unload a manually mapped DLL\n");
        }
        // else check if unloading works
        REQUIRE(UnloadViaThread(p.pid, testDll));
        // and if module is now unloaded
        REQUIRE(GetRemoteModuleHandle(p.pid, testDll) == NULL);
    }
}

TEST_CASE("DLL Injection: LoadLibrary + CreateRemoteThread", "[hooker][loadlibrary][createremotethread]") {
    TestDllInjection(LOADLIBRARY_INJECTION, CREATE_REMOTE_THREAD);
}
TEST_CASE("DLL Injection: LoadLibrary + HijackThread", "[hooker][loadlibrary][hijackthread]") {
    TestDllInjection(LOADLIBRARY_INJECTION, HIJACK_THREAD);
}
TEST_CASE("DLL Injection: LoadLibrary + QueueUserAPC2", "[hooker][loadlibrary][queueuserapc2]") {
    TestDllInjection(LOADLIBRARY_INJECTION, QUEUE_USER_APC2);
}
TEST_CASE("DLL Injection: LoadLibrary + Threadless", "[hooker][loadlibrary][threadless]") {
    TestDllInjection(LOADLIBRARY_INJECTION, THREADLESS_INJECTION);
}

TEST_CASE("DLL Injection: HostMappedAndShellcode + CreateRemoteThread", "[hooker][hostmapped][createremotethread]") {
    TestDllInjection(HOSTMAPPED_INJECTION, CREATE_REMOTE_THREAD);
}
TEST_CASE("DLL Injection: HostMappedAndShellcode + HijackThread", "[hooker][hostmapped][hijackthread]") {
    TestDllInjection(HOSTMAPPED_INJECTION, HIJACK_THREAD);
}
TEST_CASE("DLL Injection: HostMappedAndShellcode + QueueUserAPC2", "[hooker][hostmapped][queueuserapc2]") {
    TestDllInjection(HOSTMAPPED_INJECTION, QUEUE_USER_APC2);
}
TEST_CASE("DLL Injection: HostMappedAndShellcode + Threadless", "[hooker][hostmapped][threadless]") {
    TestDllInjection(HOSTMAPPED_INJECTION, THREADLESS_INJECTION);
}

TEST_CASE("DLL Injection: Reflective + CreateRemoteThread", "[hooker][reflective][createremotethread]") {
    TestDllInjection(REFLECTIVE_INJECTION, CREATE_REMOTE_THREAD);
}
TEST_CASE("DLL Injection: Reflective + HijackThread", "[hooker][inject][reflective][hijackthread]") {
    TestDllInjection(REFLECTIVE_INJECTION, HIJACK_THREAD);
}
TEST_CASE("DLL Injection: Reflective + QueueUserAPC2", "[hooker][reflective][queueuserapc2]") {
    TestDllInjection(REFLECTIVE_INJECTION, QUEUE_USER_APC2);
}
TEST_CASE("DLL Injection: Reflective + Threadless", "[hooker][reflective][threadless]") {
    TestDllInjection(REFLECTIVE_INJECTION, THREADLESS_INJECTION);
}