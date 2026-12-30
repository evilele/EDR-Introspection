#pragma once

#include <string>
#include <vector>

#ifndef HANDLE
typedef void* HANDLE;
#endif

#ifndef DWORD
typedef unsigned long DWORD;
#endif

enum Injection {
    LOADLIBRARY_INJECTION,
    HOSTMAPPED_INJECTION,
    REFLECTIVE_INJECTION,
    STOP_INJECTION
};

enum Executor {
	NULL_EXECUTOR,
	CREATE_REMOTE_THREAD,
    HIJACK_THREAD,
    QUEUE_USER_APC2,
    THREADLESS_INJECTION
};

extern std::string g_libThreadlessHook;
extern std::string g_funcThreadlessHook;

bool InjectDll(DWORD pid, const std::string& dllPath, HANDLE hProcess, Injection injectionType, Executor execType, int riskInstabilityOpt, bool debugOpt, bool noTimeoutOpt);
std::string GetInjectTypeStr(Injection injectType);
std::string GetExecutorTypeStr(Executor execType);
std::vector<HANDLE> GetFullAccessThreads(DWORD targetProcessId);
HANDLE FindOptimalThread(const std::vector<HANDLE>& hThreads, Executor execType);