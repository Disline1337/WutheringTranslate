#include <pch.h>
#include "ManualImports/ManualImports.hpp"
#include "Net/ServerConnection.hpp"
#include "Utils/CrashHandler.hpp"

// Resolve a function address via ManualImports and hook it with MH_CreateHook.
// No IAT dependency — ACE cannot see our import table.
static bool ResolveAndHook(HMODULE hMod, const char* fnName, LPVOID detour, LPVOID* original)
{
	auto addr = g_pManualImports->GetProcAddress(hMod, fnv::hash_runtime(fnName));
	if (!addr) return false;
	return MH_CreateHook(addr, detour, original) == MH_OK;
}

static std::vector<HookInfo> CollectHookStatus()
{
	std::vector<HookInfo> hooks;
	hooks.push_back({"LoadLibraryA",   (uint64_t)Hooks::oLoadLibraryA,   Hooks::oLoadLibraryA != nullptr});
	hooks.push_back({"LoadLibraryW",   (uint64_t)Hooks::oLoadLibraryW,   Hooks::oLoadLibraryW != nullptr});
	hooks.push_back({"LoadLibraryExA", (uint64_t)Hooks::oLoadLibraryExA, Hooks::oLoadLibraryExA != nullptr});
	hooks.push_back({"LoadLibraryExW", (uint64_t)Hooks::oLoadLibraryExW, Hooks::oLoadLibraryExW != nullptr});
	hooks.push_back({"LdrLoadDll",     (uint64_t)Hooks::oLdrLoadDll,     Hooks::oLdrLoadDll != nullptr});
	hooks.push_back({"IsDebuggerPresent", (uint64_t)Hooks::oIsDebuggerPresent, Hooks::oIsDebuggerPresent != nullptr});
	hooks.push_back({"NtQueryInformationProcess", (uint64_t)Hooks::oNtQueryInformationProcess, Hooks::oNtQueryInformationProcess != nullptr});
	hooks.push_back({"AddVectoredExceptionHandler", (uint64_t)Hooks::oAddVectoredExceptionHandler, Hooks::oAddVectoredExceptionHandler != nullptr});
	hooks.push_back({"Process32FirstW", (uint64_t)Hooks::oProcess32FirstW, Hooks::oProcess32FirstW != nullptr});
	hooks.push_back({"Process32NextW",  (uint64_t)Hooks::oProcess32NextW,  Hooks::oProcess32NextW != nullptr});
	hooks.push_back({"NtProtectVirtualMemory", (uint64_t)Hooks::oNtProtectVirtualMemory, Hooks::oNtProtectVirtualMemory != nullptr});
	return hooks;
}

bool start()
{
	// 0. Resolve all WinAPI imports manually (no IAT)
	g_pManualImports->Start();

#ifndef _PROD
	CLogger::Init();
	CLogger::EnableFileLogging("ace_bypass_log.txt");
#endif

	// 1. Connect to server first — no connection = no work
	if (!ModuleConnectToServer())
	{
#ifndef _PROD
		CLogger::Log("[Module] Failed to connect to server, aborting\n");
#endif
		return false;
	}

	g_Running = true;

	// 1.5. Install VEH crash handler (before we hook AddVectoredExceptionHandler!)
	CrashHandler::Install();

	// 2. Install hooks via ManualImports resolve + MH_CreateHook (no MH_CreateHookApi)
	if (MH_Initialize() != MH_OK) return false;

	auto hKernel32   = g_pManualImports->GetModuleHandle<HMODULE>(FNV("kernel32.dll"));
	auto hKernelBase = g_pManualImports->GetModuleHandle<HMODULE>(FNV("kernelbase.dll"));
	auto hNtdll      = g_pManualImports->GetModuleHandle<HMODULE>(FNV("ntdll.dll"));

	// DLL loading — block ace-trace.dll and ace-safe.dll
	ResolveAndHook(hKernel32, "LoadLibraryA",   &Hooks::hkLoadLibraryA,   (LPVOID*)&Hooks::oLoadLibraryA);
	ResolveAndHook(hKernel32, "LoadLibraryW",   &Hooks::hkLoadLibraryW,   (LPVOID*)&Hooks::oLoadLibraryW);
	ResolveAndHook(hKernel32, "LoadLibraryExA", &Hooks::hkLoadLibraryExA, (LPVOID*)&Hooks::oLoadLibraryExA);
	ResolveAndHook(hKernel32, "LoadLibraryExW", &Hooks::hkLoadLibraryExW, (LPVOID*)&Hooks::oLoadLibraryExW);
	ResolveAndHook(hNtdll,    "LdrLoadDll",     &Hooks::hkLdrLoadDll,     (LPVOID*)&Hooks::oLdrLoadDll);

	// Anti-debug
	ResolveAndHook(hKernelBase, "IsDebuggerPresent",       &Hooks::IsDebuggerPresent_hk,       (LPVOID*)&Hooks::oIsDebuggerPresent);
	ResolveAndHook(hNtdll,      "NtQueryInformationProcess", &Hooks::NtQueryInformationProcess_hk, (LPVOID*)&Hooks::oNtQueryInformationProcess);

	// Block ACE VEH
	ResolveAndHook(hKernel32, "AddVectoredExceptionHandler", &Hooks::AddVectoredExceptionHandler_hk, (LPVOID*)&Hooks::oAddVectoredExceptionHandler);

	// Process enumeration — hide from ACE
	ResolveAndHook(hKernel32, "Process32FirstW", &Hooks::Process32FirstW_hk, (LPVOID*)&Hooks::oProcess32FirstW);
	ResolveAndHook(hKernel32, "Process32NextW",  &Hooks::Process32NextW_hk,  (LPVOID*)&Hooks::oProcess32NextW);

	// NtProtectVirtualMemory — trigger deferred hooks on Themida unpack
	ResolveAndHook(hNtdll, "NtProtectVirtualMemory", &Hooks::NtProtectVirtualMemory_hk, (LPVOID*)&Hooks::oNtProtectVirtualMemory);

	if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) return false;

	// 3. Report hook status to server
	auto hookStatus = CollectHookStatus();
	bool allOk = true;
	for (const auto& h : hookStatus)
		if (!h.ok) allOk = false;
	ModuleSendHookStatus(allOk, hookStatus);

	// 4. Start heartbeat thread
	CreateThread(nullptr, 0, HeartbeatThread, nullptr, 0, nullptr);

	g_pManualImports->Sleep(5000);
	return true;
}

BOOL WINAPI DllMain(HMODULE hMod, DWORD dwReason, LPVOID)
{
	if (dwReason == DLL_PROCESS_ATTACH) {
		DisableThreadLibraryCalls(hMod);
		if (!start()) return FALSE;
	}
	else if (dwReason == DLL_PROCESS_DETACH) {
		g_Running = false;
		CrashHandler::Uninstall();
		MH_DisableHook(MH_ALL_HOOKS);
		g_ServerConnection.Disconnect();
	}
	return TRUE;
}
