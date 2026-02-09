#include "Hooks.h"
#include <algorithm>
#include <intrin.h>
#include <Psapi.h>

namespace Hooks
{
	static std::atomic<bool> pakVerifyHooked{false}, checkSha1Hooked{false};
	static std::atomic<bool> checkSha1AltHooked{false}, pakChunkVerifyHooked{false};
	static std::atomic<bool> pakHooksPending{false};
	static std::atomic<bool> aceLuaExecHooked{false}, aceIntegrityHooked{false};
	static std::atomic<bool> aceHooksPending{false};

	static bool IsLoaderLockHeld() {
		BYTE* peb = (BYTE*)__readgsqword(0x60);
		if (!peb) return false;
		auto ldr = *(PRTL_CRITICAL_SECTION*)(peb + 0x110);
		return ldr && (DWORD)(ULONG_PTR)ldr->OwningThread == GetCurrentThreadId();
	}

	const char* GetModuleNameFromAddress(void* address) {
		static thread_local char buf[MAX_PATH];
		HMODULE hm = NULL;
		if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
			GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)address, &hm)
			&& GetModuleFileNameA(hm, buf, MAX_PATH)) {
			const char* f = strrchr(buf, '\\');
			return f ? f + 1 : buf;
		}
		return "Unknown";
	}

	static bool ContainsDllName(const char* p, const char* d) {
		std::string l(p);
		std::transform(l.begin(), l.end(), l.begin(), ::tolower);
		return l.find(d) != std::string::npos;
	}
	static bool ContainsDllNameW(const wchar_t* p, const wchar_t* d) {
		std::wstring l(p);
		std::transform(l.begin(), l.end(), l.begin(), ::towlower);
		return l.find(d) != std::wstring::npos;
	}
	static bool ShouldBlockDll(const char* n) {
		return ContainsDllName(n,"ace-trace.dll") || ContainsDllName(n,"ace-safe.dll");
	}
	static bool ShouldBlockDllW(const wchar_t* n) {
		return ContainsDllNameW(n,L"ace-trace.dll") || ContainsDllNameW(n,L"ace-safe.dll");
	}

	HMODULE WINAPI hkLoadLibraryA(LPCSTR f)  { return ShouldBlockDll(f)  ? NULL : oLoadLibraryA(f); }
	HMODULE WINAPI hkLoadLibraryW(LPCWSTR f) { return ShouldBlockDllW(f) ? NULL : oLoadLibraryW(f); }
	HMODULE WINAPI hkLoadLibraryExA(LPCSTR f, HANDLE h, DWORD d)  { return ShouldBlockDll(f)  ? NULL : oLoadLibraryExA(f,h,d); }
	HMODULE WINAPI hkLoadLibraryExW(LPCWSTR f, HANDLE h, DWORD d) { return ShouldBlockDllW(f) ? NULL : oLoadLibraryExW(f,h,d); }

	static bool CheckBlockDllSEH(PUNICODE_STRING m, bool* block) {
		*block = false;
		__try {
			USHORT len = m->Length / sizeof(wchar_t);
			if (!len || len > 512) return true;
			volatile wchar_t t = m->Buffer[len-1]; (void)t;
			if (len >= 11 && _wcsnicmp(m->Buffer, L"api-ms-win-", 11) == 0) return true;
			wchar_t c[256]; USHORT cl = len >= 255 ? 255 : len;
			for (USHORT i=0; i<cl; i++) c[i] = m->Buffer[i]; c[cl] = 0;
			*block = ShouldBlockDllW(c);
			return true;
		} __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
	}

	NTSTATUS NTAPI hkLdrLoadDll(PWCHAR path, PULONG flags, PUNICODE_STRING name, PHANDLE handle) {
		if (!name || !name->Buffer || !name->Length)
			return oLdrLoadDll(path, flags, name, handle);
		bool block = false;
		if (CheckBlockDllSEH(name, &block) && block) {
			if (handle) *handle = NULL;
			return STATUS_DLL_NOT_FOUND;
		}
		NTSTATUS s = oLdrLoadDll(path, flags, name, handle);
		if (NT_SUCCESS(s) && handle && *handle) {
			wchar_t mp[MAX_PATH];
			if (GetModuleFileNameW((HMODULE)*handle, mp, MAX_PATH) && ContainsDllNameW(mp, L"ace-base64.dll")) {
				Sleep(50);
				TryInstallACEHooks();
			}
		}
		return s;
	}

	BOOL WINAPI IsDebuggerPresent_hk() { return FALSE; }

	NTSTATUS __stdcall NtQueryInformationProcess_hk(HANDLE ph, PROCESSINFOCLASS pic,
		PVOID pi, ULONG pil, PULONG rl) {
		auto s = oNtQueryInformationProcess(ph, pic, pi, pil, rl);
		if (!NT_SUCCESS(s)) return s;
		switch (pic) {
		case ProcessBasicInformation: reinterpret_cast<uint8_t*>(__readgsqword(0x60))[0x02]=0; break;
		case ProcessDebugPort: *((HANDLE*)pi)=nullptr; break;
		case 31: *((ULONG*)pi)=0; break; // ProcessDebugFlags
		}
		return s;
	}

	PVOID WINAPI AddVectoredExceptionHandler_hk(ULONG first, PVECTORED_EXCEPTION_HANDLER handler) {
		const char* m = GetModuleNameFromAddress(_ReturnAddress());
		if (strstr(m,"ace-")||strstr(m,"ACE-")) return (PVOID)0xDEAD;
		return oAddVectoredExceptionHandler(first, handler);
	}

	BOOL WINAPI Process32FirstW_hk(HANDLE h, LPPROCESSENTRY32W p) {
		const char* m = GetModuleNameFromAddress(_ReturnAddress());
		if (strstr(m,"ace-")||strstr(m,"ACE-")) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
		return oProcess32FirstW(h, p);
	}
	BOOL WINAPI Process32NextW_hk(HANDLE h, LPPROCESSENTRY32W p) {
		const char* m = GetModuleNameFromAddress(_ReturnAddress());
		if (strstr(m,"ace-")||strstr(m,"ACE-")) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
		return oProcess32NextW(h, p);
	}

	char __fastcall PakFile_LoadAndVerifyIndices_hk(__int64 a1, __int64* a2) { oPakFile_LoadAndVerifyIndices(a1,a2); return 1; }
	bool __fastcall CheckFileSha1_hk(__int64, void*, void*) { return true; }
	bool __fastcall CheckFileSha1_Alt_hk(__int64, void*, void*) { return true; }
	char __fastcall PakChunk_VerifySignature_hk(__int64, int*) { return 1; }

	__int64 __fastcall ACE_LuaExecuteScript_hk(__int64, unsigned int, void*, void*) { return 0; }
	char __fastcall ACE_NativeIntegrityInit_hk() { return 1; }

	void TryInstallPakHooks() {
		if (pakHooksPending.load()) return;
		if (pakVerifyHooked && checkSha1Hooked && checkSha1AltHooked && pakChunkVerifyHooked) return;
		bool exp = false;
		if (!pakHooksPending.compare_exchange_strong(exp, true)) return;
		const char* exe = "Client-Win64-Shipping.exe";
		auto rcall = [](DWORD64 a) -> DWORD64 { return a ? a+5+*(int32_t*)(a+1) : 0; };
		auto ok = [](DWORD64 a) -> bool { return a && *(BYTE*)a!=0 && *(BYTE*)a!=0xCC; };
		auto hook = [&](const char* pat, void* det, void** orig, std::atomic<bool>& f, bool call) {
			if (f.load()) return;
			DWORD64 a = utils::ScanPattern(exe, pat);
			if (call) a = rcall(a);
			if (ok(a) && utils::CreateHookAtAddress((void*)a, det, orig)) f.store(true);
		};
		hook("E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 49 8B D6 48 8B CB E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 83 7B",
			&PakFile_LoadAndVerifyIndices_hk, (void**)&oPakFile_LoadAndVerifyIndices, pakVerifyHooked, true);
		hook("48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 ? 48 81 EC ? ? ? ? 0F 29 B4 24 ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 45 ? 49 8B D8",
			&CheckFileSha1_hk, (void**)&oCheckFileSha1, checkSha1Hooked, false);
		hook("40 55 53 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC ? ? ? ? 0F 29 B4 24",
			&CheckFileSha1_Alt_hk, (void**)&oCheckFileSha1_Alt, checkSha1AltHooked, false);
		hook("E8 ? ? ? ? EB ? 48 8B 47 ? 48 85 C0 74 ? 44 39 68",
			&PakChunk_VerifySignature_hk, (void**)&oPakChunk_VerifySignature, pakChunkVerifyHooked, true);
		pakHooksPending.store(false);
	}

	void TryInstallACEHooks() {
		if (aceHooksPending.load()) return;
		if (aceLuaExecHooked && aceIntegrityHooked) return;
		bool exp = false;
		if (!aceHooksPending.compare_exchange_strong(exp, true)) return;
		const char* ace = "ace-base64.dll";
		if (!aceLuaExecHooked.load()) {
			DWORD64 a = utils::ScanPattern(ace, "40 53 55 56 57 41 54 41 56 41 57 48 83 EC 70 48 C7 44 24 ? FE FF FF FF 48 8B 05");
			if (a && utils::CreateHookAtAddress((void*)a, &ACE_LuaExecuteScript_hk, (void**)&oACE_LuaExecuteScript))
				aceLuaExecHooked.store(true);
		}
		if (!aceIntegrityHooked.load()) {
			DWORD64 a = utils::ScanPattern(ace, "40 53 48 83 EC 30 48 C7 44 24 ? FE FF FF FF E8 ? ? ? ? 85 C0 74");
			if (a && utils::CreateHookAtAddress((void*)a, &ACE_NativeIntegrityInit_hk, (void**)&oACE_NativeIntegrityInit))
				aceIntegrityHooked.store(true);
		}
		aceHooksPending.store(false);
	}

	NTSTATUS NtProtectVirtualMemory_hk(HANDLE ph, PVOID* ba, PSIZE_T rs, ULONG np, PULONG op) {
		auto ret = oNtProtectVirtualMemory(ph, ba, rs, np, op);
		if (!(np & 0xF0) || IsLoaderLockHeld()) return ret;
		static DWORD tls = TlsAlloc();
		if (tls != TLS_OUT_OF_INDEXES && TlsGetValue(tls)) return ret;
		static std::atomic<DWORD> last{0};
		DWORD now = GetTickCount();
		if (now - last.load(std::memory_order_relaxed) < 500) return ret;
		last.store(now, std::memory_order_relaxed);
		if (tls != TLS_OUT_OF_INDEXES) TlsSetValue(tls, (LPVOID)1);
		TryInstallPakHooks();
		TryInstallACEHooks();
		if (tls != TLS_OUT_OF_INDEXES) TlsSetValue(tls, nullptr);
		return ret;
	}
}
