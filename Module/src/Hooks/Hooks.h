#pragma once
#include <atomic>
#include <pch.h>
#include <TlHelp32.h>

namespace Hooks
{
	// ============================================
	// PAK Bypass
	// ============================================

	using tPakFile_LoadAndVerifyIndices = char(__fastcall*)(__int64, __int64*);
	inline tPakFile_LoadAndVerifyIndices oPakFile_LoadAndVerifyIndices;
	char __fastcall PakFile_LoadAndVerifyIndices_hk(__int64 a1, __int64* a2);

	using tCheckFileSha1 = bool(__fastcall*)(__int64, void*, void*);
	inline tCheckFileSha1 oCheckFileSha1;
	bool __fastcall CheckFileSha1_hk(__int64 a1, void* a2, void* a3);

	using tCheckFileSha1_Alt = bool(__fastcall*)(__int64, void*, void*);
	inline tCheckFileSha1_Alt oCheckFileSha1_Alt;
	bool __fastcall CheckFileSha1_Alt_hk(__int64 a1, void* a2, void* a3);

	using tPakChunk_VerifySignature = char(__fastcall*)(__int64, int*);
	inline tPakChunk_VerifySignature oPakChunk_VerifySignature;
	char __fastcall PakChunk_VerifySignature_hk(__int64 a1, int* a2);

	// ============================================
	// ACE Bypass
	// ============================================

	using tACE_LuaExecuteScript = __int64(__fastcall*)(__int64, unsigned int, void*, void*);
	inline tACE_LuaExecuteScript oACE_LuaExecuteScript;
	__int64 __fastcall ACE_LuaExecuteScript_hk(__int64 a1, unsigned int a2, void* a3, void* a4);

	using tACE_NativeIntegrityInit = char(__fastcall*)();
	inline tACE_NativeIntegrityInit oACE_NativeIntegrityInit;
	char __fastcall ACE_NativeIntegrityInit_hk();

	// ============================================
	// WinAPI hooks (installed via MH_CreateHookApi)
	// ============================================

	using tNtProtectVirtualMemory = NTSTATUS(__stdcall*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
	inline tNtProtectVirtualMemory oNtProtectVirtualMemory;
	NTSTATUS __stdcall NtProtectVirtualMemory_hk(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);

	using tIsDebuggerPresent = BOOL(WINAPI*)();
	inline tIsDebuggerPresent oIsDebuggerPresent;
	BOOL WINAPI IsDebuggerPresent_hk();

	using tNtQueryInformationProcess = NTSTATUS(__stdcall*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
	inline tNtQueryInformationProcess oNtQueryInformationProcess;
	NTSTATUS __stdcall NtQueryInformationProcess_hk(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

	using tAddVectoredExceptionHandler = PVOID(WINAPI*)(ULONG, PVECTORED_EXCEPTION_HANDLER);
	inline tAddVectoredExceptionHandler oAddVectoredExceptionHandler;
	PVOID WINAPI AddVectoredExceptionHandler_hk(ULONG, PVECTORED_EXCEPTION_HANDLER);

	using tProcess32FirstW = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
	inline tProcess32FirstW oProcess32FirstW;
	BOOL WINAPI Process32FirstW_hk(HANDLE, LPPROCESSENTRY32W);

	using tProcess32NextW = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
	inline tProcess32NextW oProcess32NextW;
	BOOL WINAPI Process32NextW_hk(HANDLE, LPPROCESSENTRY32W);

	using tLoadLibraryA = HMODULE(WINAPI*)(LPCSTR);
	inline tLoadLibraryA oLoadLibraryA;
	HMODULE WINAPI hkLoadLibraryA(LPCSTR);

	using tLoadLibraryW = HMODULE(WINAPI*)(LPCWSTR);
	inline tLoadLibraryW oLoadLibraryW;
	HMODULE WINAPI hkLoadLibraryW(LPCWSTR);

	using tLoadLibraryExA = HMODULE(WINAPI*)(LPCSTR, HANDLE, DWORD);
	inline tLoadLibraryExA oLoadLibraryExA;
	HMODULE WINAPI hkLoadLibraryExA(LPCSTR, HANDLE, DWORD);

	using tLoadLibraryExW = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
	inline tLoadLibraryExW oLoadLibraryExW;
	HMODULE WINAPI hkLoadLibraryExW(LPCWSTR, HANDLE, DWORD);

	using tLdrLoadDll = NTSTATUS(NTAPI*)(PWCHAR, PULONG, PUNICODE_STRING, PHANDLE);
	inline tLdrLoadDll oLdrLoadDll;
	NTSTATUS NTAPI hkLdrLoadDll(PWCHAR, PULONG, PUNICODE_STRING, PHANDLE);

	// ============================================
	// Deferred hook installation
	// ============================================
	void TryInstallPakHooks();
	void TryInstallACEHooks();

	const char* GetModuleNameFromAddress(void* address);
}
