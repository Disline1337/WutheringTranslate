#include "Utils.h"
#include <Psapi.h>
#include "MinHook/MinHook.h"

namespace utils {

	DWORD64 ScanPattern(std::string moduleName, std::string pattern)
	{
#define in_range(x,a,b) (x>=a && x<=b)
#define get_bits(x) (in_range((x&(~0x20)),'A','F') ? ((x&(~0x20))-'A'+0xA) : (in_range(x,'0','9') ? x-'0' : 0))
#define get_byte(x) (get_bits(x[0])<<4 | get_bits(x[1]))

		HMODULE hModule = GetModuleHandleA(moduleName.c_str());
		if (!hModule) {
			// Case-insensitive fallback
			HMODULE hMods[1024]; DWORD cb;
			if (EnumProcessModules(GetCurrentProcess(), hMods, sizeof(hMods), &cb)) {
				for (unsigned i = 0; i < cb/sizeof(HMODULE); i++) {
					char name[MAX_PATH];
					if (GetModuleFileNameA(hMods[i], name, MAX_PATH)) {
						const char* f = strrchr(name, '\\');
						if (_stricmp(f ? f+1 : name, moduleName.c_str()) == 0)
							{ hModule = hMods[i]; break; }
					}
				}
			}
		}
		if (!hModule) return 0;

		MODULEINFO mi;
		if (!GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(mi))) return 0;

		DWORD64 start = (DWORD64)mi.lpBaseOfDll, end = start + mi.SizeOfImage;
		const char* pat = pattern.c_str();
		DWORD64 firstMatch = 0, cur = start;

		while (cur < end) {
			MEMORY_BASIC_INFORMATION mbi;
			if (!VirtualQuery((LPCVOID)cur, &mbi, sizeof(mbi))) { cur += 0x1000; pat = pattern.c_str(); firstMatch = 0; continue; }
			bool readable = (mbi.State == MEM_COMMIT) &&
				(mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY|PAGE_WRITECOPY)) &&
				!(mbi.Protect & (PAGE_GUARD|PAGE_NOACCESS));
			if (!readable) {
				DWORD64 re = (DWORD64)mbi.BaseAddress + mbi.RegionSize;
				cur = re > cur ? re : cur + 0x1000;
				pat = pattern.c_str(); firstMatch = 0; continue;
			}
			DWORD64 re = (DWORD64)mbi.BaseAddress + mbi.RegionSize;
			if (re > end) re = end;
			for (; cur < re; cur++) {
				if (!*pat) return firstMatch;
				if (*(PBYTE)pat=='\?' || *(BYTE*)cur==get_byte(pat)) {
					if (!firstMatch) firstMatch = cur;
					if (!pat[2]) return firstMatch;
					if (*(PWORD)pat=='\?\?' || *(PBYTE)pat!='\?') pat+=3; else pat+=2;
				} else { pat = pattern.c_str(); firstMatch = 0; }
			}
		}
		return 0;
#undef in_range
#undef get_bits
#undef get_byte
	}

	bool CreateHookAtAddress(void* target, void* detour, void** original) {
		if (MH_CreateHook(target, detour, original) == MH_OK) { MH_EnableHook(target); return true; }
		return false;
	}
}
