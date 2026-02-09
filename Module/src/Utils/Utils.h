#pragma once
#include <string>
#include <windows.h>

namespace utils
{
	DWORD64 ScanPattern(std::string moduleName, std::string pattern);
	bool CreateHookAtAddress(void* target, void* detour, void** original);
}
