#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include "MinHook/MinHook.h"
#ifndef _PROD
#include "Logger/Logger.hpp"
#endif
#include "Hooks/Hooks.h"
#include "Utils/Utils.h"
