#pragma once
#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <cstdint>
#include <string>

// VEH-based crash handler with minidump generation.
// Loads dbghelp.dll dynamically — works in manually mapped DLLs.
namespace CrashHandler
{
    using MiniDumpWriteDump_t = BOOL(WINAPI*)(
        HANDLE hProcess, DWORD ProcessId, HANDLE hFile,
        MINIDUMP_TYPE DumpType,
        PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
        PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
        PMINIDUMP_CALLBACK_INFORMATION CallbackParam);

    inline PVOID g_VehHandle = nullptr;

    // Build dump file path next to the game executable
    inline std::string GetDumpPath()
    {
        char path[MAX_PATH]{};
        GetModuleFileNameA(nullptr, path, MAX_PATH);

        // Replace .exe with _crash_<timestamp>.dmp
        std::string p(path);
        auto dot = p.rfind('.');
        if (dot != std::string::npos)
            p = p.substr(0, dot);

        SYSTEMTIME st;
        GetLocalTime(&st);
        char suffix[64];
        sprintf_s(suffix, "_crash_%04d%02d%02d_%02d%02d%02d.dmp",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

        return p + suffix;
    }

    inline bool WriteMiniDump(EXCEPTION_POINTERS* pExInfo)
    {
        HMODULE hDbgHelp = LoadLibraryA("dbghelp.dll");
        if (!hDbgHelp)
            return false;

        auto pMiniDumpWriteDump = (MiniDumpWriteDump_t)GetProcAddress(hDbgHelp, "MiniDumpWriteDump");
        if (!pMiniDumpWriteDump)
            return false;

        std::string dumpPath = GetDumpPath();

        HANDLE hFile = CreateFileA(dumpPath.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return false;

        MINIDUMP_EXCEPTION_INFORMATION mei{};
        mei.ThreadId = GetCurrentThreadId();
        mei.ExceptionPointers = pExInfo;
        mei.ClientPointers = FALSE;

        BOOL ok = pMiniDumpWriteDump(
            GetCurrentProcess(), GetCurrentProcessId(), hFile,
            (MINIDUMP_TYPE)(MiniDumpWithDataSegs | MiniDumpWithHandleData |
                            MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules),
            &mei, nullptr, nullptr);

        CloseHandle(hFile);
        return ok != FALSE;
    }

    inline const char* ExceptionCodeToString(DWORD code)
    {
        switch (code)
        {
        case EXCEPTION_ACCESS_VIOLATION:         return "ACCESS_VIOLATION";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return "ARRAY_BOUNDS_EXCEEDED";
        case EXCEPTION_BREAKPOINT:               return "BREAKPOINT";
        case EXCEPTION_DATATYPE_MISALIGNMENT:    return "DATATYPE_MISALIGNMENT";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return "FLT_DIVIDE_BY_ZERO";
        case EXCEPTION_FLT_OVERFLOW:             return "FLT_OVERFLOW";
        case EXCEPTION_GUARD_PAGE:               return "GUARD_PAGE";
        case EXCEPTION_ILLEGAL_INSTRUCTION:      return "ILLEGAL_INSTRUCTION";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:       return "INT_DIVIDE_BY_ZERO";
        case EXCEPTION_INT_OVERFLOW:             return "INT_OVERFLOW";
        case EXCEPTION_INVALID_HANDLE:           return "INVALID_HANDLE";
        case EXCEPTION_PRIV_INSTRUCTION:         return "PRIV_INSTRUCTION";
        case EXCEPTION_SINGLE_STEP:              return "SINGLE_STEP";
        case EXCEPTION_STACK_OVERFLOW:           return "STACK_OVERFLOW";
        case EXCEPTION_IN_PAGE_ERROR:            return "IN_PAGE_ERROR";
        default:                                 return "UNKNOWN";
        }
    }

    inline LONG CALLBACK VehHandler(EXCEPTION_POINTERS* pExInfo)
    {
        if (!pExInfo || !pExInfo->ExceptionRecord)
            return EXCEPTION_CONTINUE_SEARCH;

        DWORD code = pExInfo->ExceptionRecord->ExceptionCode;

        // Skip non-fatal / debugger exceptions
        if (code == EXCEPTION_BREAKPOINT ||
            code == EXCEPTION_SINGLE_STEP ||
            code == DBG_PRINTEXCEPTION_C ||
            code == 0x406D1388 ||            // SetThreadName
            code == 0xE06D7363 ||            // C++ exception (SEH)
            code == 0x8001010D)              // RPC_E_SERVERFAULT
            return EXCEPTION_CONTINUE_SEARCH;

        // Only handle fatal crashes
        auto* ctx = pExInfo->ContextRecord;
        auto* rec = pExInfo->ExceptionRecord;

        char info[512];
        sprintf_s(info,
            "Exception 0x%08X (%s) at RIP=0x%llX\n"
            "RAX=0x%llX RCX=0x%llX RDX=0x%llX RBX=0x%llX\n"
            "RSP=0x%llX RBP=0x%llX RSI=0x%llX RDI=0x%llX\n"
            "R8=0x%llX R9=0x%llX R10=0x%llX R11=0x%llX",
            code, ExceptionCodeToString(code),
            (unsigned long long)ctx->Rip,
            (unsigned long long)ctx->Rax, (unsigned long long)ctx->Rcx,
            (unsigned long long)ctx->Rdx, (unsigned long long)ctx->Rbx,
            (unsigned long long)ctx->Rsp, (unsigned long long)ctx->Rbp,
            (unsigned long long)ctx->Rsi, (unsigned long long)ctx->Rdi,
            (unsigned long long)ctx->R8,  (unsigned long long)ctx->R9,
            (unsigned long long)ctx->R10, (unsigned long long)ctx->R11);

        // Try to send crash info to server before dumping
        try { ModuleSendAceLog("CRASH", info); } catch (...) {}

        // Write minidump
        bool dumpOk = WriteMiniDump(pExInfo);

        std::string dumpPath = dumpOk ? GetDumpPath() : "FAILED";

        char msg[1024];
        sprintf_s(msg,
            "=== CRASH DETECTED ===\n%s\nDump: %s\n",
            info, dumpPath.c_str());

        OutputDebugStringA(msg);

        // Also log to file if possible
        HANDLE hLog = CreateFileA("ace_crash.log", GENERIC_WRITE, FILE_SHARE_READ,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hLog != INVALID_HANDLE_VALUE)
        {
            DWORD written;
            WriteFile(hLog, msg, (DWORD)strlen(msg), &written, nullptr);
            CloseHandle(hLog);
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    inline void Install()
    {
        g_VehHandle = AddVectoredExceptionHandler(1, VehHandler); // first handler
    }

    inline void Uninstall()
    {
        if (g_VehHandle)
        {
            RemoveVectoredExceptionHandler(g_VehHandle);
            g_VehHandle = nullptr;
        }
    }
}
