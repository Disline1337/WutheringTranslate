#pragma once
#include <windows.h>
#include <string>
#include <fstream>
#include <mutex>

class CLogger
{
	static void* hstdout;
	static std::ofstream logFile;
	static std::mutex logMutex;
	static bool fileLoggingEnabled;
public:
	static bool Init();
	static void Log(std::string format, ...);
	static void Log(std::wstring format, ...);
	static void LogToFile(const char* category, const char* format, ...);
	static void EnableFileLogging(const char* filename);
};