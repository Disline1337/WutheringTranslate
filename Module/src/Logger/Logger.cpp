#ifndef _PROD
#include "Logger.hpp"
#include <cstdio>
#include <ctime>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <color.hpp>
#include <iostream>

void* CLogger::hstdout = nullptr;
std::ofstream CLogger::logFile;
std::mutex CLogger::logMutex;
bool CLogger::fileLoggingEnabled = false;

bool CLogger::Init()
{
    if (::AllocConsole() == 0)
        return false;

    SetConsoleTitleA("Senko's ACE disabler X)");

	hstdout = GetStdHandle(STD_OUTPUT_HANDLE);

	return true;
}

static std::mutex consoleLogMutex;

void CLogger::Log(std::string format, ...)
{
	std::scoped_lock lock(consoleLogMutex);
	format.append("\n");
	va_list list;
	va_start(list, format);
	char buffer[256];
	(void)vsnprintf(buffer, sizeof(buffer), format.data(), list);
	
	// Устанавливаем синий цвет и выводим через тот же handle, что использует игра
	hue::set_text("light blue");
	WriteConsoleA(hstdout, buffer, strlen(buffer), NULL, NULL);
	hue::reset();
	
	va_end(list);
}

void CLogger::Log(std::wstring format, ...)
{
	format.append(L"\n");
	va_list list;
	va_start(list, format);
	wchar_t buffer[256];
	(void)vswprintf(buffer, sizeof(buffer), format.data(), list);
	WriteConsoleW(hstdout, buffer, wcslen(buffer), NULL, NULL);
	va_end(list);
}

void CLogger::EnableFileLogging(const char* filename)
{
	std::lock_guard<std::mutex> lock(logMutex);
	
	if (logFile.is_open())
		logFile.close();
	
	logFile.open(filename, std::ios::out | std::ios::app);
	if (logFile.is_open())
	{
		fileLoggingEnabled = true;
		
		// Записываем заголовок с датой и временем запуска
		auto now = std::chrono::system_clock::now();
		auto time = std::chrono::system_clock::to_time_t(now);
		struct tm timeinfo;
		localtime_s(&timeinfo, &time);
		
		logFile << "\n========================================\n";
		logFile << "ACE Bypass Log Session Started\n";
		logFile << "Date: " << std::put_time(&timeinfo, "%Y-%m-%d %H:%M:%S") << "\n";
		logFile << "========================================\n\n";
		logFile.flush();
		
		Log("File logging enabled: %s", filename);
	}
	else
	{
		Log("Failed to open log file: %s", filename);
	}
}

void CLogger::LogToFile(const char* category, const char* format, ...)
{
	if (!fileLoggingEnabled || !logFile.is_open())
		return;
	
	std::lock_guard<std::mutex> lock(logMutex);
	
	// Получаем текущее время с миллисекундами
	auto now = std::chrono::system_clock::now();
	auto time = std::chrono::system_clock::to_time_t(now);
	auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
	
	struct tm timeinfo;
	localtime_s(&timeinfo, &time);
	
	// Форматируем сообщение
	va_list list;
	va_start(list, format);
	char buffer[2048];
	vsnprintf(buffer, sizeof(buffer), format, list);
	va_end(list);
	
	// Записываем в файл: [HH:MM:SS.mmm] [CATEGORY] Message
	logFile << "[" << std::put_time(&timeinfo, "%H:%M:%S") 
	        << "." << std::setfill('0') << std::setw(3) << ms.count() << "] "
	        << "[" << category << "] " 
	        << buffer << "\n";
	logFile.flush();
}
#endif

