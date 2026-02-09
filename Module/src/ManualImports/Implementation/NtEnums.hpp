#pragma once

#include <Windows.h>
#include <winternl.h>

// NT_SUCCESS / NT_FAIL macros (may already be defined)
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#ifndef NT_FAIL
#define NT_FAIL(Status) ((NTSTATUS)(Status) < 0)
#endif

// ProcessDebugPort / ProcessDebugFlags values for NtQueryInformationProcess
// Already part of PROCESSINFOCLASS in <winternl.h>, but some SDKs only define a subset.
// We use the numeric values directly in code to avoid conflicts.
// ProcessBasicInformation = 0, ProcessDebugPort = 7, ProcessDebugFlags = 31

// Extended system information classes (not in standard headers)
typedef enum _SYSTEM_INFORMATION_CLASS1
{
	SystemBasicInformation1,
	SystemProcessorInformation,
	SystemPerformanceInformation1,
	SystemTimeOfDayInformation1,
	SystemPathInformation,
	SystemProcessInformation1,      // 5
	SystemCallCountInformation,
	SystemDeviceInformation,
	SystemProcessorPerformanceInformation1,
	SystemFlagsInformation,
	SystemCallTimeInformation,       // 10
	SystemModuleInformation,
	SystemLocksInformation,
	SystemStackTraceInformation,
	SystemPagedPoolInformation,
	SystemNonPagedPoolInformation,
	SystemHandleInformation,
	SystemObjectInformation,
	SystemPageFileInformation,
	SystemVdmInstemulInformation,
	SystemVdmBopInformation,         // 20
	SystemFileCacheInformation,
	SystemPoolTagInformation,
	SystemInterruptInformation1,
	SystemDpcBehaviorInformation,
	SystemFullMemoryInformation,
	SystemLoadGdiDriverInformation,
	SystemUnloadGdiDriverInformation,
	SystemTimeAdjustmentInformation,
	SystemSummaryMemoryInformation,
	SystemMirrorMemoryInformation,   // 30
	SystemPerformanceTraceInformation,
	SystemObsolete0,
	SystemExceptionInformation1,
	SystemCrashDumpStateInformation,
	SystemKernelDebuggerInformation,
	SystemContextSwitchInformation,
	SystemRegistryQuotaInformation1,
	SystemExtendServiceTableInformation,
	SystemPrioritySeperation,
	SystemVerifierAddDriverInformation,    // 40
	SystemVerifierRemoveDriverInformation,
	SystemProcessorIdleInformation,
	SystemLegacyDriverInformation,
	SystemCurrentTimeZoneInformation,
	SystemLookasideInformation1,
	MaxSystemInfoClass1
} SYSTEM_INFORMATION_CLASS1;

typedef enum _MEMORY_INFORMATION_CLASS__
{
	MemoryBasicInformation1,
	MemoryWorkingSetInformation,
	MemoryMappedFilenameInformation,
	MemoryRegionInformation,
	MemoryWorkingSetExInformation,
	MemorySharedCommitInformation,
	MemoryImageInformation,
	MemoryRegionInformationEx,
	MemoryPrivilegedBasicInformation,
	MemoryEnclaveImageInformation,
	MemoryBasicInformationCapped
} MEMORY_INFORMATION_CLASS1;
