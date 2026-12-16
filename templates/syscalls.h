/*
 * syscalls.h - indirect syscall (Hell's/Halo's Gate) wrappers.
 * Every required ntdll Nt* API is exposed as wf_Nx_<name>; on x64 builds
 * with USE_SYSCALLS=1 the wrapper drives a naked indirect stub, otherwise
 * it falls back to a hashed direct call. Authorized lab use ONLY.
 */
#ifndef WF_SYSCALLS_H
#define WF_SYSCALLS_H

#include <windows.h>
#include "runtime.h"

typedef int WF_SECTION_INHERIT;

NTSTATUS wf_Nx_NtCreateSection(PHANDLE a0, ACCESS_MASK a1, void* a2, PLARGE_INTEGER a3, ULONG a4, ULONG a5, HANDLE a6);
NTSTATUS wf_Nx_NtMapViewOfSection(HANDLE a0, HANDLE a1, void** a2, ULONG_PTR a3, SIZE_T a4, PLARGE_INTEGER a5, PSIZE_T a6, WF_SECTION_INHERIT a7, ULONG a8, ULONG a9);
NTSTATUS wf_Nx_NtUnmapViewOfSection(HANDLE a0, void* a1);
NTSTATUS wf_Nx_NtQueryInformationProcess(HANDLE a0, ULONG a1, void* a2, ULONG a3, ULONG* a4);
NTSTATUS wf_Nx_NtQuerySystemInformation(ULONG a0, void* a1, ULONG a2, ULONG* a3);
NTSTATUS wf_Nx_NtQueueApcThread(HANDLE a0, void* a1, void* a2, void* a3, void* a4);
NTSTATUS wf_Nx_NtCreateEvent(PHANDLE a0, ACCESS_MASK a1, void* a2, ULONG a3, ULONG a4);
NTSTATUS wf_Nx_NtSetEvent(HANDLE a0, ULONG* a1);
NTSTATUS wf_Nx_NtSignalAndWaitForSingleObject(HANDLE a0, HANDLE a1, BOOLEAN a2, PLARGE_INTEGER a3);
NTSTATUS wf_Nx_NtGetContextThread(HANDLE a0, void* a1);
NTSTATUS wf_Nx_NtSetContextThread(HANDLE a0, void* a1);
NTSTATUS wf_Nx_NtContinue(void* a0, BOOLEAN a1);

void wf_syscalls_init(void);

#endif /* WF_SYSCALLS_H */
