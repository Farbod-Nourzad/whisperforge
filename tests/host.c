/*
 * host.c - realistic test host for the whisperforge DLL deliverable.
 * Loads an arbitrary DLL and calls a named export, the same way a real
 * dropper/sideloader host invokes a payload library. Replaces the
 * * "rename rundll32.exe" lab workaround.
 *
 * Usage: host.exe <dll> [export]   (export defaults to ServiceMain)
 * Authorized school red-team lab use ONLY.
 */
#include <windows.h>
#include <stdio.h>

int main(int argc, char** argv) {
    const char* dllPath = (argc > 1) ? argv[1] : "whisperloader.dll";
    const char* export_ = (argc > 2) ? argv[2] : "ServiceMain";

    HMODULE h = LoadLibraryA(dllPath);
    if (h == NULL) {
        fprintf(stderr, "host: LoadLibrary(%s) failed gle=%lu\n",
                dllPath, GetLastError());
        return 1;
    }
    FARPROC fn = GetProcAddress(h, export_);
    if (fn == NULL) {
        fprintf(stderr, "host: export %s not found gle=%lu\n",
                export_, GetLastError());
        FreeLibrary(h);
        return 1;
    }
    printf("host: %s loaded at %p, calling %s\n", dllPath, (void*)h, export_);
    /* ServiceMain signature: DWORD dwArgc, char** lpszArgv — zero args */
    ((void (WINAPI*)(unsigned, char**))fn)(0, NULL);
    FreeLibrary(h);
    printf("host: export returned\n");
    return 0;
}
