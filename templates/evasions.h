/*
 * evasions.h - ETW/AMSI patches and Ekko-style sleep obfuscation.
 * Generated project; authorized school lab use ONLY.
 */
#ifndef WF_EVASIONS_H
#define WF_EVASIONS_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

void wf_patch_etw(void);
void wf_patch_amsi(void);
void wf_ekko_sleep(void* base, DWORD len);

#endif /* WF_EVASIONS_H */
