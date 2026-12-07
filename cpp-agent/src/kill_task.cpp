#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>

// Herhangi bir uygulamayı ismine göre kapatan genel fonksiyon
bool UygulamaKapat(const std::string& uygulamaAdi) {
    HANDLE hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapShot == INVALID_HANDLE_VALUE) {
        return false;
    }

    PROCESSENTRY32 pEntry;
    pEntry.dwSize = sizeof(pEntry);

    BOOL hRes = Process32First(hSnapShot, &pEntry);
    bool kapatildi = false;

    // Unicode uyumluluğu için gelen string'i wstring'e çeviriyoruz
    std::wstring hedefAdi(uygulamaAdi.begin(), uygulamaAdi.end());

    while (hRes) {
        #ifdef UNICODE
        // _wcsicmp büyük/küçük harf duyarsız karşılaştırma yapar
        if (_wcsicmp(pEntry.szExeFile, hedefAdi.c_str()) == 0) {
        #else
        if (_stricmp(pEntry.szExeFile, uygulamaAdi.c_str()) == 0) {
        #endif
            HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pEntry.th32ProcessID);
            if (hProcess != NULL) {
                if (TerminateProcess(hProcess, 9)) {
                    kapatildi = true;
                }
                CloseHandle(hProcess);
            }
        }
        hRes = Process32Next(hSnapShot, &pEntry);
    }

    CloseHandle(hSnapShot);
    return kapatildi;
}
