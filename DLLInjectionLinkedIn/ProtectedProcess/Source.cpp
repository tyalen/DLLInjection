#include <Windows.h>
#include <cstdio>
#include <cstring>
#include <string>

#define STOP_ARG "xakep"

int ReportWindowsError(const char* operation, DWORD error)
{
    std::fprintf(stderr, "[!] %s Failed With Error : %lu\n", operation, error);
    return 1;
}

int CheckDll(const char* lpProcessPath, bool inspect)
{
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY policy{};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSignaturePolicy,
                                    &policy, sizeof(policy)))
    {
        return ReportWindowsError("GetProcessMitigationPolicy", GetLastError());
    }

    if (!policy.MicrosoftSignedOnly)
    {
        std::fprintf(stderr, "The child process started without the required policy.\n");
        return 1;
    }

    std::printf("[+] Process Is Now Protected With The Block Dll Policy\n");
    std::printf("MicrosoftSignedOnly = %u\n",
                static_cast<unsigned int>(policy.MicrosoftSignedOnly));

    std::string dllPath = lpProcessPath;
    dllPath.resize(dllPath.find_last_of('\\') + 1);
    dllPath += "..\\DLLLoader\\VirusDLL.dll";

    const UINT previousErrorMode = GetErrorMode();
    const UINT loadErrorMode = inspect ? (previousErrorMode & ~SEM_FAILCRITICALERRORS)
                                       : (previousErrorMode | SEM_FAILCRITICALERRORS);
    SetErrorMode(loadErrorMode);
    const HMODULE module = LoadLibraryA(dllPath.c_str());
    const DWORD loadError = module ? ERROR_SUCCESS : GetLastError();
    SetErrorMode(previousErrorMode);

    if (module)
    {
        FreeLibrary(module);
        std::fprintf(stderr, "VirusDLL.dll loaded unexpectedly.\n");
        return 1;
    }
    if (loadError != ERROR_INVALID_IMAGE_HASH)
    {
        return ReportWindowsError("LoadLibraryA", loadError);
    }

    std::printf("VirusDLL.dll blocked. GetLastError = %lu (ERROR_INVALID_IMAGE_HASH)\n",
                loadError);
    if (inspect)
    {
        std::printf("ProtectedProcess.exe PID = %lu. Press Enter to exit.\n",
                    GetCurrentProcessId());
        std::fflush(stdout);
        std::getchar();
    }
    return 0;
}

BOOL CreateProcessWithBlockDllPolicy(IN LPSTR lpProcessPath, OUT DWORD* dwProcessId,
                                     OUT HANDLE* hProcess, OUT HANDLE* hThread)
{
    STARTUPINFOEXA SiEx{};
    PROCESS_INFORMATION Pi{};
    SIZE_T sAttrSize = 0;
    if (lpProcessPath == nullptr)
    {
        return FALSE;
    }

    SiEx.StartupInfo.cb = sizeof(STARTUPINFOEXA);
    InitializeProcThreadAttributeList(nullptr, 1, 0, &sAttrSize);
    if (sAttrSize == 0)
    {
        ReportWindowsError("Attribute list size query", GetLastError());
        return FALSE;
    }

    const HANDLE heap = GetProcessHeap();
    const auto pAttrBuf = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        HeapAlloc(heap, HEAP_ZERO_MEMORY, sAttrSize));
    if (pAttrBuf == nullptr)
    {
        ReportWindowsError("HeapAlloc", ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!InitializeProcThreadAttributeList(pAttrBuf, 1, 0, &sAttrSize))
    {
        const DWORD error = GetLastError();
        HeapFree(heap, 0, pAttrBuf);
        ReportWindowsError("InitializeProcThreadAttributeList", error);
        return FALSE;
    }

    DWORD64 dwPolicy = PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON;
    if (!UpdateProcThreadAttribute(pAttrBuf, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                                  &dwPolicy, sizeof(dwPolicy), nullptr, nullptr))
    {
        const DWORD error = GetLastError();
        DeleteProcThreadAttributeList(pAttrBuf);
        HeapFree(heap, 0, pAttrBuf);
        ReportWindowsError("UpdateProcThreadAttribute", error);
        return FALSE;
    }

    SiEx.lpAttributeList = pAttrBuf;
    if (!CreateProcessA(nullptr, lpProcessPath, nullptr, nullptr, FALSE,
                        EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                        &SiEx.StartupInfo, &Pi))
    {
        const DWORD error = GetLastError();
        DeleteProcThreadAttributeList(pAttrBuf);
        HeapFree(heap, 0, pAttrBuf);
        ReportWindowsError("CreateProcessA", error);
        return FALSE;
    }

    *dwProcessId = Pi.dwProcessId;
    *hProcess = Pi.hProcess;
    *hThread = Pi.hThread;

    DeleteProcThreadAttributeList(pAttrBuf);
    HeapFree(heap, 0, pAttrBuf);
    return TRUE;
}

int main(int argc, char* argv[])
{
    char pcFilename[32768];
    const DWORD length = GetModuleFileNameA(nullptr, pcFilename, ARRAYSIZE(pcFilename));
    if (length == 0 || length == ARRAYSIZE(pcFilename))
    {
        return ReportWindowsError("GetModuleFileNameA", GetLastError());
    }

    if (argc >= 2 && std::strcmp(argv[1], STOP_ARG) == 0)
    {
        const bool inspect = argc == 3 && std::strcmp(argv[2], "--inspect") == 0;
        return CheckDll(pcFilename, inspect);
    }

    DWORD dwProcessId = 0;
    HANDLE hProcess = nullptr;
    HANDLE hThread = nullptr;
    std::string commandLine = "\"" + std::string(pcFilename) + "\" " STOP_ARG;
    if (argc == 2 && std::strcmp(argv[1], "--inspect") == 0)
    {
        commandLine += " --inspect";
    }
    if (!CreateProcessWithBlockDllPolicy(&commandLine[0], &dwProcessId, &hProcess, &hThread))
    {
        return 1;
    }

    std::printf("[i] Process Created With Pid %lu\n", dwProcessId);
    std::fflush(stdout);
    CloseHandle(hThread);
    if (WaitForSingleObject(hProcess, INFINITE) == WAIT_FAILED)
    {
        const DWORD error = GetLastError();
        CloseHandle(hProcess);
        return ReportWindowsError("WaitForSingleObject", error);
    }

    DWORD childExitCode = 0;
    const BOOL gotExitCode = GetExitCodeProcess(hProcess, &childExitCode);
    const DWORD exitCodeError = gotExitCode ? ERROR_SUCCESS : GetLastError();
    CloseHandle(hProcess);
    return gotExitCode ? static_cast<int>(childExitCode)
                       : ReportWindowsError("GetExitCodeProcess", exitCodeError);
}
