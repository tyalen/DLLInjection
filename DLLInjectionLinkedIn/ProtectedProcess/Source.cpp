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

BOOL CreateChildProcess(LPSTR lpProcessPath, DWORD* dwProcessId,
                        HANDLE* hProcess, HANDLE* hThread)
{
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};

    if (!CreateProcessA(nullptr, lpProcessPath, nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &startup, &process))
    {
        ReportWindowsError("CreateProcessA", GetLastError());
        return FALSE;
    }

    *dwProcessId = process.dwProcessId;
    *hProcess = process.hProcess;
    *hThread = process.hThread;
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
        std::printf("Child process started.\n");
        return 0;
    }

    DWORD dwProcessId = 0;
    HANDLE hProcess = nullptr;
    HANDLE hThread = nullptr;
    std::string commandLine = "\"" + std::string(pcFilename) + "\" " STOP_ARG;
    if (!CreateChildProcess(&commandLine[0], &dwProcessId, &hProcess, &hThread))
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
