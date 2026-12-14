#include "UserMemoryReader.h"

#include <cstdio>
#include <cstring>

static void InitUnicodeString(UNICODE_STRING* us, PCWSTR str)
{
    us->Buffer        = const_cast<PWSTR>(str);
    us->Length         = static_cast<USHORT>(wcslen(str) * sizeof(WCHAR));
    us->MaximumLength  = us->Length + sizeof(WCHAR);
}

EfiMemoryReader::EfiMemoryReader()
    : m_hNtdll(nullptr)
    , m_pfnSetEnvVar(nullptr)
    , m_pfnQueryEnvVar(nullptr)
    , m_initialized(false)
    , m_lastDriverStatus(0xFFFFFFFF)
{
}

EfiMemoryReader::~EfiMemoryReader()
{
    if (m_hNtdll) {
        FreeLibrary(m_hNtdll);
        m_hNtdll = nullptr;
    }
    m_initialized = false;
}

bool EfiMemoryReader::Initialize()
{
    if (m_initialized) {
        return true;
    }

    m_hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!m_hNtdll) {
        m_hNtdll = LoadLibraryW(L"ntdll.dll");
    }
    if (!m_hNtdll) return false;

    m_pfnSetEnvVar = reinterpret_cast<pfnNtSetSystemEnvironmentValueEx>(
        GetProcAddress(m_hNtdll, "NtSetSystemEnvironmentValueEx")
    );
    if (!m_pfnSetEnvVar) return false;

    m_pfnQueryEnvVar = reinterpret_cast<pfnNtQuerySystemEnvironmentValueEx>(
        GetProcAddress(m_hNtdll, "NtQuerySystemEnvironmentValueEx")
    );
    if (!m_pfnQueryEnvVar) return false;

    if (!EnablePrivilege()) return false;

    m_initialized = true;
    return true;
}

bool EfiMemoryReader::EnablePrivilege()
{
    HANDLE hToken = nullptr;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }

    LUID luid = {};
    if (!LookupPrivilegeValueW(nullptr, SE_SYSTEM_ENVIRONMENT_NAME, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    TOKEN_PRIVILEGES tp      = {};
    tp.PrivilegeCount        = 1;
    tp.Privileges[0].Luid   = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp),
                               nullptr, nullptr)) {
        CloseHandle(hToken);
        return false;
    }

    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        CloseHandle(hToken);
        return false;
    }

    CloseHandle(hToken);
    return true;
}

NTSTATUS EfiMemoryReader::SendCommand(const MEMORY_READ_REQUEST* request)
{
    UNICODE_STRING varName;
    InitUnicodeString(&varName, EFIMEM_REQUEST_VAR_NAME);
    GUID guid = EFIMEM_VARIABLE_GUID;

    return m_pfnSetEnvVar(
        &varName,
        &guid,
        const_cast<PVOID>(static_cast<const void*>(request)),
        sizeof(MEMORY_READ_REQUEST),
        EFIMEM_VARIABLE_ATTRIBUTES
    );
}

NTSTATUS EfiMemoryReader::SendWriteCommand(const MEMORY_READ_REQUEST* request)
{
    UNICODE_STRING varName;
    InitUnicodeString(&varName, EFIMEM_REQUEST_VAR_NAME);
    GUID guid = EFIMEM_VARIABLE_GUID;

    ULONG payloadSize = static_cast<ULONG>(
        sizeof(MEMORY_READ_REQUEST) - EFIMEM_MAX_READ_SIZE + request->Size
    );

    return m_pfnSetEnvVar(
        &varName,
        &guid,
        const_cast<PVOID>(static_cast<const void*>(request)),
        payloadSize,
        EFIMEM_VARIABLE_ATTRIBUTES
    );
}

NTSTATUS EfiMemoryReader::ReceiveResponse(MEMORY_READ_RESPONSE* response)
{
    UNICODE_STRING varName;
    InitUnicodeString(&varName, EFIMEM_RESPONSE_VAR_NAME);

    ULONG length = sizeof(MEMORY_READ_RESPONSE);
    ULONG attrs  = 0;
    GUID  guid   = EFIMEM_VARIABLE_GUID;

    memset(response, 0, sizeof(MEMORY_READ_RESPONSE));

    return m_pfnQueryEnvVar(
        &varName,
        &guid,
        response,
        &length,
        &attrs
    );
}

bool EfiMemoryReader::ExecuteCommand(UINT32 command, UINT32 pid,
                                     UINT64 va, UINT64 size,
                                     MEMORY_READ_RESPONSE* response)
{
    if (!m_initialized) return false;

    MEMORY_READ_REQUEST request = {};
    request.Magic          = EFIMEM_REQUEST_MAGIC;
    request.Command        = command;
    request.ProcessId      = pid;
    request.Reserved       = 0;
    request.VirtualAddress  = va;
    request.Size           = size;
    request.StagingOffset  = 0;

    NTSTATUS ntStatus = SendCommand(&request);
    if (!NT_SUCCESS(ntStatus)) return false;

    ntStatus = ReceiveResponse(response);
    if (!NT_SUCCESS(ntStatus)) return false;

    if (response->Magic != EFIMEM_RESPONSE_MAGIC) return false;

    m_lastDriverStatus = response->Status;
    return (response->Status == EFIMEM_STATUS_SUCCESS);
}

bool EfiMemoryReader::Ping(UINT32* driverVersion)
{
    MEMORY_READ_RESPONSE response = {};
    if (!ExecuteCommand(EFIMEM_CMD_PING, 0, 0, 0, &response)) return false;
    if (driverVersion) *driverVersion = response.DriverVersion;
    return true;
}

bool EfiMemoryReader::ReadProcessMemory(UINT32 pid, UINT64 va, UINT64 size,
                                        void* buffer, UINT64* bytesRead)
{
    if (!buffer) return false;

    MEMORY_READ_RESPONSE response = {};
    if (!ExecuteCommand(EFIMEM_CMD_READ_MEMORY, pid, va, size, &response)) return false;

    UINT64 actualSize = response.DataSize;
    if (actualSize > size) actualSize = size;
    if (actualSize > EFIMEM_MAX_READ_SIZE) actualSize = EFIMEM_MAX_READ_SIZE;

    memcpy(buffer, response.Data, static_cast<size_t>(actualSize));
    if (bytesRead) *bytesRead = actualSize;

    return true;
}

bool EfiMemoryReader::GetProcessBase(UINT32 pid, UINT64* cr3,
                                     UINT64* eprocessAddr)
{
    MEMORY_READ_RESPONSE response = {};
    if (!ExecuteCommand(EFIMEM_CMD_GET_PROCESS_BASE, pid, 0, 0, &response)) return false;

    if (cr3) *cr3 = response.Cr3Value;
    if (eprocessAddr) *eprocessAddr = response.PhysicalAddress;
    return true;
}

bool EfiMemoryReader::WriteProcessMemory(UINT32 pid, UINT64 va,
                                          const void* data, UINT64 size,
                                          UINT64* bytesWritten)
{
    if (!data) return false;

    MEMORY_READ_REQUEST request = {};
    request.Magic          = EFIMEM_REQUEST_MAGIC;
    request.Command        = EFIMEM_CMD_WRITE_MEMORY;
    request.ProcessId      = pid;
    request.Reserved       = 0;
    request.VirtualAddress  = va;
    request.Size           = size;
    request.StagingOffset  = 0;

    memcpy(request.Data, data, static_cast<size_t>(size));

    if (!NT_SUCCESS(SendWriteCommand(&request))) return false;

    MEMORY_READ_RESPONSE response = {};
    if (!NT_SUCCESS(ReceiveResponse(&response))) return false;

    if (response.Magic != EFIMEM_RESPONSE_MAGIC) return false;

    m_lastDriverStatus = response.Status;
    if (response.Status != EFIMEM_STATUS_SUCCESS) return false;

    if (bytesWritten) *bytesWritten = response.DataSize;
    return true;
}

const char* EfiMemoryReader::GetStatusString(UINT32 status)
{
    return "";
}

UINT32 EfiMemoryReader::GetLastDriverStatus() const
{
    return m_lastDriverStatus;
}

bool EfiMemoryReader::DumpProcessMemory(UINT32 pid, UINT64 va, UINT64 size,
                                        UINT64* bytesWritten)
{
    MEMORY_READ_RESPONSE response = {};
    if (!ExecuteCommand(EFIMEM_CMD_DUMP_MEMORY, pid, va, size, &response)) return false;
    if (bytesWritten) *bytesWritten = response.DataSize;
    return true;
}

bool EfiMemoryReader::ReadStagingChunk(UINT64 offset, UINT64 size,
                                       void* buffer, UINT64* bytesRead)
{
    if (!buffer) return false;
    if (size == 0) size = EFIMEM_MAX_READ_SIZE;
    if (size > EFIMEM_MAX_READ_SIZE) size = EFIMEM_MAX_READ_SIZE;

    MEMORY_READ_REQUEST request = {};
    request.Magic          = EFIMEM_REQUEST_MAGIC;
    request.Command        = EFIMEM_CMD_READ_STAGING;
    request.ProcessId      = 0;
    request.Reserved       = 0;
    request.VirtualAddress  = 0;
    request.Size           = size;
    request.StagingOffset  = offset;

    if (!NT_SUCCESS(SendCommand(&request))) return false;

    MEMORY_READ_RESPONSE response = {};
    if (!NT_SUCCESS(ReceiveResponse(&response))) return false;

    if (response.Magic != EFIMEM_RESPONSE_MAGIC) return false;

    m_lastDriverStatus = response.Status;
    if (response.Status != EFIMEM_STATUS_SUCCESS) return false;

    UINT64 actualSize = response.DataSize;
    if (actualSize > size) actualSize = size;
    if (actualSize > EFIMEM_MAX_READ_SIZE) actualSize = EFIMEM_MAX_READ_SIZE;

    memcpy(buffer, response.Data, static_cast<size_t>(actualSize));
    if (bytesRead) *bytesRead = actualSize;
    return true;
}

bool EfiMemoryReader::ReadProcessMemoryLarge(UINT32 pid, UINT64 va, UINT64 size,
                                             void* buffer, UINT64* bytesRead)
{
    if (!buffer) return false;

    UINT64 dumped = 0;
    if (!DumpProcessMemory(pid, va, size, &dumped) || dumped == 0) {
        if (bytesRead) *bytesRead = 0;
        return false;
    }

    UINT64 totalRead = 0;
    UINT8* dest = static_cast<UINT8*>(buffer);

    while (totalRead < dumped) {
        UINT64 remaining = dumped - totalRead;
        UINT64 chunkSize = (remaining > EFIMEM_MAX_READ_SIZE) ? EFIMEM_MAX_READ_SIZE : remaining;

        UINT64 chunkRead = 0;
        if (!ReadStagingChunk(totalRead, chunkSize, dest + totalRead, &chunkRead)) break;  
        totalRead += chunkRead;
        if (chunkRead < chunkSize) break;
    }

    if (bytesRead) *bytesRead = totalRead;
    return (totalRead > 0);
}

bool EfiMemoryReader::GetStagingInfo(STAGING_INFO* info)
{
    if (!info) return false;
    MEMORY_READ_RESPONSE response = {};
    if (!ExecuteCommand(EFIMEM_CMD_GET_STAGING_INFO, 0, 0, 0, &response)) return false;

    info->BufferCapacity = response.DataSize;
    info->DataSize       = response.PhysicalAddress;
    info->SourceVA       = response.Cr3Value;
    info->SourcePid      = response.Reserved & 0x7FFFFFFFUL;
    info->Valid           = (response.Reserved & 0x80000000UL) != 0;
    return true;
}

typedef BOOL(WINAPI* pfnEnumDeviceDrivers)(LPVOID* lpImageBase, DWORD cb, LPDWORD lpcbNeeded);
typedef DWORD(WINAPI* pfnGetDeviceDriverBaseNameA)(LPVOID ImageBase, LPSTR lpBaseName, DWORD nSize);

bool EfiMemoryReader::GetKernelModuleBase(const char* moduleName, UINT64* baseAddress)
{
    if (!moduleName || !baseAddress) return false;
    *baseAddress = 0;

    HMODULE hPsapi = LoadLibraryA("psapi.dll");
    if (!hPsapi) return false;

    pfnEnumDeviceDrivers pfnEnum = (pfnEnumDeviceDrivers)GetProcAddress(hPsapi, "EnumDeviceDrivers");
    pfnGetDeviceDriverBaseNameA pfnGetBaseName = (pfnGetDeviceDriverBaseNameA)GetProcAddress(hPsapi, "GetDeviceDriverBaseNameA");

    if (!pfnEnum || !pfnGetBaseName) {
        FreeLibrary(hPsapi);
        return false;
    }

    LPVOID bases[1024];
    DWORD needed = 0;
    if (pfnEnum(bases, sizeof(bases), &needed)) {
        DWORD count = needed / sizeof(LPVOID);
        for (DWORD i = 0; i < count; i++) {
            char name[1024];
            if (pfnGetBaseName(bases[i], name, sizeof(name)) > 0) {
                if (_stricmp(name, moduleName) == 0) {
                    *baseAddress = reinterpret_cast<UINT64>(bases[i]);
                    FreeLibrary(hPsapi);
                    return true;
                }
            }
        }
    }

    FreeLibrary(hPsapi);
    return false;
}

bool EfiMemoryReader::RebuildDumpWithIat(UINT32 pid, const uint8_t* dumpBuffer, size_t dumpSize, std::vector<uint8_t>& outRebuilt)
{
    (void)pid;
    if (!dumpBuffer || dumpSize < sizeof(IMAGE_DOS_HEADER)) return false;

    const auto* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(dumpBuffer);
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE || dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > dumpSize) return false;

    const auto* ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS*>(dumpBuffer + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return false;

    auto* newNtHeaders = const_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<const IMAGE_NT_HEADERS*>(dumpBuffer + dosHeader->e_lfanew));
    DWORD fileAlign = newNtHeaders->OptionalHeader.FileAlignment;
    if (fileAlign == 0) fileAlign = 0x200; 

    const IMAGE_SECTION_HEADER* inputSections = IMAGE_FIRST_SECTION(newNtHeaders);
    WORD numSections = newNtHeaders->FileHeader.NumberOfSections;

    size_t maxRequiredSize = dumpSize;
    for (WORD i = 0; i < numSections; i++) {
        DWORD alignedSize = (inputSections[i].Misc.VirtualSize + fileAlign - 1) & ~(fileAlign - 1);
        size_t sectionEnd = static_cast<size_t>(inputSections[i].VirtualAddress) + alignedSize;
        if (sectionEnd > maxRequiredSize) maxRequiredSize = sectionEnd;
    }

    outRebuilt.clear();
    outRebuilt.resize(maxRequiredSize, 0);

    DWORD sizeOfHeaders = newNtHeaders->OptionalHeader.SizeOfHeaders;
    if (sizeOfHeaders > dumpSize) sizeOfHeaders = static_cast<DWORD>(dumpSize);
    memcpy(outRebuilt.data(), dumpBuffer, sizeOfHeaders);

    const auto* refreshedDosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(outRebuilt.data());
    newNtHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(outRebuilt.data() + refreshedDosHeader->e_lfanew);
    IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(newNtHeaders);

    for (WORD i = 0; i < numSections; i++) {
        DWORD srcVirtualAddress = sections[i].VirtualAddress;
        DWORD rawOffset = srcVirtualAddress; 
        
        sections[i].PointerToRawData = rawOffset;
        DWORD alignedSize = (sections[i].Misc.VirtualSize + fileAlign - 1) & ~(fileAlign - 1);
        sections[i].SizeOfRawData = alignedSize;

        if (srcVirtualAddress < dumpSize) {
            DWORD bytesToCopy = sections[i].Misc.VirtualSize;
            if (srcVirtualAddress + bytesToCopy > dumpSize) {
                bytesToCopy = static_cast<DWORD>(dumpSize - srcVirtualAddress);
            }
            memcpy(outRebuilt.data() + rawOffset, dumpBuffer + srcVirtualAddress, bytesToCopy);
        }
    }

    DWORD headerSize = refreshedDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) + (numSections * sizeof(IMAGE_SECTION_HEADER));
    newNtHeaders->OptionalHeader.SizeOfHeaders = (headerSize + fileAlign - 1) & ~(fileAlign - 1);

    DWORD sectionAlign = newNtHeaders->OptionalHeader.SectionAlignment;
    if (sectionAlign == 0) sectionAlign = 0x1000; 
    newNtHeaders->OptionalHeader.SizeOfImage = (newNtHeaders->OptionalHeader.SizeOfImage + sectionAlign - 1) & ~(sectionAlign - 1);

    DWORD importDirVA = newNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD importDirSize = newNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

    if (importDirVA != 0 && importDirSize > 0 && importDirVA < dumpSize) {
        HMODULE hPsapi = LoadLibraryA("psapi.dll");
        pfnEnumDeviceDrivers pfnEnum = hPsapi ? (pfnEnumDeviceDrivers)GetProcAddress(hPsapi, "EnumDeviceDrivers") : nullptr;
        pfnGetDeviceDriverBaseNameA pfnGetBaseName = hPsapi ? (pfnGetDeviceDriverBaseNameA)GetProcAddress(hPsapi, "GetDeviceDriverBaseNameA") : nullptr;

        if (pfnEnum && pfnGetBaseName) {
            LPVOID bases[1024];
            DWORD needed = 0;
            if (pfnEnum(bases, sizeof(bases), &needed)) {
                DWORD drvCount = needed / sizeof(LPVOID);

                const auto* importDesc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(dumpBuffer + importDirVA);
                while (importDesc->Name != 0 && importDesc->Name < dumpSize) {
                    const char* dllName = reinterpret_cast<const char*>(dumpBuffer + importDesc->Name);
                    
                    UINT64 resolvedBase = 0;
                    for (DWORD d = 0; d < drvCount; d++) {
                        char drvName[1024];
                        if (pfnGetBaseName(bases[d], drvName, sizeof(drvName)) > 0) {
                            if (_stricmp(drvName, dllName) == 0 || (dllName && _stricmp(dllName, "ntoskrnl.exe") == 0 && _stricmp(drvName, "ntoskrnl.exe") == 0)) {
                                resolvedBase = reinterpret_cast<UINT64>(bases[d]);
                                break;
                            }
                        }
                    }

                    if (resolvedBase != 0) {
                        DWORD thunkVA = importDesc->FirstThunk;
                        if (thunkVA != 0 && thunkVA < dumpSize) {
                            auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(outRebuilt.data() + thunkVA);
                            while (thunk->u1.Function != 0) {
                                UINT64 val = thunk->u1.Function;
                                if (val >= resolvedBase && val < resolvedBase + 0x2000000ULL) {
                                }
                                thunk++;
                            }
                        }
                    }
                    importDesc++;
                }
            }
        }
        if (hPsapi) FreeLibrary(hPsapi);
    }

    return true;
}

typedef struct _EFI_PROCESS_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedImageProcessId;
} EFI_PROCESS_BASIC_INFORMATION;

typedef NTSTATUS(NTAPI* pfnNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

bool EfiMemoryReader::GetProcessPebAddress(UINT32 pid, UINT64* pebAddress)
{
    if (!pebAddress) return false;
    *pebAddress = 0;
    if (pid == 4) return false;

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess) hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) return false;

    pfnNtQueryInformationProcess pfnQuery = reinterpret_cast<pfnNtQueryInformationProcess>(
        GetProcAddress(m_hNtdll, "NtQueryInformationProcess")
    );

    if (!pfnQuery) {
        CloseHandle(hProcess);
        return false;
    }

    EFI_PROCESS_BASIC_INFORMATION pbi = {};
    ULONG returnLength = 0;
    NTSTATUS status = pfnQuery(hProcess, 0, &pbi, sizeof(pbi), &returnLength);
    CloseHandle(hProcess);

    if (NT_SUCCESS(status)) {
        *pebAddress = reinterpret_cast<UINT64>(pbi.PebBaseAddress);
        return true;
    }

    return false;
}

typedef BOOL(WINAPI* pfnEnumProcessModules)(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded);
typedef DWORD(WINAPI* pfnGetModuleBaseNameA)(HANDLE hProcess, HMODULE hModule, LPSTR lpBaseName, DWORD nSize);

bool EfiMemoryReader::GetProcessMainModuleBase(UINT32 pid, UINT64* baseAddress, char* nameBuf, DWORD nameBufSize)
{
    if (!baseAddress) return false;
    *baseAddress = 0;

    if (pid == 4) {
        if (nameBuf && nameBufSize > 0) strcpy_s(nameBuf, nameBufSize, "ntoskrnl.exe");
        return GetKernelModuleBase("ntoskrnl.exe", baseAddress);
    }

    UINT64 pebAddr = 0;
    if (GetProcessPebAddress(pid, &pebAddr) && pebAddr != 0) {
        UINT64 resolvedBase = 0;
        UINT64 bytesRead = 0;
        if (ReadProcessMemory(pid, pebAddr + 0x10, sizeof(resolvedBase), &resolvedBase, &bytesRead) && bytesRead == sizeof(resolvedBase)) {
            *baseAddress = resolvedBase;
            if (nameBuf && nameBufSize > 0) {
                HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (hProcess) {
                    char path[MAX_PATH];
                    DWORD size = sizeof(path);
                    if (QueryFullProcessImageNameA(hProcess, 0, path, &size)) {
                        const char* slash = strrchr(path, '\\');
                        if (slash) strcpy_s(nameBuf, nameBufSize, slash + 1);
                        else strcpy_s(nameBuf, nameBufSize, path);
                    } else {
                        sprintf_s(nameBuf, nameBufSize, "Process_%u.exe", pid);
                    }
                    CloseHandle(hProcess);
                } else {
                    sprintf_s(nameBuf, nameBufSize, "Process_%u.exe", pid);
                }
            }
            return true;
        }
    }

    HMODULE hPsapi = LoadLibraryA("psapi.dll");
    if (hPsapi) {
        pfnEnumProcessModules pfnEnumPM = (pfnEnumProcessModules)GetProcAddress(hPsapi, "EnumProcessModules");
        pfnGetModuleBaseNameA pfnGetModName = (pfnGetModuleBaseNameA)GetProcAddress(hPsapi, "GetModuleBaseNameA");

        if (pfnEnumPM && pfnGetModName) {
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
            if (hProcess) {
                HMODULE hMod = nullptr;
                DWORD cbNeeded = 0;
                if (pfnEnumPM(hProcess, &hMod, sizeof(hMod), &cbNeeded)) {
                    *baseAddress = reinterpret_cast<UINT64>(hMod);
                    if (nameBuf && nameBufSize > 0) pfnGetModName(hProcess, hMod, nameBuf, nameBufSize);
                    CloseHandle(hProcess);
                    FreeLibrary(hPsapi);
                    return true;
                }
                CloseHandle(hProcess);
            }
        }
        FreeLibrary(hPsapi);
    }
    return false;
}

bool EfiMemoryReader::GetPEImageSize(UINT32 pid, UINT64 baseAddress, UINT64* imageSize)
{
    if (baseAddress == 0 || !imageSize) return false;
    *imageSize = 0;

    std::vector<uint8_t> headerPage(4096, 0);
    UINT64 bytesRead = 0;
    if (!ReadProcessMemory(pid, baseAddress, 4096, headerPage.data(), &bytesRead) || bytesRead < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }

    const auto* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(headerPage.data());
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE || dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > bytesRead) return false;

    const auto* ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS*>(headerPage.data() + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return false;

    *imageSize = ntHeaders->OptionalHeader.SizeOfImage;
    return true;
}

bool EfiMemoryReader::DumpAndRebuildProcess(UINT32 pid, const char* dumpFilePath)
{
    UINT64 baseAddress = 0;
    char moduleName[260] = { 0 };

    if (!GetProcessMainModuleBase(pid, &baseAddress, moduleName, sizeof(moduleName))) return false;

    UINT64 imageSize = 0;
    if (!GetPEImageSize(pid, baseAddress, &imageSize)) return false;

    if (imageSize > EFIMEM_MAX_STAGING_SIZE) imageSize = EFIMEM_MAX_STAGING_SIZE;

    std::vector<uint8_t> dumpBuffer(static_cast<size_t>(imageSize), 0);
    UINT64 bytesRead = 0;

    if (!ReadProcessMemoryLarge(pid, baseAddress, imageSize, dumpBuffer.data(), &bytesRead)) return false;

    std::vector<uint8_t> rebuiltBytes;
    if (RebuildDumpWithIat(pid, dumpBuffer.data(), bytesRead, rebuiltBytes)) {
        FILE* fp = nullptr;
        if (fopen_s(&fp, dumpFilePath, "wb") == 0 && fp) {
            fwrite(rebuiltBytes.data(), 1, rebuiltBytes.size(), fp);
            fclose(fp);
            return true;
        }
    } else {
        FILE* fp = nullptr;
        if (fopen_s(&fp, dumpFilePath, "wb") == 0 && fp) {
            fwrite(dumpBuffer.data(), 1, dumpBuffer.size(), fp);
            fclose(fp);
            return true;
        }
    }
    return false;
}

bool EfiMemoryReader::DumpAllProcessRegions(UINT32 pid, const char* dumpFilePath)
{
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProcess) hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess) return false;

    FILE* fp = nullptr;
    if (fopen_s(&fp, dumpFilePath, "wb") != 0 || !fp) {
        CloseHandle(hProcess);
        return false;
    }

    MEMORY_BASIC_INFORMATION mbi = {};
    uint8_t* address = nullptr;
    std::vector<uint8_t> chunkBuffer;

    while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        bool isCommitted = (mbi.State == MEM_COMMIT);
        bool isReadable = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        bool isGuard = (mbi.Protect & PAGE_GUARD) != 0;

        if (isCommitted && isReadable && !isGuard) {
            UINT64 sizeToRead = mbi.RegionSize;
            UINT64 currentOffset = 0;

            while (currentOffset < sizeToRead) {
                UINT64 remaining = sizeToRead - currentOffset;
                UINT64 chunkSize = (remaining > EFIMEM_MAX_STAGING_SIZE) ? EFIMEM_MAX_STAGING_SIZE : remaining;

                UINT64 targetVA = reinterpret_cast<UINT64>(mbi.BaseAddress) + currentOffset;
                chunkBuffer.resize(static_cast<size_t>(chunkSize));
                UINT64 bytesRead = 0;
                
                if (ReadProcessMemoryLarge(pid, targetVA, chunkSize, chunkBuffer.data(), &bytesRead) && bytesRead == chunkSize) {
                    fwrite(chunkBuffer.data(), 1, static_cast<size_t>(bytesRead), fp);
                } else {
                    std::vector<uint8_t> pageBuffer(4096, 0);
                    for (UINT64 pageOffset = 0; pageOffset < chunkSize; pageOffset += 4096) {
                        UINT64 pageVA = targetVA + pageOffset;
                        UINT64 pageReadSize = (chunkSize - pageOffset >= 4096) ? 4096 : (chunkSize - pageOffset);

                        UINT64 pageBytesRead = 0;
                        if (ReadProcessMemory(pid, pageVA, pageReadSize, pageBuffer.data(), &pageBytesRead) && pageBytesRead == pageReadSize) {
                            fwrite(pageBuffer.data(), 1, static_cast<size_t>(pageBytesRead), fp);
                        } else {
                            std::vector<uint8_t> zeroPage(static_cast<size_t>(pageReadSize), 0);
                            fwrite(zeroPage.data(), 1, zeroPage.size(), fp);
                        }
                    }
                }
                currentOffset += chunkSize;
            }
        }
        address = reinterpret_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
    }

    fclose(fp);
    CloseHandle(hProcess);
    return true;
}
