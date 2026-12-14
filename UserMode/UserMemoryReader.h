#ifndef USER_MEMORY_READER_H
#define USER_MEMORY_READER_H

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>
#include <winternl.h>   
#include <cstdint>
#include <vector>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

static const GUID EFIMEM_VARIABLE_GUID = {
    0xABCD1234, 0x5678, 0x9ABC,
    { 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC }
};

#define EFIMEM_REQUEST_VAR_NAME     L"MemCmd"
#define EFIMEM_RESPONSE_VAR_NAME    L"MemRsp"
#define EFIMEM_VARIABLE_ATTRIBUTES  0x00000007

#define EFIMEM_REQUEST_MAGIC        0xDEAD1337      
#define EFIMEM_RESPONSE_MAGIC       0x1337DEAD      

#define EFIMEM_CMD_PING             0   
#define EFIMEM_CMD_READ_MEMORY      1   
#define EFIMEM_CMD_GET_PROCESS_BASE 2   
#define EFIMEM_CMD_DUMP_MEMORY      4   
#define EFIMEM_CMD_READ_STAGING     5   
#define EFIMEM_CMD_GET_STAGING_INFO 6   
#define EFIMEM_CMD_WRITE_MEMORY     7   

#define EFIMEM_STATUS_SUCCESS           0
#define EFIMEM_STATUS_INVALID_MAGIC     1
#define EFIMEM_STATUS_INVALID_COMMAND   2
#define EFIMEM_STATUS_INVALID_PID       3
#define EFIMEM_STATUS_INVALID_ADDRESS   4
#define EFIMEM_STATUS_INVALID_SIZE      5
#define EFIMEM_STATUS_READ_FAILED       6
#define EFIMEM_STATUS_INTERNAL_ERROR    7
#define EFIMEM_STATUS_NOT_INITIALIZED   8
#define EFIMEM_STATUS_PROCESS_NOT_FOUND 9
#define EFIMEM_STATUS_STAGING_BUSY      0x0C
#define EFIMEM_STATUS_STAGING_EMPTY     0x0D
#define EFIMEM_STATUS_DUMP_TOO_LARGE    0x0E
#define EFIMEM_STATUS_STAGING_INVALID_OFF 0x0F
#define EFIMEM_STATUS_WRITE_FAILED      0x10

#define EFIMEM_MAX_READ_SIZE        4096            
#define EFIMEM_MAX_STAGING_SIZE     0x4000000       

#pragma pack(push, 1)

typedef struct _MEMORY_READ_REQUEST {
    UINT32  dwMagic;              
    UINT32  dwCmd;            
    UINT32  dwPid;          
    UINT32  dwRsvd;           
    UINT64  ullVa;     
    UINT64  cbSize;               
    UINT64  ullStageOff;      
    UINT8   bData[EFIMEM_MAX_READ_SIZE]; 
} MEMORY_READ_REQUEST, *PMEMORY_READ_REQUEST;

typedef struct _MEMORY_READ_RESPONSE {
    UINT32  dwMagic;              
    UINT32  dwStatus;             
    UINT32  dwVer;      
    UINT32  dwRsvd;           
    UINT64  ullPa;    
    UINT64  ullCr3;           
    UINT64  cbData;           
    UINT8   bData[EFIMEM_MAX_READ_SIZE]; 
} MEMORY_READ_RESPONSE, *PMEMORY_READ_RESPONSE;

#pragma pack(pop)

typedef struct _STAGING_INFO {
    UINT64  cbCap;     
    UINT64  cbData;           
    UINT64  ullSrcVa;           
    UINT32  dwSrcPid;          
    bool    bValid;              
} STAGING_INFO, *PSTAGING_INFO;

typedef NTSTATUS(NTAPI* pfnNtSetSystemEnvironmentValueEx)(
    PUNICODE_STRING pVarName,
    LPGUID          pGuid,
    PVOID           pValue,
    ULONG           cbValue,
    ULONG           dwAttrs
);

typedef NTSTATUS(NTAPI* pfnNtQuerySystemEnvironmentValueEx)(
    PUNICODE_STRING pVarName,
    LPGUID          pGuid,
    PVOID           pValue,
    PULONG          pcbValue,
    PULONG          pdwAttrs
);

class EfiMemoryReader {
public:
    EfiMemoryReader();
    ~EfiMemoryReader();

    EfiMemoryReader(const EfiMemoryReader&)            = delete;
    EfiMemoryReader& operator=(const EfiMemoryReader&) = delete;

    bool Initialize();
    bool Ping(UINT32* pdwVer);

    bool ReadProcessMemory(UINT32 dwPid, UINT64 ullVa, UINT64 cbSize, PVOID pBuf, UINT64* pcbRead);
    bool DumpProcessMemory(UINT32 dwPid, UINT64 ullVa, UINT64 cbSize, UINT64* pcbWritten);
    bool ReadStagingChunk(UINT64 ullOff, UINT64 cbSize, PVOID pBuf, UINT64* pcbRead);
    bool ReadProcessMemoryLarge(UINT32 dwPid, UINT64 ullVa, UINT64 cbSize, PVOID pBuf, UINT64* pcbRead);
    
    bool GetStagingInfo(PSTAGING_INFO pInfo);
    UINT32 GetLastDriverStatus() const;

    bool GetProcessBase(UINT32 dwPid, UINT64* pullCr3, UINT64* pullEproc);
    bool WriteProcessMemory(UINT32 dwPid, UINT64 ullVa, const void* pData, UINT64 cbSize, UINT64* pcbWritten);

    bool GetKernelModuleBase(const char* szMod, UINT64* pullBase);
    bool GetProcessPebAddress(UINT32 dwPid, UINT64* pullPeb);
    bool GetProcessMainModuleBase(UINT32 dwPid, UINT64* pullBase, char* szName, DWORD cbName);
    bool GetPEImageSize(UINT32 dwPid, UINT64 ullBase, UINT64* pcbImg);

    bool DumpAndRebuildProcess(UINT32 dwPid, const char* szOutFile);
    bool DumpAllProcessRegions(UINT32 dwPid, const char* szOutFile);
    bool RebuildDumpWithIat(UINT32 dwPid, const uint8_t* pRaw, size_t cbRaw, std::vector<uint8_t>& vOut);

private:
    bool EnablePrivilege();
    NTSTATUS SendCommand(const MEMORY_READ_REQUEST* pReq);
    NTSTATUS ReceiveResponse(MEMORY_READ_RESPONSE* pRsp);
    bool ExecuteCommand(UINT32 dwCmd, UINT32 dwPid, UINT64 ullVa, UINT64 cbSize, MEMORY_READ_RESPONSE* pRsp);
    NTSTATUS SendWriteCommand(const MEMORY_READ_REQUEST* pReq);

    HMODULE                                 ModNtdll;
    pfnNtSetSystemEnvironmentValueEx        NtSetSysEnvEx;
    pfnNtQuerySystemEnvironmentValueEx      NtQuerySysEnvEx;
    bool                                    bInit;
    UINT32                                  dwLastError;
};

#endif
