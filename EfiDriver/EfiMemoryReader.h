
#ifndef _EFI_MEMORY_READER_H_
#define _EFI_MEMORY_READER_H_

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiRuntimeLib.h>
#include <Library/DebugLib.h>
#include <Guid/EventGroup.h>

#define EFI_GUID \
  { 0xABCD1234, 0x5678, 0x9ABC, { 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC } }

#define REQUEST_MAGIC           0xDEAD1337
#define RESPONSE_MAGIC          0x1337DEAD

#define CMD_PING                0x00    
#define CMD_READ_MEMORY         0x01    
#define CMD_GET_PROCESS_BASE    0x02    
#define CMD_GET_PROCESS_LIST    0x03    
#define CMD_DUMP_MEMORY         0x04    
#define CMD_READ_STAGING        0x05    
#define CMD_GET_STAGING_INFO    0x06    
#define CMD_WRITE_MEMORY        0x07    

#define STATUS_SUCCESS              0x00
#define STATUS_INVALID_MAGIC        0x01
#define STATUS_INVALID_COMMAND      0x02
#define STATUS_INVALID_PID          0x03
#define STATUS_INVALID_ADDRESS      0x04
#define STATUS_INVALID_SIZE         0x05
#define STATUS_PAGE_NOT_PRESENT     0x06
#define STATUS_PHYSICAL_READ_ERR    0x07
#define STATUS_NOT_INITIALIZED      0x08
#define STATUS_PROCESS_NOT_FOUND    0x09
#define STATUS_CR3_SWITCH_FAILED    0x0A
#define STATUS_OFFSET_DISCOVERY_ERR 0x0B
#define STATUS_STAGING_BUSY         0x0C
#define STATUS_STAGING_EMPTY        0x0D
#define STATUS_DUMP_TOO_LARGE       0x0E
#define STATUS_STAGING_INVALID_OFF  0x0F
#define STATUS_WRITE_FAILED         0x10
#define STATUS_INTERNAL_ERROR       0xFF

#define MAX_READ_SIZE               4096

#define MAX_STAGING_SIZE            0x4000000   
#define STAGING_PAGES               16384       

#define DRIVER_VERSION              0x00010000  

#define MEMORY_CMD_VAR_NAME         L"MemCmd"
#define MEMORY_RSP_VAR_NAME         L"MemRsp"

#define COMM_VAR_ATTRIBUTES \
  (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

#define DRIVER_CONTEXT_SIGNATURE    0x004441455244454DULL

#pragma pack(1)

typedef struct _MEMORY_READ_REQUEST {
  UINT32  Magic;              
  UINT32  Command;            
  UINT32  ProcessId;          
  UINT32  Reserved;           
  UINT64  VirtualAddress;     
  UINT64  Size;               
  UINT64  StagingOffset;      
  UINT8   Data[MAX_READ_SIZE];
} MEMORY_READ_REQUEST;

typedef struct _MEMORY_READ_RESPONSE {
  UINT32  Magic;              
  UINT32  Status;             
  UINT32  DriverVersion;      
  UINT32  Reserved;           
  UINT64  PhysicalAddress;    
  UINT64  Cr3Value;           
  UINT64  DataSize;           
  UINT8   Data[MAX_READ_SIZE];
} MEMORY_READ_RESPONSE;

typedef struct _PROCESS_INFO_ENTRY {
  UINT32  ProcessId;                
  UINT64  DirectoryTableBase;       
  UINT64  EprocessPhysicalAddress;  
  CHAR8   ImageFileName[16];        
} PROCESS_INFO_ENTRY;

#pragma pack()

#define PAGE_SIZE_4K            0x1000ULL
#define PAGE_SIZE_2M            0x200000ULL
#define PAGE_SIZE_1G            0x40000000ULL
#define PAGE_SHIFT_4K           12
#define PAGE_SHIFT_2M           21
#define PAGE_SHIFT_1G           30

#define PML4_INDEX(va)          (((UINT64)(va) >> 39) & 0x1FFULL)
#define PDPT_INDEX(va)          (((UINT64)(va) >> 30) & 0x1FFULL)
#define PD_INDEX(va)            (((UINT64)(va) >> 21) & 0x1FFULL)
#define PT_INDEX(va)            (((UINT64)(va) >> 12) & 0x1FFULL)
#define PAGE_OFFSET_4K(va)      ((UINT64)(va) & 0xFFFULL)
#define PAGE_OFFSET_2M(va)      ((UINT64)(va) & 0x1FFFFFULL)
#define PAGE_OFFSET_1G(va)      ((UINT64)(va) & 0x3FFFFFFFULL)

#define PTE_PRESENT             (1ULL << 0)
#define PTE_READWRITE           (1ULL << 1)
#define PTE_USER                (1ULL << 2)
#define PTE_WRITETHROUGH        (1ULL << 3)
#define PTE_CACHEDISABLE        (1ULL << 4)
#define PTE_ACCESSED            (1ULL << 5)
#define PTE_DIRTY               (1ULL << 6)
#define PTE_LARGE_PAGE          (1ULL << 7)     
#define PTE_GLOBAL              (1ULL << 8)
#define PTE_NX                  (1ULL << 63)    

#define PTE_PFN_MASK            0x000FFFFFFFFFF000ULL
#define PTE_TO_PFN(pte)         (((pte) & PTE_PFN_MASK) >> 12)
#define PFN_TO_PHYS(pfn)        ((pfn) << 12)
#define PTE_TO_PHYS(pte)        ((pte) & PTE_PFN_MASK)

typedef union _PAGE_TABLE_ENTRY {
  UINT64 Value;
  struct {
    UINT64 Present        : 1;    
    UINT64 ReadWrite      : 1;    
    UINT64 UserSupervisor : 1;    
    UINT64 WriteThrough   : 1;    
    UINT64 CacheDisable   : 1;    
    UINT64 Accessed       : 1;    
    UINT64 Dirty          : 1;    
    UINT64 LargePage      : 1;    
    UINT64 Global         : 1;    
    UINT64 Available      : 3;    
    UINT64 PageFrameNumber: 40;   
    UINT64 ReservedHigh   : 11;   
    UINT64 ExecuteDisable : 1;    
  } Bits;
} PAGE_TABLE_ENTRY;

#define MAX_RUNTIME_PAGES           20000   
#define MAX_IDENTITY_PD_PAGES       64      
#define CR3_SWITCH_STACK_PAGES      4       
#define KERNEL_PT_PAGES             256     
#define KERNEL_PD_PAGES             8       

typedef struct _PHYSICAL_RAM_RANGE {
  UINT64 BaseAddress;
  UINT64 NumberOfPages;
} PHYSICAL_RAM_RANGE;

#define MAX_SCAN_REGIONS            128

typedef struct _DRIVER_CONTEXT {
  UINT64              Signature;                
  UINT32              Version;                  
  BOOLEAN             Initialized;              
  BOOLEAN             RuntimeMappingReady;       
  BOOLEAN             VirtualAddressMapDone;     
  UINT8               Padding1;

  MEMORY_READ_RESPONSE *ResponseBuffer;          
  UINT64              ResponseBufferPhys;        

  EFI_SET_VARIABLE    OriginalSetVariable;       
  EFI_GET_VARIABLE    OriginalGetVariable;       
  EFI_RUNTIME_SERVICES *RuntimeServices;         

  UINT64              *IdentityPml4;             
  UINT64              IdentityPml4Phys;          
  UINT64              *IdentityPdpt;             
  UINT64              IdentityPdptPhys;          
  UINT64              *IdentityPd[MAX_IDENTITY_PD_PAGES]; 
  UINT64              IdentityPdPhys[MAX_IDENTITY_PD_PAGES]; 
  UINT32              IdentityPdPageCount;       
  BOOLEAN             Use1GBPages;               

  UINT64              *KernelPdpt;               
  UINT64              KernelPdptPhys;
  UINT64              *KernelPd[KERNEL_PD_PAGES]; 
  UINT64              KernelPdPhys[KERNEL_PD_PAGES];
  UINT64              *KernelPt[KERNEL_PT_PAGES]; 
  UINT64              KernelPtPhys[KERNEL_PT_PAGES];

  UINT8               *SwitchStack;              
  UINT64              SwitchStackPhys;           
  UINT64              SwitchStackTopPhys;        
  UINT64              SwitchStackSize;           

  UINT64              RuntimePageVA[MAX_RUNTIME_PAGES];
  UINT64              RuntimePagePA[MAX_RUNTIME_PAGES];
  UINT32              RuntimePageCount;

  PHYSICAL_RAM_RANGE  RamRanges[MAX_SCAN_REGIONS];
  UINT32              RamRangeCount;
  UINT64              MaxMappedPhysicalAddress;  

  UINT64              SystemEprocessPhys;        
  UINT64              SystemCr3;                 
  BOOLEAN             ProcessFinderReady;

  UINT16              OffsetUniqueProcessId;     
  UINT16              OffsetActiveProcessLinks;  
  UINT16              OffsetDirectoryTableBase;  
  UINT16              OffsetImageFileName;       
  BOOLEAN             OffsetsValid;

  EFI_EVENT           VirtualAddressChangeEvent;
  EFI_EVENT           ExitBootServicesEvent;

  EFI_GUID            CommunicationGuid;

  UINT8               ScratchBuffer[MAX_READ_SIZE];

  UINT8               *StagingBuffer;              
  UINT64              StagingBufferPhys;           
  UINT32              StagingBufferSize;           
  UINT32              StagingDataSize;             
  UINT64              StagingSourceVA;             
  UINT32              StagingSourcePid;            
  BOOLEAN             StagingValid;                

} DRIVER_CONTEXT;

extern DRIVER_CONTEXT *gDriverCtx;

UINT64
EFIAPI
SwitchCr3AndCopy (
  IN UINT64 NewCr3,
  IN UINT64 DestPhysAddr,
  IN UINT64 SrcPhysAddr,
  IN UINT64 Size,
  IN UINT64 StackTopPhys
  );

#endif
