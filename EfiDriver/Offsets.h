
#ifndef _OFFSETS_H_
#define _OFFSETS_H_

#include <Uefi.h>

typedef struct _WINDOWS_OFFSETS {
  UINT32  NtBuildNumber;            
  UINT16  DirectoryTableBase;       
  UINT16  UniqueProcessId;          
  UINT16  ActiveProcessLinks;       
  UINT16  ImageFileName;            
  UINT16  VirtualSize;              
  UINT16  Peb;                      
  UINT16  InheritedFromUniqueProcessId; 
  CHAR8   Description[32];          
} WINDOWS_OFFSETS;

#define KNOWN_OFFSET_COUNT  7

static const WINDOWS_OFFSETS gKnownOffsets[KNOWN_OFFSET_COUNT] = {
  {
    .NtBuildNumber       = 19044,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win10 21H2 (19044)"
  },
  {
    .NtBuildNumber       = 19045,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win10 22H2 (19045)"
  },
  {
    .NtBuildNumber       = 22000,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win11 21H2 (22000)"
  },
  {
    .NtBuildNumber       = 22621,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win11 22H2 (22621)"
  },
  {
    .NtBuildNumber       = 22631,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win11 23H2 (22631)"
  },
  {
    .NtBuildNumber       = 26100,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win11 24H2 (26100)"
  },
  {
    .NtBuildNumber       = 26120,
    .DirectoryTableBase  = 0x0028,
    .UniqueProcessId     = 0x0440,
    .ActiveProcessLinks  = 0x0448,
    .ImageFileName       = 0x05A8,
    .VirtualSize         = 0x0498,
    .Peb                 = 0x0550,
    .InheritedFromUniqueProcessId = 0x0540,
    .Description         = "Win11 24H2+ (26120)"
  }
};

#define DEFAULT_OFFSET_DTB                  0x0028
#define DEFAULT_OFFSET_UNIQUE_PROCESS_ID    0x0440
#define DEFAULT_OFFSET_ACTIVE_PROCESS_LINKS 0x0448
#define DEFAULT_OFFSET_IMAGE_FILE_NAME      0x05A8
#define DEFAULT_OFFSET_VIRTUAL_SIZE         0x0498
#define DEFAULT_OFFSET_PEB                  0x0550

#define SYSTEM_PROCESS_PID      4

#define SYSTEM_PROCESS_NAME     "System"

#define EPROCESS_POOL_TAG       0x636F7250

#define KERNEL_ADDRESS_MIN      0xFFFF800000000000ULL

#define IS_VALID_CR3(cr3)       (((cr3) & 0xFFF) == 0 && (cr3) != 0 && (cr3) < 0x0000FFFFFFFFFFFFULL)

static
BOOLEAN
LookupOffsetsByBuild (
  IN  UINT32            BuildNumber,
  OUT WINDOWS_OFFSETS   *Offsets
  )
{
  UINTN Index;

  if (Offsets == NULL) {
    return FALSE;
  }

  for (Index = 0; Index < KNOWN_OFFSET_COUNT; Index++) {
    if (gKnownOffsets[Index].NtBuildNumber == BuildNumber) {
      CopyMem (Offsets, &gKnownOffsets[Index], sizeof(WINDOWS_OFFSETS));
      return TRUE;
    }
  }

  for (Index = 0; Index < KNOWN_OFFSET_COUNT; Index++) {
    if ((BuildNumber >= 19041 && BuildNumber <= 19045 &&
         gKnownOffsets[Index].NtBuildNumber >= 19041 &&
         gKnownOffsets[Index].NtBuildNumber <= 19045) ||
        (BuildNumber >= 22000 && BuildNumber <= 22999 &&
         gKnownOffsets[Index].NtBuildNumber >= 22000 &&
         gKnownOffsets[Index].NtBuildNumber <= 22999) ||
        (BuildNumber >= 26000 &&
         gKnownOffsets[Index].NtBuildNumber >= 26000)) {
      CopyMem (Offsets, &gKnownOffsets[Index], sizeof(WINDOWS_OFFSETS));
      Offsets->NtBuildNumber = BuildNumber;
      return FALSE;  
    }
  }

  Offsets->NtBuildNumber       = BuildNumber;
  Offsets->DirectoryTableBase  = DEFAULT_OFFSET_DTB;
  Offsets->UniqueProcessId     = DEFAULT_OFFSET_UNIQUE_PROCESS_ID;
  Offsets->ActiveProcessLinks  = DEFAULT_OFFSET_ACTIVE_PROCESS_LINKS;
  Offsets->ImageFileName       = DEFAULT_OFFSET_IMAGE_FILE_NAME;
  Offsets->VirtualSize         = DEFAULT_OFFSET_VIRTUAL_SIZE;
  Offsets->Peb                 = DEFAULT_OFFSET_PEB;
  Offsets->InheritedFromUniqueProcessId = 0x0540;
  AsciiStrCpyS (Offsets->Description, sizeof(Offsets->Description), "Unknown (defaults)");

  return FALSE;
}

static
BOOLEAN
ValidateOffsets (
  IN const WINDOWS_OFFSETS *Offsets
  )
{
  if (Offsets == NULL) {
    return FALSE;
  }

  if (Offsets->DirectoryTableBase > 0x200) {
    return FALSE;
  }

  if (Offsets->UniqueProcessId >= Offsets->ActiveProcessLinks) {
    return FALSE;
  }

  if (Offsets->ActiveProcessLinks > 0x800) {
    return FALSE;
  }

  if (Offsets->ImageFileName <= Offsets->ActiveProcessLinks) {
    return FALSE;
  }

  if (Offsets->ImageFileName > 0x800) {
    return FALSE;
  }

  return TRUE;
}

#endif
