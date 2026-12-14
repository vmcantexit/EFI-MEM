#include "ProcessFinder.h"
#include "PhysicalMemory.h"
#include "PageTableWalk.h"

#define EPROCESS_READ_SIZE      0x800
#define SCAN_BUFFER_SIZE        PAGE_SIZE_4K

STATIC
BOOLEAN
IsKernelPointer (
  IN UINT64 Value
  )
{
  return (Value >= KERNEL_ADDRESS_MIN && Value != 0xFFFFFFFFFFFFFFFFULL);
}

STATIC
BOOLEAN
VerifyEprocessCandidate (
  IN  DRIVER_CONTEXT *Ctx,
  IN  UINT64         CandidatePhys,
  IN  UINT32         ExpectedPid,
  IN  CHAR8          *ExpectedName OPTIONAL,
  OUT UINT64         *Cr3
  )
{
  EFI_STATUS  Status;
  UINT8       Buffer[EPROCESS_READ_SIZE];
  UINT32      Pid;
  UINT64      DirTableBase;
  UINT64      Flink;
  UINT64      Blink;
  CHAR8       *FileName;

  if (Cr3 != NULL) {
    *Cr3 = 0;
  }

  Status = ReadPhysicalMemory (Ctx, CandidatePhys, Buffer, EPROCESS_READ_SIZE);
  if (EFI_ERROR (Status)) {
    return FALSE;
  }

  DirTableBase = *(UINT64 *)(Buffer + Ctx->OffsetDirectoryTableBase);
  if (!IS_VALID_CR3(DirTableBase)) {
    return FALSE;
  }

  Pid = *(UINT32 *)(Buffer + Ctx->OffsetUniqueProcessId);
  if (ExpectedPid != 0 && Pid != ExpectedPid) {
    return FALSE;
  }

  Flink = *(UINT64 *)(Buffer + Ctx->OffsetActiveProcessLinks);
  Blink = *(UINT64 *)(Buffer + Ctx->OffsetActiveProcessLinks + 8);
  if (!IsKernelPointer (Flink) || !IsKernelPointer (Blink)) {
    return FALSE;
  }

  if (ExpectedName != NULL) {
    FileName = (CHAR8 *)(Buffer + Ctx->OffsetImageFileName);
    if (AsciiStrnCmp (FileName, ExpectedName, AsciiStrLen (ExpectedName)) != 0) {
      return FALSE;
    }
  }

  if (Cr3 != NULL) {
    *Cr3 = DirTableBase;
  }

  return TRUE;
}

EFI_STATUS
EFIAPI
InitProcessFinder (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  EFI_STATUS      Status;
  WINDOWS_OFFSETS Offsets;
  UINT64          ScanAddr;
  UINT8           ScanBuffer[SCAN_BUFFER_SIZE];
  BOOLEAN         Found;
  UINTN           ScanOffset;
  UINTN           RangeIdx;

  if (Ctx == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  LookupOffsetsByBuild (0, &Offsets);

  Ctx->OffsetDirectoryTableBase  = Offsets.DirectoryTableBase;
  Ctx->OffsetUniqueProcessId     = Offsets.UniqueProcessId;
  Ctx->OffsetActiveProcessLinks  = Offsets.ActiveProcessLinks;
  Ctx->OffsetImageFileName       = Offsets.ImageFileName;

  Found = FALSE;

  for (RangeIdx = 0; RangeIdx < Ctx->RamRangeCount && !Found; RangeIdx++) {
    UINT64 StartAddr = Ctx->RamRanges[RangeIdx].BaseAddress;
    UINT64 EndAddr = StartAddr + Ctx->RamRanges[RangeIdx].NumberOfPages * PAGE_SIZE_4K;

    if (StartAddr < KERNEL_SCAN_START) {
      StartAddr = KERNEL_SCAN_START;
    }
    {
      UINT64 MaxLimit = Ctx->MaxMappedPhysicalAddress;
      if (MaxLimit == 0) {
        MaxLimit = KERNEL_SCAN_END_DEFAULT;
      }
      if (EndAddr > MaxLimit) {
        EndAddr = MaxLimit;
      }
    }
    if (StartAddr >= EndAddr) {
      continue;
    }

    for (ScanAddr = StartAddr; ScanAddr < EndAddr && !Found; ScanAddr += PAGE_SIZE_4K) {

      Status = ReadPhysicalMemory (Ctx, ScanAddr, ScanBuffer, SCAN_BUFFER_SIZE);
      if (EFI_ERROR (Status)) {
        continue;
      }

      for (ScanOffset = 0;
           ScanOffset + EPROCESS_READ_SIZE <= SCAN_BUFFER_SIZE;
           ScanOffset += 0x10) {

        UINT8   *CandidateBase = ScanBuffer + ScanOffset;
        CHAR8   *FileName;
        UINT32  Pid;
        UINT64  DirTableBase;
        UINT64  Flink;
        UINT64  Blink;

        if (ScanOffset + Ctx->OffsetImageFileName + 7 >= SCAN_BUFFER_SIZE) {
          break;
        }
        FileName = (CHAR8 *)(CandidateBase + Ctx->OffsetImageFileName);
        if (AsciiStrnCmp (FileName, SYSTEM_PROCESS_NAME, 6) != 0) {
          continue;
        }
        if (FileName[6] != '\0') {
          continue;
        }

        if (ScanOffset + Ctx->OffsetUniqueProcessId + 4 >= SCAN_BUFFER_SIZE) {
          continue;
        }
        Pid = *(UINT32 *)(CandidateBase + Ctx->OffsetUniqueProcessId);
        if (Pid != SYSTEM_PROCESS_PID) {
          continue;
        }

        if (ScanOffset + Ctx->OffsetDirectoryTableBase + 8 >= SCAN_BUFFER_SIZE) {
          continue;
        }
        DirTableBase = *(UINT64 *)(CandidateBase + Ctx->OffsetDirectoryTableBase);
        if (!IS_VALID_CR3(DirTableBase)) {
          continue;
        }

        if (ScanOffset + Ctx->OffsetActiveProcessLinks + 16 >= SCAN_BUFFER_SIZE) {
          continue;
        }
        Flink = *(UINT64 *)(CandidateBase + Ctx->OffsetActiveProcessLinks);
        Blink = *(UINT64 *)(CandidateBase + Ctx->OffsetActiveProcessLinks + 8);
        if (!IsKernelPointer (Flink) || !IsKernelPointer (Blink)) {
          continue;
        }

        Ctx->SystemEprocessPhys = ScanAddr + ScanOffset;
        Ctx->SystemCr3          = DirTableBase;
        Found                   = TRUE;
        break;
      }
    }
  }

  if (!Found) {
    Status = DiscoverOffsetsFromSystemProcess (Ctx);
    if (EFI_ERROR (Status)) {
      return EFI_NOT_FOUND;
    }
  }

  Ctx->OffsetsValid       = TRUE;
  Ctx->ProcessFinderReady = TRUE;

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
FindProcessCr3 (
  IN  DRIVER_CONTEXT *Ctx,
  IN  UINT32         ProcessId,
  OUT UINT64         *Cr3,
  OUT UINT64         *EprocessPhys OPTIONAL
  )
{
  EFI_STATUS  Status;
  UINT64      CurrentEprocess;
  UINT64      Flink;
  UINT32      Pid;
  UINT64      DirTableBase;
  UINT32      Depth;
  UINT8       Buffer[EPROCESS_READ_SIZE];
  UINT64      FirstEprocess;

  if (Ctx == NULL || Cr3 == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (!Ctx->ProcessFinderReady) {
    return EFI_NOT_READY;
  }

  *Cr3 = 0;
  if (EprocessPhys != NULL) {
    *EprocessPhys = 0;
  }

  if (ProcessId == SYSTEM_PROCESS_PID) {
    *Cr3 = Ctx->SystemCr3;
    if (EprocessPhys != NULL) {
      *EprocessPhys = Ctx->SystemEprocessPhys;
    }
    return EFI_SUCCESS;
  }

  Status = ReadPhysicalMemory (Ctx, Ctx->SystemEprocessPhys, Buffer, EPROCESS_READ_SIZE);
  if (EFI_ERROR (Status)) {
    return EFI_DEVICE_ERROR;
  }

  Flink = *(UINT64 *)(Buffer + Ctx->OffsetActiveProcessLinks);
  FirstEprocess = Flink;

  for (Depth = 0; Depth < MAX_PROCESS_CHAIN_DEPTH; Depth++) {
    UINT64 NextEprocessVA = Flink - Ctx->OffsetActiveProcessLinks;

    TRANSLATION_RESULT Translation;
    Status = TranslateVirtualToPhysical (Ctx, Ctx->SystemCr3, NextEprocessVA, &Translation);
    if (EFI_ERROR (Status) || !Translation.Valid) {
      return EFI_NOT_FOUND;
    }

    CurrentEprocess = Translation.PhysicalAddress;

    Status = ReadPhysicalMemory (Ctx, CurrentEprocess, Buffer, EPROCESS_READ_SIZE);
    if (EFI_ERROR (Status)) {
      return EFI_DEVICE_ERROR;
    }

    Pid = *(UINT32 *)(Buffer + Ctx->OffsetUniqueProcessId);
    if (Pid == ProcessId) {
      DirTableBase = *(UINT64 *)(Buffer + Ctx->OffsetDirectoryTableBase);
      *Cr3 = DirTableBase;
      if (EprocessPhys != NULL) {
        *EprocessPhys = CurrentEprocess;
      }
      return EFI_SUCCESS;
    }

    Flink = *(UINT64 *)(Buffer + Ctx->OffsetActiveProcessLinks);

    if (Flink == FirstEprocess) {
      break;
    }

    if (!IsKernelPointer (Flink)) {
      break;
    }
  }

  return EFI_NOT_FOUND;
}

EFI_STATUS
EFIAPI
GetProcessInfo (
  IN  DRIVER_CONTEXT       *Ctx,
  IN  UINT32               ProcessId,
  OUT PROCESS_INFO_ENTRY   *Info
  )
{
  EFI_STATUS  Status;
  UINT64      Cr3;
  UINT64      EprocessPhys;
  UINT8       Buffer[EPROCESS_READ_SIZE];

  if (Ctx == NULL || Info == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (Info, sizeof(PROCESS_INFO_ENTRY));

  Status = FindProcessCr3 (Ctx, ProcessId, &Cr3, &EprocessPhys);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = ReadPhysicalMemory (Ctx, EprocessPhys, Buffer, EPROCESS_READ_SIZE);
  if (EFI_ERROR (Status)) {
    return EFI_DEVICE_ERROR;
  }

  Info->ProcessId                = ProcessId;
  Info->DirectoryTableBase       = Cr3;
  Info->EprocessPhysicalAddress  = EprocessPhys;

  CopyMem (Info->ImageFileName,
           Buffer + Ctx->OffsetImageFileName,
           sizeof(Info->ImageFileName) - 1);
  Info->ImageFileName[sizeof(Info->ImageFileName) - 1] = '\0';

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
DiscoverOffsetsFromSystemProcess (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  EFI_STATUS  Status;
  UINT64      ScanAddr;
  UINT8       PageBuffer[SCAN_BUFFER_SIZE];
  BOOLEAN     FoundName;
  BOOLEAN     FoundPid;
  BOOLEAN     FoundLinks;
  UINT16      NameOffset;
  UINT16      PidOffset;
  UINT16      LinksOffset;
  UINTN       i;
  UINTN       RangeIdx;

  FoundName  = FALSE;
  FoundPid   = FALSE;
  FoundLinks = FALSE;
  NameOffset = 0;
  PidOffset  = 0;
  LinksOffset = 0;

  for (RangeIdx = 0; RangeIdx < Ctx->RamRangeCount; RangeIdx++) {
    UINT64 StartAddr = Ctx->RamRanges[RangeIdx].BaseAddress;
    UINT64 EndAddr = StartAddr + Ctx->RamRanges[RangeIdx].NumberOfPages * PAGE_SIZE_4K;

    if (StartAddr < KERNEL_SCAN_START) {
      StartAddr = KERNEL_SCAN_START;
    }
    {
      UINT64 MaxLimit = Ctx->MaxMappedPhysicalAddress;
      if (MaxLimit == 0) {
        MaxLimit = KERNEL_SCAN_END_DEFAULT;
      }
      if (EndAddr > MaxLimit) {
        EndAddr = MaxLimit;
      }
    }
    if (StartAddr >= EndAddr) {
      continue;
    }

    for (ScanAddr = StartAddr; ScanAddr < EndAddr; ScanAddr += PAGE_SIZE_4K) {
      Status = ReadPhysicalMemory (Ctx, ScanAddr, PageBuffer, SCAN_BUFFER_SIZE);
      if (EFI_ERROR (Status)) {
        continue;
      }

      for (i = 0; i + 7 <= SCAN_BUFFER_SIZE; i += 4) {
        if (PageBuffer[i]   == 'S' && PageBuffer[i+1] == 'y' &&
            PageBuffer[i+2] == 's' && PageBuffer[i+3] == 't' &&
            PageBuffer[i+4] == 'e' && PageBuffer[i+5] == 'm' &&
            PageBuffer[i+6] == '\0') {

          UINT16 CandidateNameOffsets[] = { 0x5A8, 0x450, 0x478, 0x5B0, 0x5C0 };
          UINTN  CandIdx;

          for (CandIdx = 0; CandIdx < sizeof(CandidateNameOffsets)/sizeof(UINT16); CandIdx++) {
            UINT16 NameOff = CandidateNameOffsets[CandIdx];

            if (i < NameOff) continue;
            UINTN EprocessStart = i - NameOff;

            UINT16 CandidatePidOffsets[] = { 0x440, 0x2E0, 0x2E8, 0x448 };
            UINTN PidIdx;

            for (PidIdx = 0; PidIdx < sizeof(CandidatePidOffsets)/sizeof(UINT16); PidIdx++) {
              UINT16 PidOff = CandidatePidOffsets[PidIdx];
              if (EprocessStart + PidOff + 4 >= SCAN_BUFFER_SIZE) continue;

              UINT32 CandPid = *(UINT32 *)(PageBuffer + EprocessStart + PidOff);
              if (CandPid != SYSTEM_PROCESS_PID) continue;

              if (EprocessStart + 0x28 + 8 >= SCAN_BUFFER_SIZE) continue;
              UINT64 CandCr3 = *(UINT64 *)(PageBuffer + EprocessStart + 0x28);
              if (!IS_VALID_CR3(CandCr3)) continue;

              UINT16 LinksOff = PidOff + 8;
              if (EprocessStart + LinksOff + 16 >= SCAN_BUFFER_SIZE) continue;

              UINT64 CandFlink = *(UINT64 *)(PageBuffer + EprocessStart + LinksOff);
              UINT64 CandBlink = *(UINT64 *)(PageBuffer + EprocessStart + LinksOff + 8);

              if (IsKernelPointer(CandFlink) && IsKernelPointer(CandBlink)) {
                Ctx->OffsetDirectoryTableBase  = 0x28;
                Ctx->OffsetUniqueProcessId     = PidOff;
                Ctx->OffsetActiveProcessLinks  = LinksOff;
                Ctx->OffsetImageFileName       = NameOff;
                Ctx->OffsetsValid              = TRUE;
                Ctx->SystemEprocessPhys        = ScanAddr + EprocessStart;
                Ctx->SystemCr3                 = CandCr3;
                Ctx->ProcessFinderReady        = TRUE;

                return EFI_SUCCESS;
              }
            }
          }
        }
      }
    }
  }

  return EFI_NOT_FOUND;
}
