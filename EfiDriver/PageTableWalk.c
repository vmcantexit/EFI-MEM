#include "PageTableWalk.h"
#include "PhysicalMemory.h"

STATIC
EFI_STATUS
ReadPageTableEntry (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         PhysAddr,
  OUT    UINT64         *Entry
  )
{
  UINT64 TempBuffer;
  EFI_STATUS Status;

  Status = ReadPhysicalMemory (Ctx, PhysAddr, &TempBuffer, sizeof(UINT64));
  if (EFI_ERROR (Status)) {
    *Entry = 0;
    return Status;
  }

  *Entry = TempBuffer;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
TranslateVirtualToPhysical (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     UINT64              Cr3,
  IN     UINT64              VirtAddr,
  OUT    TRANSLATION_RESULT  *Result
  )
{
  EFI_STATUS  Status;
  UINT64      Pml4Entry;
  UINT64      PdptEntry;
  UINT64      PdEntry;
  UINT64      PtEntry;
  UINT64      Pml4Base;
  UINT64      PdptBase;
  UINT64      PdBase;
  UINT64      PtBase;
  UINT64      Pml4Idx;
  UINT64      PdptIdx;
  UINT64      PdIdx;
  UINT64      PtIdx;

  if (Ctx == NULL || Result == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (Result, sizeof(TRANSLATION_RESULT));

  Pml4Idx = PML4_INDEX(VirtAddr);
  PdptIdx = PDPT_INDEX(VirtAddr);
  PdIdx   = PD_INDEX(VirtAddr);
  PtIdx   = PT_INDEX(VirtAddr);

  Pml4Base = Cr3 & PTE_PFN_MASK;
  Status = ReadPageTableEntry (Ctx, Pml4Base + Pml4Idx * 8, &Pml4Entry);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!(Pml4Entry & PTE_PRESENT)) {
    return EFI_NOT_FOUND;
  }

  PdptBase = Pml4Entry & PTE_PFN_MASK;
  Status = ReadPageTableEntry (Ctx, PdptBase + PdptIdx * 8, &PdptEntry);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!(PdptEntry & PTE_PRESENT)) {
    return EFI_NOT_FOUND;
  }

  if (PdptEntry & PTE_LARGE_PAGE) {
    Result->Valid            = TRUE;
    Result->LargePage        = TRUE;
    Result->PageSize         = PAGE_SIZE_1G;
    Result->PhysicalAddress  = (PdptEntry & 0x000FFFFFC0000000ULL) | PAGE_OFFSET_1G(VirtAddr);
    Result->ReadWrite        = (PdptEntry & PTE_READWRITE) != 0;
    Result->UserAccessible   = (PdptEntry & PTE_USER) != 0;
    Result->ExecuteDisable   = (PdptEntry & PTE_NX) != 0;
    return EFI_SUCCESS;
  }

  PdBase = PdptEntry & PTE_PFN_MASK;
  Status = ReadPageTableEntry (Ctx, PdBase + PdIdx * 8, &PdEntry);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!(PdEntry & PTE_PRESENT)) {
    return EFI_NOT_FOUND;
  }

  if (PdEntry & PTE_LARGE_PAGE) {
    Result->Valid            = TRUE;
    Result->LargePage        = TRUE;
    Result->PageSize         = PAGE_SIZE_2M;
    Result->PhysicalAddress  = (PdEntry & 0x000FFFFFFFE00000ULL) | PAGE_OFFSET_2M(VirtAddr);
    Result->ReadWrite        = (PdEntry & PTE_READWRITE) != 0;
    Result->UserAccessible   = (PdEntry & PTE_USER) != 0;
    Result->ExecuteDisable   = (PdEntry & PTE_NX) != 0;
    return EFI_SUCCESS;
  }

  PtBase = PdEntry & PTE_PFN_MASK;
  Status = ReadPageTableEntry (Ctx, PtBase + PtIdx * 8, &PtEntry);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!(PtEntry & PTE_PRESENT)) {
    return EFI_NOT_FOUND;
  }

  Result->Valid            = TRUE;
  Result->LargePage        = FALSE;
  Result->PageSize         = PAGE_SIZE_4K;
  Result->PhysicalAddress  = (PtEntry & PTE_PFN_MASK) | PAGE_OFFSET_4K(VirtAddr);
  Result->ReadWrite        = (PtEntry & PTE_READWRITE) != 0;
  Result->UserAccessible   = (PtEntry & PTE_USER) != 0;
  Result->ExecuteDisable   = (PtEntry & PTE_NX) != 0;

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
ReadVirtualMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  OUT    VOID           *Buffer,
  IN     UINT64         Size,
  OUT    UINT64         *BytesRead
  )
{
  EFI_STATUS          Status;
  TRANSLATION_RESULT  Translation;
  UINT64              Offset;
  UINT64              ChunkSize;
  UINT64              Remaining;
  UINT64              CurrentVA;
  UINT8               *DestPtr;

  if (Ctx == NULL || Buffer == NULL || BytesRead == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Size == 0 || Size > MAX_READ_SIZE) {
    *BytesRead = 0;
    return EFI_INVALID_PARAMETER;
  }

  *BytesRead = 0;
  Remaining  = Size;
  CurrentVA  = VirtAddr;
  DestPtr    = (UINT8 *)Buffer;

  while (Remaining > 0) {
    Status = TranslateVirtualToPhysical (Ctx, Cr3, CurrentVA, &Translation);
    if (EFI_ERROR (Status)) {
      if (*BytesRead > 0) {
        return EFI_SUCCESS;
      }
      return Status;
    }

    if (!Translation.Valid) {
      if (*BytesRead > 0) {
        return EFI_SUCCESS;
      }
      return EFI_NOT_FOUND;
    }

    Offset = 0;
    switch (Translation.PageSize) {
      case PAGE_SIZE_1G:
        Offset = PAGE_OFFSET_1G(CurrentVA);
        ChunkSize = PAGE_SIZE_1G - Offset;
        break;
      case PAGE_SIZE_2M:
        Offset = PAGE_OFFSET_2M(CurrentVA);
        ChunkSize = PAGE_SIZE_2M - Offset;
        break;
      default:
        Offset = PAGE_OFFSET_4K(CurrentVA);
        ChunkSize = PAGE_SIZE_4K - Offset;
        break;
    }

    if (ChunkSize > Remaining) {
      ChunkSize = Remaining;
    }

    Status = ReadPhysicalMemory (Ctx, Translation.PhysicalAddress, DestPtr, ChunkSize);
    if (EFI_ERROR (Status)) {
      if (*BytesRead > 0) {
        return EFI_SUCCESS;
      }
      return Status;
    }

    DestPtr    += ChunkSize;
    CurrentVA  += ChunkSize;
    Remaining  -= ChunkSize;
    *BytesRead += ChunkSize;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
ReadVirtualMemoryLarge (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  IN     UINT64         Size,
  OUT    UINT64         *BytesRead
  )
{
  EFI_STATUS          Status;
  TRANSLATION_RESULT  Translation;
  UINT64              ChunkSize;
  UINT64              Remaining;
  UINT64              CurrentVA;
  UINT64              Offset;
  UINT64              StagingOffset;

  if (Ctx == NULL || BytesRead == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Ctx->StagingBuffer == NULL || Ctx->StagingBufferSize == 0) {
    return EFI_NOT_READY;
  }

  if (Size == 0 || Size > Ctx->StagingBufferSize) {
    *BytesRead = 0;
    return EFI_INVALID_PARAMETER;
  }

  *BytesRead    = 0;
  Remaining     = Size;
  CurrentVA     = VirtAddr;
  StagingOffset = 0;

  while (Remaining > 0) {
    Status = TranslateVirtualToPhysical (Ctx, Cr3, CurrentVA, &Translation);
    if (EFI_ERROR (Status)) {
      if (*BytesRead > 0) {
        return EFI_SUCCESS;
      }
      return Status;
    }

    if (!Translation.Valid) {
      if (*BytesRead > 0) {
        return EFI_SUCCESS;
      }
      return EFI_NOT_FOUND;
    }

    switch (Translation.PageSize) {
      case PAGE_SIZE_1G:
        Offset = PAGE_OFFSET_1G(CurrentVA);
        ChunkSize = PAGE_SIZE_1G - Offset;
        break;
      case PAGE_SIZE_2M:
        Offset = PAGE_OFFSET_2M(CurrentVA);
        ChunkSize = PAGE_SIZE_2M - Offset;
        break;
      default:
        Offset = PAGE_OFFSET_4K(CurrentVA);
        ChunkSize = PAGE_SIZE_4K - Offset;
        break;
    }

    if (ChunkSize > Remaining) {
      ChunkSize = Remaining;
    }

    {
      UINT64 SubOffset = 0;
      while (SubOffset < ChunkSize) {
        UINT64 SubChunk = ChunkSize - SubOffset;
        if (SubChunk > MAX_READ_SIZE) {
          SubChunk = MAX_READ_SIZE;
        }

        Status = ReadPhysicalMemory (
                   Ctx,
                   Translation.PhysicalAddress + SubOffset,
                   Ctx->StagingBuffer + StagingOffset + SubOffset,
                   SubChunk
                   );
        if (EFI_ERROR (Status)) {
          if (*BytesRead > 0) {
            return EFI_SUCCESS;
          }
          return Status;
        }

        SubOffset += SubChunk;
      }
    }

    CurrentVA     += ChunkSize;
    Remaining     -= ChunkSize;
    StagingOffset += ChunkSize;
    *BytesRead    += ChunkSize;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
WriteVirtualMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  IN     VOID           *Buffer,
  IN     UINT64         Size,
  OUT    UINT64         *BytesWritten
  )
{
  EFI_STATUS          Status;
  TRANSLATION_RESULT  Translation;
  UINT64              Offset;
  UINT64              ChunkSize;
  UINT64              Remaining;
  UINT64              CurrentVA;
  UINT8               *SrcPtr;

  if (Ctx == NULL || Buffer == NULL || BytesWritten == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Size == 0 || Size > MAX_READ_SIZE) {
    *BytesWritten = 0;
    return EFI_INVALID_PARAMETER;
  }

  *BytesWritten = 0;
  Remaining     = Size;
  CurrentVA     = VirtAddr;
  SrcPtr        = (UINT8 *)Buffer;

  while (Remaining > 0) {
    Status = TranslateVirtualToPhysical (Ctx, Cr3, CurrentVA, &Translation);
    if (EFI_ERROR (Status)) {
      if (*BytesWritten > 0) {
        return EFI_SUCCESS;
      }
      return Status;
    }

    if (!Translation.Valid) {
      if (*BytesWritten > 0) {
        return EFI_SUCCESS;
      }
      return EFI_NOT_FOUND;
    }

    Offset = 0;
    switch (Translation.PageSize) {
      case PAGE_SIZE_1G:
        Offset = PAGE_OFFSET_1G(CurrentVA);
        ChunkSize = PAGE_SIZE_1G - Offset;
        break;
      case PAGE_SIZE_2M:
        Offset = PAGE_OFFSET_2M(CurrentVA);
        ChunkSize = PAGE_SIZE_2M - Offset;
        break;
      default:
        Offset = PAGE_OFFSET_4K(CurrentVA);
        ChunkSize = PAGE_SIZE_4K - Offset;
        break;
    }

    if (ChunkSize > Remaining) {
      ChunkSize = Remaining;
    }

    Status = WritePhysicalMemory (Ctx, Translation.PhysicalAddress, SrcPtr, ChunkSize);
    if (EFI_ERROR (Status)) {
      if (*BytesWritten > 0) {
        return EFI_SUCCESS;
      }
      return Status;
    }

    SrcPtr        += ChunkSize;
    CurrentVA     += ChunkSize;
    Remaining     -= ChunkSize;
    *BytesWritten += ChunkSize;
  }

  return EFI_SUCCESS;
}
