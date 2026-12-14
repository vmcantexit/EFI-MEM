#include "PhysicalMemory.h"

#define KERNEL_ADDRESS_MIN      0xFFFF800000000000ULL

extern UINT64 EFIAPI ReadCpuidPage1G (VOID);
extern UINT64 EFIAPI ReadCr3Value (VOID);
extern VOID   EFIAPI InvalidatePage (IN UINT64 VirtualAddress);

STATIC
EFI_STATUS
AllocateAndTrackRuntimePage (
  IN OUT DRIVER_CONTEXT *Ctx,
  OUT    VOID           **PageVA,
  OUT    UINT64         *PagePA
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  PhysAddr;

  if (Ctx->RuntimePageCount >= MAX_RUNTIME_PAGES) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Runtime page limit reached (%d)\n", MAX_RUNTIME_PAGES));
    return EFI_OUT_OF_RESOURCES;
  }

  PhysAddr = 0xFFFFFFFF;
  Status = gBS->AllocatePages (
                  AllocateMaxAddress,
                  EfiRuntimeServicesData,
                  1,
                  &PhysAddr
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] AllocatePages failed: %r\n", Status));
    return Status;
  }

  ZeroMem ((VOID *)(UINTN)PhysAddr, PAGE_SIZE_4K);

  Ctx->RuntimePageVA[Ctx->RuntimePageCount] = (UINT64)(UINTN)PhysAddr;
  Ctx->RuntimePagePA[Ctx->RuntimePageCount] = PhysAddr;
  Ctx->RuntimePageCount++;

  *PageVA = (VOID *)(UINTN)PhysAddr;
  *PagePA = PhysAddr;

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
AllocateAndTrackRuntimePages (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINTN         PageCount,
  OUT    VOID           **BaseVA,
  OUT    UINT64         *BasePA
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  PhysAddr;
  UINTN                 i;

  if (Ctx->RuntimePageCount + PageCount > MAX_RUNTIME_PAGES) {
    return EFI_OUT_OF_RESOURCES;
  }

  PhysAddr = 0xFFFFFFFF;
  Status = gBS->AllocatePages (
                  AllocateMaxAddress,
                  EfiRuntimeServicesData,
                  PageCount,
                  &PhysAddr
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  ZeroMem ((VOID *)(UINTN)PhysAddr, PageCount * PAGE_SIZE_4K);

  for (i = 0; i < PageCount; i++) {
    Ctx->RuntimePageVA[Ctx->RuntimePageCount] = (UINT64)((UINTN)PhysAddr + i * PAGE_SIZE_4K);
    Ctx->RuntimePagePA[Ctx->RuntimePageCount] = PhysAddr + i * PAGE_SIZE_4K;
    Ctx->RuntimePageCount++;
  }

  *BaseVA = (VOID *)(UINTN)PhysAddr;
  *BasePA = PhysAddr;

  return EFI_SUCCESS;
}

STATIC
VOID
PopulateRamRanges (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  EFI_STATUS            Status;
  UINTN                 MemoryMapSize;
  EFI_MEMORY_DESCRIPTOR *MemoryMap;
  EFI_MEMORY_DESCRIPTOR *Desc;
  UINTN                 MapKey;
  UINTN                 DescriptorSize;
  UINT32                DescriptorVersion;
  UINTN                 i;
  UINTN                 EntryCount;

  Ctx->RamRangeCount = 0;
  MemoryMapSize = 0;
  MemoryMap = NULL;

  Status = gBS->GetMemoryMap (&MemoryMapSize, MemoryMap, &MapKey,
                               &DescriptorSize, &DescriptorVersion);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return;
  }

  MemoryMapSize += 2 * DescriptorSize;
  MemoryMap = AllocatePool (MemoryMapSize);
  if (MemoryMap == NULL) {
    return;
  }

  Status = gBS->GetMemoryMap (&MemoryMapSize, MemoryMap, &MapKey,
                               &DescriptorSize, &DescriptorVersion);
  if (EFI_ERROR (Status)) {
    FreePool (MemoryMap);
    return;
  }

  EntryCount = MemoryMapSize / DescriptorSize;

  for (i = 0; i < EntryCount; i++) {
    Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)MemoryMap + i * DescriptorSize);

    if (Desc->Type == EfiConventionalMemory ||
        Desc->Type == EfiLoaderCode ||
        Desc->Type == EfiLoaderData ||
        Desc->Type == EfiBootServicesCode ||
        Desc->Type == EfiBootServicesData ||
        Desc->Type == EfiRuntimeServicesCode ||
        Desc->Type == EfiRuntimeServicesData)
    {
      UINT64 Base = Desc->PhysicalStart;
      UINT64 Pages = Desc->NumberOfPages;

      if (Ctx->RamRangeCount > 0 &&
          Ctx->RamRanges[Ctx->RamRangeCount - 1].BaseAddress +
          Ctx->RamRanges[Ctx->RamRangeCount - 1].NumberOfPages * PAGE_SIZE_4K == Base)
      {
        Ctx->RamRanges[Ctx->RamRangeCount - 1].NumberOfPages += Pages;
      }
      else
      {
        if (Ctx->RamRangeCount >= MAX_SCAN_REGIONS) {
          continue;
        }
        Ctx->RamRanges[Ctx->RamRangeCount].BaseAddress   = Base;
        Ctx->RamRanges[Ctx->RamRangeCount].NumberOfPages = Pages;
        Ctx->RamRangeCount++;
      }
    }
  }

  FreePool (MemoryMap);
}

EFI_STATUS
EFIAPI
InitPhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  EFI_STATUS  Status;
  UINT64      MaxPhysAddr;
  UINT32      PdPagesNeeded;
  UINT32      i;
  VOID        *TempVA;
  UINT64      TempPA;

  if (Ctx == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  DEBUG ((DEBUG_INFO, "[PhysMem] Initializing physical memory subsystem...\n"));

  Ctx->Use1GBPages = (ReadCpuidPage1G () != 0);
  DEBUG ((DEBUG_INFO, "[PhysMem] 1GB page support: %a\n",
          Ctx->Use1GBPages ? "YES" : "NO"));

  PopulateRamRanges (Ctx);

  MaxPhysAddr = 0;
  for (i = 0; i < Ctx->RamRangeCount; i++) {
    UINT64 EndAddr = Ctx->RamRanges[i].BaseAddress + Ctx->RamRanges[i].NumberOfPages * PAGE_SIZE_4K;
    if (EndAddr > MaxPhysAddr) {
      MaxPhysAddr = EndAddr;
    }
  }

  MaxPhysAddr = (MaxPhysAddr + PAGE_SIZE_1G - 1) & ~(PAGE_SIZE_1G - 1);

  if (MaxPhysAddr > 512ULL * 1024 * 1024 * 1024) {
    MaxPhysAddr = 512ULL * 1024 * 1024 * 1024;
  }

  DEBUG ((DEBUG_INFO, "[PhysMem] Max physical address: 0x%lx (%ld GB)\n",
          MaxPhysAddr, MaxPhysAddr / (1024 * 1024 * 1024)));

  if (Ctx->Use1GBPages) {
    PdPagesNeeded = 0;
    Ctx->IdentityPdPageCount = 0;
  } else {
    PdPagesNeeded = (UINT32)(MaxPhysAddr / PAGE_SIZE_1G);
    if (PdPagesNeeded > MAX_IDENTITY_PD_PAGES) {
      PdPagesNeeded = MAX_IDENTITY_PD_PAGES;
    }
    if (PdPagesNeeded == 0) {
      PdPagesNeeded = 4;
    }
    Ctx->IdentityPdPageCount = PdPagesNeeded;
    DEBUG ((DEBUG_INFO, "[PhysMem] Using 2MB pages, %d PD pages (%d GB coverage)\n",
            PdPagesNeeded, PdPagesNeeded));
  }

  Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->IdentityPml4, &Ctx->IdentityPml4Phys);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Failed to allocate PML4: %r\n", Status));
    return Status;
  }

  Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->IdentityPdpt, &Ctx->IdentityPdptPhys);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  for (i = 0; i < PdPagesNeeded; i++) {
    Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->IdentityPd[i], &Ctx->IdentityPdPhys[i]);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "[PhysMem] Failed to allocate PD page %d: %r\n", i, Status));
      return Status;
    }
  }

  Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->KernelPdpt, &Ctx->KernelPdptPhys);
  if (EFI_ERROR (Status)) return Status;

  for (i = 0; i < KERNEL_PD_PAGES; i++) {
    Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->KernelPd[i], &Ctx->KernelPdPhys[i]);
    if (EFI_ERROR (Status)) return Status;
  }

  for (i = 0; i < KERNEL_PT_PAGES; i++) {
    Status = AllocateAndTrackRuntimePage (Ctx, (VOID **)&Ctx->KernelPt[i], &Ctx->KernelPtPhys[i]);
    if (EFI_ERROR (Status)) return Status;
  }

  Status = AllocateAndTrackRuntimePages (
             Ctx,
             CR3_SWITCH_STACK_PAGES,
             (VOID **)&Ctx->SwitchStack,
             &Ctx->SwitchStackPhys
             );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Failed to allocate switch stack: %r\n", Status));
    return Status;
  }
  Ctx->SwitchStackSize = CR3_SWITCH_STACK_PAGES * PAGE_SIZE_4K;
  Ctx->SwitchStackTopPhys = Ctx->SwitchStackPhys + Ctx->SwitchStackSize - 0x10;

  Status = AllocateAndTrackRuntimePages (Ctx, 2, &TempVA, &TempPA);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Failed to allocate response buffer: %r\n", Status));
    return Status;
  }
  Ctx->ResponseBuffer     = (MEMORY_READ_RESPONSE *)TempVA;
  Ctx->ResponseBufferPhys = TempPA;

  DEBUG ((DEBUG_INFO, "[PhysMem] Building identity-mapping page tables...\n"));

  if (Ctx->Use1GBPages) {
    Ctx->IdentityPml4[0] = Ctx->IdentityPdptPhys | PTE_PRESENT | PTE_READWRITE;

    UINT32 GBCount = (UINT32)(MaxPhysAddr / PAGE_SIZE_1G);
    if (GBCount > 512) GBCount = 512;

    for (i = 0; i < GBCount; i++) {
      Ctx->IdentityPdpt[i] = ((UINT64)i * PAGE_SIZE_1G)
                            | PTE_PRESENT | PTE_READWRITE | PTE_LARGE_PAGE;
    }

    Ctx->MaxMappedPhysicalAddress = (UINT64)GBCount * PAGE_SIZE_1G;
    DEBUG ((DEBUG_INFO, "[PhysMem] Identity mapped %d GB with 1GB pages\n", GBCount));

  } else {
    Ctx->IdentityPml4[0] = Ctx->IdentityPdptPhys | PTE_PRESENT | PTE_READWRITE;

    for (i = 0; i < PdPagesNeeded; i++) {
      Ctx->IdentityPdpt[i] = Ctx->IdentityPdPhys[i] | PTE_PRESENT | PTE_READWRITE;

      UINT32 j;
      for (j = 0; j < 512; j++) {
        UINT64 PhysBase = (UINT64)i * PAGE_SIZE_1G + (UINT64)j * PAGE_SIZE_2M;
        Ctx->IdentityPd[i][j] = PhysBase | PTE_PRESENT | PTE_READWRITE | PTE_LARGE_PAGE;
      }
    }

    Ctx->MaxMappedPhysicalAddress = (UINT64)PdPagesNeeded * PAGE_SIZE_1G;
    DEBUG ((DEBUG_INFO, "[PhysMem] Identity mapped %d GB with 2MB pages\n", PdPagesNeeded));
  }

  DEBUG ((DEBUG_INFO, "[PhysMem] PML4 at PA=0x%lx, PDPT at PA=0x%lx\n",
          Ctx->IdentityPml4Phys, Ctx->IdentityPdptPhys));
  DEBUG ((DEBUG_INFO, "[PhysMem] Switch stack at PA=0x%lx, top=0x%lx\n",
          Ctx->SwitchStackPhys, Ctx->SwitchStackTopPhys));
  DEBUG ((DEBUG_INFO, "[PhysMem] Response buffer at PA=0x%lx\n",
          Ctx->ResponseBufferPhys));
  DEBUG ((DEBUG_INFO, "[PhysMem] Total runtime pages tracked: %d\n",
          Ctx->RuntimePageCount));

  return EFI_SUCCESS;
}

VOID
EFIAPI
PhysicalMemoryVirtualAddressChange (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  UINTN i;

  if (Ctx == NULL) {
    return;
  }

  EfiConvertPointer (0, (VOID **)&Ctx->IdentityPml4);
  EfiConvertPointer (0, (VOID **)&Ctx->IdentityPdpt);

  for (i = 0; i < Ctx->IdentityPdPageCount; i++) {
    EfiConvertPointer (0, (VOID **)&Ctx->IdentityPd[i]);
  }

  EfiConvertPointer (0, (VOID **)&Ctx->KernelPdpt);

  for (i = 0; i < KERNEL_PD_PAGES; i++) {
    EfiConvertPointer (0, (VOID **)&Ctx->KernelPd[i]);
  }

  for (i = 0; i < KERNEL_PT_PAGES; i++) {
    EfiConvertPointer (0, (VOID **)&Ctx->KernelPt[i]);
  }

  EfiConvertPointer (0, (VOID **)&Ctx->SwitchStack);

  EfiConvertPointer (0, (VOID **)&Ctx->ResponseBuffer);

  EfiConvertPointer (0, (VOID **)&Ctx->RuntimeServices);

  if (Ctx->StagingBuffer != NULL) {
    EfiConvertPointer (0, (VOID **)&Ctx->StagingBuffer);
  }

  for (i = 0; i < Ctx->RuntimePageCount; i++) {
    VOID *OldVA = (VOID *)(UINTN)Ctx->RuntimePageVA[i];
    EfiConvertPointer (0, &OldVA);
    Ctx->RuntimePageVA[i] = (UINT64)(UINTN)OldVA;
  }

  Ctx->VirtualAddressMapDone = TRUE;
}

EFI_STATUS
EFIAPI
SetupRuntimeMapping (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  UINTN i;
  UINTN k;
  UINTN PdPagesUsed;
  UINTN PtPagesUsed;
  UINTN ActivePdIdx;
  UINTN ActivePtIdx;
  UINT64 VirtAddr;
  UINT64 PhysAddr;
  UINT64 Pml4Idx;
  UINT64 PdptIdx;
  UINT64 PdIdx;
  UINT64 PtIdx;
  UINT64 MappedPdPhys;
  UINT64 MappedPtPhys;

  if (Ctx == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Ctx->RuntimeMappingReady) {
    return EFI_SUCCESS;
  }

  PdPagesUsed = 0;
  PtPagesUsed = 0;

  for (i = 0; i < Ctx->RuntimePageCount; i++) {
    VirtAddr  = Ctx->RuntimePageVA[i];
    PhysAddr  = Ctx->RuntimePagePA[i];
    Pml4Idx   = PML4_INDEX (VirtAddr);
    PdptIdx   = PDPT_INDEX (VirtAddr);
    PdIdx     = PD_INDEX (VirtAddr);
    PtIdx     = PT_INDEX (VirtAddr);

    if (!(Ctx->IdentityPml4[Pml4Idx] & PTE_PRESENT)) {
      Ctx->IdentityPml4[Pml4Idx] = Ctx->KernelPdptPhys | PTE_PRESENT | PTE_READWRITE;
    }

    ActivePdIdx = 0;
    if (!(Ctx->KernelPdpt[PdptIdx] & PTE_PRESENT)) {
      if (PdPagesUsed >= KERNEL_PD_PAGES) {
        ActivePdIdx = KERNEL_PD_PAGES - 1;
      } else {
        ActivePdIdx = PdPagesUsed;
        PdPagesUsed++;
      }
      Ctx->KernelPdpt[PdptIdx] = Ctx->KernelPdPhys[ActivePdIdx] | PTE_PRESENT | PTE_READWRITE;
    } else {
      MappedPdPhys = Ctx->KernelPdpt[PdptIdx] & PTE_PFN_MASK;
      ActivePdIdx = KERNEL_PD_PAGES - 1;
      for (k = 0; k < KERNEL_PD_PAGES; k++) {
        if (Ctx->KernelPdPhys[k] == MappedPdPhys) {
          ActivePdIdx = k;
          break;
        }
      }
    }

    ActivePtIdx = 0;
    if (!(Ctx->KernelPd[ActivePdIdx][PdIdx] & PTE_PRESENT)) {
      if (PtPagesUsed >= KERNEL_PT_PAGES) {
        ActivePtIdx = KERNEL_PT_PAGES - 1;
      } else {
        ActivePtIdx = PtPagesUsed;
        PtPagesUsed++;
      }
      Ctx->KernelPd[ActivePdIdx][PdIdx] = Ctx->KernelPtPhys[ActivePtIdx] | PTE_PRESENT | PTE_READWRITE;
    } else {
      MappedPtPhys = Ctx->KernelPd[ActivePdIdx][PdIdx] & PTE_PFN_MASK;
      ActivePtIdx = KERNEL_PT_PAGES - 1;
      for (k = 0; k < KERNEL_PT_PAGES; k++) {
        if (Ctx->KernelPtPhys[k] == MappedPtPhys) {
          ActivePtIdx = k;
          break;
        }
      }
    }

    Ctx->KernelPt[ActivePtIdx][PtIdx] = PhysAddr | PTE_PRESENT | PTE_READWRITE;
  }

  Ctx->RuntimeMappingReady = TRUE;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
ReadPhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         PhysAddr,
  OUT    VOID           *Buffer,
  IN     UINT64         Size
  )
{
  EFI_STATUS Status;
  UINT64     BufferPhys;
  UINT64     ScratchBufferPhys;

  if (Ctx == NULL || Buffer == NULL || Size == 0) {
    return EFI_INVALID_PARAMETER;
  }

  if (Size > MAX_READ_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  if (PhysAddr + Size > Ctx->MaxMappedPhysicalAddress) {
    return EFI_INVALID_PARAMETER;
  }

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  Status = GetRuntimePagePhysical (Ctx, (UINT64)(UINTN)Buffer, &BufferPhys);
  if (!EFI_ERROR (Status)) {
    UINT64 DestPhys = BufferPhys + ((UINT64)(UINTN)Buffer & (PAGE_SIZE_4K - 1));
    UINT64 Ret = SwitchCr3AndCopy (
                   Ctx->IdentityPml4Phys,
                   DestPhys,
                   PhysAddr,
                   Size,
                   Ctx->SwitchStackTopPhys
                   );
    if (Ret != 0) {
      return EFI_DEVICE_ERROR;
    }
    return EFI_SUCCESS;
  }

  Status = GetRuntimePagePhysical (Ctx, (UINT64)(UINTN)Ctx->ScratchBuffer, &ScratchBufferPhys);
  if (EFI_ERROR (Status)) {
    return EFI_NOT_READY;
  }

  UINT64 ScratchDestPhys = ScratchBufferPhys + ((UINT64)(UINTN)Ctx->ScratchBuffer & (PAGE_SIZE_4K - 1));
  UINT64 Ret = SwitchCr3AndCopy (
                 Ctx->IdentityPml4Phys,
                 ScratchDestPhys,
                 PhysAddr,
                 Size,
                 Ctx->SwitchStackTopPhys
                 );
  if (Ret != 0) {
    return EFI_DEVICE_ERROR;
  }

  CopyMem (Buffer, Ctx->ScratchBuffer, (UINTN)Size);

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
WritePhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         PhysAddr,
  IN     VOID           *Buffer,
  IN     UINT64         Size
  )
{
  EFI_STATUS Status;
  UINT64     ScratchBufferPhys;

  if (Ctx == NULL || Buffer == NULL || Size == 0) {
    return EFI_INVALID_PARAMETER;
  }

  if (Size > MAX_READ_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  if (PhysAddr + Size > Ctx->MaxMappedPhysicalAddress) {
    return EFI_INVALID_PARAMETER;
  }

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  Status = GetRuntimePagePhysical (Ctx, (UINT64)(UINTN)Ctx->ScratchBuffer, &ScratchBufferPhys);
  if (EFI_ERROR (Status)) {
    return EFI_NOT_READY;
  }

  CopyMem (Ctx->ScratchBuffer, Buffer, (UINTN)Size);

  UINT64 ScratchSrcPhys = ScratchBufferPhys + ((UINT64)(UINTN)Ctx->ScratchBuffer & (PAGE_SIZE_4K - 1));
  UINT64 Ret = SwitchCr3AndCopy (
                 Ctx->IdentityPml4Phys,
                 PhysAddr,
                 ScratchSrcPhys,
                 Size,
                 Ctx->SwitchStackTopPhys
                 );
  if (Ret != 0) {
    return EFI_DEVICE_ERROR;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
InitStagingBuffer (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  PhysAddr;
  UINTN                 i;

  if (Ctx == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Ctx->RuntimePageCount + STAGING_PAGES > MAX_RUNTIME_PAGES) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Not enough runtime page slots for staging buffer\n"));
    return EFI_OUT_OF_RESOURCES;
  }

  PhysAddr = 0xFFFFFFFF;
  Status = gBS->AllocatePages (
                  AllocateMaxAddress,
                  EfiRuntimeServicesData,
                  STAGING_PAGES,
                  &PhysAddr
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[PhysMem] Failed to allocate staging buffer (%d pages): %r\n",
            STAGING_PAGES, Status));
    return Status;
  }

  ZeroMem ((VOID *)(UINTN)PhysAddr, MAX_STAGING_SIZE);

  for (i = 0; i < STAGING_PAGES; i++) {
    Ctx->RuntimePageVA[Ctx->RuntimePageCount] = (UINT64)((UINTN)PhysAddr + i * PAGE_SIZE_4K);
    Ctx->RuntimePagePA[Ctx->RuntimePageCount] = PhysAddr + i * PAGE_SIZE_4K;
    Ctx->RuntimePageCount++;
  }

  Ctx->StagingBuffer     = (UINT8 *)(UINTN)PhysAddr;
  Ctx->StagingBufferPhys = PhysAddr;
  Ctx->StagingBufferSize = MAX_STAGING_SIZE;
  Ctx->StagingDataSize   = 0;
  Ctx->StagingValid      = FALSE;
  Ctx->StagingSourceVA   = 0;
  Ctx->StagingSourcePid  = 0;

  DEBUG ((DEBUG_INFO, "[PhysMem] Staging buffer allocated: PA=0x%lx, %d pages (%d KB)\n",
          PhysAddr, STAGING_PAGES, MAX_STAGING_SIZE / 1024));

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
GetRuntimePagePhysical (
  IN  DRIVER_CONTEXT *Ctx,
  IN  UINT64         VirtAddr,
  OUT UINT64         *PhysAddr
  )
{
  UINT32 i;
  UINT64 PageVA;

  if (Ctx == NULL || PhysAddr == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  PageVA = VirtAddr & ~(PAGE_SIZE_4K - 1);

  for (i = 0; i < Ctx->RuntimePageCount; i++) {
    if (Ctx->RuntimePageVA[i] == PageVA) {
      *PhysAddr = Ctx->RuntimePagePA[i];
      return EFI_SUCCESS;
    }
  }

  return EFI_NOT_FOUND;
}
