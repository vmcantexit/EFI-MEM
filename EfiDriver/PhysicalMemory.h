
#ifndef _PHYSICAL_MEMORY_H_
#define _PHYSICAL_MEMORY_H_

#include "EfiMemoryReader.h"

EFI_STATUS
EFIAPI
InitPhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx
  );

VOID
EFIAPI
PhysicalMemoryVirtualAddressChange (
  IN OUT DRIVER_CONTEXT *Ctx
  );

EFI_STATUS
EFIAPI
SetupRuntimeMapping (
  IN OUT DRIVER_CONTEXT *Ctx
  );

EFI_STATUS
EFIAPI
ReadPhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         PhysAddr,
  OUT    VOID           *Buffer,
  IN     UINT64         Size
  );

EFI_STATUS
EFIAPI
GetRuntimePagePhysical (
  IN  DRIVER_CONTEXT *Ctx,
  IN  UINT64         VirtAddr,
  OUT UINT64         *PhysAddr
  );

EFI_STATUS
EFIAPI
WritePhysicalMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         PhysAddr,
  IN     VOID           *Buffer,
  IN     UINT64         Size
  );

EFI_STATUS
EFIAPI
InitStagingBuffer (
  IN OUT DRIVER_CONTEXT *Ctx
  );

#endif
