
#ifndef _COMMUNICATION_H_
#define _COMMUNICATION_H_

#include "EfiMemoryReader.h"

EFI_STATUS
EFIAPI
InstallCommunicationHooks (
  IN OUT DRIVER_CONTEXT *Ctx
  );

VOID
EFIAPI
CommunicationVirtualAddressChange (
  IN OUT DRIVER_CONTEXT *Ctx
  );

EFI_STATUS
EFIAPI
HookedSetVariable (
  IN CHAR16    *VariableName,
  IN EFI_GUID  *VendorGuid,
  IN UINT32    Attributes,
  IN UINTN     DataSize,
  IN VOID      *Data
  );

EFI_STATUS
EFIAPI
HookedGetVariable (
  IN     CHAR16    *VariableName,
  IN     EFI_GUID  *VendorGuid,
  OUT    UINT32    *Attributes OPTIONAL,
  IN OUT UINTN     *DataSize,
  OUT    VOID      *Data
  );

VOID
EFIAPI
HandleReadMemory (
  IN OUT DRIVER_CONTEXT         *Ctx,
  IN     MEMORY_READ_REQUEST    *Req
  );

VOID
EFIAPI
HandleGetProcessBase (
  IN OUT DRIVER_CONTEXT         *Ctx,
  IN     MEMORY_READ_REQUEST    *Req
  );

VOID
EFIAPI
HandleDumpMemory (
  IN OUT DRIVER_CONTEXT         *Ctx,
  IN     MEMORY_READ_REQUEST    *Req
  );

VOID
EFIAPI
HandleReadStaging (
  IN OUT DRIVER_CONTEXT         *Ctx,
  IN     MEMORY_READ_REQUEST    *Req
  );

VOID
EFIAPI
HandleGetStagingInfo (
  IN OUT DRIVER_CONTEXT         *Ctx
  );

#endif // _COMMUNICATION_H_
