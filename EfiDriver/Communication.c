#include "Communication.h"
#include "PhysicalMemory.h"
#include "PageTableWalk.h"
#include "ProcessFinder.h"

STATIC
BOOLEAN
CompareGuids (
  IN const EFI_GUID *Guid1,
  IN const EFI_GUID *Guid2
  )
{
  return (CompareMem (Guid1, Guid2, sizeof(EFI_GUID)) == 0);
}

STATIC
BOOLEAN
CompareVarName (
  IN const CHAR16 *Name1,
  IN const CHAR16 *Name2
  )
{
  while (*Name1 && *Name2) {
    if (*Name1 != *Name2) {
      return FALSE;
    }
    Name1++;
    Name2++;
  }
  return (*Name1 == *Name2);
}

STATIC
VOID
InitResponse (
  IN OUT MEMORY_READ_RESPONSE *Rsp,
  IN     UINT32               Status
  )
{
  ZeroMem (Rsp, sizeof(MEMORY_READ_RESPONSE));
  Rsp->Magic         = RESPONSE_MAGIC;
  Rsp->Status        = Status;
  Rsp->DriverVersion = DRIVER_VERSION;
  Rsp->DataSize      = 0;
}

STATIC
VOID
HandlePing (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;

  InitResponse (Rsp, STATUS_SUCCESS);

  Rsp->Reserved = 0;
  if (Ctx->Initialized)          Rsp->Reserved |= 0x01;
  if (Ctx->RuntimeMappingReady)  Rsp->Reserved |= 0x02;
  if (Ctx->ProcessFinderReady)   Rsp->Reserved |= 0x04;
  if (Ctx->OffsetsValid)         Rsp->Reserved |= 0x08;
  if (Ctx->VirtualAddressMapDone) Rsp->Reserved |= 0x10;
}

VOID
EFIAPI
HandleReadMemory (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     MEMORY_READ_REQUEST *Req
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;
  EFI_STATUS           Status;
  UINT64               Cr3;
  UINT64               BytesRead;
  UINT64               EprocessPhys;
  UINT64               UserDirectoryTableBase;

  InitResponse (Rsp, STATUS_NOT_INITIALIZED);

  if (Req->Size == 0 || Req->Size > MAX_READ_SIZE) {
    Rsp->Status = STATUS_INVALID_SIZE;
    return;
  }

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  if (!Ctx->ProcessFinderReady) {
    Status = InitProcessFinder (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  Status = FindProcessCr3 (Ctx, Req->ProcessId, &Cr3, &EprocessPhys);
  if (EFI_ERROR (Status)) {
    Rsp->Status = STATUS_PROCESS_NOT_FOUND;
    return;
  }

  if (Req->VirtualAddress < 0xFFFF800000000000ULL) {
    UserDirectoryTableBase = 0;
    Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x388, &UserDirectoryTableBase, sizeof(UINT64));
    if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
      Cr3 = UserDirectoryTableBase;
    } else {
      UserDirectoryTableBase = 0;
      Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x390, &UserDirectoryTableBase, sizeof(UINT64));
      if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
        Cr3 = UserDirectoryTableBase;
      }
    }
  }

  Rsp->Cr3Value = Cr3;

  Status = ReadVirtualMemory (
             Ctx,
             Cr3,
             Req->VirtualAddress,
             Rsp->Data,
             Req->Size,
             &BytesRead
             );

  if (EFI_ERROR (Status)) {
    if (Status == EFI_NOT_FOUND) {
      Rsp->Status = STATUS_PAGE_NOT_PRESENT;
    } else {
      Rsp->Status = STATUS_PHYSICAL_READ_ERR;
    }
    Rsp->DataSize = BytesRead;
    return;
  }

  Rsp->Status   = STATUS_SUCCESS;
  Rsp->DataSize = BytesRead;
}

VOID
EFIAPI
HandleGetProcessBase (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     MEMORY_READ_REQUEST *Req
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;
  EFI_STATUS           Status;
  PROCESS_INFO_ENTRY   Info;

  InitResponse (Rsp, STATUS_NOT_INITIALIZED);

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  if (!Ctx->ProcessFinderReady) {
    Status = InitProcessFinder (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  Status = GetProcessInfo (Ctx, Req->ProcessId, &Info);
  if (EFI_ERROR (Status)) {
    Rsp->Status = STATUS_PROCESS_NOT_FOUND;
    return;
  }

  Rsp->Status          = STATUS_SUCCESS;
  Rsp->Cr3Value        = Info.DirectoryTableBase;
  Rsp->PhysicalAddress = Info.EprocessPhysicalAddress;
  Rsp->DataSize        = sizeof(PROCESS_INFO_ENTRY);

  CopyMem (Rsp->Data, &Info, sizeof(PROCESS_INFO_ENTRY));
}

VOID
EFIAPI
HandleWriteMemory (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     MEMORY_READ_REQUEST *Req
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;
  EFI_STATUS           Status;
  UINT64               Cr3;
  UINT64               BytesWritten;
  UINT64               EprocessPhys;
  UINT64               UserDirectoryTableBase;

  InitResponse (Rsp, STATUS_NOT_INITIALIZED);

  if (Req->Size == 0 || Req->Size > MAX_READ_SIZE) {
    Rsp->Status = STATUS_INVALID_SIZE;
    return;
  }

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  if (!Ctx->ProcessFinderReady) {
    Status = InitProcessFinder (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  Status = FindProcessCr3 (Ctx, Req->ProcessId, &Cr3, &EprocessPhys);
  if (EFI_ERROR (Status)) {
    Rsp->Status = STATUS_PROCESS_NOT_FOUND;
    return;
  }

  if (Req->VirtualAddress < 0xFFFF800000000000ULL) {
    UserDirectoryTableBase = 0;
    Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x388, &UserDirectoryTableBase, sizeof(UINT64));
    if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
      Cr3 = UserDirectoryTableBase;
    } else {
      UserDirectoryTableBase = 0;
      Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x390, &UserDirectoryTableBase, sizeof(UINT64));
      if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
        Cr3 = UserDirectoryTableBase;
      }
    }
  }

  Rsp->Cr3Value = Cr3;

  Status = WriteVirtualMemory (
             Ctx,
             Cr3,
             Req->VirtualAddress,
             (VOID *)Req->Data,
             Req->Size,
             &BytesWritten
             );

  if (EFI_ERROR (Status)) {
    if (Status == EFI_NOT_FOUND) {
      Rsp->Status = STATUS_PAGE_NOT_PRESENT;
    } else {
      Rsp->Status = STATUS_WRITE_FAILED;
    }
    Rsp->DataSize = BytesWritten;
    return;
  }

  Rsp->Status   = STATUS_SUCCESS;
  Rsp->DataSize = BytesWritten;
}

VOID
EFIAPI
HandleDumpMemory (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     MEMORY_READ_REQUEST *Req
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;
  EFI_STATUS           Status;
  UINT64               Cr3;
  UINT64               BytesRead;
  UINT64               EprocessPhys;
  UINT64               UserDirectoryTableBase;

  InitResponse (Rsp, STATUS_NOT_INITIALIZED);

  if (Ctx->StagingBuffer == NULL || Ctx->StagingBufferSize == 0) {
    Rsp->Status = STATUS_NOT_INITIALIZED;
    return;
  }

  if (Req->Size == 0 || Req->Size > Ctx->StagingBufferSize) {
    Rsp->Status = STATUS_DUMP_TOO_LARGE;
    return;
  }

  if (!Ctx->RuntimeMappingReady) {
    Status = SetupRuntimeMapping (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  if (!Ctx->ProcessFinderReady) {
    Status = InitProcessFinder (Ctx);
    if (EFI_ERROR (Status)) {
      Rsp->Status = STATUS_NOT_INITIALIZED;
      return;
    }
  }

  Status = FindProcessCr3 (Ctx, Req->ProcessId, &Cr3, &EprocessPhys);
  if (EFI_ERROR (Status)) {
    Rsp->Status = STATUS_PROCESS_NOT_FOUND;
    return;
  }

  if (Req->VirtualAddress < 0xFFFF800000000000ULL) {
    UserDirectoryTableBase = 0;
    Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x388, &UserDirectoryTableBase, sizeof(UINT64));
    if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
      Cr3 = UserDirectoryTableBase;
    } else {
      UserDirectoryTableBase = 0;
      Status = ReadPhysicalMemory (Ctx, EprocessPhys + 0x390, &UserDirectoryTableBase, sizeof(UINT64));
      if (!EFI_ERROR (Status) && IS_VALID_CR3 (UserDirectoryTableBase)) {
        Cr3 = UserDirectoryTableBase;
      }
    }
  }

  Rsp->Cr3Value = Cr3;

  Ctx->StagingDataSize  = 0;
  Ctx->StagingValid     = FALSE;
  Ctx->StagingSourceVA  = Req->VirtualAddress;
  Ctx->StagingSourcePid = Req->ProcessId;

  BytesRead = 0;
  Status = ReadVirtualMemoryLarge (
             Ctx,
             Cr3,
             Req->VirtualAddress,
             Req->Size,
             &BytesRead
             );

  Ctx->StagingDataSize = (UINT32)BytesRead;

  if (EFI_ERROR (Status) && BytesRead == 0) {
    if (Status == EFI_NOT_FOUND) {
      Rsp->Status = STATUS_PAGE_NOT_PRESENT;
    } else {
      Rsp->Status = STATUS_PHYSICAL_READ_ERR;
    }
    return;
  }

  Ctx->StagingValid = TRUE;
  Rsp->Status   = STATUS_SUCCESS;
  Rsp->DataSize = BytesRead;
}

VOID
EFIAPI
HandleReadStaging (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     MEMORY_READ_REQUEST *Req
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;
  UINT64               Offset;
  UINT64               ChunkSize;

  InitResponse (Rsp, STATUS_STAGING_EMPTY);

  if (!Ctx->StagingValid || Ctx->StagingDataSize == 0) {
    Rsp->Status = STATUS_STAGING_EMPTY;
    return;
  }

  Offset = Req->StagingOffset;

  if (Offset >= Ctx->StagingDataSize) {
    Rsp->Status = STATUS_STAGING_INVALID_OFF;
    return;
  }

  ChunkSize = Req->Size;
  if (ChunkSize == 0) {
    ChunkSize = MAX_READ_SIZE;
  }
  if (ChunkSize > MAX_READ_SIZE) {
    ChunkSize = MAX_READ_SIZE;
  }
  if (Offset + ChunkSize > Ctx->StagingDataSize) {
    ChunkSize = Ctx->StagingDataSize - Offset;
  }

  CopyMem (Rsp->Data, Ctx->StagingBuffer + Offset, (UINTN)ChunkSize);

  Rsp->Status   = STATUS_SUCCESS;
  Rsp->DataSize = ChunkSize;
  Rsp->PhysicalAddress = Ctx->StagingSourceVA + Offset;
  Rsp->Cr3Value        = 0;
}

VOID
EFIAPI
HandleGetStagingInfo (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  MEMORY_READ_RESPONSE *Rsp = Ctx->ResponseBuffer;

  InitResponse (Rsp, STATUS_SUCCESS);

  Rsp->DataSize        = Ctx->StagingBufferSize;
  Rsp->PhysicalAddress = Ctx->StagingDataSize;
  Rsp->Cr3Value        = Ctx->StagingSourceVA;
  Rsp->Reserved        = Ctx->StagingSourcePid | (Ctx->StagingValid ? 0x80000000UL : 0);
}

EFI_STATUS
EFIAPI
HookedSetVariable (
  IN CHAR16    *VariableName,
  IN EFI_GUID  *VendorGuid,
  IN UINT32    Attributes,
  IN UINTN     DataSize,
  IN VOID      *Data
  )
{
  MEMORY_READ_REQUEST *Req;

  if (gDriverCtx != NULL &&
      VariableName != NULL &&
      VendorGuid != NULL &&
      CompareGuids (VendorGuid, &gDriverCtx->CommunicationGuid) &&
      CompareVarName (VariableName, MEMORY_CMD_VAR_NAME))
  {
    if (DataSize < sizeof(MEMORY_READ_REQUEST) - MAX_READ_SIZE || Data == NULL) {
      InitResponse (gDriverCtx->ResponseBuffer, STATUS_INVALID_MAGIC);
      return EFI_SUCCESS;
    }

    Req = (MEMORY_READ_REQUEST *)Data;

    if (Req->Magic != REQUEST_MAGIC) {
      InitResponse (gDriverCtx->ResponseBuffer, STATUS_INVALID_MAGIC);
      return EFI_SUCCESS;
    }

    switch (Req->Command) {
      case CMD_PING:
        HandlePing (gDriverCtx);
        break;

      case CMD_READ_MEMORY:
        HandleReadMemory (gDriverCtx, Req);
        break;

      case CMD_GET_PROCESS_BASE:
        HandleGetProcessBase (gDriverCtx, Req);
        break;

      case CMD_DUMP_MEMORY:
        HandleDumpMemory (gDriverCtx, Req);
        break;

      case CMD_READ_STAGING:
        HandleReadStaging (gDriverCtx, Req);
        break;

      case CMD_GET_STAGING_INFO:
        HandleGetStagingInfo (gDriverCtx);
        break;

      case CMD_WRITE_MEMORY:
        if (DataSize < (sizeof(MEMORY_READ_REQUEST) - MAX_READ_SIZE + Req->Size)) {
          InitResponse (gDriverCtx->ResponseBuffer, STATUS_INVALID_SIZE);
        } else {
          HandleWriteMemory (gDriverCtx, Req);
        }
        break;

      default:
        InitResponse (gDriverCtx->ResponseBuffer, STATUS_INVALID_COMMAND);
        break;
    }

    return EFI_SUCCESS;
  }

  if (gDriverCtx != NULL && gDriverCtx->OriginalSetVariable != NULL) {
    return gDriverCtx->OriginalSetVariable (
             VariableName,
             VendorGuid,
             Attributes,
             DataSize,
             Data
             );
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
HookedGetVariable (
  IN     CHAR16    *VariableName,
  IN     EFI_GUID  *VendorGuid,
  OUT    UINT32    *Attributes OPTIONAL,
  IN OUT UINTN     *DataSize,
  OUT    VOID      *Data
  )
{
  if (gDriverCtx != NULL &&
      VariableName != NULL &&
      VendorGuid != NULL &&
      DataSize != NULL &&
      CompareGuids (VendorGuid, &gDriverCtx->CommunicationGuid) &&
      CompareVarName (VariableName, MEMORY_RSP_VAR_NAME))
  {
    UINTN RequiredSize = sizeof(MEMORY_READ_RESPONSE);

    if (*DataSize < RequiredSize || Data == NULL) {
      *DataSize = RequiredSize;
      return EFI_BUFFER_TOO_SMALL;
    }

    CopyMem (Data, gDriverCtx->ResponseBuffer, RequiredSize);
    *DataSize = RequiredSize;

    if (Attributes != NULL) {
      *Attributes = COMM_VAR_ATTRIBUTES;
    }

    return EFI_SUCCESS;
  }

  if (gDriverCtx != NULL && gDriverCtx->OriginalGetVariable != NULL) {
    return gDriverCtx->OriginalGetVariable (
             VariableName,
             VendorGuid,
             Attributes,
             DataSize,
             Data
             );
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
InstallCommunicationHooks (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  if (Ctx == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (gRT == NULL) {
    return EFI_NOT_READY;
  }

  Ctx->OriginalSetVariable = gRT->SetVariable;
  Ctx->OriginalGetVariable = gRT->GetVariable;
  Ctx->RuntimeServices     = gRT;

  gRT->SetVariable = HookedSetVariable;
  gRT->GetVariable = HookedGetVariable;

  gRT->Hdr.CRC32 = 0;
  gBS->CalculateCrc32 ((VOID *)gRT, gRT->Hdr.HeaderSize, &gRT->Hdr.CRC32);

  DEBUG ((DEBUG_INFO, "[Comm] SetVariable hook installed at 0x%p (original: 0x%p)\n",
          (VOID *)HookedSetVariable, (VOID *)Ctx->OriginalSetVariable));
  DEBUG ((DEBUG_INFO, "[Comm] GetVariable hook installed at 0x%p (original: 0x%p)\n",
          (VOID *)HookedGetVariable, (VOID *)Ctx->OriginalGetVariable));

  return EFI_SUCCESS;
}

VOID
EFIAPI
CommunicationVirtualAddressChange (
  IN OUT DRIVER_CONTEXT *Ctx
  )
{
  if (Ctx == NULL) {
    return;
  }

  EfiConvertPointer (0, (VOID **)&Ctx->OriginalSetVariable);
  EfiConvertPointer (0, (VOID **)&Ctx->OriginalGetVariable);
}
