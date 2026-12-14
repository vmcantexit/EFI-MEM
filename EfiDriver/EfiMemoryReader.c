#include "EfiMemoryReader.h"
#include "PhysicalMemory.h"
#include "Communication.h"
#include "ProcessFinder.h"
#include <Protocol/LoadedImage.h>

DRIVER_CONTEXT *gDriverCtx = NULL;

STATIC VOID EFIAPI VirtualAddressChangeCallback (IN EFI_EVENT Event, IN VOID *Context);
STATIC VOID EFIAPI ExitBootServicesCallback (IN EFI_EVENT Event, IN VOID *Context);

EFI_STATUS
EFIAPI
EfiMemoryReaderEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                  Status;
  EFI_PHYSICAL_ADDRESS        CtxPhysAddr;
  EFI_GUID                    CommGuid = EFI_MEMORY_READER_GUID;
  EFI_LOADED_IMAGE_PROTOCOL   *LoadedImage;
  UINT64                      ImageBase;
  UINT64                      ImageSize;
  UINT64                      ImagePages;
  UINT64                      j;

  if (SystemTable->ConOut != NULL) {
    SystemTable->ConOut->SetAttribute (SystemTable->ConOut, EFI_WHITE | EFI_BACKGROUND_BLACK);
    SystemTable->ConOut->OutputString (SystemTable->ConOut, L"\r\n  est1mate loaded\r\n\r\n");
    gBS->Stall (2000000);
  }

  DEBUG ((DEBUG_INFO, "\n"));
  DEBUG ((DEBUG_INFO, "====================================================\n"));
  DEBUG ((DEBUG_INFO, "  EFI rw v%d.%d.%d\n",
          (DRIVER_VERSION >> 16) & 0xFF,
          (DRIVER_VERSION >> 8) & 0xFF,
          DRIVER_VERSION & 0xFF));
  DEBUG ((DEBUG_INFO, "====================================================\n"));

  CtxPhysAddr = 0xFFFFFFFF;
  Status = gBS->AllocatePages (
                  AllocateMaxAddress,
                  EfiRuntimeServicesData,
                  EFI_SIZE_TO_PAGES (sizeof(DRIVER_CONTEXT)),
                  &CtxPhysAddr
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] Failed to allocate DRIVER_CONTEXT: %r\n", Status));
    return Status;
  }

  gDriverCtx = (DRIVER_CONTEXT *)(UINTN)CtxPhysAddr;
  ZeroMem (gDriverCtx, sizeof(DRIVER_CONTEXT));

  gDriverCtx->Signature = DRIVER_CONTEXT_SIGNATURE;
  gDriverCtx->Version   = DRIVER_VERSION;
  CopyMem (&gDriverCtx->CommunicationGuid, &CommGuid, sizeof(EFI_GUID));

  {
    UINTN CtxPages = EFI_SIZE_TO_PAGES (sizeof(DRIVER_CONTEXT));
    UINTN i;
    for (i = 0; i < CtxPages && gDriverCtx->RuntimePageCount < MAX_RUNTIME_PAGES; i++) {
      gDriverCtx->RuntimePageVA[gDriverCtx->RuntimePageCount] = CtxPhysAddr + i * PAGE_SIZE_4K;
      gDriverCtx->RuntimePagePA[gDriverCtx->RuntimePageCount] = CtxPhysAddr + i * PAGE_SIZE_4K;
      gDriverCtx->RuntimePageCount++;
    }
  }

  DEBUG ((DEBUG_INFO, "[Entry] DRIVER_CONTEXT at PA=0x%lx, size=%d bytes (%d pages)\n",
          CtxPhysAddr, sizeof(DRIVER_CONTEXT),
          EFI_SIZE_TO_PAGES (sizeof(DRIVER_CONTEXT))));

  Status = gBS->HandleProtocol (
                  ImageHandle,
                  &gEfiLoadedImageProtocolGuid,
                  (VOID **)&LoadedImage
                  );
  if (!EFI_ERROR (Status)) {
    ImageBase  = (UINT64)(UINTN)LoadedImage->ImageBase;
    ImageSize  = LoadedImage->ImageSize;
    ImagePages = EFI_SIZE_TO_PAGES (ImageSize);

    DEBUG ((DEBUG_INFO, "[Entry] Driver Loaded Image at PA=0x%lx, Size=0x%lx (%ld pages)\n",
            ImageBase, ImageSize, ImagePages));

    for (j = 0; j < ImagePages && gDriverCtx->RuntimePageCount < MAX_RUNTIME_PAGES; j++) {
      gDriverCtx->RuntimePageVA[gDriverCtx->RuntimePageCount] = ImageBase + j * PAGE_SIZE_4K;
      gDriverCtx->RuntimePagePA[gDriverCtx->RuntimePageCount] = ImageBase + j * PAGE_SIZE_4K;
      gDriverCtx->RuntimePageCount++;
    }
  } else {
    DEBUG ((DEBUG_ERROR, "[Entry] Failed to open LoadedImage protocol: %r\n", Status));
  }

  Status = InitPhysicalMemory (gDriverCtx);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] InitPhysicalMemory failed: %r\n", Status));
    return Status;
  }

  Status = InitStagingBuffer (gDriverCtx);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] InitStagingBuffer failed: %r (non-fatal, dump disabled)\n", Status));
  } else {
    DEBUG ((DEBUG_INFO, "[Entry] Staging buffer initialized (%d KB)\n",
            gDriverCtx->StagingBufferSize / 1024));
  }

  Status = InstallCommunicationHooks (gDriverCtx);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] Communication hooks failed: %r\n", Status));
    return Status;
  }

  DEBUG ((DEBUG_INFO, "[Entry] Communication hooks installed\n"));

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_NOTIFY,
                  VirtualAddressChangeCallback,
                  NULL,
                  &gEfiEventVirtualAddressChangeGuid,
                  &gDriverCtx->VirtualAddressChangeEvent
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] Failed to create VirtualAddressChange event: %r\n", Status));
    return Status;
  }

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_NOTIFY,
                  ExitBootServicesCallback,
                  NULL,
                  &gEfiEventExitBootServicesGuid,
                  &gDriverCtx->ExitBootServicesEvent
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Entry] Failed to create ExitBootServices event: %r\n", Status));
    return Status;
  }

  gDriverCtx->Initialized = TRUE;

  DEBUG ((DEBUG_INFO, "[Entry] Driver initialization complete!\n"));
  DEBUG ((DEBUG_INFO, "[Entry] Total runtime pages: %d (%.1d KB)\n",
          gDriverCtx->RuntimePageCount,
          gDriverCtx->RuntimePageCount * 4));
  DEBUG ((DEBUG_INFO, "====================================================\n\n"));

  return EFI_SUCCESS;
}

STATIC
VOID
EFIAPI
VirtualAddressChangeCallback (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  PhysicalMemoryVirtualAddressChange (gDriverCtx);
  CommunicationVirtualAddressChange (gDriverCtx);

  EfiConvertPointer (0, (VOID **)&gDriverCtx);
}

STATIC
VOID
EFIAPI
ExitBootServicesCallback (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  DEBUG ((DEBUG_INFO, "[Entry] ExitBootServices event received\n"));
}
