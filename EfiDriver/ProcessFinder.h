#ifndef _PROCESS_FINDER_H_
#define _PROCESS_FINDER_H_

#include "EfiMemoryReader.h"
#include "Offsets.h"



#define MAX_SCAN_REGIONS            128

#define MAX_PROCESS_CHAIN_DEPTH     4096

#define EPROCESS_SCAN_STEP          PAGE_SIZE_4K

#define KERNEL_SCAN_START           0x100000ULL       
#define KERNEL_SCAN_END_DEFAULT     0x100000000ULL    




EFI_STATUS
EFIAPI
InitProcessFinder (
  IN OUT DRIVER_CONTEXT *Ctx
  );


EFI_STATUS
EFIAPI
FindProcessCr3 (
  IN  DRIVER_CONTEXT *Ctx,
  IN  UINT32         ProcessId,
  OUT UINT64         *Cr3,
  OUT UINT64         *EprocessPhys OPTIONAL
  );


EFI_STATUS
EFIAPI
GetProcessInfo (
  IN  DRIVER_CONTEXT       *Ctx,
  IN  UINT32               ProcessId,
  OUT PROCESS_INFO_ENTRY   *Info
  );


EFI_STATUS
EFIAPI
DiscoverOffsetsFromSystemProcess (
  IN OUT DRIVER_CONTEXT *Ctx
  );

#endif
