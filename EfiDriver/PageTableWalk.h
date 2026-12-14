
#ifndef _PAGE_TABLE_WALK_H_
#define _PAGE_TABLE_WALK_H_

#include "EfiMemoryReader.h"

typedef struct _TRANSLATION_RESULT {
  UINT64   PhysicalAddress;     
  UINT64   PageSize;            
  BOOLEAN  Valid;               
  BOOLEAN  LargePage;           
  BOOLEAN  ReadWrite;           
  BOOLEAN  UserAccessible;      
  BOOLEAN  ExecuteDisable;      
} TRANSLATION_RESULT;

EFI_STATUS
EFIAPI
TranslateVirtualToPhysical (
  IN OUT DRIVER_CONTEXT      *Ctx,
  IN     UINT64              Cr3,
  IN     UINT64              VirtAddr,
  OUT    TRANSLATION_RESULT  *Result
  );

EFI_STATUS
EFIAPI
ReadVirtualMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  OUT    VOID           *Buffer,
  IN     UINT64         Size,
  OUT    UINT64         *BytesRead
  );

EFI_STATUS
EFIAPI
ReadVirtualMemoryLarge (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  IN     UINT64         Size,
  OUT    UINT64         *BytesRead
  );

EFI_STATUS
EFIAPI
WriteVirtualMemory (
  IN OUT DRIVER_CONTEXT *Ctx,
  IN     UINT64         Cr3,
  IN     UINT64         VirtAddr,
  IN     VOID           *Buffer,
  IN     UINT64         Size,
  OUT    UINT64         *BytesWritten
  );

#endif
