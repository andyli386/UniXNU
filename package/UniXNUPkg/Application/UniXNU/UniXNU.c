/** @file
  UniXNU UEFI application entry point.

  Copyright (c) 2026, UniXNU contributors. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UniXNULib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>

//
// Optional data of the boot option UniXNUDxe registers. Keep in sync with
// UniXNUDxe.c.
//
STATIC CONST CHAR16  mFirmwareMarker[] = L"unixnu:firmware";
// PLATFORM_GUID of the Xiaomi 12S Ultra firmware (thorPkg/thor.dsc).
STATIC CONST EFI_GUID  mThorPlatformGuid = {
  0xc3a75f42, 0xe18b, 0x4d29, { 0x9a, 0x5d, 0x7e, 0x4f, 0x3b, 0x1c, 0x6d, 0x02 }
};

STATIC
VOID
DrawThorMenuMarker (
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL   *Gop;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL  Blue = { 0xff, 0, 0, 0 };
  EFI_STATUS                     Status;

  Gop    = NULL;
  Status = EFI_NOT_FOUND;
  if (SystemTable->ConsoleOutHandle != NULL) {
    Status = gBS->HandleProtocol (SystemTable->ConsoleOutHandle, &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop);
  }

  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  }

  if (EFI_ERROR (Status) || (Gop == NULL) || (Gop->Blt == NULL) ||
      (Gop->Mode == NULL) || (Gop->Mode->Info == NULL) ||
      (Gop->Mode->SizeOfInfo < sizeof (*Gop->Mode->Info)) ||
      (Gop->Mode->Info->VerticalResolution < 128) || (Gop->Mode->Info->HorizontalResolution == 0))
  {
    return;
  }

  // Slot 1 of the Thor firmware's 64-row bring-up markers.
  Gop->Blt (Gop, &Blue, EfiBltVideoFill, 0, 0, 0, 64, Gop->Mode->Info->HorizontalResolution, 64, 0);
}

EFI_STATUS
EFIAPI
UniXNUApplicationEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_LOADED_IMAGE_PROTOCOL  *Loaded;
  UNIXNU_HOST             Host;
  EFI_STATUS                 Status;

  Host = UniXNUHostApplication;
  if (!EFI_ERROR (gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)) &&
      (Loaded->LoadOptions != NULL) && (Loaded->LoadOptionsSize >= sizeof (mFirmwareMarker)) &&
      (CompareMem (Loaded->LoadOptions, mFirmwareMarker, sizeof (mFirmwareMarker)) == 0))
  {
    Host = UniXNUHostFirmware;
    if (CompareGuid (&gEdkiiDscPlatformGuid, &mThorPlatformGuid)) {
      DrawThorMenuMarker (SystemTable);
    }
  }

  Status = UniXNURun (ImageHandle, Host);

  //
  // "Return to firmware" from a firmware boot option: report failure so BDS
  // moves on to its next option instead of restarting UniXNU.
  //
  if ((Host == UniXNUHostFirmware) && !EFI_ERROR (Status)) {
    return EFI_ABORTED;
  }

  return Status;
}
