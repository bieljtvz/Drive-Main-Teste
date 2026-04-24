#include <ntifs.h>
#include <ntddk.h>
#include <wdftypes.h>
#include <windef.h>
#include <ntstrsafe.h>
#include <intrin.h> //Read CR3
#include <wdm.h>

#include <winioctl.h>
#include <ntddscsi.h>
#include <ata.h>
#include <mountmgr.h>
#include <mountdev.h>
#include <ntddndis.h>
#include <ntimage.h>
#include <stdint.h> //healt in uint64_t, uint32_t ...
//#include <tditest.h>

#include <ntddmou.h> //mouse

//#include "structs.h"

#include "global.h"

#include "lib/struct_pe.h"
#include "lib/struct_system.h"
#include "lib/struct_vad.h"
#include "lib/namespace.h"
#include "lib/xor.h"

#include "lib/exports.h"
#include "lib/logs.h"
#include "lib/utils.h"
#include "lib/threads.h"
#include "lib/process.h"
#include "lib/pe.h"
#include "lib/memory.h"
#include "lib/object.h"
#include "lib/modules.h"
#include "lib/callbacks.h"

#include "lib/mouse_callback_1.h"
//#include "lib/mouse_callback.h"
//#include "lib/asm/mouse.asm"




#include "comunication/setup_vars.h"
#include "comunication/ioctl.h"
#include "comunication/setup_comunication.h"
//#include "tools.h"
//#include "shellcode_struct.h"