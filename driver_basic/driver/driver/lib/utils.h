
const char* x64_antipattern[] = 
{

"\x48\x8b\xc0"/*mov rax, rax*/,
"\x48\x8b\xdb"/*mov rbx,rbx*/,

"\x4d\x8b\xd2"/*mov r10,r10*/,

"\x48\x8b\xc9"/*mov rcx,rcx*/,
"\x48\x8b\xd2"/*mov rdx,rdx*/,
"\x48\x8b\xff"/*mov rdi,rdi*/,
"\x48\x8b\xf6"/*mov rsi,rsi*/,
"\x48\x8b\xed"/*mov rbp,rdp*/,
"\x48\x8b\xe4"/*mov rsp,rsp*/,

"\x4d\x8b\xc0"/*mov r8,r8*/,
"\x4d\x8b\xc9"/*mov r9,r9*/,
"\x4d\x8b\xdb"/*mov r11,r11*/,
"\x4d\x8b\xe4"/*mov r12,r12*/,
"\x4d\x8b\xed"/*mov r13,r13*/ ,
"\x4d\x8b\xf6"/*mov r14,r14*/,
"\x4d\x8b\xff"/*mov r15,r15*/,

"\x90\x90\x90"/*nop nop nop*/,
"\xEB\x00\x90"/*jmp.02, nop*/,

"\x50\x58\x90",/*push rax, pop rax, nop*/
"\x53\x5b\x90",/*push rbx, pop rbx, nop*/
"\x53\x5b\x90",/*push rcx, pop rcx, nop*/
"\x52\x5A\x90" /*push rdx, pop rdx, nop*/

};

// \x50\x58\x90 -> push rax, pop rax, nop
// \x53\x5b\x90 -> push rbx, pop rbx, nop
// \x53\x5b\x90 -> push rcx, pop rcx, nop
// \x52\x5A\x90 -> push rdx, pop rdx, nop


NTSTATUS utils::StartSetupWindowsVersion(RTL_OSVERSIONINFOW *WindowsVersion)
{

	if (!WindowsVersion)
		return STATUS_UNSUCCESSFUL;

	WindowsVersion->dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);

	if (!NT_SUCCESS(RtlGetVersion(WindowsVersion)))
	{
		logs::write_log(("[?] RtlGetVersion failed!\n"));
		return STATUS_FAILED_DRIVER_ENTRY;
	}

	
	
	return STATUS_SUCCESS;
}

NTSTATUS utils::Sleep_KM( int ms)
{
	NTSTATUS Status = STATUS_UNSUCCESSFUL;
	LARGE_INTEGER time;
	time.QuadPart = -(ms) * 10 * 1000;
	Status = KeDelayExecutionThread(KernelMode, TRUE, &time);
	return Status;
}

ULONG utils::rand(ULONG min, ULONG max)
{
	static unsigned int i = 0;
	LARGE_INTEGER systemTime;
	LARGE_INTEGER performanceCounter;

	// Obter o tempo do sistema (número de 100-nanosegundos desde 01/01/1601)
	KeQuerySystemTime(&systemTime);

	// Obter o contador de desempenho (geralmente a frequência do processador)
	performanceCounter = KeQueryPerformanceCounter(NULL);
	performanceCounter.QuadPart += i;

	// Combine o tempo do sistema e o contador de desempenho para obter entropia
	ULONG seed = (ULONG)((systemTime.QuadPart ^ performanceCounter.QuadPart) & 0xFFFFFFFF);

	// Algoritmo LCG para gerar números pseudo-aleatórios
	seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF;
	i++;
	// Mapeia o valor gerado para o intervalo desejado
	return min + (seed % (max - min + 1));
}

PVOID utils::GetKernelBase(OUT PULONG pSize)
{
	NTSTATUS status = STATUS_SUCCESS;
	ULONG bytes = 0;
	PRTL_PROCESS_MODULES pMods = NULL;
	PVOID checkPtr = NULL;
	UNICODE_STRING routineName;

	LPVOID KernelBase = NULL;
	ULONG KernelSize = NULL;

	RtlUnicodeStringInit(&routineName, L"NtOpenFile");

	checkPtr = MmGetSystemRoutineAddress(&routineName);
	if (checkPtr == NULL)
		return NULL;

	// Protect from UserMode AV
	status = ZwQuerySystemInformation(SystemModuleInformation, 0, bytes, &bytes);
	if (bytes == 0)
	{
		logs::write_log(xor("[-] invalid size in SystemModuleInformation\n"));
		return NULL;
	}

	pMods = (PRTL_PROCESS_MODULES)ExAllocatePoolWithTag(NonPagedPool, bytes, lib_cfg::uTag);

	if (!pMods)
	{
#if USE_DEV
		logs::write_log(xor("[-] ExAllocatePoolWithTag failed to get system information\n"));
#endif
		return NULL;
	}

	RtlZeroMemory(pMods, bytes);

	status = ZwQuerySystemInformation(SystemModuleInformation, pMods, bytes, &bytes);

	if (NT_SUCCESS(status))
	{
		PRTL_PROCESS_MODULE_INFORMATION pMod = pMods->Modules;

		for (ULONG i = 0; i < pMods->NumberOfModules; i++)
		{
			// System routine is inside module
			if (checkPtr >= pMod[i].ImageBase && checkPtr < (PVOID)((PUCHAR)pMod[i].ImageBase + pMod[i].ImageSize))
			{
				KernelBase = pMod[i].ImageBase;
				KernelSize = pMod[i].ImageSize;

				if (pSize)
					*pSize = KernelSize;

				break;
			}
		}
	}

	if (pMods)
		ExFreePoolWithTag(pMods, lib_cfg::uTag);


	return KernelBase;

}

NTSTATUS utils::HookKernelFunctionWithoutRet(LPVOID function_to_hook, void* address_hook)
{
	if (!function_to_hook || !address_hook)
	{
#if USE_DEV
		logs::write_log(xor("[-] hook_kernel_function input failed"));
#endif
		return STATUS_UNSUCCESSFUL;
	}

	BYTE orig[] = { 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xE0 };
	uintptr_t hook_address = reinterpret_cast<uintptr_t>(address_hook);
	memcpy((PVOID)((ULONG_PTR)orig + 2), &hook_address, sizeof(void*));
	memory::WriteToReadOnlyMemory(function_to_hook, &orig, sizeof(orig));

	return STATUS_SUCCESS;
}

NTSTATUS utils::hook_tencent_ObRegisterCallbacks()
{
	static bool already_hooked = false;

	NTSTATUS Status = STATUS_UNSUCCESSFUL;


	//ObProcess
	//40 55 56 41 54 41 56 41 57 48 83 EC 30 45 33 E4 48 8B F2 45 8B FC 45 8B F4 44 89 64 24 ? FF 15 ? ? ? ? 48 8B E8 FF 15 ? ? ? ? 48 85 F6 
	//\x40\x55\x56\x41\x54\x41\x56\x41\x57\x48\x83\xEC\x30\x45\x33\xE4\x48\x8B\xF2\x45\x8B\xFC\x45\x8B\xF4\x44\x89\x64\x24\x00\xFF\x15\x00\x00\x00\x00\x48\x8B\xE8\xFF\x15\x00\x00\x00\x00\x48\x85\xF6, xxxxxxxxxxxxxxxxxxxxxxxxxxxxx?xx????xxxxx????xxx

	//ObThread
	//Mesmo Obprocess
	//

	if (already_hooked == true)
	{

#if USE_DEV
		logs::write_log(xor("[-] tencenter driver alreadyy hooked..\n"));
#endif

		return STATUS_SUCCESS;
	}

	ULONG size_of_tencent = NULL;
	PVOID base_of_tencent = NULL;

	base_of_tencent = modules::GetDriverBase(xor("AOW_DRV_X64_EV.sys"), &size_of_tencent);	

	if (!base_of_tencent || !size_of_tencent)
	{
		logs::write_log(xor("[-] failed to get tencent base or size...\n"));
		return Status;
	}

	DWORD_PTR address_to_hook0 = memory::find_pattern((uintptr_t)base_of_tencent, size_of_tencent, "\x40\x55\x56\x41\x54\x41\x56\x41\x57\x48\x83\xEC\x30\x45\x33\xE4\x48\x8B\xF2\x45\x8B\xFC\x45\x8B\xF4\x44\x89\x64\x24\x00\xFF\x15\x00\x00\x00\x00\x48\x8B\xE8\xFF\x15\x00\x00\x00\x00\x48\x85\xF6", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxx?xx????xxxxx????xxx");
	if (!address_to_hook0)
	{
		logs::write_log(xor("[-] failed to get pattern callback ObProcess...\n"));
		return Status;
	}	

#if USE_DEV
	logs::write_log(xor("[?] Tecenter RegisterCallback address -> %p ...\n"), address_to_hook0);
#endif	

	Status = utils::HookKernelFunctionWithoutRet((LPVOID)address_to_hook0, &callbacks::OBRegisterCallback);
	
	if (Status != STATUS_SUCCESS)
		logs::write_log(xor("[-] failed to hook(address_to_hook0) function ...\n"));
	else
		already_hooked = true;

	return Status;
}

ULONG utils::GetRandomValue(int value_betwen)
{
	LARGE_INTEGER tickCount;
	ULONG seed;
	ULONG random;

	// Obtém o número de ticks desde que o sistema foi iniciado
	KeQueryTickCount(&tickCount);

	// Usa a parte baixa do tickCount como semente
	seed = (ULONG)(tickCount.QuadPart & 0xFFFFFFFF);

	// Usa RtlRandomEx para gerar um valor pseudoaleatório
	random = RtlRandomEx(&seed);

	// Aplica a lógica do exemplo: (rand() + ticks + 16) % 16
	return (random + seed + value_betwen) % value_betwen;
}

INT64 utils::change_window_tree_protection(pchange_protect_window req)
{
	struct tag_thread_info
	{
		PETHREAD owning_thread;
	};

	struct tag_wnd
	{
		char pad_0[0x10];
		tag_thread_info* thread_info;
	};

	DWORD winlogon = process::get_process_id_by_name(L"explorer.exe");
	if (!winlogon)
	{
		logs::write_log(xor("[-] failed to find winlogon.exe...\n"));
		return NULL;
	}

	PEPROCESS pProcess;
	if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)winlogon, &pProcess)))
	{
		logs::write_log(xor("[-] PsLookupProcessByProcessId(winlogon) failed...\n"));		
		return 0;
	}

	if (!pProcess)
	{
		logs::write_log(xor("[-] invalid winlogon pe process...\n"));		
		return 0;
	}

	

	DWORD win32kfullSize = NULL;
	PVOID win32kfull = modules::GetDriverBase("win32kfull.sys", &win32kfullSize);
	if (!win32kfull || !win32kfullSize)
	{
		logs::write_log(xor ("[-] failed to get win32kfull.sys base...\n"));		
		return NULL;
	}



	KAPC_STATE apc = { 0 };
	KeStackAttachProcess(pProcess, &apc);

	

#if USE_DEV

	logs::write_log("[?] winlogon -> %X\n", winlogon);
	logs::write_log("[?] pProcess -> %p\n", pProcess);
	logs::write_log("[?] apc -> %p\n", apc);

#endif

	PVOID change_window_tree_protection_address = reinterpret_cast<PVOID>(memory::find_pattern((uintptr_t)win32kfull, win32kfullSize, "\xE8\x00\x00\x00\x00\x8B\xF0\x85\xC0\x75\x18", "x????xxxxxx"));

	if (!change_window_tree_protection_address)
	{
		logs::write_log(xor("[-] failed to get change_window_tree_protection_address\n"));
		KeUnstackDetachProcess(&apc);
		return NULL;
	}

#if USE_DEV
	logs::write_log("[?] change_window_tree_protection_address -> %X\n", change_window_tree_protection_address);
#endif

	change_window_tree_protection_address = reinterpret_cast<PVOID>(to_rva(reinterpret_cast<uintptr_t>(change_window_tree_protection_address), 1));

	static const auto validate_hwnd = reinterpret_cast<tag_wnd * (*)(INT64)>(modules::GetSystemModuleExport("win32kbase.sys", "ValidateHwnd"));
	if (!validate_hwnd)
	{
		KeUnstackDetachProcess(&apc);
		return 0;
	}

#if USE_DEV
	logs::write_log("[?] validate_hwnd -> %p\n", validate_hwnd);	
#endif

	const auto window_instance = validate_hwnd(req->window_handle);
	if (!window_instance)
	{
		KeUnstackDetachProcess(&apc);
		return 0;
	}

#if USE_DEV
	logs::write_log("[?] window_instance -> %p\n", window_instance);
#endif

	static auto change_window_tree_protection = reinterpret_cast<INT64(NTAPI*)(struct tag_wnd*, INT32)>(change_window_tree_protection_address);
	if (!change_window_tree_protection)
	{
		KeUnstackDetachProcess(&apc);
		return 0;
	}

	const auto ret = change_window_tree_protection(window_instance, req->value);

	KeUnstackDetachProcess(&apc);

	return ret;
}

INT64 change_window_protect(pchange_protect_window req)
{

	INT64(*gre_protect_sprite_content)(INT64, INT64, INT32, char) = nullptr;

	DWORD win32kfullSize = NULL;
	PVOID win32kfull = modules::GetDriverBase("win32kfull.sys", &win32kfullSize);
	if (!win32kfull || !win32kfullSize)
	{
		logs::write_log(xor ("[-] failed to get win32kfull.sys base...\n"));
		return NULL;
	}

	//auto gre_protect_sprite_content_address = reinterpret_cast<PVOID>(find_pattern_page_km("win32kfull.sys", ".text", "\xE8\x00\x00\x00\x00\x8B\xF8\x85\xC0\x75\x0E", "x????xxxxxx"));
	auto gre_protect_sprite_content_address = reinterpret_cast<PVOID>(memory::find_pattern((uintptr_t)win32kfull, win32kfullSize, "\xE8\x00\x00\x00\x00\x8B\xF8\x85\xC0\x75\x0E", "x????xxxxxx"));

	if (gre_protect_sprite_content_address == 0)
	{
		//win11
		//\xE8\x00\x00\x00\x00\x8B\xD8\x85\xC0\x75\x0E\x85\xED, x????xxxxxxxx
		gre_protect_sprite_content_address = reinterpret_cast<PVOID>(memory::find_pattern((uintptr_t)win32kfull, win32kfullSize, "\xE8\x00\x00\x00\x00\x8B\xD8\x85\xC0\x75\x0E\x85\xED", "x????xxxxxxxx"));
		if (gre_protect_sprite_content_address == 0)
		{
			logs::write_log(xor ("[?] failed to find gre_protect_sprite_content_address\n"));
			return STATUS_INVALID_ADDRESS;
		}
	}

	gre_protect_sprite_content_address = reinterpret_cast<PVOID>(to_rva(reinterpret_cast<uintptr_t>(gre_protect_sprite_content_address), 1));

	*(PVOID*)&gre_protect_sprite_content = gre_protect_sprite_content_address;

	return gre_protect_sprite_content(0, req->window_handle, 1, req->value) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

uint64_t get_window_table(uint64_t hwnd, uint64_t gp_kernel_handle_table)
{
	if (!hwnd || !gp_kernel_handle_table)
		return 0;

	return *(uint64_t*)((uint16_t)hwnd * 24 + *(uint64_t*)(gp_kernel_handle_table));
}

uint64_t get_window_entry(uint64_t hwnd, uint64_t NumEntries)
{
	uint64_t HandleEntry = NumEntries - 0x8;

	if (!hwnd || !HandleEntry || !NumEntries)
		return 0;

	return *(uint64_t*)(HandleEntry) + (uint32_t)((uint16_t)hwnd * *(int32_t*)(NumEntries));
}

PKLDR_DATA_TABLE_ENTRY utils::get_ldr_data_by_name(const wchar_t* szmodule)
{
	PKLDR_DATA_TABLE_ENTRY ldr_entry = nullptr;

	UNICODE_STRING mod{ };
	RtlInitUnicodeString(&mod, szmodule);

	if (!PsLoadedModuleList)
		return ldr_entry;

	auto current_ldr_entry = reinterpret_cast<PKLDR_DATA_TABLE_ENTRY>(PsLoadedModuleList->Flink);

	while (reinterpret_cast<PLIST_ENTRY>(current_ldr_entry) != PsLoadedModuleList)
	{
		if (!RtlCompareUnicodeString(&current_ldr_entry->BaseDllName, &mod, TRUE))
		{
			ldr_entry = current_ldr_entry;
			break;
		}

		current_ldr_entry = reinterpret_cast<PKLDR_DATA_TABLE_ENTRY>(current_ldr_entry->InLoadOrderLinks.Flink);
	}

	return ldr_entry;
}

NTSTATUS spoofer_window(INT64 window_handle, PDWORD64 current_handle, PDWORD64 next_handle, PDWORD64 prev_handle)
{
	NTSTATUS status = STATUS_SUCCESS;	

	PEPROCESS PEPWinlogon;
	DWORD ProcessID = process::get_process_id_by_name(L"winlogon.exe");

	if (!ProcessID)
	{
		logs::write_log(xor("[-] failed to find winlogon process id\n"));
		return STATUS_UNSUCCESSFUL;
	}

	status = PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(ProcessID), &PEPWinlogon);
	if (!NT_SUCCESS(status))
	{
		logs::write_log(xor("[-] PsLookupProcessByProcessId(winlogon) failed %X...\n"), status);		
		return STATUS_UNSUCCESSFUL;
	}

	KAPC_STATE apc = { 0 };
	KeStackAttachProcess(PEPWinlogon, &apc);

	const auto validate_hwnd = reinterpret_cast<_TAG_WND * (*)(INT64)>(modules::GetSystemModuleExport("win32kbase.sys", "ValidateHwnd"));
	if (!validate_hwnd)
	{
		KeUnstackDetachProcess(&apc);
		return STATUS_UNSUCCESSFUL;
	}

#if USE_DEV

	PVOID gSharedInfo = modules::GetSystemModuleExport("win32kbase.sys", "gSharedInfo");
	logs::write_log("[?] gSharedInfo: %p\n", gSharedInfo);

	PVOID gpKernelHandleTable = modules::GetSystemModuleExport("win32kbase.sys", "gpKernelHandleTable");
	logs::write_log("[?] gpKernelHandleTable: %p\n", gpKernelHandleTable);

	DWORD64 window_handle_found = get_window_table(window_handle, (uint64_t)gpKernelHandleTable);
	logs::write_log("[?] window_handle_found: %p\n", window_handle_found);

	uint64_t NumEntries = memory::find_pattern_by_section( L"win32kbase.sys", ".text", "\x0F\xAF\x0D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\xF6\x44\x01\x00\x00\x75\x6C", "xxx????xxx????xxx??xx");
	NumEntries = to_rva(NumEntries, 3);

	logs::write_log("[?] NumEntries: %p\n", NumEntries);

	logs::write_log("[?] get_window_entry: %p\n", get_window_entry(window_handle, NumEntries));

#endif

	const auto window_instance = validate_hwnd(window_handle);
	if (!window_instance)
	{
		KeUnstackDetachProcess(&apc);
		return STATUS_UNSUCCESSFUL;
	}

#if USE_DEV
	
	logs::write_log("[-] CurrentThread: %p\n", PsGetCurrentThread());
	logs::write_log("[-] Win32Thread: %p\n", PsGetThreadWin32Thread( PsGetCurrentThread()));
	logs::write_log("[-] window_handle at kernel: %p\n", window_instance);
#endif

	//if (current_handle && next_handle && prev_handle)
	//{
	//	*current_handle = reinterpret_cast<DWORD64>(window_instance);
	//	*next_handle = reinterpret_cast<DWORD64>(window_instance->next);
	//	*prev_handle = reinterpret_cast<DWORD64>(window_instance->prev);
	//	// Sanity check to avoid bsod.
	//	if (window_instance != window_instance->prev->next || window_instance != window_instance->next->prev)
	//	{
	//		logs::write_log("[-] TAG_WND structure outdated...\n");
	//		KeUnstackDetachProcess(&apc);
	//		return STATUS_UNSUCCESSFUL;
	//	}
	//	if (!(window_instance->prev->next = window_instance->next) || !(window_instance->next->prev = window_instance->prev))
	//	{
	//		logs::write_log("[-] anything is wrong...\n");
	//		KeUnstackDetachProcess(&apc);
	//		return STATUS_UNSUCCESSFUL;
	//	}	
	//}	
	/*if (address)
		*address = reinterpret_cast<DWORD_PTR>(window_instance);*/


	KeUnstackDetachProcess(&apc);
	return STATUS_SUCCESS;
}

DWORD  utils::GetUserDirectoryTableBaseOffset()
{

#define WINDOWS_1803 17134
#define WINDOWS_1809 17763
#define WINDOWS_1903 18362
#define WINDOWS_1909 18363
#define WINDOWS_2004 19041
#define WINDOWS_20H2 19569
#define WINDOWS_21H1 20180
#define WINDOWS_22H2 19045
#define WINDOWS_22H2_1 22000
#define WINDOWS_22H2_2 22621
#define WINDOWS_23H2 22631
#define WINDOWS_24H2 26100
	

	RTL_OSVERSIONINFOW ver = { 0 };
	RtlGetVersion(&ver);
	switch (ver.dwBuildNumber)
	{
	case WINDOWS_1803:
		return 0x0278;
		break;
	case WINDOWS_1809:
		return 0x0278;
		break;
	case WINDOWS_1903:
		return 0x0280;
		break;
	case WINDOWS_1909:
		return 0x0280;
		break;
	case WINDOWS_2004:
		return 0x0388;
		break;
	case WINDOWS_20H2:
		return 0x0388;
		break;
	case WINDOWS_21H1:
		return 0x0388;
		break;
	case WINDOWS_22H2:
		return 0x0388;
		break;
	case WINDOWS_22H2_1:
		return 0x0388;
		break;
	case WINDOWS_22H2_2:
		return 0x0388;
		break;
	case WINDOWS_23H2:
		return 0x0388;
		break;
	case WINDOWS_24H2:
		return 0x0158;
		break;
	default:
		return 0x0388;
	}
}

ULONG_PTR utils::GetProcessDirectoryBase(PEPROCESS targetprocess)
{
	if (!targetprocess)
		return 0;

	PUCHAR process = (PUCHAR)targetprocess;
	ULONG_PTR process_dirbase = *(PULONG_PTR)(process + 0x28);
	if (process_dirbase == 0)
	{
		auto userdiroffset = utils::GetUserDirectoryTableBaseOffset();
		ULONG_PTR process_userdirbase = *(PULONG_PTR)(process + userdiroffset);
		return process_userdirbase;
	}

	return process_dirbase;
}

BOOL utils::SetCursorPos(INT POSX, INT POSY)
{

	static PVOID win32kbase = modules::GetDriverBase("win32kbase.sys", NULL);
	if (!win32kbase)
	{
		logs::write_log(xor ("[?] failed to get win32kbase\n"));
		return false;
	}

	static DWORD winLogonPID = process::get_process_id_by_name(L"winlogon.exe");
	if (!winLogonPID)
	{
		logs::write_log(xor("[?] failed to get winlogon process id\n"));
		return false;
	}

	PEPROCESS winlogon_peprocess;

	auto status = PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(winLogonPID), &winlogon_peprocess);
	if (!NT_SUCCESS(status))
	{
		logs::write_log(xor ("[?] PsLookupProcessByProcessId for winlogon process\n"));
		return false;
	}

	if (winlogon_peprocess)
	{
		KAPC_STATE apc = { 0 };
		KeStackAttachProcess(winlogon_peprocess, &apc);

		uint64_t gptCursorAsync = reinterpret_cast<uint64_t>(RtlFindExportedRoutineByName(win32kbase, "gptCursorAsync"));

		POINT cursor = *(POINT*)(gptCursorAsync);

		//logs::write_log("[?] gptCursorAsync -> %p\n", gptCursorAsync);
		
		//POINT new_cursor = { POSX , POSY };

		cursor.x = POSX/* 1920 / 2*/;
		cursor.y = POSY/*1080 / 2*/;

		*(POINT*)(gptCursorAsync) = cursor;

		KeUnstackDetachProcess(&apc);
	}

	return true;
}

// Defining required functions
typedef NTSTATUS(__fastcall* pfnRIMIDECreatePseudoMouseOrKeyboardDevice)(UINT, PVOID);
pfnRIMIDECreatePseudoMouseOrKeyboardDevice RIMIDECreatePseudoMouseOrKeyboardDevice;

typedef NTSTATUS(__fastcall* pfnRIMIDEInjectMouseFromMouseInputStruct)(PVOID, PVOID, UINT);
pfnRIMIDEInjectMouseFromMouseInputStruct RIMIDEInjectMouseFromMouseInputStruct;

typedef NTSTATUS(__fastcall* pfnRawInputManagerDeviceObjectResolveHandle)(PVOID, ACCESS_MASK, KPROCESSOR_MODE, PVOID*);
pfnRawInputManagerDeviceObjectResolveHandle RawInputManagerDeviceObjectResolveHandle;

typedef PVOID(__fastcall* pfnPsGetCurrentProcessWin32Process)(VOID);
pfnPsGetCurrentProcessWin32Process PsGetCurrentProcessWin32Process;


// https://docs.microsoft.com/en-us/uwp/api/windows.ui.input.preview.injection.injectedinputmouseoptions?view=winrt-20348
enum InjectedInputMouseOptions
{
	Absolute = 32768,
	HWheel = 4096,
	LeftDown = 2,
	LeftUp = 4,
	MiddleDown = 32,
	MiddleUp = 64,
	Move = 1,
	MoveNoCoalesce = 8192,
	None = 0,
	RightDown = 8,
	RightUp = 16,
	VirtualDesk = 16384,
	Wheel = 2048,
	XDown = 128,
	XUp = 256
};

struct InjectedInputMouseInfo
{
	int                       DeltaX;
	int                       DeltaY;
	unsigned int              MouseData;
	InjectedInputMouseOptions MouseOptions;
	unsigned int              TimeOffsetInMilliseconds;
	void* ExtraInfo;
};

bool MouseInput(int DeltaX, int DeltaY, InjectedInputMouseOptions MouseOptions)
{
	static PVOID win32kbase = modules::GetDriverBase("win32kbase.sys", NULL);
	if (!win32kbase)
	{
		logs::write_log(xor ("[?] failed to get win32kbase\n"));
		return false;
	}
	
	static auto ntoskrl_base = utils::GetKernelBase(NULL);
	if(!ntoskrl_base)
	{
		logs::write_log(xor ("[?] failed to find kernel base\n"));
		return false;
	}

	static DWORD winLogonPID = process::get_process_id_by_name(L"winlogon.exe");
	if (!winLogonPID)
	{
		logs::write_log(xor ("[?] failed to get winlogon process id\n"));
		return false;
	}

	// Setting functions
	/**reinterpret_cast<void**>(&RIMIDECreatePseudoMouseOrKeyboardDevice) = FIND_PATTERN(win32kbase.ImageBase, ".text", "48 89 5C 24 ? 48 89 74 24 ? 55 57 41 56 48 8D AC 24 ? ? ? ? 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 48 8B F2 8B");
	*reinterpret_cast<void**>(&RIMIDEInjectMouseFromMouseInputStruct) = FIND_PATTERN(win32kbase.ImageBase, ".text", "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 84 24 ? ? ? ? 45 8B");
	*reinterpret_cast<void**>(&RawInputManagerDeviceObjectResolveHandle) = FIND_EXPORT(win32kbase.ImageBase, "RawInputManagerDeviceObjectResolveHandle");
	*reinterpret_cast<void**>(&PsGetCurrentProcessWin32Process) = FIND_EXPORT(ntoskrnl.ImageBase, "PsGetCurrentProcessWin32Process");*/

	//\x48\x89\x5C\x24\x18\x48\x89\x74\x24\x20\x55\x57\x41\x56\x48\x8D\xAC\x24\x00\xFF\xFF\xFF\x48\x81\xEC\x00\x02\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC4\x48\x89\x85\xF0\x00\x00\x00\x48\x8B\xF2\x8B\xF9\x83\xF9\x02\x72\x05, xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxxxx
	if(!RIMIDECreatePseudoMouseOrKeyboardDevice)
		RIMIDECreatePseudoMouseOrKeyboardDevice = (pfnRIMIDECreatePseudoMouseOrKeyboardDevice)memory::find_pattern_by_section(L"win32kbase.sys", ".text", "\x48\x89\x5C\x24\x18\x48\x89\x74\x24\x20\x55\x57\x41\x56\x48\x8D\xAC\x24\x00\xFF\xFF\xFF\x48\x81\xEC\x00\x02\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC4\x48\x89\x85\xF0\x00\x00\x00\x48\x8B\xF2\x8B\xF9\x83\xF9\x02\x72\x05", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxxxx");
	
	//\x48\x89\x5C\x24\x20\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\xD0\x01\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC4, xxxxxxxxxxxxxxxxxxxxxxxxxx????xxx
	if(!RIMIDEInjectMouseFromMouseInputStruct)
		RIMIDEInjectMouseFromMouseInputStruct = (pfnRIMIDEInjectMouseFromMouseInputStruct)memory::find_pattern_by_section(L"win32kbase.sys", ".text", "\x48\x89\x5C\x24\x20\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\xD0\x01\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC4", "xxxxxxxxxxxxxxxxxxxxxxxxxx????xxx");
	
	if(!RawInputManagerDeviceObjectResolveHandle)
		RawInputManagerDeviceObjectResolveHandle = (pfnRawInputManagerDeviceObjectResolveHandle)RtlFindExportedRoutineByName(win32kbase, "RawInputManagerDeviceObjectResolveHandle");

	if(!PsGetCurrentProcessWin32Process)
		PsGetCurrentProcessWin32Process = (pfnPsGetCurrentProcessWin32Process)RtlFindExportedRoutineByName(ntoskrl_base, "PsGetCurrentProcessWin32Process");

	if (!RIMIDECreatePseudoMouseOrKeyboardDevice || !RIMIDEInjectMouseFromMouseInputStruct || !RawInputManagerDeviceObjectResolveHandle || !PsGetCurrentProcessWin32Process)
	{
		logs::write_log(xor ("[?] procedires not found %p %p %p %p\n"), RIMIDECreatePseudoMouseOrKeyboardDevice, RIMIDEInjectMouseFromMouseInputStruct, RawInputManagerDeviceObjectResolveHandle, PsGetCurrentProcessWin32Process);
		return false;
	}

#if USE_DEV
	{
		static auto one_time = logs::write_log("[?] RIMIDECreatePseudoMouseOrKeyboardDevice -> %p\nRIMIDEInjectMouseFromMouseInputStruct ->%p\nRawInputManagerDeviceObjectResolveHandle -> %p\nPsGetCurrentProcessWin32Process -> %p\n", RIMIDECreatePseudoMouseOrKeyboardDevice, RIMIDEInjectMouseFromMouseInputStruct, RawInputManagerDeviceObjectResolveHandle, PsGetCurrentProcessWin32Process);
	}
#endif

	PEPROCESS winlogon_peprocess;
	auto status = PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(winLogonPID), &winlogon_peprocess);
	if (!NT_SUCCESS(status))
	{
		logs::write_log(xor ("[?] PsLookupProcessByProcessId for winlogon process\n"));
		return false;
	}

	if(!winlogon_peprocess)
	{
		logs::write_log(xor ("[?] winlogon_peprocess not found\n"));
		return false;
	}

	KAPC_STATE apc = { 0 };
	KeStackAttachProcess(winlogon_peprocess, &apc);

	PBYTE Win32Process = (PBYTE)PsGetCurrentProcessWin32Process();

	if (!Win32Process)
		return false;

	ULONG Offset = 0;

	if (lib_cfg::WindowsVersion.dwBuildNumber >= 17134 && lib_cfg::WindowsVersion.dwBuildNumber <= 17763) // 1803-1809
		Offset = 0x368;
	else if (lib_cfg::WindowsVersion.dwBuildNumber >= 18362 && lib_cfg::WindowsVersion.dwBuildNumber <= 18363) // 1903-1909
		Offset = 0x380;
	else // 2004 - Windows 11+
		Offset = 0x388;

	if (NT_SUCCESS(RIMIDECreatePseudoMouseOrKeyboardDevice(0, (__int64*)(Win32Process + Offset))))
	{
		InjectedInputMouseInfo InputMouseInfo;

		memset(&InputMouseInfo, 0, sizeof(InputMouseInfo));

		InputMouseInfo.MouseOptions = MouseOptions;
		InputMouseInfo.DeltaX = DeltaX;
		InputMouseInfo.DeltaY = DeltaY;

		if (lib_cfg::WindowsVersion.dwBuildNumber >= 17134 && lib_cfg::WindowsVersion.dwBuildNumber <= 17763) // 1803-1809 not tested :(
		{
			RIMIDEInjectMouseFromMouseInputStruct(*(PVOID**)(Win32Process + Offset), &InputMouseInfo, 1);
		}
		else // 1903 - Windows 11+
		{
			PVOID DeviceObject = nullptr;

			if (NT_SUCCESS(RawInputManagerDeviceObjectResolveHandle(*(char**)(Win32Process + Offset), 3u, 1, &DeviceObject)))
			{
				if ((*((DWORD*)DeviceObject + 68) & 0x2000) && !((PBYTE)DeviceObject)[136])
				{
					RIMIDEInjectMouseFromMouseInputStruct(DeviceObject, &InputMouseInfo, 1);
				}
				ObfDereferenceObject(DeviceObject);
			}
		}
	}

	KeUnstackDetachProcess(&apc);
}

SHORT GetAsyncKeyState(DWORD AttachProcess, DWORD key)
{

	static HANDLE winlogon_pid = NULL;
	static PEPROCESS winlogon_pp = NULL;

	if (!AttachProcess)
		return false;	

	if (AttachProcess && AttachProcess != (DWORD)winlogon_pid)
	{

		if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)AttachProcess, &winlogon_pp)))
		{
			logs::write_log("[%s] PsLookupProcessByProcessId failed ..\n", __func__);
			return false;
		}

		winlogon_pid = (HANDLE)AttachProcess;
	}

	typedef NTSTATUS(NTAPI* pfnNtUserGetAsyncKeyState)(DWORD key);
	static pfnNtUserGetAsyncKeyState NtUserGetAsyncKeyState = (pfnNtUserGetAsyncKeyState)modules::GetSystemModuleExport("win32kbase.sys", "_GetAsyncKeyState");

	if (!NtUserGetAsyncKeyState)
	{
		logs::write_log("[%s] NtUserGetAsyncKeyState not found..\n", __func__);
		return 0;
	}

	KAPC_STATE apc = { 0 };
	KeStackAttachProcess(winlogon_pp, &apc);
	const auto ret = NtUserGetAsyncKeyState(key);
	KeUnstackDetachProcess(&apc);

	ObDereferenceObject(winlogon_pp);

	return ret;
}