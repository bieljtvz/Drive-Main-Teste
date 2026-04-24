
#define IO_STATUSDRIVER_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_PROTECT_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_READ_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IO_WRITE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IO_GETMODULE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_ALLOC_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x906, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_CREATETHREAD_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x907, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_FREEMEMORY_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x908, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_DLLPROTECT_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x909, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_READKM_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IO_SUSPENDTHREAD_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_RESUMETHREAD_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_GETTHREADCONTEXT_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x913, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_SETTHREADCONTEXT_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x914, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_WOW64THREAD_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x915, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_HIDEWINDOW_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_SETPSPENABLE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x917, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_CALLBACK_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_PTE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x919, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_SPOOFERWINDOW_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x920, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_READ_WRITE_BY_TRASNLATION_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x921,  METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_ALLOC_KERNEL_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x922, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IO_MAPDRIVER_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x923, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IO_MOUSEMOVE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x924, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IO_READ_BUFFERED_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x925, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define IO_GETASYNCKEYSTATE_REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x926, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)

#pragma region structs_ioctl



typedef struct _KERNEL_GETMODULEBASE_REQUEST
{
	ULONG ProcessId;
	WCHAR name[260];
	DWORD_PTR BaseAddress;
	DWORD Size;
} KERNEL_GETMODULEBASE_REQUEST, * PKERNEL_GETMODULEBASE_REQUEST;

typedef struct _KERNEL_CREATETHREAD_REQUEST
{
	ULONG ProcessId;
	PVOID StartAddress;
	PVOID StartParam;
} KERNEL_CREATETHREAD_REQUEST, * PKERNEL_CREATETHREAD_REQUEST;

typedef struct _KERNEL_SUSPENDTHREAD_REQUEST
{
	ULONG ThreadId;
	DWORD Result;
} KERNEL_SUSPENDTHREAD_REQUEST, * PKERNEL_SUSPENDTHREAD_REQUEST;

typedef struct _KERNEL_RESUMETHREAD_REQUEST
{
	ULONG ThreadId;
	DWORD Result;
} KERNEL_RESUMETHREAD_REQUEST, * PKERNEL_RESUMETHREAD_REQUEST;

typedef struct _KERNEL_SETTHREADCONTEXT_REQUEST
{
	ULONG ThreadId;
	PCONTEXT ctx;
	KPROCESSOR_MODE PreviousMode;
	DWORD Result;
} KERNEL_SETTHREADCONTEXT_REQUEST, * PKERNEL_SETTHREADCONTEXT_REQUEST;

typedef struct _KERNEL_GETTHREADCONTEXT_REQUEST
{
	ULONG ThreadId;
	PCONTEXT ctx;
	KPROCESSOR_MODE PreviousMode;
	DWORD Result;
} KERNEL_GETTHREADCONTEXT_REQUEST, * PKERNEL_GETTHREADCONTEXT_REQUEST;

typedef struct _KERNEL_WOW64THREAD_REQUEST
{
	ULONG ThreadId;
	bool MODE; //0 GetWOW64 | 1 SetWOW64
	PVOID Context;
	ULONG ContextLength;
	KPROCESSOR_MODE PreviousMode;
	DWORD Result;

} KERNEL_WOW64THREAD_REQUEST, * PKERNEL_WOW64THREAD_REQUEST;

typedef struct _KERNEL_FREEMEMORY_REQUEST
{
	ULONG  ProcessId;
	PVOID  Address;
	SIZE_T  Size;
	ULONG  Type;
} KERNEL_FREEMEMORY_REQUEST, * PKERNEL_FREEMEMORY_REQUEST;

typedef struct _KERNEL_ALLOC_REQUEST
{
	ULONG ProcessId;
	SIZE_T Size;
	ULONG AllocationType;
	ULONG Protection;
	PVOID Response;
} KERNEL_ALLOC_REQUEST, * PKERNEL_ALLOC_REQUEST;

typedef struct _KERNEL_ALLOC__KERNEL_REQUEST
{
	DWORD size;
	DWORD64 Response;
} KERNEL_ALLOC__KERNEL_REQUEST, * PKERNEL_ALLOC__KERNEL_REQUEST;

typedef struct _KERNEL_PROTECT_REQUEST
{
	ULONG ProcessId;
	DWORD_PTR Address;
	DWORD Size;
	ULONG NewProtect;
	ULONG OldProtect;
} KERNEL_PROTECT_REQUEST, * PKERNEL_PROTECT_REQUEST;

typedef struct _KERNEL_DLLPROTECT_REQUEST
{
	PVOID  BaseAddress;
	DWORD   Size;
	PVOID FakeAdr;
} KERNEL_DLLPROTECT_REQUEST, * PKERNEL_DLLPROTECT_REQUEST;

typedef struct _KERNEL_ENABLEHPV_REQUEST
{
	int  send_status;
} KERNEL_ENABLEHPV_REQUEST, * PKERNEL_ENABLEHPV_REQUEST;

typedef struct _KERNEL_HIDEPROCESS_REQUEST
{
	bool status;
	ULONG ProcessId;
	WCHAR hide_from[260];
	WCHAR name_proc[260];
	CHAR driver[260];
} KERNEL_HIDEPROCESS_REQUEST, * PKERNEL_HIDEPROCESS_REQUEST;

typedef struct _KERNEL_SPOOFER_REQUEST
{
	bool status_spoofer = NULL;
	int MAC_time;
	WCHAR spoofer_from[260];
	char FakeSerialStorage[260];
	char FakeModelStorage[260];
	char FakeSerialAta[260];
	char FakeModelAta[260];
	char FakeSerialRCV[260];
	char FakeModelRCV[260];
} KERNEL_SPOOFER_REQUEST, * PKERNEL_SPOOFER_REQUEST;

typedef struct _KERNEL_STATUSDRIVER_REQUEST
{
	int  send_status;
	DWORD PID;
} KERNEL_STATUSDRIVER_REQUEST, * PKERNEL_STATUSDRIVER_REQUEST;

typedef struct _KERNEL_SETPSPENABLE_REQUEST
{
	BOOL EnableThread;
	BOOL EnableImage;
	BOOL EnableProcess;
} KERNEL_SETPSPENABLE_REQUEST, * PKERNEL_SETPSPENABLE_REQUEST;

typedef struct _KERNEL_CALLBACK_REQUEST
{
	int status; // 0 = Nothing // 1 = DisableCallback // 2 = RestoreCallBack // 3 = XignDisable // 4 = XingRestore 
	char altitude[256];
} KERNEL_CALLBACK_REQUEST, * PKERNEL_CALLBACK_REQUEST;

typedef struct _KERNEL_SPOOFERWINDOW_REQUEST
{
	int is_spoofing;
	DWORD64 user_window_handle;
	DWORD64 kernel_current_window_handle;
	DWORD64 kernel_next_window_handle;
	DWORD64 kernel_prev_window_handle;
} KERNEL_SPOOFERWINDOW_REQUEST, * PKERNEL_SPOOFERWINDOW_REQUEST;

typedef struct _KERNEL_MOUSEMOVE_REQUEST
{
	int mode; // 1->SetCursorPos, 2->MouseEvent
	int pos_x;
	int pos_y;
	unsigned char button_flags;	
} KERNEL_MOUSEMOVE_REQUEST, * PKERNEL_MOUSEMOVE_REQUEST;

typedef struct _KERNEL_READ_REQUEST
{
	ULONG ProcessId;
	DWORD_PTR Address;
	LPVOID Response;
	ULONG Size;

} KERNEL_READ_REQUEST, * PKERNEL_READ_REQUEST;

typedef struct _KERNEL_GETASYNCKEYSTATE_REQUEST
{
	DWORD ProcessID;
	ULONG Key;
	SHORT out;
} KERNEL_GETASYNCKEYSTATE_REQUEST, * PKERNEL_GETASYNCKEYSTATE_REQUEST;


typedef struct _KERNEL_READ_TRANSLATION_REQUEST
{
	//mode -> 0==read, 1==write
	int PID;
	int mode;
	void* Addr;
	void* Value;
	int Bytes;
} KERNEL_READ_TRANSLATION_REQUEST, * PKERNEL_READ_TRANSLATION_REQUEST;

enum type_pte
{
	give_page_excecute_permisions = 1,
	give_page_write_permisions = 2,
	give_page_user_supervisor_permissions = 3,
	remove_page_excecute_permisions = 4,
	remove_page_write_permisions = 5,
	remove_page_user_supervisor_permissions = 6
};

typedef struct _KERNEL_PTE_REQUEST
{
	DWORD PID;
	DWORD_PTR Address;
	type_pte pte_type;
	DWORD Result;
} KERNEL_PTE_REQUEST, * PKERNEL_PTE_REQUEST;

struct 
{
	int PID;
	void* Addr;
	void* Value;
	int Bytes;
} UserLand;



struct
{
	int DriverSize;
	void* Value;
	DWORD_PTR mapped_address;
} MapperDriverSTRUCT;

#pragma endregion


NTSTATUS CreateCall(PDEVICE_OBJECT DeviceObject, PIRP irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;

	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

NTSTATUS CloseCall(PDEVICE_OBJECT DeviceObject, PIRP irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;

	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

NTSTATUS IoControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	//PUCHAR UserBuffer;

	NTSTATUS Status = STATUS_SUCCESS;
	ULONG BytesIO = 0;

	PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
	ULONG ControlCode = stack->Parameters.DeviceIoControl.IoControlCode;

	if (ControlCode == IO_READ_REQUEST)
	{
		memcpy(&UserLand, Irp->AssociatedIrp.SystemBuffer, sizeof(UserLand));
		PUCHAR UserBuffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);

		if (UserBuffer && UserLand.Addr != NULL && (DWORD_PTR)UserLand.Addr < 0x7fffffffffff && UserLand.Bytes != NULL)
		{
			memory::BasicReadVirtualMemory((HANDLE)UserLand.PID, UserLand.Addr, (PVOID)UserBuffer, UserLand.Bytes);
			//CopyProcessVirtualMemory2
			//CopyProcessVirtualMemory2((HANDLE)UserLand.PID, UserLand.Addr, (PVOID)UserBuffer, UserLand.Bytes);
		}

		KeFlushIoBuffers(Irp->MdlAddress, TRUE, FALSE);
		Status = STATUS_SUCCESS;
		BytesIO = 0;

	}//
	else if (ControlCode == IO_READ_BUFFERED_REQUEST)
	{
		PKERNEL_READ_REQUEST ReadInput = (PKERNEL_READ_REQUEST)Irp->AssociatedIrp.SystemBuffer;
		//PKERNEL_READ_REQUEST ReadOutput = (PKERNEL_READ_REQUEST)Irp->AssociatedIrp.SystemBuffer;		
			
		if (ReadInput->Address != NULL && (DWORD_PTR)ReadInput->Address < 0x7fffffffffff && ReadInput->Size != NULL)
		{
			NTSTATUS rst_read = memory::BasicReadVirtualMemory((HANDLE)ReadInput->ProcessId, (PVOID)ReadInput->Address, ReadInput->Response, ReadInput->Size);

#if USE_DEV
			if (rst_read != STATUS_SUCCESS)
			{
				logs::write_log("[-] BasicReadVirtualMemory failed %X\n", rst_read);
			}
#endif

		}
		
		/*DbgPrintEx(0, 0, "Read Params:  %lu, %#010x \n", ReadInput->ProcessId, ReadInput->Address);
		DbgPrintEx(0, 0, "Value: %lu \n", ReadOutput->Response);*/
		//logs::write_log("[?] IO_READ_BUFFERED_REQUEST %i %p\n", ReadInput->ProcessId, ReadInput->Response);

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_READ_REQUEST);
	}
	else if (ControlCode == IO_WRITE_REQUEST)
	{
		memcpy(&UserLand, Irp->AssociatedIrp.SystemBuffer, sizeof(UserLand));
		PUCHAR UserBuffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
		if (UserBuffer && UserLand.Addr != NULL && (DWORD_PTR)UserLand.Addr < 0x7fffffffffff)
		{
			NTSTATUS rst_read = memory::BasicWriteVirtualMemory((HANDLE)UserLand.PID, UserLand.Addr, (PVOID)UserBuffer, UserLand.Bytes);
#if USE_DEV
			if (rst_read != STATUS_SUCCESS)
			{
				logs::write_log("[-] BasicWriteVirtualMemory failed %X\n", rst_read);
			}
#endif
		}
		KeFlushIoBuffers(Irp->MdlAddress, TRUE, FALSE);
		Status = STATUS_SUCCESS;
		BytesIO = 0;
	}
	else if (ControlCode == IO_READ_WRITE_BY_TRASNLATION_REQUEST)
	{
		PKERNEL_READ_TRANSLATION_REQUEST ReadInput = (PKERNEL_READ_TRANSLATION_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		if (ReadInput->mode == 0)
		{
			if (ReadInput->Value && ReadInput->Addr != NULL && (DWORD_PTR)ReadInput->Addr < 0x7fffffffffff && ReadInput->Bytes != NULL)
			{
				//read
				PEPROCESS proc;
				if (PsLookupProcessByProcessId((HANDLE)ReadInput->PID, &proc) == STATUS_SUCCESS)
				{

					memory::ReadPhysMemory(proc, ReadInput->Addr, ReadInput->Value, ReadInput->Bytes);
					ObDereferenceObject(proc);
				}
				else
					logs::write_log(xor ("[?] failed to get process id RWTranslation.PID...\n"));

				//logs::write_log("[?] wtf %p %p %p %p (%X)\n", ReadInput->PID, ReadInput->Addr, ReadInput->Value, ReadInput->Bytes, *(WORD*)ReadInput->Value);
				
			}
		}

		if (ReadInput->mode == 1)
		{
			if (ReadInput->Value && ReadInput->Addr != NULL && (DWORD_PTR)ReadInput->Addr < 0x7fffffffffff)
			{
				//Write
				PEPROCESS proc;
				if (PsLookupProcessByProcessId((HANDLE)ReadInput->PID, &proc) == STATUS_SUCCESS)
				{
					memory::WritePhysMemory(proc, ReadInput->Addr, ReadInput->Value, ReadInput->Bytes);
					ObDereferenceObject(proc);
				}
				else
					logs::write_log(xor ("[?] failed to get process id RWTranslation.PID...\n"));
			}
		}

		KeFlushIoBuffers(Irp->MdlAddress, TRUE, FALSE);
		Status = STATUS_SUCCESS;
		BytesIO = 0;

	}//
	else if (ControlCode == IO_STATUSDRIVER_REQUEST)
	{
		PKERNEL_STATUSDRIVER_REQUEST statusDriver = (PKERNEL_STATUSDRIVER_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		statusDriver->send_status = 255;
		lib_cfg::process_id_to_protect = statusDriver->PID;

#if USE_DEV
		logs::write_log(xor("[?] process_id to protect: %X\n"), statusDriver->PID);
#endif

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_STATUSDRIVER_REQUEST);
	}
	else if (ControlCode == IO_MOUSEMOVE_REQUEST)
	{
		//
		PKERNEL_MOUSEMOVE_REQUEST MouseMoveInpout = (PKERNEL_MOUSEMOVE_REQUEST)Irp->AssociatedIrp.SystemBuffer;	

#if USE_DEV
		logs::write_log(xor ("[?] MouseMove Request mode: %i\n"), MouseMoveInpout->mode);
#endif

		if (MouseMoveInpout->mode == 1)
		{
			utils::SetCursorPos(MouseMoveInpout->pos_x, MouseMoveInpout->pos_y);
		}
		else if (MouseMoveInpout->mode == 2)
		{
			

			Status = mouse_event(/*mouse_obj, */MouseMoveInpout->pos_x, MouseMoveInpout->pos_y, 0);

#if USE_DEV
			logs::write_log(xor ("[?] Test"));
#endif
			//mouse_move(MouseMoveInpout->pos_x, MouseMoveInpout->pos_y, MouseMoveInpout->button_flags);
			//MouseInput(MouseMoveInpout->pos_x, MouseMoveInpout->pos_y, (InjectedInputMouseOptions)MouseMoveInpout->button_flags);
		}



		
		BytesIO = sizeof(KERNEL_MOUSEMOVE_REQUEST);
	}
	else if (ControlCode == IO_READKM_REQUEST)
	{

		memcpy(&UserLand, Irp->AssociatedIrp.SystemBuffer, sizeof(UserLand));

		PUCHAR UserBuffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);

		if (UserBuffer && UserLand.Addr != NULL)
		{
			if (!memory::SafeReadKrnlAddr1(UserLand.Addr, (PVOID)UserBuffer, UserLand.Bytes) != STATUS_SUCCESS)
			{
#if USE_DEV
				logs::write_log(xor ("[-] SafeReadKrnlAddr1 failed [%p %X]\n"), UserLand.Addr, UserLand.Bytes);
#endif
			}			
		}

		KeFlushIoBuffers(Irp->MdlAddress, TRUE, FALSE);
		Status = 0;
		BytesIO = 0;
	}
	else if (ControlCode == IO_GETMODULE_REQUEST)
	{
		
		PKERNEL_GETMODULEBASE_REQUEST GetModuleBaseInput = (PKERNEL_GETMODULEBASE_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		PEPROCESS hProcess;		
		NTSTATUS Status_hP = PsLookupProcessByProcessId((HANDLE)GetModuleBaseInput->ProcessId, &hProcess);

		if (Status_hP == STATUS_SUCCESS && hProcess != NULL)
		{
			if (wcscmp(GetModuleBaseInput->name, L"NULL"))
			{	

				BOOLEAN IsWow64 = PsGetProcessWow64Process(hProcess) != NULL;

				KAPC_STATE ApcState = { 0 };
				KeStackAttachProcess(hProcess, &ApcState);

				UNICODE_STRING module_name_unicode;
				RtlInitUnicodeString(&module_name_unicode, GetModuleBaseInput->name);

				PVOID GetModuleBase = modules::UtlGetModuleBase(hProcess, &module_name_unicode, IsWow64, &GetModuleBaseInput->Size);

				GetModuleBaseInput->BaseAddress = (DWORD_PTR)GetModuleBase;

				KeUnstackDetachProcess(&ApcState);
				ObDereferenceObject(hProcess);

			
			}
			else
			{
				GetModuleBaseInput->BaseAddress = (DWORD_PTR)PsGetProcessSectionBaseAddress(hProcess);
				GetModuleBaseInput->Size = NULL;
			}

		}

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_GETMODULEBASE_REQUEST);
	}
	else if (ControlCode == IO_ALLOC_REQUEST)
	{
		PKERNEL_ALLOC_REQUEST VirtualAllocInput = (PKERNEL_ALLOC_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		PVOID Allocated = (PVOID)memory::BasicAllocVirtualMemory((HANDLE)VirtualAllocInput->ProcessId, VirtualAllocInput->AllocationType, VirtualAllocInput->Protection, VirtualAllocInput->Size);
		
		VirtualAllocInput->Response = (PVOID)Allocated;

#if USE_DEV

		logs::write_log("_______________________AllocUsermodeMemory___________________________________\n");
		logs::write_log("[?] VirtualAllocInput->AllocationType: %p", VirtualAllocInput->AllocationType);
		logs::write_log("[?] VirtualAllocInput->Protection: %p", VirtualAllocInput->Protection);
		logs::write_log("[?] VirtualAllocInput->Size: %p", VirtualAllocInput->Size);
		logs::write_log("_____________________________________________________________________\n");

#endif

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_ALLOC_REQUEST);

	}
	else if (ControlCode == IO_PROTECT_REQUEST)
	{

		PKERNEL_PROTECT_REQUEST ProtectInput = (PKERNEL_PROTECT_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		ULONG OldProtect;
		auto status_protect = memory::BasicProtectVirtualMemory((HANDLE)ProtectInput->ProcessId, (PVOID)ProtectInput->Address, ProtectInput->Size, ProtectInput->NewProtect, &OldProtect);

		if (status_protect != STATUS_SUCCESS)
		{

#if USE_DEV
			logs::write_log(xor ("[-] BasicProtectVirtualMemory failed %X\n"), status_protect);
#endif
		}

		ProtectInput->OldProtect = OldProtect;

		Status = status_protect;
		BytesIO = sizeof(KERNEL_PROTECT_REQUEST);
	}
	else if (ControlCode == IO_CREATETHREAD_REQUEST)
	{
		PKERNEL_CREATETHREAD_REQUEST CreateThreadInput = (PKERNEL_CREATETHREAD_REQUEST)Irp->AssociatedIrp.SystemBuffer;
			
		auto status = threads::CreateUsermodeThread((HANDLE)CreateThreadInput->ProcessId, (PVOID)CreateThreadInput->StartAddress, CreateThreadInput->StartParam);	
		
		logs::write_log(xor ("[-] CreateUsermodeThread status: %p"), status);
		

		
		
		
		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_CREATETHREAD_REQUEST);

	}
	else if (ControlCode == IO_FREEMEMORY_REQUEST)
	{
		PKERNEL_FREEMEMORY_REQUEST FreeMemoryInput = (PKERNEL_FREEMEMORY_REQUEST)Irp->AssociatedIrp.SystemBuffer;


#if USE_DEV
		logs::write_log("________________________FreeVirtualMemory_______________________________\n");
		logs::write_log("[?] ProcessId: %p", FreeMemoryInput->ProcessId);
		logs::write_log("[?] Address: %p", FreeMemoryInput->Address);
		logs::write_log("[?] Size: %p", FreeMemoryInput->Size);
		logs::write_log("[?] Type: %p", FreeMemoryInput->Type);
		logs::write_log("_____________________________________________________________________\n");
#endif


		auto status = memory::BasicFreeVirtualMemory((HANDLE)FreeMemoryInput->ProcessId, FreeMemoryInput->Address, FreeMemoryInput->Size, FreeMemoryInput->Type);

		Status = status;
		BytesIO = sizeof(KERNEL_FREEMEMORY_REQUEST);
	}		
	else if (ControlCode == IO_HIDEWINDOW_REQUEST)
	{
		pchange_protect_window hide_window = (pchange_protect_window)Irp->AssociatedIrp.SystemBuffer;

		//utils::change_window_tree_protection(hide_window);
		change_window_protect(hide_window);

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(change_protect_window);
	}
	else if (ControlCode == IO_CALLBACK_REQUEST)
	{
		PKERNEL_CALLBACK_REQUEST CallBackINP = (PKERNEL_CALLBACK_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		if (CallBackINP->status == 0)		
			callbacks::SetRegisterOBCallback();	
		else if (CallBackINP->status == 1)
		{
			//callbacks::disable_callback_by_altitude(CallBackINP->altitude, &callbacks::OldCallbacks);
		}
		else if (CallBackINP->status == 2)
		{
			//callbacks::restore_callback_by_altitude(CallBackINP->altitude, &callbacks::OldCallbacks);
		}
		else if (CallBackINP->status == 3)
		{
			//callbacks::hijack_callback_by_altitude(CallBackINP->altitude, OBRegisterCallback, &crossfire::xigncode::OldCallbacks);
			//crossfire::functions::hijack_xigncode_obprocess();
			utils::hook_tencent_ObRegisterCallbacks();
		}
		else if (CallBackINP->status == 4)
		{
			//callbacks::restore_callback_by_altitude(CallBackINP->altitude, &crossfire::xigncode::OldCallbacks);
		}
		else
			logs::write_log(xor("[-] Failed status CallBackINP-Status\n"));


		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_CALLBACK_REQUEST);
	}
	else if (ControlCode == IO_SUSPENDTHREAD_REQUEST)
	{
		PKERNEL_SUSPENDTHREAD_REQUEST SuspendThreadInput = (PKERNEL_SUSPENDTHREAD_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		NTSTATUS status_suspendThread = STATUS_UNSUCCESSFUL;
		
		if (SuspendThreadInput->ThreadId)
		{
			status_suspendThread = threads::SuspendThread((HANDLE)SuspendThreadInput->ThreadId);
			if (status_suspendThread != STATUS_SUCCESS)
				logs::write_log(xor ("[-] PsSuspendThread failed %X\n"), status_suspendThread);

			SuspendThreadInput->Result = status_suspendThread;
		}
		else
			SuspendThreadInput->Result = status_suspendThread;


		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_SUSPENDTHREAD_REQUEST);
	}
	else if (ControlCode == IO_RESUMETHREAD_REQUEST)
	{
		PKERNEL_RESUMETHREAD_REQUEST ResumeThreadInput = (PKERNEL_RESUMETHREAD_REQUEST)Irp->AssociatedIrp.SystemBuffer;
		NTSTATUS status_ResumeThread = STATUS_UNSUCCESSFUL;
		if (ResumeThreadInput->ThreadId)
		{
			status_ResumeThread = threads::ResumeThread((HANDLE)ResumeThreadInput->ThreadId);
			
			if (status_ResumeThread != STATUS_SUCCESS)
				logs::write_log(xor ("[-] PsResumeThread failed %X\n"), status_ResumeThread);

			ResumeThreadInput->Result = status_ResumeThread;
		}
		else
			logs::write_log(xor ("[-] ThreadID not seted\n"));


		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_RESUMETHREAD_REQUEST);
	}
	else if (ControlCode == IO_SETTHREADCONTEXT_REQUEST)
	{
		PKERNEL_SETTHREADCONTEXT_REQUEST SetThreadContextInput = (PKERNEL_SETTHREADCONTEXT_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		NTSTATUS StatusSetThreadContext = STATUS_UNSUCCESSFUL;

		if (SetThreadContextInput->ThreadId)
		{
			StatusSetThreadContext = threads::SetContextThread((HANDLE)SetThreadContextInput->ThreadId, SetThreadContextInput->ctx, SetThreadContextInput->PreviousMode);
			
			if (StatusSetThreadContext != STATUS_SUCCESS)
				logs::write_log(xor("[-] Failed to SetContextThread %X\n"), StatusSetThreadContext);
		}
		else
			logs::write_log(xor("[-] threadId not seted\n"));

		SetThreadContextInput->Result = StatusSetThreadContext;

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_SETTHREADCONTEXT_REQUEST);
	}
	else if (ControlCode == IO_GETTHREADCONTEXT_REQUEST)
	{
		PKERNEL_GETTHREADCONTEXT_REQUEST GetThreadContextInput = (PKERNEL_GETTHREADCONTEXT_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		NTSTATUS StatusGetThreadContext = STATUS_UNSUCCESSFUL;

		if (GetThreadContextInput->ThreadId)
		{
			StatusGetThreadContext = threads::GetContextThread((HANDLE)GetThreadContextInput->ThreadId, GetThreadContextInput->ctx, GetThreadContextInput->PreviousMode);
			if (StatusGetThreadContext != STATUS_SUCCESS)
				logs::write_log(xor("[-] GetContextThread failed with status %X\n"), StatusGetThreadContext);
		}
		else
			logs::write_log(xor("[-] ThreadID not seted\n"));

		GetThreadContextInput->Result = StatusGetThreadContext;

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_GETTHREADCONTEXT_REQUEST);
	}
	else if (ControlCode == IO_WOW64THREAD_REQUEST)
	{
		PKERNEL_WOW64THREAD_REQUEST WOW64ThreadInput = (PKERNEL_WOW64THREAD_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		NTSTATUS StatusWOW64Thread = STATUS_UNSUCCESSFUL;

		if (WOW64ThreadInput->ThreadId &&
			/*WOW64ThreadInput->Context &&*/
			WOW64ThreadInput->ContextLength)
		{
			if (WOW64ThreadInput->MODE == 0) //GetWOW64
			{
				StatusWOW64Thread = threads::GetWOW64ThreadContext((HANDLE)WOW64ThreadInput->ThreadId, WOW64ThreadInput->Context, WOW64ThreadInput->ContextLength, WOW64ThreadInput->PreviousMode);
				if (StatusWOW64Thread != STATUS_SUCCESS)
					logs::write_log(xor("[-] GetWOW64ThreadContext failed with status %X\n"), StatusWOW64Thread);
			}

			if (WOW64ThreadInput->MODE == 1) //SetWOW64
			{
				StatusWOW64Thread = threads::SetWOW64ThreadContext((HANDLE)WOW64ThreadInput->ThreadId, WOW64ThreadInput->Context, WOW64ThreadInput->ContextLength, WOW64ThreadInput->PreviousMode);
				if (StatusWOW64Thread != STATUS_SUCCESS)
					logs::write_log(xor ("[-] SetWOW64ThreadContext failed with status %X\n"), StatusWOW64Thread);
			}
		}
		else
			logs::write_log(xor ("[-] Invalid Param %X %X\n"), WOW64ThreadInput->ThreadId, WOW64ThreadInput->ContextLength);


		WOW64ThreadInput->Result = StatusWOW64Thread;

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_WOW64THREAD_REQUEST);
	}
	else if (ControlCode == IO_PTE_REQUEST)
	{

		PKERNEL_PTE_REQUEST pte_request_input = (PKERNEL_PTE_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		/*NTSTATUS status = STATUS_UNSUCCESSFUL;

		if (pte_request_input->Address && pte_request_input->PID && pte_request_input->pte_type > 0 && pte_request_input->pte_type < 7)
		{
			log::logtxt("[kernel] manipuling memory %i %p %i\n", pte_request_input->PID, pte_request_input->Address, pte_request_input->pte_type);

			if (pte_request_input->pte_type == give_page_excecute_permisions)
				status = pte_protect::give_page_excecute_permisions(pte_request_input->PID, pte_request_input->Address);

			if (pte_request_input->pte_type == give_page_write_permisions)
				status = pte_protect::give_page_write_permisions(pte_request_input->PID, pte_request_input->Address);

			if (pte_request_input->pte_type == give_page_user_supervisor_permissions)
				status = pte_protect::give_page_user_supervisor_permissions(pte_request_input->PID, pte_request_input->Address);

			if (pte_request_input->pte_type == remove_page_excecute_permisions)
				status = pte_protect::remove_page_excecute_permisions(pte_request_input->PID, pte_request_input->Address);

			if (pte_request_input->pte_type == remove_page_write_permisions)
				status = pte_protect::remove_page_write_permisions(pte_request_input->PID, pte_request_input->Address);

			if (pte_request_input->pte_type == remove_page_user_supervisor_permissions)
				status = pte_protect::remove_page_user_supervisor_permissions(pte_request_input->PID, pte_request_input->Address);

		}

		pte_request_input->Result = status;*/


		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_PTE_REQUEST);
	}
	else if (ControlCode == IO_SPOOFERWINDOW_REQUEST)
	{
		PKERNEL_SPOOFERWINDOW_REQUEST spoofer_window_s = (PKERNEL_SPOOFERWINDOW_REQUEST)Irp->AssociatedIrp.SystemBuffer;

		spoofer_window(spoofer_window_s->user_window_handle, &spoofer_window_s->kernel_current_window_handle, &spoofer_window_s->kernel_next_window_handle, &spoofer_window_s->kernel_prev_window_handle);

		/*if (spoofer_window_s->is_spoofing == 1)
			spoofer_window(spoofer_window_s->user_window_handle, &spoofer_window_s->kernel_current_window_handle, &spoofer_window_s->kernel_next_window_handle, &spoofer_window_s->kernel_prev_window_handle);
		else if (!spoofer_window_s->is_spoofing)
			restore_spoofed_window(spoofer_window_s->kernel_current_window_handle, spoofer_window_s->kernel_next_window_handle, spoofer_window_s->kernel_prev_window_handle);
		else
			log::logtxt("[kernel] failed to get spoofer window status...\n");*/
		


		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_SPOOFERWINDOW_REQUEST);
	}
	else if (ControlCode == IO_MAPDRIVER_REQUEST)
	{
	memcpy(&MapperDriverSTRUCT, Irp->AssociatedIrp.SystemBuffer, sizeof(MapperDriverSTRUCT));
	PUCHAR UserBuffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
	if (UserBuffer && MapperDriverSTRUCT.DriverSize != NULL)
	{

		uintptr_t driverBase = reinterpret_cast<uintptr_t>(ExAllocatePool(NonPagedPool, MapperDriverSTRUCT.DriverSize));
		if (!driverBase) 
			return STATUS_UNSUCCESSFUL;

		memcpy(reinterpret_cast<void*>(driverBase), reinterpret_cast<void*>(UserBuffer), MapperDriverSTRUCT.DriverSize);

		pe::ResolveImports(driverBase);

		const auto dosHeaders = reinterpret_cast<PIMAGE_DOS_HEADER>(driverBase);
		const auto ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(driverBase + dosHeaders->e_lfanew);

		const PIMAGE_SECTION_HEADER currentImageSection = IMAGE_FIRST_SECTION(ntHeaders);

		// Allocate Memory for Mapped Driver w/o HEADERS Size - PAGE_SIZE (Mapping Without PE Header (First Page))
		const auto driverAllocationBase = reinterpret_cast<uintptr_t>(ExAllocatePool(NonPagedPool, ntHeaders->OptionalHeader.SizeOfImage)) - PAGE_SIZE;
		if (!driverAllocationBase)
		{
			ExFreePool(reinterpret_cast<void*>(driverBase));
			logs::write_log(xor("[?] driverAllocationBase for mapping driver failed...\n"));
			Status = STATUS_UNSUCCESSFUL;			
			goto end_mapper;
		}

		//Memory::cleanBigPoolAllocation(driverAllocationBase + PAGE_SIZE);

		for (auto i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i)
		{
			auto sectionAddress = reinterpret_cast<void*>(driverAllocationBase + currentImageSection[i].VirtualAddress);
			memcpy(sectionAddress, reinterpret_cast<void*>(driverBase + currentImageSection[i].PointerToRawData), currentImageSection[i].SizeOfRawData);
		}

		pe::ResolveRelocations(driverBase, driverAllocationBase, driverAllocationBase - ntHeaders->OptionalHeader.ImageBase);

		ExFreePool(reinterpret_cast<void*>(driverBase));

		struct EntryInitialize
		{
			uintptr_t mappedImageBase{};
			size_t mappedImageSize{};
		};


		using EntryFuncCall = NTSTATUS(__stdcall*) (EntryInitialize*, void*);

		const auto entryParams = reinterpret_cast<EntryInitialize*>(ExAllocatePool(NonPagedPool, sizeof(EntryInitialize)));
		if (!entryParams)
		{
			Status = STATUS_UNSUCCESSFUL;			
		}

		entryParams->mappedImageBase = driverAllocationBase;
		entryParams->mappedImageSize = ntHeaders->OptionalHeader.SizeOfImage;

		EntryFuncCall mappedEntryPoint = reinterpret_cast<EntryFuncCall>(driverAllocationBase + ntHeaders->OptionalHeader.AddressOfEntryPoint);

		Status = mappedEntryPoint(entryParams, NULL);

		MapperDriverSTRUCT.mapped_address = driverAllocationBase;
	}

	end_mapper:

	KeFlushIoBuffers(Irp->MdlAddress, TRUE, FALSE);
	Status = Status;
	BytesIO = 0;
	}
	else if (ControlCode == IO_GETASYNCKEYSTATE_REQUEST)
	{
		PKERNEL_GETASYNCKEYSTATE_REQUEST input = (PKERNEL_GETASYNCKEYSTATE_REQUEST)Irp->AssociatedIrp.SystemBuffer;
		
		input->out = GetAsyncKeyState(input->ProcessID, input->Key);

		Status = STATUS_SUCCESS;
		BytesIO = sizeof(KERNEL_GETASYNCKEYSTATE_REQUEST);
	}
	//
	else
	{
		Status = STATUS_INVALID_PARAMETER;
		BytesIO = 0;
	}

	Irp->IoStatus.Status = Status;
	Irp->IoStatus.Information = BytesIO;
	
	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	//logs::write_log("[?] status: %X\n", Irp->IoStatus.Status);

	return Status;
}


