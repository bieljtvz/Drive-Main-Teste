namespace ioctl_cfg
{
	HANDLE hDriver = INVALID_HANDLE_VALUE;
	DWORD target_process = NULL;
}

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

//Init Structs//

#pragma region struct_ioctl

typedef CCHAR KPROCESSOR_MODE;

typedef struct _KERNEL_GETMODULEBASE_REQUEST
{
	ULONG ProcessId;
	WCHAR name[260];
	DWORD_PTR BaseAddress;
	DWORD Size;
} KERNEL_GETMODULEBASE_REQUEST, * PKERNEL_GETMODULEBASE_REQUEST;

typedef struct _KERNEL_PROTECT_REQUEST
{
	ULONG ProcessId;
	DWORD_PTR Address;
	DWORD Size;
	ULONG NewProtect;
	ULONG OldProtect;
} KERNEL_PROTECT_REQUEST, * PKERNEL_PROTECT_REQUEST;

typedef struct _KERNEL_FREEMEMORY_REQUEST
{
#ifdef _WIN64
	ULONG ProcessId;
	PVOID Address;
	SIZE_T Size;
	ULONG Type;
#else
	ULONG ProcessId;
	DWORD unk;
	PVOID Address;
	DWORD unk1;
	SIZE_T Size;
	DWORD unk2;
	ULONG Type;
#endif

} KERNEL_FREEMEMORY_REQUEST, * PKERNEL_FREEMEMORY_REQUEST;

typedef struct _KERNEL_MOUSEMOVE_REQUEST
{
	int mode;
	int pos_x;
	int pos_y;
	unsigned char button_flags;

} KERNEL_MOUSEMOVE_REQUEST, * PKERNEL_MOUSEMOVE_REQUEST;

typedef struct _KERNEL_ALLOC_REQUEST
{
#ifdef _WIN64
	ULONG ProcessId;
	SIZE_T Size;
	ULONG AllocationType;
	ULONG Protection;
	PVOID Response;
#else
	ULONG ProcessId;
	SIZE_T Size;
	ULONG AllocationType;
	DWORD unk2;
	ULONG Protection;
	//DWORD unk3;
	PVOID Response;
#endif
} KERNEL_ALLOC_REQUEST, * PKERNEL_ALLOC_REQUEST;

typedef struct _KERNEL_CREATETHREAD_REQUEST
{
	ULONG ProcessId;
	PVOID StartAddress;
	PVOID StartParam;
} KERNEL_CREATETHREAD_REQUEST, * PKERNEL_CREATETHREAD_REQUEST;

typedef struct _KERNEL_DLLPROTECT_REQUEST
{
	PVOID  BaseAddress;
	DWORD   Size;
	PVOID FakeAdr;
} KERNEL_DLLPROTECT_REQUEST, * PKERNEL_DLLPROTECT_REQUEST;

typedef struct _KERNEL_ENABLEHPV_REQUEST
{
	int  status;
} KERNEL_ENABLEHPV_REQUEST, * PKERNEL_ENABLEHPV_REQUEST;

typedef struct _HIDE_VAD
{
	ULONGLONG base;
	ULONGLONG size;
	ULONG pid;
} HIDE_VAD, * PHIDE_VAD;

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

typedef struct _KERNEL_SETPSPENABLE_REQUEST
{
	BOOL EnableThread;
	BOOL EnableImage;
	BOOL EnableProcess;
} KERNEL_SETPSPENABLE_REQUEST, * PKERNEL_SETPSPENABLE_REQUEST;

typedef struct _KERNEL_CALLBACK_REQUEST
{
	int status; // 0 = Nothing // 1 = DisableCallback // 2 = RestoreCallBack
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

enum type_pte
{
	give_page_excecute_permisions = 1,
	give_page_write_permisions = 2,
	give_page_user_supervisor_permissions = 3,
	remove_page_excecute_permisions = 4,
	remove_page_write_permisions = 5,
	remove_page_user_supervisor_permissions = 6
};

typedef struct _KERNEL_READ_REQUEST
{
	ULONG ProcessId;
	DWORD_PTR Address;
	LPVOID Response;
	ULONG Size;

} KERNEL_READ_REQUEST, * PKERNEL_READ_REQUEST;

typedef struct _KERNEL_READ_TRANSLATION_REQUEST
{
	//mode -> 0==read, 1==write
	int PID;
	int mode;
	void* Addr;
	void* Value;
	int Bytes;
} KERNEL_READ_TRANSLATION_REQUEST, * PKERNEL_READ_TRANSLATION_REQUEST;

typedef struct _KERNEL_GETASYNCKEYSTATE_REQUEST
{
	DWORD ProcessID;
	ULONG Key;
	SHORT out;
} KERNEL_GETASYNCKEYSTATE_REQUEST, * PKERNEL_GETASYNCKEYSTATE_REQUEST;

#pragma endregion

//End of structs//


bool ModuleBaseInfo(ULONG ProcessId, const std::string& module_name, PDWORD_PTR BaseAddress, PDWORD Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_GETMODULEBASE_REQUEST  GetModuleBaseRequest;
	GetModuleBaseRequest.ProcessId = ProcessId;

	std::wstring wstr{ std::wstring(module_name.begin(), module_name.end()) };
	memset(GetModuleBaseRequest.name, 0, sizeof(WCHAR) * 260);
	wcscpy(GetModuleBaseRequest.name, wstr.c_str());

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_GETMODULE_REQUEST, &GetModuleBaseRequest, sizeof(GetModuleBaseRequest), &GetModuleBaseRequest, sizeof(GetModuleBaseRequest), 0, 0))
	{
		*BaseAddress = GetModuleBaseRequest.BaseAddress;
		*Size = GetModuleBaseRequest.Size;
		return true;
	}
	else
		return false;

}

SHORT KMGetAsyncKeyState(DWORD Key)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	static DWORD winLogonID = NULL;
	
	if(!winLogonID)
		winLogonID = process::get_pid_by_name("winlogon.exe");

	if (!winLogonID)
		return 0;

	
	KERNEL_GETASYNCKEYSTATE_REQUEST  Input;;
	Input.Key = Key;
	Input.ProcessID = winLogonID;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_GETASYNCKEYSTATE_REQUEST, &Input, sizeof(Input), &Input, sizeof(Input), 0, (LPOVERLAPPED)NULL))
	{
		
		return Input.out;
	}	
}

bool ProtectVirtualMemory(ULONG ProcessId, DWORD_PTR Address, ULONG NewProtect, SIZE_T Size, PULONG OldProtect)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_PROTECT_REQUEST  AllocProtect;
	AllocProtect.ProcessId = ProcessId;
	AllocProtect.Address = Address;
	AllocProtect.NewProtect = NewProtect;
	AllocProtect.OldProtect = NewProtect;
	AllocProtect.Size = Size;


	if (DeviceIoControl(ioctl_cfg::hDriver, IO_PROTECT_REQUEST, &AllocProtect, sizeof(AllocProtect), &AllocProtect, sizeof(AllocProtect), 0, (LPOVERLAPPED)NULL))
	{
		*OldProtect = (DWORD_PTR)AllocProtect.OldProtect;
		//printf("[+] Sucess protect:\n");
		return true;
	}
	else
	{
		//printf("[+] failed protect:\n");
		return false;
	}
}

bool WriteVirtualMemory(ULONG ProcessId, LPVOID WriteAddress, LPVOID WriteValue, SIZE_T WriteSize)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	struct Rpmdata
	{
		HANDLE pid;
		PVOID SourceAddress;
		PVOID TargetAddress;
		SIZE_T Size;
	} rpm;
	
	rpm.pid = (HANDLE)ProcessId;
	rpm.SourceAddress = (PVOID)WriteAddress;
	rpm.TargetAddress = WriteValue;
	rpm.Size = WriteSize;

	//HANDLE hDevice = INVALID_HANDLE_VALUE;
	BOOL bResult = FALSE;
	DWORD junk = 0;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_WRITE_REQUEST, &rpm, sizeof(rpm), WriteValue, WriteSize, &junk, (LPOVERLAPPED)NULL))
		return 1;
	else
		return 0;
}

bool WritePhysMemory(ULONG ProcessId, LPVOID ReadAddress, LPVOID lpBuffer, SIZE_T Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return false;

	KERNEL_READ_TRANSLATION_REQUEST ReadRequest;
	ZeroMemory(&ReadRequest, sizeof(ReadRequest));
	ReadRequest.PID = ProcessId;
	ReadRequest.mode = 1;
	ReadRequest.Addr = ReadAddress;
	ReadRequest.Value = lpBuffer;
	ReadRequest.Bytes = Size;

	HANDLE hDevice = INVALID_HANDLE_VALUE;
	BOOL bResult = FALSE;
	DWORD junk = 0;

	// send code to our driver with the arguments
	bool result = DeviceIoControl(ioctl_cfg::hDriver, IO_READ_WRITE_BY_TRASNLATION_REQUEST, &ReadRequest, sizeof(ReadRequest), &ReadRequest, sizeof(ReadRequest), &junk, 0);
	return result;
}

bool ReadKMMemory(LPVOID ReadAddress, LPVOID lpBuffer, SIZE_T Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	struct Rpmdata
	{
		HANDLE pid;
		PVOID SourceAddress;
		PVOID TargetAddress;
		SIZE_T Size;
	} rpm;

	rpm.pid = NULL;
	rpm.SourceAddress = (PVOID)ReadAddress;
	rpm.TargetAddress = lpBuffer;
	rpm.Size = Size;

	HANDLE hDevice = INVALID_HANDLE_VALUE;
	BOOL bResult = FALSE;
	DWORD junk = 0;

	// send code to our driver with the arguments
	bool result = DeviceIoControl(ioctl_cfg::hDriver, IO_READKM_REQUEST, &rpm, sizeof(rpm), lpBuffer, Size, &junk, (LPOVERLAPPED)NULL);
	return result;

}

bool ReadVirtualMemory(ULONG ProcessId, LPVOID ReadAddress, LPVOID lpBuffer, SIZE_T Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return true;

	struct Rpmdata
	{
		HANDLE pid;
		PVOID SourceAddress;
		PVOID TargetAddress;
		SIZE_T Size;
	} rpm;

	rpm.pid = (HANDLE)ProcessId;
	rpm.SourceAddress = (PVOID)ReadAddress;
	rpm.TargetAddress = lpBuffer;
	rpm.Size = Size;
	HANDLE hDevice = INVALID_HANDLE_VALUE;
	BOOL bResult = FALSE;
	DWORD junk = 0;

	// send code to our driver with the arguments
	bool result = DeviceIoControl(ioctl_cfg::hDriver, IO_READ_REQUEST, &rpm, sizeof(rpm), lpBuffer, Size, &junk, (LPOVERLAPPED)NULL);
	return result;

}

bool ReadPhysMemory(ULONG ProcessId, LPVOID ReadAddress, LPVOID lpBuffer, SIZE_T Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return false;

	KERNEL_READ_TRANSLATION_REQUEST ReadRequest;
	ZeroMemory(&ReadRequest, sizeof(ReadRequest));
	ReadRequest.PID = ProcessId;
	ReadRequest.mode = 0;
	ReadRequest.Addr = ReadAddress;
	ReadRequest.Value = lpBuffer;
	ReadRequest.Bytes = Size;

	HANDLE hDevice = INVALID_HANDLE_VALUE;
	BOOL bResult = FALSE;
	DWORD junk = 0;

	// send code to our driver with the arguments
	bool result = DeviceIoControl(ioctl_cfg::hDriver, IO_READ_WRITE_BY_TRASNLATION_REQUEST, &ReadRequest, sizeof(ReadRequest), &ReadRequest, sizeof(ReadRequest), &junk, 0);

	//printf("[?] %i %p %p %i (%X - %i)\n", ProcessId, ReadAddress, lpBuffer, Size, GetLastError(), result);

	return result;
}

bool ReadVirtualMemoryBuffered(ULONG ProcessId, DWORD_PTR ReadAddress, PVOID lpBuffer, ULONG Size)
{

	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return false;
	
	DWORD junk = 0;
	DWORD Return, Bytes;
	KERNEL_READ_REQUEST ReadRequest;

	ReadRequest.ProcessId = ProcessId;
	ReadRequest.Address = ReadAddress;
	ReadRequest.Response = lpBuffer;
	ReadRequest.Size = Size;

	// send code to our driver with the arguments
	if (DeviceIoControl(ioctl_cfg::hDriver, IO_READ_BUFFERED_REQUEST, &ReadRequest, sizeof(ReadRequest), &ReadRequest, sizeof(ReadRequest), &junk, 0))			
		return true;	

	return false;
	
}


LPVOID AllocVirtualMemory(ULONG ProcessId, ULONG Protection, ULONG AllocationType, SIZE_T Size)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_ALLOC_REQUEST  AllocInput;

	AllocInput.ProcessId = ProcessId;
	AllocInput.Size = Size;
	AllocInput.Protection = Protection;
	AllocInput.AllocationType = AllocationType;
	AllocInput.Response = 0x0;

	DWORD Return;
	OVERLAPPED Overlap;
	if (DeviceIoControl(ioctl_cfg::hDriver, IO_ALLOC_REQUEST, &AllocInput, sizeof(AllocInput), &AllocInput, sizeof(AllocInput), &Return, 0))
		return AllocInput.Response;
	else
		return 0x0;


}

bool CreateVirtualThread(ULONG ProcessID, PVOID StartAddress, PVOID StartParam)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_CREATETHREAD_REQUEST  CreateThreadInput;
	CreateThreadInput.ProcessId = ProcessID;
	CreateThreadInput.StartAddress = StartAddress;
	CreateThreadInput.StartParam = StartParam;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_CREATETHREAD_REQUEST, &CreateThreadInput, sizeof(CreateThreadInput), &CreateThreadInput, sizeof(CreateThreadInput), 0, 0))
		return 1;
	else
		return 0;

}

bool FreeVirtualMemory(ULONG ProcessID, PVOID Address, SIZE_T Size, ULONG Type)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_FREEMEMORY_REQUEST  FreeMemoryInput;

	FreeMemoryInput.ProcessId = ProcessID;
	FreeMemoryInput.Address = Address;
	FreeMemoryInput.Size = Size;
	FreeMemoryInput.Type = Type;


	DWORD Return;
	if (DeviceIoControl(ioctl_cfg::hDriver, IO_FREEMEMORY_REQUEST, &FreeMemoryInput, sizeof(FreeMemoryInput), &FreeMemoryInput, sizeof(FreeMemoryInput), &Return, 0))
		return 1;
	else
		return 0;
}

bool KernelSetCursorPos(INT POSX, INT POSY)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_MOUSEMOVE_REQUEST  MouseMove;

	MouseMove.mode = 1;
	MouseMove.pos_x = POSX; 
	MouseMove.pos_y = POSY;


	DWORD Return;
	if (DeviceIoControl(ioctl_cfg::hDriver, IO_MOUSEMOVE_REQUEST, &MouseMove, sizeof(MouseMove), &MouseMove, sizeof(MouseMove), &Return, 0))
		return 1;
	else
		return 0;
}

bool KernelMouseInput(INT POSX, INT POSY, unsigned char button_flags)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_MOUSEMOVE_REQUEST  MouseMove;

	MouseMove.mode = 2;
	MouseMove.pos_x = POSX;
	MouseMove.pos_y = POSY;
	MouseMove.button_flags = button_flags;

	DWORD Return;
	if (DeviceIoControl(ioctl_cfg::hDriver, IO_MOUSEMOVE_REQUEST, &MouseMove, sizeof(MouseMove), &MouseMove, sizeof(MouseMove), &Return, 0))
		return 1;
	else
		return 0;
}

void change_protect_window_ex(HWND window_handle, uint32_t value)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return;

	typedef struct _change_protect_window
	{
		int value;
		INT64 window_handle;
	} change_protect_window, * pchange_protect_window;

	change_protect_window req = { 0 };

	req.window_handle = reinterpret_cast<uint64_t>(window_handle);
	req.value = value;

	DWORD junk = 0;

	const auto ret = DeviceIoControl(ioctl_cfg::hDriver, IO_HIDEWINDOW_REQUEST, &req, sizeof(req), &req, sizeof(req), &junk, (LPOVERLAPPED)NULL);

}

bool CallBackManipuate(int status, const char* altitude)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_CALLBACK_REQUEST  CallbackInpuut;
	CallbackInpuut.status = status;
	strcpy(CallbackInpuut.altitude, altitude);

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_CALLBACK_REQUEST, &CallbackInpuut, sizeof(CallbackInpuut), &CallbackInpuut, sizeof(CallbackInpuut), 0, (LPOVERLAPPED)NULL))
		return true;
	else
		return false;

}

bool DriverSuspendThread(DWORD ThreadID)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;	

	typedef struct _KERNEL_SUSPENDTHREAD_REQUEST
	{
		ULONG ThreadId;
		DWORD Result;
	} KERNEL_SUSPENDTHREAD_REQUEST, * PKERNEL_SUSPENDTHREAD_REQUEST;

	KERNEL_SUSPENDTHREAD_REQUEST SuspenInput;
	SuspenInput.Result = 255;
	SuspenInput.ThreadId = ThreadID;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_SUSPENDTHREAD_REQUEST, &SuspenInput, sizeof(SuspenInput), &SuspenInput, sizeof(SuspenInput), 0, (LPOVERLAPPED)NULL))
	{
		if (SuspenInput.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO SUSPEND THREAD %X\n", SuspenInput.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call SuspendThread\n");
		return false;
	}

}

bool DriverResumeThread(DWORD ThreadID)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;	

	typedef struct _KERNEL_RESUMETHREAD_REQUEST
	{
		ULONG ThreadId;
		DWORD Result;
	} KERNEL_RESUMETHREAD_REQUEST, * PKERNEL_RESUMETHREAD_REQUEST;

	KERNEL_RESUMETHREAD_REQUEST ResumeInput;
	ResumeInput.Result = 255;
	ResumeInput.ThreadId = ThreadID;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_RESUMETHREAD_REQUEST, &ResumeInput, sizeof(ResumeInput), &ResumeInput, sizeof(ResumeInput), 0, (LPOVERLAPPED)NULL))
	{
		if (ResumeInput.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO RESUME THREAD %X\n", ResumeInput.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call SuspendThread\n");
		return false;
	}

}

bool DriverSetThreadContext(DWORD ThreadID, PCONTEXT ctx, KPROCESSOR_MODE PreviousMode)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	typedef struct _KERNEL_SETTHREADCONTEXT_REQUEST
	{
		ULONG ThreadId;
		PCONTEXT ctx;
		KPROCESSOR_MODE PreviousMode;
		DWORD Result;
	} KERNEL_SETTHREADCONTEXT_REQUEST, * PKERNEL_SETTHREADCONTEXT_REQUEST;

	KERNEL_SETTHREADCONTEXT_REQUEST SetThreadInput;
	SetThreadInput.Result = 255;
	SetThreadInput.ThreadId = ThreadID;
	SetThreadInput.ctx = ctx;
	SetThreadInput.PreviousMode = PreviousMode;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_SETTHREADCONTEXT_REQUEST, &SetThreadInput, sizeof(SetThreadInput), &SetThreadInput, sizeof(SetThreadInput), 0, (LPOVERLAPPED)NULL))
	{
		if (SetThreadInput.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO IO_SETTHREADCONTEXT_REQUEST THREAD %X\n", SetThreadInput.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call SuspendThread\n");
		return false;
	}

}

bool DriverGetThreadContext(DWORD ThreadID, PCONTEXT ctx, KPROCESSOR_MODE PreviousMode)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;


	typedef struct _KERNEL_GETTHREADCONTEXT_REQUEST
	{
		ULONG ThreadId;
		PCONTEXT ctx;
		KPROCESSOR_MODE PreviousMode;
		DWORD Result;
	} KERNEL_GETTHREADCONTEXT_REQUEST, * PKERNEL_GETTHREADCONTEXT_REQUEST;

	KERNEL_GETTHREADCONTEXT_REQUEST GetThreadInput;
	GetThreadInput.Result = 255;
	GetThreadInput.ThreadId = ThreadID;
	GetThreadInput.ctx = ctx;
	GetThreadInput.PreviousMode = PreviousMode;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_GETTHREADCONTEXT_REQUEST, &GetThreadInput, sizeof(GetThreadInput), &GetThreadInput, sizeof(GetThreadInput), 0, (LPOVERLAPPED)NULL))
	{
		if (GetThreadInput.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO IO_GETTHREADCONTEXT_REQUEST THREAD %X\n", GetThreadInput.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call GetThreadContext\n");
		return false;
	}

}

bool DriverWOW64GetThreadContext(DWORD ThreadID, PWOW64_CONTEXT ctx, KPROCESSOR_MODE PreviousMode)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;	

	typedef struct _KERNEL_WOW64THREAD_REQUEST
	{
		ULONG ThreadId;
		bool MODE; //0 GetWOW64 | 1 SetWOW64
		PVOID Context;
		ULONG ContextLength;
		KPROCESSOR_MODE PreviousMode;
		DWORD Result;

	} KERNEL_WOW64THREAD_REQUEST, * PKERNEL_WOW64THREAD_REQUEST;

	KERNEL_WOW64THREAD_REQUEST Wow64GetThreadContext;
	Wow64GetThreadContext.ThreadId = ThreadID;
	Wow64GetThreadContext.Context = ctx;
	Wow64GetThreadContext.ContextLength = sizeof(WOW64_CONTEXT);
	Wow64GetThreadContext.MODE = 0; // GetWOW64
	Wow64GetThreadContext.PreviousMode = PreviousMode;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_WOW64THREAD_REQUEST, &Wow64GetThreadContext, sizeof(Wow64GetThreadContext), &Wow64GetThreadContext, sizeof(Wow64GetThreadContext), 0, (LPOVERLAPPED)NULL))
	{
		if (Wow64GetThreadContext.Result != 0)
		{
			//printf(xor("[-] STATUS NOT SUCCESS TO IO_WOW64THREAD_REQUEST THREAD %X\n"), Wow64GetThreadContext.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf(xor("[-] Failed to call GetThreadContext\n"));
		return false;
	}

}

bool DriverWOW64SetThreadContext(DWORD ThreadID, PWOW64_CONTEXT ctx, KPROCESSOR_MODE PreviousMode)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;	


	typedef struct _KERNEL_WOW64THREAD_REQUEST
	{
		ULONG ThreadId;
		bool MODE; //0 GetWOW64 | 1 SetWOW64
		PVOID Context;
		ULONG ContextLength;
		KPROCESSOR_MODE PreviousMode;
		DWORD Result;

	} KERNEL_WOW64THREAD_REQUEST, * PKERNEL_WOW64THREAD_REQUEST;

	KERNEL_WOW64THREAD_REQUEST Wow64SetThreadContext;
	Wow64SetThreadContext.ThreadId = ThreadID;
	Wow64SetThreadContext.Context = ctx;
	Wow64SetThreadContext.ContextLength = sizeof(WOW64_CONTEXT);
	Wow64SetThreadContext.MODE = 1; // SetWOW64
	Wow64SetThreadContext.PreviousMode = PreviousMode;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_WOW64THREAD_REQUEST, &Wow64SetThreadContext, sizeof(Wow64SetThreadContext), &Wow64SetThreadContext, sizeof(Wow64SetThreadContext), 0, (LPOVERLAPPED)NULL))
	{
		if (Wow64SetThreadContext.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO IO_SETWOW64THREAD_REQUEST THREAD %X\n", Wow64SetThreadContext.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call SetThreadContext\n");
		return false;
	}

}

bool set_pte_mode(DWORD ProcessID, DWORD_PTR Address, type_pte pte_type)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	typedef struct _KERNEL_PTE_REQUEST
	{
		DWORD PID;
		DWORD_PTR Address;
		type_pte pte_type;
		DWORD Result;
	} KERNEL_PTE_REQUEST, * PKERNEL_PTE_REQUEST;

	KERNEL_PTE_REQUEST pte_input_usermode;
	pte_input_usermode.PID = ProcessID;
	pte_input_usermode.Address = Address;
	pte_input_usermode.pte_type = pte_type;

	if (DeviceIoControl(ioctl_cfg::hDriver, IO_PTE_REQUEST, &pte_input_usermode, sizeof(pte_input_usermode), &pte_input_usermode, sizeof(pte_input_usermode), 0, (LPOVERLAPPED)NULL))
	{
		if (pte_input_usermode.Result != 0)
		{
			//printf("[-] STATUS NOT SUCCESS TO IO_PTE_REQUEST THREAD %X\n", pte_input_usermode.Result);
			return false;
		}

		return true;
	}
	else
	{
		//printf("[+] Failed to call pte_input_usermode\n");
		return false;
	}

}

bool spoofer_window(INT64 window_handle, PDWORD64 out_current_handle, PDWORD64 out_netx_handle, PDWORD64 out_prev_handle)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_SPOOFERWINDOW_REQUEST spoofer_window_usermode;
	spoofer_window_usermode.is_spoofing = true;
	spoofer_window_usermode.user_window_handle = window_handle;


	if (!DeviceIoControl(ioctl_cfg::hDriver, IO_SPOOFERWINDOW_REQUEST, &spoofer_window_usermode, sizeof(spoofer_window_usermode), &spoofer_window_usermode, sizeof(spoofer_window_usermode), 0, (LPOVERLAPPED)NULL))
	{
		//printf("[-] spoofer windows failed...\n");
		return false;
	}
	//printf("[+] current windows: %p\n", spoofer_window_usermode.kernel_current_window_handle);
	//printf("[+] next windows: %p\n", spoofer_window_usermode.kernel_next_window_handle);
	//printf("[+] prev windows: %p\n", spoofer_window_usermode.kernel_prev_window_handle);

	if (!out_current_handle || !out_netx_handle || !out_prev_handle)
		return false;

	if (spoofer_window_usermode.kernel_current_window_handle && spoofer_window_usermode.kernel_next_window_handle && spoofer_window_usermode.kernel_prev_window_handle)
	{
		*out_current_handle = spoofer_window_usermode.kernel_current_window_handle;
		*out_netx_handle = spoofer_window_usermode.kernel_next_window_handle;
		*out_prev_handle = spoofer_window_usermode.kernel_prev_window_handle;
		return true;
	}
	else
		return false;
}

bool restore_spoofer_window(DWORD64 current_handle, DWORD64 netx_handle, DWORD64 prev_handle)
{
	if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		return 0;

	KERNEL_SPOOFERWINDOW_REQUEST spoofer_window_usermode;
	spoofer_window_usermode.is_spoofing = false;
	spoofer_window_usermode.kernel_current_window_handle = current_handle;
	spoofer_window_usermode.kernel_next_window_handle = netx_handle;
	spoofer_window_usermode.kernel_prev_window_handle = prev_handle;

	if (!DeviceIoControl(ioctl_cfg::hDriver, IO_SPOOFERWINDOW_REQUEST, &spoofer_window_usermode, sizeof(spoofer_window_usermode), &spoofer_window_usermode, sizeof(spoofer_window_usermode), 0, (LPOVERLAPPED)NULL))
		return false;
	else
		return true;

}

bool attach_to_process(DWORD process_id)
{
	ioctl_cfg::target_process = process_id;
	return true;
}



