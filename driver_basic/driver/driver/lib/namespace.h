typedef struct _change_protect_window
{
	int value;
	INT64 window_handle;
} change_protect_window, * pchange_protect_window;

namespace lib_cfg
{	
	ULONG uTag = '1gaT';
	RTL_OSVERSIONINFOW WindowsVersion{ };
	DWORD process_id_to_protect = NULL;

	bool OBRegisterCallbackEnabled = false;
	PVOID ObRegisterHandle = NULL;
	WCHAR OBCallbackAltitude[7] = L"787";

	LONG kernel_process_id = NULL;
	LONGLONG kernel_dirbase = NULL;
}

namespace logs
{
	NTSTATUS RDrvOpenFile(__in LPCWSTR FilePath, __in BOOLEAN Write, __in BOOLEAN Append, __out PHANDLE Handle);
	NTSTATUS write_log(__in LPCSTR Format, __in_opt ...);
}

namespace memory
{
	NTSTATUS BasicReadVirtualMemory(HANDLE PID, PVOID SourceAddress, PVOID TargetAddress, SIZE_T Size);
	NTSTATUS BasicWriteVirtualMemory(HANDLE PID, PVOID SourceAddress, PVOID TargetAddress, SIZE_T Size);
	PVOID BasicAllocVirtualMemory(HANDLE PID, ULONG AllocType, ULONG Protection, SIZE_T Size);
	NTSTATUS BasicProtectVirtualMemory(HANDLE PID, PVOID Address, SIZE_T Size, ULONG NewProtection, PULONG OldProtect);
	NTSTATUS BasicFreeVirtualMemory(HANDLE PID, PVOID Address, SIZE_T Size, ULONG FreeType);

	NTSTATUS ReadPhysMemory(PEPROCESS process, PVOID address, PVOID buffer, SIZE_T size, SIZE_T* read); //This is not for kernel memory
	NTSTATUS WritePhysMemory(PEPROCESS process, PVOID address, PVOID buffer, SIZE_T size, SIZE_T* written );//This is not for kernel memory

	uintptr_t find_pattern(const uintptr_t base, const size_t size, const char* bmask, const char* szmask);
	uintptr_t find_pattern_by_section(const wchar_t* szmodule, const char* szsection, const char* bmask, const char* szmask);

	bool WriteToReadOnlyMemory(void* address, void* buffer, size_t size); 

	BOOL SafeReadKrnlAddr1(PVOID TargetAddress, PVOID AllocatedBuffer, ULONG LengthYouWantToRead);
	NTSTATUS SafeReadKrnlAddr2(PVOID TargetAddress, PVOID AllocatedBuffer, ULONG LengthYouWantToRead);

	void write_protect_off();
	void write_protect_on();
	
}

namespace utils
{
	NTSTATUS Sleep_KM(int ms);

	ULONG rand(ULONG min, ULONG max);

	NTSTATUS StartSetupWindowsVersion(RTL_OSVERSIONINFOW* WindowsVersion);
	PVOID GetKernelBase(OUT PULONG pSize);
	NTSTATUS HookKernelFunctionWithoutRet(LPVOID function_to_hook, void* address_hook);

	NTSTATUS hook_tencent_ObRegisterCallbacks();

	ULONG GetRandomValue(int value_betwen);

	INT64 change_window_tree_protection(pchange_protect_window req);

	DWORD GetUserDirectoryTableBaseOffset();
	ULONG_PTR GetProcessDirectoryBase(PEPROCESS targetprocess);
	
	PKLDR_DATA_TABLE_ENTRY get_ldr_data_by_name(const wchar_t* szmodule);

	BOOL SetCursorPos(INT POSX, INT POSY);
}

namespace object
{
	NTSTATUS GetDrvObjectByName(const char* pszDrvName, PDRIVER_OBJECT* pDrvObject);
	DRIVER_OBJECT* ReferenceDriverObjectByName(UNICODE_STRING* DriverObjectName);
}

namespace modules
{
	PVOID UtlpRvaToVa(_In_ PVOID Module, _In_ ULONG Rva);
	PVOID UtlpGetModuleBaseWow64(_In_ PEPROCESS Process, _In_ PUNICODE_STRING ModuleName, PDWORD Size);
	PVOID UtlpGetModuleBaseNative(_In_ PEPROCESS Process, _In_ PUNICODE_STRING ModuleName, PDWORD Size);
	PVOID UtlpGetModuleExport(_In_ PVOID Module, _In_ PCHAR ExportName);
	PVOID UtlGetModuleBase(_In_ PEPROCESS hProcess, _In_ PUNICODE_STRING ModuleName, _In_ BOOLEAN IsWow64, PDWORD Size);

	PVOID GetDriverBase(LPCSTR module_name, PULONG Size);

	PVOID GetSystemModuleExport(LPCSTR ModName, LPCSTR RoutineName);
	PVOID GetKernelExport(PCWSTR RoutineName);
	NTSTATUS GetKernelModuleByName(const char* moduleName, uintptr_t* moduleStart, size_t* moduleSize);
}

namespace threads
{
	NTSTATUS CreateUsermodeThread(HANDLE PID, PVOID StartAddress, PVOID StartParamte);

	NTSTATUS SuspendThread(HANDLE ThreadTID);
	NTSTATUS ResumeThread(HANDLE ThreadID);

	NTSTATUS SetContextThread(HANDLE ThreadID, PCONTEXT ctx, IN KPROCESSOR_MODE PreviousMode);
	NTSTATUS GetContextThread(HANDLE ThreadID, PCONTEXT ctx, IN KPROCESSOR_MODE PreviousMode);

	NTSTATUS GetWOW64ThreadContext(HANDLE ThreadID, PVOID Context, ULONG ContextLenght, KPROCESSOR_MODE Mode);
	NTSTATUS SetWOW64ThreadContext(HANDLE ThreadID, PVOID Context, ULONG ContextLenght, KPROCESSOR_MODE Mode);


}

namespace callbacks
{
	OB_PREOP_CALLBACK_STATUS OBRegisterCallback(PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION OperationInformation);
	NTSTATUS SetRegisterOBCallback();
}

namespace process
{
	DWORD get_process_id_by_name(PCWSTR ProcessName);
}

namespace pe
{
	void ResolveRelocations(uintptr_t imageBase, uintptr_t newBase, uintptr_t delta);
	BOOLEAN ResolveImports(uintptr_t imageBase);
	PIMAGE_SECTION_HEADER get_section_header(const uintptr_t image_base, const char* section_name);
	PVOID get_section_address(PVOID driverBase, const char* sectionName, PDWORD Size);
}

#define SETBIT(X,Y)     X|=(1ULL<<(Y))
#define UNSETBIT(X,Y)   X&=(~(1ULL<<(Y)))
#define to_rva(address, offset) address + (int)((*(int*)(address + offset) + offset) + sizeof(int))