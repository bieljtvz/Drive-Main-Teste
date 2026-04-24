#define USE_DEV 1
#define USE_XOR 1

#include "main.h"

void DriverUnload(PDRIVER_OBJECT DriverObject)
{
	stop_comunication((dv_comunication)driver_main::driver_comunication);
}

VOID ThreadTeste()
{
	logs::write_log("[?] thread teste %i\n", PsGetCurrentThreadId());

	CID_TABLE_HIDDEN_THREAD Entry = { 0 };
	HideThreadPspCidTable(PsGetCurrentThreadId(), &Entry);

	while (1)
	{
		logs::write_log("[?] thread teste %i\n", PsGetCurrentThreadId());
		logs::write_log("[?] running...\n");
		utils::Sleep_KM(2000);
	}
}

EXTERN_C NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	UNREFERENCED_PARAMETER(RegistryPath);
	UNREFERENCED_PARAMETER(DriverObject);

	//teste de input de comunicação //remover depois

#if USE_DEV
	driver_main::driver_comunication = dv_comunication::basic_beep_hijack_ioctl;
	//driver_main::driver_comunication = dv_comunication::basic_beep_hijack_hook;
	//driver_main::driver_comunication = dv_comunication::basic_beep_hijack_hook_changing_pte;
	//
#else
	//driver_main::driver_comunication = dv_comunication::basic_beep_hijack_hook_changing_pte;
	driver_main::driver_comunication = dv_comunication::basic_beep_hijack_ioctl;
#endif


	if (utils::StartSetupWindowsVersion(&driver_main::cfg::WindowsVersion) != STATUS_SUCCESS)
	{
#if USE_DEV
		logs::write_log(xor("[?] StartSetupWindowsVersion failed\n"));
#endif
		return STATUS_UNSUCCESSFUL;
	}

	//pass it to lib windows verison
	memset(&lib_cfg::WindowsVersion, 0, sizeof(RTL_OSVERSIONINFOW));
	memcpy(&lib_cfg::WindowsVersion, &driver_main::cfg::WindowsVersion, sizeof(RTL_OSVERSIONINFOW));

	lib_cfg::kernel_process_id = process::get_process_id_by_name(L"System");
	if (!lib_cfg::kernel_process_id)
	{

#if USE_DEV
		logs::write_log(xor ("[?] failed to get System process id\n"));
#endif

		return STATUS_UNSUCCESSFUL;
	}

	PEPROCESS proc;
	auto status = PsLookupProcessByProcessId((HANDLE)lib_cfg::kernel_process_id, &proc);
	if (NT_SUCCESS(status))
	{
		ULONG64 dirbase = PsGetDirbase(proc);
		ObDereferenceObject(proc);
		lib_cfg::kernel_dirbase = dirbase;		
	}

#if USE_DEV
	
#endif
	///HANDLE hThread = NULL;
	///NTSTATUS Status1 = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, (PKSTART_ROUTINE)ThreadTeste, NULL);

	

	

#if USE_DEV
	logs::write_log(xor("[?] windows found : dwMajorVersion: %i dwMinorVersion: %i dwBuildNumber: %i\n"), driver_main::cfg::WindowsVersion.dwMajorVersion, driver_main::cfg::WindowsVersion.dwMinorVersion, driver_main::cfg::WindowsVersion.dwBuildNumber);
	logs::write_log(xor ("[?] system process id -> %i\n"), lib_cfg::kernel_process_id);
	logs::write_log(xor ("[?] system dirbase -> %X\n"), lib_cfg::kernel_dirbase);
	logs::write_log(xor ("[?] GetPspCidTable -> 0x%p\n"), GetPspCidTable());
#endif	
	

	if (!DriverObject || !RegistryPath)
	{

#if USE_DEV
		logs::write_log(xor ("[?] driver loaded without DriverObject or RegistryPath\n"));
#endif

		driver_main::is_driver_mapped = true;
	}	

	if (DriverObject)
	{

#if USE_DEV
		logs::write_log(xor ("[?] DriverObject -> %p\n"), DriverObject);
#endif

		//do some verifications
		//check if is manualmapped or legit loaded
		//check comunication passed in args
	}

	if (RegistryPath)
	{

#if USE_DEV
		//logs::write_log(xor ("[?] RegistryPath -> %p - %ws\n"), DriverObject, RegistryPath->Buffer);
#endif

		//for now, nothing to do

	}	

	if (driver_main::is_driver_mapped == false)
	{
		//seto driver unload caso nao seje mapeado
		if (DriverObject)
		{

#if USE_DEV
			logs::write_log(xor ("[?] DriverUnload -> %p\n"), DriverUnload);
#endif

			DriverObject->DriverUnload = DriverUnload;
			
		}
	}

	if (driver_main::is_driver_mapped)
	{

	}

	NTSTATUS Status = start_comunication((dv_comunication)driver_main::driver_comunication);

	if (Status != STATUS_SUCCESS)
	{
		logs::write_log(xor("[-] start_comunication failed %X - %i\n"), Status, driver_main::driver_comunication);
		return STATUS_UNSUCCESSFUL;
	}

	//ForceDeleteFile(L"\\??\\C:\\Windows\\System32\\MessageBox.dll");

	//UnlockFile2(L"C:\\Users\\admin\\Desktop\\driver_basic\\MessageBox.dll");
	//StorageUnlockEnum();
	//PEPROCESS eproc = IoGetCurrentProcess();
	//KeAttachProcess(eproc);
	//r0_closeAllHandles(L"C:\\Users\\admin\\Desktop\\driver_basic\\teste_unload_dll.exe");
	//KeDetachProcess();
	
	/*UNICODE_STRING full_path;
	if (NT_SUCCESS(IoQueryFullDriverPath(DriverObject, &full_path)))
	{		
		
		Status = ForceDeleteFile(L"\\??\\C:\\Users\\admin\\Desktop\\driver_basic\\MessageBox.dll");
		logs::write_log("[?] forcedeletefile returned %X\n", Status);
	}*/
	//MouseInput(1, 1, InjectedInputMouseOptions::Absolute);

#if USE_DEV
	logs::write_log(xor("[?] mapped driver status %i\n"), driver_main::is_driver_mapped);
#endif

	

	return STATUS_SUCCESS;
}