OB_PREOP_CALLBACK_STATUS callbacks::OBRegisterCallback(PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION OperationInformation)
{

	const wchar_t* white_list_process[] = { L"csrss.exe", L"lsass.exe", L"winlogon.exe", L"RuntimeBroker.exe" , L"wininit.exe" , L"MsMpEng.exe" , L"Explorer.exe", L"dwm.exe" , L"Taskmgr.exe" };

	PEPROCESS OpenedProcess = (PEPROCESS)OperationInformation->Object;
	HANDLE OpenedProcessID = PsGetProcessId(OpenedProcess);

	PEPROCESS CurrentProcess = PsGetCurrentProcess();
	HANDLE CurrentProcessID = PsGetCurrentProcessId();

	// Allow any driver to get the handle.
	if (OperationInformation->KernelHandle == 1 || OpenedProcess == CurrentProcess)
	{
		return OB_PREOP_SUCCESS;
	}

	//Allow access to ower process
	if (OpenedProcessID == CurrentProcessID)
	{
		return OB_PREOP_SUCCESS;
	}


	//Deixo alguns processos acessalo por string
	NTSTATUS Status = STATUS_SUCCESS;
	PUNICODE_STRING process_image_name = NULL;
	Status = SeLocateProcessImageName(CurrentProcess, &process_image_name);
	if (Status == STATUS_SUCCESS)
	{
		if (process_image_name && process_image_name->Buffer)
		{
			for (auto white_list : white_list_process)
			{
				if (wcsstr(process_image_name->Buffer, white_list))
					return OB_PREOP_SUCCESS;
			}			
		}
	}

	//process_id_to_protect -> your process id to protect
	if (lib_cfg::process_id_to_protect && lib_cfg::process_id_to_protect == (DWORD)OpenedProcessID)
	{

#if USE_DEV
		//logs::write_log("[OBRegisterCallback] blocking OpenProcess for %i by %i\n", lib_cfg::process_id_to_protect, CurrentProcessID);
#endif
		if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE)
			OperationInformation->Parameters->CreateHandleInformation.DesiredAccess = (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION);
		else
			OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess = (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION);

		return OB_PREOP_SUCCESS;
	}	

	return OB_PREOP_SUCCESS;
}

NTSTATUS callbacks::SetRegisterOBCallback()
{

	if (lib_cfg::OBRegisterCallbackEnabled || lib_cfg::ObRegisterHandle)
		return STATUS_SUCCESS;	

	typedef struct _OB_REG_CONTEXT
	{
		USHORT Version;
		UNICODE_STRING Altitude;
		USHORT ulIndex;
		OB_OPERATION_REGISTRATION* OperationRegistration;
	} REG_CONTEXT, * PREG_CONTEXT;

	OB_OPERATION_REGISTRATION OBOperationRegistration;
	OB_CALLBACK_REGISTRATION OBOCallbackRegistration;
	REG_CONTEXT regContext;
	UNICODE_STRING usAltitude;
	memset(&OBOperationRegistration, 0, sizeof(OB_OPERATION_REGISTRATION));
	memset(&OBOCallbackRegistration, 0, sizeof(OB_CALLBACK_REGISTRATION));
	memset(&regContext, 0, sizeof(REG_CONTEXT));
	regContext.ulIndex = 1;
	regContext.Version = 120;
	RtlInitUnicodeString(&usAltitude, lib_cfg::OBCallbackAltitude); //configure altitude

	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	if ((USHORT)ObGetFilterVersion() == OB_FLT_REGISTRATION_VERSION)
	{
		OBOperationRegistration.ObjectType = PsProcessType; // Use To Strip Handle Permissions For Threads PsThreadType
		OBOperationRegistration.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
		OBOperationRegistration.PostOperation = NULL;
		OBOperationRegistration.PreOperation = callbacks::OBRegisterCallback;

		OBOCallbackRegistration.Altitude = usAltitude;
		OBOCallbackRegistration.OperationRegistration = &OBOperationRegistration;
		OBOCallbackRegistration.RegistrationContext = &regContext;
		OBOCallbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
		OBOCallbackRegistration.OperationRegistrationCount = (USHORT)1;

		Status = ObRegisterCallbacks(&OBOCallbackRegistration, &lib_cfg::ObRegisterHandle); // Register The CallBack

		if (Status == STATUS_SUCCESS)
		{
			lib_cfg::OBRegisterCallbackEnabled = 1;
#if USE_DEV
			logs::write_log(xor("[?] ObRegisterCallbacks loaded correcly\n"));
#endif
		}
		else
		{
#if USE_DEV
			logs::write_log(xor("[-] Failed to ObRegisterCallbacks %X\n"), Status);
#endif
		}

	}
	else
	{
#if USE_DEV
		logs::write_log(xor("[-] ObGetFilterVersion failed\n"));
#endif
	}

	return Status;
}