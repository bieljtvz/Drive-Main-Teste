DWORD process::get_process_id_by_name(PCWSTR ProcessName)
{
	
	ULONG CallBackLength = 0;
	PSYSTEM_PROCESS_INFO PSI = NULL;	
	PVOID BufferPid = NULL;
	NTSTATUS Status = STATUS_UNSUCCESSFUL;
	DWORD PID = 0;

	// Names
	UNICODE_STRING uImageNameR6;
	RtlInitUnicodeString(&uImageNameR6, ProcessName);

	if (!NT_SUCCESS(ZwQuerySystemInformation(SystemProcessInformation, NULL, NULL, &CallBackLength)))
	{
		BufferPid = ExAllocatePoolWithTag(NonPagedPool, CallBackLength, lib_cfg::uTag);
		if (!BufferPid)
		{
			logs::write_log(xor("[-] Failed To Allocate Buffer Notify Routine\n"));
			return Status;
		}

		PSI = (PSYSTEM_PROCESS_INFO)BufferPid;
		Status = ZwQuerySystemInformation(SystemProcessInformation, PSI, CallBackLength, NULL);
		if (!NT_SUCCESS(Status))
		{
			logs::write_log(xor("[-] Failed To Get Query System Process Information List: %p\n"), Status);
			ExFreePoolWithTag(BufferPid, lib_cfg::uTag);
			return Status = STATUS_INFO_LENGTH_MISMATCH;
		}

		do
		{
			if (PSI->NextEntryOffset == 0)
				break;

			if (RtlEqualUnicodeString(&uImageNameR6, &PSI->ImageName, FALSE))
			{

				PID = (DWORD)PSI->UniqueProcessId;
				Status = STATUS_SUCCESS;
				break;
			}

			PSI = (PSYSTEM_PROCESS_INFO)((unsigned char*)PSI + PSI->NextEntryOffset); // Calculate the address of the next entry.

		} while (PSI->NextEntryOffset);

		//Free Allocated Memory
		ExFreePoolWithTag(BufferPid, lib_cfg::uTag);
	}

	return PID;
}