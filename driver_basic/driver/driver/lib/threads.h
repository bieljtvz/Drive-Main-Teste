NTSTATUS threads::CreateUsermodeThread(HANDLE PID, PVOID StartAddress, PVOID StartParamte)
{
	//win7
	//\x4C\x8B\xDC\x48\x83\xEC\x68\x48\x8B\x0D\x00\x00\x00\x00\x48\x8B\x84\x24\x00\x00\x00\x00\x33\xD2\x49\x89\x53\xE8\x49\x89\x43\xE0\x48\x8B\x84\x24\x00\x00\x00\x00\x49\x89\x43\xD8\x49\x89\x4B\xD0\x49\x89\x53\xC8\x49\x89\x53\xC0\x48\x83\xC9\xFF\x45\x33\xC9\x45\x33\xC0\x49\x89\x53\xB8\xE8\x00\x00\x00\x00\x48\x83\xC4\x68\xC3
	//xxxxxxxxxx????xxxx????xxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxxx

	//win10
	//x4C\x8B\xDC\x48\x83\xEC\x68\x48\x8B\x84\x24\x00\x00\x00\x00\x45\x33\xD2\x49\x89\x43\xE8\x41\x80\xF8\x01\x48\x8B\x84\x24\x00\x00\x00\x00\x49\x89\x43\xE0\x41\x0F\x94\xC2\x48\x8B\x84\x24\x00\x00\x00\x00\x45\x8B\xC2\x49\x89\x43\xD8\x48\x8B\x84\x24\x00\x00\x00\x00\x49\x89\x43\xD0\x48\x8B\x84\x24\x00\x00\x00\x00\x49\x89\x43\xC0\x48\x8B\x84\x24\x00\x00\x00\x00\x49\x89\x43\xB8\xE8\x00\x00\x00\x00\x48\x83\xC4\x68\xC3
	//xxxxxxxxxxx????xxxxxxxxxxxxxxx????xxxxxxxxxxxx????xxxxxxxxxxx????xxxxxxxx????xxxxxxxx????xxxxx????xxxxx

	typedef NTSTATUS(*pfnRtlCreateUserThread)(IN HANDLE ProcessHandle, IN PSECURITY_DESCRIPTOR SecurityDescriptor OPTIONAL, IN BOOLEAN CreateSuspended, IN ULONG StackZeroBits, IN OUT PULONG StackReserved, IN OUT PULONG StackCommit, IN PVOID StartAddress, IN PVOID StartParameter OPTIONAL, OUT PHANDLE ThreadHandle, OUT PCLIENT_ID ClientID);
	static pfnRtlCreateUserThread RtlCreateUserThread;
	if (!RtlCreateUserThread)
	{
		UNICODE_STRING routineName;
		RtlInitUnicodeString(&routineName, L"RtlCreateUserThread");
		RtlCreateUserThread = (pfnRtlCreateUserThread)MmGetSystemRoutineAddress(&routineName);		
	}

	if (!RtlCreateUserThread)
	{
		logs::write_log("[-] RtlCreateUserThread not found...\n");
		return STATUS_UNSUCCESSFUL;
	}

	if (RtlCreateUserThread)
	{

		KAPC_STATE apc;
		PEPROCESS pProcess;

		auto status = PsLookupProcessByProcessId(PID, &pProcess);

		if (status != STATUS_SUCCESS)
			return STATUS_UNSUCCESSFUL;

		HANDLE SaidaThread;
		CLIENT_ID cid;

		KeStackAttachProcess(pProcess, &apc);
		status = RtlCreateUserThread(ZwCurrentProcess(), 0, 0, 0, 0, 0, StartAddress, StartParamte, &SaidaThread, &cid);
		KeUnstackDetachProcess(&apc);
		ObDereferenceObject(pProcess);	

		return status;
	}

	return STATUS_UNSUCCESSFUL;
}

NTSTATUS threads::SuspendThread(HANDLE ThreadTID)
{
	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	//Win11 21H2
	//48 89 54 24 ? 48 89 4C 24 ? 53 56 57 41 56 41 57 48 83 EC 30 4C 8B F2 48 8B F9 83 64 24 ? ? 65 48 8B 34 25 ? ? ? ? 48 89 74 24 ? 66 FF 8E ? ? ? ? 4C 8D B9 ? ? ? ? 4C 89 7C 24 ? 49 8B CF E8 ? ? ? ? 
	//\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x56\x41\x57\x48\x83\xEC\x30\x4C\x8B\xF2\x48\x8B\xF9\x83\x64\x24\x00\x00\x65\x48\x8B\x34\x25\x00\x00\x00\x00\x48\x89\x74\x24\x00\x66\xFF\x8E\x00\x00\x00\x00\x4C\x8D\xB9\x00\x00\x00\x00\x4C\x89\x7C\x24\x00\x49\x8B\xCF\xE8\x00\x00\x00\x00, xxxx?xxxx?xxxxxxxxxxxxxxxxxxxx??xxxxx????xxxx?xxx????xxx????xxxx?xxxx????

	//PsSuspendThread(1903)
	//48 89 54 24 ? 48 89 4C 24 ? 53 56 57 41 56 41 57 48 83 EC 30 4C 8B F2 48 8B F9 83 64 24 ? ? 65 48 8B 34 25 ? ? ? ? 48 89 74 24 ? 66 FF 8E ? ? ? ? 4C 8D B9 ? ? ? ? 4C 89 7C 24 ? 49 8B CF 
	//\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x56\x41\x57\x48\x83\xEC\x30\x4C\x8B\xF2\x48\x8B\xF9\x83\x64\x24\x00\x00\x65\x48\x8B\x34\x25\x00\x00\x00\x00\x48\x89\x74\x24\x00\x66\xFF\x8E\x00\x00\x00\x00\x4C\x8D\xB9\x00\x00\x00\x00\x4C\x89\x7C\x24\x00\x49\x8B\xCF, xxxx?xxxx?xxxxxxxxxxxxxxxxxxxx??xxxxx????xxxx?xxx????xxx????xxxx?xxx

	//Win7 7601
	//48 89 54 24 ? 48 89 4C 24 ? 53 56 57 41 54 41 55 48 83 EC 40 4C 8B EA 48 8B F1 33 FF 89 7C 24 24 65 4C 8B 24 25 ? ? ? ? 4C 89 A4 24 ? ? ? ? 66 41 FF 8C 24 ? ? ? ? 
	//\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x54\x41\x55\x48\x83\xEC\x40\x4C\x8B\xEA\x48\x8B\xF1\x33\xFF\x89\x7C\x24\x24\x65\x4C\x8B\x24\x25\x00\x00\x00\x00\x4C\x89\xA4\x24\x00\x00\x00\x00\x66\x41\xFF\x8C\x24\x00\x00\x00\x00, xxxx?xxxx?xxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxx????xxxxx????


	//Recebo o endereço do kernel base para sigscan	
	DWORD Size;
	PVOID ntosBase = (PVOID)utils::GetKernelBase(&Size);
	if (!ntosBase || !Size)
	{
#if USE_DEV
		logs::write_log("[-] failed to find kernelbase\n");
#endif
		return STATUS_UNSUCCESSFUL;
	}

	//1903
	DWORD_PTR PsSuspendThread_Address = memory::find_pattern((uintptr_t)ntosBase, Size, "\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x56\x41\x57\x48\x83\xEC\x30\x4C\x8B\xF2\x48\x8B\xF9\x83\x64\x24\x00\x00\x65\x48\x8B\x34\x25\x00\x00\x00\x00\x48\x89\x74\x24\x00\x66\xFF\x8E\x00\x00\x00\x00\x4C\x8D\xB9\x00\x00\x00\x00\x4C\x89\x7C\x24\x00\x49\x8B\xCF", "xxxx?xxxx?xxxxxxxxxxxxxxxxxxxx??xxxxx????xxxx?xxx????xxx????xxxx?xxx");
	if (!PsSuspendThread_Address)
	{
		//Win7_7601
		PsSuspendThread_Address = memory::find_pattern((uintptr_t)ntosBase, Size, "\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x54\x41\x55\x48\x83\xEC\x40\x4C\x8B\xEA\x48\x8B\xF1\x33\xFF\x89\x7C\x24\x24\x65\x4C\x8B\x24\x25\x00\x00\x00\x00\x4C\x89\xA4\x24\x00\x00\x00\x00\x66\x41\xFF\x8C\x24\x00\x00\x00\x00", "xxxx?xxxx?xxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxx????xxxxx????");
		if (!PsSuspendThread_Address)
		{
			//Win10_1709 //48 89 5C 24 ? 48 89 54 24 ? 56 57 41 56 48 83 EC 30 48 8B FA 48 8B D9 83 64 24 ? ? 65 48 8B 34 25 ? ? ? ? 48 89 74 24 ? 66 FF 8E ? ? ? ? 4C 8D B1 ? ? ? ? 4C 89 74 24 ? 49 8B CE 
			PsSuspendThread_Address = memory::find_pattern((uintptr_t)ntosBase, Size, "\x48\x89\x5C\x24\x00\x48\x89\x54\x24\x00\x56\x57\x41\x56\x48\x83\xEC\x30\x48\x8B\xFA\x48\x8B\xD9\x83\x64\x24\x00\x00\x65\x48\x8B\x34\x25\x00\x00\x00\x00\x48\x89\x74\x24\x00\x66\xFF\x8E\x00\x00\x00\x00\x4C\x8D\xB1\x00\x00\x00\x00\x4C\x89\x74\x24\x00\x49\x8B\xCE", "xxxx?xxxx?xxxxxxxxxxxxxxxxx??xxxxx????xxxx?xxx????xxx????xxxx?xxx");
			if (!PsSuspendThread_Address)
			{
				logs::write_log("[-] failed to find PsSuspendThread\n");
				return STATUS_UNSUCCESSFUL;
			}
		}
	}


	//SigScan do PsSuspendThread
	typedef NTSTATUS(NTAPI* pfnPsSuspendThread)(IN PETHREAD 	Thread, OUT PULONG PreviousCount 	OPTIONAL);
	pfnPsSuspendThread PsSuspendThread = (pfnPsSuspendThread)PsSuspendThread_Address;

	if (!PsSuspendThread)
	{
		logs::write_log("[kernel] failed to find PsSuspendThread\n");
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsSuspendThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadTID, &pThread);
	if (Status != STATUS_SUCCESS)
	{

#if USE_DEV
		logs::write_log("[-] failed to call PsLookupThreadByThreadId at PID %X\n", ThreadTID);
#endif

		return STATUS_UNSUCCESSFUL;
	}

	//Função que ira suspender
	Status = PsSuspendThread(pThread, NULL);	

	return Status;
}

NTSTATUS threads::ResumeThread(HANDLE ThreadID)
{
	//1903
	//\x48\x89\x5C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xDA\x48\x8B\xF9\xE8\x00\x00\x00\x00\x65\x48\x8B\x14\x25\x00\x00\x00\x00\x8B\xF0\x83\xF8\x01\x75\x21\x4C\x8B\x87\x00\x00\x00\x00\xB8\x00\x00\x00\x00\x41\x8B\x88\x00\x00\x00\x00\x85\xC8, xxxx?xxxx?xxxxxxxxxxxx????xxxxx????xxxxxxxxxx????x????xxx????xx

	//Win7 7601 
	//FF F3 48 83 EC 20 48 8B DA E8 ? ? ? ? 48 85 DB 74 02 89 03 33 C0 48 83 C4 20 5B C3 
	//\xFF\xF3\x48\x83\xEC\x20\x48\x8B\xDA\xE8\x00\x00\x00\x00\x48\x85\xDB\x74\x02\x89\x03\x33\xC0\x48\x83\xC4\x20\x5B\xC3, xxxxxxxxxx????xxxxxxxxxxxxxxx

	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	//Recebo o endereço do kernel base para sigscan
	DWORD Size;
	PVOID ntosBase = (PVOID)utils::GetKernelBase(&Size);
	if (!ntosBase || !Size)
	{
		logs::write_log("[-] failed to find kernelbase\n");
		return STATUS_UNSUCCESSFUL;
	}

	//Windows 11 a função PsSuspendThread é apenas um wrapper
#pragma region WIN11

	if (lib_cfg::WindowsVersion.dwMajorVersion == 10 && (int)lib_cfg::WindowsVersion.dwBuildNumber >= 22000)
	{

#if USE_DEV
		logs::write_log("[-] using PsMultiResumeThread\n");
#endif

		//\x48\x89\x5C\x24\x00\x48\x89\x6C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xFA\x41\x8B\xF0\x41\x8B\xD0\x48\x8B\xE9\xE8\x00\x00\x00\x00\x65\x48\x8B\x14\x25\x00\x00\x00\x00\x8B\xD8\x85\xC0, xxxx?xxxx?xxxx?xxxxxxxxxxxxxxxxxx????xxxxx????xxxx

#define PATT_WIN11_21H2 "\x48\x89\x5C\x24\x00\x48\x89\x6C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xFA\x41\x8B\xF0\x41\x8B\xD0\x48\x8B\xE9\xE8\x00\x00\x00\x00\x65\x48\x8B\x14\x25\x00\x00\x00\x00\x8B\xD8\x85\xC0"
#define MASK_WIN11_21H2 "xxxx?xxxx?xxxx?xxxxxxxxxxxxxxxxxx????xxxxx????xxxx"

		typedef NTSTATUS(NTAPI* pfnPsMultiResumeThread)(IN PETHREAD 	Thread, OUT PULONG PreviousCount 	OPTIONAL, unsigned int a3);
		pfnPsMultiResumeThread PsMultiResumeThread = (pfnPsMultiResumeThread)memory::find_pattern((uintptr_t)ntosBase, Size, PATT_WIN11_21H2, MASK_WIN11_21H2);

		if (!PsMultiResumeThread)
		{
			logs::write_log("[-] failed to find PsMultiResumeThread\n");
			return STATUS_UNSUCCESSFUL;
		}

		//Recebo o ETHREAD para chamar em PsResumeThread
		PETHREAD pThread;
		Status = PsLookupThreadByThreadId(ThreadID, &pThread);
		if (Status != STATUS_SUCCESS)
		{
#if USE_DEV
			logs::write_log("[-] failed to call PsLookupThreadByThreadId at PID %X\n", ThreadID);
#endif
			return STATUS_UNSUCCESSFUL;
		}

		//Função que ira resumir
		Status = PsMultiResumeThread(pThread, NULL, TRUE);	

		return Status;
	}

#pragma endregion



	typedef NTSTATUS(NTAPI* pfnPsResumeThread)(IN PETHREAD 	Thread, OUT PULONG PreviousCount 	OPTIONAL);
	pfnPsResumeThread PsResumeThread = (pfnPsResumeThread)memory::find_pattern((uintptr_t)ntosBase, Size, "\x48\x89\x5C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xDA\x48\x8B\xF9\xE8\x00\x00\x00\x00\x65\x48\x8B\x14\x25\x00\x00\x00\x00\x8B\xF0\x83\xF8\x01\x75\x21\x4C\x8B\x87\x00\x00\x00\x00\xB8\x00\x00\x00\x00\x41\x8B\x88\x00\x00\x00\x00\x85\xC8", "xxxx?xxxx?xxxxxxxxxxxx????xxxxx????xxxxxxxxxx????x????xxx????xx");
	if (!PsResumeThread)
	{
		//Win10_1709 //48 89 5C 24 ? 57 48 83 EC 20 48 8B DA 48 8B F9 E8 ? ? ? ? 45 33 C0 8B D0 83 F8 01 75 29 48 8B 8F ? ? ? ? 0F 0D 89 ? ? ? ? 48 8B 81 ? ? ? ? 
		PsResumeThread = (pfnPsResumeThread)memory::find_pattern((uintptr_t)ntosBase, Size, "\x48\x89\x5C\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xDA\x48\x8B\xF9\xE8\x00\x00\x00\x00\x45\x33\xC0\x8B\xD0\x83\xF8\x01\x75\x29\x48\x8B\x8F\x00\x00\x00\x00\x0F\x0D\x89\x00\x00\x00\x00", "xxxx?xxxxxxxxxxxx????xxxxxxxxxxxxx????xxx????");
		logs::write_log("[-] failed to find PsResumeThread\n");
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsResumeThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadID, &pThread);
	if (Status != STATUS_SUCCESS)
	{

#if USE_DEV
		logs::write_log("[-] failed to call PsLookupThreadByThreadId at PID %X\n", ThreadID);
#endif
		return STATUS_UNSUCCESSFUL;
	}

	//Função que ira resumir
	Status = PsResumeThread(pThread, NULL);
	

	return Status;

}

NTSTATUS threads::SetContextThread(HANDLE ThreadID, PCONTEXT ctx, IN KPROCESSOR_MODE PreviousMode)
{
	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	UNICODE_STRING routineName;
	RtlInitUnicodeString(&routineName, L"PsSetContextThread");

	typedef NTSTATUS(NTAPI* pfnPsSetContextThread)(IN PETHREAD Thread, IN OUT PCONTEXT ThreadContext, IN KPROCESSOR_MODE PreviousMode);
	pfnPsSetContextThread PsSetContextThread = (pfnPsSetContextThread)MmGetSystemRoutineAddress(&routineName);

	if (!PsSetContextThread)
	{
		logs::write_log(xor("[-] failed to find PsSetContextThread, maybe not exported\n"));
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsResumeThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadID, &pThread);
	if (Status != STATUS_SUCCESS)
	{
#if USE_DEV
		logs::write_log(xor("[-] failed to call PsLookupThreadByThreadId at PID %X\n"), ThreadID);
#endif
		return STATUS_UNSUCCESSFUL;
	}


	Status = PsSetContextThread(pThread, ctx, PreviousMode);

	return Status;
}

NTSTATUS threads::GetContextThread(HANDLE ThreadID, PCONTEXT ctx, IN KPROCESSOR_MODE PreviousMode)
{
	//48 83 EC 38 45 8A C8 C6 44 24 ? ? E8 ? ? ? ? 48 83 C4 38 C3 (1903)
	//\x48\x83\xEC\x38\x45\x8A\xC8\xC6\x44\x24\x00\x00\xE8\x00\x00\x00\x00\x48\x83\xC4\x38\xC3, xxxxxxxxxx??x????xxxxx (1903)

	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	UNICODE_STRING routineName;
	RtlInitUnicodeString(&routineName, L"PsGetContextThread");

	typedef NTSTATUS(NTAPI* pfnPsGetContextThread)(__in PETHREAD Thread, __inout PCONTEXT ThreadContext, __in KPROCESSOR_MODE Mode);
	pfnPsGetContextThread PsGetContextThread = (pfnPsGetContextThread)MmGetSystemRoutineAddress(&routineName);

	if (!PsGetContextThread)
	{
		logs::write_log(xor("[-] failed to find PsGetContextThread by MmGetSystemRoutineAddress\n"));
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsResumeThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadID, &pThread);
	if (Status != STATUS_SUCCESS)
	{
		logs::write_log(xor("[-] failed to call PsLookupThreadByThreadId at PID %X\n"), ThreadID);
		return Status;
	}

	Status = PsGetContextThread(pThread, ctx, PreviousMode);	

	return Status;
}

NTSTATUS threads::GetWOW64ThreadContext(HANDLE ThreadID, PVOID Context, ULONG ContextLenght, KPROCESSOR_MODE Mode)
{
	//1903
	//\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x45\x8A\xE1\x41\x8B\xD8\x48\x8B\xFA\x48\x8B\xF1\x48\x89\x4D\x10\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6, xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxx????xxx
	//40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8D 6C 24 ? 48 89 9D ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C5 48 89 85 ? ? ? ? 45 8A E1 41 8B D8 48 8B FA 48 8B F1 48 89 4D 10 41 BE ? ? ? ? 45 8B C6 

	//21H2
	//40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8D 6C 24 ? 48 89 9D ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C5 48 89 85 ? ? ? ? 45 8A E1 41 8B D8 48 8B F2 48 8B F9 48 89 4D 20 45 33 ED 4C 89 6D 18 41 
	//\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x45\x8A\xE1\x41\x8B\xD8\x48\x8B\xF2\x48\x8B\xF9\x48\x89\x4D\x20\x45\x33\xED\x4C\x89\x6D\x18\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6, xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxx????xxx

	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	DWORD Size;
	PVOID ntosBase = (PVOID)utils::GetKernelBase(&Size);
	if (!ntosBase || !Size)
	{
		logs::write_log(xor ("[-] failed to find kernelbase\n"));
		return STATUS_UNSUCCESSFUL;
	}

	uintptr_t PspWow64GetContextThread_ADDR = memory::find_pattern((uintptr_t)ntosBase, Size, "\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x45\x8A\xE1\x41\x8B\xD8\x48\x8B\xFA\x48\x8B\xF1\x48\x89\x4D\x10\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6", "xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxx????xxx");
	if (!PspWow64GetContextThread_ADDR)
	{
		PspWow64GetContextThread_ADDR = memory::find_pattern((uintptr_t)ntosBase, Size, "\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x45\x8A\xE1\x41\x8B\xD8\x48\x8B\xF2\x48\x8B\xF9\x48\x89\x4D\x20\x45\x33\xED\x4C\x89\x6D\x18\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6", "xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxx????xxx");
		if (!PspWow64GetContextThread_ADDR)
		{
			logs::write_log(xor ("[-] failed to find PspWow64GetContextThread\n"));
			return STATUS_UNSUCCESSFUL;
		}
	}

	typedef NTSTATUS(NTAPI* pfnPspWow64GetContextThread)(__in PETHREAD Thread, int* WOW64CONTEXT, ULONG ThreadInformationLength, KPROCESSOR_MODE mode);
	pfnPspWow64GetContextThread  PspWow64GetContextThread = (pfnPspWow64GetContextThread)PspWow64GetContextThread_ADDR;

	if (!PspWow64GetContextThread)
	{
		logs::write_log(xor ("[-] failed to find PspWow64GetContextThread\n"));
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsResumeThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadID, &pThread);
	if (Status != STATUS_SUCCESS)
	{
		logs::write_log(xor("[-] failed to call PsLookupThreadByThreadId at PID %X\n"), ThreadID);
		return Status;
	}

	Status = PspWow64GetContextThread(pThread, (int*)Context, ContextLenght, Mode);
	

	return Status;


}

NTSTATUS threads::SetWOW64ThreadContext(HANDLE ThreadID, PVOID Context, ULONG ContextLenght, KPROCESSOR_MODE Mode)
{
	//1903
	//40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8D 6C 24 ? 48 89 9D ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C5 48 89 85 ? ? ? ? 41 8A F9 44 88 4D 02 41 8B D8 
	//\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x41\x8A\xF9\x44\x88\x4D\x02\x41\x8B\xD8, xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxx

	//21H2
	//40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8D 6C 24 ? 48 89 9D ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C5 48 89 85 ? ? ? ? 41 8A F9 44 88 4D 02 41 8B D8 48 8B F2 4C 8B E9 45 33 FF 4C 89 7D 18 41 
	//\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x41\x8A\xF9\x44\x88\x4D\x02\x41\x8B\xD8\x48\x8B\xF2\x4C\x8B\xE9\x45\x33\xFF\x4C\x89\x7D\x18\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6, xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxx????xxx

	
	NTSTATUS Status = STATUS_UNSUCCESSFUL;

	DWORD Size;
	PVOID ntosBase = (PVOID)utils::GetKernelBase(&Size);
	if (!ntosBase || !Size)
	{
		logs::write_log(xor("[kernel][PspWow64SetContextThread] failed to find kernelbase\n"));
		return STATUS_UNSUCCESSFUL;
	}

	uintptr_t PspWow64SetContextThread_ADR = memory::find_pattern((uintptr_t)ntosBase, Size, "\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x41\x8A\xF9\x44\x88\x4D\x02\x41\x8B\xD8", "xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxx");
	if (!PspWow64SetContextThread_ADR)
	{
		PspWow64SetContextThread_ADR = memory::find_pattern((uintptr_t)ntosBase, Size, "\x40\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x00\x00\x00\x48\x8D\x6C\x24\x00\x48\x89\x9D\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x33\xC5\x48\x89\x85\x00\x00\x00\x00\x41\x8A\xF9\x44\x88\x4D\x02\x41\x8B\xD8\x48\x8B\xF2\x4C\x8B\xE9\x45\x33\xFF\x4C\x89\x7D\x18\x41\xBE\x00\x00\x00\x00\x45\x8B\xC6", "xxxxxxxxxxxxxxx????xxxx?xxx????xxx????xxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxx????xxx");
		if (!PspWow64SetContextThread_ADR)
		{
			logs::write_log(xor ("[-] failed to find PspWow64SetContextThread\n"));
			return STATUS_UNSUCCESSFUL;
		}
	}


	typedef NTSTATUS(NTAPI* pfnPspWow64SetContextThread)(__in PETHREAD Thread, int* WOW64CONTEXT, ULONG ThreadInformationLength, KPROCESSOR_MODE mode);
	pfnPspWow64SetContextThread  PspWow64SetContextThread = (pfnPspWow64SetContextThread)PspWow64SetContextThread_ADR;

	if (!PspWow64SetContextThread)
	{
		logs::write_log(xor ("[-] failed to find PspWow64SetContextThread\n"));
		return STATUS_UNSUCCESSFUL;
	}

	//Recebo o ETHREAD para chamar em PsResumeThread
	PETHREAD pThread;
	Status = PsLookupThreadByThreadId(ThreadID, &pThread);
	if (Status != STATUS_SUCCESS)
	{
		logs::write_log(xor ("[-] failed to call PsLookupThreadByThreadId at PID %X\n"), ThreadID);
		return Status;
	}

	Status = PspWow64SetContextThread(pThread, (int*)Context, ContextLenght, Mode);
	
	return Status;

}

//NTSTATUS SuspendAllThreads(PEPROCESS process)
//{
//	KAPC_STATE apcState;
//	KeStackAttachProcess(process, &apcState);
//
//	PETHREAD thread = NULL;
//	HANDLE hThread = NULL;
//
//	for (thread = PsGetNextProcessThreadPtr(process, NULL); // 48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 54 41 55 41 56 41 57 48 83 EC ? 65 4C 8B 24 25 ? ? ? ? 4C 8D A9
//		thread != NULL;
//		thread = PsGetNextProcessThreadPtr(process, thread))
//	{
//		KeSuspendThreadPtr(thread); // 48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56 41 57 48 83 EC ? 48 8B F9 44 0F 20 C3
//	}
//
//	KeUnstackDetachProcess(&apcState);
//	return STATUS_SUCCESS;
//}
//
//NTSTATUS ResumeAllThreads(PEPROCESS process)
//{
//	KAPC_STATE apcState;
//	KeStackAttachProcess(process, &apcState);
//
//	PETHREAD thread = NULL;
//
//	for (thread = PsGetNextProcessThreadPtr(process, NULL);
//		thread != NULL;
//		thread = PsGetNextProcessThreadPtr(process, thread))
//	{
//		KeResumeThreadPtr(thread); //48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 48 89 78 ? 41 56 48 83 EC ? 48 8B D9 44 0F 20 C7 B8
//	}
//
//	KeUnstackDetachProcess(&apcState);
//	return STATUS_SUCCESS;
//}

PHANDLE_TABLE* pPspCidTable = nullptr;
typedef PHANDLE_TABLE_ENTRY(*f_ExpLookupHandleTableEntry) (PHANDLE_TABLE HandleTable, HANDLE Handle);
f_ExpLookupHandleTableEntry ExpLookupHandleTableEntry = nullptr;

typedef struct _CID_TABLE_HIDDEN_THREAD
{
	HANDLE_TABLE_ENTRY OldEntry;
	void* DummyEThread;
}CID_TABLE_HIDDEN_THREAD, * PCID_TABLE_HIDDEN_THREAD;

UCHAR GetMiscFlagsOffset()
{
	static UCHAR offset = 0;

	if (!offset)
	{
		auto addr = PUCHAR(&PsIsSystemThread);

		offset = *reinterpret_cast<PUCHAR>(addr + 2);
	}
	return offset;
}

//PHANDLE_TABLE_ENTRY ExpLookupHandleTableEntry(ULONG64* pHandleTable, ULONG64 Handle)
//{
//	ULONG64 tableLevel = Handle & -4;
//
//	if (tableLevel >= *pHandleTable)
//		return 0;
//
//	ULONG64 tableBase = *(pHandleTable + 1);
//	ULONG64 tableIndex = (tableBase & 3);
//
//	switch (tableIndex)
//	{
//	case 0:
//	{
//		return reinterpret_cast<PHANDLE_TABLE_ENTRY>(tableBase + 4 * tableLevel);
//	}
//	case 1:
//	{
//		return reinterpret_cast<PHANDLE_TABLE_ENTRY>(*reinterpret_cast<ULONG_PTR*>(tableBase + 8 * (tableLevel >> 10) - 1) + 4 * (tableLevel & 0x3FF));
//	}
//	case 2:
//	{
//		return reinterpret_cast<PHANDLE_TABLE_ENTRY>(*reinterpret_cast<ULONG_PTR*>(*reinterpret_cast<ULONG_PTR*>(tableBase + 8 * (tableLevel >> 19) - 2) + 8 * ((tableLevel >> 10) & 0x1FF)) + 4 * (tableLevel & 0x3FF));
//	}
//	default:
//		return 0;
//	}
//}

PVOID ResolveRelativeAddress(PVOID Instruction, ULONG OffsetOffset, ULONG InstructionSize)
{
	ULONG_PTR Instr = (ULONG_PTR)Instruction;

	LONG RipOffset = *(PLONG)(Instr + OffsetOffset);
	PVOID ResolvedAddr = (PVOID)(Instr + InstructionSize + RipOffset);

	return ResolvedAddr;
}

PHANDLE_TABLE GetPspCidTable()
{
	//sig for win 10 21H1
	uintptr_t PspCidTablePtr = memory::find_pattern_by_section(L"ntoskrnl.exe", "PAGE", "\x48\x8B\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x49\x89\x87\x00\x00\x00\x00", "xxx????x????xxx????");

	if (!PspCidTablePtr)
		return 0;

	PspCidTablePtr = (uintptr_t)ResolveRelativeAddress((PVOID)PspCidTablePtr, 3, 7);

	if (!PspCidTablePtr)
		return 0;

	return  *(PHANDLE_TABLE*)PspCidTablePtr;
}

bool HideThreadPspCidTable(HANDLE Handle, PCID_TABLE_HIDDEN_THREAD Data)
{

	
	if (!pPspCidTable /*|| !ExpLookupHandleTableEntry*/ || !Data)
	{
		pPspCidTable = (PHANDLE_TABLE*)GetPspCidTable();
		
		if(!pPspCidTable)
			return false;

	}

	//
	//	\x8B\x01\x48\x83\xE2\xFC\x48\x3B\xD0\x73\x5A\x4C\x8B\x41\x08\x41\x8B\xC0\x83\xE0\x03\x83\xF8\x01\x75\x18\x48\x8B\xC2\x48\xC1\xE8\x0A\x81\xE2\xFF\x03\x00\x00\x49\x8B\x44\xC0\xFF\x48\x8D\x04\x90\xC3, xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
		ExpLookupHandleTableEntry = (f_ExpLookupHandleTableEntry)memory::find_pattern_by_section(L"ntoskrnl.exe", "PAGE", "\x8B\x01\x48\x83\xE2\xFC\x48\x3B\xD0\x73\x5A\x4C\x8B\x41\x08\x41\x8B\xC0\x83\xE0\x03\x83\xF8\x01\x75\x18\x48\x8B\xC2\x48\xC1\xE8\x0A\x81\xE2\xFF\x03\x00\x00\x49\x8B\x44\xC0\xFF\x48\x8D\x04\x90\xC3", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
		if (!ExpLookupHandleTableEntry)
			return false;
	//

	
	logs::write_log("0\n");

	auto Entry = ExpLookupHandleTableEntry((PHANDLE_TABLE)pPspCidTable, Handle);

	if (!Entry)
		return false;

	PETHREAD dummyThread = nullptr;
	HANDLE DummyThreadId = nullptr;
	logs::write_log("1\n");
	for (uintptr_t i = 0x100; i < 0x3000; i += 4)
	{
		if (NT_SUCCESS(PsLookupThreadByThreadId(reinterpret_cast<HANDLE>(i), &dummyThread)))
		{
			ObDereferenceObject(dummyThread);

			if (reinterpret_cast<HANDLE>(i) != reinterpret_cast<HANDLE>(Handle) && PsIsSystemThread(dummyThread))
			{
				DummyThreadId = reinterpret_cast<HANDLE>(i);
				break;
			}
		}

	}
	logs::write_log("2\n");
	if (!DummyThreadId)
		return false;

	auto pobject_header = reinterpret_cast<POBJECT_HEADER>(reinterpret_cast<uintptr_t>(dummyThread) - sizeof(OBJECT_HEADER));

	auto pdummy_thread = reinterpret_cast<POBJECT_HEADER>(ExAllocatePoolWithTag(NonPagedPoolNx, 0x1000, lib_cfg::uTag));

	if (!pdummy_thread)
		return false;

	memcpy(pdummy_thread, pobject_header, 0x1000);

	pdummy_thread->HandleCount = 6334;
	pdummy_thread->PointerCount = 6334;

	logs::write_log("3\n");

	auto Entry2 = ExpLookupHandleTableEntry((PHANDLE_TABLE)pPspCidTable, DummyThreadId);
	logs::write_log("4\n");
	if (!Entry2)
	{
		ExFreePoolWithTag(pdummy_thread, lib_cfg::uTag);
		return false;
	}

	HANDLE_TABLE_ENTRY entry = { 0 };

	logs::write_log("5\n");

	memcpy(&Data->OldEntry, Entry, sizeof(HANDLE_TABLE_ENTRY));
	memcpy(&entry, Entry2, sizeof(HANDLE_TABLE_ENTRY));

	entry.ObjectPointerBits = (reinterpret_cast<INT64>(pdummy_thread) + sizeof(OBJECT_HEADER)) >> 4;

	logs::write_log("6\n");

	// PsIsSystemThread will fail
	{
		auto BitFlag = reinterpret_cast<PDWORD>(PUCHAR(PsGetCurrentThread()) + GetMiscFlagsOffset());
		*BitFlag &= ~(1 << 10);
	}

	logs::write_log("7\n");
	memcpy(Entry, &entry, sizeof(HANDLE_TABLE_ENTRY));

	Data->DummyEThread = pdummy_thread;

	logs::write_log("8\n");

	return true;
}