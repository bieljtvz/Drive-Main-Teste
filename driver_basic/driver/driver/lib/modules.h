PVOID modules::UtlpRvaToVa(_In_ PVOID Module, _In_ ULONG Rva)
{
	if (Rva == 0)
	{
		return NULL;
	}

	return (PVOID)((PUCHAR)Module + Rva);
}

PVOID modules::UtlpGetModuleBaseWow64(_In_ PEPROCESS Process, _In_ PUNICODE_STRING ModuleName, PDWORD Size)
{
	/*UNICODE_STRING usFunctionName;
	RtlInitUnicodeString(&usFunctionName, L"PsGetProcessWow64Process");
	PsGetProcessWow64Process = (pfn_PsGetProcessWow64Process)(SIZE_T)MmGetSystemRoutineAddress(&usFunctionName);*/

	PPEB32 Peb = (PPEB32)PsGetProcessWow64Process(Process);


	if (Peb == NULL || Peb->Ldr == 0)
	{
		return NULL;
	}

	for (PLIST_ENTRY32 Entry = (PLIST_ENTRY32)((PPEB_LDR_DATA32)Peb->Ldr)->InLoadOrderModuleList.Flink; Entry != &((PPEB_LDR_DATA32)Peb->Ldr)->InLoadOrderModuleList; Entry = (PLIST_ENTRY32)Entry->Flink)
	{
		PLDR_DATA_TABLE_ENTRY32 LdrEntry = CONTAINING_RECORD(Entry, LDR_DATA_TABLE_ENTRY32, InLoadOrderLinks);

		if (LdrEntry->BaseDllName.Buffer == 0)
		{
			continue;
		}

		UNICODE_STRING CurrentName = { 0 };
		RtlUnicodeStringInit(&CurrentName, (PWCHAR)LdrEntry->BaseDllName.Buffer);

		if (RtlEqualUnicodeString(ModuleName, &CurrentName, TRUE))
		{
			if (Size)
				*Size = (DWORD)LdrEntry->SizeOfImage;

			return (PVOID)LdrEntry->DllBase;
		}
	}


	return NULL;
}

PVOID modules::UtlpGetModuleBaseNative(_In_ PEPROCESS Process, _In_ PUNICODE_STRING ModuleName, PDWORD Size)
{

	PPEB Peb = PsGetProcessPeb(Process);

	if (Peb == NULL || Peb->Ldr == NULL)
	{

#if USE_DEV
		logs::write_log("[-] PsGetProcessPeb UtlpGetModuleBaseNative failed\n");
#endif
		return NULL;
	}

	for (PLIST_ENTRY Entry = Peb->Ldr->InLoadOrderModuleList.Flink; Entry != &Peb->Ldr->InLoadOrderModuleList; Entry = Entry->Flink)
	{
		PLDR_DATA_TABLE_ENTRY LdrEntry = CONTAINING_RECORD(Entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

		if (LdrEntry->BaseDllName.Buffer == NULL)
		{
			continue;
		}

		if (RtlEqualUnicodeString(ModuleName, &LdrEntry->BaseDllName, TRUE))
		{

			if (Size)
				*Size = (DWORD)LdrEntry->SizeOfImage;

			return (PVOID)LdrEntry->DllBase;

		}
	}

	return NULL;
}

PVOID modules::UtlpGetModuleExport(_In_ PVOID Module, _In_ PCHAR ExportName)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)Module;
	if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
	{
		return NULL;
	}

	PIMAGE_NT_HEADERS32 NtHeaders32 = (PIMAGE_NT_HEADERS32)UtlpRvaToVa(Module, DosHeader->e_lfanew);
	PIMAGE_NT_HEADERS64 NtHeaders64 = (PIMAGE_NT_HEADERS64)NtHeaders32;
	if (NtHeaders64 == NULL || NtHeaders64->Signature != IMAGE_NT_SIGNATURE)
	{
		return NULL;
	}

	PIMAGE_DATA_DIRECTORY DataDirectory = NULL;
	if (NtHeaders64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
	{
		DataDirectory = &NtHeaders64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
	}
	else if (NtHeaders64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
	{
		DataDirectory = &NtHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
	}
	else
	{
		return NULL;
	}

	ULONG ExportDirectorySize = DataDirectory->Size;
	PIMAGE_EXPORT_DIRECTORY ExportDirectory = (PIMAGE_EXPORT_DIRECTORY)UtlpRvaToVa(Module, DataDirectory->VirtualAddress);
	if (ExportDirectory == NULL)
	{
		return NULL;
	}

	PULONG Names = (PULONG)UtlpRvaToVa(Module, ExportDirectory->AddressOfNames);
	PULONG Funcs = (PULONG)UtlpRvaToVa(Module, ExportDirectory->AddressOfFunctions);
	PUSHORT Ords = (PUSHORT)UtlpRvaToVa(Module, ExportDirectory->AddressOfNameOrdinals);
	if (Names == NULL || Funcs == NULL || Ords == NULL)
	{

		return NULL;

	}

	for (ULONG Index = 0; Index < ExportDirectory->NumberOfNames; ++Index)
	{
		PCHAR CurrentName = (PCHAR)UtlpRvaToVa(Module, Names[Index]);

		if (CurrentName != NULL && strncmp(ExportName, CurrentName, 256) == 0)
		{
			USHORT CurrentOrd = Ords[Index];

			if (CurrentOrd < ExportDirectory->NumberOfFunctions)
			{
				PVOID ExportAddress = UtlpRvaToVa(Module, Funcs[CurrentOrd]);

				// Export is forwarded.
				if ((ULONG_PTR)ExportAddress >= (ULONG_PTR)ExportDirectory &&
					(ULONG_PTR)ExportAddress <= (ULONG_PTR)ExportDirectory + ExportDirectorySize)
				{
					return NULL;
				}

				return ExportAddress;
			}

			return NULL;
		}
	}

	return NULL;
}

PVOID modules::UtlGetModuleBase(_In_ PEPROCESS hProcess, _In_ PUNICODE_STRING ModuleName, _In_ BOOLEAN IsWow64, PDWORD Size)
{

	__try
	{
		if (IsWow64)
		{
			PVOID resultado = UtlpGetModuleBaseWow64(hProcess, ModuleName, Size);
			return resultado;
		}
		else
		{
			PVOID resultado = UtlpGetModuleBaseNative(hProcess, ModuleName, Size);
			return resultado;
		}


	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		if(ModuleName)
			logs::write_log("[-] failed to get module base for %ws\n", ModuleName->Buffer);

		return NULL;
	}
}

PVOID modules::GetDriverBase(LPCSTR module_name, PULONG Size)
{
	ULONG bytes{};

	NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, bytes, &bytes);

	if (!bytes)
		return NULL;

	PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePoolWithTag(NonPagedPool, bytes, lib_cfg::uTag);

	if (modules)
	{
		status = ZwQuerySystemInformation(SystemModuleInformation, modules, bytes, &bytes);

		if (!NT_SUCCESS(status))
		{
			ExFreePoolWithTag(modules, lib_cfg::uTag);
			return NULL;
		}

		PRTL_PROCESS_MODULE_INFORMATION module = modules->Modules;
		PVOID module_base{}, module_size{};

		for (ULONG i = 0; i < modules->NumberOfModules; i++)
		{
			if (strcmp(reinterpret_cast<char*>(module[i].FullPathName + module[i].OffsetToFileName), module_name) == 0)
			{
				module_base = module[i].ImageBase;
				module_size = (PVOID)module[i].ImageSize;
				if(Size)
				*Size = (ULONG)module[i].ImageSize;
				break;
			}
		}
		ExFreePoolWithTag(modules, lib_cfg::uTag);
		return module_base;
	}
	return NULL;
}

PVOID modules::GetSystemModuleExport(LPCSTR ModName, LPCSTR RoutineName) 
{
	DWORD Size;
	PVOID result = modules::GetDriverBase(ModName, &Size);

	if (!result)
		return NULL;

	typedef PVOID(NTAPI* pfnRtlFindExportedRoutineByName)(_In_ PVOID ImageBase, _In_ PCCH RoutineName);
	pfnRtlFindExportedRoutineByName RtlFindExportedRoutineByName;

	UNICODE_STRING routineName;
	RtlInitUnicodeString(&routineName, L"RtlFindExportedRoutineByName");

	RtlFindExportedRoutineByName = (pfnRtlFindExportedRoutineByName)MmGetSystemRoutineAddress(&routineName);
	if (!RtlFindExportedRoutineByName)
	{
		logs::write_log(xor("[-] failed to get RtlFindExportedRoutineByName\n"));
		return NULL;
	}


	return RtlFindExportedRoutineByName(result, RoutineName);
}

PVOID modules::GetKernelExport( PCWSTR RoutineName)
{
	PVOID result = NULL;

	UNICODE_STRING routineName;
	RtlInitUnicodeString(&routineName, RoutineName);

	result = MmGetSystemRoutineAddress(&routineName);
	return result;
}

NTSTATUS modules::GetKernelModuleByName(const char* moduleName, uintptr_t* moduleStart, size_t* moduleSize)
{
	if (!moduleStart || !moduleSize)
		return STATUS_INVALID_PARAMETER;

	size_t size{};
	ZwQuerySystemInformation(0xB, nullptr, size, reinterpret_cast<PULONG>(&size));

	const auto listHeader = ExAllocatePool(NonPagedPool, size);
	if (!listHeader)
		return STATUS_MEMORY_NOT_ALLOCATED;

	if (const auto status = ZwQuerySystemInformation(0xB, listHeader, size, reinterpret_cast<PULONG>(&size)))
	{
		ExFreePool(listHeader);
		return status;
	}

	auto currentModule = reinterpret_cast<PSYSTEM_MODULE_INFORMATION>(listHeader)->Module;
	for (size_t i{}; i < reinterpret_cast<PSYSTEM_MODULE_INFORMATION>(listHeader)->Count; ++i, ++currentModule)
	{
		const auto currentModuleName = reinterpret_cast<const char*>(currentModule->FullPathName + currentModule->OffsetToFileName);
		if (!strcmp(moduleName, currentModuleName))
		{
			*moduleStart = reinterpret_cast<uintptr_t>(currentModule->ImageBase);
			*moduleSize = currentModule->ImageSize;
			ExFreePool(listHeader);
			return STATUS_SUCCESS;
		}
	}

	ExFreePool(listHeader);
	return STATUS_NOT_FOUND;
}