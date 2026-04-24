bool inject_manualmap_createthread_x64_to_wow64(DWORD PID, BYTE* dll_path_or_byte, bool is_mapped = 0)
{
	BYTE* pSrcData = nullptr;
	IMAGE_NT_HEADERS32* pOldNtHeader = nullptr;
	IMAGE_OPTIONAL_HEADER32* pOldOptHeader = nullptr;
	IMAGE_FILE_HEADER* pOldFileHeader = nullptr;

	if (!is_mapped)
	{
		std::ifstream File(reinterpret_cast<char*>(dll_path_or_byte), std::ios::binary | std::ios::ate);

		if (File.fail())
		{
			logs::write_log(xor ("[-] failed to open dll: %X\n"), (DWORD)File.rdstate());
			File.close();
			return false;
		}

		auto FileSize = File.tellg();
		if (FileSize < 0x1000)
		{
			logs::write_log(xor ("[-] invalid size of file: \n"));
			File.close();
			return false;
		}

		pSrcData = new BYTE[(UINT_PTR)FileSize];
		if (!pSrcData)
		{
			logs::write_log(xor ("[-] failed to alloc malloc memory: \n"));
			File.close();
			return false;
		}

		File.seekg(0, std::ios::beg);
		File.read(reinterpret_cast<char*>(pSrcData), FileSize);
		File.close();
	}
	else
	{
		pSrcData = reinterpret_cast<BYTE*>(dll_path_or_byte);
	}

	if (reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_magic != 0x5A4D) //"MZ"
	{
		logs::write_log(xor ("[-] invalid file MZ %X\n"), reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_magic);
		return false;
	}

	pOldNtHeader = reinterpret_cast<IMAGE_NT_HEADERS32*>(pSrcData + reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_lfanew);
	pOldOptHeader = &pOldNtHeader->OptionalHeader;
	pOldFileHeader = &pOldNtHeader->FileHeader;

	if (pOldFileHeader->Machine != IMAGE_FILE_MACHINE_I386)
	{
		logs::write_log(xor ("[-] invalid arquiteture \n"));
		return false;
	}	

	DWORD ImageSize = pOldOptHeader->SizeOfImage;
	BYTE* pTargetBase = (BYTE*)AllocVirtualMemory(PID, PAGE_EXECUTE_READWRITE,  MEM_COMMIT | MEM_RESERVE, pOldOptHeader->SizeOfImage);
	if (!pTargetBase)
	{
		logs::write_log(xor ("[-] failed to alloc memory for alloc dll: 0x%X\n"), GetLastError());
		return false;
	}

	struct MANUAL_MAPPING_DATA1
	{
		DWORD		pLoadLibraryA;
		DWORD		pGetProcAddress;
		DWORD		hMod;
		//DWORD  ul_reason_for_call;
		//DWORD lpReserved;
	};

	DWORD_PTR kernel32_addr;
	DWORD size_krln32;
	ModuleBaseInfo(PID, "kernel32.dll", &kernel32_addr, &size_krln32);
	if (!kernel32_addr || size_krln32 < 0x1000)
	{
		ModuleBaseInfo(PID, "KERNEL32.dll", &kernel32_addr, &size_krln32);
		if (!kernel32_addr || size_krln32 < 0x1000)
		{
			ModuleBaseInfo(PID, "KERNEL32.DLL", &kernel32_addr, &size_krln32);
			if (!kernel32_addr || size_krln32 < 0x1000)
			{
				logs::write_log(xor ("[-] failed to find kernel32 in wow64 process: 0x%X\n"), GetLastError());
				FreeVirtualMemory(PID, pTargetBase, 0, MEM_RELEASE);
				return false;
			}
		}
	}

	LPVOID LoadLibrary_Addr;
	LPVOID GetProcAddress_Addr;
	driver_utils::modules::GetProcAddressWow64(PID, (HINSTANCE)kernel32_addr, "LoadLibraryA", LoadLibrary_Addr);
	driver_utils::modules::GetProcAddressWow64(PID, (HINSTANCE)kernel32_addr, "GetProcAddress", GetProcAddress_Addr);

	if (!LoadLibrary_Addr || !GetProcAddress_Addr)
	{
		logs::write_log(xor ("[-] Failed to find procedure for inject %X %X\n"), LoadLibrary_Addr, GetProcAddress_Addr);
		FreeVirtualMemory(PID, pTargetBase, 0, MEM_RELEASE);
		return false;
	}

	MANUAL_MAPPING_DATA1 data{ 0 };
	data.pLoadLibraryA = (DWORD)LoadLibrary_Addr;//(DWORD)LoadLibraryA;
	data.pGetProcAddress = (DWORD)GetProcAddress_Addr;//(DWORD)GetProcAddress;



	auto* pSectionHeader = pe::get_fisrt_section_x32((DWORD_PTR)pSrcData);
	for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader)
	{
		if (pSectionHeader->SizeOfRawData)
		{
			if (!WriteVirtualMemory(PID, pTargetBase + pSectionHeader->VirtualAddress, pSrcData + pSectionHeader->PointerToRawData, pSectionHeader->SizeOfRawData))
			{
				logs::write_log(xor ("[-] failed to map sections 0x%x\n"), GetLastError());
				FreeVirtualMemory(PID, pTargetBase, 0, MEM_RELEASE);
				return false;
			}
		}
	}

	memcpy(pSrcData, &data, sizeof(data));

	if (!WriteVirtualMemory(PID, pTargetBase, pSrcData, 0x1000))
		logs::write_log(xor ("[-] failed to write map %X...\n"), GetLastError());

	delete[] pSrcData;

	void* pShellcode = AllocVirtualMemory(PID, PAGE_EXECUTE_READWRITE, MEM_COMMIT | MEM_RESERVE, 0x1000);
	if (!pShellcode)
	{
		logs::write_log(xor ("[-] failed to allocate shellcode: 0x%X\n"), GetLastError());
		FreeVirtualMemory(PID, pTargetBase, 0, MEM_RELEASE);
		return false;
	}

	auto buf = new char[0x1000];
	memcpy(buf, shellcode_manual_for_wow64, 0x1000);

	if (!WriteVirtualMemory(PID, pShellcode, buf, 0x1000))
		logs::write_log(xor ("[-] failed to write shellcode %X...\n"), GetLastError());

	//init caller	
	bool hThread = CreateVirtualThread(PID, (LPTHREAD_START_ROUTINE)pShellcode, pTargetBase);
	if (hThread == 0)
	{
		logs::write_log(xor ("[-] failed to call caller....\n"));
		return false;
	}
	//final caller

	//int tryed = 0;
	//DWORD hCheck = NULL;
	//while (!hCheck)
	//{
	//	DWORD exitcode = 0;
	//	HANDLE hProcess1 = OpenProcess(PROCESS_ALL_ACCESS, NULL, PID);
	//	if (hProcess1 == INVALID_HANDLE_VALUE)
	//	{
	//		logs::write_log(xor ("[-] invalid handle value: %d\n"), exitcode);
	//		return false;
	//	}

	//	GetExitCodeProcess(hProcess1, &exitcode);
	//	if (exitcode != STILL_ACTIVE)
	//	{
	//		logs::write_log(xor ("[-] process crashed, exit code: %d\n"), exitcode);
	//		return false;
	//	}

	//	CloseHandle(hProcess1);

	//	if (tryed == 5)
	//	{
	//		logs::write_log(xor ("[-] injected_dll_not_initialized_%i...\n"), tryed);
	//		FreeVirtualMemory(PID, pShellcode, 0, MEM_RELEASE);			
	//		return false;
	//	}

	//	MANUAL_MAPPING_DATA1 data_checked;

	//	void* teste = new BYTE[sizeof(DWORD) + 10];

	//	SIZE_T readed;

	//	/*if (!ReadProcessMemory(hProcess, (void*)(pTargetBase), &data_checked, sizeof(MANUAL_MAPPING_DATA1), &readed))
	//		logs::write_log(xor("[-] failed to read memory: %X-%X\n"), GetLastError(), readed);*/

	//	if (!ReadVirtualMemory(PID, (void*)(pTargetBase + 0x8), teste, sizeof(MANUAL_MAPPING_DATA1)))
	//		logs::write_log(xor ("[-] failed to read memory: %X\n"), GetLastError());


	//	//hCheck = data_checked.hMod;	
	//	hCheck = (DWORD)teste;


	//	Sleep(1000);
	//	tryed++;
	//}

	
	FreeVirtualMemory(PID, pShellcode, 0, MEM_RELEASE);
	printf("[?] free...\n");
	return true;
}
