NTSTATUS start_comunication(dv_comunication started_comunication)
{

	if (started_comunication == dv_comunication::basic_create_ioctl)
	{
		
	}
	else if (started_comunication == dv_comunication::basic_beep_hijack_ioctl)
	{
		if (object::GetDrvObjectByName("Beep.sys", &setup_comunication::hijack_beep::BeepObject) != STATUS_SUCCESS)
		{
			logs::write_log(xor ("[-] erro geting driver object beep\n"));
			return STATUS_UNSUCCESSFUL;
		}

		//Check if beep object is null
		if (!setup_comunication::hijack_beep::BeepObject)
		{
			logs::write_log(xor("[-] beep object is null... failure\n"));
			return STATUS_UNSUCCESSFUL;
		}		

		//Save Original control for driver unload correctly
		setup_comunication::hijack_beep::OriginalBeepControl = (DWORD_PTR)setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];

		//basic hook dispatch for our
		setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = IoControl;

#if USE_DEV
			logs::write_log(("[?] Beep driver object at: %p\n"), setup_comunication::hijack_beep::OriginalBeepControl);
			logs::write_log(("[?] start_comunication in basic_hijack_ioctl\n"));
#endif

		return STATUS_SUCCESS;	

	}
	else if (started_comunication == dv_comunication::basic_beep_hijack_hook_changing_pte)
	{
		if (object::GetDrvObjectByName("Beep.sys", &setup_comunication::hijack_beep::BeepObject) != STATUS_SUCCESS)
		{
			logs::write_log(xor ("[-] erro geting driver object beep\n"));
			return STATUS_UNSUCCESSFUL;
		}

		//Check if beep object is null
		if (!setup_comunication::hijack_beep::BeepObject)
		{
			logs::write_log(("[-] beep object is null... failure\n"));
			return STATUS_UNSUCCESSFUL;
		}

		DWORD section_size;
		PVOID section_address = pe::get_section_address(setup_comunication::hijack_beep::BeepObject->DriverStart, ".data", &section_size);

#if USE_DEV
		logs::write_log("[?] section address: %p - %X\n", section_address, section_size);
		logs::write_log("[?] Beep IRP_MJ_DEVICE_CONTROL: %p\n", setup_comunication::hijack_beep::BeepObject->MajorFunction);
#endif

		if (section_address && section_size)
		{
			
			
			DWORD_PTR address_to_jmp = (DWORD_PTR)memory::find_pattern(reinterpret_cast<uintptr_t>(section_address), 0x1000, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "xxxxxxxxxxxxxxxxxxxxxxxxx");
			if (!address_to_jmp)
			{
				logs::write_log("[?] failed to find space do make a jmp in driver...\n");
				return STATUS_UNSUCCESSFUL;
			}
			 
#if USE_DEV
			logs::write_log("[?] address to make a jmp: %p\n", address_to_jmp);
#endif			

			BYTE orig[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
			RtlSecureZeroMemory(&orig, sizeof(orig));

			memcpy((PVOID)((ULONG_PTR)orig + 0x0), x64_antipattern[utils::rand(0,21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x3), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x6), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x9), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0xC), x64_antipattern[utils::rand(0, 21)], 3);	
			
			if (!memory::WriteToReadOnlyMemory(reinterpret_cast<void*>(address_to_jmp), &orig, sizeof(orig)))
			{
				logs::write_log(xor("[?] failed to write shellcode...\n"));
				return STATUS_UNSUCCESSFUL;
			}

			/// <summary>
			/// ///////////
			/// </summary>
			/// <param name="started_comunication"></param>
			/// <returns></returns>
			

			DWORD_PTR hook_address = reinterpret_cast<DWORD_PTR>(IoControl);

			BYTE orig1[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
			RtlSecureZeroMemory(&orig1, sizeof(orig1));			

			BYTE shell_code[] = { 0x48, 0xB8 }; // mov rax, xxx
			memcpy((PVOID)((ULONG_PTR)orig1 + 0), &shell_code, sizeof(shell_code));

			
			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(shell_code)), &hook_address, sizeof(void*));

			BYTE patt_unk[] = { 0x48, 0x8B, 0xC0 };	 //mov rax, rax
			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(shell_code) + sizeof(void*)), x64_antipattern[utils::rand(0, 21)], 3);

			BYTE shell_code_end[] = { 0xFF, 0xE0 }; //jmp rax
			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(patt_unk) + sizeof(shell_code) + sizeof(void*) ), &shell_code_end, sizeof(shell_code_end));

			if (!memory::WriteToReadOnlyMemory(reinterpret_cast<void*>(address_to_jmp + sizeof(orig)), &orig1, sizeof(orig1)))
			{
				logs::write_log(xor ("[?] failed to write hook shellcode...\n"));
				return STATUS_UNSUCCESSFUL;
			}

			/*if (!do_kernel_hook_64(reinterpret_cast<void*>(address_to_jmp + sizeof(orig)), reinterpret_cast<void*>(IoControl)))
			{
				logs::write_log(xor("[?] failed to make a jmp: %p\n"), address_to_jmp);
				return STATUS_UNSUCCESSFUL;
			}*/

			

			PMMPTE pte = (PMMPTE)resolve_pte_for_virtual_address((LONGLONG)section_address);

#if USE_DEV
			logs::write_log("[?] NoExecute 0 -> %p \n", pte->u.Hard.NoExecute);
#endif	
			pte->u.Hard.NoExecute = 0;
				
#if USE_DEV
			logs::write_log("[?] NoExecute 1 -> %p \n", pte->u.Hard.NoExecute);
#endif	

			////PMMPTE pte = MiGetPteAddress((PVOID)address_to_jmp);
			//PMMPTE pte =(PMMPTE) resolve_pte_for_virtual_address((LONGLONG)section_address);
			//logs::write_log("[?] PTE for 0x%p -> %p\n", address_to_jmp, pte);
			////logs::write_log("[?] ExecuteBIT: %p\n", pte->u.Hard.NoExecute);


						
			//return STATUS_UNSUCCESSFUL;
			
			////Save Original control for driver unload correctly
			setup_comunication::hijack_beep::OriginalBeepControl = (DWORD_PTR)setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];

			////basic hook dispatch for our
			setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = reinterpret_cast<PDRIVER_DISPATCH>(address_to_jmp) /*IoControl*/;

#if USE_DEV
			logs::write_log(("[?] Beep driver object at: %p\n"), setup_comunication::hijack_beep::OriginalBeepControl);
			logs::write_log(("[?] start_comunication in basic_hijack_ioctl\n"));
#endif

			return STATUS_SUCCESS;

		}
		else
			return STATUS_UNSUCCESSFUL;
		



		return STATUS_UNSUCCESSFUL;

	}
	else if (started_comunication == dv_comunication::basic_beep_hijack_hook)
	{
		if (object::GetDrvObjectByName("Beep.sys", &setup_comunication::hijack_beep::BeepObject) != STATUS_SUCCESS)
		{
			logs::write_log(xor ("[-] erro geting driver object beep\n"));
			return STATUS_UNSUCCESSFUL;
		}

		//Check if beep object is null
		if (!setup_comunication::hijack_beep::BeepObject)
		{
			logs::write_log(("[-] beep object is null... failure\n"));
			return STATUS_UNSUCCESSFUL;
		}

		DWORD section_size;
		PVOID section_address = pe::get_section_address(setup_comunication::hijack_beep::BeepObject->DriverStart, ".text", &section_size);

#if USE_DEV
		logs::write_log("[?] section .text address: %p - %X\n", section_address, section_size);
		logs::write_log("[?] Beep IRP_MJ_DEVICE_CONTROL: %p\n", setup_comunication::hijack_beep::BeepObject->MajorFunction);
#endif

		if (section_address && section_size)
		{

			DWORD_PTR address_to_jmp = (DWORD_PTR)memory::find_pattern(reinterpret_cast<uintptr_t>(section_address), 0x1000, "\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC", "xxxxxxxxxx");
			if (!address_to_jmp)
			{
				logs::write_log(xor("[?] failed to find space do make a jmp in driver...\n"));
				return STATUS_UNSUCCESSFUL;
			}

			address_to_jmp = (DWORD_PTR)section_address;

#if USE_DEV
			logs::write_log("[?] address to make a jmp: %p\n", address_to_jmp);
#endif			

			BYTE orig[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
			RtlSecureZeroMemory(&orig, sizeof(orig));

			memcpy((PVOID)((ULONG_PTR)orig + 0x0), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x3), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x6), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0x9), x64_antipattern[utils::rand(0, 21)], 3);
			memcpy((PVOID)((ULONG_PTR)orig + 0xC), x64_antipattern[utils::rand(0, 21)], 3);

			if (!memory::WriteToReadOnlyMemory(reinterpret_cast<void*>(address_to_jmp), &orig, sizeof(orig)))
			{
				logs::write_log(xor ("[?] failed to write shellcode...\n"));
				return STATUS_UNSUCCESSFUL;
			}

			DWORD_PTR hook_address = reinterpret_cast<DWORD_PTR>(IoControl);

			BYTE orig1[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
			RtlSecureZeroMemory(&orig1, sizeof(orig1));

			BYTE shell_code[] = { 0x48, 0xB8 }; // mov rax, xxx
			memcpy((PVOID)((ULONG_PTR)orig1 + 0), &shell_code, sizeof(shell_code));


			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(shell_code)), &hook_address, sizeof(void*));

			BYTE patt_unk[] = { 0x48, 0x8B, 0xC0 };	 //mov rax, rax
			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(shell_code) + sizeof(void*)), x64_antipattern[utils::rand(0, 21)], 3);

			BYTE shell_code_end[] = { 0xFF, 0xE0 }; //jmp rax
			memcpy((PVOID)((ULONG_PTR)orig1 + sizeof(patt_unk) + sizeof(shell_code) + sizeof(void*)), &shell_code_end, sizeof(shell_code_end));

			if (!memory::WriteToReadOnlyMemory(reinterpret_cast<void*>(address_to_jmp + sizeof(orig)), &orig1, sizeof(orig1)))
			{
				logs::write_log(xor ("[?] failed to write hook shellcode...\n"));
				return STATUS_UNSUCCESSFUL;
			}

			/*if (!do_kernel_hook_64(reinterpret_cast<void*>(address_to_jmp + sizeof(orig)), reinterpret_cast<void*>(IoControl)))
			{
				logs::write_log(xor("[?] failed to make a jmp: %p\n"), address_to_jmp);
				return STATUS_UNSUCCESSFUL;
			}*/

			
			////Save Original control for driver unload correctly
			setup_comunication::hijack_beep::OriginalBeepControl = (DWORD_PTR)setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];

			////basic hook dispatch for our
			setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = reinterpret_cast<PDRIVER_DISPATCH>(address_to_jmp) /*IoControl*/;

#if USE_DEV
			logs::write_log(("[?] Beep driver object at: %p\n"), setup_comunication::hijack_beep::OriginalBeepControl);
			logs::write_log(("[?] start_comunication in basic_hijack_ioctl\n"));
#endif

			return STATUS_SUCCESS;

		}
		else
			return STATUS_UNSUCCESSFUL;



	}
	else
	{
		logs::write_log("[-] failed to find comunication...\n");
		return STATUS_UNSUCCESSFUL;
	}
}


NTSTATUS stop_comunication(dv_comunication started_comunication)
{
	if (started_comunication == dv_comunication::basic_beep_hijack_ioctl || started_comunication == dv_comunication::basic_beep_hijack_hook_changing_pte)
	{
		if (object::GetDrvObjectByName("Beep.sys", &setup_comunication::hijack_beep::BeepObject) != STATUS_SUCCESS)
		{
			logs::write_log("[-] erro geting driver object beep\n");
			return STATUS_UNSUCCESSFUL;
		}

		//Check if beep object is null
		if (!setup_comunication::hijack_beep::BeepObject)
		{
			logs::write_log(("[-] beep object is null... failure\n"));
			return STATUS_UNSUCCESSFUL;
		}

		//Save Original control for driver unload correctly
		//setup_comunication::hijack_beep::OriginalBeepControl = (DWORD_PTR)setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];
		
		if (setup_comunication::hijack_beep::OriginalBeepControl)
			setup_comunication::hijack_beep::BeepObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PDRIVER_DISPATCH)setup_comunication::hijack_beep::OriginalBeepControl;
		else
			return STATUS_UNSUCCESSFUL;

#if USE_DEV
		
#endif

		return STATUS_SUCCESS;

	}
}