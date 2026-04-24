PIMAGE_SECTION_HEADER TranslateRawSection(PIMAGE_NT_HEADERS nt, DWORD rva)
{
	auto section = IMAGE_FIRST_SECTION(nt);
	for (auto i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
	{
		if (rva >= section->VirtualAddress && rva < section->VirtualAddress + section->Misc.VirtualSize)
		{
			return section;
		}
	}

	return NULL;
}

PVOID TranslateRaw(PBYTE base, PIMAGE_NT_HEADERS nt, DWORD rva)
{
	auto section = TranslateRawSection(nt, rva);
	if (!section)
	{
		return NULL;
	}

	return base + section->PointerToRawData + (rva - section->VirtualAddress);
}

void pe::ResolveRelocations(uintptr_t imageBase, uintptr_t newBase, uintptr_t delta)
{
	const auto dosHeaders = reinterpret_cast<PIMAGE_DOS_HEADER>(imageBase);
	const auto ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS64>(imageBase + dosHeaders->e_lfanew);

	DWORD reloc_va = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;

	if (!reloc_va)
		return;

	auto current_base_relocation = reinterpret_cast<PIMAGE_BASE_RELOCATION>(newBase + reloc_va);
	const auto reloc_end = reinterpret_cast<uint64_t>(current_base_relocation) + ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

	while (current_base_relocation->VirtualAddress && current_base_relocation->VirtualAddress < reloc_end && current_base_relocation->SizeOfBlock)
	{
		uint64_t current_reloc_address = newBase + current_base_relocation->VirtualAddress;
		uint16_t* current_reloc_item = reinterpret_cast<uint16_t*>(reinterpret_cast<uint64_t>(current_base_relocation) + sizeof(IMAGE_BASE_RELOCATION));
		uint32_t current_reloc_count = (current_base_relocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);

		for (auto i = 0u; i < current_reloc_count; ++i)
		{
			const uint16_t type = current_reloc_item[i] >> 12;
			const uint16_t offset = current_reloc_item[i] & 0xFFF;

			if (type == IMAGE_REL_BASED_DIR64)
				*reinterpret_cast<uint64_t*>(current_reloc_address + offset) += delta;
		}

		current_base_relocation = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reinterpret_cast<uint64_t>(current_base_relocation) + current_base_relocation->SizeOfBlock);
	}
}

BOOLEAN pe::ResolveImports(uintptr_t imageBase)
{
	const auto dosHeaders = reinterpret_cast<PIMAGE_DOS_HEADER>(imageBase);
	const auto ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(imageBase + dosHeaders->e_lfanew);

	auto rva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	if (!rva)
	{
		return TRUE;
	}

	auto importDescriptor = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(TranslateRaw(reinterpret_cast<PBYTE>(imageBase), ntHeaders, rva));
	if (!importDescriptor)
	{
		return TRUE;
	}

	for (; importDescriptor->FirstThunk; ++importDescriptor)
	{
		auto moduleName = reinterpret_cast<PCHAR>(TranslateRaw(reinterpret_cast<PBYTE>(imageBase), ntHeaders, importDescriptor->Name));
		if (!moduleName)
		{
			break;
		}

		uintptr_t processModuleBase = NULL;
		size_t processModuleSize = 0;

		modules::GetKernelModuleByName(moduleName, &processModuleBase, &processModuleSize);

		if (!processModuleBase)
		{
			return FALSE;
		}

		for (auto thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(TranslateRaw(reinterpret_cast<PBYTE>(imageBase), ntHeaders, importDescriptor->FirstThunk)); thunk->u1.AddressOfData; ++thunk)
		{
			auto importByName = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(TranslateRaw(reinterpret_cast<PBYTE>(imageBase), ntHeaders, static_cast<DWORD>(thunk->u1.AddressOfData)));

			uintptr_t funcPtr = reinterpret_cast<uintptr_t>(RtlFindExportedRoutineByName(reinterpret_cast<PVOID>(processModuleBase), importByName->Name));

			if (!funcPtr)
			{
				return FALSE;
			}

			thunk->u1.Function = funcPtr;
		}
	}

	return TRUE;
}


PIMAGE_SECTION_HEADER pe::get_section_header(const uintptr_t image_base, const char* section_name)
{
	if (!image_base || !section_name)
		return nullptr;

	const auto pimage_dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(image_base);
	const auto pimage_nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS64>(image_base + pimage_dos_header->e_lfanew);

	auto psection = reinterpret_cast<PIMAGE_SECTION_HEADER>(pimage_nt_headers + 1);

	PIMAGE_SECTION_HEADER psection_hdr = nullptr;

	const auto NumberOfSections = pimage_nt_headers->FileHeader.NumberOfSections;

	for (auto i = 0; i < NumberOfSections; ++i)
	{
		if (strstr((char*)psection->Name, section_name))
		{
			psection_hdr = psection;
			break;
		}

		++psection;
	}

	return psection_hdr;
}


PVOID pe::get_section_address(PVOID driverBase, const char* sectionName, PDWORD Size = NULL) 
{
	// Acessa o cabeçalho do DOS
	PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)driverBase;
	if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) 
	{
		//logs::write_log(xor("[?] invalid MZ\n"));
		return NULL;
	}

	// Acessa o cabeçalho NT
	PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((PBYTE)driverBase + dosHeader->e_lfanew);
	if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) 
	{
		//DbgPrint("Cabeçalho NT inválido\n");
		return NULL;
	}

	// Acessa a tabela de seções
	PIMAGE_SECTION_HEADER sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
	ULONG numberOfSections = ntHeaders->FileHeader.NumberOfSections;

	// Itera sobre as seções para encontrar a que corresponde ao nome fornecido
	for (ULONG i = 0; i < numberOfSections; i++, sectionHeader++) 
	{
		// Comparar o nome da seção (limitado a 8 caracteres)
		if (strncmp((const char*)sectionHeader->Name, sectionName, IMAGE_SIZEOF_SHORT_NAME) == 0)
		{
			PVOID sectionBase = (PVOID)((PBYTE)driverBase + sectionHeader->VirtualAddress);
			//DbgPrint("Seção %s encontrada! Endereço base: %p, Tamanho: %lu bytes\n", sectionName, sectionBase, sectionHeader->Misc.VirtualSize);
			if (Size)
				*Size = sectionHeader->Misc.VirtualSize;

			return sectionBase;
		}
	}

	
	return NULL;
}