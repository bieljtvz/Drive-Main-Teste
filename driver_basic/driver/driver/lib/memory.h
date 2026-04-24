

PMMPFN MmPfnDatabase = (PMMPFN)0xFFFFFA8000000000;
ULONG_PTR MmPteBase = 0xFFFFF68000000000U;
ULONG_PTR MmPdeBase = 0xFFFFF6FB40000000U;
ULONG_PTR MmPpeBase = 0xFFFFF6FB7DA00000U;
ULONG_PTR MmPxeBase = 0xFFFFF6FB7DBED000U;//PxeBase is the virtual address  DirectoryTableBase of the system process and cr3
ULONG_PTR MmPxeSelf = 0xFFFFF6FB7DBEDF68U;

#define PTE_BASE    0xFFFFF68000000000UI64
#define PTE_SHIFT 3
#define PTI_SHIFT 12

#define VIRTUAL_ADDRESS_BITS 48
#define VIRTUAL_ADDRESS_MASK ((((ULONG_PTR)1) << VIRTUAL_ADDRESS_BITS) - 1)

//#define MiGetPteAddress(va) \
//    ((PMMPTE)(((((ULONG_PTR)(va) & VIRTUAL_ADDRESS_MASK) >> PTI_SHIFT) << PTE_SHIFT) + PTE_BASE))

__int64 MiGetPteAddress(unsigned __int64 a1)
{
	//return (__int64)(MmPteBase + (((ULONG_PTR)a1 >> 9) & 0x7FFFFFFFF8));
	//return ((a1 >> 9) & 0x7FFFFFFFF8) - 0x98000000000;
	return ((a1 >> 9) & 0x7FFFFFFFF8i64) - 0x98000000000i64;
}

PMMPTE MiGetPdeAddress(IN PVOID VirtualAddress)
{
	return (PMMPTE)(MmPdeBase + (((ULONG_PTR)VirtualAddress >> 18) & 0x3FFFFFF8));
}
PMMPTE MiGetPpeAddress(IN PVOID VirtualAddress)
{
	return (PMMPTE)(MmPpeBase + (((ULONG_PTR)VirtualAddress >> 27) & 0x1FFFF8));
}
PMMPTE MiGetPxeAddress(IN PVOID VirtualAddress)
{
	return ((PMMPTE)MmPxeBase + (((ULONG_PTR)VirtualAddress >> 39) & 0x1FF));
}

PVOID MiGetVirtualAddressMappedByPte(IN PMMPTE PteAddress)
{
	//return ((a1 >> 9) & 0x7FFFFFFFF8i64) - 0x98000000000i64;
	return ((PVOID)((((LONG_PTR)PteAddress - (LONG_PTR)MmPteBase) << 25) >> 16));
}


//Arumar isso
PMMPTE GetPteAddress(PVOID VirtualAddress)
{
	typedef PMMPTE(__fastcall* pfnMiGetPteAddress)(PVOID a1);
	//\x48\xC1\xE9\x09\x48\xB8\xF8\xFF\xFF\xFF\x7F\x00\x00\x00\x48\x23\xC8\x48\xB8\x00\x00\x00\x00\x80\xF6\xFF\xFF\x48\x03\xC1\xC3, xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
	//pfnMiGetPteAddress oMiGetPteAddress = (pfnMiGetPteAddress)0xFFFFF80753C30160;//memory::find_pattern_by_section(L"ntoskrnl.exe", ".text", "\x48\xC1\xE9\x09\x48\xB8\xF8\xFF\xFF\xFF\x7F\x00\x00\x00\x48\x23\xC8\x48\xB8\x00\x00\x00\x00\x80\xF6\xFF\xFF\x48\x03\xC1\xC3", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
	//if (!oMiGetPteAddress)
	//	return nullptr;

	// Função interna que obtém o endereço da Page Table Entry (PTE) de um endereço virtual
	//return (PMMPTE)oMiGetPteAddress((PVOID)VirtualAddress);
	return (PMMPTE)MiGetPteAddress((__int64)VirtualAddress);

}

BOOLEAN IsUserAddress(PVOID Address) {
	return reinterpret_cast<SIZE_T>(Address) < (static_cast<SIZE_T>(1) << (8 * sizeof(SIZE_T) - 1));
}

BOOLEAN IsKernelAddress(PVOID Address) 
{
	return reinterpret_cast<SIZE_T>(Address) >= (static_cast<SIZE_T>(1) << (8 * sizeof(SIZE_T) - 1));
}

BOOLEAN IsPhysicalAddress(ULONGLONG address)
{

	PHYSICAL_ADDRESS PhysicalAddress;	
	PhysicalAddress.QuadPart = address; // Exemplo de endereço físico

	PVOID virtualAddress;

	// Mapeia o endereço físico para o espaço de endereço virtual
	virtualAddress = MmMapIoSpace(PhysicalAddress, PAGE_SIZE, MmNonCached);

	if (virtualAddress)
	{
		// Endereço físico é mapeado corretamente
		MmUnmapIoSpace(virtualAddress, PAGE_SIZE);
		return TRUE;
	}

	// Falha ao mapear, então não é um endereço físico válido
	return FALSE;
}

bool data_compare(const char* pdata, const char* bmask, const char* szmask)
{
	for (; *szmask; ++szmask, ++pdata, ++bmask)
	{
		if (*szmask == 'x' && *pdata != *bmask)
			return false;
	}

	return !*szmask;
}


NTSTATUS memory::BasicReadVirtualMemory(HANDLE PID, PVOID SourceAddress, PVOID TargetAddress, SIZE_T Size)
{

	if (!SourceAddress || !TargetAddress || !Size)
		return STATUS_UNSUCCESSFUL;

	NTSTATUS rst = STATUS_SUCCESS;
	SIZE_T Result;
	PEPROCESS SourceProcess;

	rst = PsLookupProcessByProcessId(PID, &SourceProcess);
	if(rst != STATUS_SUCCESS)
		return rst;

	if (!SourceProcess)
		return STATUS_UNSUCCESSFUL;

	__try
	{
		rst = MmCopyVirtualMemory(SourceProcess, SourceAddress, PsGetCurrentProcess(), TargetAddress, Size, KernelMode, &Result);
		if (rst != STATUS_SUCCESS)
		{
			ObDereferenceObject(SourceProcess);
			return rst;
		}

		if (!Result)
		{
			ObDereferenceObject(SourceProcess);
			return STATUS_UNSUCCESSFUL;
		}

		ObDereferenceObject(SourceProcess);

		return STATUS_SUCCESS;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return STATUS_ACCESS_DENIED;
	}
}

NTSTATUS memory::BasicWriteVirtualMemory(HANDLE PID, PVOID SourceAddress, PVOID TargetAddress, SIZE_T Size)
{

	if (!SourceAddress || !TargetAddress || !Size)
		return STATUS_UNSUCCESSFUL;

	NTSTATUS rst = STATUS_SUCCESS;
	SIZE_T Result;
	PEPROCESS SourceProcess;

	rst = PsLookupProcessByProcessId(PID, &SourceProcess);
	if (rst != STATUS_SUCCESS)
		return rst;

	if (!SourceProcess)
		return STATUS_UNSUCCESSFUL;
	
	__try
	{
		rst = MmCopyVirtualMemory(PsGetCurrentProcess(), TargetAddress, SourceProcess, SourceAddress, Size, KernelMode, &Result);
		if (rst != STATUS_SUCCESS)
		{
			ObDereferenceObject(SourceProcess);
			return rst;
		}

		if (!Result)
		{
			ObDereferenceObject(SourceProcess);
			return STATUS_UNSUCCESSFUL;
		}

		ObDereferenceObject(SourceProcess);
		return STATUS_SUCCESS;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return STATUS_ACCESS_DENIED;
	}
}

PVOID memory::BasicAllocVirtualMemory(HANDLE PID, ULONG AllocType, ULONG Protection, SIZE_T Size)
{
	NTSTATUS Status = STATUS_SUCCESS;
	KAPC_STATE apc;

	PVOID Addy = 0;

	PEPROCESS pProcess;

	if (PsLookupProcessByProcessId(PID, &pProcess) != STATUS_SUCCESS)
		return NULL;

	KeStackAttachProcess(pProcess, &apc);
	Status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &Addy, 0, &Size, AllocType, Protection);
	KeUnstackDetachProcess(&apc);

	if (!NT_SUCCESS(Status))
	{

#if USE_DEV
		logs::write_log(xor ("[-] ZwAllocateVirtualMemory Failed: [%p] [%i - %X - %X - %X]\n"), Status, PID,  AllocType,  Protection,  Size);
#endif

		ObDereferenceObject(pProcess);
		return 0;
	}

	ObDereferenceObject(pProcess);

	return Addy;
}

NTSTATUS memory::BasicProtectVirtualMemory(HANDLE PID, PVOID Address, SIZE_T Size, ULONG NewProtection, PULONG OldProtect)
{


	typedef NTSTATUS(*pfnZwProtectVirtualMemory)(IN HANDLE ProcessHandle, IN OUT PVOID* BaseAddress, IN OUT SIZE_T* NumberOfBytesToProtect, IN ULONG NewAccessProtection, OUT PULONG OldAccessProtection);
	static pfnZwProtectVirtualMemory ZwProtectVirtualMemory = NULL;

	if (!ZwProtectVirtualMemory)
	{
		UNICODE_STRING routineName;
		RtlInitUnicodeString(&routineName, L"ZwProtectVirtualMemory"); // not exported win7
		ZwProtectVirtualMemory = (pfnZwProtectVirtualMemory)MmGetSystemRoutineAddress(&routineName);

		if (!ZwProtectVirtualMemory)
		{
#if USE_DEV
			logs::write_log(xor ("[-] ZwProtectVirtualMemory not found\n"));
#endif
			return STATUS_UNSUCCESSFUL;
		}
		
	}

	NTSTATUS Status = STATUS_SUCCESS;
	KAPC_STATE apc;

	PEPROCESS pProcess;
	
	if (PsLookupProcessByProcessId(PID, &pProcess) != STATUS_SUCCESS)
		return STATUS_UNSUCCESSFUL;

	KeStackAttachProcess(pProcess, &apc);
	Status = ZwProtectVirtualMemory(ZwCurrentProcess(), &Address, &Size, NewProtection, OldProtect);
	KeUnstackDetachProcess(&apc);

	ObDereferenceObject(pProcess);

	return Status;
}

NTSTATUS memory::BasicFreeVirtualMemory(HANDLE PID, PVOID Address, SIZE_T Size, ULONG FreeType)
{
	KAPC_STATE apc;
	PEPROCESS pProcess;

	auto status = PsLookupProcessByProcessId(PID, &pProcess);

	if (status != STATUS_SUCCESS)
		return STATUS_UNSUCCESSFUL;

	KeStackAttachProcess(pProcess, &apc);
	status = ZwFreeVirtualMemory(ZwCurrentProcess(), &Address, &Size, FreeType);
	KeUnstackDetachProcess(&apc);

	ObDereferenceObject(pProcess);

	return status;
}

NTSTATUS ReadPhysAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* read)
{
	if (!address)
		return STATUS_UNSUCCESSFUL;

	MM_COPY_ADDRESS addr = { 0 };
	addr.PhysicalAddress.QuadPart = (LONGLONG)address;
	return MmCopyMemory(buffer, addr, size, MM_COPY_MEMORY_PHYSICAL, read);
}

NTSTATUS WritePhysAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* written)
{
	if (!address)
		return STATUS_UNSUCCESSFUL;

	PHYSICAL_ADDRESS addr = { 0 };
	addr.QuadPart = (LONGLONG)address;

	auto mapped_mem = MmMapIoSpaceEx(addr, size, PAGE_READWRITE);

	if (!mapped_mem)
		return STATUS_UNSUCCESSFUL;

	memcpy(mapped_mem, buffer, size);

	if(written)
		*written = size;
	MmUnmapIoSpace(mapped_mem, size);
	return STATUS_SUCCESS;
}

unsigned long long translateaddress(unsigned long long processdirbase, unsigned long long address)
{
	processdirbase &= ~0xf;

#define PAGE_OFFSET_SIZE 12

	static const unsigned long long mask = (~0xfull << 8) & 0xfffffffffull;

	unsigned long long pageoffset = address & ~(~0ul << PAGE_OFFSET_SIZE);
	unsigned long long pte = ((address >> 12) & (0x1ffll));
	unsigned long long pt = ((address >> 21) & (0x1ffll));
	unsigned long long pd = ((address >> 30) & (0x1ffll));
	unsigned long long pdp = ((address >> 39) & (0x1ffll));

	SIZE_T readsize = 0;
	unsigned long long pdpe = 0;
	ReadPhysAddress((void*)(processdirbase + 8 * pdp), &pdpe, sizeof(pdpe), &readsize);
	if (~pdpe & 1)
		return 0;

	unsigned long long pde = 0;
	ReadPhysAddress((void*)((pdpe & mask) + 8 * pd), &pde, sizeof(pde), &readsize);
	if (~pde & 1)
		return 0;

	if (pde & 0x80)
		return (pde & (~0ull << 42 >> 12)) + (address & ~(~0ull << 30));

	unsigned long long ptraddr = 0;
	ReadPhysAddress((void*)((pde & mask) + 8 * pt), &ptraddr, sizeof(ptraddr), &readsize);
	if (~ptraddr & 1)
		return 0;

	if (ptraddr & 0x80)
		return (ptraddr & mask) + (address & ~(~0ull << 21));

	address = 0;
	ReadPhysAddress((void*)((ptraddr & mask) + 8 * pte), &address, sizeof(address), &readsize);
	address &= mask;

	if (!address)
		return 0;

	return address + pageoffset;
}

NTSTATUS memory::ReadPhysMemory(PEPROCESS process, PVOID address, PVOID buffer, SIZE_T size, SIZE_T* read = NULL)
{
	auto process_dirbase = utils::GetProcessDirectoryBase(process);
	if (!process_dirbase)
	{
#if USE_DEV
		logs::write_log("[?] GetProcessDirectoryBase failed...\n");
#endif
		return STATUS_UNSUCCESSFUL;
	}

	SIZE_T curoffset = 0;
	while (size)
	{
		auto addr = translateaddress(process_dirbase, (ULONG64)address + curoffset);
		if (!addr) 
			return STATUS_UNSUCCESSFUL;

		ULONG64 readsize = min(PAGE_SIZE - (addr & 0xFFF), size);
		SIZE_T readreturn = 0;
		auto readstatus = ReadPhysAddress((void*)addr, (PVOID)((ULONG64)buffer + curoffset), readsize, &readreturn);
		size -= readreturn;
		curoffset += readreturn;
		if (readstatus != STATUS_SUCCESS) 
			break;
		if (readreturn == 0)
			break;
	}
	
	if(read)
		*read = curoffset;

	return STATUS_SUCCESS;
}

NTSTATUS memory::WritePhysMemory(PEPROCESS process, PVOID address, PVOID buffer, SIZE_T size, SIZE_T* written = NULL)
{
	auto process_dirbase = utils::GetProcessDirectoryBase(process);

	SIZE_T curoffset = 0;
	while (size)
	{
		auto addr = translateaddress(process_dirbase, (ULONG64)address + curoffset);
		if (!addr) 
			return STATUS_UNSUCCESSFUL;

		ULONG64 writesize = min(PAGE_SIZE - (addr & 0xFFF), size);
		SIZE_T written = 0;
		auto writestatus = WritePhysAddress((void*)addr, (PVOID)((ULONG64)buffer + curoffset), writesize, &written);
		size -= written;
		curoffset += written;
		if (writestatus != STATUS_SUCCESS) break;
		if (written == 0) break;
	}

	if(written)
		*written = curoffset;

	return STATUS_SUCCESS;
}

bool memory::WriteToReadOnlyMemory(void* address, void* buffer, size_t size)
{
	PMDL Mdl = IoAllocateMdl(address, size, FALSE, FALSE, NULL);

	if (!Mdl)
	{
#if USE_DEV
		logs::write_log(xor("[-] failed to write_to_read_only_memory[IoAllocateMdl]\n"));
#endif
		return false;
	}

	MmProbeAndLockPages(Mdl, KernelMode, IoReadAccess);

	PVOID Mapping = MmMapLockedPagesSpecifyCache(Mdl, KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
	if (!Mapping)
	{
#if USE_DEV
		logs::write_log(xor ("[-] failed to write_to_read_only_memory[MmMapLockedPagesSpecifyCache]\n"));
#endif
		MmUnlockPages(Mdl);
		IoFreeMdl(Mdl);
		return false;
	}

	if (MmProtectMdlSystemAddress(Mdl, PAGE_READWRITE) != STATUS_SUCCESS)
	{
#if USE_DEV
		logs::write_log(xor ("[-] failed to write_to_read_only_memory[MmProtectMdlSystemAddress]\n"));
#endif
		MmUnmapLockedPages(Mapping, Mdl);
		MmUnlockPages(Mdl);
		IoFreeMdl(Mdl);
		return false;
	}

	RtlCopyMemory(Mapping, buffer, size);

	MmUnmapLockedPages(Mapping, Mdl);
	MmUnlockPages(Mdl);
	IoFreeMdl(Mdl);

	return true;
}

uintptr_t memory::find_pattern(const uintptr_t base, const size_t size, const char* bmask, const char* szmask)
{
	for (size_t i = 0; i < size; ++i)
		if (data_compare(reinterpret_cast<const char*>(base + i), bmask, szmask))
			return base + i;

	return 0;
}

uintptr_t memory::find_pattern_by_section(const wchar_t* szmodule, const char* szsection, const char* bmask, const char* szmask)
{
	if (!szmodule || !szsection || !bmask || !szmask)
		return 0;

	const auto* pldr_entry = utils::get_ldr_data_by_name(szmodule);

	if (!pldr_entry)
	{
		logs::write_log("[-] failed get_ldr_data_by_name\n");
		return 0;
	}

	const auto  module_base = reinterpret_cast<uintptr_t>(pldr_entry->DllBase);
	const auto* psection = pe::get_section_header(reinterpret_cast<uintptr_t>(pldr_entry->DllBase), szsection);

	return psection ? memory::find_pattern(module_base + psection->VirtualAddress, psection->Misc.VirtualSize, bmask, szmask) : 0;
}

__int64 search_byte_sequence(unsigned __int64 base, unsigned __int64 size, unsigned char byte_sequence[])
{
	for (int i = 0; i < size - sizeof(byte_sequence); ++i)
	{
		if (RtlCompareMemory((void*)(base + i), byte_sequence, sizeof(byte_sequence)) == sizeof(byte_sequence))
		{
			return base + i;
		}
	}

	return 0;
}

BOOL memory::SafeReadKrnlAddr1(PVOID TargetAddress, PVOID AllocatedBuffer, ULONG LengthYouWantToRead)
{
	BOOL b = FALSE;
	PHYSICAL_ADDRESS PA;
	PA = MmGetPhysicalAddress(TargetAddress);
	if (PA.QuadPart)
	{
		PVOID NewVA = MmMapIoSpace(PA, LengthYouWantToRead, MmNonCached);
		if (NewVA)
		{
			memcpy(AllocatedBuffer, NewVA, LengthYouWantToRead);
			MmUnmapIoSpace(NewVA, LengthYouWantToRead);
			b = TRUE;
		}
		else
		{
#if USE_DEV
			logs::write_log(xor ("[-] failed MmMapIoSpace\n"));
#endif
		}
	}
	else
	{
#if USE_DEV
		logs::write_log(xor ("[-] failed MmGetPhysicalAddress\n"));
#endif
	}
	return b;
}

NTSTATUS memory::SafeReadKrnlAddr2(PVOID TargetAddress, PVOID AllocatedBuffer, ULONG LengthYouWantToRead)
{
	typedef struct _MM_COPY_ADDRESS {
		union {
			PVOID            VirtualAddress;
			PHYSICAL_ADDRESS PhysicalAddress;
		};
	} MM_COPY_ADDRESS, * PMMCOPY_ADDRESS;

#define MM_COPY_MEMORY_PHYSICAL             0x1
#define MM_COPY_MEMORY_VIRTUAL              0x2

	typedef NTSTATUS(*pfnMmCopyMemory)(PVOID TargetAddress, MM_COPY_ADDRESS SourceAddress, SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred); //doenst has on win7
	static pfnMmCopyMemory MmCopyMemory;

	if (!MmCopyMemory)
	{
		UNICODE_STRING routineName;
		RtlInitUnicodeString(&routineName, L"MmCopyMemory");
		MmCopyMemory = (pfnMmCopyMemory)MmGetSystemRoutineAddress(&routineName);		
	}

	NTSTATUS status = STATUS_UNSUCCESSFUL;

	if (!MmCopyMemory)
	{

#if USE_DEV
		logs::write_log(xor ("[-] MmCopyMemory not found\n"));
#endif

		return status;
	}

	PVOID NonPagedBuffer = ExAllocatePool(NonPagedPool, LengthYouWantToRead);
	if (NonPagedBuffer)
	{
		SIZE_T NumberOfBytesTransferred;
		MM_COPY_ADDRESS AddrToRead;
		AddrToRead.VirtualAddress = TargetAddress;
		status = MmCopyMemory(NonPagedBuffer, AddrToRead, LengthYouWantToRead, MM_COPY_MEMORY_VIRTUAL, &NumberOfBytesTransferred);
		if (STATUS_SUCCESS == status)
			memcpy(AllocatedBuffer, NonPagedBuffer, NumberOfBytesTransferred);
		else
		{
#if USE_DEV
			logs::write_log(xor ("[-] MmCopyMemory status %X | TargetAddress: %p Size: %X\n"), status, TargetAddress, LengthYouWantToRead);
#endif
		}
		ExFreePool(NonPagedBuffer);
	}
	else
	{
#if USE_DEV
		logs::write_log(xor ("[-] ExAllocatePool for SafeReadKrnlAddr2 error\n"));
#endif
	}

	return status;
}

void memory::write_protect_off()
{
	auto cr0 = __readcr0();
	cr0 &= 0xfffffffffffeffff;
	__writecr0(cr0);
	_disable();
}

void memory::write_protect_on()
{
	auto cr0 = __readcr0();
	cr0 |= 0x10000;
	_enable();
	__writecr0(cr0);
}



uint64_t get_physical_address_by_virtual(void* virtual_address)
{
	return MmGetPhysicalAddress(virtual_address).QuadPart;
}

uint64_t get_virtual_address_by_physical(uint64_t physical_address)
{
	PHYSICAL_ADDRESS phys_addr = { 0 };
	phys_addr.QuadPart = physical_address;

	return (uint64_t)(MmGetVirtualForPhysical(phys_addr));
}

bool change_address_protection(PVOID VirtualAddress, SIZE_T Size, ULONG NewDataProtection)
{
	
	// Aloca um MDL para a região da seção .data
	PMDL mdl = IoAllocateMdl(VirtualAddress, (ULONG)Size, FALSE, FALSE, NULL);
	if (mdl == NULL) 
	{
#if USE_DEV
		logs::write_log(xor("[-] failed to allocatemdl\n"));
#endif
		return false;
	}	

	// Constrói o MDL para a memória não paginada
	//MmBuildMdlForNonPagedPool(mdl);	

	MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
	PVOID Mapping = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
	if (!Mapping)
	{
#if USE_DEV
		logs::write_log(xor ("[-] failed to write_to_read_only_memory[MmMapLockedPagesSpecifyCache]\n"));
#endif
		MmUnlockPages(mdl);
		IoFreeMdl(mdl);
		return false;
	}


	// Alterar a proteção da seção .data para PAGE_EXECUTE_READWRITE
	NTSTATUS status = MmProtectMdlSystemAddress(mdl, NewDataProtection);
	if (!NT_SUCCESS(status)) 
	{
#if USE_DEV
		logs::write_log(xor("[?] MmProtectMdlSystemAddress failed: 0x%X\n"), status);
#endif
		MmUnmapLockedPages(Mapping, mdl);
		MmUnlockPages(mdl);
		IoFreeMdl(mdl);
		return false;
	}

	MmUnmapLockedPages(Mapping, mdl);
	MmUnlockPages(mdl);
	IoFreeMdl(mdl);
	//// Libera o MDL após a operação
	//IoFreeMdl(mdl);	
	return true;
}

//BOOL ChangePageProtection(PVOID address, ULONG protectionFlags)
//{
//	PMMPTE pte;
//
//	// Desativa interrupções para garantir que a operação seja atômica
//	KIRQL oldIrql = KeRaiseIrqlToDpcLevel();
//
//	// Obtém o endereço do PTE para o endereço virtual
//	pte = MiGetPteAddress(address);
//	if (!pte)
//	{
//#if USE_DEV
//		logs::write_log(xor ("[-] MiGetPteAddress failed %p\n"), address);
//#endif
//		KeLowerIrql(oldIrql);
//		return false;
//	}
//
//	// Checa se o PTE é válido
//	if (pte->u.Hard.Valid) 
//	{
//		// Muda as permissões da página no PTE
//		pte->u.Hard.Write = (protectionFlags & PAGE_READWRITE) ? 1 : 0;
//		pte->u.Hard.NoExecute = (protectionFlags & PAGE_EXECUTE) ? 0 : 1;
//	}
//
//	// Restaura o nível de IRQL
//	KeLowerIrql(oldIrql);
//
//	// Inválida a página no cache de TLB para garantir que a mudança tenha efeito
//	__invlpg(address);
//
//	return true;
//}

ULONG64 PsGetDirbase(PEPROCESS proc)
{
	return ((*(_cr3*)((BYTE*)proc + 0x28)).dirbase);
}

bool do_kernel_hook_64(void *source , void* dest)
{
	if (!dest)
		return false;

	if (!source)
		return false;	
					/*mov rax, rax */ /*          mov rax, 0x0000000000000000                 */  /*jmp,rax*/
	BYTE orig[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	RtlSecureZeroMemory(&orig, sizeof(orig));

	BYTE patt_unk[] = { 0x48, 0x8B, 0xC0 };	 //mov rax, rax
	memcpy((PVOID)((ULONG_PTR)orig + 0x0), &patt_unk, sizeof(patt_unk));

	BYTE shell_code[] = { 0x48, 0xB8 }; // mov rax, xxx
	memcpy((PVOID)((ULONG_PTR)orig + sizeof(patt_unk)), &shell_code, sizeof(shell_code));
	
	uintptr_t hook_address = reinterpret_cast<uintptr_t>(dest);
	memcpy((PVOID)((ULONG_PTR)orig + sizeof(patt_unk) + sizeof(shell_code)), &hook_address, sizeof(void*));

	BYTE shell_code_end[] = { 0xFF, 0xE0 }; //jmp rax
	memcpy((PVOID)((ULONG_PTR)orig + sizeof(patt_unk) + sizeof(shell_code) + sizeof(void*)), &shell_code_end, sizeof(shell_code_end));
		
	if (!memory::WriteToReadOnlyMemory(source, &orig, sizeof(orig)))
	{
#if USE_DEV
		logs::write_log("[?] failed to WriteToReadOnlyMemory\n");
#endif

		return false;
	}



	return true;
}

__int64 find_pte_base()
{
	unsigned char MiGetPteAddress_sequence[] =
	{
		0x48, 0xC1, 0xE9, 0x09, 0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x48, 0x23, 0xC8, 0x48, 0xB8
	};

	DWORD size;
	PVOID kernel_base = modules::GetDriverBase(xor ("ntoskrnl.exe"), &size);
	if (!kernel_base || !size)
	{
#if USE_DEV
		logs::write_log("[?] GetDriverBase failed\n");
#endif
		return NULL;
	}

	unsigned __int64 result = search_byte_sequence(unsigned __int64(kernel_base), unsigned __int64(size), MiGetPteAddress_sequence);

	return result ? *(unsigned __int64*)(result + sizeof(MiGetPteAddress_sequence)) : 0;

}

unsigned __int64 resolve_pte_for_virtual_address(unsigned __int64 virtual_address)
{
	auto MiGetPteAddress = [](unsigned __int64 a1) -> unsigned __int64
	{
		unsigned __int64 pte_base = find_pte_base();

		return pte_base ? ((a1 >> 9) & 0x7FFFFFFFF8) + pte_base : 0;
	};

	return MiGetPteAddress(virtual_address);
}