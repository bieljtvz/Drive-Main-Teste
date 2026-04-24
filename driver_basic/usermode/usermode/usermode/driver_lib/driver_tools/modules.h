bool driver_utils::modules::GetProcAddressWow64(DWORD procID, HINSTANCE hModule, const char* szProcName, void*& pOut)
{

	BYTE* modBase = reinterpret_cast<BYTE*>(hModule);

	if (!modBase)
	{
		return false;
	}

	BYTE* pe_header = new BYTE[0x1000];
	if (!pe_header)
	{
		return false;
	}

	BYTE* pBuffer = new BYTE[0x1000];
	if (!ReadVirtualMemory(procID, modBase, pBuffer, 0x1000))
	{
		delete[] pBuffer;

		return false;
	}

	auto* pNT = reinterpret_cast<IMAGE_NT_HEADERS32*>(reinterpret_cast<IMAGE_DOS_HEADER*>(pBuffer)->e_lfanew + pBuffer);
	auto* pDir = &pNT->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
	auto ExportSize = pDir->Size;
	auto DirRVA = pDir->VirtualAddress;

	if (!ExportSize)
	{
		delete[] pBuffer;

		return false;
	}

	BYTE* pExpDirBuffer = new BYTE[ExportSize];
	auto* pExportDir = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(pExpDirBuffer);
	if (!ReadVirtualMemory(procID, modBase + DirRVA, pExpDirBuffer, ExportSize))
	{
		delete[] pExpDirBuffer;
		delete[] pBuffer;

		return false;
	}

	BYTE* pBase = pExpDirBuffer - DirRVA;

	auto Forward = [&](DWORD FuncRVA, void*& pForwarded) -> bool
	{
		char pFullExport[MAX_PATH]{ 0 };
		size_t len_out = 0;

		HRESULT hr = StringCchLengthA(reinterpret_cast<char*>(pBase + FuncRVA), sizeof(pFullExport), &len_out);
		if (FAILED(hr) || !len_out)
		{
			return false;
		}

		StringCchCopyA(pFullExport, len_out, reinterpret_cast<char*>(pBase + FuncRVA));

		char* pFuncName = strchr(pFullExport, '.');
		*pFuncName++ = '\0';
		if (*pFuncName == '#')
			pFuncName = reinterpret_cast<char*>(LOWORD(atoi(++pFuncName)));

#ifdef UNICODE

		TCHAR ModNameW[MAX_PATH + 1]{ 0 };
		size_t SizeOut = 0;

		if (mbstowcs_s(&SizeOut, ModNameW, pFullExport, MAX_PATH))
			return GetProcAddressEx_WOW64(hTargetProc, ModNameW, pFuncName, pForwarded);
		else
			return false;
#else


		return GetProcAddressWow64(procID, hModule, pFuncName, pForwarded);


#endif
	};

	if (reinterpret_cast<ULONG_PTR>(szProcName) <= MAXWORD)
	{
		WORD Base = LOWORD(pExportDir->Base - 1);
		WORD Ordinal = LOWORD(szProcName) - Base;
		DWORD FuncRVA = reinterpret_cast<DWORD*>(pBase + pExportDir->AddressOfFunctions)[Ordinal];

		delete[] pExpDirBuffer;
		delete[] pBuffer;

		if (FuncRVA >= DirRVA && FuncRVA < DirRVA + ExportSize)
		{
			return Forward(FuncRVA, pOut);
		}

		pOut = modBase + FuncRVA;

		return true;
	}

	DWORD max = pExportDir->NumberOfNames - 1;
	DWORD min = 0;
	WORD Ordinal = 0;

	while (min <= max)
	{
		DWORD mid = (min + max) / 2;

		DWORD CurrNameRVA = reinterpret_cast<DWORD*>(pBase + pExportDir->AddressOfNames)[mid];
		char* szName = reinterpret_cast<char*>(pBase + CurrNameRVA);

		int cmp = strcmp(szName, szProcName);
		if (cmp < 0)
			min = mid + 1;
		else if (cmp > 0)
			max = mid - 1;
		else
		{
			Ordinal = reinterpret_cast<WORD*>(pBase + pExportDir->AddressOfNameOrdinals)[mid];
			break;
		}
	}

	if (!Ordinal)
	{
		delete[] pExpDirBuffer;
		delete[] pBuffer;

		return false;
	}

	DWORD FuncRVA = reinterpret_cast<DWORD*>(pBase + pExportDir->AddressOfFunctions)[Ordinal];

	delete[] pExpDirBuffer;
	delete[] pBuffer;

	if (FuncRVA >= DirRVA && FuncRVA < DirRVA + ExportSize)
	{
		return Forward(FuncRVA, pOut);
	}

	pOut = modBase + FuncRVA;

	return true;
}
