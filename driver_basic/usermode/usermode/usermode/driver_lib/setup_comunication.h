enum dv_comunication
{
	basic_create_ioctl,
	basic_beep_hijack_ioctl,
	basic_rw_process_memory
};

namespace comunication_cfg
{
	char ComGetLastError[256];
	int comunication = -1;
	bool comunication_started = 0;
	HANDLE UserModeHandleProcess;
	

	namespace functions
	{

		bool start_comunication(int comunication_method);
		
		bool attach_process(DWORD process_id)
		{
			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
			{
				return attach_to_process(process_id);
			}
			else if (comunication == dv_comunication::basic_rw_process_memory)
			{
				UserModeHandleProcess = OpenProcess(PROCESS_ALL_ACCESS, NULL, process_id);
				if (!UserModeHandleProcess || UserModeHandleProcess == INVALID_HANDLE_VALUE)
				{
					sprintf(ComGetLastError, xor ("failed to open process (%X)\n"), GetLastError());
					return false;
				}
				else
					return true;
			}
			else
			return false;
		}

		template <class cData>
		cData read_buffered(DWORD_PTR Address)
		{
			cData B;

			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
				ReadVirtualMemoryBuffered(ioctl_cfg::target_process, Address, &B, sizeof(B));

			return B;
		}


		template <class cData>
		cData read(DWORD_PTR Address)
		{
			cData B;

			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
				ReadVirtualMemory(ioctl_cfg::target_process, (LPVOID)Address, &B, sizeof(B));
			else if (comunication == dv_comunication::basic_rw_process_memory)
				ReadProcessMemory(UserModeHandleProcess, (LPVOID)Address, &B, sizeof(B), NULL);

			return B;
		}		

		template <typename ReadType>
		bool read(DWORD64 Address, ReadType& Value, int Size)
		{	
			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
			{
				ReadVirtualMemory(ioctl_cfg::target_process, (LPVOID)Address, &Value, Size);
				return true;
			}
			else if (comunication == dv_comunication::basic_rw_process_memory)
			{
				SIZE_T size_readed;
				if (ReadProcessMemory(UserModeHandleProcess, reinterpret_cast<LPCVOID>(Address), &Value, Size, &size_readed))
					return true;
			}

			return false;
		}

		bool read(DWORD64 Address, LPVOID Value, int Size)
		{
			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
			{
				ReadVirtualMemory(ioctl_cfg::target_process, (LPVOID)Address, &Value, Size);
				return true;
			}
			else if (comunication == dv_comunication::basic_rw_process_memory)
			{
				if (ReadProcessMemory(UserModeHandleProcess, (LPCVOID)(Address), Value, Size, 0))
					return true;
			}

			return false;
		}

		char* Readchar(DWORD64 ReadAddress, int size)
		{
			char Buffer[1028]{};
			ZeroMemory(Buffer, sizeof(Buffer));
			SIZE_T numbytes = 0;
			read(ReadAddress, Buffer, sizeof(Buffer));
			//ReadProcessMemory(comunication_cfg::UserModeHandleProcess, (PVOID)ReadAddress, ret, size, &numbytes);
			return Buffer;
		}

		bool ReadToString(DWORD64 ReadAddress, char* string_to_read, int size)
		{
			if (!string_to_read)
				return false;

			SIZE_T numbytes = 0;
			comunication_cfg::functions::read(ReadAddress, *string_to_read, size);
			return true;
		}

		bool ReadToWString(DWORD64 ReadAddress, wchar_t* string_to_read, int size)
		{
			if (!string_to_read)
				return false;

			SIZE_T numbytes = 0;
			comunication_cfg::functions::read(ReadAddress, *string_to_read, size);
			return true;
		}

		template<typename T>
		bool read_array(uint64_t address, T* array, size_t len)
		{
			comunication_cfg::functions::read(address, array, sizeof(T) * len);
			return true;
		}

		template <class t>
		void write(uintptr_t address, t value)
		{			
			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
				WriteVirtualMemory(ioctl_cfg::target_process, (LPVOID)address, &value, sizeof(t));
			else if (comunication == dv_comunication::basic_rw_process_memory)
				WriteProcessMemory(UserModeHandleProcess, (LPVOID)address, &value, sizeof(t), NULL);
			else
				return;

			return;
		}


		template <class cData>
		cData read_phys(DWORD_PTR Address)
		{
			cData B;			
			ReadPhysMemory(ioctl_cfg::target_process, (LPVOID)Address, &B, sizeof(B));	
			return B;
		}

		bool read_phys(DWORD64 Address, LPVOID Value, int Size)
		{
			return ReadPhysMemory(ioctl_cfg::target_process, (LPVOID)Address, Value, Size);
		}

		template <class t>
		void write_phys(uintptr_t address, t value)
		{
			
			WritePhysMemory(ioctl_cfg::target_process, (LPVOID)address, &value, sizeof(t));
			return;
		}

		DWORD_PTR get_base_address(const char* module_name, PDWORD outsize = NULL)
		{

			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
			{
				DWORD_PTR BaseAddress;
				DWORD size;
				
				if (!ModuleBaseInfo(ioctl_cfg::target_process, module_name, &BaseAddress, &size))
					return NULL;

				if (outsize)
					*outsize = size;

				return BaseAddress;

			}

			if (comunication == dv_comunication::basic_rw_process_memory)
			{
				MODULEINFO* ModuleInf = modules::get_module_info_by_name(UserModeHandleProcess, module_name);
				
				if (!ModuleInf)
					return NULL;


				if (!ModuleInf->lpBaseOfDll || !ModuleInf->SizeOfImage)
					return NULL;

				if (outsize)
					*outsize = ModuleInf->SizeOfImage;

				DWORD_PTR module_base = (DWORD_PTR)ModuleInf->lpBaseOfDll;		

				free(ModuleInf);

				return module_base;

			}

		}

		bool protect_virtual_memory(DWORD_PTR address, ULONG protect, SIZE_T size, PDWORD OldProtect)
		{
			if (comunication == dv_comunication::basic_beep_hijack_ioctl)
				return ProtectVirtualMemory(ioctl_cfg::target_process, address, protect, size, OldProtect);
			else
				return VirtualProtectEx(UserModeHandleProcess, (LPVOID)address, size, protect, OldProtect);
		}

		DWORD_PTR find_pattern_ida_external(DWORD_PTR ModuleBaseAddress, void* address, DWORD size1, const std::string& pattern)
		{
			//MODULEINFO mInfo = GetModuleInfo(module);
			char* readed_bytes = new char[size1 + 0x1000];;
			if (!readed_bytes)
				return NULL;


			if (!read((DWORD64)address, *readed_bytes, size1))
				return NULL;

			DWORD_PTR base = (DWORD_PTR)readed_bytes;
			DWORD size = (DWORD)size1;

			// Преобразуем строку IDA-стиля в байты и маску
			std::vector<BYTE> patternBytes;
			std::vector<bool> patternMask;

			for (size_t i = 0; i < pattern.size(); )
			{
				if (pattern[i] == ' ')
				{
					i++;
					continue;
				}
				if (pattern[i] == '?')
				{
					patternBytes.push_back(0x00);
					patternMask.push_back(false);
					if (i + 1 < pattern.size() && pattern[i + 1] == '?')
						i++;
				}
				else
				{
					patternBytes.push_back(static_cast<BYTE>(std::strtoul(pattern.substr(i, 2).c_str(), nullptr, 16)));
					patternMask.push_back(true);
					i++;
				}
				i++;
			}

			// Поиск паттерна по байтам и маске
			for (DWORD i = 0; i < size - patternBytes.size(); i++)
			{
				bool found = true;
				for (DWORD j = 0; j < patternBytes.size(); j++)
				{
					if (patternMask[j] && patternBytes[j] != *(BYTE*)(base + i + j))
					{
						found = false;
						break;
					}
				}
				if (found)
				{
					if(ModuleBaseAddress == (DWORD_PTR)address)
						return ModuleBaseAddress + i;
					else
						return ModuleBaseAddress + (DWORD_PTR)address + i;
				}
			}
			return NULL;
		}
		


	}

}

bool comunication_cfg::functions::start_comunication(int comunication_method)
{

	comunication_cfg::comunication = comunication_method;

	if (comunication_method == dv_comunication::basic_create_ioctl)
	{
		ioctl_cfg::hDriver = CreateFileA("\\\\.\\infestation", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
		if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		{
			logs::write_log(xor ("[?] failed to normal ioctl %X\n"), GetLastError());
			CloseHandle(ioctl_cfg::hDriver);
			return false;
		}

		/*typedef struct _KERNEL_STATUSDRIVER_REQUEST
		{
			int  send_status;
			DWORD PID;
		} KERNEL_STATUSDRIVER_REQUEST, * PKERNEL_STATUSDRIVER_REQUEST;

		KERNEL_STATUSDRIVER_REQUEST  StatusDriver;
		StatusDriver.PID = GetCurrentProcessId();

		DWORD Return;
		if (!DeviceIoControl(ioctl_cfg::hDriver, IO_STATUSDRIVER_REQUEST, &StatusDriver, sizeof(StatusDriver), &StatusDriver, sizeof(StatusDriver), &Return, 0))
		{
			logs::write_log(xor ("[-] failed to call beep device (%X)\n"), GetLastError());
			CloseHandle(ioctl_cfg::hDriver);
			return false;
		}

		if (StatusDriver.send_status != 255)
		{
			logs::write_log(xor ("[?] beep device status invalid %i\n"), StatusDriver.send_status);
			CloseHandle(ioctl_cfg::hDriver);
			return false;
		}*/

#if USE_DEV 
		logs::write_log(xor ("[?] Normal Dispatch connected\n"));
#endif

		comunication_started = true;

		return true;
	}
	
	if (comunication_method == dv_comunication::basic_beep_hijack_ioctl)
	{

#if USE_DEV 
		logs::write_log(xor("[?] basic_beep_hijack_ioctl initialing...\n"));
#endif

		//hDriver = CreateFileA("\\Device\\Beep", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);

		typedef VOID(NTAPI* pfnRtlInitUnicodeString)(_Out_ PUNICODE_STRING DestinationString, _In_opt_z_ __drv_aliasesMem PCWSTR SourceString);
		pfnRtlInitUnicodeString RtlInitUnicodeString = (pfnRtlInitUnicodeString)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlInitUnicodeString");

		using f_NtCreateFile = NTSTATUS(*)(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK   IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
		f_NtCreateFile NtCreateFile = (f_NtCreateFile)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");


		UNICODE_STRING uszDeviceName;
		OBJECT_ATTRIBUTES BeepObjectAttributes;
		RtlInitUnicodeString(&uszDeviceName, L"\\Device\\Beep");

		InitializeObjectAttributes(&BeepObjectAttributes, &uszDeviceName, 0, NULL, NULL);

		IO_STATUS_BLOCK IoStatus;
		NTSTATUS ntOut = NtCreateFile(&ioctl_cfg::hDriver, FILE_ALL_ACCESS, &BeepObjectAttributes, &IoStatus, NULL, 0, 0x3, 0x3, 0, 0, 0);

		if (ioctl_cfg::hDriver == INVALID_HANDLE_VALUE)
		{
			logs::write_log(xor("[-] Beep dispatch failed too... Unload the driver\n"));
			return false;
		}

		typedef struct _KERNEL_STATUSDRIVER_REQUEST
		{
			int  send_status;
			DWORD PID;
		} KERNEL_STATUSDRIVER_REQUEST, * PKERNEL_STATUSDRIVER_REQUEST;

		KERNEL_STATUSDRIVER_REQUEST  StatusDriver;
		StatusDriver.PID = GetCurrentProcessId();

		DWORD Return;
		if (!DeviceIoControl(ioctl_cfg::hDriver, IO_STATUSDRIVER_REQUEST, &StatusDriver, sizeof(StatusDriver), &StatusDriver, sizeof(StatusDriver), &Return, 0))
		{
			logs::write_log(xor ("[-] failed to call beep device (%X)\n"), GetLastError());
			CloseHandle(ioctl_cfg::hDriver);
			return false;
		}

		if (StatusDriver.send_status != 255)		
		{
			logs::write_log(xor ("[?] beep device status invalid %i\n"), StatusDriver.send_status);
			CloseHandle(ioctl_cfg::hDriver);
			return false;
		}

#if USE_DEV 
		logs::write_log(xor("[?] Beep driver connected\n"));
#endif

		comunication_started = true;
		return true;
	}

	if (comunication_method == dv_comunication::basic_rw_process_memory)
	{
		//nothing to do, beacause is usermode comunication...\n
		return true;
	}
	

	return false;
}
