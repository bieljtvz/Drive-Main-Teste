namespace driver_utils
{
	namespace inject
	{
		bool inject_manualmap_createthread_x64_to_wow64(DWORD PID, BYTE* dll_path_or_byte, bool is_mapped);
	}

	namespace modules
	{
		bool GetProcAddressWow64(DWORD procID, HINSTANCE hModule, const char* szProcName, void*& pOut);
	}

	namespace memory
	{
		bool write_protected_memory(DWORD ProcessID, void* address, void* source, size_t size);
	}
}