bool driver_utils::memory::write_protected_memory(DWORD ProcessID, void* address, void* source, size_t size)
{
    bool rst = 0;
    DWORD old;
    ProtectVirtualMemory(ProcessID, (DWORD_PTR)address, PAGE_EXECUTE_READWRITE, size,  &old);
    rst =  WriteVirtualMemory(ProcessID, address, source, size);
    ProtectVirtualMemory(ProcessID, (DWORD_PTR)address, old, size, &old);
    return rst;
}

