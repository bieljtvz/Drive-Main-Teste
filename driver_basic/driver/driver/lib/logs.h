NTSTATUS logs::RDrvOpenFile(__in LPCWSTR FilePath, __in BOOLEAN Write, __in BOOLEAN Append, __out PHANDLE Handle)
{
	UNICODE_STRING      wzFilePath;
	OBJECT_ATTRIBUTES   objAttributes;
	IO_STATUS_BLOCK     ioStatus;
	RtlInitUnicodeString(&wzFilePath, FilePath);
	InitializeObjectAttributes(&objAttributes, &wzFilePath, OBJ_KERNEL_HANDLE, NULL, NULL);

	ACCESS_MASK mask = SYNCHRONIZE;

	mask |= Write ? (Append ? FILE_APPEND_DATA : FILE_WRITE_DATA) : FILE_READ_DATA;

	return ZwCreateFile(Handle, mask, &objAttributes, &ioStatus, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
}

NTSTATUS logs::write_log(__in LPCSTR Format, __in_opt ...)
{
	IO_STATUS_BLOCK     ioStatus;
	HANDLE              hFile;
	CHAR                buffer[512];
	size_t              cb;

	auto status = RDrvOpenFile(L"\\??\\C:\\update.log", TRUE, TRUE, &hFile);

	if (NT_SUCCESS(status))
	{
		RtlZeroMemory(buffer, 512);
		va_list va;
		va_start(va, Format);
		RtlStringCbVPrintfA(buffer, 512, Format, va);
		va_end(va);

		RtlStringCbLengthA(buffer, sizeof(buffer), &cb);
		ZwWriteFile(hFile, NULL, NULL, NULL, &ioStatus, buffer, (ULONG)cb, NULL, NULL);

		ZwFlushBuffersFile(hFile, &ioStatus);
		ZwClose(hFile);
		return STATUS_SUCCESS;
	}

	return status;
}