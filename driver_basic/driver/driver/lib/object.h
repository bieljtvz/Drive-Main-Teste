NTSTATUS object::GetDrvObjectByName(const char* pszDrvName, PDRIVER_OBJECT* pDrvObject)
{

	typedef NTSTATUS(*pfnObReferenceObjectByName)(PUNICODE_STRING ObjectPath, ULONG Attributes, PACCESS_STATE PassedAccessState OPTIONAL, ACCESS_MASK DesiredAccess OPTIONAL, POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID ParseContext OPTIONAL, PVOID* ObjectPtr);
	static pfnObReferenceObjectByName ObReferenceObjectByName;

	UNICODE_STRING routineName;
	RtlInitUnicodeString(&routineName, L"ObReferenceObjectByName");
	ObReferenceObjectByName = (pfnObReferenceObjectByName)MmGetSystemRoutineAddress(&routineName);

	if (ObReferenceObjectByName == NULL)
	{
#if USE_DEV
		logs::write_log("[?] failed to find ObReferenceObjectByName\n");
#endif
		return STATUS_UNSUCCESSFUL;
	}

	NTSTATUS status = STATUS_SUCCESS;
	ANSI_STRING ansiDev, ansFileDev;
	UNICODE_STRING uniObjName, uniFileDev;

	char dev[256] = { 0 };
	char sym[256] = { 0 };
	char fileDev[256] = { 0 };
	char fileSym[256] = { 0 };

	PDRIVER_OBJECT	pDrvObj = NULL;

	if (pDrvObject)
		*pDrvObject = 0;

	if (pszDrvName[0] != '\0')
	{
		strcpy(dev, "\\Driver\\");
		strcat(dev, pszDrvName);
		RtlMoveMemory(sym, dev, strlen(dev) - 4);
		RtlInitAnsiString(&ansiDev, sym);
		RtlAnsiStringToUnicodeString(&uniObjName, &ansiDev, TRUE);

		strcpy(fileDev, "\\FileSystem\\");
		strcat(fileDev, pszDrvName);
		RtlMoveMemory(fileSym, fileDev, strlen(dev) - 4);
		RtlInitAnsiString(&ansFileDev, fileSym);
		RtlAnsiStringToUnicodeString(&uniFileDev, &ansFileDev, TRUE);
	}


	status = ObReferenceObjectByName(&uniObjName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, FILE_ALL_ACCESS, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&pDrvObj);
	if (!NT_SUCCESS(status))
	{
		status = ObReferenceObjectByName(&uniFileDev, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, FILE_ALL_ACCESS, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&pDrvObj);
		if (!NT_SUCCESS(status))
		{

#if USE_DEV
			logs::write_log("[kernel] ObReferenceObjectByName(\"\\Driver\\xxx or \\FileSystem\\xxx\") Failed! Status: %ws \t 0x%x\n", uniObjName.Buffer, status);
#endif

			return status;
		}
	}

	if (pDrvObject)
		*pDrvObject = (PDRIVER_OBJECT)pDrvObj;

	ObDereferenceObject(pDrvObj);

	return status;
}

DRIVER_OBJECT* object::ReferenceDriverObjectByName(UNICODE_STRING* DriverObjectName)
{
	if (!DriverObjectName || !DriverObjectName->Length)
		return nullptr;

	OBJECT_ATTRIBUTES ObjectAttributes = {};
	ObjectAttributes.Length = sizeof(ObjectAttributes);
	ObjectAttributes.RootDirectory = NULL;
	ObjectAttributes.ObjectName = DriverObjectName;
	ObjectAttributes.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
	ObjectAttributes.SecurityDescriptor = nullptr;
	ObjectAttributes.SecurityQualityOfService = nullptr;

	HANDLE Handle = NULL;
	NTSTATUS  Status = ObOpenObjectByName(&ObjectAttributes, *IoDriverObjectType, KernelMode, nullptr, FILE_READ_ATTRIBUTES, nullptr, &Handle);

	if (!NT_SUCCESS(Status))
		return nullptr;

	PVOID Object = nullptr;
	Status = ObReferenceObjectByHandle(Handle, 0, *IoDriverObjectType, KernelMode, &Object, nullptr);

	ZwClose(Handle);

	if (!NT_SUCCESS(Status))
		return nullptr;

	return (DRIVER_OBJECT*)Object;
}

SYSTEM_HANDLE_INFORMATION* enumerateHandles()
{
	SYSTEM_HANDLE_INFORMATION shi = { 0 };
	SYSTEM_HANDLE_INFORMATION* shiTable;
	unsigned long shiTableSize;



	int status = ZwQuerySystemInformation(SystemHandleInformation, &shi, sizeof(SYSTEM_HANDLE_INFORMATION), &shiTableSize);
	//TODO: check status		
	shiTable = (SYSTEM_HANDLE_INFORMATION*)ExAllocatePoolWithTag(NonPagedPool, shiTableSize, lib_cfg::uTag);
	if (!shiTable)
		return nullptr;

	status = ZwQuerySystemInformation(SystemHandleInformation,		shiTable,		shiTableSize,		0);

	return shiTable;
}

NTSTATUS getFullPathName(FILE_OBJECT* fileObject, OBJECT_NAME_INFORMATION** objectNameInformation)
{
	return IoQueryFileDosDeviceName(fileObject, objectNameInformation);
}

void r0_closeAllHandles(wchar_t* filePath)
{
	SYSTEM_HANDLE_INFORMATION* shiTable;
	PEPROCESS eprocess;
	unsigned long i;
	FILE_OBJECT* file;
	OBJECT_NAME_INFORMATION* objectNameInformation = 0;
	unsigned long filePathLength = wcslen(filePath);

	shiTable = enumerateHandles();
	if (!shiTable)
	{
		logs::write_log("[-] failed to enumerateHandles...\n");
		return;
	}

	for (i = 0; i < shiTable->NumberOfHandles; i++)
	{
		if (shiTable->Handles[i].ObjectTypeNumber == 37)
		{
			file = (FILE_OBJECT*)shiTable->Handles[i].Object;
			if (!file || file->FileName.Length == 0)
				continue;

			getFullPathName(file, &objectNameInformation);

			/*if ((objectNameInformation->Name.Length / 2) != filePathLength)
				continue;*/

			//if (!_wcsnicmp(filePath, (wchar_t*)objectNameInformation->Name.Buffer, filePathLength))
			//{
			//	//PsLookupProcessByProcessId((HANDLE)shiTable->Handles[i].UniqueProcessId, &eprocess);
			//	//KeAttachProcess(eprocess);//switch context to process one
			//	//ZwClose((HANDLE)shiTable->Handles[i].HandleValue);
			//	//KeDetachProcess();
			//	file->SharedRead = true;
			//	file->SharedWrite = true;
			//	file->SharedDelete = true;
			//	logs::write_log("[?] found -> %ws | %ws\n", file->FileName.Buffer, objectNameInformation->Name.Buffer);
			//}

			if (!objectNameInformation || objectNameInformation->Name.Length == 0)
				continue;

			logs::write_log("file[ %i 0x%p ] -> %ws | %ws\n", shiTable->Handles[i].ProcessId, shiTable->Handles[i].Object, file->FileName.Buffer, objectNameInformation->Name.Buffer);


		}
	}

	ExFreePoolWithTag(shiTable, lib_cfg::uTag);

}

ULONG ObjectTypeIndexByName(WCHAR* object_type_name)
{
	ULONG		index = -1;
	NTSTATUS	status;
	ULONG		bufsize = PAGE_SIZE;
	PVOID		buf = ExAllocatePoolWithTag(NonPagedPool, bufsize, 'obte');

	while ((status = ZwQueryObject(	NULL, (OBJECT_INFORMATION_CLASS)3, /*ObjectTypesInformation,*/ buf, bufsize, NULL)) == STATUS_INFO_LENGTH_MISMATCH)
	{
		ExFreePoolWithTag(buf, 'obte');
		bufsize *= 2;
		buf = ExAllocatePoolWithTag(NonPagedPool, bufsize, 'obte');
	}

	if (!NT_SUCCESS(status))
	{
		ExFreePoolWithTag(buf, 'obte');
		return index;
	}

	ULONG number_types = *(ULONG*)buf;
	POBJECT_TYPE_INFORMATION obj_info = (POBJECT_TYPE_INFORMATION)(((PUCHAR)buf) + ALIGN_UP(sizeof(number_types), ULONG_PTR));
	
	for (ULONG i = 0; i < number_types; i++) 
	{
		UNICODE_STRING t_type_name;
		RtlInitUnicodeString(&t_type_name, object_type_name);

		if (0 == RtlCompareUnicodeString(&t_type_name, &(obj_info->TypeName), TRUE))
		{
			index = i + 2;
			break;
		}

		//logs::write_log("[?] logging ObjectTypeName -> %i %ws\n", i, obj_info->TypeName.Buffer);

		obj_info = (POBJECT_TYPE_INFORMATION)((PCHAR)(obj_info + 1) + ALIGN_UP(obj_info->TypeName.MaximumLength, ULONG_PTR));
	}

	if (buf)
	{
		ExFreePoolWithTag(buf, 'obte');
	}
	return index;
}

NTSTATUS StorageUnlockEnum()
{
	//LPVOID		buf = outbuf;
	//ULONG		len = outlen;
	//auto		path = (WCHAR*)inbuf;

	NTSTATUS	status = STATUS_UNSUCCESSFUL;
	ULONG		size = 0x10000;
	PVOID		buffer = NULL;
	UINT64		handlecount = 0;
	PSYSTEM_HANDLE_TABLE_ENTRY_INFO tableinfo = NULL;
	//PHANDLE_INFO	info = (PHANDLE_INFO)buf;
	ULONG		count = 0;
	UCHAR		filetypeindex = 28;  // set file object type index

	filetypeindex = (UCHAR)ObjectTypeIndexByName(L"File");
	if (filetypeindex == -1) 
		return status;
	

	buffer = ExAllocatePoolWithTag(NonPagedPool, size, 'enhd');
	if (buffer == NULL)
		return STATUS_MEMORY_NOT_ALLOCATED;
	

	RtlZeroMemory(buffer, size);
	status = ZwQuerySystemInformation(SystemHandleInformation, buffer, size, &size);
	while (status == STATUS_INFO_LENGTH_MISMATCH)
	{
		ExFreePoolWithTag(buffer, 'enhd');
		buffer = ExAllocatePoolWithTag(NonPagedPool, size, 'enhd');
		
		if (buffer == NULL) 
			return STATUS_MEMORY_NOT_ALLOCATED;
		
		RtlZeroMemory(buffer, size);
		status = ZwQuerySystemInformation(SystemHandleInformation, buffer, size, &size);
	}

	if (!NT_SUCCESS(status))
		return status;

	handlecount = (UINT64)(((SYSTEM_HANDLE_INFORMATION*)buffer)->NumberOfHandles);
	tableinfo = (SYSTEM_HANDLE_TABLE_ENTRY_INFO*)((SYSTEM_HANDLE_INFORMATION*)buffer)->Handles;		

	for (int i = 0; i < handlecount; i++) {
		USHORT			processid = tableinfo[i].UniqueProcessId;
		HANDLE			handle = (HANDLE)tableinfo[i].HandleValue;
		ULONG			typeindex = (ULONG)tableinfo[i].ObjectTypeIndex;
		LPVOID			object = tableinfo[i].Object;

		CLIENT_ID					cid = { 0 };
		OBJECT_ATTRIBUTES			oa = { 0 };
		HANDLE						hprocess = NULL;
		HANDLE						hdupobj = NULL;
		OBJECT_BASIC_INFORMATION	basicinfo = { 0 };
		POBJECT_NAME_INFORMATION	nameinfo = NULL;
		POBJECT_TYPE_INFORMATION    typeinfo = NULL;
		ULONG						refcount = 0;
		ULONG						flag = 0;
		//PHANDLE_ITEM				item = &(info->items[count]);

		if (typeindex != filetypeindex) continue;;

		cid.UniqueProcess = (HANDLE)processid;
		cid.UniqueThread = (HANDLE)0;
		InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);

		while (1) {
			status = ZwOpenProcess(&hprocess, PROCESS_DUP_HANDLE, &oa, &cid);
			if (!NT_SUCCESS(status)) {
				KdPrint(("ZwOpenProcess err:%d", status));
				break;
			}
			status = ZwDuplicateObject(hprocess, handle, NtCurrentProcess(), &hdupobj, PROCESS_ALL_ACCESS, 0, DUPLICATE_SAME_ACCESS);
			if (!NT_SUCCESS(status)) {
				KdPrint(("ZwDuplicateObject err:%d", status));
				break;
			}
			nameinfo = (POBJECT_NAME_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, 1024, 'enhd');
			if (nameinfo == NULL) {
				status = STATUS_MEMORY_NOT_ALLOCATED;
				break;
			}
			RtlZeroMemory(nameinfo, 1024);
			status = ZwQueryObject(hdupobj, (OBJECT_INFORMATION_CLASS)1, nameinfo, 1024, &flag); //ObjectNameInformation

			if (nameinfo->Name.Length > 0) 
			{
				//WCHAR pathlower[260] = { 0 };
				//WCHAR namelower[260] = { 0 };

				//wcsncpy(pathlower, path, wcslen(path));
				//wcsncpy(namelower, nameinfo->Name.Buffer, nameinfo->Name.Length / sizeof(WCHAR));

				//_wcslwr(pathlower);
				//_wcslwr(namelower);

				//if (wcsstr(namelower, pathlower))
				{
					// filter the file path
					ZwQueryObject(hdupobj, ObjectBasicInformation, &basicinfo, sizeof(OBJECT_BASIC_INFORMATION), NULL);
					typeinfo = (POBJECT_TYPE_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, 256, 'enhd');
					if (typeinfo == NULL) {
						status = STATUS_MEMORY_NOT_ALLOCATED;
						break;
					}
					RtlZeroMemory(typeinfo, 256);
					status = ZwQueryObject(hdupobj, (OBJECT_INFORMATION_CLASS)2, typeinfo, 256, &flag); // ObjectTypeInformation
					refcount = basicinfo.PointerCount - basicinfo.HandleCount; // maybe bug?
					
					logs::write_log("[?] processid -> %i, handle -> %X, object -> 0x%p, typeindex -> %i, nameinfo -> %ws, typeName -> %ws\n", processid, handle, object, typeindex, nameinfo->Name.Buffer, typeinfo->TypeName.Buffer);

					/*
					item->pid = (HANDLE)processid;
					item->handle = handle;
					item->object = object;
					item->ref_count = refcount;
					item->type_index = typeindex;
					RtlCopyMemory(item->name, nameinfo->Name.Buffer, sizeof(WCHAR) * nameinfo->Name.Length);
					RtlCopyMemory(item->type_name, typeinfo->TypeName.Buffer, sizeof(WCHAR) * typeinfo->TypeName.Length);
					*/

					count++;
					//KdPrint(("NAME:%wZ\t\t\tTYPE:%wZ\n", &(nameinfo->Name), &(typeinfo->TypeName)));
				}
			}
			break;
		}

		if (nameinfo) ExFreePoolWithTag(nameinfo, 'enhd');
		if (typeinfo) ExFreePoolWithTag(typeinfo, 'enhd');
		if (hdupobj) ZwClose(hdupobj);
		if (hprocess) ZwClose(hprocess);
	}

	//info->count = count; // set count of item
	if (buffer) 
		ExFreePoolWithTag(buffer, 'enhd');
	//irp->IoStatus.Information = sizeof(HANDLE_INFO) + (count > 0 ? (count - 1) : 0) * sizeof(HANDLE_ITEM);
	return status;
}


//NTSTATUS EnumHandleInfoByPid(LPVOID buf, ULONG len, HANDLE pid)
//{
//	NTSTATUS	status = STATUS_UNSUCCESSFUL;
//	ULONG		size = 0x10000;
//	PVOID		buffer = NULL;
//	UINT64		handlecount = 0;
//	PSYSTEM_HANDLE_TABLE_ENTRY_INFO tableinfo = NULL;
//	//PHANDLE_INFO	info = (PHANDLE_INFO)buf;
//	ULONG			count = 0;
//	BOOLEAN			goon = TRUE;
//
//	buffer = ExAllocatePoolWithTag(NonPagedPool, size, 'enhd');
//	if (buffer == NULL) {
//		return STATUS_UNSUCCESSFUL;
//	}
//
//	RtlZeroMemory(buffer, size);
//	status = ZwQuerySystemInformation(SystemHandleInformation, buffer, size, 0);
//	while (status == STATUS_INFO_LENGTH_MISMATCH) {
//		ExFreePoolWithTag(buffer, 'enhd');
//		size = size * 2;
//		buffer = ExAllocatePoolWithTag(NonPagedPool, size, 'enhd');
//		if (buffer == NULL) {
//			return STATUS_UNSUCCESSFUL;
//		}
//		RtlZeroMemory(buffer, size);
//		status = ZwQuerySystemInformation(SystemHandleInformation, buffer, size, 0);
//	}
//
//	if (!NT_SUCCESS(status)) {
//		return STATUS_UNSUCCESSFUL;
//	}
//	handlecount = (UINT64)(((SYSTEM_HANDLE_INFORMATION*)buffer)->NumberOfHandles);
//	tableinfo = (SYSTEM_HANDLE_TABLE_ENTRY_INFO*)((SYSTEM_HANDLE_INFORMATION*)buffer)->Handles;
//
//	for (int i = 0; i < handlecount; i++) {
//		USHORT			processid = tableinfo[i].UniqueProcessId;
//		HANDLE			handle = (HANDLE)tableinfo[i].HandleValue;
//		ULONG			typeindex = (ULONG)tableinfo[i].ObjectTypeIndex;
//		LPVOID			object = tableinfo[i].Object;
//
//		if (pid == (HANDLE)processid) {
//			CLIENT_ID					cid = { 0 };
//			OBJECT_ATTRIBUTES			oa = { 0 };
//			HANDLE						hprocess = NULL;
//			HANDLE						hdupobj = NULL;
//			OBJECT_BASIC_INFORMATION	basicinfo = { 0 };
//			POBJECT_NAME_INFORMATION	nameinfo = NULL;
//			POBJECT_TYPE_INFORMATION    typeinfo = NULL;
//			ULONG						refcount = 0;
//			ULONG						flag = 0;
//			//PHANDLE_ITEM				item = &(info->items[count]);
//
//			cid.UniqueProcess = (HANDLE)processid;
//			cid.UniqueThread = (HANDLE)0;
//			InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);
//
//			while (1) 
//			{
//				status = ZwOpenProcess(&hprocess, PROCESS_DUP_HANDLE, &oa, &cid);
//				if (!NT_SUCCESS(status)) {
//					KdPrint(("ZwOpenProcess : Fail "));
//					break;
//				}
//				status = ZwDuplicateObject(hprocess, handle, NtCurrentProcess(), &hdupobj, PROCESS_ALL_ACCESS, 0, DUPLICATE_SAME_ACCESS);
//				if (!NT_SUCCESS(status)) {
//					DbgPrint("ZwDuplicateObject : Fail ");
//					break;
//				}
//				ZwQueryObject(hdupobj, ObjectBasicInformation, &basicinfo, sizeof(OBJECT_BASIC_INFORMATION), NULL);
//
//				nameinfo = (POBJECT_NAME_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, 1024, 'enhd');
//				if (nameinfo == NULL) {
//					break;
//				}
//				RtlZeroMemory(nameinfo, 1024);
//				status = ZwQueryObject(hdupobj, (OBJECT_INFORMATION_CLASS)1, nameinfo, 1024, &flag); //ObjectNameInformation
//
//				typeinfo = (POBJECT_TYPE_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, 256, 'enhd');
//				if (typeinfo == NULL) {
//					break;
//				}
//				RtlZeroMemory(typeinfo, 256);
//				status = ZwQueryObject(hdupobj, (OBJECT_INFORMATION_CLASS)2, typeinfo, 256, &flag); // ObjectTypeInformation
//
//				refcount = basicinfo.ReferenceCount - basicinfo.HandleCount;
//
//				if (((CHAR*)item + sizeof(HANDLE_ITEM)) > ((CHAR*)buf + len)) 
//				{
//					status = STATUS_FLT_BUFFER_TOO_SMALL;
//					info->count = count;
//					goon = FALSE;
//					break;
//				}
//
//				item->pid = pid;
//				item->handle = handle;
//				item->object = object;
//				item->ref_count = refcount;
//				item->type_index = typeindex;
//				RtlCopyMemory(item->name, nameinfo->Name.Buffer, sizeof(WCHAR) * nameinfo->Name.Length);
//				RtlCopyMemory(item->type_name, typeinfo->TypeName.Buffer, sizeof(WCHAR) * typeinfo->TypeName.Length);
//				count += 1;
//				KdPrint(("NAME:%wZ\t\t\tTYPE:%wZ\n", &(nameinfo->Name), &(typeinfo->TypeName)));
//				break;
//			}
//
//			if (nameinfo) ExFreePoolWithTag(nameinfo, 'enhd');
//			if (typeinfo) ExFreePoolWithTag(typeinfo, 'enhd');
//			if (hdupobj) ZwClose(hdupobj);
//			if (hprocess) ZwClose(hprocess);
//			if (goon == FALSE) {
//				break;
//			}
//		}
//	}
//
//	info->count = count;
//
//	if (buffer) {
//		ExFreePoolWithTag(buffer, 'enhd');
//	}
//
//	return status;
//}

NTSTATUS UnlockFile(const wchar_t* filePath)
{

	ULONG index = ObjectTypeIndexByName(L"File");
#if USE_DEV
	logs::write_log("[?] File Index -> %i\n", index);
#endif
	if (index == -1)
		index = 37;

	ULONG handleInfoSize = 0x100000;
	PSYSTEM_HANDLE_INFORMATION handleInfo = (PSYSTEM_HANDLE_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, handleInfoSize, 'hndl');
	if (!handleInfo)
		return STATUS_INSUFFICIENT_RESOURCES;

	NTSTATUS status = ZwQuerySystemInformation(SystemHandleInformation, handleInfo, handleInfoSize, NULL);
	if (!NT_SUCCESS(status))
	{
		ExFreePool(handleInfo);
		return status;
	}

	UNICODE_STRING targetPath;
	RtlInitUnicodeString(&targetPath, filePath);

	for (ULONG i = 0; i < handleInfo->NumberOfHandles; i++) 
	{
		SYSTEM_HANDLE handle = handleInfo->Handles[i];
		HANDLE dupHandle = NULL;

		/*if (handle.ObjectTypeNumber != index)
			continue;*/


		PEPROCESS process;
		if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)handle.ProcessId, &process)))
			continue;

		HANDLE hProcess;
		if (!NT_SUCCESS(ObOpenObjectByPointer(process, 0, NULL, PROCESS_DUP_HANDLE, *PsProcessType, KernelMode, &hProcess))) 
		{
			ObDereferenceObject(process);
			continue;
		}

		HANDLE sourceHandle = (HANDLE)(ULONG_PTR)handle.Handle;
		OBJECT_ATTRIBUTES objAttr;
		InitializeObjectAttributes(&objAttr, NULL, 0, NULL, NULL);

		if (!NT_SUCCESS(ZwDuplicateObject(hProcess, sourceHandle, NtCurrentProcess(), &dupHandle, 0, 0, DUPLICATE_SAME_ACCESS)))
		{
			ObDereferenceObject(process);
			ZwClose(hProcess);
			continue;
		}

		PFILE_OBJECT fileObject = NULL;
		status = ObReferenceObjectByHandle(dupHandle, FILE_READ_ATTRIBUTES, *IoFileObjectType, KernelMode, (PVOID*)&fileObject, NULL);

		if (NT_SUCCESS(status) && fileObject) 
		{
			UNICODE_STRING fullPath = { 0 };

			// Alocar buffer para armazenar o caminho completo
			WCHAR nameBuffer[MAX_PATH] = { 0 };
			fullPath.Buffer = nameBuffer;
			fullPath.MaximumLength = sizeof(nameBuffer);

			// Montar caminho completo: dispositivo + nome do arquivo
			if (fileObject->FileName.Length < MAX_PATH - 1)
			{
				RtlCopyUnicodeString(&fullPath, &fileObject->FileName);

				// Adiciona prefixo do volume (como \Device\HarddiskVolume3)
				if (fileObject->DeviceObject && fileObject->DeviceObject->DriverObject)
				{
					UNICODE_STRING volumeName;
					if (NT_SUCCESS(RtlVolumeDeviceToDosName(fileObject->DeviceObject, &volumeName))) {
						// Ex: \Device\HarddiskVolume3 + \Temp\MinhaDll.dll → C:\Temp\MinhaDll.dll
						RtlCopyUnicodeString(&fullPath, &volumeName);
						RtlAppendUnicodeStringToString(&fullPath, &fileObject->FileName);
						RtlFreeUnicodeString(&volumeName);
					}
				}

				if (fullPath.Buffer)
					logs::write_log("[?] ObjName -> %i %i %ws\n", handle.Flags, handle.ObjectTypeNumber, fullPath.Buffer);

				// Comparar com o caminho desejado
				if (RtlCompareUnicodeString(&fullPath, &targetPath, TRUE) == 0) {
					// Fechar o handle no processo original
					//ZwDuplicateObject(hProcess, sourceHandle, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
				}
			}

			ObDereferenceObject(fileObject);
		}

//		// Consultar nome do objeto (arquivo)
//		BYTE buffer[1024] = { 0 };
//		PUNICODE_STRING objName = (PUNICODE_STRING)buffer;
//		ULONG retLen;		
//
//		if (NT_SUCCESS(ZwQueryObject(dupHandle, /*ObjectNameInformation*/(OBJECT_INFORMATION_CLASS)1, buffer, sizeof(buffer), &retLen))) 
//		{
//			if (objName->Buffer)
//				logs::write_log("[?] ObjName -> %i %i %ws\n", handle.Flags, handle.ObjectTypeNumber, objName->Buffer);
//
//			if (objName->Buffer && wcsstr(objName->Buffer, L"MessageBox.dll")
//				/*RtlCompareUnicodeString(objName, &targetPath, TRUE) == 0*/) 
//			{
//#if USE_DEV
//				logs::write_log("[?] unlocking %ws\n", objName->Buffer);
//#endif				
//				// Fechar handle no processo remoto
//				//ZwDuplicateObject(hProcess, sourceHandle, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
//			}
//		}

		ZwClose(dupHandle);
		ZwClose(hProcess);
		ObDereferenceObject(process);
	}

	ExFreePool(handleInfo);
	return STATUS_SUCCESS;
}

NTSTATUS UnlockFile1(PCWSTR filePath)
{
#define MAX_PATH_LEN 512

	UNICODE_STRING targetPath;
	RtlInitUnicodeString(&targetPath, filePath);

	ULONG handleInfoSize = 0x100000;
	PSYSTEM_HANDLE_INFORMATION handleInfo = (PSYSTEM_HANDLE_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, handleInfoSize, 'hndl');
	if (!handleInfo) return STATUS_INSUFFICIENT_RESOURCES;

	NTSTATUS status = ZwQuerySystemInformation(SystemHandleInformation, handleInfo, handleInfoSize, NULL);
	if (!NT_SUCCESS(status)) {
		ExFreePool(handleInfo);
		return status;
	}

	for (ULONG i = 0; i < handleInfo->NumberOfHandles; i++) {
		SYSTEM_HANDLE handle = handleInfo->Handles[i];
		HANDLE sourceHandle = (HANDLE)(ULONG_PTR)handle.Handle;
		PEPROCESS process;

		if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)handle.ProcessId, &process))) continue;

		HANDLE hProcess;
		if (!NT_SUCCESS(ObOpenObjectByPointer(process, 0, NULL, PROCESS_DUP_HANDLE, *PsProcessType, KernelMode, &hProcess))) {
			ObDereferenceObject(process);
			continue;
		}

		HANDLE dupHandle = NULL;
		if (!NT_SUCCESS(ZwDuplicateObject(hProcess, sourceHandle, NtCurrentProcess(), &dupHandle, 0, 0, DUPLICATE_SAME_ACCESS))) {
			ObDereferenceObject(process);
			ZwClose(hProcess);
			continue;
		}

		PFILE_OBJECT fileObject = NULL;
		if (NT_SUCCESS(ObReferenceObjectByHandle(dupHandle, FILE_READ_ATTRIBUTES, *IoFileObjectType, KernelMode, (PVOID*)&fileObject, NULL))) {
			UNICODE_STRING fullPath;
			WCHAR nameBuffer[MAX_PATH_LEN] = { 0 };
			fullPath.Buffer = nameBuffer;
			fullPath.Length = 0;
			fullPath.MaximumLength = sizeof(nameBuffer);

			if (fileObject->DeviceObject) {
				UNICODE_STRING volumeName;
				if (NT_SUCCESS(RtlVolumeDeviceToDosName(fileObject->DeviceObject, &volumeName))) {
					RtlCopyUnicodeString(&fullPath, &volumeName);
					RtlAppendUnicodeStringToString(&fullPath, &fileObject->FileName);
					RtlFreeUnicodeString(&volumeName);
				}
			}

			if (RtlCompareUnicodeString(&fullPath, &targetPath, TRUE) == 0) 
			{
				logs::write_log("found...\n");
				ZwDuplicateObject(hProcess, sourceHandle, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
			}

			ObDereferenceObject(fileObject);
		}

		ZwClose(dupHandle);
		ZwClose(hProcess);
		ObDereferenceObject(process);
	}

	ExFreePool(handleInfo);
	return STATUS_SUCCESS;
}

NTSTATUS UnlockFile2(PCWSTR filePath)
{
	
	WCHAR fullPathBuffer[512];
	swprintf(fullPathBuffer, L"\\??\\%s", filePath);

	UNICODE_STRING uPath;
	RtlInitUnicodeString(&uPath, fullPathBuffer);

	OBJECT_ATTRIBUTES attr;
	InitializeObjectAttributes(&attr, &uPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

	HANDLE hTarget = NULL;
	IO_STATUS_BLOCK ioStatus;

	NTSTATUS status = ZwCreateFile(
		&hTarget,
		FILE_READ_DATA | SYNCHRONIZE,
		&attr,
		&ioStatus,
		NULL,
		FILE_ATTRIBUTE_NORMAL,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		FILE_OPEN,
		FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
		NULL,
		0);

	if (!NT_SUCCESS(status)) {
		logs::write_log("[UnlockFile] ZwCreateFile falhou: 0x%08X\n", status);
		return status;
	}

	PFILE_OBJECT targetFileObject = NULL;
	status = ObReferenceObjectByHandle(hTarget, FILE_READ_DATA, *IoFileObjectType, KernelMode, (PVOID*)&targetFileObject, NULL);
	ZwClose(hTarget);

	if (!NT_SUCCESS(status)) {
		logs::write_log("[UnlockFile] ObReferenceObjectByHandle falhou: 0x%08X\n", status);
		return status;
	}

	PVOID targetSection = targetFileObject->SectionObjectPointer ? targetFileObject->SectionObjectPointer->DataSectionObject : NULL;
	ObDereferenceObject(targetFileObject);

	if (!targetSection) {
		logs::write_log("[UnlockFile] SectionObjectPointer/DataSectionObject nulo\n");
		return STATUS_INVALID_PARAMETER;
	}

	PEPROCESS process = NULL;
	for (ULONG pid = 4; pid < 65536; pid += 4) 
	{
		if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process))) 
		{
			HANDLE hProcess;
			if (NT_SUCCESS(ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL, PROCESS_DUP_HANDLE, *PsProcessType, KernelMode, &hProcess)))
			{

				ULONG handleInfoSize = 0x10000;
				PVOID handleInfo = ExAllocatePoolWithTag(PagedPool, handleInfoSize, 'HINF');
				if (!handleInfo) {
					ZwClose(hProcess);
					ObDereferenceObject(process);
					continue;
				}

				NTSTATUS queryStatus = ZwQueryInformationProcess(
					hProcess,
					ProcessHandleInformation,
					handleInfo,
					handleInfoSize,
					NULL
				);

				if (NT_SUCCESS(queryStatus)) {
					// CAST para SYSTEM_HANDLE_INFORMATION
					PSYSTEM_HANDLE_INFORMATION handleTable = (PSYSTEM_HANDLE_INFORMATION)handleInfo;
					for (ULONG i = 0; i < handleTable->NumberOfHandles; i++) {
						SYSTEM_HANDLE handle = handleTable->Handles[i];

						if ((HANDLE)(ULONG_PTR)handle.ProcessId != (HANDLE)(ULONG_PTR)pid)
							continue;

						HANDLE dupHandle = NULL;
						OBJECT_HANDLE_INFORMATION objHandleInfo;
						PVOID obj = NULL;

						if (NT_SUCCESS(ObReferenceObjectByHandle(
							(HANDLE)(ULONG_PTR)handle.Handle,
							0,
							*IoFileObjectType,
							KernelMode,
							&obj,
							&objHandleInfo
						))) 
						{
							PFILE_OBJECT fileObject = (PFILE_OBJECT)obj;
							if (fileObject->SectionObjectPointer &&
								fileObject->SectionObjectPointer->DataSectionObject == targetSection) 
							{
								logs::write_log("[UnlockFile] Fechando handle de %u (PID %u)\n", (ULONG)(ULONG_PTR)handle.Handle, pid);
								ZwDuplicateObject(hProcess, (HANDLE)(ULONG_PTR)handle.Handle, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
							}

							ObDereferenceObject(fileObject);
						}
					}
				}

				ExFreePoolWithTag(handleInfo, 'HINF');
				ZwClose(hProcess);
			}
			ObDereferenceObject(process);
		}
	}

	return STATUS_SUCCESS;
}

NTSTATUS ForceDeleteFile(/*PUNICODE_STRING path*/ wchar_t* path_file)
{
	//Printf("Deleting file '%wZ'", path);

	OBJECT_ATTRIBUTES fileObject;
	HANDLE fileHandle;
	IO_STATUS_BLOCK ioBlock;
	DEVICE_OBJECT* device_object = NULL;
	FILE_OBJECT* object;

	UNICODE_STRING path;//\??\C:\Users\admin\Desktop\driver_basic\driver.sys
	RtlInitUnicodeString(&path, path_file);

	PEPROCESS eproc = IoGetCurrentProcess();
	KeAttachProcess(eproc);

	InitializeObjectAttributes(&fileObject, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);

	NTSTATUS result = IoCreateFileSpecifyDeviceObjectHint(&fileHandle,SYNCHRONIZE | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | FILE_READ_DATA,&fileObject, &ioBlock,NULL,NULL,FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,NULL,NULL,CreateFileTypeNone,NULL,IO_IGNORE_SHARE_ACCESS_CHECK,device_object);
	if (result != STATUS_SUCCESS)
	{
		logs::write_log("[-] IoCreateFileSpecifyDeviceObjectHint failed 0x%X\n", result);
		KeDetachProcess();
		return result;
	}

	if (NT_SUCCESS(result))
	{
		result = ObReferenceObjectByHandle(fileHandle, 0, 0, 0, (PVOID*)&object, 0);

		if (NT_SUCCESS(result))
		{
			//Printf("ObReferenceObjectByHandle succeed");

			object->SectionObjectPointer->ImageSectionObject = 0;
			object->DeleteAccess = 1;

			ObDereferenceObject(object);

			ZwClose(fileHandle);

			result = ZwDeleteFile(&fileObject);
		}
		else
		{
			logs::write_log("ObReferenceObjectByHandle failed (%p)", result);
			ZwClose(fileHandle);
		}
	}
	else
	{
		logs::write_log("IoCreateFileSpecifyDeviceObjectHint failed (%p)", result);
	}

	KeDetachProcess();

	return result;
}
