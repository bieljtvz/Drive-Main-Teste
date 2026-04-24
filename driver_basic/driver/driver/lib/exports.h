//Exports
EXTERN_C NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress, PEPROCESS TargetProcess, PVOID TargetAddress, SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);
EXTERN_C NTKERNELAPI PVOID NTAPI PsGetProcessWow64Process(_In_ PEPROCESS Process);
EXTERN_C NTKERNELAPI PPEB NTAPI PsGetProcessPeb(_In_ PEPROCESS Process);
EXTERN_C NTKERNELAPI PVOID NTAPI PsGetCurrentThreadWin32Thread(VOID);
EXTERN_C NTSTATUS NTAPI ZwQuerySystemInformation(ULONG InfoClass, PVOID Buffer, ULONG Length, PULONG ReturnLength);
EXTERN_C PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID Base);
EXTERN_C PVOID NTAPI RtlFindExportedRoutineByName(_In_ PVOID ImageBase, _In_ PCCH RoutineName); //NotExported Win7
EXTERN_C NTSTATUS NTAPI	ZwOpenThread(_Out_ PHANDLE ThreadHandle, _In_ ACCESS_MASK DesiredAccess, _In_ POBJECT_ATTRIBUTES ObjectAttributes, _In_opt_ PCLIENT_ID ClientId);

EXTERN_C NTSYSCALLAPI VOID ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK, ULONG Flags); //NotExported Win7
EXTERN_C NTSYSCALLAPI VOID ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK, ULONG Flags); //NotExported Win7
EXTERN_C PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS Process);
EXTERN_C PVOID NTAPI PsGetThreadWin32Thread(__in PETHREAD Thread);
EXTERN_C NTSYSCALLAPI NTSTATUS ObReferenceObjectByName(__in PUNICODE_STRING ObjectName, __in ULONG Attributes, __in_opt PACCESS_STATE AccessState, __in_opt ACCESS_MASK DesiredAccess, __in POBJECT_TYPE ObjectType, __in KPROCESSOR_MODE AccessMode, __inout_opt PVOID ParseContext, __out PVOID* Object);
EXTERN_C NTSTATUS ObOpenObjectByName(	__in POBJECT_ATTRIBUTES ObjectAttributes,	__in POBJECT_TYPE ObjectType,	__in KPROCESSOR_MODE AccessMode,	__inout_opt PACCESS_STATE AccessState,	__in_opt ACCESS_MASK DesiredAccess,	__inout_opt PVOID ParseContext,	__out PHANDLE Handle);

EXTERN_C NTSTATUS WINAPI ZwQueryInformationProcess(	_In_      HANDLE           ProcessHandle,	_In_      PROCESSINFOCLASS ProcessInformationClass,	_Out_     PVOID            ProcessInformation,	_In_      ULONG            ProcessInformationLength,	_Out_opt_ PULONG           ReturnLength);

//EXTERN_C PMMPTE NTAPI MiGetPteAddress(PVOID VirtualAddress);

EXTERN_C PLIST_ENTRY PsLoadedModuleList;
EXTERN_C POBJECT_TYPE* IoDriverObjectType;