#define IMAGE_DOS_SIGNATURE                     0x5A4D      // MZ
#define IMAGE_NT_SIGNATURE                      0x00004550  // PE00
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC           0x10b
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC           0x20b

#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES        16
#define IMAGE_DIRECTORY_ENTRY_EXPORT             0   // Export Directory
#define IMAGE_DIRECTORY_ENTRY_IMPORT             1   // Import Directory
#define IMAGE_DIRECTORY_ENTRY_RESOURCE           2   // Resource Directory
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION          3   // Exception Directory
#define IMAGE_DIRECTORY_ENTRY_SECURITY           4   // Security Directory
#define IMAGE_DIRECTORY_ENTRY_BASERELOC          5   // Base Relocation Table
#define IMAGE_DIRECTORY_ENTRY_DEBUG              6   // Debug Directory
#define IMAGE_DIRECTORY_ENTRY_ARCHITECTURE       7   // Architecture Specific Data
#define IMAGE_DIRECTORY_ENTRY_GLOBALPTR          8   // RVA of GP
#define IMAGE_DIRECTORY_ENTRY_TLS                9   // TLS Directory
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG       10   // Load Configuration Directory
#define IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT      11   // Bound Import Directory in headers
#define IMAGE_DIRECTORY_ENTRY_IAT               12   // Import Address Table
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT      13   // Delay Load Import Descriptors
#define IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR    14   // COM Runtime descriptor

typedef struct _DEVICE_MAP* PDEVICE_MAP;



typedef struct _INITIAL_TEB {
	PVOID                StackBase;
	PVOID                StackLimit;
	PVOID                StackCommit;
	PVOID                StackCommitMax;
	PVOID                StackReserved;
} INITIAL_TEB, * PINITIAL_TEB;


typedef struct _PEB_LDR_DATA
{
	ULONG Length;
	UCHAR Initialized;
	PVOID SsHandle;
	LIST_ENTRY InLoadOrderModuleList;
	LIST_ENTRY InMemoryOrderModuleList;
	LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
	ULONG Flags;
	USHORT LoadCount;
	USHORT TlsIndex;
	LIST_ENTRY HashLinks;
	ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;


typedef struct _KLDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY	 InLoadOrderLinks;
	void* ExceptionTable;
	unsigned int	 ExceptionTableSize;
	void* GpValue;
	void* NonPagedDebugInfo;
	void* DllBase;
	void* EntryPoint;
	unsigned int	 SizeOfImage;
	UNICODE_STRING	 FullDllName;
	UNICODE_STRING	 BaseDllName;
	unsigned int	 Flags;
	unsigned __int16 LoadCount;
	unsigned __int16 u1;
	void* SectionPointer;
	unsigned int	 CheckSum;
	unsigned int	 CoverageSectionSize;
	void* CoverageSection;
	void* LoadedImports;
	void* Spare;
	unsigned int	 SizeOfImageNotRounded;
	unsigned int	 TimeDateStamp;
} KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;

typedef struct _PEB
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR BitField;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PPEB_LDR_DATA Ldr;
	PVOID ProcessParameters;
	PVOID SubSystemData;
	PVOID ProcessHeap;
	PVOID FastPebLock;
	PVOID AtlThunkSListPtr;
	PVOID IFEOKey;
	PVOID CrossProcessFlags;
	PVOID KernelCallbackTable;
	ULONG SystemReserved;
	ULONG AtlThunkSListPtr32;
	PVOID ApiSetMap;
} PEB, * PPEB;

typedef struct _PEB_LDR_DATA32
{
	ULONG Length;
	UCHAR Initialized;
	ULONG SsHandle;
	LIST_ENTRY32 InLoadOrderModuleList;
	LIST_ENTRY32 InMemoryOrderModuleList;
	LIST_ENTRY32 InInitializationOrderModuleList;
} PEB_LDR_DATA32, * PPEB_LDR_DATA32;

typedef struct _LDR_DATA_TABLE_ENTRY32
{
	LIST_ENTRY32 InLoadOrderLinks;
	LIST_ENTRY32 InMemoryOrderLinks;
	LIST_ENTRY32 InInitializationOrderLinks;
	ULONG DllBase;
	ULONG EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING32 FullDllName;
	UNICODE_STRING32 BaseDllName;
	ULONG Flags;
	USHORT LoadCount;
	USHORT TlsIndex;
	LIST_ENTRY32 HashLinks;
	ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY32, * PLDR_DATA_TABLE_ENTRY32;

typedef struct _PEB32
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR BitField;
	ULONG Mutant;
	ULONG ImageBaseAddress;
	ULONG Ldr;
	ULONG ProcessParameters;
	ULONG SubSystemData;
	ULONG ProcessHeap;
	ULONG FastPebLock;
	ULONG AtlThunkSListPtr;
	ULONG IFEOKey;
	ULONG CrossProcessFlags;
	ULONG UserSharedInfoPtr;
	ULONG SystemReserved;
	ULONG AtlThunkSListPtr32;
	ULONG ApiSetMap;
} PEB32, * PPEB32;

//typedef struct _IMAGE_DOS_HEADER
//{
//	USHORT e_magic;
//	USHORT e_cblp;
//	USHORT e_cp;
//	USHORT e_crlc;
//	USHORT e_cparhdr;
//	USHORT e_minalloc;
//	USHORT e_maxalloc;
//	USHORT e_ss;
//	USHORT e_sp;
//	USHORT e_csum;
//	USHORT e_ip;
//	USHORT e_cs;
//	USHORT e_lfarlc;
//	USHORT e_ovno;
//	USHORT e_res[4];
//	USHORT e_oemid;
//	USHORT e_oeminfo;
//	USHORT e_res2[10];
//	LONG e_lfanew;
//} IMAGE_DOS_HEADER, * PIMAGE_DOS_HEADER;

//typedef struct _IMAGE_SECTION_HEADER
//{
//	char    Name[8];
//	ULONG   VirtualSize;
//	ULONG   VirtualAddress;
//	ULONG   SizeOfRawData;
//	ULONG   PointerToRawData;
//	ULONG   PointerToRelocations;
//	ULONG   PointerToLinenumbers;
//	__int16 NumberOfRelocations;
//	__int16 NumberOfLinenumbers;
//	ULONG   Characteristics;
//} IMAGE_SECTION_HEADER, * PIMAGE_SECTION_HEADER;

//typedef struct _IMAGE_FILE_HEADER
//{
//	USHORT Machine;
//	USHORT NumberOfSections;
//	ULONG TimeDateStamp;
//	ULONG PointerToSymbolTable;
//	ULONG NumberOfSymbols;
//	USHORT SizeOfOptionalHeader;
//	USHORT Characteristics;
//} IMAGE_FILE_HEADER, * PIMAGE_FILE_HEADER;

//typedef struct _IMAGE_DATA_DIRECTORY
//{
//	ULONG VirtualAddress;
//	ULONG Size;
//} IMAGE_DATA_DIRECTORY, * PIMAGE_DATA_DIRECTORY;

//typedef struct _IMAGE_OPTIONAL_HEADER64
//{
//	USHORT Magic;
//	UCHAR MajorLinkerVersion;
//	UCHAR MinorLinkerVersion;
//	ULONG SizeOfCode;
//	ULONG SizeOfInitializedData;
//	ULONG SizeOfUninitializedData;
//	ULONG AddressOfEntryPoint;
//	ULONG BaseOfCode;
//	ULONGLONG ImageBase;
//	ULONG SectionAlignment;
//	ULONG FileAlignment;
//	USHORT MajorOperatingSystemVersion;
//	USHORT MinorOperatingSystemVersion;
//	USHORT MajorImageVersion;
//	USHORT MinorImageVersion;
//	USHORT MajorSubsystemVersion;
//	USHORT MinorSubsystemVersion;
//	ULONG Win32VersionValue;
//	ULONG SizeOfImage;
//	ULONG SizeOfHeaders;
//	ULONG CheckSum;
//	USHORT Subsystem;
//	USHORT DllCharacteristics;
//	ULONGLONG SizeOfStackReserve;
//	ULONGLONG SizeOfStackCommit;
//	ULONGLONG SizeOfHeapReserve;
//	ULONGLONG SizeOfHeapCommit;
//	ULONG LoaderFlags;
//	ULONG NumberOfRvaAndSizes;
//	IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
//} IMAGE_OPTIONAL_HEADER64, * PIMAGE_OPTIONAL_HEADER64;

//typedef struct _IMAGE_OPTIONAL_HEADER32
//{
//	USHORT  Magic;
//	UCHAR   MajorLinkerVersion;
//	UCHAR   MinorLinkerVersion;
//	ULONG   SizeOfCode;
//	ULONG   SizeOfInitializedData;
//	ULONG   SizeOfUninitializedData;
//	ULONG   AddressOfEntryPoint;
//	ULONG   BaseOfCode;
//	ULONG   BaseOfData;
//	ULONG   ImageBase;
//	ULONG   SectionAlignment;
//	ULONG   FileAlignment;
//	USHORT  MajorOperatingSystemVersion;
//	USHORT  MinorOperatingSystemVersion;
//	USHORT  MajorImageVersion;
//	USHORT  MinorImageVersion;
//	USHORT  MajorSubsystemVersion;
//	USHORT  MinorSubsystemVersion;
//	ULONG   Win32VersionValue;
//	ULONG   SizeOfImage;
//	ULONG   SizeOfHeaders;
//	ULONG   CheckSum;
//	USHORT  Subsystem;
//	USHORT  DllCharacteristics;
//	ULONG   SizeOfStackReserve;
//	ULONG   SizeOfStackCommit;
//	ULONG   SizeOfHeapReserve;
//	ULONG   SizeOfHeapCommit;
//	ULONG   LoaderFlags;
//	ULONG   NumberOfRvaAndSizes;
//	IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
//} IMAGE_OPTIONAL_HEADER32, * PIMAGE_OPTIONAL_HEADER32;

//typedef struct _IMAGE_NT_HEADERS64
//{
//	ULONG Signature;
//	IMAGE_FILE_HEADER FileHeader;
//	IMAGE_OPTIONAL_HEADER64 OptionalHeader;
//} IMAGE_NT_HEADERS64, * PIMAGE_NT_HEADERS64;
//
//typedef struct _IMAGE_NT_HEADERS
//{
//	ULONG Signature;
//	IMAGE_FILE_HEADER FileHeader;
//	IMAGE_OPTIONAL_HEADER32 OptionalHeader;
//} IMAGE_NT_HEADERS;

//typedef struct _IMAGE_EXPORT_DIRECTORY
//{
//	ULONG   Characteristics;
//	ULONG   TimeDateStamp;
//	USHORT  MajorVersion;
//	USHORT  MinorVersion;
//	ULONG   Name;
//	ULONG   Base;
//	ULONG   NumberOfFunctions;
//	ULONG   NumberOfNames;
//	ULONG   AddressOfFunctions;
//	ULONG   AddressOfNames;
//	ULONG   AddressOfNameOrdinals;
//} IMAGE_EXPORT_DIRECTORY, * PIMAGE_EXPORT_DIRECTORY;