#define USE_DEV 1
#define USE_XOR 0

#include "main.h"

struct MessageBoxStruct
{
	DWORD MessageBoxAddress;
	char message[256];
	int zero;
};
typedef int (WINAPI* pfnMessageBoxA)(_In_opt_ HWND hWnd, _In_opt_ LPCSTR lpText, _In_opt_ LPCSTR lpCaption, _In_ UINT uType);

void SendMessageBox(MessageBoxStruct* args)
{
	pfnMessageBoxA MsgBox = (pfnMessageBoxA)args->MessageBoxAddress;
	MsgBox((HWND)args->zero, (LPCSTR)args->message, (LPCSTR)args->message, args->zero);
}

int main()
{
	logs::set_log_path(xor("update.log"));
	DeleteFileA(logs::log_info::path);

	comunication_cfg::comunication = dv_comunication::basic_beep_hijack_ioctl;
	//comunication_cfg::comunication = dv_comunication::basic_create_ioctl;

	//printf("[?] initialing usermode project to test driver...\n");
	//printf("[?] comunication -> %i\n", comunication_cfg::comunication);

	

	if (!comunication_cfg::functions::start_comunication(comunication_cfg::comunication))
	{
		logs::write_log(xor("[-] failed to start comunication...\n"));
		return false;
	}

	printf("[?] comunication enabled...\n");


	while (1)
	{

		if (GetAsyncKeyState(VK_F8) < 0)
		{
			printf("calll 1..\n");
		}

		if (KMGetAsyncKeyState(VK_F9) < 0)
		{
			printf("calll..\n");
		}

		Sleep(10);
	}



	/*
	* 
	char tartget_name[256] = "gta_sa.exe";
	DWORD process_to_attach = process::get_pid_by_name(tartget_name);
	printf("[?] waiting %s .", tartget_name);
	while (!process_to_attach)
	{
		printf(".");
		process_to_attach = process::get_pid_by_name(tartget_name);
		Sleep(500);
	}
	printf("\n");

	if (!process_to_attach)
	{
		printf("[-] failed to find %s\n", tartget_name);
		getchar();
		return false;
	}

	if (!comunication_cfg::functions::attach_process(process_to_attach))
	{
		printf("[-] failed to attach to process %s\n", tartget_name);
		getchar();
		return false;
	}


	
	BYTE* AllocGuarded = reinterpret_cast<BYTE*>(AllocVirtualMemory(process_to_attach, PAGE_EXECUTE_READWRITE, MEM_COMMIT | MEM_RESERVE, 0x1000));
	MessageBoxStruct msgboxstr;
	ZeroMemory(&msgboxstr, sizeof(msgboxstr));
	msgboxstr.MessageBoxAddress = (DWORD)MessageBoxA;
	strcpy(msgboxstr.message, "Ola mundo");
	msgboxstr.zero = 0;
	WriteVirtualMemory(process_to_attach, AllocGuarded, &msgboxstr, sizeof(msgboxstr));

	BYTE* pShellcode = reinterpret_cast<BYTE*>(AllocVirtualMemory(process_to_attach, PAGE_EXECUTE_READWRITE, MEM_COMMIT | MEM_RESERVE, 0x1000));
	if (!pShellcode)
	{
		logs::write_log(xor ("[-] failed to allocate shellcode: 0x%X\n"), GetLastError());
		return false;
	}
	char copy[0x1000];
	memcpy(copy, SendMessageBox, 0x1000);

	WriteVirtualMemory(process_to_attach, pShellcode, copy, 0x400);

	printf("[?] shellcode 0x%p 0x%p\n", pShellcode, AllocGuarded);
	system("pause");

	CreateVirtualThread(process_to_attach, (LPTHREAD_START_ROUTINE)pShellcode, AllocGuarded);

	system("pause");
	return true;

	*/

	//system("pause");

	//char tartget_name[256] = "explorer.exe";	
	//DWORD process_to_attach = process::get_pid_by_name(tartget_name);
	//printf("[?] waiting %s .", tartget_name);
	//while (!process_to_attach)
	//{
	//	printf(".");
	//	process_to_attach = process::get_pid_by_name(tartget_name);
	//	Sleep(500);
	//}
	//printf("\n");

	//if (!process_to_attach)
	//{
	//	printf("[-] failed to find %s\n", tartget_name);
	//	getchar();
	//	return false;
	//}

	//if (!comunication_cfg::functions::attach_process(process_to_attach))
	//{
	//	printf("[-] failed to attach to process %s\n", tartget_name);
	//	getchar();
	//	return false;
	//} 

	//DWORD size;
	//DWORD64 BaseAddress = comunication_cfg::functions::get_base_address(tartget_name, &size);

	//printf("[?] Base and Size for %s -> [%p - %X]\n", tartget_name, BaseAddress, size);

	////DWORD ReadDWORD = comunication_cfg::functions::read<DWORD>(BaseAddress);
	////printf("[?] Reading Virtual %p -> %X\n", BaseAddress, ReadDWORD);

	////DWORD ReadDWORDPhys = comunication_cfg::functions::read_phys<DWORD>(BaseAddress);
	////printf("[?] Reading Phys %p -> %X\n", BaseAddress, ReadDWORDPhys);

	////HWND window_handle = GetConsoleWindow();// FindWindowA(0, Globals::my_window_cmd_name);
	////if (window_handle)
	////{
	////	change_protect_window_ex(window_handle, WDA_EXCLUDEFROMCAPTURE);
	////	printf(xor ("[+] protecao contra captura de tela aplicado\n"));
	////}
	////else
	////	printf(xor ("[-] failed to find console window to protect\n"));	

	//
	///*printf("[?] press any key to enable callback protection...\n");
	//system("pause");

	//if (CallBackManipuate(3, "NULL"))
	//	printf("[?] Callback handle protection enabled...\n");*/

	//
	///*printf("[?] console window -> %p\n", window_handle);
	//DWORD dwStyle = GetWindowLong(window_handle, GWL_STYLE);
	//DWORD dwStyleEx = GetWindowLongPtrA(window_handle, GWL_EXSTYLE);
	//printf("[?] dwStyle window -> %p\n", dwStyle);
	//printf("[?] dwStyleEx window -> %p\n", dwStyleEx);*/
	//

	////if (window_handle)
	////{
	////	DWORD64 unk;
	////	spoofer_window((INT64)window_handle, &unk, &unk, &unk);
	////}

	///*while (1)
	//{
	//	if (GetAsyncKeyState(VK_LEFT) < 0 & 1)
	//	{
	//		KernelMouseInput(-1, 0, MOUSEEVENTF_MOVE);
	//		Sleep(1);

	//	}

	//	if (GetAsyncKeyState(VK_RIGHT) < 0 & 1)
	//	{
	//		KernelMouseInput(1, 0, MOUSEEVENTF_MOVE);
	//		Sleep(1);

	//	}
	//}*/

	//

#pragma region suspend_crossfire

	/*while (1)
	{

		if (GetAsyncKeyState(VK_F9) < 0 & 1)
		{
			char tartget_name[256] = "crossfire.exe";
			DWORD process_to_attach = process::get_pid_by_name(tartget_name);
			printf("[?] waiting %s .", tartget_name);
			if (!process_to_attach)
			{
				continue;
			}
			printf("\n");

			if (!process_to_attach)
			{
				printf("[-] failed to find %s\n", tartget_name);
				getchar();
				return false;
			}

			if (!comunication_cfg::functions::attach_process(process_to_attach))
			{
				printf("[-] failed to attach to process %s\n", tartget_name);
				getchar();
				return false;
			}

			printf("[?] suspending crossfire...\n");

			vector<PSYSTEM_THREAD_INFORMATION1> dsad = threads::get_threads_info_by_pid(process_to_attach);
			for (auto thread : dsad)
				DriverSuspendThread((DWORD)thread->ClientId.UniqueThread);

			printf("[?] thread suspended...\n");
			Sleep(2000);			
		}

		if (GetAsyncKeyState(VK_F8) < 0 & 1)
		{
			char tartget_name[256] = "crossfire.exe";
			DWORD process_to_attach = process::get_pid_by_name(tartget_name);
			printf("[?] waiting %s .", tartget_name);
			if (!process_to_attach)
			{
				continue;
			}
			printf("\n");

			if (!process_to_attach)
			{
				printf("[-] failed to find %s\n", tartget_name);
				getchar();
				return false;
			}

			if (!comunication_cfg::functions::attach_process(process_to_attach))
			{
				printf("[-] failed to attach to process %s\n", tartget_name);
				getchar();
				return false;
			}

			printf("[?] resuming crossfire...\n");

			vector<PSYSTEM_THREAD_INFORMATION1> dsad = threads::get_threads_info_by_pid(process_to_attach);
			for (auto thread : dsad)
				DriverResumeThread((DWORD)thread->ClientId.UniqueThread);

			printf("[?] thread resumed...\n");
			Sleep(2000);
		}

		Sleep(100);
	}*/

#pragma endregion



	Sleep(1000);
	getchar();
	return false;
}