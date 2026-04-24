namespace setup_comunication
{
	namespace hijack_beep
	{
		PDRIVER_OBJECT BeepObject;
		DWORD_PTR OriginalBeepControl = NULL;
	}

	namespace basic_ioctl
	{
		PDRIVER_OBJECT DriverObject;
		PDEVICE_OBJECT pDeviceObject;
		UNICODE_STRING dev, dos;
	}
}