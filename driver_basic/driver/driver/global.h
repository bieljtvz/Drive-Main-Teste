enum dv_comunication
{
	basic_create_ioctl,
	basic_beep_hijack_ioctl, 
	basic_beep_hijack_hook_changing_pte,
	basic_beep_hijack_hook

};

namespace driver_main
{
	bool is_driver_mapped;
	int driver_version = 1;
	int driver_comunication = dv_comunication::basic_beep_hijack_ioctl;

	namespace cfg
	{
		RTL_OSVERSIONINFOW WindowsVersion{ };
		bool is_windows7 = false;
	}

}