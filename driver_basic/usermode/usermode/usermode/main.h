#define _CRT_SECURE_NO_WARNINGS


#include <Windows.h>
#include <stdio.h> 
#include <process.h>
#include <string>
#include <fstream>
#include <vector>
#include <Psapi.h>
#include <intrin.h>
#include <time.h>
#include <map>
#include <intrin.h>
#include <TlHelp32.h>
#include <wininet.h>
#include <atlstr.h>
#include <iostream>
#include <cstdint>
#include <array>
#include <Iphlpapi.h>
#include <unordered_map>
#include <winhttp.h>
#include <atlconv.h>
#include <numeric>
#include <algorithm>
#include <iterator>
#include <iostream>
#include <functional>
#include <winternl.h>
#include <comdef.h>//com
#include <atlimage.h>//screenshot
#include <strsafe.h>
#include <algorithm>
#include <string_view>
#include <cstdarg>
#include <iomanip>
#include <filesystem>

#include <inttypes.h>
#include <algorithm>
#include <list>
#include <set>

#include <sstream>

#pragma comment(lib, "Winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "ntdll.lib")

//#include <d3d9.h>
//#include <d3dx9.h>
//#pragma comment(lib, "d3d9.lib")
//#pragma comment(lib, "d3dx9.lib")
//#pragma warning(disable: 4244 4800 4996 4172)

using namespace std;


#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/structs.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/wow64_struct.h"

#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/namespaces.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/md5.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/xor.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/lazy_import.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/skcrypter.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/strings.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/registers.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/pe.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/http.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/url.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/log.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/process.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/memory.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/threads.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/modules.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/comunication.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/inject.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/machine.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/json.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/basic_tools.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/hwbp/bitset.h"
#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/hwbp/hw_breakpoint.h"

#include "C:\Users\admin\Documents\Visual Studio 2019\Projetos\tools\library_c\library\library\library/library/wow64.h"

#include "global.h"

#include "driver_lib/ioctl.h"
#include "driver_lib/setup_comunication.h"

#include "driver_lib/driver_tools/namespaces.h"
#include "driver_lib/driver_tools/modules.h"
#include "driver_lib/driver_tools/inject.h"
#include "driver_lib/driver_tools/memory.h"