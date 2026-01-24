#pragma once
#include "XorLog.hpp"

// Welcome to the string jungle !

namespace StringTable
{
	// ---------------------------------------------------------------------------
	//  Args.hpp strings
	// ---------------------------------------------------------------------------
	inline constexpr auto ARGS_USAGE = XSTR("Usage: Valkyrie.exe [options] <MyEvilDriver.sys>");
	inline constexpr auto ARGS_OPTIONS = XSTR("Options :");
	inline constexpr auto ARGS_HELP = XSTR("  -h      --help                Show this help");
	inline constexpr auto ARGS_DRIVER_INFO = XSTR("  -di     --driverInfo          Show driver PE metadatas");
	inline constexpr auto ARGS_NO_STEALTH = XSTR("  -nost   --noStealth           Do not erase Intel driver traces after mapping (Only delete driver file)");
	inline constexpr auto ARGS_FREE_MEM = XSTR("  -fm     --freeMemory          Free memory after driver entry call (One-shot driver)");
	inline constexpr auto ARGS_NO_HEADER_SCRAMBLE = XSTR("  -nosc   --noHeaderScramble    Leave driver header intact before mapping.");
	inline constexpr auto ARGS_DEEP_WIPE = XSTR("  -dw     --deepWipe            Write random safes opcodes in previously allocated driver memory");
	inline constexpr auto ARGS_UNKNOWN_FLAG = XSTR("Unknown flag : ");
	inline constexpr auto ARGS_SEE_HELP = XSTR("  (see -h)");
	inline constexpr auto ARGS_EXTRA_ARG = XSTR("Extra argument : ");
	inline constexpr auto ARGS_NO_DRIVER = XSTR("No driver file provided !");
	inline constexpr auto ARGS_FILE_NOT_FOUND = XSTR("File not found : ");
	inline constexpr auto ARGS_BAD_EXT = XSTR("Extension not .sys, continue anyway");


	// --------------------------------------------------------------------------
	// Main.cpp strings
	//---------------------------------------------------------------------------

	inline constexpr auto MAIN_DRV_LOAD = XSTR("Loading -> : ");
	inline constexpr auto MAIN_SUCCES_MSG = XSTR("All operations completed. Press Enter to exit. Farewell !");
	inline constexpr auto MAIN_MAPPING_MSG = XSTR("Mapping driver...");
	inline constexpr auto MAIN_DRV_MAPPED = XSTR("Driver mapped ! Driver entry called, returned : ");
	inline constexpr auto MAIN_DRV_BASEADDR = XSTR("Base address of mapped driver : ");
	inline constexpr auto MAIN_MEMORY_CLEANED = XSTR("Memory cleaned, driver unloaded !");
	inline constexpr auto MAIN_INTEL_CLEANING = XSTR("Cleaning Intel driver traces...");
	inline constexpr auto MAIN_PRESS_ENTER = XSTR("Press Enter to continue...");
	inline constexpr auto MAIN_ADMINCHECK = XSTR("Valkyrie need to be launched as administrator.");



	//----------------------------------------------------------------------------
	// EnvProbe.cpp string
	//----------------------------------------------------------------------------


	inline constexpr auto PROBE_VM_HYPER = XSTR("VMwareVMware");
	inline constexpr auto PROBE_VBOX_HYPER = XSTR("VBoxVBoxVBox");
	inline constexpr auto PROBE_KVM_HYPER = XSTR("KVMKVMKVM");
	inline constexpr auto PROBE_HYPERV_HYPER = XSTR("Microsoft Hv");


	inline constexpr auto PROBE_REG_PATH = XSTR(R"_(SYSTEM\CurrentControlSet\Control\SystemInformation)_");
	inline constexpr auto PROBE_REG_MANUFACTURER = XSTR("SystemManufacturer");
	inline constexpr auto PROBE_REG_MODEL = XSTR("SystemProductName");

	inline constexpr auto PROBE_VMWARE = XSTR("VMware");
	inline constexpr auto PROBE_INNOTEK = XSTR("innotek");
	inline constexpr auto PROBE_QEMU = XSTR("QEMU");
	inline constexpr auto PROBE_XEN = XSTR("Xen");

	inline constexpr auto PROBE_VBOX_MODEL = XSTR("VirtualBox");
	inline constexpr auto PROBE_VMWARE_MODEL = XSTR("VMware Virtual Platform");
	inline constexpr auto PROBE_VIRTUAL_MACHINE = XSTR("Virtual Machine");
	inline constexpr auto PROBE_KVM_MODEL = XSTR("KVM");
	inline constexpr auto PROBE_STANDARD_PC = XSTR("Standard PC");


	inline constexpr auto PROBE_MICROSOFT = XSTR("Microsoft Corporation");
	inline constexpr auto PROBE_MS_VM_COMBO = XSTR("Virtual Machine");


	inline constexpr auto PROBE_OLLYDBG = XSTR("ollydbg.exe");
	inline constexpr auto PROBE_X64DBG = XSTR("x64dbg.exe");
	inline constexpr auto PROBE_X32DBG = XSTR("x32dbg.exe");
	inline constexpr auto PROBE_IDAQ = XSTR("idaq.exe");
	inline constexpr auto PROBE_IDAQ64 = XSTR("idaq64.exe");
	inline constexpr auto PROBE_WINDBG = XSTR("windbg.exe");
	inline constexpr auto PROBE_DBGVIEW = XSTR("dbgview.exe");
	inline constexpr auto PROBE_PROCEXP = XSTR("procexp.exe");
	inline constexpr auto PROBE_PROCEXP64 = XSTR("procexp64.exe");
	inline constexpr auto PROBE_CHEATENGINE = XSTR("cheatengine.exe");
	inline constexpr auto PROBE_SCYLLA = XSTR("scylla.exe");
	inline constexpr auto PROBE_SCYLLA_X64 = XSTR("scylla_x64.exe");
	inline constexpr auto PROBE_SCYLLA_X86 = XSTR("scylla_x86.exe");
	inline constexpr auto PROBE_IMMUNITY = XSTR("IMMUNITYDEBUGGER.EXE");
	inline constexpr auto PROBE_WIRESHARK = XSTR("Wireshark.exe");
	inline constexpr auto PROBE_DUMPCAP = XSTR("dumpcap.exe");
	inline constexpr auto PROBE_HOOKEXPLORER = XSTR("HookExplorer.exe");
	inline constexpr auto PROBE_IMPORTREC = XSTR("ImportREC.exe");
	inline constexpr auto PROBE_PETOOLS = XSTR("PETools.exe");
	inline constexpr auto PROBE_LORDPE = XSTR("LordPE.exe");
	inline constexpr auto PROBE_SYSINSPECTOR = XSTR("SysInspector.exe");
	inline constexpr auto PROBE_PROCMON = XSTR("procmon.exe");
	inline constexpr auto PROBE_TCPVIEW = XSTR("tcpview.exe");
	inline constexpr auto PROBE_AUTORUNS = XSTR("autoruns.exe");
	inline constexpr auto PROBE_AUTORUNSC = XSTR("autorunsc.exe");
	inline constexpr auto PROBE_FILEMON = XSTR("filemon.exe");
	inline constexpr auto PROBE_REGMON = XSTR("regmon.exe");
	inline constexpr auto PROBE_IDA = XSTR("ida.exe");
	inline constexpr auto PROBE_IDA64 = XSTR("ida64.exe");

	inline constexpr auto PROBE_SBIE = XSTR("SbieDll.dll");
	inline constexpr auto PROBE_API_LOG = XSTR("api_log.dll");
	inline constexpr auto PROBE_DIR_WATCH = XSTR("dir_watch.dll");

	inline constexpr auto PROBE_REG_PATH_INSTALL = XSTR(R"_(SOFTWARE\Microsoft\Windows NT\CurrentVersion)_");
	inline constexpr auto PROBE_REG_INSTALL = XSTR("InstallDate");



} // namespace StringTable