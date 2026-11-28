#define _WIN32_DCOM

#include <windows.h>
#include <comdef.h>
#include <wbemidl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <sstream>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")

struct SecurityProductState {
    bool     scannerEnabled;
    bool     definitionsUpToDate;
    unsigned providerType;
};

SecurityProductState DecodeProductState(DWORD productState) {
    SecurityProductState state = {};
    state.providerType = (productState >> 16) & 0xFF;
    unsigned scannerState = (productState >> 8) & 0xFF;
    state.scannerEnabled = (scannerState == 0x10);
    unsigned defState = productState & 0xFF;
    state.definitionsUpToDate = (defState == 0x00);
    return state;
}

const char* ScannerStateStr(bool enabled) {
    return enabled ? "Enabled" : "Disabled";
}

const char* DefStateStr(bool upToDate) {
    return upToDate ? "Up-to-Date" : "Outdated";
}

struct SecurityProduct {
    std::wstring displayName;
    std::wstring instanceGuid;
    std::wstring pathToSignedProductExe;
    DWORD        productState;
    std::string  productType;
};

struct SecurityServiceInfo {
    std::wstring serviceName;
    std::string  productName;
    std::string  category;
    DWORD        currentState;
    DWORD        serviceType;
    DWORD        startType;
};

struct ProcessInfo {
    std::wstring processName;
    DWORD        pid;
    std::string  productName;
    std::string  category;
};

struct DriverInfo {
    std::string  driverName;
    std::string  productName;
    std::string  category;
};

struct DefenderStatus {
    bool queried;
    bool realTimeProtection;
    bool behaviorMonitor;
    bool ioavProtection;
    bool nisEnabled;
    bool tamperProtection;
    bool antivirusEnabled;
    bool onAccessProtection;
    int  signatureAgeDays;
};

struct KnownEntry {
    const wchar_t* name;
    const char*    product;
    const char*    category;
};

const KnownEntry g_knownServices[] = {
    { L"CSFalconService",        "CrowdStrike Falcon",              "EDR" },
    { L"csagent",                "CrowdStrike Falcon (Driver)",     "EDR" },
    { L"SentinelAgent",          "SentinelOne",                     "EDR" },
    { L"SentinelStaticEngine",   "SentinelOne Static Engine",       "EDR" },
    { L"SentinelHelperService",  "SentinelOne Helper",              "EDR" },
    { L"WinDefend",              "Windows Defender Antivirus",      "EPP" },
    { L"Sense",                  "Microsoft Defender for Endpoint", "EDR" },
    { L"WdNisSvc",               "Defender NIS (Network Inspect.)", "EPP" },
    { L"CbDefense",              "Carbon Black Cloud",              "EDR" },
    { L"CbDefenseWSC",           "Carbon Black WSC",                "EDR" },
    { L"CarbonBlack",            "Carbon Black (Legacy)",           "EDR" },
    { L"CortexXDR",              "Cortex XDR",                     "XDR" },
    { L"Traps",                  "Palo Alto Traps",                 "EPP" },
    { L"CyveraService",          "Cortex XDR (Cyvera)",            "XDR" },
    { L"ElasticAgent",           "Elastic Agent",                   "EDR" },
    { L"ElasticEndpoint",        "Elastic Endpoint Security",       "EDR" },
    { L"winlogbeat",             "Elastic Winlogbeat",              "EDR" },
    { L"SAVService",             "Sophos Anti-Virus",               "AV"  },
    { L"SophosAgent",            "Sophos Intercept X",              "EDR" },
    { L"Sophos Endpoint Defense","Sophos Endpoint Defense",         "EDR" },
    { L"hmpalert",               "Sophos HitmanPro.Alert",          "EPP" },
    { L"SepMasterService",       "Symantec Endpoint Protection",    "EPP" },
    { L"ccSvcHst",               "Symantec Service Host",           "EPP" },
    { L"SRTSP",                  "Symantec Real-Time SP",           "EPP" },
    { L"ntrtscan",               "Trend Micro OfficeScan",          "EPP" },
    { L"TMBMSRV",                "Trend Micro Basecamp",            "EPP" },
    { L"TMCCSFService",          "Trend Micro Cloud",               "EDR" },
    { L"AVP",                    "Kaspersky Anti-Virus",            "EPP" },
    { L"kavfs",                  "Kaspersky File Server",           "AV"  },
    { L"klnagent",               "Kaspersky Network Agent",         "EPP" },
    { L"ekrn",                   "ESET Kernel Service",             "EPP" },
    { L"ERAAgent",               "ESET Remote Admin Agent",         "EPP" },
    { L"CybereasonActiveProbe",  "Cybereason Active Probe",         "EDR" },
    { L"CybereasonCRS",          "Cybereason CRS",                  "EDR" },
    { L"CylanceSvc",             "Cylance PROTECT",                 "EPP" },
    { L"xagt",                   "FireEye/Trellix Agent",           "EDR" },
    { L"HXService",              "FireEye HX",                      "EDR" },
    { L"EPSecurityService",      "Bitdefender Endpoint Security",   "EPP" },
    { L"EPIntegrationService",   "Bitdefender Integration",         "EPP" },
    { L"HuntressAgent",          "Huntress Agent",                  "EDR" },
    { L"HuntressUpdater",        "Huntress Updater",                "EDR" },
    { L"WazuhSvc",               "Wazuh Agent",                     "EDR" },
    { L"DeepInstinctSvc",        "Deep Instinct",                   "EPP" },
    { nullptr, nullptr, nullptr }
};

const KnownEntry g_knownProcesses[] = {
    { L"csfalconservice.exe",    "CrowdStrike Falcon",              "EDR" },
    { L"csfalconcontainer.exe",  "CrowdStrike Falcon Container",   "EDR" },
    { L"sentinelagent.exe",      "SentinelOne",                     "EDR" },
    { L"sentinelservicehost.exe","SentinelOne Service Host",        "EDR" },
    { L"sentinelstaticengine.exe","SentinelOne Static Engine",      "EDR" },
    { L"msmpeng.exe",            "Windows Defender",                "EPP" },
    { L"mssense.exe",            "Defender for Endpoint",           "EDR" },
    { L"nissrv.exe",             "Defender NIS",                    "EPP" },
    { L"cb.exe",                 "Carbon Black",                    "EDR" },
    { L"repmgr.exe",             "Carbon Black RepMgr",             "EDR" },
    { L"repwsc.exe",             "Carbon Black WSC",                "EDR" },
    { L"traps.exe",              "Palo Alto Traps",                 "EPP" },
    { L"cyserver.exe",           "Cortex XDR",                      "XDR" },
    { L"cytray.exe",             "Cortex XDR Tray",                 "XDR" },
    { L"elastic-agent.exe",      "Elastic Agent",                   "EDR" },
    { L"elastic-endpoint.exe",   "Elastic Endpoint",                "EDR" },
    { L"winlogbeat.exe",         "Elastic Winlogbeat",              "EDR" },
    { L"filebeat.exe",           "Elastic Filebeat",                "EDR" },
    { L"savservice.exe",         "Sophos Anti-Virus",               "AV"  },
    { L"sophosagent.exe",        "Sophos Intercept X",              "EDR" },
    { L"sophosui.exe",           "Sophos UI",                       "EDR" },
    { L"hmpalert.exe",           "Sophos HitmanPro.Alert",          "EPP" },
    { L"ccsvchst.exe",           "Symantec Endpoint",               "EPP" },
    { L"rtvscan.exe",            "Symantec Real-Time Scan",         "EPP" },
    { L"ntrtscan.exe",           "Trend Micro OfficeScan",          "EPP" },
    { L"tmbmsrv.exe",            "Trend Micro Basecamp",            "EPP" },
    { L"coreserviceshell.exe",   "Trend Micro Apex One",            "EDR" },
    { L"avp.exe",                "Kaspersky Anti-Virus",            "EPP" },
    { L"avpui.exe",              "Kaspersky UI",                    "EPP" },
    { L"klnagent.exe",           "Kaspersky Network Agent",         "EPP" },
    { L"ekrn.exe",               "ESET Kernel Service",             "EPP" },
    { L"egui.exe",               "ESET GUI",                        "EPP" },
    { L"activeprobe.exe",        "Cybereason Active Probe",         "EDR" },
    { L"minionhost.exe",         "Cybereason Minion",               "EDR" },
    { L"cylancesvc.exe",         "Cylance PROTECT",                 "EPP" },
    { L"cylanceui.exe",          "Cylance UI",                      "EPP" },
    { L"xagt.exe",               "FireEye/Trellix Agent",           "EDR" },
    { L"epsecurityservice.exe",  "Bitdefender Endpoint",            "EPP" },
    { L"bdagent.exe",            "Bitdefender Agent",               "EPP" },
    { L"huntressagent.exe",      "Huntress Agent",                  "EDR" },
    { L"wazuh-agent.exe",        "Wazuh Agent",                     "EDR" },
    { L"dise.exe",               "Deep Instinct",                   "EPP" },
    { L"sysmon.exe",             "Sysmon (Telemetry)",              "MON" },
    { L"sysmon64.exe",           "Sysmon64 (Telemetry)",            "MON" },
    { nullptr, nullptr, nullptr }
};

struct KnownDriver {
    const char* name;
    const char* product;
    const char* category;
};

const KnownDriver g_knownDrivers[] = {
    { "csagent.sys",             "CrowdStrike Falcon",              "EDR" },
    { "csboot.sys",              "CrowdStrike Boot Driver",         "EDR" },
    { "sentinelmonitor.sys",     "SentinelOne Monitor",             "EDR" },
    { "wdfilter.sys",            "Defender Minifilter",             "EPP" },
    { "wdnisdrv.sys",            "Defender NIS Driver",             "EPP" },
    { "wdboot.sys",              "Defender Boot Driver",            "EPP" },
    { "carbonblackk.sys",        "Carbon Black Kernel",             "EDR" },
    { "cbk7.sys",                "Carbon Black K7",                 "EDR" },
    { "cbstream.sys",            "Carbon Black Stream",             "EDR" },
    { "cyverak.sys",             "Cortex XDR Kernel",               "XDR" },
    { "cyvrmtgn.sys",            "Cortex XDR Mitigation",          "XDR" },
    { "cytena.sys",              "Cortex XDR Tena",                 "XDR" },
    { "sophosed.sys",            "Sophos ED Driver",                "EDR" },
    { "savonaccess.sys",         "Sophos On-Access",                "AV"  },
    { "symevent.sys",            "Symantec Event",                  "EPP" },
    { "srtsp.sys",               "Symantec RT SP Driver",           "EPP" },
    { "tmpreflt.sys",            "Trend Micro Prefilter",           "EPP" },
    { "tmcomm.sys",              "Trend Micro Common",              "EPP" },
    { "klif.sys",                "Kaspersky Interceptor",           "EPP" },
    { "klam.sys",                "Kaspersky AM",                    "EPP" },
    { "klflt.sys",               "Kaspersky Filter",                "EPP" },
    { "eamonm.sys",              "ESET Monitor",                    "EPP" },
    { "ekbdflt.sys",             "ESET Keyboard Filter",            "EPP" },
    { "ehdrv.sys",               "ESET Helper Driver",              "EPP" },
    { "psychore.sys",            "Cybereason Kernel",               "EDR" },
    { "cyprotectdrv64.sys",      "Cylance Protect Driver",          "EPP" },
    { "fekern.sys",              "FireEye Kernel",                   "EDR" },
    { "bdsandbox.sys",           "Bitdefender Sandbox",             "EPP" },
    { "atc.sys",                 "Bitdefender ATC",                 "EPP" },
    { "sysmondrv.sys",           "Sysmon Driver (Telemetry)",       "MON" },
    { nullptr, nullptr, nullptr }
};

struct ProductIntel {
    const char* product;
    const char* expect;
};

const ProductIntel g_intel[] = {
    { "CrowdStrike Falcon",              "kernel callbacks, user-mode hooks, cloud reputation, memory scanning" },
    { "SentinelOne",                     "kernel callbacks, behavioral AI, rollback capability, story-line tracking" },
    { "Microsoft Defender for Endpoint", "kernel ETW, AMSI, cloud-delivered protection, ASR rules" },
    { "Windows Defender Antivirus",      "AMSI, real-time protection, cloud-delivered protection" },
    { "Defender for Endpoint",           "kernel ETW, AMSI, advanced hunting, live response" },
    { "Windows Defender",                "AMSI, real-time protection, cloud lookups" },
    { "Carbon Black Cloud",              "kernel filter driver, process/file/network telemetry, reputation" },
    { "Cortex XDR",                      "kernel driver, behavioral analytics, exploit protection, WildFire" },
    { "Elastic Endpoint Security",       "user-mode hooks, YARA rules, behavioral rules, event filters" },
    { "Elastic Agent",                   "event collection, detection rules, response actions" },
    { "Sophos Intercept X",              "kernel driver, deep learning, CryptoGuard, exploit prevention" },
    { "Symantec Endpoint Protection",    "kernel driver, SONAR behavioral, reputation, IPS" },
    { "Trend Micro OfficeScan",          "kernel filter, behavioral monitoring, web reputation" },
    { "Kaspersky Anti-Virus",            "kernel interceptor, heuristic analysis, cloud KSN" },
    { "ESET Kernel Service",             "kernel hooks, HIPS, advanced heuristics, LiveGrid" },
    { "Cybereason Active Probe",         "kernel callbacks, MalOp detection, behavioral analysis" },
    { "Cylance PROTECT",                 "pre-execution AI model, memory protection, script control" },
    { "FireEye/Trellix Agent",           "kernel driver, behavioral analysis, exploit detection, IOC matching" },
    { "Bitdefender Endpoint Security",   "kernel filter, HyperDetect ML, sandbox analyzer" },
    { "Huntress Agent",                  "persistence detection, process monitoring, managed response" },
    { "Wazuh Agent",                     "log collection, file integrity monitoring, vulnerability detection" },
    { "Sysmon (Telemetry)",              "process creation, network, file, registry, DNS logging to Event Log" },
    { "Sysmon64 (Telemetry)",            "process creation, network, file, registry, DNS logging to Event Log" },
    { "Sysmon Driver (Telemetry)",       "kernel-level event capture for Sysmon" },
    { nullptr, nullptr }
};

struct VendorKernel {
    const char* vendor;
    const char* driverSubstring;
};

const VendorKernel g_vendorKernels[] = {
    { "CrowdStrike",   "csagent" },
    { "SentinelOne",   "sentinel" },
    { "Defender",       "wdfilter" },
    { "Windows Defender","wdfilter" },
    { "Carbon Black",   "carbon" },
    { "Cortex XDR",     "cyvera" },
    { "Palo Alto",      "cyvera" },
    { "Sophos",         "sophos" },
    { "Symantec",       "symevent" },
    { "Trend Micro",    "tm" },
    { "Kaspersky",      "kl" },
    { "ESET",           "eamonm" },
    { "Cybereason",     "psychore" },
    { "Cylance",        "cyprotect" },
    { "FireEye",        "fekern" },
    { "Trellix",        "fekern" },
    { "Bitdefender",    "bdsandbox" },
    { "Sysmon",         "sysmondrv" },
    { nullptr, nullptr }
};

class ComInitializer {
public:
    ComInitializer() : m_ok(false) {}

    HRESULT Initialize() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr)) {
            m_ok = true;
            hr = CoInitializeSecurity(
                nullptr, -1, nullptr, nullptr,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                nullptr, EOAC_NONE, nullptr
            );
            if (FAILED(hr) && hr != RPC_E_TOO_LATE) {
                CoUninitialize();
                m_ok = false;
                return hr;
            }
        }
        return S_OK;
    }

    ~ComInitializer() { if (m_ok) CoUninitialize(); }
    bool OK() const { return m_ok; }

private:
    bool m_ok;
    ComInitializer(const ComInitializer&) = delete;
    ComInitializer& operator=(const ComInitializer&) = delete;
};

std::wstring GetWmiString(IWbemClassObject* pObj, const wchar_t* prop) {
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pObj->Get(prop, 0, &v, nullptr, nullptr);
    std::wstring result;
    if (SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal)
        result = v.bstrVal;
    VariantClear(&v);
    return result;
}

DWORD GetWmiDword(IWbemClassObject* pObj, const wchar_t* prop) {
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pObj->Get(prop, 0, &v, nullptr, nullptr);
    DWORD result = 0;
    if (SUCCEEDED(hr)) {
        if (v.vt == VT_I4) result = static_cast<DWORD>(v.lVal);
        else if (v.vt == VT_UI4) result = v.ulVal;
    }
    VariantClear(&v);
    return result;
}

bool GetWmiBool(IWbemClassObject* pObj, const wchar_t* prop) {
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pObj->Get(prop, 0, &v, nullptr, nullptr);
    bool result = false;
    if (SUCCEEDED(hr) && v.vt == VT_BOOL)
        result = (v.boolVal != VARIANT_FALSE);
    VariantClear(&v);
    return result;
}

bool QueryWmiProducts(
    IWbemServices* pSvc,
    const wchar_t* className,
    const std::string& productType,
    std::vector<SecurityProduct>& results)
{
    std::wstring query = L"SELECT * FROM ";
    query += className;

    IEnumWbemClassObject* pEnum = nullptr;
    HRESULT hr = pSvc->ExecQuery(
        _bstr_t(L"WQL"), _bstr_t(query.c_str()),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &pEnum
    );
    if (FAILED(hr)) return false;

    IWbemClassObject* pObj = nullptr;
    ULONG ret = 0;
    while (pEnum) {
        hr = pEnum->Next(WBEM_INFINITE, 1, &pObj, &ret);
        if (ret == 0 || FAILED(hr)) break;

        SecurityProduct p = {};
        p.productType = productType;
        p.displayName = GetWmiString(pObj, L"displayName");
        p.instanceGuid = GetWmiString(pObj, L"instanceGuid");
        p.pathToSignedProductExe = GetWmiString(pObj, L"pathToSignedProductExe");
        p.productState = GetWmiDword(pObj, L"productState");
        results.push_back(p);
        pObj->Release();
    }
    pEnum->Release();
    return true;
}

bool EnumerateWmiProducts(std::vector<SecurityProduct>& products) {
    ComInitializer com;
    if (FAILED(com.Initialize()) || !com.OK()) return false;

    IWbemLocator* pLoc = nullptr;
    HRESULT hr = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<LPVOID*>(&pLoc)
    );
    if (FAILED(hr)) return false;

    IWbemServices* pSvc = nullptr;
    hr = pLoc->ConnectServer(
        _bstr_t(L"root\\SecurityCenter2"),
        nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc
    );
    if (FAILED(hr)) {
        pLoc->Release();
        return false;
    }

    CoSetProxyBlanket(
        pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE
    );

    QueryWmiProducts(pSvc, L"AntiVirusProduct", "Antivirus", products);
    QueryWmiProducts(pSvc, L"AntiSpywareProduct", "Antispyware", products);
    QueryWmiProducts(pSvc, L"FirewallProduct", "Firewall", products);

    pSvc->Release();
    pLoc->Release();
    return true;
}

bool EnumerateDefenderStatus(DefenderStatus& ds) {
    ds = {};
    ds.queried = false;

    ComInitializer com;
    if (FAILED(com.Initialize()) || !com.OK()) return false;

    IWbemLocator* pLoc = nullptr;
    HRESULT hr = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<LPVOID*>(&pLoc)
    );
    if (FAILED(hr)) return false;

    IWbemServices* pSvc = nullptr;
    hr = pLoc->ConnectServer(
        _bstr_t(L"root\\Microsoft\\Windows\\Defender"),
        nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc
    );
    if (FAILED(hr)) {
        pLoc->Release();
        return false;
    }

    CoSetProxyBlanket(
        pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE
    );

    IEnumWbemClassObject* pEnum = nullptr;
    hr = pSvc->ExecQuery(
        _bstr_t(L"WQL"),
        _bstr_t(L"SELECT * FROM MSFT_MpComputerStatus"),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &pEnum
    );

    if (FAILED(hr)) {
        pSvc->Release();
        pLoc->Release();
        return false;
    }

    IWbemClassObject* pObj = nullptr;
    ULONG ret = 0;
    hr = pEnum->Next(WBEM_INFINITE, 1, &pObj, &ret);
    if (SUCCEEDED(hr) && ret > 0) {
        ds.queried              = true;
        ds.antivirusEnabled     = GetWmiBool(pObj, L"AntivirusEnabled");
        ds.realTimeProtection   = GetWmiBool(pObj, L"RealTimeProtectionEnabled");
        ds.behaviorMonitor      = GetWmiBool(pObj, L"BehaviorMonitorEnabled");
        ds.ioavProtection       = GetWmiBool(pObj, L"IoavProtectionEnabled");
        ds.nisEnabled           = GetWmiBool(pObj, L"NISEnabled");
        ds.tamperProtection     = GetWmiBool(pObj, L"IsTamperProtected");
        ds.onAccessProtection   = GetWmiBool(pObj, L"OnAccessProtectionEnabled");
        ds.signatureAgeDays     = static_cast<int>(GetWmiDword(pObj, L"AntivirusSignatureAge"));
        pObj->Release();
    }

    pEnum->Release();
    pSvc->Release();
    pLoc->Release();
    return ds.queried;
}

const char* ServiceStateStr(DWORD s) {
    switch (s) {
        case SERVICE_STOPPED:          return "Stopped";
        case SERVICE_START_PENDING:    return "Starting";
        case SERVICE_STOP_PENDING:     return "Stopping";
        case SERVICE_RUNNING:          return "Running";
        case SERVICE_CONTINUE_PENDING: return "Resuming";
        case SERVICE_PAUSE_PENDING:    return "Pausing";
        case SERVICE_PAUSED:           return "Paused";
        default:                       return "Unknown";
    }
}

const char* StartTypeStr(DWORD t) {
    switch (t) {
        case SERVICE_BOOT_START:   return "Boot";
        case SERVICE_SYSTEM_START: return "System";
        case SERVICE_AUTO_START:   return "Auto";
        case SERVICE_DEMAND_START: return "Manual";
        case SERVICE_DISABLED:     return "Disabled";
        default:                   return "Unknown";
    }
}

bool EnumerateSecurityServices(std::vector<SecurityServiceInfo>& results) {
    SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!hSCM) return false;

    DWORD needed = 0, count = 0, resume = 0;
    EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
        SERVICE_STATE_ALL, nullptr, 0, &needed, &count, &resume, nullptr);

    std::vector<BYTE> buf(needed);
    auto* svcs = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());

    if (!EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
        SERVICE_STATE_ALL, buf.data(), needed, &needed, &count, &resume, nullptr)) {
        CloseServiceHandle(hSCM);
        return false;
    }

    for (DWORD i = 0; i < count; ++i) {
        for (int k = 0; g_knownServices[k].name; ++k) {
            if (_wcsicmp(svcs[i].lpServiceName, g_knownServices[k].name) == 0) {
                SecurityServiceInfo info = {};
                info.serviceName  = svcs[i].lpServiceName;
                info.productName  = g_knownServices[k].product;
                info.category     = g_knownServices[k].category;
                info.currentState = svcs[i].ServiceStatusProcess.dwCurrentState;
                info.serviceType  = svcs[i].ServiceStatusProcess.dwServiceType;

                SC_HANDLE hSvc = OpenServiceW(hSCM, svcs[i].lpServiceName, SERVICE_QUERY_CONFIG);
                if (hSvc) {
                    DWORD cb = 0;
                    QueryServiceConfigW(hSvc, nullptr, 0, &cb);
                    if (cb > 0) {
                        std::vector<BYTE> cfgBuf(cb);
                        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                        if (QueryServiceConfigW(hSvc, cfg, cb, &cb))
                            info.startType = cfg->dwStartType;
                    }
                    CloseServiceHandle(hSvc);
                }
                results.push_back(info);
                break;
            }
        }
    }
    CloseServiceHandle(hSCM);
    return true;
}

bool EnumerateSecurityProcesses(std::vector<ProcessInfo>& results) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    if (!Process32FirstW(hSnap, &pe)) {
        CloseHandle(hSnap);
        return false;
    }

    do {
        std::wstring exeName = pe.szExeFile;
        std::wstring lower = exeName;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

        for (int k = 0; g_knownProcesses[k].name; ++k) {
            if (lower == g_knownProcesses[k].name) {
                ProcessInfo info = {};
                info.processName = exeName;
                info.pid = pe.th32ProcessID;
                info.productName = g_knownProcesses[k].product;
                info.category = g_knownProcesses[k].category;
                results.push_back(info);
                break;
            }
        }
    } while (Process32NextW(hSnap, &pe));

    CloseHandle(hSnap);
    return true;
}

bool EnumerateSecurityDrivers(std::vector<DriverInfo>& results) {
    LPVOID drivers[1024];
    DWORD needed = 0;

    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &needed))
        return false;

    DWORD count = needed / sizeof(LPVOID);
    char baseName[256];

    for (DWORD i = 0; i < count && i < 1024; ++i) {
        if (GetDeviceDriverBaseNameA(drivers[i], baseName, sizeof(baseName))) {
            std::string lower = baseName;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

            for (int k = 0; g_knownDrivers[k].name; ++k) {
                if (lower == g_knownDrivers[k].name) {
                    DriverInfo info = {};
                    info.driverName = baseName;
                    info.productName = g_knownDrivers[k].product;
                    info.category = g_knownDrivers[k].category;
                    results.push_back(info);
                    break;
                }
            }
        }
    }
    return true;
}

std::string WtoA(const std::wstring& w) {
    std::string out;
    out.reserve(w.size());
    for (wchar_t c : w)
        out += static_cast<char>(c);
    return out;
}

bool VendorHasDriver(const std::string& productName, const std::vector<DriverInfo>& drivers) {
    for (int v = 0; g_vendorKernels[v].vendor; ++v) {
        if (productName.find(g_vendorKernels[v].vendor) != std::string::npos) {
            for (auto& d : drivers) {
                std::string dLower = d.driverName;
                std::transform(dLower.begin(), dLower.end(), dLower.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (dLower.find(g_vendorKernels[v].driverSubstring) != std::string::npos)
                    return true;
            }
            return false;
        }
    }
    return false;
}

bool VendorExpectsKernel(const std::string& productName) {
    for (int v = 0; g_vendorKernels[v].vendor; ++v) {
        if (productName.find(g_vendorKernels[v].vendor) != std::string::npos)
            return true;
    }
    return false;
}

struct ProductHealth {
    std::string productName;
    std::string category;
    std::string status;
    bool        hasKernelDriver;
    bool        kernelExpected;
    std::vector<std::string> findings;
};

struct Assessment {
    std::string summaryLine;
    std::string riskLevel;
    std::vector<std::string> expectations;
    std::vector<ProductHealth> health;
};

Assessment BuildAssessment(
    const std::vector<SecurityProduct>& products,
    const std::vector<SecurityServiceInfo>& services,
    const std::vector<ProcessInfo>& processes,
    const std::vector<DriverInfo>& drivers,
    const DefenderStatus& defender)
{
    Assessment a;

    std::map<std::string, std::string> active;
    std::set<std::string> hasKernelDriver;
    std::set<std::string> serviceRunning;
    std::set<std::string> serviceStopped;
    std::set<std::string> scannerDisabled;
    std::set<std::string> defsOutdated;

    for (auto& p : products) {
        SecurityProductState st = DecodeProductState(p.productState);
        std::string name = WtoA(p.displayName);
        active[name] = p.productType;
        if (!st.scannerEnabled) scannerDisabled.insert(name);
        if (!st.definitionsUpToDate) defsOutdated.insert(name);
    }
    for (auto& s : services) {
        if (s.currentState == SERVICE_RUNNING) {
            active[s.productName] = s.category;
            serviceRunning.insert(s.productName);
        } else {
            serviceStopped.insert(s.productName);
        }
    }
    for (auto& p : processes)
        active[p.productName] = p.category;
    for (auto& d : drivers) {
        active[d.productName] = d.category;
        hasKernelDriver.insert(d.productName);
    }

    if (active.empty()) {
        a.summaryLine = "No security products detected";
        a.riskLevel = "CLEAR";
        return a;
    }

    bool hasEDR = false, hasXDR = false;
    for (auto& kv : active) {
        if (kv.second == "EDR") hasEDR = true;
        if (kv.second == "XDR") hasXDR = true;
    }

    if (hasXDR) a.riskLevel = "CRITICAL";
    else if (hasEDR) a.riskLevel = "HIGH";
    else a.riskLevel = "MODERATE";

    std::ostringstream ss;
    bool first = true;
    for (auto& kv : active) {
        if (!first) ss << " + ";
        ss << kv.first << " (" << kv.second << ")";
        first = false;
    }
    a.summaryLine = ss.str();

    for (auto& kv : active) {
        for (int i = 0; g_intel[i].product; ++i) {
            if (kv.first.find(g_intel[i].product) != std::string::npos ||
                std::string(g_intel[i].product).find(kv.first) != std::string::npos) {
                std::string line = kv.first + ": " + g_intel[i].expect;
                if (VendorHasDriver(kv.first, drivers))
                    line += " [KERNEL DRIVER LOADED]";
                a.expectations.push_back(line);
                break;
            }
        }
    }

    std::set<std::string> evaluated;
    for (auto& kv : active) {
        if (evaluated.count(kv.first)) continue;
        evaluated.insert(kv.first);

        ProductHealth ph = {};
        ph.productName = kv.first;
        ph.category = kv.second;
        ph.kernelExpected = VendorExpectsKernel(kv.first);
        ph.hasKernelDriver = VendorHasDriver(kv.first, drivers);

        bool isDefender = (kv.first.find("Defender") != std::string::npos ||
                           kv.first.find("Windows Defender") != std::string::npos);

        if (isDefender && defender.queried) {
            int componentsOn = 0;
            int componentsTotal = 6;

            if (defender.realTimeProtection) componentsOn++;
            else ph.findings.push_back("Real-time protection: OFF");

            if (defender.behaviorMonitor) componentsOn++;
            else ph.findings.push_back("Behavior monitor: OFF");

            if (defender.ioavProtection) componentsOn++;
            else ph.findings.push_back("Download scanning (IOAV): OFF");

            if (defender.nisEnabled) componentsOn++;
            else ph.findings.push_back("Network inspection: OFF");

            if (defender.onAccessProtection) componentsOn++;
            else ph.findings.push_back("On-access protection: OFF");

            if (defender.tamperProtection) componentsOn++;
            else ph.findings.push_back("Tamper protection: OFF");

            if (defender.signatureAgeDays > 7) {
                std::ostringstream age;
                age << "Signatures: " << defender.signatureAgeDays << " days old";
                ph.findings.push_back(age.str());
            }

            if (!defender.antivirusEnabled) {
                ph.status = "DISABLED";
                ph.findings.insert(ph.findings.begin(), "Antivirus engine: DISABLED");
            } else if (componentsOn == componentsTotal) {
                if (defender.signatureAgeDays > 14)
                    ph.status = "PARTIAL";
                else
                    ph.status = "FULL";
            } else if (componentsOn == 0) {
                ph.status = "DISABLED";
            } else {
                ph.status = "PARTIAL";
            }
        } else {
            bool isScannerOff = scannerDisabled.count(kv.first) > 0;
            bool isDefsOld = defsOutdated.count(kv.first) > 0;

            if (isScannerOff) {
                ph.findings.push_back("Scanner: DISABLED");
            }
            if (isDefsOld) {
                ph.findings.push_back("Definitions: OUTDATED");
            }

            if (ph.kernelExpected && !ph.hasKernelDriver) {
                ph.findings.push_back("Kernel driver: NOT LOADED (user-mode only)");
            }

            if (isScannerOff) {
                ph.status = "DISABLED";
            } else if (ph.kernelExpected && !ph.hasKernelDriver) {
                ph.status = "DEGRADED";
            } else if (isDefsOld) {
                ph.status = "PARTIAL";
            } else {
                ph.status = "FULL";
            }
        }

        a.health.push_back(ph);
    }

    return a;
}

void Sep(int w = 80) { std::cout << std::string(w, '=') << std::endl; }
void Thin(int w = 80) { std::cout << std::string(w, '-') << std::endl; }

void DisplayProducts(const std::vector<SecurityProduct>& products) {
    std::cout << std::endl;
    Sep();
    std::cout << "  WMI SecurityCenter2 Products" << std::endl;
    Sep();

    if (products.empty()) {
        std::cout << "  No products found (expected on Windows Server)." << std::endl;
        return;
    }

    for (size_t i = 0; i < products.size(); ++i) {
        auto& p = products[i];
        auto st = DecodeProductState(p.productState);
        std::cout << std::endl;
        Thin();
        std::wcout << L"  " << p.displayName << std::endl;
        Thin();
        std::cout  << "  Type        : " << p.productType << std::endl;
        std::cout  << "  State       : 0x" << std::hex << std::setw(6)
                   << std::setfill('0') << p.productState << std::dec
                   << std::setfill(' ') << std::endl;
        std::cout  << "  Scanner     : " << ScannerStateStr(st.scannerEnabled) << std::endl;
        std::cout  << "  Definitions : " << DefStateStr(st.definitionsUpToDate) << std::endl;
        std::wcout << L"  Executable  : " << p.pathToSignedProductExe << std::endl;
    }
    std::cout << std::endl;
}

void DisplayServices(const std::vector<SecurityServiceInfo>& services) {
    std::cout << std::endl;
    Sep();
    std::cout << "  Security Services (SCM)" << std::endl;
    Sep();

    if (services.empty()) {
        std::cout << "  No known security services detected." << std::endl;
        return;
    }

    std::cout << std::endl;
    std::cout << "  " << std::left
              << std::setw(26) << "Service"
              << std::setw(32) << "Product"
              << std::setw(6)  << "Type"
              << std::setw(10) << "State"
              << std::setw(9)  << "Startup"
              << std::endl;
    Thin();

    for (auto& s : services) {
        std::string name = WtoA(s.serviceName);
        std::cout << "  " << std::left
                  << std::setw(26) << name
                  << std::setw(32) << s.productName
                  << std::setw(6)  << s.category
                  << std::setw(10) << ServiceStateStr(s.currentState)
                  << std::setw(9)  << StartTypeStr(s.startType)
                  << std::endl;
    }
    std::cout << std::endl;
}

void DisplayProcesses(const std::vector<ProcessInfo>& procs) {
    std::cout << std::endl;
    Sep();
    std::cout << "  Security Processes (Toolhelp32)" << std::endl;
    Sep();

    if (procs.empty()) {
        std::cout << "  No known security processes running." << std::endl;
        return;
    }

    std::cout << std::endl;
    std::cout << "  " << std::left
              << std::setw(30) << "Process"
              << std::setw(8)  << "PID"
              << std::setw(32) << "Product"
              << std::setw(6)  << "Type"
              << std::endl;
    Thin();

    for (auto& p : procs) {
        std::string name = WtoA(p.processName);
        std::cout << "  " << std::left
                  << std::setw(30) << name
                  << std::setw(8)  << p.pid
                  << std::setw(32) << p.productName
                  << std::setw(6)  << p.category
                  << std::endl;
    }
    std::cout << std::endl;
}

void DisplayDrivers(const std::vector<DriverInfo>& drivers) {
    std::cout << std::endl;
    Sep();
    std::cout << "  Security Kernel Drivers (EnumDeviceDrivers)" << std::endl;
    Sep();

    if (drivers.empty()) {
        std::cout << "  No known security drivers loaded." << std::endl;
        return;
    }

    std::cout << std::endl;
    std::cout << "  " << std::left
              << std::setw(26) << "Driver"
              << std::setw(32) << "Product"
              << std::setw(6)  << "Type"
              << std::endl;
    Thin();

    for (auto& d : drivers) {
        std::cout << "  " << std::left
                  << std::setw(26) << d.driverName
                  << std::setw(32) << d.productName
                  << std::setw(6)  << d.category
                  << std::endl;
    }
    std::cout << std::endl;
}

void DisplayDefender(const DefenderStatus& ds) {
    if (!ds.queried) return;

    std::cout << std::endl;
    Sep();
    std::cout << "  Windows Defender Deep Inspection" << std::endl;
    Sep();
    std::cout << std::endl;

    auto yn = [](bool v) { return v ? "ON" : "OFF"; };

    std::cout << "  Antivirus Engine     : " << yn(ds.antivirusEnabled) << std::endl;
    std::cout << "  Real-Time Protection : " << yn(ds.realTimeProtection) << std::endl;
    std::cout << "  Behavior Monitor     : " << yn(ds.behaviorMonitor) << std::endl;
    std::cout << "  On-Access Protection : " << yn(ds.onAccessProtection) << std::endl;
    std::cout << "  Download Scanning    : " << yn(ds.ioavProtection) << std::endl;
    std::cout << "  Network Inspection   : " << yn(ds.nisEnabled) << std::endl;
    std::cout << "  Tamper Protection    : " << yn(ds.tamperProtection) << std::endl;
    std::cout << "  Signature Age        : " << ds.signatureAgeDays << " days" << std::endl;
    std::cout << std::endl;
}

void DisplayAssessment(const Assessment& a) {
    std::cout << std::endl;
    Sep();
    std::cout << "  ASSESSMENT" << std::endl;
    Sep();
    std::cout << std::endl;
    std::cout << "  Risk Level : " << a.riskLevel << std::endl;
    std::cout << "  Active     : " << a.summaryLine << std::endl;

    if (!a.expectations.empty()) {
        std::cout << std::endl;
        std::cout << "  Expect:" << std::endl;
        for (auto& e : a.expectations)
            std::cout << "    > " << e << std::endl;
    }

    if (!a.health.empty()) {
        std::cout << std::endl;
        Thin();
        std::cout << "  Operational Status:" << std::endl;
        Thin();
        std::cout << std::endl;

        for (auto& ph : a.health) {
            std::string tag;
            if (ph.status == "FULL")     tag = "[FULL]";
            else if (ph.status == "DEGRADED") tag = "[DEGRADED]";
            else if (ph.status == "PARTIAL")  tag = "[PARTIAL]";
            else if (ph.status == "DISABLED") tag = "[DISABLED]";

            std::cout << "  " << tag << " " << ph.productName
                      << " (" << ph.category << ")" << std::endl;

            for (auto& f : ph.findings)
                std::cout << "    > " << f << std::endl;
        }
    }

    std::cout << std::endl;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else out += c;
    }
    return out;
}

void OutputJson(
    const std::vector<SecurityProduct>& products,
    const std::vector<SecurityServiceInfo>& services,
    const std::vector<ProcessInfo>& processes,
    const std::vector<DriverInfo>& drivers,
    const DefenderStatus& defender,
    const Assessment& assess)
{
    std::cout << "{" << std::endl;

    std::cout << "  \"assessment\": {" << std::endl;
    std::cout << "    \"risk_level\": \"" << assess.riskLevel << "\"," << std::endl;
    std::cout << "    \"active\": \"" << JsonEscape(assess.summaryLine) << "\"," << std::endl;
    std::cout << "    \"expectations\": [";
    for (size_t i = 0; i < assess.expectations.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << std::endl << "      \"" << JsonEscape(assess.expectations[i]) << "\"";
    }
    std::cout << std::endl << "    ]," << std::endl;
    std::cout << "    \"health\": [";
    for (size_t i = 0; i < assess.health.size(); ++i) {
        auto& ph = assess.health[i];
        if (i) std::cout << ",";
        std::cout << std::endl << "      {"
                  << "\"product\": \"" << JsonEscape(ph.productName) << "\""
                  << ", \"category\": \"" << ph.category << "\""
                  << ", \"status\": \"" << ph.status << "\""
                  << ", \"kernel_driver\": " << (ph.hasKernelDriver ? "true" : "false")
                  << ", \"kernel_expected\": " << (ph.kernelExpected ? "true" : "false")
                  << ", \"findings\": [";
        for (size_t j = 0; j < ph.findings.size(); ++j) {
            if (j) std::cout << ", ";
            std::cout << "\"" << JsonEscape(ph.findings[j]) << "\"";
        }
        std::cout << "]}";
    }
    std::cout << std::endl << "    ]" << std::endl;
    std::cout << "  }," << std::endl;

    if (defender.queried) {
        auto jb = [](bool v) { return v ? "true" : "false"; };
        std::cout << "  \"defender_status\": {"
                  << "\"antivirus_enabled\": " << jb(defender.antivirusEnabled)
                  << ", \"realtime_protection\": " << jb(defender.realTimeProtection)
                  << ", \"behavior_monitor\": " << jb(defender.behaviorMonitor)
                  << ", \"on_access_protection\": " << jb(defender.onAccessProtection)
                  << ", \"download_scanning\": " << jb(defender.ioavProtection)
                  << ", \"network_inspection\": " << jb(defender.nisEnabled)
                  << ", \"tamper_protection\": " << jb(defender.tamperProtection)
                  << ", \"signature_age_days\": " << defender.signatureAgeDays
                  << "}," << std::endl;
    }

    std::cout << "  \"wmi_products\": [";
    for (size_t i = 0; i < products.size(); ++i) {
        auto& p = products[i];
        auto st = DecodeProductState(p.productState);
        if (i) std::cout << ",";
        std::cout << std::endl << "    {"
                  << "\"name\": \"" << JsonEscape(WtoA(p.displayName)) << "\""
                  << ", \"type\": \"" << p.productType << "\""
                  << ", \"product_state\": " << p.productState
                  << ", \"scanner_enabled\": " << (st.scannerEnabled ? "true" : "false")
                  << ", \"definitions_current\": " << (st.definitionsUpToDate ? "true" : "false")
                  << ", \"executable\": \"" << JsonEscape(WtoA(p.pathToSignedProductExe)) << "\""
                  << "}";
    }
    std::cout << std::endl << "  ]," << std::endl;

    std::cout << "  \"services\": [";
    for (size_t i = 0; i < services.size(); ++i) {
        auto& s = services[i];
        if (i) std::cout << ",";
        std::cout << std::endl << "    {"
                  << "\"name\": \"" << JsonEscape(WtoA(s.serviceName)) << "\""
                  << ", \"product\": \"" << JsonEscape(s.productName) << "\""
                  << ", \"category\": \"" << s.category << "\""
                  << ", \"state\": \"" << ServiceStateStr(s.currentState) << "\""
                  << ", \"startup\": \"" << StartTypeStr(s.startType) << "\""
                  << "}";
    }
    std::cout << std::endl << "  ]," << std::endl;

    std::cout << "  \"processes\": [";
    for (size_t i = 0; i < processes.size(); ++i) {
        auto& p = processes[i];
        if (i) std::cout << ",";
        std::cout << std::endl << "    {"
                  << "\"name\": \"" << JsonEscape(WtoA(p.processName)) << "\""
                  << ", \"pid\": " << p.pid
                  << ", \"product\": \"" << JsonEscape(p.productName) << "\""
                  << ", \"category\": \"" << p.category << "\""
                  << "}";
    }
    std::cout << std::endl << "  ]," << std::endl;

    std::cout << "  \"drivers\": [";
    for (size_t i = 0; i < drivers.size(); ++i) {
        auto& d = drivers[i];
        if (i) std::cout << ",";
        std::cout << std::endl << "    {"
                  << "\"name\": \"" << JsonEscape(d.driverName) << "\""
                  << ", \"product\": \"" << JsonEscape(d.productName) << "\""
                  << ", \"category\": \"" << d.category << "\""
                  << "}";
    }
    std::cout << std::endl << "  ]" << std::endl;

    std::cout << "}" << std::endl;
}

void PrintUsage() {
    std::cout << "Pre-Evasion Tool: know what defenses are active before you operate." << std::endl;
    std::cout << std::endl;
    std::cout << "Usage: pre_evasion.exe [options]" << std::endl;
    std::cout << std::endl;
    std::cout << "  --json      Output as JSON (for automation)" << std::endl;
    std::cout << "  --quiet     Show only the assessment summary" << std::endl;
    std::cout << "  --no-wmi    Skip WMI queries (reduces OPSEC noise)" << std::endl;
    std::cout << "  --help      This message" << std::endl;
    std::cout << std::endl;
    std::cout << "Enumeration methods (quietest first):" << std::endl;
    std::cout << "  1. Process list    (CreateToolhelp32Snapshot)  LOW noise" << std::endl;
    std::cout << "  2. Kernel drivers  (EnumDeviceDrivers)        LOW noise" << std::endl;
    std::cout << "  3. Services        (SCM EnumServicesStatusEx)  MEDIUM noise" << std::endl;
    std::cout << "  4. WMI products    (SecurityCenter2)           MEDIUM-HIGH noise" << std::endl;
    std::cout << "  5. Defender deep   (MSFT_MpComputerStatus)     MEDIUM-HIGH noise" << std::endl;
}

int main(int argc, char* argv[]) {
    bool jsonMode = false;
    bool quietMode = false;
    bool skipWmi = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--json") jsonMode = true;
        else if (arg == "--quiet") quietMode = true;
        else if (arg == "--no-wmi") skipWmi = true;
        else if (arg == "--help" || arg == "-h") {
            PrintUsage();
            return 0;
        }
    }

    if (!jsonMode && !quietMode) {
        std::cout << std::endl;
        std::cout << "  Pre-Evasion Tool v2" << std::endl;
        std::cout << "  Know your target's defenses before you move." << std::endl;
        std::cout << std::endl;
    }

    std::vector<ProcessInfo> processes;
    EnumerateSecurityProcesses(processes);
    if (!jsonMode && !quietMode)
        std::cout << "  [+] Process scan: " << processes.size() << " security processes found." << std::endl;

    std::vector<DriverInfo> drivers;
    EnumerateSecurityDrivers(drivers);
    if (!jsonMode && !quietMode)
        std::cout << "  [+] Driver scan: " << drivers.size() << " security drivers loaded." << std::endl;

    std::vector<SecurityServiceInfo> services;
    EnumerateSecurityServices(services);
    if (!jsonMode && !quietMode)
        std::cout << "  [+] Service scan: " << services.size() << " security services found." << std::endl;

    std::vector<SecurityProduct> products;
    if (!skipWmi) {
        EnumerateWmiProducts(products);
        if (!jsonMode && !quietMode)
            std::cout << "  [+] WMI scan: " << products.size() << " registered products." << std::endl;
    } else if (!jsonMode && !quietMode) {
        std::cout << "  [*] WMI scan skipped (--no-wmi)." << std::endl;
    }

    DefenderStatus defender = {};
    bool defenderDetected = false;
    for (auto& p : processes) {
        if (p.productName.find("Defender") != std::string::npos ||
            p.productName.find("Windows Defender") != std::string::npos) {
            defenderDetected = true;
            break;
        }
    }
    if (!defenderDetected) {
        for (auto& s : services) {
            if (s.productName.find("Defender") != std::string::npos) {
                defenderDetected = true;
                break;
            }
        }
    }

    if (defenderDetected && !skipWmi) {
        EnumerateDefenderStatus(defender);
        if (!jsonMode && !quietMode) {
            if (defender.queried)
                std::cout << "  [+] Defender deep inspection: queried." << std::endl;
            else
                std::cout << "  [*] Defender deep inspection: access denied or unavailable." << std::endl;
        }
    }

    Assessment assess = BuildAssessment(products, services, processes, drivers, defender);

    if (jsonMode) {
        OutputJson(products, services, processes, drivers, defender, assess);
    } else if (quietMode) {
        std::cout << "[" << assess.riskLevel << "] " << assess.summaryLine << std::endl;
        for (auto& ph : assess.health) {
            std::cout << "  [" << ph.status << "] " << ph.productName
                      << " (" << ph.category << ")" << std::endl;
            for (auto& f : ph.findings)
                std::cout << "    > " << f << std::endl;
        }
    } else {
        DisplayProcesses(processes);
        DisplayDrivers(drivers);
        DisplayServices(services);
        if (!skipWmi) DisplayProducts(products);
        if (defender.queried) DisplayDefender(defender);
        DisplayAssessment(assess);
    }

    return 0;
}
