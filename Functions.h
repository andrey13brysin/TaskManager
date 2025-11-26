#pragma once
#include<windows.h>
#include <winhttp.h>
#include<vector>
#include<iostream>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <string>
#include <sstream>
#include <iomanip>
#include <random>
#include <algorithm>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")

bool IsRunAsAdmin();
std::vector<std::wstring> GetProcessModules(DWORD pid);
std::string GenerateUUID();
static bool EncryptAESGCM(const std::string& plaintext, const std::vector<BYTE>& keyRaw32, std::string& outBase64);
std::string OnSendDataButton(HWND hDlg, DWORD selectedPID);
void OnGetDataButton(HWND hDlg, const std::string& previousRid);
static bool DecryptAESGCM(const std::string& base64Input, const std::vector<BYTE>& keyRaw32, std::string& outPlain);