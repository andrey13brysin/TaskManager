#include "Functions.h"

static std::vector<BYTE> Base64DecodeFallback(const std::string& in) {
    static int table[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; ++i) table[i] = -1;
        for (int i = 'A'; i <= 'Z'; ++i) table[i] = i - 'A';
        for (int i = 'a'; i <= 'z'; ++i) table[i] = 26 + (i - 'a');
        for (int i = '0'; i <= '9'; ++i) table[i] = 52 + (i - '0');
        table[(unsigned)'+'] = 62;
        table[(unsigned)'/'] = 63;
        init = true;
    }
    std::vector<BYTE> out;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        int d = table[c];
        if (d == -1) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back((BYTE)((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

static std::vector<BYTE> Base64ToBytes(const std::string& b64) {
    DWORD binSize = 0;
    DWORD cch = static_cast<DWORD>(b64.size());
    if (CryptStringToBinaryA(b64.c_str(), cch, CRYPT_STRING_BASE64, NULL, &binSize, NULL, NULL)) {
        if (binSize == 0) return {};
        std::vector<BYTE> bin(binSize);
        if (CryptStringToBinaryA(b64.c_str(), cch, CRYPT_STRING_BASE64, bin.data(), &binSize, NULL, NULL)) {
            bin.resize(binSize);
            return bin;
        }
    }
    return Base64DecodeFallback(b64);
}

static std::string BytesToBase64(const BYTE* data, DWORD size) {
    DWORD outSize = 0;
    if (!CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &outSize))
        throw std::runtime_error("CryptBinaryToStringA size query failed");
    std::string out(outSize, 0);
    if (!CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &outSize))
        throw std::runtime_error("CryptBinaryToStringA encode failed");
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

bool IsRunAsAdmin()
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuthority, 2,
        SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0,
        &adminGroup))
    {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

std::vector<std::wstring> GetProcessModules(DWORD pid)
{
    std::vector<std::wstring> modules;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnapshot == INVALID_HANDLE_VALUE)
    {
        CloseHandle(hSnapshot);
        return modules;
    }
    MODULEENTRY32W me = { sizeof(me) };
    if (Module32FirstW(hSnapshot, &me))
    {
        do {
            modules.emplace_back(me.szModule);
        } while (Module32NextW(hSnapshot, &me));
    }
    CloseHandle(hSnapshot);
    return modules;
}

std::string GenerateUUID()
{
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dis(0, 255);

    char data[16];
    for (int i = 0; i < 16; i++) data[i] = dis(gen);

    data[6] = (data[6] & 0x0F) | 0x40;
    data[8] = (data[8] & 0x3F) | 0x80;

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 16; ++i) {
        oss << std::setw(2) << (int)(unsigned char)data[i];
        if (i == 3 || i == 5 || i == 7 || i == 9) oss << "-";
    }
    return oss.str();
}

static bool EncryptAESGCM(const std::string& plaintext, const std::vector<BYTE>& keyRaw32, std::string& outBase64) {
    if (keyRaw32.size() != 32) return false;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) return false;
    if (!BCRYPT_SUCCESS(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)keyRaw32.data(), (ULONG)keyRaw32.size(), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    BYTE iv[12];
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, iv, sizeof(iv), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv;
    authInfo.cbNonce = sizeof(iv);
    BYTE tag[16] = { 0 };
    authInfo.pbTag = tag;
    authInfo.cbTag = sizeof(tag);
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;
    authInfo.pbMacContext = NULL;
    authInfo.cbMacContext = 0;

    ULONG ciphertextSize = 0;
    NTSTATUS st = BCryptEncrypt(hKey,
        (PUCHAR)plaintext.data(), (ULONG)plaintext.size(),
        &authInfo,
        NULL, 0,
        NULL, 0,
        &ciphertextSize,
        0);
    if (!BCRYPT_SUCCESS(st)) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    std::vector<BYTE> ciphertext(ciphertextSize);
    st = BCryptEncrypt(hKey,
        (PUCHAR)plaintext.data(), (ULONG)plaintext.size(),
        &authInfo,
        NULL, 0,
        ciphertext.data(), ciphertextSize,
        &ciphertextSize,
        0);
    if (!BCRYPT_SUCCESS(st)) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    std::vector<BYTE> out;
    out.insert(out.end(), iv, iv + sizeof(iv));
    out.insert(out.end(), ciphertext.begin(), ciphertext.begin() + ciphertextSize);
    out.insert(out.end(), tag, tag + sizeof(tag));

    outBase64 = BytesToBase64(out.data(), (DWORD)out.size());

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return true;
}

std::string OnSendDataButton(HWND hDlg, DWORD selectedPID)
{
    std::string defRet = "";
    if (selectedPID == 0) {
        MessageBoxW(hDlg, L"Выберите процесс!", L"Ошибка", MB_ICONWARNING);
        return defRet;
    }

    auto modules = GetProcessModules(selectedPID);
    if (modules.empty()) {
        MessageBoxW(hDlg, L"Не удалось получить список DLL", L"Ошибка", MB_ICONERROR);
        return defRet;
    }

    std::string dllList;
    for (const auto& mod : modules) {
        char buf[MAX_PATH * 2];
        int len = WideCharToMultiByte(CP_UTF8, 0, mod.c_str(), (int)mod.length(), buf, sizeof(buf), NULL, NULL);
        if (len > 0) {
            dllList.append(buf, len);
            dllList += ";";
        }
    }
    if (!dllList.empty()) dllList.pop_back();

    std::string encryptedData;
    bool isOk = EncryptAESGCM(dllList, Base64ToBytes("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="), encryptedData);

    std::string rid = GenerateUUID();
    std::cout << encryptedData << std::endl;
    std::string jsonStr = "{\"cmd\":1,\"rid\":\"" + rid + "\",\"data\":\"" + encryptedData + "\"}";

    HINTERNET hSession = WinHttpOpen(L"MyApp/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        MessageBoxW(hDlg, L"Ошибка WinHttpOpen", L"Ошибка", MB_ICONERROR);
        return defRet;
    }

    HINTERNET hConnect = WinHttpConnect(hSession, L"172.245.127.93", INTERNET_DEFAULT_HTTP_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpConnect", L"Ошибка", MB_ICONERROR);
        return defRet;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/p/applicants.php", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpOpenRequest", L"Ошибка", MB_ICONERROR);
        return defRet;
    }

    std::wstring headers = L"Content-Type: application/json\r\n";
    BOOL sendRes = WinHttpSendRequest(hRequest, headers.c_str(), (DWORD)headers.length(), (LPVOID)jsonStr.data(), (DWORD)jsonStr.size(), (DWORD)jsonStr.size(), 0);
    if (!sendRes) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpSendRequest", L"Ошибка", MB_ICONERROR);
        return defRet;
    }

    if (WinHttpReceiveResponse(hRequest, NULL))
    {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &statusCode, &statusSize, NULL);

        if (statusCode == 200)
        {
            DWORD bytesAvailable = 0;
            std::string responseBody;
            do {
                WinHttpQueryDataAvailable(hRequest, &bytesAvailable);
                if (bytesAvailable > 0) {
                    std::vector<char> buffer(bytesAvailable + 1);
                    DWORD bytesRead = 0;
                    WinHttpReadData(hRequest, buffer.data(), bytesAvailable, &bytesRead);
                    buffer[bytesRead] = '\0';
                    responseBody += buffer.data();
                }
            } while (bytesAvailable > 0);
            std::cout << responseBody << std::endl;
            size_t statusPos = responseBody.find("\"status\":\"true\"");
            size_t ridPos = responseBody.find("\"rid\":\"" + rid + "\"");

            if (statusPos != std::string::npos && ridPos != std::string::npos) {
                MessageBoxW(hDlg, L"Данные успешно отправлены!", L"Успех", MB_ICONINFORMATION);
            }
            else {
                MessageBoxW(hDlg, L"Ошибка: неверный статус или rid", L"Ошибка", MB_ICONERROR);
            }
        }
        else {
            MessageBoxW(hDlg, (L"Ошибка сервера: " + std::to_wstring(statusCode)).c_str(), L"Ошибка", MB_ICONERROR);
        }
    }
    else {
        MessageBoxW(hDlg, L"Ошибка WinHttpReceiveResponse", L"Ошибка", MB_ICONERROR);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    return rid;
}

static bool DecryptAESGCM(const std::string& base64Input, const std::vector<BYTE>& keyRaw32, std::string& outPlain) {
    if (keyRaw32.size() != 32) return false;
    std::vector<BYTE> bin = Base64ToBytes(base64Input);
    if (bin.size() < 12 + 16) return false;
    const BYTE* iv = bin.data();
    const BYTE* tag = bin.data() + (bin.size() - 16);
    const BYTE* ciphertext = bin.data() + 12;
    ULONG ciphertextLen = (ULONG)(bin.size() - 12 - 16);

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) return false;
    if (!BCRYPT_SUCCESS(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)keyRaw32.data(), (ULONG)keyRaw32.size(), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = const_cast<PUCHAR>(iv);
    authInfo.cbNonce = 12;
    authInfo.pbTag = const_cast<PUCHAR>(tag);
    authInfo.cbTag = 16;
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;
    authInfo.pbMacContext = NULL;
    authInfo.cbMacContext = 0;

    ULONG plainSize = 0;
    NTSTATUS st = BCryptDecrypt(hKey,
        (PUCHAR)ciphertext, ciphertextLen,
        &authInfo,
        NULL, 0,
        NULL, 0,
        &plainSize, 0);
    if (!BCRYPT_SUCCESS(st)) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    std::vector<BYTE> plain(plainSize);
    st = BCryptDecrypt(hKey,
        (PUCHAR)ciphertext, ciphertextLen,
        &authInfo,
        NULL, 0,
        plain.data(), plainSize,
        &plainSize, 0);
    if (!BCRYPT_SUCCESS(st)) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    outPlain.assign((char*)plain.data(), plainSize);
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return true;
}

void OnGetDataButton(HWND hDlg, const std::string& previousRid)
{
    if (previousRid.empty()) {
        MessageBoxW(hDlg, L"Нет rid для запроса!", L"Ошибка", MB_ICONWARNING);
        return;
    }

    std::string jsonStr = "{\"cmd\":2,\"rid\":\"" + previousRid + "\"}";

    HINTERNET hSession = WinHttpOpen(L"MyApp/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        MessageBoxW(hDlg, L"Ошибка WinHttpOpen", L"Ошибка", MB_ICONERROR);
        return;
    }

    HINTERNET hConnect = WinHttpConnect(hSession, L"172.245.127.93", INTERNET_DEFAULT_HTTP_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpConnect", L"Ошибка", MB_ICONERROR);
        return;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/p/applicants.php", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpOpenRequest", L"Ошибка", MB_ICONERROR);
        return;
    }

    std::wstring headers = L"Content-Type: application/json\r\n";
    BOOL sendRes = WinHttpSendRequest(hRequest, headers.c_str(), (DWORD)headers.length(), (LPVOID)jsonStr.data(), (DWORD)jsonStr.size(), (DWORD)jsonStr.size(), 0);
    if (!sendRes) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        MessageBoxW(hDlg, L"Ошибка WinHttpSendRequest", L"Ошибка", MB_ICONERROR);
        return;
    }

    if (WinHttpReceiveResponse(hRequest, NULL))
    {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &statusCode, &statusSize, NULL);

        if (statusCode == 200)
        {
            DWORD bytesAvailable = 0;
            std::string responseBody;
            do {
                WinHttpQueryDataAvailable(hRequest, &bytesAvailable);
                if (bytesAvailable > 0) {
                    std::vector<char> buffer(bytesAvailable + 1);
                    DWORD bytesRead = 0;
                    WinHttpReadData(hRequest, buffer.data(), bytesAvailable, &bytesRead);
                    buffer[bytesRead] = '\0';
                    responseBody += buffer.data();
                }
            } while (bytesAvailable > 0);

            std::cout << responseBody << std::endl;
            std::cout << std::endl;
            size_t ridPos = responseBody.find("\"rid\":\"" + previousRid + "\"");
            size_t dataStart = responseBody.find("\"data\":\"");
            if (dataStart != std::string::npos) {
                dataStart += 8;
                size_t dataEnd = responseBody.find("\"", dataStart);
                if (dataEnd != std::string::npos) {
                    std::string encryptedData = responseBody.substr(dataStart, dataEnd - dataStart);

                    if (ridPos != std::string::npos) {
                        std::string decrypted; 
                        DecryptAESGCM(encryptedData, Base64ToBytes("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="), decrypted);

                        int len = MultiByteToWideChar(CP_UTF8, 0, decrypted.c_str(), (int)decrypted.size(), nullptr, 0);
                        std::wstring wDecrypted(len, 0);
                        MultiByteToWideChar(CP_UTF8, 0, decrypted.c_str(), (int)decrypted.size(), &wDecrypted[0], len);

                        MessageBoxW(hDlg, wDecrypted.c_str(), L"Полученные данные", MB_ICONINFORMATION);
                    }
                    else {
                        MessageBoxW(hDlg, L"Ошибка: неверный rid в ответе", L"Ошибка", MB_ICONERROR);
                    }
                }
                else {
                    MessageBoxW(hDlg, L"Ошибка: нет data в ответе", L"Ошибка", MB_ICONERROR);
                }
            }
            else {
                MessageBoxW(hDlg, L"Ошибка: неверный формат ответа", L"Ошибка", MB_ICONERROR);
            }
        }
        else {
            MessageBoxW(hDlg, (L"Ошибка сервера: " + std::to_wstring(statusCode)).c_str(), L"Ошибка", MB_ICONERROR);
        }
    }
    else {
        MessageBoxW(hDlg, L"Ошибка WinHttpReceiveResponse", L"Ошибка", MB_ICONERROR);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
}
