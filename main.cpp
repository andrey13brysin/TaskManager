#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <iostream>
#include "UIElement.h"
#include "Functions.h"
#include <set>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "Kernel32.lib")

class Window {
public:
    Window(HINSTANCE hInstance, int width = 1280, int height = 720)
        : m_hInstance(hInstance), m_width(width), m_height(height)
    {
        m_prevRid = "";
        InitCommonControls();
        Register();
        Create();
    }
    ~Window()
    {
        for (auto& El : m_uiElements)
        {
            delete El.second;
        }
        DestroyWindow(m_hwnd);
    }

    void Show(int nCmdShow)
    {
        ShowWindow(m_hwnd, nCmdShow);
        UpdateWindow(m_hwnd);
        SetTimer(m_hwnd, 1, 300, NULL);
    }

private:
    HINSTANCE m_hInstance;
    HWND m_hwnd;
    int m_width, m_height;
    const std::wstring m_className = L"MyWindowClass";
    const std::wstring m_title = L"Task Manager";

    std::string m_prevRid;

    std::unordered_map<std::string, UIElement*> m_uiElements;
    std::unordered_map<uint16_t, uint16_t> m_proceses;

    void Register()
    {
        WNDCLASS wc = {};
        wc.lpfnWndProc = WindowProc;
        wc.hInstance = m_hInstance;
        wc.lpszClassName = m_className.c_str();
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

        RegisterClass(&wc);
    }

    void Create()
    {
        m_hwnd = CreateWindowEx(
            0,
            m_className.c_str(),
            m_title.c_str(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT,
            m_width, m_height,
            NULL, NULL, m_hInstance,
            this
        );

        InitControls();

        std::cout << m_hwnd << std::endl;
    }

    void InitControls()
    {
        uint16_t columnWidth = 100;

        ListView* listView_ptr = new ListView(0, 0, 100, 90, L"ListView", m_hInstance, m_hwnd, 101);
        listView_ptr->InsertColumn(columnWidth, L"PID");
        listView_ptr->InsertColumn(columnWidth, L"Name");
        m_uiElements[std::string("ProcesList")] = listView_ptr;

        if(!IsRunAsAdmin())
        {
            m_uiElements["RestartWithAdmin"] = new Button(1, 94, 140, 40, L"Restart with admin", m_hInstance, m_hwnd, 201);
        }
        m_uiElements["EndTask"] = new Button(15, 94, 140, 40, L"End Task", m_hInstance, m_hwnd, 202);
        m_uiElements["SendData"] = new Button(30, 94, 140, 40, L"Send Data", m_hInstance, m_hwnd, 203);
        m_uiElements["GetData"] = new Button(45, 94, 140, 40, L"Get Data", m_hInstance, m_hwnd, 204);

        UpdateProcessList();
    }

    void UpdateProcessList()
    {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        std::set<uint16_t> currentPIDs;

        if (hSnapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe;
            pe.dwSize = sizeof(pe);

            int index = 0;

            if (Process32First(hSnapshot, &pe)) {
                do {
                    currentPIDs.insert(pe.th32ProcessID);
                    if (m_proceses.find(pe.th32ProcessID) == m_proceses.end())
                    {
                        LVITEM lv = {};
                        lv.mask = LVIF_TEXT;
                        lv.iItem = index;
                        lv.iSubItem = 0;
                        std::wstring pid = std::to_wstring(pe.th32ProcessID);
                        lv.pszText = (LPWSTR)pid.c_str();

                        m_proceses[pe.th32ProcessID] = index;

                        static_cast<ListView*>(m_uiElements["ProcesList"])->InsertRow(lv, index);
                        static_cast<ListView*>(m_uiElements["ProcesList"])->InsertTextToRow(pe.szExeFile, 1, index);
                    }

                    index++;
                } while (Process32Next(hSnapshot, &pe));
            }
            CloseHandle(hSnapshot);

            for (auto it = m_proceses.begin(); it != m_proceses.end(); )
            {
                DWORD pid = it->first;
                if (currentPIDs.find(pid) == currentPIDs.end())
                {
                    static_cast<ListView*>(m_uiElements["ProcesList"])->DeleteRow(index);

                    it = m_proceses.erase(it);
                }
                else
                {
                    ++it;
                }
            }
        }
    }

    std::wstring ListView_GetItemTextWStr(HWND hList, int item, int subitem)
    {
        wchar_t buf[256] = { 0 };
        LVITEM lv = {};
        lv.iSubItem = subitem;
        lv.iItem = item;
        lv.cchTextMax = 256;
        lv.pszText = buf;
        lv.mask = LVIF_TEXT;
        ListView_GetItem(hList, &lv);
        return std::wstring(buf);
    }

    void EndSelectedProcess()
    {
        int index = ListView_GetNextItem(static_cast<ListView*>(m_uiElements["ProcesList"])->GetHWND(), -1, LVNI_SELECTED);
        if (index == -1) return;

        std::wstring pidStr = ListView_GetItemTextWStr(static_cast<ListView*>(m_uiElements["ProcesList"])->GetHWND(), index, 0);
        DWORD pid = std::stoul(pidStr);

        HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (hProcess) {
            TerminateProcess(hProcess, 0);
            CloseHandle(hProcess);
            UpdateProcessList();
        }
    }

    void RestartWithAdmin()
    {
        WCHAR path[MAX_PATH];
        GetModuleFileName(NULL, path, MAX_PATH);

        SHELLEXECUTEINFO sei = { sizeof(sei) };
        sei.lpVerb = L"runas";
        sei.lpFile = path;
        sei.nShow = SW_NORMAL;
        ShellExecuteEx(&sei);
        PostQuitMessage(0);
    }
    void SendData()
    {
        int index = ListView_GetNextItem(static_cast<ListView*>(m_uiElements["ProcesList"])->GetHWND(), -1, LVNI_SELECTED);
        if (index == -1) return;

        std::wstring pidStr = ListView_GetItemTextWStr(static_cast<ListView*>(m_uiElements["ProcesList"])->GetHWND(), index, 0);
        DWORD pid = std::stoul(pidStr);
        m_prevRid = OnSendDataButton(m_hwnd, pid);
    }

    void GetData()
    {
        if (m_prevRid.empty() == true)
        {
            return;
        }
        OnGetDataButton(m_hwnd, m_prevRid);
    }

    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        Window* pThis;
        if (msg == WM_NCCREATE) {
            pThis = static_cast<Window*>(reinterpret_cast<CREATESTRUCT*>(lParam)->lpCreateParams);
            SetWindowLongPtr(hwnd, GWLP_USERDATA, (LONG_PTR)pThis);
        }
        else {
            pThis = reinterpret_cast<Window*>(GetWindowLongPtr(hwnd, GWLP_USERDATA));
        }

        if (pThis) {
            switch (msg) 
            {
                case WM_COMMAND:
                {
                    switch (LOWORD(wParam)) {
                    case 201: pThis->RestartWithAdmin(); break;
                    case 202: pThis->EndSelectedProcess(); break;
                    case 203: pThis->SendData(); break;
                    case 204: pThis->GetData(); break;
                    }
                    return 0;
                }
                case WM_GETMINMAXINFO:
                {
                    LPMINMAXINFO lpMMI = (LPMINMAXINFO)lParam;

                    lpMMI->ptMinTrackSize.x = 1280;
                    lpMMI->ptMinTrackSize.y = 720;
                    return 0;
                }

                case WM_TIMER:
                {
                    if (wParam == 1)
                        pThis->UpdateProcessList();
                    return 0;
                }
                case WM_SIZE:
                {
                    int newWidth = LOWORD(lParam);
                    int newHeight = HIWORD(lParam);

                    int dh = pThis->m_height - newHeight;
                    for (auto& El : pThis->m_uiElements)
                    {
                        El.second->Update(newHeight, newWidth);
                    }

                    InvalidateRect(pThis->m_hwnd, NULL, TRUE);
                    UpdateWindow(pThis->m_hwnd);
                    return 0;
                }

                case WM_DESTROY:
                {
                    PostQuitMessage(0);
                    return 0;
                }
            }
        }

        return DefWindowProc(hwnd, msg, wParam, lParam);
    }
};

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow)
{

    AllocConsole();

    FILE* stream;
    freopen_s(&stream, "CONOUT$", "w", stdout);

    Window win(hInstance);
    win.Show(nCmdShow);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0))
    {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    return 0;
}
