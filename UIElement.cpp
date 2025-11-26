#include "UIElement.h"

Button::Button(uint16_t posX, uint16_t posY, uint16_t width, uint16_t height, std::wstring title, HINSTANCE hInstance, HWND parentHwnd, uint16_t iMenu) : UIElement(posX, posY, width, height)
{
    m_hwnd = CreateWindow(L"BUTTON", title.c_str(),
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        posX, posY, width, height,
        parentHwnd, (HMENU)iMenu, hInstance, NULL);
}

Button::~Button()
{
    DestroyWindow(m_hwnd);
}

void Button::Update(uint16_t height, uint16_t width)
{
    uint16_t newPosX = (width / 100.0) * m_posX;
    uint16_t newPosY = (height / 100.0) * m_posY;

    //double scaleKf = width / height;
    //uint16_t newWidth = 

    SetWindowPos(m_hwnd, NULL, newPosX, newPosY, m_width, m_height, SWP_NOZORDER | SWP_SHOWWINDOW);
}

ListView::ListView(uint16_t posX, uint16_t posY, uint16_t width, uint16_t height, std::wstring title, HINSTANCE hInstance, HWND parentHwnd, uint16_t iMenu) : UIElement(posX, posY, width, height)
{
    m_clolumnCount = 0;
    m_hwnd = CreateWindowEx(0, WC_LISTVIEW, title.c_str(),
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
        posX, posY, m_width, m_height,
        parentHwnd, (HMENU)iMenu, hInstance, NULL);
}

ListView::~ListView()
{
    DestroyWindow(m_hwnd);
}

void ListView::InsertColumn(uint16_t columnWidth, std::wstring columnName)
{
    LVCOLUMN lvc;
    RtlZeroMemory(&lvc, sizeof(lvc));

    lvc.mask = LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM;

    lvc.fmt = LVCFMT_LEFT;
    lvc.cx = columnWidth;
    lvc.pszText = (LPWSTR)columnName.c_str();
    lvc.iSubItem = m_clolumnCount;

    ListView_InsertColumn(m_hwnd, m_clolumnCount, &lvc);
    m_clolumnCount++;
}

void ListView::InsertRow(LVITEM& viewItem, uint16_t index)
{
    ListView_InsertItem(m_hwnd, &viewItem);
}

void ListView::InsertTextToRow(WCHAR* text, uint16_t columnIndex, uint16_t rowIndex)
{
    ListView_SetItemText(m_hwnd, rowIndex, columnIndex, text);
}

void ListView::DeleteRow(uint16_t index)
{
    ListView_DeleteItem(m_hwnd, index);
}

void ListView::DeleteAllRows()
{
    ListView_DeleteAllItems(m_hwnd);
}

void ListView::Update(uint16_t height, uint16_t width)
{
    uint16_t newPosX = (width / 100.0) * m_posX;
    uint16_t newPosY = (height / 100.0) * m_posY;

    uint16_t newWidth = (width / 100.0) * m_width;
    uint16_t newHeight = (height / 100.0) * m_height;

    SetWindowPos(m_hwnd, NULL, newPosX, newPosY, newWidth, newHeight, SWP_NOZORDER | SWP_SHOWWINDOW);

    InvalidateRect(m_hwnd, NULL, TRUE);
    UpdateWindow(m_hwnd);
}
