#pragma once
#include<windows.h>
#include <commctrl.h>
#include<iostream>

class UIElement
{
public:
	UIElement(double posX, double posY, double width, double height) : m_posX(posX), m_posY(posY), m_width(width), m_height(height) {}
	~UIElement() {}

	virtual void Update(uint16_t newHeight, uint16_t newWidth) = 0;

protected:
	double m_posX;
	double m_posY;

	double m_width;
	double m_height;
};

class Button : public UIElement
{
public:
	Button(uint16_t posX, uint16_t posY, uint16_t width, uint16_t height, std::wstring title, HINSTANCE hInstance, HWND parentHwnd, uint16_t iMenu);
	~Button();

	void Update(uint16_t newHeight, uint16_t newWidth) override;

private:
	HWND m_hwnd;
};

class ListView : public UIElement
{
public:
	ListView(uint16_t posX, uint16_t posY, uint16_t width, uint16_t height, std::wstring title, HINSTANCE hInstance, HWND parentHwnd, uint16_t iMenu);
	~ListView();

	void InsertColumn(uint16_t columnWidth, std::wstring columnName);
	void InsertRow(LVITEM& viewItem, uint16_t index);
	void InsertTextToRow(WCHAR* text, uint16_t columnIndex, uint16_t rowIndex);
	void DeleteRow(uint16_t index);
	void DeleteAllRows();

	HWND& GetHWND()
	{
		return m_hwnd;
	}

	void Update(uint16_t newHeight, uint16_t newWidth) override;

private:
	uint8_t m_clolumnCount;
	HWND m_hwnd;
};

