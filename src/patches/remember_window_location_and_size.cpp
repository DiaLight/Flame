//
// Created by DiaLight on 10/5/2025.
//

#include "remember_window_location_and_size.h"
#include "tools/flame_config.h"
#include "window_fit.h"


flame_config::define_flame_option<bool> o_no_initial_size(
    "flame:no-initial-size", flame_config::OG_Config,
    "Disable autoresize window\n"
    "Used only in windowed mode\n",
    false
);
flame_config::define_flame_option<bool> o_fit_window(
    "flame:fit-window", flame_config::OG_Config,
    "Fit the window to the monitor (without the taskbar)\n"
    "Keeps the aspect ratio of the selected resolution and does not change the resolution itself\n"
    "Used only in windowed mode, no-initial-size is ignored\n",
    false
);

namespace {
    POINT window_pos = {50, 50};
    POINT window_size = {0, 0};
    bool ignore_size = true;

    // used by fit-window only: the window the player moved or resized is not fitted again in this session
    bool moved_by_player = false;
    bool sized_by_player = false;
    RECT size_move_start = {};

    void fitWindow(HWND hWnd, uint32_t w, uint32_t h) {
        if(sized_by_player) {
            SetWindowPos(hWnd, NULL, window_pos.x, window_pos.y, window_size.x, window_size.y, SWP_NOZORDER);
            return;
        }
        MONITORINFO monitor = {sizeof(MONITORINFO)};
        if(!GetMonitorInfoA(MonitorFromWindow(hWnd, MONITOR_DEFAULTTOPRIMARY), &monitor)) return;
        RECT frame = {0, 0, 0, 0};
        AdjustWindowRectEx(&frame, GetWindowLongA(hWnd, GWL_STYLE), FALSE, GetWindowLongA(hWnd, GWL_EXSTYLE));
        patch::window_fit::Rect work = {monitor.rcWork.left, monitor.rcWork.top, monitor.rcWork.right, monitor.rcWork.bottom};
        auto rect = patch::window_fit::fit((int) w, (int) h, work, frame.right - frame.left, frame.bottom - frame.top);
        if(moved_by_player) rect = patch::window_fit::moveInside(rect, window_pos.x, window_pos.y, work);
        SetWindowPos(hWnd, NULL, rect.left, rect.top, rect.width(), rect.height(), SWP_NOZORDER);
    }

    void initWindowSize(uint32_t w, uint32_t h) {
        if(window_size.x != 0 || window_size.y != 0) return;
        if(o_no_initial_size.get()) return;
        int screenWidth = GetSystemMetrics(SM_CXSCREEN);
        int screenHeight = GetSystemMetrics(SM_CYSCREEN);

        int height;
        int width;
        if(screenHeight < screenWidth) {
            height = screenHeight * 5 / 6;
            width = height * 12 / 9;
        } else {
            width = screenWidth * 5 / 6;
            height = width * 9 / 12;
        }
        window_size = {width, height};
    }
}

bool patch::remember_window_location_and_size::window_proc(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    switch(Msg) {
    case WM_DESTROY: {
        ignore_size = true;
        break;
    }
    case WM_ENTERSIZEMOVE: {
        GetWindowRect(hWnd, &size_move_start);
        break;
    }
    case WM_EXITSIZEMOVE: {
        RECT winRect;
        GetWindowRect(hWnd, &winRect);
        if(winRect.left != size_move_start.left || winRect.top != size_move_start.top) moved_by_player = true;
        if(winRect.right - winRect.left != size_move_start.right - size_move_start.left
            || winRect.bottom - winRect.top != size_move_start.bottom - size_move_start.top) sized_by_player = true;
        break;
    }
    case WM_MOVE: {
        if(o_fit_window.get() && IsIconic(hWnd)) break;  // a minimized window is at -32000, -32000
        RECT winRect;
        GetWindowRect(hWnd, &winRect);
        window_pos = {winRect.left, winRect.top};

        break;
    }
    case WM_SIZE: {
        if(o_fit_window.get() && IsIconic(hWnd)) break;
        if(!ignore_size) {
            RECT winRect;
            GetWindowRect(hWnd, &winRect);
            window_size = {winRect.right - winRect.left, winRect.bottom - winRect.top};
        }
        break;
    }
    }
    return false;
}
void patch::remember_window_location_and_size::patchWinLoc(int &xPos, int &yPos) {
    xPos = window_pos.x;
    yPos = window_pos.y;
}
void patch::remember_window_location_and_size::resizeWindow(HWND hWnd, uint32_t w, uint32_t h) {
    if(o_fit_window.get()) {
        fitWindow(hWnd, w, h);
        ignore_size = false;
        return;
    }
    initWindowSize(w, h);
    if(window_size.x != 0 && window_size.y != 0) {
        SetWindowPos(hWnd, NULL, 0, 0, window_size.x, window_size.y, SWP_NOMOVE | SWP_NOZORDER);
    }
    ignore_size = false;
}

