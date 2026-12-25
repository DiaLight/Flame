//
// Created by GeroyAnekdotov.
// Ported from src/window_size.h of Advanced AI Overhaul: https://github.com/GeroyAnekdotov/DK2-Advanced-AI-Overhaul
//

#ifndef FLAME_WINDOW_FIT_H
#define FLAME_WINDOW_FIT_H

#include <algorithm>
#include <cstdint>


// Rules of the option flame:fit-window. They use no game or window functions, so they can be tested alone.
namespace patch::window_fit {
    struct Rect {
        int left = 0, top = 0, right = 0, bottom = 0;
        int width() const { return right - left; }
        int height() const { return bottom - top; }
    };

    // a tiny desktop must not yield an unusable window
    constexpr int minClientWidth = 320;
    constexpr int minClientHeight = 240;

    // Outer rectangle of the largest window that fits the work area and whose client area has the aspect ratio
    // of the rendering resolution. The window is centered.
    // work: usable area of the monitor (without the taskbar)
    // frameWidth, frameHeight: what frame and title bar add to the client area
    inline Rect fit(int renderWidth, int renderHeight, const Rect &work, int frameWidth, int frameHeight) {
        renderWidth = (std::max)(renderWidth, 1);
        renderHeight = (std::max)(renderHeight, 1);
        const int availWidth = (std::max)(work.width() - frameWidth, minClientWidth);
        const int availHeight = (std::max)(work.height() - frameHeight, minClientHeight);
        int width, height;
        if ((int64_t) availWidth * renderHeight <= (int64_t) availHeight * renderWidth) {
            width = availWidth;
            height = (int) ((int64_t) availWidth * renderHeight / renderWidth);
        } else {
            height = availHeight;
            width = (int) ((int64_t) availHeight * renderWidth / renderHeight);
        }
        width += frameWidth;
        height += frameHeight;
        const int left = work.left + (work.width() - width) / 2;
        const int top = work.top + (std::max)((work.height() - height) / 2, 0);
        return {left, top, left + width, top + height};
    }

    // Moves the rectangle to the position the player chose, but keeps it inside of the work area
    inline Rect moveInside(const Rect &rect, int left, int top, const Rect &work) {
        left = (std::max)((std::min)(left, work.right - rect.width()), work.left);
        top = (std::max)((std::min)(top, work.bottom - rect.height()), work.top);
        return {left, top, left + rect.width(), top + rect.height()};
    }
}


#endif // FLAME_WINDOW_FIT_H
