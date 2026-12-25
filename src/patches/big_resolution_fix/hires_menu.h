//
// Native rendering of the main menu at resolutions above 640x480
//

#ifndef FLAME_HIRES_MENU_H
#define FLAME_HIRES_MENU_H

#include <Windows.h>
#include <cstdint>
#include "dk2/utils/AABB.h"
#include "dk2/utils/Pos2i.h"
#include "dk2/utils/Size2i.h"
#include "dk2/utils/Bgraf.h"

namespace dk2 {
    struct FontObj;
    struct MySurface;
    struct MyDdSurfaceEx;
    struct MyTextFont;
}

/**
 * The front end is laid out and drawn for 640x480: positions, offsets, sprites and fonts are given in pixels of that size.
 *
 * This patch leaves the layout in those logical 640x480 coordinates (so line breaks, columns and hit boxes stay the ones
 * of the original) and converts to physical pixels at two places only:
 *  - where something is drawn to the screen: glyphs come from the larger fonts the game ships,
 *    fills and frames are drawn at the physical size, sprites are resampled with a filter;
 *  - where the mouse position enters the gui.
 * The scale is the same for x and y, the 4:3 gui is centered. The 3d background covers the whole screen.
 *
 * At 640x480 and outside the front end the patch is inactive and the original code runs unchanged.
 */
namespace patch::hires_menu {
    extern bool enabled;

    constexpr int guiWidth = 640;
    constexpr int guiHeight = 480;

    void begin(int screenWidth, int screenHeight);  // the display mode of the menu is set
    void end();  // the front end is left

    bool isActive();
    dk2::Size2i guiSize();  // size of the space the gui is laid out in. The screen size when the patch is inactive
    dk2::Pos2i screenToGui(const dk2::Pos2i &pos);
    float cameraWidth();  // width in pixels the horizontal field of view of the 3d camera belongs to
    RECT guiToScreen(const RECT &rect);

    // While it exists the primitives of MyNBitTexture work in physical pixels.
    // Does nothing if they do not draw to the screen of the active menu
    class PrimitiveScale {
        bool active;
        dk2::AABB savedClip;
    public:
        PrimitiveScale();
        ~PrimitiveScale();
        PrimitiveScale(const PrimitiveScale &) = delete;
        PrimitiveScale &operator=(const PrimitiveScale &) = delete;

        explicit operator bool() const { return active; }
        dk2::AABB map(const dk2::AABB &area) const;
        dk2::Pos2i map(int x, int y) const;
        int mapLength(int length) const;
        int fill(const dk2::AABB &area, const dk2::Bgraf &color) const;
        int frame(const dk2::AABB &area, const dk2::Bgraf &color) const;
    };

    // These return false if the original code has to do the work
    bool drawSprite(dk2::MySurface *dst, int x, int y, dk2::MySurface *src, const dk2::AABB *area, bool opaque);
    bool drawGlyph(dk2::MySurface *dst, dk2::FontObj *fontObj, dk2::MyTextFont *font, int fontChrIdx, const dk2::Pos2i &pos);
    bool drawSurface(dk2::MyDdSurfaceEx *dst, int x, int y, dk2::MyDdSurfaceEx *src, const dk2::AABB *area, bool colorKey);
    // full screen picture: as large as possible with its own aspect ratio
    bool drawPicture(dk2::MyDdSurfaceEx *dst, dk2::MyDdSurfaceEx *src);
    bool drawCursorImage(dk2::MyDdSurfaceEx *dst, const dk2::AABB &dstArea, dk2::MyDdSurfaceEx *src, const dk2::AABB &srcArea);
    int cursorLength(int length);

    // Texts of buttons and titles are drawn once to a surface and copied from there to the screen.
    // Remembers the glyphs of the text drawn between the constructor and the destructor,
    // drawSprite draws them again in the physical size instead of enlarging the picture
    class RecordText {
        bool active;
    public:
        explicit RecordText(dk2::MySurface *surf);
        ~RecordText();
        RecordText(const RecordText &) = delete;
        RecordText &operator=(const RecordText &) = delete;
    };

    // Exists while the 2d gui is drawn: copies to the off screen surface are positioned in the gui
    class GuiDrawScope {
    public:
        GuiDrawScope();
        ~GuiDrawScope();
        GuiDrawScope(const GuiDrawScope &) = delete;
        GuiDrawScope &operator=(const GuiDrawScope &) = delete;
        static bool isCurrentThread();
    };
}


#endif // FLAME_HIRES_MENU_H
