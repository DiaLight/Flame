//
// Native rendering of the main menu at resolutions above 640x480
//

#include "hires_menu.h"

#include <dk2_functions.h>
#include <dk2_globals.h>
#include <dk2/MyDdSurfaceEx.h>
#include <dk2/MyLangObj.h>
#include <dk2/MyNBitTexture.h>
#include <dk2/MySurface.h>
#include <dk2/resources/res_idx/ResIdxMap.h>
#include <dk2/resources/res_idx/ResIdxMapEntry.h>
#include <dk2/text/render/FontObj.h>
#include <dk2/text/render/MyFontEntryHeader.h>
#include <dk2/text/render/MyFontHeader.h>
#include <dk2/text/textmap/font/MyTextFont.h>
#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <vector>
#include "patches/logging.h"
#include "patches/opengl/opengl_patch.h"

bool patch::hires_menu::enabled = true;

using namespace patch::hires_menu;

namespace {

    // ---------------------------------------------------------------- transform

    bool g_active = false;
    int g_screenWidth = guiWidth;
    int g_screenHeight = guiHeight;
    double g_scale = 1.0;
    int g_offsX = 0;
    int g_offsY = 0;

    int scaled(double v) { return (int) std::floor(v * g_scale + 0.5); }
    int toScreenX(int x) { return g_offsX + scaled(x); }
    int toScreenY(int y) { return g_offsY + scaled(y); }

    dk2::AABB toScreen(const dk2::AABB &a) {
        return {toScreenX(a.minX), toScreenY(a.minY), toScreenX(a.maxX), toScreenY(a.maxY)};
    }

    dk2::AABB intersect(const dk2::AABB &a, const dk2::AABB &b) {
        return {
            std::max(a.minX, b.minX), std::max(a.minY, b.minY),
            std::min(a.maxX, b.maxX), std::min(a.maxY, b.maxY)
        };
    }

    // the clip area of MyNBitTexture. It is limited by the surface size where the gui does not set a limit
    dk2::AABB clipToScreen(const dk2::AABB &clip) {
        if (clip.minX >= clip.maxX || clip.minY >= clip.maxY) return {0, 0, 0, 0};
        return {
            clip.minX <= 0 ? 0 : toScreenX(clip.minX),
            clip.minY <= 0 ? 0 : toScreenY(clip.minY),
            clip.maxX >= guiWidth ? g_screenWidth : std::min(g_screenWidth, toScreenX(clip.maxX)),
            clip.maxY >= guiHeight ? g_screenHeight : std::min(g_screenHeight, toScreenY(clip.maxY)),
        };
    }

    // ---------------------------------------------------------------- pixel formats

    enum class PixelFormat { Unknown, R5G5B5, R5G6B5, R8G8B8 };

    PixelFormat getFormat(const dk2::MySurfDesc &desc) {
        if (desc.isBytePerPixel || desc.dwBBitMask == 0) return PixelFormat::Unknown;
        if (desc.dwRGBBitCount == 32 && desc.dwRBitMask == 0xFF0000 && desc.dwGBitMask == 0xFF00 && desc.dwBBitMask == 0xFF)
            return PixelFormat::R8G8B8;
        if (desc.dwRGBBitCount != 16 || desc.dwBBitMask != 0x1F) return PixelFormat::Unknown;
        if (desc.dwRBitMask == 0xF800 && desc.dwGBitMask == 0x7E0) return PixelFormat::R5G6B5;
        if (desc.dwRBitMask == 0x7C00 && desc.dwGBitMask == 0x3E0) return PixelFormat::R5G5B5;
        return PixelFormat::Unknown;
    }

    struct Px8888 {
        typedef uint32_t type;
        static uint32_t load(uint32_t p) { return p & 0xFFFFFF; }
        static uint32_t store(uint32_t rgb, uint32_t old) { return rgb | (old & 0xFF000000); }
    };
    struct Px565 {
        typedef uint16_t type;
        static uint32_t load(uint32_t p) {
            uint32_t r = p >> 11, g = (p >> 5) & 0x3F, b = p & 0x1F;
            return ((r << 3 | r >> 2) << 16) | ((g << 2 | g >> 4) << 8) | (b << 3 | b >> 2);
        }
        static uint16_t store(uint32_t rgb, uint32_t) {
            return (uint16_t) (((rgb >> 8) & 0xF800) | ((rgb >> 5) & 0x7E0) | ((rgb >> 3) & 0x1F));
        }
    };
    struct Px555 {
        typedef uint16_t type;
        static uint32_t load(uint32_t p) {
            uint32_t r = (p >> 10) & 0x1F, g = (p >> 5) & 0x1F, b = p & 0x1F;
            return ((r << 3 | r >> 2) << 16) | ((g << 3 | g >> 2) << 8) | (b << 3 | b >> 2);
        }
        static uint16_t store(uint32_t rgb, uint32_t old) {
            return (uint16_t) (((rgb >> 9) & 0x7C00) | ((rgb >> 6) & 0x3E0) | ((rgb >> 3) & 0x1F) | (old & 0x8000));
        }
    };

    template<typename Fun>
    bool withFormat(PixelFormat format, Fun &&fun) {
        switch (format) {
            case PixelFormat::R8G8B8: fun(Px8888()); return true;
            case PixelFormat::R5G6B5: fun(Px565()); return true;
            case PixelFormat::R5G5B5: fun(Px555()); return true;
            default: return false;
        }
    }

    // premultiplied source over destination
    uint32_t blend(uint32_t src, uint32_t dst) {
        uint32_t inv = 255 - (src >> 24);
        uint32_t rb = (dst & 0xFF00FF) * inv + 0x800080;
        uint32_t g = (dst & 0x00FF00) * inv + 0x008000;
        rb = ((rb + ((rb >> 8) & 0xFF00FF)) >> 8) & 0xFF00FF;
        g = ((g + ((g >> 8) & 0x00FF00)) >> 8) & 0x00FF00;
        return (src & 0xFFFFFF) + (rb | g);
    }

    uint32_t premultiply(uint32_t bgr, uint32_t a) {
        uint32_t rb = (bgr & 0xFF00FF) * a + 0x800080;
        uint32_t g = (bgr & 0x00FF00) * a + 0x008000;
        rb = ((rb + ((rb >> 8) & 0xFF00FF)) >> 8) & 0xFF00FF;
        g = ((g + ((g >> 8) & 0x00FF00)) >> 8) & 0x00FF00;
        return rb | g | a << 24;
    }

    // the screen: the off screen surface or a copy of its description, not the surfaces texts are prepared in
    bool isScreen(const dk2::MySurface *surf) {
        return g_active && surf && surf->lpSurface
            && surf->size.w >= g_screenWidth && surf->size.h >= g_screenHeight
            && !(surf->desc.dwRGBBitCount == 32 && surf->desc.dwRGBAlphaBitMask)
            && getFormat(surf->desc) != PixelFormat::Unknown;
    }

    // ---------------------------------------------------------------- resampling

    float cubic(float x) {  // Catmull-Rom
        x = std::fabs(x);
        if (x < 1.f) return (1.5f * x - 2.5f) * x * x + 1.f;
        if (x < 2.f) return ((-0.5f * x + 2.5f) * x - 4.f) * x + 2.f;
        return 0.f;
    }

    struct Weights {
        struct Span { int first; int offs; int count; };
        std::vector<Span> spans;  // one for each destination pixel
        std::vector<float> values;
    };

    // Destination pixel i covers the source position (i + 0.5 - origin) / ratio.
    // Outside of the source: the pixel at the edge (repeatEdge) or nothing
    Weights calcWeights(int dstSize, int srcSize, double origin, double ratio, bool repeatEdge) {
        Weights out;
        out.spans.resize(dstSize);
        double stretch = ratio < 1.0 ? 1.0 / ratio : 1.0;  // average the covered pixels when the picture gets smaller
        double support = 2.0 * stretch;
        std::vector<float> tmp(srcSize);
        for (int i = 0; i < dstSize; ++i) {
            double center = (i + 0.5 - origin) / ratio - 0.5;
            int from = (int) std::ceil(center - support);
            int to = (int) std::floor(center + support);
            int first = std::clamp(from, 0, srcSize - 1);
            int last = std::clamp(to, 0, srcSize - 1);
            std::fill(tmp.begin() + first, tmp.begin() + last + 1, 0.f);
            float sum = 0.f;
            for (int j = from; j <= to; ++j) {
                float w = cubic((float) ((j - center) / stretch));
                sum += w;
                if (j >= 0 && j < srcSize) tmp[j] += w;
                else if (repeatEdge) tmp[std::clamp(j, 0, srcSize - 1)] += w;
            }
            out.spans[i] = {first, (int) out.values.size(), last - first + 1};
            for (int j = first; j <= last; ++j) out.values.push_back(sum != 0.f ? tmp[j] / sum : 0.f);
        }
        return out;
    }

    template<int channels>
    std::vector<float> resample(const std::vector<float> &src, int srcW, int srcH, const Weights &wx, const Weights &wy) {
        int dstW = (int) wx.spans.size();
        int dstH = (int) wy.spans.size();
        std::vector<float> lines((size_t) dstW * srcH * channels);
        for (int y = 0; y < srcH; ++y) {
            const float *in = &src[(size_t) y * srcW * channels];
            float *out = &lines[(size_t) y * dstW * channels];
            for (int x = 0; x < dstW; ++x, out += channels) {
                const auto &span = wx.spans[x];
                const float *w = &wx.values[span.offs];
                const float *p = in + span.first * channels;
                float acc[channels] {};
                for (int i = 0; i < span.count; ++i, p += channels)
                    for (int c = 0; c < channels; ++c) acc[c] += p[c] * w[i];
                for (int c = 0; c < channels; ++c) out[c] = acc[c];
            }
        }
        std::vector<float> dst((size_t) dstW * dstH * channels);
        for (int y = 0; y < dstH; ++y) {
            const auto &span = wy.spans[y];
            float *out = &dst[(size_t) y * dstW * channels];
            for (int i = 0; i < span.count; ++i) {
                float w = wy.values[span.offs + i];
                if (w == 0.f) continue;
                const float *in = &lines[(size_t) (span.first + i) * dstW * channels];
                for (int x = 0; x < dstW * channels; ++x) out[x] += in[x] * w;
            }
        }
        return dst;
    }

    // ---------------------------------------------------------------- pictures

    struct Picture {  // source pixels: straight alpha, bgra32
        int w = 0;
        int h = 0;
        std::vector<uint32_t> pixels;
    };

    struct Image {  // premultiplied alpha, bgra32, physical size
        int w = 0;
        int h = 0;
        std::vector<uint32_t> pixels;
        struct Row { int first; int last; };
        std::vector<Row> rows;  // the part of a row that is not transparent
        uint32_t lastUsed = 0;
    };

    struct ImageKey {
        uint32_t hash1, hash2;
        int srcW, srcH, dstW, dstH;
        auto operator<=>(const ImageKey &) const = default;
    };

    constexpr size_t maxCachedPixels = 24 * 1024 * 1024;  // 96 MB
    std::map<ImageKey, std::unique_ptr<Image>> g_images;
    size_t g_cachedPixels = 0;
    uint32_t g_frame = 0;

    void hashPixels(const uint32_t *line, int count, uint32_t &h1, uint32_t &h2) {
        for (int i = 0; i < count; ++i) {
            h1 = (h1 ^ line[i]) * 0x01000193u;
            h2 = _rotl(h2, 13) * 5u + (line[i] ^ 0x9E3779B9u);
        }
    }

    void limitCache(size_t required) {
        while (!g_images.empty() && g_cachedPixels + required > maxCachedPixels) {
            auto oldest = g_images.begin();
            for (auto it = g_images.begin(); it != g_images.end(); ++it)
                if (g_frame - it->second->lastUsed > g_frame - oldest->second->lastUsed) oldest = it;
            g_cachedPixels -= oldest->second->pixels.size();
            g_images.erase(oldest);
        }
    }

    std::unique_ptr<Image> enlarge(const Picture &pic, int dstW, int dstH) {
        std::vector<float> src((size_t) pic.w * pic.h * 4);
        for (size_t i = 0; i < pic.pixels.size(); ++i) {
            uint32_t p = pic.pixels[i];
            float a = (float) (p >> 24);
            float k = a / 255.f;
            src[i * 4 + 0] = (float) (p & 0xFF) * k;
            src[i * 4 + 1] = (float) ((p >> 8) & 0xFF) * k;
            src[i * 4 + 2] = (float) ((p >> 16) & 0xFF) * k;
            src[i * 4 + 3] = a;
        }
        auto dst = resample<4>(
            src, pic.w, pic.h,
            calcWeights(dstW, pic.w, 0.0, (double) dstW / pic.w, true),
            calcWeights(dstH, pic.h, 0.0, (double) dstH / pic.h, true));
        auto img = std::make_unique<Image>();
        img->w = dstW;
        img->h = dstH;
        img->pixels.resize((size_t) dstW * dstH);
        img->rows.resize(dstH);
        for (int y = 0; y < dstH; ++y) {
            Image::Row row {dstW, 0};
            for (int x = 0; x < dstW; ++x) {
                size_t i = (size_t) y * dstW + x;
                float a = std::clamp(dst[i * 4 + 3], 0.f, 255.f);
                uint32_t p = (uint32_t) (a + 0.5f) << 24;
                for (int c = 0; c < 3; ++c)
                    p |= std::min((uint32_t) (std::clamp(dst[i * 4 + c], 0.f, a) + 0.5f), p >> 24) << (c * 8);
                img->pixels[i] = p;
                if (p) {
                    row.first = std::min(row.first, x);
                    row.last = x + 1;
                }
            }
            img->rows[y] = row;
        }
        return img;
    }

    template<typename Fun>
    const Image *getImage(const ImageKey &key, Fun &&create) {
        auto it = g_images.find(key);
        if (it == g_images.end()) {
            size_t size = (size_t) key.dstW * key.dstH;
            limitCache(size);
            it = g_images.emplace(key, create()).first;
            g_cachedPixels += size;
        }
        it->second->lastUsed = g_frame;
        return it->second.get();
    }

    const Image *getImage(const Picture &pic, int dstW, int dstH) {
        ImageKey key {0x811C9DC5u, 0u, pic.w, pic.h, dstW, dstH};
        hashPixels(pic.pixels.data(), (int) pic.pixels.size(), key.hash1, key.hash2);
        return getImage(key, [&] { return enlarge(pic, dstW, dstH); });
    }

    void drawImage(dk2::MySurface *dst, const dk2::AABB &area, const Image *img) {
        int w = area.maxX - area.minX;
        dk2::AABB box = intersect(area, {0, 0, dst->size.w, dst->size.h});
        if (box.minX >= box.maxX || box.minY >= box.maxY) return;
        withFormat(getFormat(dst->desc), [&](auto fmt) {
            typedef decltype(fmt) Fmt;
            typedef typename Fmt::type Px;
            for (int y = box.minY; y < box.maxY; ++y) {
                const auto &row = img->rows[y - area.minY];
                int from = std::max(box.minX, area.minX + row.first);
                int to = std::min(box.maxX, area.minX + row.last);
                const uint32_t *src = &img->pixels[(size_t) (y - area.minY) * w];
                Px *line = (Px *) ((uint8_t *) dst->lpSurface + y * dst->lPitch);
                for (int x = from; x < to; ++x) {
                    uint32_t p = src[x - area.minX];
                    if (!p) continue;
                    uint32_t old = line[x];
                    line[x] = (Px) Fmt::store(p >= 0xFF000000u ? p & 0xFFFFFF : blend(p, Fmt::load(old)), old);
                }
            }
        });
    }

    void drawPixels(dk2::MySurface *dst, const dk2::AABB &area, const Picture &pic) {
        int w = area.maxX - area.minX;
        int h = area.maxY - area.minY;
        if (w > 0 && h > 0 && !pic.pixels.empty()) drawImage(dst, area, getImage(pic, w, h));
    }

    // ---------------------------------------------------------------- fonts

    struct ScreenFont {  // the font whose glyphs are drawn for a font of the gui
        dk2::MyTextFont *font = nullptr;
        double ratio = 1.0;  // physical pixels for one pixel of its glyphs
    };

    struct Glyph {
        int x = 0;  // position relative to the physical position of the character
        int y = 0;
        int w = 0;
        int h = 0;
        std::vector<uint8_t> alpha;
    };

    std::vector<dk2::MyTextFont *> g_fonts;  // all fonts of the game's language, holds references
    bool g_fontsLoaded = false;
    std::map<dk2::MyTextFont *, ScreenFont> g_screenFonts;  // holds references to the keys
    std::map<std::pair<dk2::MyTextFont *, int>, Glyph> g_glyphs;

    void loadFonts() {
        if (g_fontsLoaded) return;
        g_fontsLoaded = true;
        dk2::ResIdxMap *index = dk2::MyLangObj_lang_instance.resourceIndex;
        if (!index || !index->resourceIndex_start) return;
        constexpr int fontTextType = 4;  // see MyLangObj::resolveFont
        for (auto *cur = index->resourceIndex_start; cur <= index->resourceIndex_end; ++cur) {
            if (cur->textType != fontTextType) continue;
            int status = -1;
            dk2::MyTextFont *font = nullptr;
            if (*dk2::MyLangObj_lang_instance.resolveFont(&status, &font, cur->fileId) < 0 || !font) continue;
            g_fonts.push_back(font);
        }
        patch::log::dbg("hires menu: %d fonts", (int) g_fonts.size());
    }

    dk2::MyFontEntryHeader *getCharDesc(dk2::MyTextFont *font, int idx) {
        if (!font->chrtbl || idx < 0 || idx >= font->chrtbl->offsetCount) return nullptr;
        return font->getCharDesc((uint16_t) idx);
    }

    const ScreenFont &getScreenFont(dk2::MyTextFont *font) {
        auto it = g_screenFonts.find(font);
        if (it != g_screenFonts.end()) return it->second;
        loadFonts();
        int height = (uint16_t) font->v_getMaxHeight();
        double required = height * g_scale;
        dk2::MyTextFont *best = font;
        int bestHeight = height;
        for (auto *cur : g_fonts) {
            if (!cur->chrtbl || !font->chrtbl || cur->chrtbl->offsetCount != font->chrtbl->offsetCount) continue;
            int curHeight = (uint16_t) cur->v_getMaxHeight();
            bool better = bestHeight < required ? curHeight > bestHeight : curHeight >= required && curHeight < bestHeight;
            if (!better) continue;
            best = cur;
            bestHeight = curHeight;
        }
        patch::log::dbg("hires menu: font height %d is drawn from height %d, needs %.1f", height, bestHeight, required);
        font->v_addRef();
        return g_screenFonts.emplace(font, ScreenFont {best, bestHeight ? required / bestHeight : g_scale}).first->second;
    }

    // coverage of the glyph, one value for each pixel. The game stores four bits per pixel, optionally packed
    std::vector<float> readGlyph(dk2::MyTextFont *font, int idx, const dk2::MyFontEntryHeader *desc) {
        size_t count = (size_t) (uint16_t) desc->width * (uint16_t) desc->height;
        std::vector<float> out(count);
        const uint8_t *buf = font->getCharBuffer((uint16_t) idx);
        if (!buf || desc->dataSize <= 0) return out;
        size_t end = (size_t) desc->dataSize * 2;
        size_t pos = 0;
        auto next = [&]() -> int {
            if (pos >= end) return 0;
            uint8_t v = buf[pos / 2];
            return pos++ & 1 ? v & 0xF : v >> 4;
        };
        if (desc->flags & 1) {
            size_t i = 0;
            while (i < count && pos < end) {
                int v = next();
                int repeat = 1;
                if (!v) {
                    repeat = next();
                    if (!repeat) break;
                    v = next();
                }
                for (; repeat > 0 && i < count; --repeat) out[i++] = (float) v * 17.f;
            }
        } else {
            for (auto &v : out) v = (float) next() * 17.f;
        }
        return out;
    }

    const Glyph &getGlyph(dk2::MyTextFont *font, int idx) {
        auto key = std::make_pair(font, idx);
        auto it = g_glyphs.find(key);
        if (it != g_glyphs.end()) return it->second;
        Glyph glyph;
        dk2::MyFontEntryHeader *layout = getCharDesc(font, idx);
        ScreenFont source = getScreenFont(font);
        dk2::MyFontEntryHeader *desc = getCharDesc(source.font, idx);
        // flag 2 is another kind of picture (one bit per pixel in double size)
        if (layout && (!desc || desc->chr != layout->chr || !desc->width || !desc->height || desc->flags & 2)) {
            source = {font, g_scale};
            desc = layout;
        }
        if (layout && desc && desc->width && desc->height && !(desc->flags & 2)) {
            int srcW = (uint16_t) desc->width;
            int srcH = (uint16_t) desc->height;
            // the glyph is centered in the place the layout has for it. All glyphs of a font share the base line
            double left = g_scale * (layout->offsX + (uint16_t) layout->width / 2.0) - source.ratio * srcW / 2.0;
            double top = source.ratio * desc->offsY;
            glyph.x = (int) std::floor(left);
            glyph.y = (int) std::floor(top);
            glyph.w = (int) std::ceil(left + source.ratio * srcW) - glyph.x;
            glyph.h = (int) std::ceil(top + source.ratio * srcH) - glyph.y;
            auto alpha = resample<1>(
                readGlyph(source.font, idx, desc), srcW, srcH,
                calcWeights(glyph.w, srcW, left - glyph.x, source.ratio, false),
                calcWeights(glyph.h, srcH, top - glyph.y, source.ratio, false));
            glyph.alpha.resize(alpha.size());
            for (size_t i = 0; i < alpha.size(); ++i)
                glyph.alpha[i] = (uint8_t) (std::clamp(alpha[i], 0.f, 255.f) + 0.5f);
        }
        return g_glyphs.emplace(key, std::move(glyph)).first->second;
    }

    void drawGlyphAt(dk2::MySurface *dst, dk2::MyTextFont *font, int idx, int guiX, int guiY, const dk2::AABB &clip, uint32_t color, uint32_t opacity = 255) {
        const Glyph &glyph = getGlyph(font, idx);
        if (glyph.alpha.empty()) return;
        int left = toScreenX(guiX) + glyph.x;
        int top = toScreenY(guiY) + glyph.y;
        dk2::AABB box = intersect(
            intersect({left, top, left + glyph.w, top + glyph.h}, clip),
            {0, 0, dst->size.w, dst->size.h});
        withFormat(getFormat(dst->desc), [&](auto fmt) {
            typedef decltype(fmt) Fmt;
            typedef typename Fmt::type Px;
            for (int y = box.minY; y < box.maxY; ++y) {
                const uint8_t *src = &glyph.alpha[(size_t) (y - top) * glyph.w];
                Px *line = (Px *) ((uint8_t *) dst->lpSurface + y * dst->lPitch);
                for (int x = box.minX; x < box.maxX; ++x) {
                    uint32_t a = src[x - left] * opacity / 255;
                    if (!a) continue;
                    uint32_t old = line[x];
                    line[x] = (Px) Fmt::store(blend(premultiply(color, a), Fmt::load(old)), old);
                }
            }
        });
    }

    // ---------------------------------------------------------------- texts prepared in a surface

    struct RecordedGlyph {
        dk2::MyTextFont *font;  // referenced by g_screenFonts
        int idx;
        dk2::Pos2i pos;
        uint32_t color;
    };

    struct RecordedText {
        dk2::Size2i size {0, 0};
        int pitch = 0;
        uint32_t hash1 = 0, hash2 = 0;  // of the finished surface. The game reuses the memory
        Picture background;  // what was in the surface before the text, empty if nothing was
        std::vector<RecordedGlyph> glyphs;
        uint32_t opacity = 255;  // of the text if there is no background
    };

    std::map<void *, RecordedText> g_texts;
    RecordedText *g_recording = nullptr;
    dk2::MySurface g_recordingSurf;

    void hashSurface(const dk2::MySurface &surf, uint32_t &h1, uint32_t &h2) {
        h1 = 0x811C9DC5u;
        h2 = 0;
        for (int y = 0; y < surf.size.h; ++y)
            hashPixels((const uint32_t *) ((uint8_t *) surf.lpSurface + y * surf.lPitch), surf.size.w, h1, h2);
    }

    const RecordedText *findText(const dk2::MySurface &surf) {
        auto it = g_texts.find(surf.lpSurface);
        if (it == g_texts.end()) return nullptr;
        const RecordedText &text = it->second;
        if (text.size.w != surf.size.w || text.size.h != surf.size.h || text.pitch != surf.lPitch) return nullptr;
        uint32_t h1, h2;
        hashSurface(surf, h1, h2);
        return h1 == text.hash1 && h2 == text.hash2 ? &text : nullptr;
    }

    Picture cut(const Picture &pic, const dk2::AABB &area) {
        Picture out;
        out.w = area.maxX - area.minX;
        out.h = area.maxY - area.minY;
        out.pixels.reserve((size_t) out.w * out.h);
        for (int y = area.minY; y < area.maxY; ++y) {
            auto line = pic.pixels.begin() + (ptrdiff_t) y * pic.w;
            out.pixels.insert(out.pixels.end(), line + area.minX, line + area.maxX);
        }
        return out;
    }

    // The game draws the text of a title over its glow without changing the alpha of the glow,
    // so the text is as transparent as the glow behind it
    std::unique_ptr<Image> enlargeWithText(const RecordedText &text, const dk2::AABB &area, int dstW, int dstH) {
        auto img = enlarge(cut(text.background, area), dstW, dstH);
        for (const auto &item : text.glyphs) {
            const Glyph &glyph = getGlyph(item.font, item.idx);
            if (glyph.alpha.empty()) continue;
            int left = scaled(item.pos.x - area.minX) + glyph.x;
            int top = scaled(item.pos.y - area.minY) + glyph.y;
            for (int y = std::max(0, top); y < std::min(dstH, top + glyph.h); ++y) {
                for (int x = std::max(0, left); x < std::min(dstW, left + glyph.w); ++x) {
                    uint32_t a = glyph.alpha[(size_t) (y - top) * glyph.w + x - left];
                    uint32_t &p = img->pixels[(size_t) y * dstW + x];
                    if (a && p) p = blend(premultiply(premultiply(item.color, p >> 24), a), p) | (p & 0xFF000000);
                }
            }
        }
        return img;
    }

    // ---------------------------------------------------------------- DirectDraw surfaces

    class LockedSurface {
        dk2::MyDdSurfaceEx *owner = nullptr;
    public:
        dk2::MySurface surf;

        explicit LockedSurface(dk2::MyDdSurfaceEx *ddSurf) {
            memset(&surf, 0, sizeof(surf));
            if (!ddSurf || !ddSurf->dd_surf.dd_surface) return;
            int status = -1;
            void *pixels = nullptr;
            if (*dk2::MyDdSurfaceEx_lock(&status, ddSurf, &pixels) < 0) return;
            owner = ddSurf;
            surf = ddSurf->surf;
            surf.lpSurface = pixels;
        }
        ~LockedSurface() { if (owner) dk2::MyDdSurfaceEx_unlock(owner); }
        LockedSurface(const LockedSurface &) = delete;
        LockedSurface &operator=(const LockedSurface &) = delete;
        explicit operator bool() const { return owner && surf.lpSurface && getFormat(surf.desc) != PixelFormat::Unknown; }
    };

    // pixels equal to the key get transparent. pKey is null if the surface has no transparent pixels
    Picture readSurface(const dk2::MySurface &surf, const dk2::AABB &area, const uint32_t *pKey) {
        Picture pic;
        pic.w = area.maxX - area.minX;
        pic.h = area.maxY - area.minY;
        pic.pixels.resize((size_t) pic.w * pic.h);
        uint32_t mask = surf.desc.dwRBitMask | surf.desc.dwGBitMask | surf.desc.dwBBitMask;
        withFormat(getFormat(surf.desc), [&](auto fmt) {
            typedef decltype(fmt) Fmt;
            typedef typename Fmt::type Px;
            for (int y = 0; y < pic.h; ++y) {
                const Px *line = (const Px *) ((uint8_t *) surf.lpSurface + (y + area.minY) * surf.lPitch) + area.minX;
                uint32_t *out = &pic.pixels[(size_t) y * pic.w];
                for (int x = 0; x < pic.w; ++x)
                    out[x] = pKey && (line[x] & mask) == (*pKey & mask) ? 0 : Fmt::load(line[x]) | 0xFF000000;
            }
        });
        return pic;
    }

    dk2::AABB sourceArea(const dk2::MySurface &surf, const dk2::AABB *area) {
        dk2::AABB full {0, 0, surf.size.w, surf.size.h};
        return area ? intersect(*area, full) : full;
    }

    bool isEmpty(const dk2::AABB &a) { return a.minX >= a.maxX || a.minY >= a.maxY; }

    DWORD g_guiThread = 0;
    int g_guiDepth = 0;

}  // namespace


void patch::hires_menu::begin(int screenWidth, int screenHeight) {
    end();
    if (!enabled || patch::opengl_patch::enabled) return;
    if (screenWidth == guiWidth && screenHeight == guiHeight) return;
    if (screenWidth < guiWidth || screenHeight < guiHeight) return;
    g_screenWidth = screenWidth;
    g_screenHeight = screenHeight;
    g_scale = std::min((double) screenWidth / guiWidth, (double) screenHeight / guiHeight);
    g_offsX = (screenWidth - scaled(guiWidth)) / 2;
    g_offsY = (screenHeight - scaled(guiHeight)) / 2;
    g_active = true;
    patch::log::dbg("hires menu: %dx%d scale=%.3f offset=%d,%d", screenWidth, screenHeight, g_scale, g_offsX, g_offsY);
}

void patch::hires_menu::end() {
    g_active = false;
    g_recording = nullptr;
    g_texts.clear();
    g_glyphs.clear();
    g_images.clear();
    g_cachedPixels = 0;
    for (auto &entry : g_screenFonts) entry.first->v_release();
    g_screenFonts.clear();
    for (auto *font : g_fonts) font->v_release();
    g_fonts.clear();
    g_fontsLoaded = false;
}

bool patch::hires_menu::isActive() { return g_active; }

dk2::Size2i patch::hires_menu::guiSize() {
    if (g_active) return {guiWidth, guiHeight};
    return {(int) dk2::MyWindow_instance.dwWidth, (int) dk2::MyWindow_instance.dwHeight};
}

dk2::Pos2i patch::hires_menu::screenToGui(const dk2::Pos2i &pos) {
    if (!g_active) return pos;
    // the last gui pixel that starts at or before the position. This is the inverse of toScreenX/Y,
    // so a button reacts exactly where its box is drawn
    auto inverse = [](int v) {
        int gui = (int) std::floor((v + 0.5) / g_scale);
        while (scaled(gui) > v) --gui;
        while (scaled(gui + 1) <= v) ++gui;
        return gui;
    };
    return {inverse(pos.x - g_offsX), inverse(pos.y - g_offsY)};
}

float patch::hires_menu::cameraWidth() {
    if (g_active) return (float) (guiWidth * g_scale);
    return (float) dk2::MyWindow_instance.dwWidth;
}

RECT patch::hires_menu::guiToScreen(const RECT &rect) {
    if (!g_active) return rect;
    return {toScreenX(rect.left), toScreenY(rect.top), toScreenX(rect.right), toScreenY(rect.bottom)};
}


patch::hires_menu::PrimitiveScale::PrimitiveScale() {
    active = isScreen(dk2::g_MyNBitTexture_myRenderSurface);
    if (!active) return;
    savedClip = dk2::g_MyNBitTexture_renderSurfAabb;
    dk2::g_MyNBitTexture_renderSurfAabb = clipToScreen(savedClip);
}

patch::hires_menu::PrimitiveScale::~PrimitiveScale() {
    if (active) dk2::g_MyNBitTexture_renderSurfAabb = savedClip;
}

dk2::AABB patch::hires_menu::PrimitiveScale::map(const dk2::AABB &area) const {
    if (&area == &dk2::g_MyNBitTexture_renderSurfAabb) return area;  // the clip area is converted already
    if (area.minX <= 0 && area.minY <= 0 && area.maxX >= guiWidth && area.maxY >= guiHeight)
        return {0, 0, g_screenWidth, g_screenHeight};  // covers the sides of a wide screen too
    return toScreen(area);
}
dk2::Pos2i patch::hires_menu::PrimitiveScale::map(int x, int y) const { return {toScreenX(x), toScreenY(y)}; }
int patch::hires_menu::PrimitiveScale::mapLength(int length) const { return std::max(1, scaled(length)); }

int patch::hires_menu::PrimitiveScale::fill(const dk2::AABB &area, const dk2::Bgraf &color) const {
    dk2::AABB box = map(area);
    if (!dk2::AABB_isIntersectsWithScreen(&box)) return 0;
    return (uint8_t) dk2::pMyNBitTexture->v_fC(&box, color);
}

int patch::hires_menu::PrimitiveScale::frame(const dk2::AABB &a, const dk2::Bgraf &color) const {
    fill({a.minX, a.minY, a.maxX, a.minY + 1}, color);
    fill({a.minX, a.maxY - 1, a.maxX, a.maxY}, color);
    fill({a.minX, a.minY, a.minX + 1, a.maxY}, color);
    return fill({a.maxX - 1, a.minY, a.maxX, a.maxY}, color);
}


bool patch::hires_menu::drawSprite(
    dk2::MySurface *dst, int x, int y, dk2::MySurface *src, const dk2::AABB *pArea, bool opaque
) {
    if (!isScreen(dst)) return false;
    dk2::AABB area = sourceArea(*src, pArea);
    if (isEmpty(area)) return true;
    dk2::AABB target = toScreen({x, y, x + area.maxX - area.minX, y + area.maxY - area.minY});
    const RecordedText *text = opaque ? nullptr : findText(*src);
    if (text) {
        if (!text->background.pixels.empty()) {
            int w = target.maxX - target.minX;
            int h = target.maxY - target.minY;
            ImageKey key {
                text->hash1 ^ (uint32_t) (area.minY << 16 | area.minX), ~text->hash2,
                area.maxX - area.minX, area.maxY - area.minY, w, h};
            drawImage(dst, target, getImage(key, [&] { return enlargeWithText(*text, area, w, h); }));
            return true;
        }
        for (const auto &glyph : text->glyphs) {
            drawGlyphAt(
                dst, glyph.font, glyph.idx,
                x + glyph.pos.x - area.minX, y + glyph.pos.y - area.minY,
                target, glyph.color, text->opacity);
        }
        return true;
    }
    Picture pic;
    pic.w = area.maxX - area.minX;
    pic.h = area.maxY - area.minY;
    pic.pixels.resize((size_t) pic.w * pic.h);
    for (int row = 0; row < pic.h; ++row) {
        memcpy(
            &pic.pixels[(size_t) row * pic.w],
            (uint8_t *) src->lpSurface + (row + area.minY) * src->lPitch + area.minX * 4,
            (size_t) pic.w * 4);
    }
    if (opaque) for (auto &p : pic.pixels) p |= 0xFF000000;
    drawPixels(dst, target, pic);
    return true;
}

bool patch::hires_menu::drawGlyph(
    dk2::MySurface *dst, dk2::FontObj *fontObj, dk2::MyTextFont *font, int fontChrIdx, const dk2::Pos2i &pos
) {
    if (!g_active) return false;
    uint32_t color = *(uint32_t *) &fontObj->color & 0xFFFFFF;
    if (g_recording && dst->lpSurface == g_recordingSurf.lpSurface) {
        getScreenFont(font);  // keeps the font
        g_recording->glyphs.push_back({font, fontChrIdx, pos, color});
        return false;  // the surface gets the original picture too
    }
    if (!isScreen(dst)) return false;
    drawGlyphAt(dst, font, fontChrIdx, pos.x, pos.y, clipToScreen(dk2::g_MyNBitTexture_renderSurfAabb), color);
    return true;
}

bool patch::hires_menu::drawSurface(
    dk2::MyDdSurfaceEx *dst, int x, int y, dk2::MyDdSurfaceEx *src, const dk2::AABB *pArea, bool colorKey
) {
    if (!g_active) return false;
    uint32_t key = 0;
    if (colorKey) {
        DDCOLORKEY ddKey {};
        if (src->dd_surf.dd_surface->GetColorKey(DDCKEY_SRCBLT, &ddKey) != DD_OK) return false;
        key = ddKey.dwColorSpaceLowValue;
    }
    Picture pic;
    {
        LockedSurface from(src);
        if (!from) return false;
        dk2::AABB area = sourceArea(from.surf, pArea);
        if (isEmpty(area)) return true;
        pic = readSurface(from.surf, area, colorKey ? &key : nullptr);
    }
    LockedSurface to(dst);
    if (!to) return false;
    dk2::AABB target = toScreen({x, y, x + pic.w, y + pic.h});
    drawPixels(&to.surf, target, pic);
    return true;
}

bool patch::hires_menu::drawPicture(dk2::MyDdSurfaceEx *dst, dk2::MyDdSurfaceEx *src) {
    if (!g_active) return false;
    Picture pic;
    {
        LockedSurface from(src);
        if (!from) return false;
        pic = readSurface(from.surf, sourceArea(from.surf, nullptr), nullptr);
    }
    if (pic.pixels.empty()) return false;
    LockedSurface to(dst);
    if (!to) return false;
    double scale = std::min((double) g_screenWidth / pic.w, (double) g_screenHeight / pic.h);
    int w = (int) std::floor(pic.w * scale + 0.5);
    int h = (int) std::floor(pic.h * scale + 0.5);
    int x = (g_screenWidth - w) / 2;
    int y = (g_screenHeight - h) / 2;
    dk2::AABB target {x, y, x + w, y + h};
    drawPixels(&to.surf, target, pic);
    return true;
}

int patch::hires_menu::cursorLength(int length) { return g_active ? std::max(1, scaled(length)) : length; }

bool patch::hires_menu::drawCursorImage(
    dk2::MyDdSurfaceEx *dst, const dk2::AABB &dstArea, dk2::MyDdSurfaceEx *src, const dk2::AABB &srcArea
) {
    if (!g_active) return false;
    int dstW = dstArea.maxX - dstArea.minX;
    int dstH = dstArea.maxY - dstArea.minY;
    Picture pic;
    {
        LockedSurface from(src);
        if (!from) return false;
        dk2::AABB area = sourceArea(from.surf, &srcArea);
        if (isEmpty(area) || dstW <= 0 || dstH <= 0) return false;
        // CFrontEndComponent::fun_536E20 uses pure green as the transparent color of the menu cursor.
        // It is set after the image, so the surface does not know it here
        uint32_t green = from.surf.desc.dwGBitMask;
        pic = readSurface(from.surf, area, &green);
    }
    auto img = enlarge(pic, dstW, dstH);
    LockedSurface to(dst);
    if (!to || dstArea.minX < 0 || dstArea.minY < 0
        || dstArea.maxX > to.surf.size.w || dstArea.maxY > to.surf.size.h) return false;
    withFormat(getFormat(to.surf.desc), [&](auto fmt) {
        typedef decltype(fmt) Fmt;
        typedef typename Fmt::type Px;
        for (int y = 0; y < dstH; ++y) {
            Px *line = (Px *) ((uint8_t *) to.surf.lpSurface + (y + dstArea.minY) * to.surf.lPitch) + dstArea.minX;
            for (int x = 0; x < dstW; ++x) {
                uint32_t p = img->pixels[(size_t) y * dstW + x];
                uint32_t a = p >> 24;
                uint32_t rgb = 0x00FF00;  // a color key knows no partial transparency
                if (a >= 128) {
                    rgb = 0;
                    for (int c = 0; c < 24; c += 8) rgb |= std::min(255u, ((p >> c) & 0xFF) * 255 / a) << c;
                }
                line[x] = (Px) Fmt::store(rgb, 0);
            }
        }
    });
    return true;
}


patch::hires_menu::RecordText::RecordText(dk2::MySurface *surf) : active(false) {
    if (!g_active || g_recording || !surf || !surf->lpSurface || surf->desc.dwRGBBitCount != 32) return;
    RecordedText text;
    text.size = surf->size;
    text.pitch = surf->lPitch;
    Picture pic;
    pic.w = surf->size.w;
    pic.h = surf->size.h;
    pic.pixels.reserve((size_t) pic.w * pic.h);
    uint32_t used = 0;
    for (int y = 0; y < pic.h; ++y) {
        const uint32_t *line = (const uint32_t *) ((uint8_t *) surf->lpSurface + y * surf->lPitch);
        for (int x = 0; x < pic.w; ++x) used |= line[x] & 0xFF000000;
        pic.pixels.insert(pic.pixels.end(), line, line + pic.w);
    }
    if (used) text.background = std::move(pic);
    g_recording = &(g_texts[surf->lpSurface] = std::move(text));
    g_recordingSurf = *surf;
    active = true;
}

patch::hires_menu::RecordText::~RecordText() {
    if (!active || !g_recording) return;
    hashSurface(g_recordingSurf, g_recording->hash1, g_recording->hash2);
    if (g_recording->background.pixels.empty()) {
        uint32_t alpha = 0;
        for (int y = 0; y < g_recordingSurf.size.h; ++y) {
            const uint32_t *line = (const uint32_t *) ((uint8_t *) g_recordingSurf.lpSurface + y * g_recordingSurf.lPitch);
            for (int x = 0; x < g_recordingSurf.size.w; ++x) alpha = std::max(alpha, line[x] >> 24);
        }
        g_recording->opacity = alpha;
    }
    g_recording = nullptr;
}


patch::hires_menu::GuiDrawScope::GuiDrawScope() {
    g_guiThread = GetCurrentThreadId();
    ++g_guiDepth;
    ++g_frame;
}
patch::hires_menu::GuiDrawScope::~GuiDrawScope() {
    --g_guiDepth;
}
bool patch::hires_menu::GuiDrawScope::isCurrentThread() {
    return g_active && g_guiDepth > 0 && g_guiThread == GetCurrentThreadId();
}
