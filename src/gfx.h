#pragma once
#include <windows.h>
#include <d2d1.h>
#include <d3d11.h>
#include <dwrite_3.h>
#include <dxgi1_3.h>
#include <wrl/client.h>
#include <DirectXMath.h>
#include <map>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;

// UI coordinates: the window is always 720 units tall, width() wide.
struct Inst { DirectX::XMFLOAT4X4 w; DirectX::XMFLOAT4 color, prm; };   // prm: glow, alpha, kind (0 solid/glass, 1 light orb)
struct Scene {
    DirectX::XMVECTOR eye{}, at{};
    float fov = 0.7f;
    DirectX::XMFLOAT3 fog{0.01f, 0.02f, 0.07f};
    float fogDensity = 0.03f, brightness = 1, time = 0;
    bool scanlines = true;
    std::vector<Inst> solid, glass, orbs;
    // Ray tracing. When gridSize is set, the solid boxes stand on a square grid centred on the origin.
    bool rayTracing = false;
    int gridSize = 0;
    float gridCell = 1;
    std::vector<std::pair<DirectX::XMFLOAT4, DirectX::XMFLOAT4>> lights;    // position and reach, color
    void light(DirectX::XMVECTOR pos, float reach, DirectX::XMFLOAT4 color);
    void orb(DirectX::XMVECTOR pos, float size, DirectX::XMFLOAT4 color);
};
enum class Align { Left, Center, Right };

class Gfx {
public:
    bool init(HWND h);
    void resize();
    void begin(Scene& s);       // draws the 3D scene, then opens the 2D layer
    void end(UINT interval);
    bool canTrace() const { return psRt_ != nullptr; }
    float width() const { return w_ * 720.f / h_; }
    float toUi(int px) const { return px * 720.f / h_; }

    void text(const std::wstring& s, float x, float y, float size, D2D1_COLOR_F c, Align a = Align::Left, float maxW = 0, bool bold = false, bool wrap = false);
    void heading(const std::wstring& s, float x, float y, float cap, D2D1_COLOR_F c, Align a = Align::Left, float maxW = 0, bool hud = false);    // pixel font; y: top of the capitals, cap: their height, hud: the smaller square font
    void rect(float x, float y, float w, float h, D2D1_COLOR_F c);
    void gradient(float x, float y, float w, float h, D2D1_COLOR_F mid);     // fades out at both ends
    void frame(float x, float y, float w, float h, D2D1_COLOR_F c);
    void button(int kind, float x, float y, float r, float alpha);              // 0 cross 1 circle 2 triangle 3 square
    void logo(float cx, float y, float h, float alpha, float pulse);            // the VIGIL HAWK title, centered
private:
    bool targets();
    void buildLogo();
    void loadPixelFonts();
    bool prepareRays(const Scene& s);
    void drawInstances(const std::vector<Inst>& v);
    HWND hwnd_ = nullptr;
    UINT w_ = 1, h_ = 1, lw_ = 1, lh_ = 1, samples_ = 1;      // lw_, lh_: size of the 3D scene
    ComPtr<ID3D11Device> dev_;
    ComPtr<ID3D11DeviceContext> ctx_;
    ComPtr<IDXGISwapChain1> sc_;
    ComPtr<ID3D11Texture2D> sceneMs_, scene_;       // before and after edge smoothing
    ComPtr<ID3D11RenderTargetView> back_, sceneRt_;
    ComPtr<ID3D11ShaderResourceView> sceneSrv_, boxSrv_;
    ComPtr<ID3D11DepthStencilView> depth_;
    ComPtr<ID3D11Buffer> cube_, inst_, cb_, boxes_, rtCb_;
    ComPtr<ID3D11InputLayout> layout_;
    ComPtr<ID3D11VertexShader> vs_, vsBlit_;
    ComPtr<ID3D11PixelShader> ps_, psRt_, psBlit_;
    ComPtr<ID3D11BlendState> alpha_, add_;
    ComPtr<ID3D11DepthStencilState> dsWrite_, dsRead_;
    ComPtr<ID3D11RasterizerState> cullBack_, cullFront_;
    ComPtr<ID3D11SamplerState> samp_;
    ComPtr<ID2D1Factory> d2d_;
    ComPtr<ID2D1RenderTarget> rt_;
    ComPtr<ID2D1SolidColorBrush> brush_;
    ComPtr<IDWriteFactory> dw_;
    ComPtr<IDWriteInMemoryFontFileLoader> fontLoader_;
    ComPtr<IDWriteFontCollection1> pixelFonts_;          // empty if they could not be loaded
    ComPtr<ID2D1PathGeometry> logo_;
    float logoL_ = 0, logoR_ = 1;
    std::map<int, ComPtr<IDWriteTextFormat>> fmt_;
};
