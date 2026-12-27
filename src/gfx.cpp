#include "gfx.h"
#include <d3dcompiler.h>
#include <algorithm>
#include <cmath>
using namespace DirectX;

static const char* HLSL = R"(
cbuffer C : register(b0) { row_major float4x4 VP; float4 Eye; float4 Fog; float4 P; };   // P: time, brightness, scanlines, output height
struct VI { float3 p:POSITION; float3 n:NORMAL; float2 uv:TEXCOORD; float4 a:WA; float4 b:WB; float4 c:WC; float4 d:WD; float4 col:COLOR; float4 prm:PARAM; };
struct VO { float4 pos:SV_Position; centroid float3 w:W; centroid float3 n:NORMAL; centroid float2 uv:TEXCOORD; float4 col:COLOR; float4 prm:PARAM; };
VO vs(VI i) {
    VO o;
    o.w = i.p.x*i.a.xyz + i.p.y*i.b.xyz + i.p.z*i.c.xyz + i.d.xyz;
    o.n = i.n.x*i.a.xyz/dot(i.a.xyz,i.a.xyz) + i.n.y*i.b.xyz/dot(i.b.xyz,i.b.xyz) + i.n.z*i.c.xyz/dot(i.c.xyz,i.c.xyz);
    o.pos = mul(float4(o.w,1), VP); o.uv = i.uv; o.col = i.col; o.prm = i.prm;
    return o;
}
float3 sky(float3 r) {
    float3 c = lerp(float3(.01,.03,.10), float3(.42,.60,.95), smoothstep(-.3,1,r.y));
    return c*.6 + pow(saturate(.5+.5*sin(r.x*5+r.y*3+P.x*.4)),8)*.55;
}
#ifdef RT
// Ray tracing: every object is a box, so rays are tested against the real shapes. No special hardware needed.
struct Box { float4 c, ax, ay, az, col, prm; };             // centre; unit axes with half sizes in w
StructuredBuffer<Box> B : register(t1);
cbuffer R : register(b1) { float4 G; float4 G2; float4 Lp[16]; float4 Lc[16]; }     // G: boxes, grid width (0 = no grid), cell size, top of the tallest tower. G2.x: lights
struct Hit { float t; int id; float3 n; float edge; };
bool box(int id, float3 o, float3 d, inout Hit h) {
    Box b = B[id];
    float3 q = o - b.c.xyz, s = float3(b.ax.w, b.ay.w, b.az.w);
    float3 O = float3(dot(q,b.ax.xyz), dot(q,b.ay.xyz), dot(q,b.az.xyz)), D = float3(dot(d,b.ax.xyz), dot(d,b.ay.xyz), dot(d,b.az.xyz));
    D = float3(abs(D.x) < 1e-5 ? 1e-5 : D.x, abs(D.y) < 1e-5 ? 1e-5 : D.y, abs(D.z) < 1e-5 ? 1e-5 : D.z);
    float3 m = 1/D, k = abs(m)*s, a = -m*O - k, e = -m*O + k;
    float tn = max(max(a.x,a.y),a.z), tf = min(min(e.x,e.y),e.z);
    if (tn < 0 || tn > tf || tn >= h.t) return false;
    float3 on = a.x >= a.y && a.x >= a.z ? float3(1,0,0) : a.y >= a.z ? float3(0,1,0) : float3(0,0,1);
    float3 l = -sign(D)*on, p = abs(O + D*tn)/s*(1-on);
    h.t = tn; h.id = id; h.n = l.x*b.ax.xyz + l.y*b.ay.xyz + l.z*b.az.xyz;
    h.edge = pow(saturate(max(max(p.x,p.y),p.z)), 14);
    return true;
}
Hit trace(float3 o, float3 d, float far, bool any) {
    Hit h; h.t = far; h.id = -1; h.n = 0; h.edge = 0;
    if (G.y > 0) {          // towers stand on a grid: walk it cell by cell instead of testing all of them
        int N = (int)G.y;
        float2 p = o.xz/G.z + G.y*.5, dd = d.xz/G.z;
        dd = float2(abs(dd.x) < 1e-5 ? 1e-5 : dd.x, abs(dd.y) < 1e-5 ? 1e-5 : dd.y);
        int2 c = (int2)floor(p), st = dd > 0 ? 1 : -1;
        float2 nx = (float2(c) + (dd > 0 ? 1 : 0) - p)/dd, dt = abs(1/dd);
        [loop] for (int i = 0; i < 40; i++) {
            if (c.x < 0 || c.y < 0 || c.x >= N || c.y >= N) break;
            if (box(c.x + c.y*N, o, d, h)) break;
            float t = min(nx.x, nx.y);
            if (t > far || (d.y > 0 && o.y + d.y*t > G.w)) break;
            if (nx.x < nx.y) { c.x += st.x; nx.x += dt.x; } else { c.y += st.y; nx.y += dt.y; }
        }
    } else {
        [loop] for (int i = 0; i < (int)G.x; i++) if (box(i, o, d, h) && any) break;
    }
    return h;
}
#endif
float4 ps(VO i, bool front : SV_IsFrontFace) : SV_Target {
    float3 v = normalize(Eye.xyz - i.w);
    float fog = exp(-Fog.w * distance(Eye.xyz, i.w));
    if (i.prm.z > .5) {
        float d = length(i.uv*2-1);
        float g = pow(saturate(1-d),3) + 1.5*pow(saturate(1-d*3.5),2);
        return float4(i.col.rgb*g*i.col.a*lerp(.35,1,fog), 0);
    }
    float3 n = normalize(i.n) * (front ? 1 : -1);
    float nv = saturate(dot(n,v));
    float fres = pow(1-nv, 3);
    float2 e = abs(i.uv*2-1);
    float edge = pow(saturate(max(e.x,e.y)), 14);     // clamped: smoothing can sample just outside a face
    float dif = saturate(dot(n, normalize(float3(.35,.8,-.45))));
    float3 r = reflect(-v,n), refl = sky(r), lit = 0;
    float mirror = .18 + .7*fres, extra = 0;
#ifdef RT
    float3 o = i.w + n*.004;
    if (dif > 0) {          // four rays towards a wide light give the shadows a soft edge
        float open = 0;
        for (int k = 0; k < 4; k++) {
            float3 l = normalize(float3(.35,.8,-.45) + float3((k&1)*.09-.045, 0, (k>>1)*.09-.045));
            open += trace(o, l, 60, true).id < 0 ? .25 : 0;
        }
        dif *= lerp(.12, 1, open);
    }
    Hit h = trace(o, r, 60, false);
    if (h.id >= 0) {
        Box b = B[h.id];
        float d2 = saturate(dot(h.n, normalize(float3(.35,.8,-.45)))), f2 = pow(1-saturate(-dot(h.n,r)), 3);
        float3 s = b.col.rgb*(.3 + .8*d2) + sky(reflect(r,h.n))*(.18+.7*f2) + b.col.rgb*h.edge*.6 + b.col.rgb*b.prm.x*(.6+.6*f2);
        refl = lerp(Fog.rgb, s, exp(-Fog.w*h.t));
    }
    mirror = .34 + .62*fres;
    for (int j = 0; j < (int)G2.x; j++) {       // the moving lights shine on things, cast shadows and show up in reflections
        float3 to = Lp[j].xyz - i.w;
        float far = length(to), att = saturate(1 - far/Lp[j].w), nl = saturate(dot(n, to/far));
        att *= att*nl;
        if (att > .004 && trace(o, to/far, far, true).id < 0) lit += Lc[j].rgb*att;
        float t = dot(to, r);
        if (t > 0 && t < h.t) { float3 g = r*t - to; refl += Lc[j].rgb*exp(-dot(g,g)*70)*1.6; }
    }
    lit *= .12 + i.col.rgb*1.7;
    extra = saturate(dot(refl*mirror, .33))*.5;
#endif
    float3 c = i.col.rgb*(.22 + .75*dif) + lit + refl*mirror + i.col.rgb*edge*.55 + i.col.rgb*i.prm.x*(.6+.6*fres);
    c = lerp(Fog.rgb, c, fog);
    return float4(c, saturate(i.prm.y + fres*.5 + edge*.25 + extra));
}
struct BO { float4 pos:SV_Position; float2 uv:TEXCOORD; };
BO vsBlit(uint id : SV_VertexID) { BO o; o.uv = float2((id<<1)&2, id&2); o.pos = float4(o.uv*float2(2,-2)+float2(-1,1),0,1); return o; }
Texture2D T : register(t0); SamplerState S : register(s0);
float4 psBlit(BO i) : SV_Target {
    float3 c = T.Sample(S, i.uv).rgb;
    float2 q = i.uv-.5;
    for (int k = 1; k <= 4; k++) c += (T.Sample(S, i.uv + float2(.0007*k,0)).rgb + T.Sample(S, i.uv - float2(.0007*k,0)).rgb)*.03;      // soft TV glow
    c *= 1 - .75*dot(q,q);
    if (P.z > .5) c *= .86 + .14*cos(i.uv.y*448*6.2831853);
    c += (frac(sin(dot(i.pos.xy, float2(12.99,78.23)))*43758.5)-.5)/255;     // hides banding in the dark fog
    return float4(c*P.y, 1);
}
)";
struct Vtx { XMFLOAT3 p, n; XMFLOAT2 uv; };
struct Consts { XMFLOAT4X4 vp; XMFLOAT4 eye, fog, p; };
static const UINT MAXI = 1024, MAXBOX = 512, MAXLIGHT = 16;
struct RtBox { XMFLOAT4 c, ax, ay, az, color, prm; };
struct RtConsts { XMFLOAT4 g, g2, pos[MAXLIGHT], color[MAXLIGHT]; };

void Scene::orb(XMVECTOR pos, float size, XMFLOAT4 color) {
    XMVECTOR f = XMVector3Normalize(at - eye), r = XMVector3Normalize(XMVector3Cross(XMVectorSet(0, 1, 0, 0), f)), u = XMVector3Cross(f, r);
    Inst i;
    XMMATRIX m(r * size, u * size, f * 0.001f, XMVectorSetW(pos, 1));
    XMStoreFloat4x4(&i.w, m);
    i.color = color; i.prm = {0, 1, 1, 0};
    orbs.push_back(i);
}

void Scene::light(XMVECTOR pos, float reach, XMFLOAT4 color) {
    XMFLOAT4 p; XMStoreFloat4(&p, XMVectorSetW(pos, reach));
    lights.push_back({p, {color.x * color.w, color.y * color.w, color.z * color.w, 1}});
}

bool Gfx::init(HWND h) {
    hwnd_ = h;
    HRESULT hr = E_FAIL;
    bool gpu = true;
    for (auto t : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP}) {
        hr = D3D11CreateDevice(nullptr, t, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0, D3D11_SDK_VERSION, &dev_, nullptr, &ctx_);
        gpu = t == D3D_DRIVER_TYPE_HARDWARE;
        if (SUCCEEDED(hr)) break;
    }
    if (FAILED(hr)) return false;
    ComPtr<IDXGIDevice> dx; ComPtr<IDXGIAdapter> ad; ComPtr<IDXGIFactory2> fac;
    dev_.As(&dx); dx->GetAdapter(&ad); ad->GetParent(IID_PPV_ARGS(&fac));
    DXGI_SWAP_CHAIN_DESC1 sd{};
    sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    if (FAILED(fac->CreateSwapChainForHwnd(dev_.Get(), h, &sd, nullptr, nullptr, &sc_))) return false;
    fac->MakeWindowAssociation(h, DXGI_MWA_NO_ALT_ENTER);

    auto comp = [](const char* fn, const char* target, bool rt = false) {
        const D3D_SHADER_MACRO def[] = {{"RT", "1"}, {nullptr, nullptr}};
        ComPtr<ID3DBlob> b, e;
        if (FAILED(D3DCompile(HLSL, strlen(HLSL), nullptr, rt ? def : nullptr, nullptr, fn, target, D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &b, &e)) && e) OutputDebugStringA((char*)e->GetBufferPointer());
        return b;
    };
    auto a = comp("vs", "vs_4_0"), b = comp("ps", "ps_4_0"), c = comp("vsBlit", "vs_4_0"), d = comp("psBlit", "ps_4_0");
    if (!a || !b || !c || !d) return false;
    dev_->CreateVertexShader(a->GetBufferPointer(), a->GetBufferSize(), nullptr, &vs_);
    dev_->CreatePixelShader(b->GetBufferPointer(), b->GetBufferSize(), nullptr, &ps_);
    dev_->CreateVertexShader(c->GetBufferPointer(), c->GetBufferSize(), nullptr, &vsBlit_);
    dev_->CreatePixelShader(d->GetBufferPointer(), d->GetBufferSize(), nullptr, &psBlit_);
    // Ray tracing needs a real graphics card with Direct3D 11 features. Without one the plain shader is used.
    if (gpu && dev_->GetFeatureLevel() >= D3D_FEATURE_LEVEL_11_0) if (auto r = comp("ps", "ps_5_0", true)) {
        D3D11_BUFFER_DESC q{MAXBOX * sizeof(RtBox), D3D11_USAGE_DYNAMIC, D3D11_BIND_SHADER_RESOURCE, D3D11_CPU_ACCESS_WRITE, D3D11_RESOURCE_MISC_BUFFER_STRUCTURED, sizeof(RtBox)};
        D3D11_BUFFER_DESC k{sizeof(RtConsts), D3D11_USAGE_DYNAMIC, D3D11_BIND_CONSTANT_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0};
        if (SUCCEEDED(dev_->CreateBuffer(&q, nullptr, &boxes_)) && SUCCEEDED(dev_->CreateBuffer(&k, nullptr, &rtCb_)) && SUCCEEDED(dev_->CreateShaderResourceView(boxes_.Get(), nullptr, &boxSrv_)))
            dev_->CreatePixelShader(r->GetBufferPointer(), r->GetBufferSize(), nullptr, &psRt_);
    }
    std::vector<D3D11_INPUT_ELEMENT_DESC> el = {
        {"POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0},
        {"NORMAL", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 12, D3D11_INPUT_PER_VERTEX_DATA, 0},
        {"TEXCOORD", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 24, D3D11_INPUT_PER_VERTEX_DATA, 0}};
    UINT off = 0;
    for (auto n : {"WA", "WB", "WC", "WD", "COLOR", "PARAM"}) { el.push_back({n, 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 1, off, D3D11_INPUT_PER_INSTANCE_DATA, 1}); off += 16; }
    if (FAILED(dev_->CreateInputLayout(el.data(), (UINT)el.size(), a->GetBufferPointer(), a->GetBufferSize(), &layout_))) return false;

    std::vector<Vtx> v;
    for (int ax = 0; ax < 3; ax++) for (int s = -1; s <= 1; s += 2) {
        float n[3]{}, u[3]{}, w[3]{};
        n[ax] = (float)s; u[(ax + 1) % 3] = 1; w[(ax + 2) % 3] = (float)s;
        auto pt = [&](float x, float y) {
            v.push_back({{(n[0] + u[0] * x + w[0] * y) / 2, (n[1] + u[1] * x + w[1] * y) / 2, (n[2] + u[2] * x + w[2] * y) / 2}, {n[0], n[1], n[2]}, {x / 2 + .5f, y / 2 + .5f}});
        };
        pt(-1, -1); pt(1, -1); pt(1, 1); pt(-1, -1); pt(1, 1); pt(-1, 1);     // clockwise seen from outside, so Direct3D keeps the outer faces
    }
    D3D11_BUFFER_DESC bd{(UINT)(v.size() * sizeof(Vtx)), D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0};
    D3D11_SUBRESOURCE_DATA sr{v.data(), 0, 0};
    dev_->CreateBuffer(&bd, &sr, &cube_);
    bd = {MAXI * sizeof(Inst), D3D11_USAGE_DYNAMIC, D3D11_BIND_VERTEX_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0};
    dev_->CreateBuffer(&bd, nullptr, &inst_);
    bd = {sizeof(Consts), D3D11_USAGE_DYNAMIC, D3D11_BIND_CONSTANT_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0};
    dev_->CreateBuffer(&bd, nullptr, &cb_);

    D3D11_BLEND_DESC bl{};
    auto& t = bl.RenderTarget[0];
    t = {TRUE, D3D11_BLEND_SRC_ALPHA, D3D11_BLEND_INV_SRC_ALPHA, D3D11_BLEND_OP_ADD, D3D11_BLEND_ONE, D3D11_BLEND_ZERO, D3D11_BLEND_OP_ADD, 15};
    dev_->CreateBlendState(&bl, &alpha_);
    t.SrcBlend = t.DestBlend = D3D11_BLEND_ONE;
    dev_->CreateBlendState(&bl, &add_);
    D3D11_DEPTH_STENCIL_DESC dd{}; dd.DepthEnable = TRUE; dd.DepthFunc = D3D11_COMPARISON_LESS_EQUAL; dd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ALL;
    dev_->CreateDepthStencilState(&dd, &dsWrite_);
    dd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ZERO;
    dev_->CreateDepthStencilState(&dd, &dsRead_);
    D3D11_RASTERIZER_DESC rd{}; rd.FillMode = D3D11_FILL_SOLID; rd.CullMode = D3D11_CULL_BACK; rd.DepthClipEnable = TRUE;
    dev_->CreateRasterizerState(&rd, &cullBack_);
    rd.CullMode = D3D11_CULL_FRONT;
    dev_->CreateRasterizerState(&rd, &cullFront_);
    D3D11_SAMPLER_DESC ss{}; ss.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR; ss.AddressU = ss.AddressV = ss.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP; ss.MaxLOD = D3D11_FLOAT32_MAX;
    dev_->CreateSamplerState(&ss, &samp_);

    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, d2d_.GetAddressOf()))) return false;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)dw_.GetAddressOf()))) return false;
    buildLogo();
    loadPixelFonts();
    RECT r; GetClientRect(h, &r);
    w_ = std::max(1L, r.right); h_ = std::max(1L, r.bottom);
    return targets();
}

bool Gfx::targets() {
    ComPtr<ID3D11Texture2D> t; ComPtr<IDXGISurface> sf;
    if (FAILED(sc_->GetBuffer(0, IID_PPV_ARGS(&t)))) return false;
    dev_->CreateRenderTargetView(t.Get(), nullptr, &back_);
    t.As(&sf);
    auto p = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_IGNORE), 96, 96);
    if (FAILED(d2d_->CreateDxgiSurfaceRenderTarget(sf.Get(), p, &rt_))) return false;
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    rt_->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1), &brush_);

    lh_ = std::min(h_, 1440u);      // the window's own resolution, capped so a 4K screen doesn't overwork a small GPU
    lw_ = std::max(1u, (UINT)((unsigned long long)w_ * lh_ / h_));
    for (samples_ = 8; samples_ > 1; samples_ /= 2) {       // 8x MSAA, or the best the graphics card can do
        UINT qc = 0, qd = 0;
        dev_->CheckMultisampleQualityLevels(DXGI_FORMAT_R16G16B16A16_FLOAT, samples_, &qc);
        dev_->CheckMultisampleQualityLevels(DXGI_FORMAT_D32_FLOAT, samples_, &qd);
        if (qc && qd) break;
    }
    D3D11_TEXTURE2D_DESC d{lw_, lh_, 1, 1, DXGI_FORMAT_R16G16B16A16_FLOAT, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0};
    ComPtr<ID3D11Texture2D> z;
    if (FAILED(dev_->CreateTexture2D(&d, nullptr, &scene_))) return false;
    dev_->CreateShaderResourceView(scene_.Get(), nullptr, &sceneSrv_);
    d.SampleDesc.Count = samples_; d.BindFlags = D3D11_BIND_RENDER_TARGET;
    if (samples_ > 1 && FAILED(dev_->CreateTexture2D(&d, nullptr, &sceneMs_))) return false;
    dev_->CreateRenderTargetView(samples_ > 1 ? sceneMs_.Get() : scene_.Get(), nullptr, &sceneRt_);
    d.Format = DXGI_FORMAT_D32_FLOAT; d.BindFlags = D3D11_BIND_DEPTH_STENCIL;
    if (FAILED(dev_->CreateTexture2D(&d, nullptr, &z))) return false;
    return SUCCEEDED(dev_->CreateDepthStencilView(z.Get(), nullptr, &depth_));
}
void Gfx::resize() {
    RECT r; GetClientRect(hwnd_, &r);
    if (!sc_ || r.right < 1 || r.bottom < 1 || ((UINT)r.right == w_ && (UINT)r.bottom == h_)) return;
    w_ = r.right; h_ = r.bottom;
    brush_.Reset(); rt_.Reset(); back_.Reset(); sceneRt_.Reset(); sceneSrv_.Reset(); scene_.Reset(); sceneMs_.Reset(); depth_.Reset();
    ctx_->ClearState(); ctx_->Flush();
    sc_->ResizeBuffers(0, w_, h_, DXGI_FORMAT_UNKNOWN, 0);
    targets();
}
void Gfx::drawInstances(const std::vector<Inst>& v) {
    UINT n = (UINT)std::min<size_t>(v.size(), MAXI);
    if (!n) return;
    D3D11_MAPPED_SUBRESOURCE m;
    if (FAILED(ctx_->Map(inst_.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &m))) return;
    memcpy(m.pData, v.data(), n * sizeof(Inst));
    ctx_->Unmap(inst_.Get(), 0);
    ctx_->DrawInstanced(36, n, 0, 0);
}
// Hands the scene's boxes and lights to the ray tracing shader.
bool Gfx::prepareRays(const Scene& s) {
    if (!s.rayTracing || !psRt_) return false;
    int N = s.gridSize;
    std::vector<RtBox> v(N * N);
    float top = -1000;
    for (auto* list : {&s.solid, &s.glass}) for (auto& i : *list) {
        RtBox b{};
        const float* m = &i.w.m[0][0];
        XMFLOAT4* ax[] = {&b.ax, &b.ay, &b.az};
        for (int k = 0; k < 3; k++) { const float* r = m + k * 4; float l = std::max(1e-6f, std::sqrt(r[0] * r[0] + r[1] * r[1] + r[2] * r[2])); *ax[k] = {r[0] / l, r[1] / l, r[2] / l, l / 2}; }
        b.c = {m[12], m[13], m[14], 0}; b.color = i.color; b.prm = i.prm;
        top = std::max(top, b.c.y + b.ay.w);
        if (!N) { if (v.size() < MAXBOX) v.push_back(b); continue; }
        int x = (int)std::floor(b.c.x / s.gridCell + N * .5f), z = (int)std::floor(b.c.z / s.gridCell + N * .5f);
        if (x >= 0 && z >= 0 && x < N && z < N) v[x + z * N] = b;
    }
    if (v.size() > MAXBOX) return false;
    D3D11_MAPPED_SUBRESOURCE m;
    if (!v.empty()) {
        if (FAILED(ctx_->Map(boxes_.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &m))) return false;
        memcpy(m.pData, v.data(), v.size() * sizeof(RtBox)); ctx_->Unmap(boxes_.Get(), 0);
    }
    RtConsts c{};
    UINT n = (UINT)std::min<size_t>(s.lights.size(), MAXLIGHT);
    c.g = {(float)v.size(), (float)N, s.gridCell, top}; c.g2 = {(float)n, 0, 0, 0};
    for (UINT i = 0; i < n; i++) { c.pos[i] = s.lights[i].first; c.color[i] = s.lights[i].second; }
    if (FAILED(ctx_->Map(rtCb_.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &m))) return false;
    memcpy(m.pData, &c, sizeof c); ctx_->Unmap(rtCb_.Get(), 0);
    ctx_->PSSetShaderResources(1, 1, boxSrv_.GetAddressOf());
    ctx_->PSSetConstantBuffers(1, 1, rtCb_.GetAddressOf());
    return true;
}
void Gfx::begin(Scene& s) {
    // Nearest first, so hidden faces are skipped before any rays are traced for them.
    XMFLOAT3 eye; XMStoreFloat3(&eye, s.eye);
    auto away = [&](const Inst& i) { float x = i.w._41 - eye.x, y = i.w._42 - eye.y, z = i.w._43 - eye.z; return x * x + y * y + z * z; };
    std::sort(s.solid.begin(), s.solid.end(), [&](auto& a, auto& b) { return away(a) < away(b); });
    Consts c;
    XMStoreFloat4x4(&c.vp, XMMatrixLookAtLH(s.eye, s.at, XMVectorSet(0, 1, 0, 0)) * XMMatrixPerspectiveFovLH(s.fov, (float)w_ / h_, .1f, 200));
    XMStoreFloat4(&c.eye, s.eye);
    c.fog = {s.fog.x, s.fog.y, s.fog.z, s.fogDensity};
    c.p = {s.time, s.brightness, s.scanlines ? 1.f : 0.f, (float)h_};
    D3D11_MAPPED_SUBRESOURCE m;
    if (SUCCEEDED(ctx_->Map(cb_.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &m))) { memcpy(m.pData, &c, sizeof c); ctx_->Unmap(cb_.Get(), 0); }

    ID3D11ShaderResourceView* none = nullptr;
    ctx_->PSSetShaderResources(0, 1, &none);
    float bg[4] = {s.fog.x, s.fog.y, s.fog.z, 1};
    ctx_->ClearRenderTargetView(sceneRt_.Get(), bg);
    ctx_->ClearDepthStencilView(depth_.Get(), D3D11_CLEAR_DEPTH, 1, 0);
    ctx_->OMSetRenderTargets(1, sceneRt_.GetAddressOf(), depth_.Get());
    D3D11_VIEWPORT vp{0, 0, (float)lw_, (float)lh_, 0, 1};
    ctx_->RSSetViewports(1, &vp);
    ID3D11Buffer* vb[] = {cube_.Get(), inst_.Get()};
    UINT st[] = {sizeof(Vtx), sizeof(Inst)}, of[] = {0, 0};
    ctx_->IASetVertexBuffers(0, 2, vb, st, of);
    ctx_->IASetInputLayout(layout_.Get());
    ctx_->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ctx_->VSSetShader(vs_.Get(), nullptr, 0); ctx_->PSSetShader(prepareRays(s) ? psRt_.Get() : ps_.Get(), nullptr, 0);
    ctx_->VSSetConstantBuffers(0, 1, cb_.GetAddressOf()); ctx_->PSSetConstantBuffers(0, 1, cb_.GetAddressOf());

    ctx_->OMSetBlendState(nullptr, nullptr, ~0u); ctx_->OMSetDepthStencilState(dsWrite_.Get(), 0); ctx_->RSSetState(cullBack_.Get());
    drawInstances(s.solid);
    ctx_->OMSetBlendState(alpha_.Get(), nullptr, ~0u); ctx_->OMSetDepthStencilState(dsRead_.Get(), 0);
    ctx_->RSSetState(cullFront_.Get()); drawInstances(s.glass);
    ctx_->RSSetState(cullBack_.Get()); drawInstances(s.glass);
    ctx_->OMSetBlendState(add_.Get(), nullptr, ~0u);
    drawInstances(s.orbs);

    ctx_->OMSetRenderTargets(1, back_.GetAddressOf(), nullptr);
    if (samples_ > 1) ctx_->ResolveSubresource(scene_.Get(), 0, sceneMs_.Get(), 0, DXGI_FORMAT_R16G16B16A16_FLOAT);
    vp.Width = (float)w_; vp.Height = (float)h_;
    ctx_->RSSetViewports(1, &vp);
    ctx_->OMSetBlendState(nullptr, nullptr, ~0u);
    ctx_->IASetInputLayout(nullptr);
    ctx_->VSSetShader(vsBlit_.Get(), nullptr, 0); ctx_->PSSetShader(psBlit_.Get(), nullptr, 0);
    ctx_->PSSetShaderResources(0, 1, sceneSrv_.GetAddressOf()); ctx_->PSSetSamplers(0, 1, samp_.GetAddressOf());
    ctx_->Draw(3, 0);

    rt_->BeginDraw();
    rt_->SetTransform(D2D1::Matrix3x2F::Scale(h_ / 720.f, h_ / 720.f));
}
void Gfx::end(UINT interval) {
    rt_->EndDraw();
    if (sc_->Present(interval, 0) == DXGI_STATUS_OCCLUDED) Sleep(50);
}

void Gfx::text(const std::wstring& s, float x, float y, float size, D2D1_COLOR_F c, Align a, float maxW, bool bold, bool wrap) {
    if (s.empty() || c.a <= .003f) return;
    auto& f = fmt_[(int)(size * 4) * 2 + bold];
    if (!f) {
        dw_->CreateTextFormat(L"Bahnschrift", nullptr, bold ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, L"en-us", &f);
        if (!f) return;
    }
    ComPtr<IDWriteTextLayout> l;
    float w = maxW > 0 ? maxW : 4000;
    if (FAILED(dw_->CreateTextLayout(s.data(), (UINT32)s.size(), f.Get(), w, 4000, &l))) return;
    if (!wrap) {
        l->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (maxW > 0) {
            ComPtr<IDWriteInlineObject> dots; dw_->CreateEllipsisTrimmingSign(f.Get(), &dots);
            DWRITE_TRIMMING t{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
            l->SetTrimming(&t, dots.Get());
        }
    } else l->SetWordWrapping(DWRITE_WORD_WRAPPING_EMERGENCY_BREAK);
    l->SetTextAlignment(a == Align::Left ? DWRITE_TEXT_ALIGNMENT_LEADING : a == Align::Center ? DWRITE_TEXT_ALIGNMENT_CENTER : DWRITE_TEXT_ALIGNMENT_TRAILING);
    float ox = a == Align::Left ? x : a == Align::Center ? x - w / 2 : x - w;
    brush_->SetColor(D2D1::ColorF(0, 0, 0, c.a * .75f));
    rt_->DrawTextLayout({ox + 1.6f, y + 1.8f}, l.Get(), brush_.Get());
    brush_->SetColor(c);
    rt_->DrawTextLayout({ox, y}, l.Get(), brush_.Get());
}
// MGS1 Codec and MGS1 HUD are stored inside the program, so nothing has to be installed.
void Gfx::loadPixelFonts() {
    ComPtr<IDWriteFactory5> f; ComPtr<IDWriteFontSetBuilder1> set; ComPtr<IDWriteFontSet> fonts;
    if (FAILED(dw_.As(&f)) || FAILED(f->CreateInMemoryFontFileLoader(&fontLoader_)) || FAILED(f->RegisterFontFileLoader(fontLoader_.Get()))) return;
    if (FAILED(f->CreateFontSetBuilder(&set))) return;
    for (int id : {1, 2}) {
        HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
        HGLOBAL m = r ? LoadResource(nullptr, r) : nullptr;
        ComPtr<IDWriteFontFile> file;
        if (!m || FAILED(fontLoader_->CreateInMemoryFontFileReference(f.Get(), LockResource(m), SizeofResource(nullptr, r), nullptr, &file)) || FAILED(set->AddFontFile(file.Get()))) return;
    }
    if (FAILED(set->CreateFontSet(&fonts))) return;
    f->CreateFontCollectionFromFontSet(fonts.Get(), &pixelFonts_);
}
// Drawn in real pixels at a whole multiple of the font's own pixels, so every block stays square and sharp.
void Gfx::heading(const std::wstring& s, float x, float y, float cap, D2D1_COLOR_F c, Align a, float maxW, bool hud) {
    if (s.empty() || c.a <= .003f) return;
    if (!pixelFonts_) { text(s, x, y - cap * .35f, cap * 1.45f, c, a, maxW, true); return; }
    float px = h_ / 720.f, rows = hud ? 5.f : 6.f;       // height of the capitals in font pixels; the em is 16
    ComPtr<IDWriteTextLayout> l;
    DWRITE_TEXT_METRICS m{};
    int k = std::max(hud ? 2 : 1, (int)std::lround(cap * px / rows));     // the small font is unreadable at its bare size
    for (;; k--) {
        ComPtr<IDWriteTextFormat> f;
        if (FAILED(dw_->CreateTextFormat(hud ? L"MGS1 HUD" : L"MGS1 Codec", pixelFonts_.Get(), DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.f * k, L"en-us", &f))) return;
        f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (FAILED(dw_->CreateTextLayout(s.data(), (UINT32)s.size(), f.Get(), 20000, 4000, l.ReleaseAndGetAddressOf())) || FAILED(l->GetMetrics(&m))) return;
        if (k == 1 || maxW <= 0 || m.width <= maxW * px) break;
    }
    DWRITE_LINE_METRICS line{}; UINT32 n = 0;
    l->GetLineMetrics(&line, 1, &n);
    float ox = std::round(x * px - (a == Align::Left ? 0 : a == Align::Center ? m.width / 2 : m.width)), oy = std::round(y * px + (cap * px - rows * k) / 2) + rows * k - line.baseline;
    D2D1_MATRIX_3X2_F old; rt_->GetTransform(&old);
    rt_->SetTransform(D2D1::Matrix3x2F::Identity());
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_ALIASED);
    float sh = std::max(1.f, std::round(k * .5f));
    brush_->SetColor(D2D1::ColorF(0, 0, 0, c.a * .75f));
    rt_->DrawTextLayout({ox + sh, oy + sh}, l.Get(), brush_.Get());
    brush_->SetColor(c);
    rt_->DrawTextLayout({ox, oy}, l.Get(), brush_.Get());
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    rt_->SetTransform(old);
}
// The title is drawn from our own shapes: hollow, slanted, hard-cornered letters over a bar that runs into the last leg.
// Each letter is 100 units tall, y down.
void Gfx::buildLogo() {
    typedef std::vector<D2D1_POINT_2F> Poly;
    struct Letter { float left, right; std::vector<Poly> parts; };
    const Letter
        V{-34, 96, {{{-34, 0}, {24, 0}, {48, 66}, {72, 0}, {96, 0}, {59, 100}, {37, 100}, {9, 22}, {-20, 22}}}},
        I{0, 24, {{{0, 0}, {24, 0}, {24, 100}, {0, 100}}}},
        G{0, 92, {{{16, 0}, {92, 0}, {92, 22}, {30, 22}, {22, 30}, {22, 70}, {30, 78}, {70, 78}, {70, 62}, {44, 62}, {44, 43}, {92, 43}, {92, 100}, {16, 100}, {0, 84}, {0, 16}}}},
        L{0, 82, {{{0, 0}, {22, 0}, {22, 78}, {82, 78}, {82, 100}, {0, 100}}}},
        H{0, 92, {{{0, 0}, {22, 0}, {22, 39}, {70, 39}, {70, 0}, {92, 0}, {92, 100}, {70, 100}, {70, 61}, {22, 61}, {22, 100}, {0, 100}}}},
        A{-6, 92, {{{32, 0}, {92, 0}, {92, 100}, {70, 100}, {70, 22}, {46, 22}, {18, 100}, {-6, 100}}, {{40, 57}, {62, 57}, {62, 76}, {33, 76}}}},
        W{0, 118, {{{0, 0}, {22, 0}, {22, 70}, {30, 78}, {48, 78}, {48, 18}, {70, 18}, {70, 78}, {88, 78}, {96, 70}, {96, 0}, {118, 0}, {118, 84}, {102, 100}, {16, 100}, {0, 84}}}},
        K{0, 94, {{{0, 0}, {22, 0}, {22, 100}, {0, 100}}, {{30, 43}, {65, 0}, {94, 0}, {57, 49}, {118, 128}, {88, 128}, {30, 57}}}};
    const std::pair<const Letter*, float> word[] = {{&V, 14.f}, {&I, 14.f}, {&G, 14.f}, {&I, 14.f}, {&L, 52.f}, {&H, 12.f}, {&A, 14.f}, {&W, 14.f}, {&K, 0.f}};
    ComPtr<ID2D1GeometrySink> s;
    if (FAILED(d2d_->CreatePathGeometry(&logo_)) || FAILED(logo_->Open(&s))) { logo_.Reset(); return; }
    auto poly = [&](const Poly& p, float dx) {
        auto at = [&](D2D1_POINT_2F q) { return D2D1::Point2F(q.x + dx + (100 - q.y) * .2f, q.y); };
        s->BeginFigure(at(p[0]), D2D1_FIGURE_BEGIN_FILLED);
        for (size_t i = 1; i < p.size(); i++) s->AddLine(at(p[i]));
        s->EndFigure(D2D1_FIGURE_END_CLOSED);
    };
    float x = 34, last = 0;
    for (auto& [l, gap] : word) {
        float dx = l == &V ? x : x - l->left;
        for (auto& p : l->parts) poly(p, dx);
        last = dx; x = dx + l->right + gap;
    }
    poly({{40, 114}, {last + 66, 114}, {last + 77, 128}, {28, 128}}, 0);
    s->Close();
    D2D1_RECT_F b{};
    logo_->GetBounds(nullptr, &b);
    logoL_ = b.left; logoR_ = b.right;
}
void Gfx::logo(float cx, float y, float h, float al, float pulse) {
    if (!logo_ || al <= .003f) return;
    float k = h / 100;
    D2D1_MATRIX_3X2_F old; rt_->GetTransform(&old);
    rt_->SetTransform(D2D1::Matrix3x2F::Translation(-(logoL_ + logoR_) / 2, 0) * D2D1::Matrix3x2F::Scale(k, k) * D2D1::Matrix3x2F::Translation(cx, y) * *D2D1::Matrix3x2F::ReinterpretBaseType(&old));
    brush_->SetColor(D2D1::ColorF(0, .035f, .05f, .72f * al));
    rt_->FillGeometry(logo_.Get(), brush_.Get());
    for (float w : {9.f, 6.f, 3.6f}) {                  // soft glow around the tube
        brush_->SetColor(D2D1::ColorF(.1f, .75f, .72f, (.07f + .06f * pulse) * al));
        rt_->DrawGeometry(logo_.Get(), brush_.Get(), w / k);
    }
    brush_->SetColor(D2D1::ColorF(.32f + .25f * pulse, .86f + .1f * pulse, .82f + .1f * pulse, al));
    rt_->DrawGeometry(logo_.Get(), brush_.Get(), 1.35f / k);
    rt_->SetTransform(old);
}
void Gfx::rect(float x, float y, float w, float h, D2D1_COLOR_F c) { brush_->SetColor(c); rt_->FillRectangle({x, y, x + w, y + h}, brush_.Get()); }
void Gfx::frame(float x, float y, float w, float h, D2D1_COLOR_F c) { brush_->SetColor(c); rt_->DrawRectangle({x, y, x + w, y + h}, brush_.Get(), 1.2f); }
void Gfx::gradient(float x, float y, float w, float h, D2D1_COLOR_F c) {
    D2D1_COLOR_F z = c; z.a = 0;
    D2D1_GRADIENT_STOP st[] = {{0, z}, {.5f, c}, {1, z}};
    ComPtr<ID2D1GradientStopCollection> g; ComPtr<ID2D1LinearGradientBrush> b;
    if (FAILED(rt_->CreateGradientStopCollection(st, 3, &g))) return;
    if (FAILED(rt_->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties({x, y}, {x + w, y}), g.Get(), &b))) return;
    rt_->FillRectangle({x, y, x + w, y + h}, b.Get());
}
void Gfx::button(int k, float x, float y, float r, float al) {
    static const D2D1_COLOR_F C[] = {{.55f, .68f, 1, 1}, {1, .45f, .45f, 1}, {.35f, .9f, .75f, 1}, {.95f, .58f, .85f, 1}};
    brush_->SetColor(D2D1::ColorF(.08f, .09f, .14f, .9f * al));
    rt_->FillEllipse({{x, y}, r, r}, brush_.Get());
    brush_->SetColor(D2D1::ColorF(.5f, .55f, .7f, .6f * al));
    rt_->DrawEllipse({{x, y}, r, r}, brush_.Get(), 1);
    auto c = C[k]; c.a = al;
    brush_->SetColor(c);
    float q = r * .5f, t = 2;
    auto ln = [&](float a, float b, float d, float e) { rt_->DrawLine({x + a * q, y + b * q}, {x + d * q, y + e * q}, brush_.Get(), t); };
    if (k == 0) { ln(-.9f, -.9f, .9f, .9f); ln(-.9f, .9f, .9f, -.9f); }
    if (k == 1) rt_->DrawEllipse({{x, y}, q * 1.05f, q * 1.05f}, brush_.Get(), t);
    if (k == 2) { ln(0, -1.15f, 1.05f, .75f); ln(1.05f, .75f, -1.05f, .75f); ln(-1.05f, .75f, 0, -1.15f); }
    if (k == 3) rt_->DrawRectangle({x - q * .9f, y - q * .9f, x + q * .9f, y + q * .9f}, brush_.Get(), t);
}
