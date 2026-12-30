#include "HiveFarmPanel.hpp"

#include <chrono>
#include <algorithm>
#include <cmath>
#include <thread>

#include <boost/algorithm/string.hpp>
#include <boost/log/trivial.hpp>

#include <wx/secretstore.h>
#include <wx/sizer.h>
#include <wx/time.h>
#include <wx/webview.h>

#ifdef __linux__
#include <libsoup/soup.h>
#include <webkit2/webkit2.h>
#endif
#ifdef _WIN32
#include <WebView2.h>
#include <wrl.h>
#include <boost/nowide/convert.hpp>
#endif

#include "GUI.hpp"
#include "GUI_App.hpp"
#include "GUI_ObjectList.hpp"
#include "GUI_Utils.hpp"
#include "I18N.hpp"
#include "MainFrame.hpp"
#include "NotificationManager.hpp"
#include "format.hpp"
#include "Plater.hpp"
#include "PresetComboBoxes.hpp"
#include "Tab.hpp"
#include "Widgets/Button.hpp"
#include "Widgets/Label.hpp"
#include "Widgets/TextInput.hpp"
#include "Widgets/WebView.hpp"
#include "libslic3r/PresetBundle.hpp"
#include "libslic3r_version.h"

using nlohmann::json;

namespace Slic3r { namespace GUI {

// Not "OrcaSlicer/Auth": an official OrcaSlicer on the same computer keeps its own sign-in there.
static const wxString SECRET_SERVICE = "OrcaSlicer Hive/Farm";
static const char* const ADDRESS_KEY = "hive_farm_address";

// Runs `work` on a thread and `then` with its result on the main thread, unless the window is gone by then.
template<class Work, class Then> static void in_background(std::shared_ptr<bool> alive, Work work, Then then)
{
    std::thread([alive, work = std::move(work), then = std::move(then)]() {
        auto result = work();
        if (wxTheApp != nullptr)
            wxGetApp().CallAfter([alive, then, result = std::move(result)]() {
                if (*alive)
                    then(result);
            });
    }).detach();
}

// ---- cookies of the farm's pages ----
// After PrusaSlicer 3's WebViewPlatformUtilsLinux.cpp and WebViewPlatformUtilsWin32.cpp (Prusa Research, AGPLv3).
// The farm wants a host-only HttpOnly cookie, which no script and no wxWebView call can set.

#if defined(__linux__)
static WebKitCookieManager* cookie_manager_of(wxWebView* view)
{
    auto* native = static_cast<WebKitWebView*>(view->GetNativeBackend());
    return native ? webkit_web_context_get_cookie_manager(webkit_web_view_get_context(native)) : nullptr;
}

static void set_cookie(wxWebView* view, const std::string& address, const Hive::Cookie& cookie, std::function<void(bool)> done)
{
    WebKitCookieManager* manager = cookie_manager_of(view);
    GUri*                uri     = g_uri_parse(address.c_str(), G_URI_FLAGS_NONE, nullptr);
    if (manager == nullptr || uri == nullptr) {
        if (uri) g_uri_unref(uri);
        return done(false);
    }
    SoupCookie* c = soup_cookie_new(cookie.name.c_str(), cookie.value.c_str(), g_uri_get_host(uri), cookie.path.c_str(), -1);
    g_uri_unref(uri);
    soup_cookie_set_http_only(c, cookie.http_only);
    soup_cookie_set_secure(c, cookie.secure);
#if SOUP_CHECK_VERSION(2, 70, 0)
    if (cookie.same_site == "Strict")
        soup_cookie_set_same_site_policy(c, SOUP_SAME_SITE_POLICY_STRICT);
    else if (cookie.same_site == "Lax")
        soup_cookie_set_same_site_policy(c, SOUP_SAME_SITE_POLICY_LAX);
#endif
    webkit_cookie_manager_add_cookie(manager, c, nullptr,
        [](GObject* source, GAsyncResult* result, gpointer data) {
            std::unique_ptr<std::function<void(bool)>> done(static_cast<std::function<void(bool)>*>(data));
            (*done)(webkit_cookie_manager_add_cookie_finish(WEBKIT_COOKIE_MANAGER(source), result, nullptr));
        },
        new std::function<void(bool)>(std::move(done)));
    soup_cookie_free(c);
}

static void delete_cookies(wxWebView* view, const std::string& url)
{
    if (WebKitCookieManager* manager = cookie_manager_of(view))
        webkit_cookie_manager_get_cookies(manager, url.c_str(), nullptr,
            [](GObject* source, GAsyncResult* result, gpointer) {
                GList* cookies = webkit_cookie_manager_get_cookies_finish(WEBKIT_COOKIE_MANAGER(source), result, nullptr);
                for (GList* l = cookies; l != nullptr; l = l->next)
                    webkit_cookie_manager_delete_cookie(WEBKIT_COOKIE_MANAGER(source), static_cast<SoupCookie*>(l->data), nullptr, nullptr, nullptr);
                g_list_free_full(cookies, reinterpret_cast<GDestroyNotify>(soup_cookie_free));
            }, nullptr);
}

static void trust_farm_certificate(wxWebView* view, std::function<std::string()> address)
{
    auto* native = static_cast<WebKitWebView*>(view->GetNativeBackend());
    if (native == nullptr)
        return;
    g_signal_connect_data(native, "load-failed-with-tls-errors",
        G_CALLBACK(+[](WebKitWebView* v, char* url, GTlsCertificate* certificate, GTlsCertificateFlags, gpointer data) -> gboolean {
            const std::string farm = (*static_cast<std::function<std::string()>*>(data))();
            if (!Hive::is_farm_url(url, farm) || !Hive::may_be_self_signed(farm))
                return FALSE;
            GUri* uri = g_uri_parse(url, G_URI_FLAGS_NONE, nullptr);
            if (uri == nullptr)
                return FALSE;
            webkit_web_context_allow_tls_certificate_for_host(webkit_web_view_get_context(v), certificate, g_uri_get_host(uri));
            g_uri_unref(uri);
            webkit_web_view_load_uri(v, url);
            return TRUE;
        }),
        new std::function<std::string()>(std::move(address)), [](gpointer data, GClosure*) { delete static_cast<std::function<std::string()>*>(data); }, GConnectFlags(0));
}
#elif defined(_WIN32)
static void set_cookie(wxWebView* view, const std::string& address, const Hive::Cookie& cookie, std::function<void(bool)> done)
{
    auto* native = static_cast<ICoreWebView2*>(view->GetNativeBackend());
    if (native == nullptr) {
        // The browser behind the view is still starting.
        view->Bind(wxEVT_WEBVIEW_CREATED, [=, once = std::make_shared<bool>(false)](wxWebViewEvent& e) {
            e.Skip();
            if (!std::exchange(*once, true))
                set_cookie(view, address, cookie, done);
        });
        return;
    }
    // A URL and no domain makes it host-only, and the call ends once the store has it. The cookie manager can do neither.
    json parameters{{"name", cookie.name}, {"value", cookie.value}, {"url", address}, {"path", cookie.path}, {"httpOnly", cookie.http_only}, {"secure", cookie.secure}};
    if (cookie.same_site == "Strict" || cookie.same_site == "Lax")
        parameters["sameSite"] = cookie.same_site;
    const HRESULT hr = native->CallDevToolsProtocolMethod(L"Network.setCookie", boost::nowide::widen(parameters.dump()).c_str(),
        Microsoft::WRL::Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler>([done](HRESULT error, LPCWSTR) -> HRESULT {
            done(SUCCEEDED(error));
            return S_OK;
        }).Get());
    if (FAILED(hr))
        done(false);
}

static void delete_cookies(wxWebView* view, const std::string& url)
{
    auto* native = static_cast<ICoreWebView2*>(view->GetNativeBackend());
    if (native == nullptr)
        return;
    Microsoft::WRL::ComPtr<ICoreWebView2> keep(native);
    native->CallDevToolsProtocolMethod(L"Network.getCookies", boost::nowide::widen(json{{"urls", json::array({url})}}.dump()).c_str(),
        Microsoft::WRL::Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler>([keep](HRESULT error, LPCWSTR text) -> HRESULT {
            const json found = FAILED(error) || text == nullptr ? json() : json::parse(boost::nowide::narrow(text), nullptr, false);
            if (found.is_object() && found.contains("cookies"))
                for (const json& c : found["cookies"])
                    keep->CallDevToolsProtocolMethod(L"Network.deleteCookies",
                        boost::nowide::widen(json{{"name", c.value("name", "")}, {"domain", c.value("domain", "")}, {"path", c.value("path", "/")}}.dump()).c_str(), nullptr);
            return S_OK;
        }).Get());
}

static void trust_farm_certificate(wxWebView* view, std::function<std::string()> address)
{
    const auto watch = [address](wxWebView* v) {
        auto* native = static_cast<ICoreWebView2*>(v->GetNativeBackend());
        Microsoft::WRL::ComPtr<ICoreWebView2_14> native14;
        if (native == nullptr || FAILED(native->QueryInterface(IID_PPV_ARGS(&native14))))
            return;
        EventRegistrationToken token;
        native14->add_ServerCertificateErrorDetected(Microsoft::WRL::Callback<ICoreWebView2ServerCertificateErrorDetectedEventHandler>(
            [address](ICoreWebView2*, ICoreWebView2ServerCertificateErrorDetectedEventArgs* args) -> HRESULT {
                LPWSTR url = nullptr;
                if (SUCCEEDED(args->get_RequestUri(&url)) && url != nullptr) {
                    const std::string farm = address();
                    if (Hive::is_farm_url(boost::nowide::narrow(url), farm) && Hive::may_be_self_signed(farm))
                        args->put_Action(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW);
                    CoTaskMemFree(url);
                }
                return S_OK;
            }).Get(), &token);
    };
    // The browser behind the view is made later than the view.
    if (view->GetNativeBackend() != nullptr)
        watch(view);
    else
        view->Bind(wxEVT_WEBVIEW_CREATED, [view, watch](wxWebViewEvent& e) { watch(view); e.Skip(); });
}
#else
// shortcut: no macOS, the space has none. Its WKHTTPCookieStore can do both when it gets one.
static void set_cookie(wxWebView*, const std::string&, const Hive::Cookie&, std::function<void(bool)> done) { done(false); }
static void delete_cookies(wxWebView*, const std::string&) {}
static void trust_farm_certificate(wxWebView*, std::function<std::string()>) {}
#endif

// ---- talking with the farm's pages ----

// The farm's pages look for a slicer by this object. OrcaSlicer's web views already carry the "wx" handler behind it.
static wxWebView* create_farm_view(wxWindow* parent, std::function<std::string()> address)
{
    wxWebView* view = WebView::CreateWebView(parent, "");
    view->AddUserScript("window._prusaSlicer = { postMessage: function(m) { window.wx.postMessage(typeof m === 'string' ? m : JSON.stringify(m)); } };",
                        wxWEBVIEW_INJECT_AT_DOCUMENT_START);
    trust_farm_certificate(view, std::move(address));
    return view;
}

// What a page asked for, if the farm's page is the one that asks.
static json farm_message(wxWebView* view, const wxWebViewEvent& evt)
{
    if (!HiveSession::get().signed_in() || !Hive::is_farm_url(into_u8(view->GetCurrentURL()), HiveSession::get().credential().address))
        return {};
    json message = json::parse(into_u8(evt.GetString()), nullptr, false);
    return message.is_object() && message.contains("action") && message["action"].is_string() ? message : json();
}

static void send_config(wxWebView* view)
{
    const json config{{"clientVersion", SoftFever_VERSION}, {"colorMode", wxGetApp().dark_mode() ? "DARK" : "LIGHT"}, {"language", into_u8(wxGetApp().current_language_code())}};
    WebView::RunScript(view, from_u8("window._prusaConnect_v2.init(" + config.dump() + ")"));
}

static void open_in_browser(const json& message)
{
    if (!message.contains("url") || !message["url"].is_string())
        return;
    const std::string url = message["url"].get<std::string>();
    if (boost::istarts_with(url, "http://") || boost::istarts_with(url, "https://"))
        wxLaunchDefaultBrowser(from_u8(url));
}

// ---- the sign-in ----

HiveSession& HiveSession::get()
{
    static HiveSession session;
    return session;
}

HiveSession::HiveSession()
{
    wxSecretStore store = wxSecretStore::GetDefault();
    wxString      user;
    wxSecretValue secret;
    if (store.IsOk() && store.Load(SECRET_SERVICE, user, secret) && secret.IsOk())
        m_credential = Hive::Credential::from_json(std::string(static_cast<const char*>(secret.GetData()), secret.GetSize()));
}

bool HiveSession::used() const { return !wxGetApp().app_config->get(ADDRESS_KEY).empty(); }

bool HiveSession::sign_in(Hive::Credential credential)
{
    m_credential = std::move(credential);
    m_page_cookie.reset();
    printer_uuid.clear();
    wxGetApp().app_config->set(ADDRESS_KEY, m_credential.address);
    wxSecretStore store = wxSecretStore::GetDefault();
    const std::string text = m_credential.to_json();
    const bool stored = store.IsOk() && store.Save(SECRET_SERVICE, from_u8(m_credential.address), wxSecretValue(text.size(), text.data()));
    if (!stored)
        BOOST_LOG_TRIVIAL(warning) << "Hive farm: the system's secret store didn't take the sign-in";
    wxGetApp().mainframe->farm_sign_in_changed();
    return stored;
}

void HiveSession::sign_out(bool tell_farm)
{
    if (!signed_in())
        return;
    if (tell_farm)
        std::thread([credential = m_credential]() {
            const Hive::Reply reply = Hive::revoke(credential);
            BOOST_LOG_TRIVIAL(info) << "Hive farm: signed out, HTTP " << reply.status;
        }).detach();
    m_credential = {};
    m_page_cookie.reset();
    printer_uuid.clear();
    wxSecretStore store = wxSecretStore::GetDefault();
    if (store.IsOk())
        store.Delete(SECRET_SERVICE);
    wxGetApp().mainframe->farm_sign_in_changed();
}

void HiveSession::expired(const std::string& token)
{
    if (token != m_credential.token || !signed_in())
        return;
    sign_out(false);
    if (HiveFarmPanel* panel = HiveFarmPanel::if_built())
        panel->refresh(from_u8(Hive::error_text(401, {})));
}

void HiveSession::prepare_page(wxWebView* view, std::shared_ptr<bool> alive, bool fresh, std::function<void(std::string)> done)
{
    // The server keeps four of these at a time and gives out 30 in ten minutes, so one serves for a while.
    std::optional<Hive::Cookie> kept;
    if (!fresh && m_page_cookie && wxGetUTCTimeMillis() - m_page_since < 10 * 60 * 1000)
        kept = m_page_cookie;
    struct Got { Hive::Credential credential; std::optional<Hive::Cookie> kept; Hive::Reply reply; };
    in_background(alive, [credential = m_credential, kept]() {
            if (kept && Hive::page_session_works(credential.address, *kept))
                return Got{credential, kept, {}};
            return Got{credential, {}, Hive::page_session(credential)};
        },
        [this, view, alive, done = std::move(done)](const Got& got) {
            if (got.credential.token != m_credential.token)
                return;
            std::optional<Hive::Cookie> cookie = got.kept;
            if (!cookie) {
                if (got.reply.status == 401)
                    return expired(got.credential.token), done(got.reply.error());
                if (got.reply.ok())
                    cookie = Hive::Cookie::parse_session(got.reply.body);
                if (!cookie)
                    return done(got.reply.ok() ? _u8L("The farm gave an answer OrcaSlicer doesn't know.") : got.reply.error());
                m_page_cookie = cookie;
                m_page_since  = wxGetUTCTimeMillis();
            }
            // On Linux every web view has its own cookies, so each one gets it.
            set_cookie(view, got.credential.address, *cookie, [alive, done](bool ok) {
                if (*alive)
                    done(ok ? std::string() : _u8L("OrcaSlicer couldn't open the farm's pages. Restart OrcaSlicer and try again."));
            });
        });
}

// ---- the farm tab ----

HiveFarmPanel::HiveFarmPanel(wxWindow* parent) : wxPanel(parent), m_timer(this)
{
    const auto button = [this](const wxString& label, ButtonStyle style, std::function<void()> click) {
        auto* b = new Button(this, label);
        b->SetStyle(style, ButtonType::Window);
        b->Bind(wxEVT_BUTTON, [click = std::move(click)](wxCommandEvent&) { click(); });
        return b;
    };
    SetBackgroundColour(*wxWHITE);
    m_address = new TextInput(this, from_u8(wxGetApp().app_config->get(ADDRESS_KEY)), "", "", wxDefaultPosition, FromDIP(wxSize(280, 28)), wxTE_PROCESS_ENTER);
    m_address->GetTextCtrl()->SetHint(_L("Farm address, for example farm.local"));
    m_address->GetTextCtrl()->Bind(wxEVT_TEXT_ENTER, [this](wxCommandEvent&) { if (!m_stop) begin_sign_in(); });
    m_who      = new Label(this);
    m_sign_in  = button(_L("Sign in"), ButtonStyle::Confirm, [this] { m_stop ? end_sign_in({}, {}) : begin_sign_in(); });
    m_browser  = button(_L("Open in browser"), ButtonStyle::Regular, [this] { wxLaunchDefaultBrowser(from_u8(m_pair_page)); });
    m_printers = button(_L("Printers"), ButtonStyle::Regular, [this] { say({}); open("/printers"); });
    m_queue    = button(_L("Queue"), ButtonStyle::Regular, [this] { say({}); open(Hive::PAGE_QUEUE); });
    m_reload   = button(_L("Reload"), ButtonStyle::Regular, [this] {
        const std::string url = into_u8(m_view->GetCurrentURL());
        say({});
        open(Hive::is_farm_url(url, HiveSession::get().credential().address) ? url : "/printers");
    });
    m_sign_out = button(_L("Sign out"), ButtonStyle::Regular, [this] {
        delete_cookies(m_view, HiveSession::get().credential().address);
        HiveSession::get().sign_out(true);
        refresh(_L("You're signed out of the farm."));
    });
    m_status = new Label(this);
    m_view   = create_farm_view(this, [] { return HiveSession::get().credential().address; });

    auto* bar = new wxBoxSizer(wxHORIZONTAL);
    for (wxWindow* w : std::initializer_list<wxWindow*>{m_address, m_sign_in, m_browser, m_printers, m_queue, m_reload})
        bar->Add(w, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    bar->AddStretchSpacer();
    bar->Add(m_who, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    bar->Add(m_sign_out, 0, wxALIGN_CENTER_VERTICAL);
    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(bar, 0, wxEXPAND | wxALL, FromDIP(8));
    sizer->Add(m_status, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(8));
    sizer->Add(m_view, 1, wxEXPAND);
    SetSizer(sizer);

    m_view->Bind(wxEVT_WEBVIEW_SCRIPT_MESSAGE_RECEIVED, &HiveFarmPanel::on_message, this);
    m_view->Bind(wxEVT_WEBVIEW_NAVIGATED, [this](wxWebViewEvent& e) { m_configured = false; e.Skip(); });
    m_view->Bind(wxEVT_WEBVIEW_NEWWINDOW, [this](wxWebViewEvent& e) {
        const std::string url = into_u8(e.GetURL());
        if (Hive::is_farm_url(url, HiveSession::get().credential().address))
            m_view->LoadURL(e.GetURL());
        else
            open_in_browser(json::object({{"url", url}}));
    });
    m_view->Bind(wxEVT_WEBVIEW_ERROR, &HiveFarmPanel::on_page_error, this);
    // A page session lasts about an hour, and the farm's own pages don't ask for the next one.
    Bind(wxEVT_TIMER, [this](wxTimerEvent&) {
        if (HiveSession::get().signed_in())
            HiveSession::get().prepare_page(m_view, m_alive, true, [](std::string) {});
    });
    m_timer.Start(40 * 60 * 1000);
    refresh();
}

HiveFarmPanel::~HiveFarmPanel()
{
    *m_alive = false;
    if (m_stop)
        *m_stop = true;
}

void HiveFarmPanel::on_page_error(wxWebViewEvent& evt)
{
    // A page left before it was finished isn't a problem to report.
    if (!m_stop && !HiveSession::get().signed_in())
        return;
    if (evt.GetInt() == wxWEBVIEW_NAV_ERR_CONNECTION)
        say(from_u8(Hive::error_text(0, {})));
    else if (evt.GetInt() == wxWEBVIEW_NAV_ERR_CERTIFICATE)
        say(from_u8(Hive::untrusted_text()));
}

void HiveFarmPanel::show_code_page()
{
    // Not in m_view: a farm page that finds a slicer there waits for the slicer to sign it in.
    if (m_pair_view == nullptr) {
        m_pair_view = WebView::CreateWebView(this, "");
        trust_farm_certificate(m_pair_view, [this] { return m_pairing_address; });
        m_pair_view->Bind(wxEVT_WEBVIEW_ERROR, &HiveFarmPanel::on_page_error, this);
        m_pair_view->Bind(wxEVT_WEBVIEW_NAVIGATED, [this](wxWebViewEvent& e) { m_pair_sites.insert(into_u8(e.GetURL())); });
        m_pair_view->Bind(wxEVT_WEBVIEW_NEWWINDOW, [this](wxWebViewEvent& e) { m_pair_view->LoadURL(e.GetURL()); });
        GetSizer()->Add(m_pair_view, 1, wxEXPAND);
    }
    m_pair_view->LoadURL(from_u8(m_pair_page));
}

void HiveFarmPanel::refresh(const wxString& message)
{
    const HiveSession& session = HiveSession::get();
    const bool in = session.signed_in(), pairing = m_stop != nullptr;
    m_address->Show(!in);
    m_address->Enable(!pairing);
    m_sign_in->Show(!in);
    m_sign_in->SetLabel(pairing ? _L("Cancel") : _L("Sign in"));
    m_browser->Show(!in && !m_pair_page.empty());
    for (wxWindow* w : std::initializer_list<wxWindow*>{m_printers, m_queue, m_reload, m_who, m_sign_out})
        w->Show(in);
    m_who->SetLabel(from_u8(session.credential().user.empty() ? session.credential().address : session.credential().user + "  ·  " + session.credential().address));
    say(message.empty() && !in && !pairing ? _L("Type the farm's address, for example farm.local, and sign in to send prints to its queue and see its printers.") : message);
    m_view->Show(in);
    if (m_pair_view != nullptr)
        m_pair_view->Show(!m_pair_page.empty());
    if (in)
        open("/printers");
    Layout();
}

void HiveFarmPanel::say(const wxString& text)
{
    m_status->SetLabel(text);
    m_status->Show(!text.empty());
    Layout();
}

void HiveFarmPanel::open(const std::string& path_or_url)
{
    if (!HiveSession::get().signed_in())
        return;
    // The last call wins: the panel opens the printers when it is built, and somebody may want another page.
    m_wanted = path_or_url.front() == '/' ? HiveSession::get().credential().address + path_or_url : path_or_url;
    HiveSession::get().prepare_page(m_view, m_alive, false, [this](std::string error) {
        if (!HiveSession::get().signed_in())
            return; // it expired, and the panel says so
        if (error.empty())
            m_view->LoadURL(from_u8(m_wanted));
        else
            say(from_u8(error));
    });
}

void HiveFarmPanel::begin_sign_in()
{
    const std::string address = Hive::normalize_address(into_u8(m_address->GetTextCtrl()->GetValue()));
    if (address.empty())
        return refresh(_L("That isn't an address of a farm. It looks like farm.local or http://192.168.1.20:8080."));
    m_stop            = std::make_shared<std::atomic<bool>>(false);
    m_pairing_address = address;
    refresh(_L("Asking the farm for a code…"));

    std::thread([this, address, stop = m_stop, alive = m_alive]() {
        const auto tell = [&](std::function<void()> what) {
            if (!*stop && wxTheApp != nullptr)
                wxGetApp().CallAfter([stop, alive, what = std::move(what)]() {
                    if (*alive && !*stop)
                        what();
                });
        };
        const auto fail = [&](const std::string& error) { tell([this, error]() { end_sign_in({}, error); }); };

        const Hive::Reply                  start   = Hive::start_pairing(address);
        const std::optional<Hive::Pairing> pairing = start.ok() ? Hive::Pairing::parse(start.body) : std::nullopt;
        if (!pairing)
            return fail(start.untrusted    ? start.error() :
                        start.status == 0  ? (boost::format(_u8L("There's no answer from %1%. Check the address and that this computer is on the network.")) % address).str() :
                        start.status >= 300 && start.status < 400 ?
                                            (boost::format(_u8L("%1% sends OrcaSlicer on to another address. Type the address your browser shows for the farm.")) % address).str() :
                        start.ok() || start.status == 404 || start.status == 405 ?
                                            (boost::format(_u8L("%1% answers, but it isn't a farm OrcaSlicer can sign in to.")) % address).str() :
                                            start.error());
        tell([this, address, pairing]() {
            m_pair_page = pairing->page(address);
            show_code_page();
            refresh(format_wxstr(_L("Sign in on the page below and approve OrcaSlicer Hive. If it asks for a code, it is %1%."), pairing->user_code));
        });

        Hive::Credential credential;
        credential.address  = address;
        int        interval = pairing->interval;
        const auto end      = std::chrono::steady_clock::now() + std::chrono::seconds(pairing->expires_in + interval);
        for (;;) {
            for (int i = 0; i < interval * 4 && !*stop; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            if (*stop)
                return;
            const Hive::Reply      reply  = Hive::poll_pairing(address, pairing->device_code, *stop);
            const Hive::PollResult result = Hive::parse_poll(reply.status, reply.body, credential);
            if (result == Hive::PollResult::Approved)
                break;
            if (result == Hive::PollResult::SlowDown)
                interval += 5;
            else if (result == Hive::PollResult::Denied)
                return fail(_u8L("The sign-in was declined on the farm's page."));
            else if (result == Hive::PollResult::Refused) {
                if (!credential.token.empty())
                    Hive::revoke(credential);
                return fail(reply.ok() ? _u8L("The farm didn't allow OrcaSlicer to send prints. Ask whoever runs the farm.") : reply.error());
            }
            if (result == Hive::PollResult::Expired || std::chrono::steady_clock::now() > end)
                return fail(_u8L("The code ran out before it was approved. Sign in again for a new one."));
        }
        const Hive::Reply account = Hive::account(credential);
        const json        who     = json::parse(account.body, nullptr, false);
        // A person who cancelled here has a credential on the farm that nobody would use.
        if (*stop || !account.ok()) {
            Hive::revoke(credential);
            return fail(account.status == 404 ? _u8L("This farm doesn't take prints from slicers yet. It needs the PrusaSlicer connector module.") : account.error());
        }
        if (who.is_object() && who.contains("public_username") && who["public_username"].is_string())
            credential.user = who["public_username"].get<std::string>();
        tell([this, credential]() { end_sign_in(credential, {}); });
    }).detach();
}

void HiveFarmPanel::end_sign_in(Hive::Credential credential, const std::string& error)
{
    if (m_stop)
        *m_stop = true;
    m_stop.reset();
    m_pair_page.clear();
    if (m_pair_view != nullptr) {
        // The next person at this computer must not find this one still signed in there, or with the farm's sign-in provider.
        m_pair_sites.insert(m_pairing_address);
        for (const std::string& site : std::exchange(m_pair_sites, {}))
            if (boost::istarts_with(site, "http"))
                delete_cookies(m_pair_view, site);
        m_pair_view->LoadURL("about:blank");
    }
    wxString message = from_u8(error);
    if (credential.valid() && !HiveSession::get().sign_in(std::move(credential)))
        message = _L("You're signed in until you close OrcaSlicer. This computer has no place to keep the sign-in.");
    refresh(message);
}

void HiveFarmPanel::on_message(wxWebViewEvent& evt)
{
    const json message = farm_message(m_view, evt);
    if (message.is_null())
        return;
    const std::string action = message["action"].get<std::string>();
    if (action == "REQUEST_CONFIG") {
        const bool again = std::exchange(m_configured, true);
        HiveSession::get().prepare_page(m_view, m_alive, again, [this](std::string) { send_config(m_view); });
    } else if (action == "SELECT_PRINTER") {
        const json& from = message.contains("uuid") || !message.contains("data") ? message : message["data"];
        if (from.is_object() && from.contains("uuid") && from["uuid"].is_string())
            pick_printer(from["uuid"].get<std::string>());
    } else if (action == "REQUEST_OPEN_IN_BROWSER")
        open_in_browser(message);
}

void HiveFarmPanel::sys_color_changed()
{
    if (HiveSession::get().signed_in())
        send_config(m_view);
}

// ---- the presets of a farm printer ----

static const Preset* preset_of(const Hive::Printer& printer)
{
    const PresetCollection& presets = wxGetApp().preset_bundle->printers;
    const Preset*           best    = nullptr;
    int                     rank    = -1;
    for (const Preset& p : presets) {
        if (!p.is_visible || p.is_default || Hive::farm_model(p.config) != printer.model)
            continue;
        const auto* nozzle = p.config.option<ConfigOptionFloats>("nozzle_diameter");
        if (printer.nozzle > 0 && (nozzle == nullptr || nozzle->values.empty() || std::abs(nozzle->values.front() - printer.nozzle) > 0.001))
            continue;
        const int r = p.name == presets.get_selected_preset_name() ? 2 : boost::starts_with(p.name, "Hive farm") ? 1 : 0;
        if (r > rank) {
            rank = r;
            best = &p;
        }
    }
    return best;
}

// Puts what is on the heads of a printer into the filament slots, once. What the person picks after that stays.
static void take_over_heads(const std::vector<Hive::Head>& heads)
{
    PresetBundle& bundle = *wxGetApp().preset_bundle;
    if (std::none_of(heads.begin(), heads.end(), [](const Hive::Head& h) { return !h.type.empty(); }))
        return;
    if (bundle.filament_presets.size() < heads.size())
        bundle.set_num_filaments(unsigned(heads.size()), "#CECECE");
    auto& colors = bundle.project_config.option<ConfigOptionStrings>("filament_colour")->values;
    auto& multi  = bundle.project_config.option<ConfigOptionStrings>("filament_multi_colour")->values;
    auto& kinds  = bundle.project_config.option<ConfigOptionStrings>("filament_colour_type")->values;
    for (size_t i = 0; i < heads.size() && i < bundle.filament_presets.size(); ++i) {
        if (heads[i].type.empty())
            continue; // nothing on it, so the slot keeps what it has
        const Preset* now  = bundle.filaments.find_preset(bundle.filament_presets[i]);
        const Preset* best = nullptr;
        int           rank = 0;
        if (now == nullptr || !now->is_compatible || !boost::iequals(now->config.opt_string("filament_type", 0u), heads[i].type)) {
            for (const Preset& f : bundle.filaments)
                if (f.is_compatible && !f.is_default)
                    if (const int r = Hive::filament_rank(f.name, f.config.opt_string("filament_type", 0u), heads[i].type, f.is_visible); r > rank) {
                        rank = r;
                        best = &f;
                    }
            if (best == nullptr) {
                wxGetApp().plater()->get_notification_manager()->push_notification(
                    into_u8(format_wxstr(_L("Head %1% has %2%, and OrcaSlicer has no filament preset for it. Pick one yourself."), i + 1, heads[i].type)));
                continue;
            }
            bundle.filament_presets[i] = best->name;
        }
        if (heads[i].color.empty())
            continue;
        if (i < colors.size()) colors[i] = heads[i].color;
        if (i < multi.size()) multi[i] = heads[i].color;
        if (i < kinds.size()) kinds[i] = "1";
    }
    // The same steps as at the end of Sidebar::sync_ams_list().
    Plater*  plater  = wxGetApp().plater();
    Sidebar& sidebar = plater->sidebar();
    plater->on_filament_count_change(bundle.filament_presets.size());
    for (PlaterPresetComboBox* combo : sidebar.combos_filament())
        combo->update();
    sidebar.auto_calc_flushing_volumes();
    bundle.install_slot_filaments(*wxGetApp().app_config);
    wxGetApp().get_tab(Preset::TYPE_FILAMENT)->select_preset(bundle.filament_presets[0]);
    bundle.export_selections(*wxGetApp().app_config);
    plater->update_filament_colors_in_full_config();
    wxGetApp().obj_list()->update_filament_colors();
    sidebar.update_dynamic_filament_list();
}

void HiveFarmPanel::pick_printer(const std::string& uuid)
{
    in_background(m_alive, [credential = HiveSession::get().credential()]() { return std::make_pair(credential.token, Hive::printers(credential)); },
        [uuid](const std::pair<std::string, Hive::Reply>& got) {
            const auto& [token, reply] = got;
            if (reply.status == 401)
                return HiveSession::get().expired(token);
            if (!reply.ok())
                return show_error(nullptr, from_u8(reply.error()));
            for (const Hive::Printer& printer : Hive::parse_printers(reply.body)) {
                if (printer.uuid != uuid)
                    continue;
                const Preset* preset = preset_of(printer);
                if (preset == nullptr)
                    return show_error(nullptr, format_wxstr(_L("OrcaSlicer has no printer preset for %1% with a %2% mm nozzle. Add it in the printer list first, then pick the printer again."),
                                                            printer.name, printer.nozzle));
                if (preset->name != wxGetApp().preset_bundle->printers.get_selected_preset_name() && !wxGetApp().get_tab(Preset::TYPE_PRINTER)->select_preset(preset->name))
                    return; // the person kept their unsaved changes
                HiveSession::get().printer_uuid = uuid;
                if (printer.model == "U1")
                    take_over_heads(printer.heads);
                wxGetApp().mainframe->select_tab(TAB_ID_PREPARE);
                wxGetApp().plater()->get_notification_manager()->push_notification(into_u8(format_wxstr(_L("OrcaSlicer is set up for %1%."), printer.name)));
                return;
            }
            show_error(nullptr, _L("The farm doesn't have this printer anymore. Reload the page."));
        });
}

// ---- the send window ----

namespace {
class SendWindow : public DPIDialog
{
public:
    SendWindow(wxWindow* parent, const json& request)
        : DPIDialog(parent, wxID_ANY, _L("Send to the farm"), wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER), m_request(request)
    {
        m_status = new Label(this, _L("Opening the farm…"));
        m_view   = create_farm_view(this, [] { return HiveSession::get().credential().address; });
        auto* sizer = new wxBoxSizer(wxVERTICAL);
        sizer->Add(m_status, 0, wxEXPAND | wxALL, FromDIP(12));
        sizer->Add(m_view, 1, wxEXPAND);
        SetSizer(sizer);
        SetSize(FromDIP(wxSize(900, 720)));
        CenterOnParent();
        m_view->Bind(wxEVT_WEBVIEW_SCRIPT_MESSAGE_RECEIVED, &SendWindow::on_message, this);
        m_view->Bind(wxEVT_WEBVIEW_NAVIGATED, [this](wxWebViewEvent& e) { m_configured = false; e.Skip(); });
        m_view->Bind(wxEVT_WEBVIEW_NEWWINDOW, [](wxWebViewEvent& e) { open_in_browser(json::object({{"url", into_u8(e.GetURL())}})); });
        m_view->Bind(wxEVT_WEBVIEW_ERROR, [this](wxWebViewEvent& e) {
            if (e.GetInt() == wxWEBVIEW_NAV_ERR_CONNECTION)
                say(Hive::error_text(0, {}));
            else if (e.GetInt() == wxWEBVIEW_NAV_ERR_CERTIFICATE)
                say(Hive::untrusted_text());
        });
        HiveSession::get().prepare_page(m_view, m_alive, false, [this](std::string error) {
            if (!error.empty())
                return say(error);
            m_status->Hide();
            Layout();
            m_view->LoadURL(from_u8(HiveSession::get().credential().address + Hive::PAGE_SELECT_PRINTER));
        });
        wxGetApp().UpdateDlgDarkUI(this);
    }
    ~SendWindow() override { *m_alive = false; }

    std::optional<json> answer;

protected:
    void on_dpi_changed(const wxRect&) override { Layout(); }

private:
    void say(const std::string& text)
    {
        m_status->SetLabel(from_u8(text));
        m_status->Show();
        Layout();
    }

    void close(int code)
    {
        // Not from inside the web view's own event.
        CallAfter([this, code] { if (IsModal()) EndModal(code); });
    }

    void on_message(wxWebViewEvent& evt)
    {
        const json message = farm_message(m_view, evt);
        if (message.is_null() || answer)
            return;
        const std::string action = message["action"].get<std::string>();
        if (action == "WEBAPP_READY")
            WebView::RunScript(m_view, from_u8("window._prusaConnect_v2.requestCompatiblePrinter(" + m_request.dump(-1, ' ', false, json::error_handler_t::replace) + ")"));
        else if (action == "REQUEST_CONFIG") {
            const bool again = std::exchange(m_configured, true);
            HiveSession::get().prepare_page(m_view, m_alive, again, [this](std::string error) { error.empty() ? send_config(m_view) : say(error); });
        } else if (action == "PRINT") {
            answer = message;
            close(wxID_OK);
        } else if (action == "CLOSE_DIALOG")
            close(wxID_CANCEL);
        else if (action == "REQUEST_OPEN_IN_BROWSER")
            open_in_browser(message);
    }

    json                  m_request;
    Label*                m_status;
    wxWebView*            m_view;
    bool                  m_configured{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};
} // namespace

std::optional<json> hive_send_window(wxWindow* parent, const json& request)
{
    SendWindow window(parent, request);
    window.ShowModal();
    return window.answer;
}

}} // namespace Slic3r::GUI
