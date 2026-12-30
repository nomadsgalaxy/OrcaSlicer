#include "HiveFarmPanel.hpp"

#include <chrono>
#include <algorithm>
#include <cmath>
#include <list>
#include <mutex>
#include <thread>

#include <boost/algorithm/string.hpp>
#include <boost/log/trivial.hpp>
#include <boost/uuid/uuid_generators.hpp>
#include <boost/uuid/uuid_io.hpp>

#include <wx/dataview.h>
#include <wx/dcmemory.h>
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
#include "Widgets/DialogButtons.hpp"
#include "Widgets/Label.hpp"
#include "Widgets/TextInput.hpp"
#include "Widgets/WebView.hpp"
#include "slic3r/Utils/NetworkAgent.hpp"
#include "libslic3r/PresetBundle.hpp"
#include "libslic3r_version.h"

using nlohmann::json;

namespace Slic3r { namespace GUI {

// Not "OrcaSlicer/Auth": an official OrcaSlicer on the same computer keeps its own sign-in there.
static const wxString SECRET_SERVICE = "OrcaSlicer Hive/Farm";
static const char* const ADDRESS_KEY = "hive_farm_address";

// ---- background work ----

static std::mutex s_main_mutex; // between "is it closing?" and handing work to the main thread

struct FarmThread
{
    std::thread                        thread;
    std::shared_ptr<std::atomic<bool>> done = std::make_shared<std::atomic<bool>>(false);
};
// Main thread only. Never destroyed, because an exit without hive_shutdown() would abort on a thread that still runs.
static std::list<FarmThread>& s_workers = *new std::list<FarmThread>;

static void start_worker(std::function<void()> work)
{
    s_workers.remove_if([](FarmThread& w) {
        if (!*w.done)
            return false;
        w.thread.join();
        return true;
    });
    FarmThread w;
    w.thread = std::thread([work = std::move(work), done = w.done]() {
        try {
            work();
        } catch (const std::exception& e) {
            BOOST_LOG_TRIVIAL(error) << "Hive farm: background work failed: " << e.what();
        }
        *done = true;
    });
    s_workers.push_back(std::move(w));
}

bool hive_on_main_thread(std::function<void()> what)
{
    std::lock_guard<std::mutex> lock(s_main_mutex);
    if (Hive::closing() || wxTheApp == nullptr)
        return false;
    wxGetApp().CallAfter(std::move(what));
    return true;
}

void hive_shutdown()
{
    {
        std::lock_guard<std::mutex> lock(s_main_mutex);
        Hive::close_requests(true);
    }
    for (FarmThread& w : s_workers)
        w.thread.join();
    s_workers.clear();
    if (wxGetApp().is_recreating_gui()) // only the language changes
        Hive::close_requests(false);
}

// Runs `work` on a thread and `then` with its result on the main thread, unless the window is gone by then.
// When `work` fails, `then` gets an empty result, which reads as "no answer".
template<class Work, class Then> static void in_background(std::shared_ptr<bool> alive, Work work, Then then)
{
    start_worker([alive, work = std::move(work), then = std::move(then)]() {
        decltype(work()) result{};
        try {
            result = work();
        } catch (const std::exception& e) {
            BOOST_LOG_TRIVIAL(error) << "Hive farm: background work failed: " << e.what();
        }
        hive_on_main_thread([alive, then, result = std::move(result)]() {
            if (*alive)
                then(result);
        });
    });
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
    // A frame inside the page can reach the "wx" handler on Linux, but only the page itself gets this word. The view keeps it as its name.
    const std::string word = to_string(boost::uuids::random_generator()());
    view->SetName(from_u8(word));
    view->AddUserScript(from_u8("if (window.top === window) window._prusaSlicer = { postMessage: function(m) { window.wx.postMessage('" + word +
                                "' + (typeof m === 'string' ? m : JSON.stringify(m))); } };"),
                        wxWEBVIEW_INJECT_AT_DOCUMENT_START);
    trust_farm_certificate(view, std::move(address));
    return view;
}

// What a page asked for, if the farm's page is the one that asks.
static json farm_message(wxWebView* view, const wxWebViewEvent& evt)
{
    if (!HiveSession::get().signed_in() || !Hive::is_farm_url(into_u8(view->GetCurrentURL()), HiveSession::get().credential().address))
        return {};
    const std::string said = into_u8(evt.GetString()), word = into_u8(view->GetName());
    if (!boost::starts_with(said, word))
        return {};
    json message = json::parse(said.substr(word.size()), nullptr, false);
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
    hive_check_unanswered_sends();
    return stored;
}

void HiveSession::sign_out(bool tell_farm)
{
    if (!signed_in())
        return;
    const Hive::Credential credential = std::exchange(m_credential, {});
    m_page_cookie.reset();
    printer_uuid.clear();
    wxSecretStore store = wxSecretStore::GetDefault();
    wxString      user;
    wxSecretValue secret;
    // Delete() says false for nothing to delete too, so look.
    const bool kept = store.IsOk() && !store.Delete(SECRET_SERVICE) && store.Load(SECRET_SERVICE, user, secret);
    if (tell_farm)
        in_background(std::make_shared<bool>(true), [credential]() { return Hive::revoke(credential); }, [kept](const Hive::Reply& reply) {
            BOOST_LOG_TRIVIAL(info) << "Hive farm: signed out, HTTP " << reply.status << (kept ? ", and the secret store keeps the old sign-in" : "");
            const bool     ended = reply.ok() || reply.status == 401 || reply.status == 404;
            HiveFarmPanel* panel = HiveFarmPanel::if_built();
            if (panel == nullptr || HiveSession::get().signed_in() || (ended && !kept))
                return;
            panel->refresh(ended ? _L("You're signed out. This computer couldn't delete the old sign-in, but it doesn't work anymore.") :
                           kept  ? _L("Signing out didn't work: this computer couldn't delete the sign-in, and the farm didn't end it. Sign in and sign out again.") :
                                   _L("You're signed out on this computer, but the farm didn't confirm it. Remove OrcaSlicer Hive from your account on the farm, so nobody can use that sign-in."));
        });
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
    struct Got { std::optional<Hive::Cookie> kept; Hive::Reply reply; };
    in_background(alive, [credential = m_credential, kept]() {
            if (kept && Hive::page_session_works(credential.address, *kept))
                return Got{kept, {}};
            return Got{{}, Hive::page_session(credential)};
        },
        [this, view, alive, credential = m_credential, done = std::move(done)](const Got& got) {
            if (credential.token != m_credential.token)
                return;
            std::optional<Hive::Cookie> cookie = got.kept;
            if (!cookie) {
                if (got.reply.status == 401)
                    return expired(credential.token), done(got.reply.error());
                if (got.reply.ok())
                    cookie = Hive::Cookie::parse_session(got.reply.body);
                if (!cookie)
                    return done(got.reply.ok() ? _u8L("The farm gave an answer OrcaSlicer doesn't know.") : got.reply.error());
                m_page_cookie = cookie;
                m_page_since  = wxGetUTCTimeMillis();
            }
            // On Linux every web view has its own cookies, so each one gets it.
            set_cookie(view, credential.address, *cookie, [alive, done](bool ok) {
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

    start_worker([this, address, stop = m_stop, alive = m_alive]() {
        try {
            sign_in_worker(address, stop, alive);
        } catch (const std::exception& e) {
            BOOST_LOG_TRIVIAL(error) << "Hive farm: the sign-in failed: " << e.what();
            hive_on_main_thread([this, stop, alive]() {
                if (*alive && !*stop)
                    end_sign_in({}, _u8L("Something went wrong while signing in. Try again."));
            });
        }
    });
}

// Runs on a thread of its own, so it touches the panel only through tell().
void HiveFarmPanel::sign_in_worker(const std::string& address, std::shared_ptr<std::atomic<bool>> stop, std::shared_ptr<bool> alive)
{
    const auto tell = [&](std::function<void()> what) {
        hive_on_main_thread([stop, alive, what = std::move(what)]() {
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
        for (int i = 0; i < interval * 4 && !*stop && !Hive::closing(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        if (*stop || Hive::closing())
            return;
        // Cancel doesn't end this one: the answer may be the key, and then it has to be revoked.
        const Hive::Reply      reply  = Hive::poll_pairing(address, pairing->device_code);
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
    const bool told = hive_on_main_thread([this, stop, alive, credential]() {
        if (*alive && !*stop)
            end_sign_in(credential, {});
        else
            start_worker([credential]() { Hive::revoke(credential); });
    });
    if (!told)
        Hive::revoke(credential);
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

// Only the farm's own presets, because those can't send past the queue. Somebody's own preset may lead straight to a printer.
static const Preset* preset_of(const Hive::Printer& printer)
{
    const PresetCollection& presets = wxGetApp().preset_bundle->printers;
    const Preset*           best    = nullptr;
    for (const Preset& p : presets) {
        if (!p.is_visible || p.is_default || !Hive::queue_only(p.config) || Hive::farm_model(p.config) != printer.model)
            continue;
        const auto* nozzle = p.config.option<ConfigOptionFloats>("nozzle_diameter");
        if (printer.nozzle > 0 && (nozzle == nullptr || nozzle->values.empty() || std::abs(nozzle->values.front() - printer.nozzle) > 0.001))
            continue;
        if (best == nullptr || p.name == presets.get_selected_preset_name())
            best = &p;
    }
    return best;
}

struct LoadedHeads
{
    wxString used;    // the preset of every head
    wxString by_hand; // what the person has to look at, or nothing
};

// Puts what is on the heads of a printer into the filament slots, once. What the person picks after that stays.
// Returns nothing when the person kept their unsaved filament changes. Then no slot changed.
static std::optional<LoadedHeads> take_over_heads(std::vector<Hive::Head> heads, const std::string& printer)
{
    PresetBundle&     bundle    = *wxGetApp().preset_bundle;
    Plater*           plater    = wxGetApp().plater();
    Sidebar&          sidebar   = plater->sidebar();
    Tab*              tab       = wxGetApp().get_tab(Preset::TYPE_FILAMENT);
    static const char UNKNOWN[] = "#CECECE"; // the color of a new slot
    if (sidebar.is_new_project_in_gcode3mf())
        return {};
    heads.resize(std::max(heads.size(), bundle.printers.get_edited_preset().config.option<ConfigOptionFloats>("nozzle_diameter")->values.size()));

    const auto best_for = [&bundle](const std::string& type) {
        const Preset* best = nullptr;
        int           rank = 0;
        for (const Preset& f : bundle.filaments)
            if (f.is_compatible && !f.is_default)
                if (const int r = Hive::filament_rank(f.name, f.config.opt_string("filament_type", 0u), type, f.is_visible); r > rank) {
                    rank = r;
                    best = &f;
                }
        return best;
    };
    const auto short_name = [&bundle](const std::string& name) {
        const Preset* p = bundle.filaments.find_preset(name);
        return from_u8(p == nullptr || p->alias.empty() ? name : p->alias);
    };

    // Work it all out first, so nothing has changed yet when the person says no.
    LoadedHeads              out;
    wxString                 numbers, checks, notes, no_color;
    const size_t             physical = std::max<size_t>(bundle.num_physical_filaments(), 1);
    std::vector<std::string> slots;
    for (size_t i = 0; i < heads.size(); ++i) {
        Hive::Head&    head   = heads[i];
        const wxString number = std::to_string(i + 1);
        const wxString where  = heads.size() == 1 ? _L("The printer") : format_wxstr(_L("Head %1%"), number);
        std::string    slot   = bundle.filament_presets[std::min({i, physical - 1, bundle.filament_presets.size() - 1})];
        const Preset*  now    = bundle.filaments.find_preset(slot);
        // A slot can't be empty, so it keeps its preset, without the color of the last printer.
        const auto by_hand = [&](const wxString& why) {
            numbers += (numbers.empty() ? "" : ", ") + number;
            notes += "\n" + why + " " + format_wxstr(_L("Its slot still has %1%. Pick what you want to print with."), short_name(slot));
            if (head.color.empty())
                head.color = UNKNOWN;
        };
        if (head.type.empty())
            by_hand(format_wxstr(_L("%1% is empty, or the farm doesn't know what's on it."), where));
        else if (now == nullptr || !now->is_compatible || !boost::iequals(now->config.opt_string("filament_type", 0u), head.type)) {
            const Preset* best = best_for(head.type);
            if (best == nullptr && (best = best_for(Hive::plainer_type(head.type))) != nullptr) {
                checks += (checks.empty() ? "" : ", ") + number;
                notes += "\n" + format_wxstr(_L("%1% has %2%. OrcaSlicer has no preset for that, so it uses %3%."), where, head.type, short_name(best->name));
            }
            if (best == nullptr)
                by_hand(format_wxstr(_L("%1% has %2%, and OrcaSlicer has no filament preset for it."), where, head.type));
            else
                slot = best->name;
        }
        if (head.color.empty())
            no_color += (no_color.empty() ? "" : ", ") + number;
        out.used += (i == 0 ? "" : ", ") + (heads.size() == 1 ? wxString() : number + ": ") + short_name(slot);
        slots.push_back(std::move(slot));
    }
    if (!no_color.empty())
        out.used += ". " + (heads.size() == 1 ? _L("The farm doesn't know its color, so the color stays.") : format_wxstr(_L("The farm doesn't know the color of head %1%, so that color stays."), no_color));

    // The filament tab holds the only copy of unsaved changes, so they have to survive in a slot or the person decides.
    PresetCollection&        filaments = bundle.filaments;
    std::vector<std::string> after     = slots;
    for (size_t i = slots.size(); i < physical && i < bundle.filament_presets.size(); ++i)
        after.push_back(bundle.filament_presets[i]);
    if (filaments.current_is_dirty() && std::find(after.begin(), after.end(), filaments.get_edited_preset().name) == after.end() && !tab->select_preset(slots.front()))
        return {};

    for (size_t i = physical; i < heads.size(); ++i)
        sidebar.add_custom_filament(wxColour(UNKNOWN)); // it keeps mixed colors behind the real ones
    auto& colors = bundle.project_config.option<ConfigOptionStrings>("filament_colour")->values;
    auto& multi  = bundle.project_config.option<ConfigOptionStrings>("filament_multi_colour")->values;
    auto& kinds  = bundle.project_config.option<ConfigOptionStrings>("filament_colour_type")->values;
    for (size_t i = 0; i < heads.size() && i < bundle.filament_presets.size(); ++i) {
        bundle.filament_presets[i] = slots[i];
        if (heads[i].color.empty())
            continue;
        if (i < colors.size()) colors[i] = heads[i].color;
        if (i < multi.size()) multi[i] = heads[i].color;
        if (i < kinds.size()) kinds[i] = "1";
    }
    // The same steps as at the end of Sidebar::sync_ams_list().
    plater->on_filament_count_change(bundle.filament_presets.size());
    for (PlaterPresetComboBox* combo : sidebar.combos_filament())
        combo->update();
    sidebar.auto_calc_flushing_volumes();
    bundle.install_slot_filaments(*wxGetApp().app_config);
    if (!filaments.current_is_dirty())
        tab->select_preset(slots.front());
    bundle.export_selections(*wxGetApp().app_config);
    plater->update_filament_colors_in_full_config();
    plater->on_config_change(bundle.full_config());
    wxGetApp().obj_list()->update_filament_colors();
    sidebar.update_dynamic_filament_list();
    // The numbers come first, because a long notification shows two lines until somebody opens it.
    if (heads.size() == 1 && !notes.empty())
        out.by_hand = from_u8(printer) + ":" + notes;
    else if (!notes.empty()) {
        out.by_hand = from_u8(printer) + ".";
        if (!numbers.empty())
            out.by_hand += " " + format_wxstr(_L("Set these heads yourself: %1%."), numbers);
        if (!checks.empty())
            out.by_hand += " " + format_wxstr(_L("Check these heads: %1%."), checks);
        out.by_hand += notes;
    }
    return out;
}

static void tell_loaded(const wxString& done, const LoadedHeads& loaded)
{
    using Level = NotificationManager::NotificationLevel;
    NotificationManager& notes = *wxGetApp().plater()->get_notification_manager();
    notes.close_notification_of_type(NotificationType::HiveFarmFilaments); // about slots that just changed again
    const bool fine = loaded.by_hand.empty();
    notes.push_notification(NotificationType::HiveFarmFilaments, fine ? Level::RegularNotificationLevel : Level::WarningNotificationLevel, into_u8(fine ? done : loaded.by_hand));
}

void HiveFarmPanel::pick_printer(const std::string& uuid)
{
    in_background(m_alive, [credential = HiveSession::get().credential()]() { return Hive::printers(credential); },
        [this, uuid, pick = ++m_picks, token = HiveSession::get().credential().token](const Hive::Reply& reply) {
            if (pick != m_picks)
                return; // another printer was picked since
            if (reply.status == 401)
                return HiveSession::get().expired(token);
            if (!reply.ok())
                return show_error(nullptr, from_u8(reply.error()));
            for (const Hive::Printer& printer : Hive::parse_printers(reply.body)) {
                if (printer.uuid != uuid)
                    continue;
                const Preset* preset = preset_of(printer);
                if (preset == nullptr)
                    return show_error(nullptr, format_wxstr(_L("This OrcaSlicer has no farm preset for %1% with a %2% mm nozzle, so nothing was changed. Ask the person who runs the farm to add it."),
                                                            printer.name, printer.nozzle));
                if (preset->name != wxGetApp().preset_bundle->printers.get_selected_preset_name() && !wxGetApp().get_tab(Preset::TYPE_PRINTER)->select_preset(preset->name))
                    return; // the person kept their unsaved changes
                HiveSession::get().printer_uuid = uuid;
                const std::optional<LoadedHeads> loaded = printer.model == "U1" ? take_over_heads(printer.heads, printer.name) : LoadedHeads{};
                wxGetApp().mainframe->select_tab(TAB_ID_PREPARE);
                if (loaded)
                    tell_loaded(format_wxstr(_L("OrcaSlicer is set up for %1%."), printer.name), *loaded);
                return;
            }
            show_error(nullptr, _L("The farm doesn't have this printer anymore. Reload the page."));
        });
}

// ---- the filaments of a farm printer ----

namespace {
class LoadFilamentsDialog : public DPIDialog
{
public:
    explicit LoadFilamentsDialog(wxWindow* parent)
        : DPIDialog(parent, wxID_ANY, _L("Load filaments from a farm printer"), wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER)
        , m_model(Hive::farm_model(wxGetApp().preset_bundle->printers.get_edited_preset().config))
    {
        m_list    = new wxDataViewListCtrl(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(780, 220)));
        m_note    = new Label(this, _L("Asking the farm…"));
        m_buttons = new DialogButtons(this, {L("Load filaments"), "Cancel"}, _L("Load filaments"));
        m_load    = m_buttons->GetButtonFromIndex(0);
        m_load->SetId(wxID_OK);
        m_load->Disable();
        auto* sizer = new wxBoxSizer(wxVERTICAL);
        sizer->Add(m_list, 1, wxEXPAND | wxALL, FromDIP(12));
        sizer->Add(m_note, 0, wxEXPAND | wxLEFT | wxRIGHT, FromDIP(12));
        sizer->Add(m_buttons, 0, wxEXPAND);
        SetSizerAndFit(sizer);
        CenterOnParent();
        m_load->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { load(); });
        m_buttons->GetCANCEL()->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { EndModal(wxID_CANCEL); });
        m_list->Bind(wxEVT_DATAVIEW_SELECTION_CHANGED, [this](wxDataViewEvent&) { show_picked(); });
        m_list->Bind(wxEVT_DATAVIEW_ITEM_ACTIVATED, [this](wxDataViewEvent&) { load(); });
        wxGetApp().UpdateDlgDarkUI(this);
        wxGetApp().UpdateDVCDarkUI(m_list);
        in_background(m_alive, [credential = HiveSession::get().credential(), model = m_model]() {
                          Hive::Reply list = Hive::printers(credential);
                          return std::make_pair(list, list.ok() ? Hive::loads(credential, model) : Hive::Reply{});
                      },
                      [this, token = HiveSession::get().credential().token](const std::pair<Hive::Reply, Hive::Reply>& replies) { fill(replies.first, replies.second, token); });
    }
    ~LoadFilamentsDialog() override { *m_alive = false; }

    const Hive::Printer& picked() const { return m_printers[size_t(m_list->GetSelectedRow())]; }

protected:
    void on_dpi_changed(const wxRect&) override { Fit(); }

private:
    void say(const wxString& text)
    {
        m_note->SetLabel(text);
        m_note->Wrap(m_list->GetSize().x);
        Fit();
    }

    static bool knows_something(const Hive::Printer& p)
    {
        return std::any_of(p.heads.begin(), p.heads.end(), [](const Hive::Head& h) { return !h.type.empty(); });
    }

    void load()
    {
        if (m_load->IsEnabled())
            EndModal(wxID_OK);
    }

    void fill(const Hive::Reply& reply, const Hive::Reply& loads, const std::string& token)
    {
        if (reply.status == 401)
            HiveSession::get().expired(token);
        if (!reply.ok())
            return say(from_u8(reply.error()));
        size_t heads = 1;
        for (Hive::Printer& p : Hive::parse_printers(reply.body))
            if (p.model == m_model) {
                heads = std::max(heads, p.heads.size());
                m_printers.push_back(std::move(p));
            } else
                ++m_others;
        std::sort(m_printers.begin(), m_printers.end(), [](const Hive::Printer& a, const Hive::Printer& b) { return a.name < b.name; });
        if (loads.ok()) // without it only the colors of some printers are missing
            Hive::add_loads(m_printers, loads.body);
        if (m_printers.empty())
            return say(format_wxstr(_L("The farm has no %1%, the model you picked in OrcaSlicer."), m_model));
        m_list->AppendTextColumn(_L("Printer"), wxDATAVIEW_CELL_INERT, FromDIP(150));
        m_list->AppendTextColumn(_L("State"), wxDATAVIEW_CELL_INERT, FromDIP(70));
        for (size_t i = 0; i < heads; ++i)
            m_list->AppendIconTextColumn(heads == 1 ? _L("Filament") : format_wxstr(_L("Head %1%"), i + 1), wxDATAVIEW_CELL_INERT, FromDIP(135));
        int first = wxNOT_FOUND;
        for (const Hive::Printer& p : m_printers) {
            wxVector<wxVariant> row;
            row.push_back(from_u8(p.name));
            row.push_back(p.offline ? _L("Offline") : _L("Online"));
            for (size_t i = 0; i < heads; ++i) {
                const Hive::Head head = i < p.heads.size() ? p.heads[i] : Hive::Head{};
                wxVariant        cell;
                cell << wxDataViewIconText(head.type.empty() ? _L("Empty or unknown") : from_u8(head.type), swatch(head.type.empty() ? std::string() : head.color));
                row.push_back(cell);
            }
            m_list->AppendItem(row);
            if (first == wxNOT_FOUND && !p.offline && knows_something(p))
                first = m_list->GetItemCount() - 1;
        }
        m_list->SelectRow(unsigned(std::max(first, 0)));
        show_picked();
    }

    wxIcon swatch(const std::string& color) const
    {
        wxBitmap bitmap(FromDIP(wxSize(14, 14)));
        {
            wxMemoryDC dc(bitmap);
            dc.SetPen(*wxGREY_PEN);
            dc.SetBrush(color.empty() ? wxBrush(*wxWHITE) : wxBrush(wxColour(color)));
            dc.DrawRectangle(wxPoint(), bitmap.GetSize());
            if (color.empty())
                dc.DrawLine(0, bitmap.GetHeight(), bitmap.GetWidth(), 0);
        }
        wxIcon icon;
        icon.CopyFromBitmap(bitmap);
        return icon;
    }

    void show_picked()
    {
        const bool some = m_list->GetSelectedRow() != wxNOT_FOUND;
        m_load->Enable(some && knows_something(picked()));
        wxString text;
        if (some && !knows_something(picked()))
            text = format_wxstr(_L("%1% is empty, or the farm doesn't know what's on it."), picked().name) + "\n";
        else if (some && picked().offline)
            text = format_wxstr(_L("%1% is offline. This is what it had when the farm last heard from it."), picked().name) + "\n";
        text += _L("This only sets the filaments here. You still pick where the print goes when you send it.");
        if (m_others > 0)
            text += "\n" + format_wxstr(_L("Printers of other models aren't in this list: %1%."), m_others);
        say(text);
    }

    std::string                m_model;
    std::vector<Hive::Printer> m_printers;
    size_t                     m_others{0};
    wxDataViewListCtrl*        m_list;
    Label*                     m_note;
    DialogButtons*             m_buttons;
    Button*                    m_load;
    std::shared_ptr<bool>      m_alive{std::make_shared<bool>(true)};
};
} // namespace

bool hive_loads_filaments()
{
    PresetBundle& bundle = *wxGetApp().preset_bundle;
    if (Hive::queue_only(bundle.printers.get_edited_preset().config))
        return true;
    // Any other printer keeps the sync it has.
    auto* agent = wxGetApp().getAgent();
    return !bundle.use_bbl_network() && (agent == nullptr || agent->get_filament_sync_mode() == FilamentSyncMode::none) && HiveSession::get().used();
}

void hive_load_filaments()
{
    if (!HiveSession::get().signed_in()) {
        wxGetApp().mainframe->select_tab(TAB_ID_FARM);
        return;
    }
    LoadFilamentsDialog dialog(wxGetApp().plater());
    if (dialog.ShowModal() != wxID_OK)
        return;
    const Hive::Printer& printer = dialog.picked();
    if (const auto loaded = take_over_heads(printer.heads, printer.name))
        tell_loaded(format_wxstr(_L("Filaments loaded from %1%. %2%"), printer.name, loaded->used), *loaded);
}

// ---- what became of a send ----

static std::set<std::string> s_told; // unanswered sends this run already warned about

void hive_tell_sent(const Hive::Send& send, bool queued, bool cancelled)
{
    using Level = NotificationManager::NotificationLevel;
    // Only a normal "it's in the queue" goes away by itself.
    const bool        normal = queued && !cancelled && !send.old;
    const std::string text   = !queued   ? Hive::unknown_text(send.name) :
                               cancelled ? (boost::format(_u8L("%1% was already in the farm's queue when you cancelled. Cancel the order on the farm if you don't want it.")) % send.name).str() :
                                           (boost::format(_u8L("%1% is in the farm's queue.")) % send.name).str();
    const std::string page   = queued ? Hive::sent_page(send.address, send.token) : send.address + Hive::PAGE_ORDERS;
    wxGetApp().plater()->get_notification_manager()->push_notification(NotificationType::CustomNotification,
        normal ? Level::RegularNotificationLevel : Level::WarningNotificationLevel, text, queued ? _u8L("Open it") : _u8L("Open Orders"), [page, send, queued](wxEvtHandler*) {
            if (!queued)
                hive_on_main_thread([send]() { // not while the notifications are being drawn
                    wxGetApp().plater()->get_notification_manager()->push_notification(NotificationType::CustomNotification, Level::WarningNotificationLevel,
                        (boost::format(_u8L("Did you find %1% in Orders? OrcaSlicer reminds you at every start until you say you looked.")) % send.name).str(),
                        _u8L("I checked Orders"), [token = send.token](wxEvtHandler*) { Hive::forget_send(token); return true; });
                });
            wxGetApp().mainframe->select_tab(TAB_ID_FARM);
            if (HiveFarmPanel* panel = HiveFarmPanel::ensure())
                panel->open(page);
            return true;
        });
    if (queued)
        Hive::forget_send(send.token);
    else
        s_told.insert(send.token);
}

void hive_check_unanswered_sends()
{
    const std::vector<Hive::Send> sends = Hive::unanswered_sends();
    if (sends.empty())
        return; // and the secret store isn't asked for the sign-in
    const Hive::Credential& farm = HiveSession::get().credential();
    for (const Hive::Send& send : sends)
        if (s_told.count(send.token) == 0 && farm.valid() && send.address == farm.address && send.user == farm.user)
            in_background(std::make_shared<bool>(true), [farm, token = send.token]() { return Hive::in_queue(farm, token); },
                          [send](bool queued) { hive_tell_sent(send, queued); });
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
