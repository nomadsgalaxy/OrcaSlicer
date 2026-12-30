#ifndef slic3r_GUI_HiveFarmPanel_hpp_
#define slic3r_GUI_HiveFarmPanel_hpp_

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>

#include <nlohmann/json.hpp>
#include <wx/panel.h>
#include <wx/timer.h>

#include "Lazy.hpp"
#include "slic3r/Utils/HiveFarm.hpp"

class Button;
class Label;
class TextInput;
class wxWebView;
class wxWebViewEvent;

namespace Slic3r { namespace GUI {

// The one farm this OrcaSlicer is signed in to. Use it on the main thread only.
class HiveSession
{
public:
    static HiveSession& get();

    bool                    signed_in() const { return m_credential.valid(); }
    // Somebody signed in to a farm on this computer before.
    bool                    used() const;
    const Hive::Credential& credential() const { return m_credential; }

    // False when the system's secret store didn't take it: the sign-in then ends with the program.
    bool sign_in(Hive::Credential credential);
    // Forgets the sign-in here, and on the farm too unless it already ended there.
    void sign_out(bool tell_farm);
    // The farm answered 401 to `token`. Nothing happens when somebody signed in again since.
    void expired(const std::string& token);

    // Gives the farm's pages in this program a page session, then calls `done` with an error text or "".
    // `fresh` = the page says the session it has doesn't work.
    void prepare_page(wxWebView* view, std::shared_ptr<bool> alive, bool fresh, std::function<void(std::string)> done);

    // The printer picked last in the farm tab. The send window offers it first.
    std::string printer_uuid;

private:
    HiveSession();
    Hive::Credential m_credential;
    std::optional<Hive::Cookie> m_page_cookie; // secret, like the credential
    wxLongLong       m_page_since{0};
};

// The farm tab: sign-in, and the farm's own pages.
class HiveFarmPanel : public wxPanel, public LazyInstance<HiveFarmPanel>
{
public:
    explicit HiveFarmPanel(wxWindow* parent);
    ~HiveFarmPanel() override;

    void open(const std::string& path_or_url);
    // The session changed: show the sign-in or the pages, with `message` above them.
    void refresh(const wxString& message = {});
    void sys_color_changed();

private:
    void say(const wxString& text);
    void begin_sign_in();
    void end_sign_in(Hive::Credential credential, const std::string& error);
    void on_message(wxWebViewEvent& evt);
    void on_page_error(wxWebViewEvent& evt);
    void show_code_page();
    void pick_printer(const std::string& uuid);

    TextInput* m_address;
    Button *   m_sign_in, *m_browser, *m_printers, *m_queue, *m_reload, *m_sign_out;
    Label *    m_who, *m_status;
    wxWebView* m_view;
    wxWebView* m_pair_view{nullptr}; // made for the first sign-in
    wxTimer    m_timer;
    bool       m_configured{false};
    std::string m_pair_page, m_wanted, m_pairing_address;
    std::set<std::string> m_pair_sites; // where the sign-in page went
    std::shared_ptr<std::atomic<bool>> m_stop; // set while a sign-in runs
    std::shared_ptr<bool>              m_alive{std::make_shared<bool>(true)};
};

// The farm's send window. Returns what the farm's page answered, or nothing when it was closed.
std::optional<nlohmann::json> hive_send_window(wxWindow* parent, const nlohmann::json& request);

}} // namespace Slic3r::GUI

#endif
