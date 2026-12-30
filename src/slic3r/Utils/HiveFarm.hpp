#ifndef slic3r_HiveFarm_hpp_
#define slic3r_HiveFarm_hpp_

// The Hive farm: signing in to a Prusa Connect Local server and sending G-code to its print queue.
// This is the part without windows. The sign-in and the upload follow PrusaSlicer 3's Connect Local
// client (UserAccountCommunicationPairing.cpp and PrintHostPrusaConnectLocal.cpp, Prusa Research,
// AGPLv3), so the farm's PrusaSlicer connector serves both slicers.

#include <ctime>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include "PrintHost.hpp"

namespace Slic3r {
class DynamicPrintConfig;

namespace Hive {

// The connector's pages and its API.
extern const char* const PAGE_SELECT_PRINTER;
extern const char* const PAGE_QUEUE;
extern const char* const PAGE_ORDERS;

// "farm.local/" -> "http://farm.local". Only names and addresses of a local network may go without https.
// Empty when it can't be the address of a server.
std::string normalize_address(const std::string& typed);
// True when the page at `url` comes from the farm at `address`.
bool is_farm_url(const std::string& url, const std::string& address);
// The farm may show a certificate of its own at farm.local, or at a private IP address when that was typed.
// At any other name the certificate is checked, because the sign-in travels over that connection.
bool may_be_self_signed(const std::string& address);
// `token` is one is_queue_token() takes.
std::string sent_page(const std::string& address, const std::string& token);

struct Credential
{
    std::string address;
    std::string id;
    std::string token; // secret, never log it
    std::string user;
    std::time_t expires_at = 0; // 0 = the server didn't say

    bool        valid() const { return !address.empty() && !token.empty(); }
    std::string to_json() const;
    static Credential from_json(const std::string& text); // not valid() when it can't be read
};

struct Pairing
{
    std::string device_code; // secret until it is approved
    std::string user_code;
    int         interval   = 5;
    int         expires_in = 600;

    static std::optional<Pairing> parse(const std::string& body);
    std::string page(const std::string& address) const;
};

enum class PollResult { Pending, SlowDown, Unreachable, Approved, Denied, Expired, Refused };
// Reads one answer to "has the person approved the code?". Fills `credential` when it is Approved.
PollResult parse_poll(unsigned status, const std::string& body, Credential& credential);

struct Head
{
    std::string type;  // "PLA", empty when the head is empty or unknown
    std::string color; // "#RRGGBB"
};

struct Printer
{
    std::string         uuid;
    std::string         name;
    std::string         model;   // MK4S, COREONE, MINI, U1
    double              nozzle = 0;
    std::vector<Head>   heads;
    bool                offline = false; // the heads are then what the farm heard last
};
std::vector<Printer> parse_printers(const std::string& body);
// Fills in what only the farm knows, from its answer to loads(): a Prusa reports no color, and somebody may have told the farm.
void add_loads(std::vector<Printer>& printers, const std::string& body);

// The farm's own presets carry a marker in their printer notes, so a copy under another name keeps it.
// Such a preset only ever sends to the farm's queue: PrintHost::get_print_host() has no host for it.
bool queue_only(const DynamicPrintConfig& printer);

// The model the farm knows a printer preset by, read from where the farm reads it in the G-code.
std::string farm_model(const DynamicPrintConfig& printer);

// How well a filament preset stands for the filament on a head: 0 = not at all.
int filament_rank(const std::string& name, const std::string& type, const std::string& wanted, bool visible);
// The type to try when no preset has `type`: "PLA-CF" -> "PLA", Prusa's "FLEX" -> "TPU". Empty when there is none.
std::string plainer_type(const std::string& type);

struct Cookie
{
    std::string name, value, path, same_site;
    bool        http_only = true;
    bool        secure    = false;

    static std::optional<Cookie> parse_session(const std::string& body);
};

// What to tell the person. The farm's own sentence wins.
std::string error_text(unsigned status, const std::string& body);
std::string untrusted_text();
std::string unknown_text(const std::string& name);

struct Reply
{
    unsigned    status = 0; // 0 = no answer
    std::string body;
    bool        untrusted = false; // the certificate was refused, so there was no request
    bool        ok() const { return status >= 200 && status < 300; }
    std::string error() const { return untrusted ? untrusted_text() : error_text(status, body); }
};

// While the program closes: requests stop within about a second, and no new ones start. Only revoke() still runs.
void close_requests(bool close);
bool closing();

// Blocking calls, for a worker thread.
Reply start_pairing(const std::string& address);
Reply poll_pairing(const std::string& address, const std::string& device_code);
Reply account(const Credential& credential);
Reply printers(const Credential& credential);
Reply loads(const Credential& credential, const std::string& model);
Reply page_session(const Credential& credential);
// A page that gets a session the farm ended waits for a better one without a word.
bool  page_session_works(const std::string& address, const Cookie& session);
Reply revoke(const Credential& credential);

// A file that went out to the farm and has no answer yet. It is kept on disk, so a crash or a restart
// can't hide that the print may be in the queue.
struct Send
{
    std::string token, address, user, name;
    bool        old = false; // from an earlier run
};
// False when it can't be written down. Then the file must not go out.
bool              remember_send(const Send& send);
void              forget_send(const std::string& token);
// The ones an earlier run left. The sends running now aren't in it.
std::vector<Send> unanswered_sends();
// The farm has an order for this token. False also when it can't say.
bool              in_queue(const Credential& credential, const std::string& token);

// Puts one file in the farm's queue. The farm decides when and where it prints.
class FarmHost : public PrintHost
{
public:
    // Unknown: the whole file went out, and no answer says what became of it.
    enum class Result { Queued, NotSent, Unknown };
    // `print` is what the farm's send window answered. on_done gets the status of the last request.
    // After Queued it has to call forget_send(). After Unknown the record stays until the farm or the person settles it.
    using DoneFn = std::function<void(Result result, bool cancelled, unsigned status)>;
    FarmHost(Credential credential, const nlohmann::json& print, DoneFn on_done);

    const char* get_name() const override { return "Hive farm"; }
    bool        test(wxString&) const override { return false; }
    wxString    get_test_ok_msg() const override { return {}; }
    wxString    get_test_failed_msg(wxString& msg) const override { return msg; }
    bool        upload(PrintHostUpload upload_data, ProgressFn progress_fn, ErrorFn error_fn, InfoFn info_fn) const override;
    bool        has_auto_discovery() const override { return false; }
    bool        can_test() const override { return false; }
    PrintHostPostUploadActions get_post_upload_actions() const override { return {}; }
    std::string get_host() const override { return m_credential.address; }

    // The send window hands out one of these per press of its button. Anything else would name a
    // printer, and this build never sends to a printer directly.
    static bool is_queue_token(const std::string& printer_uuid);

    int retry_seconds = 90;  // how long a restart of the farm may take
    int stall_seconds = 120; // no byte moved and no answer: the connection is gone

private:
    Credential  m_credential;
    std::string m_print; // JSON
    DoneFn      m_on_done;
};

}} // namespace Slic3r::Hive

#endif
