#include "HiveFarm.hpp"

#include <map>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <mutex>
#include <set>
#include <thread>

#include <boost/algorithm/string.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/beast/core/detail/base64.hpp>
#include <boost/date_time/posix_time/posix_time.hpp>
#include <boost/filesystem/operations.hpp>
#include <boost/log/trivial.hpp>
#include <boost/nowide/fstream.hpp>
#include <boost/regex.hpp>
#include <nlohmann/json.hpp>

#include "Http.hpp"
#include "libslic3r/PrintConfig.hpp"
#include "libslic3r/Utils.hpp"
#include "slic3r/GUI/I18N.hpp"

using nlohmann::json;

namespace Slic3r { namespace Hive {

#define CONNECTOR "com.github.aux.prusa3d.prusaslicer3-connector"
const char* const PAGE_SELECT_PRINTER = "/m/" CONNECTOR "/select-printer?embed=1";
const char* const PAGE_QUEUE          = "/m/com.github.aux.prusa-research.printfarm/queue";
const char* const PAGE_ORDERS         = "/m/com.github.aux.prusa-research.printfarm/orders";
static const char* const API          = "/api/v1/modules/" CONNECTOR;
static const char* const PAIRINGS     = "/api/v1/auth/app-pairings";

static std::string text(const json& object, const char* key)
{
    const auto it = object.is_object() ? object.find(key) : object.end();
    return object.is_object() && it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

static json parse_json(const std::string& body) { return json::parse(body, nullptr, false); }

// `host` without the brackets of an IPv6 address.
static bool is_private_ip(const std::string& host)
{
    boost::system::error_code ec;
    const auto ip = boost::asio::ip::make_address(host, ec);
    if (ec)
        return false;
    if (ip.is_v6())
        return ip.is_loopback() || ip.to_v6().is_link_local() || (ip.to_v6().to_bytes()[0] & 0xfe) == 0xfc;
    const auto b = ip.to_v4().to_bytes();
    return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] < 32) || (b[0] == 192 && b[1] == 168);
}

static std::string host_of(const std::string& url)
{
    static const boost::regex form(R"([a-z]+://(\[[^\]]+\]|[^:/]+).*)", boost::regex::icase);
    boost::smatch m;
    return boost::regex_match(url, m, form) ? boost::to_lower_copy(boost::trim_copy_if(m[1].str(), boost::is_any_of("[]"))) : std::string();
}

// A name without a dot, or one that ends in .local, only means something in the local network.
static bool is_local_host(const std::string& host)
{
    return is_private_ip(host) || boost::ends_with(host, ".local") ||
           (!host.empty() && std::isalpha(static_cast<unsigned char>(host.front())) && host.find_first_of(".:") == std::string::npos);
}

std::string normalize_address(const std::string& typed)
{
    std::string url = boost::trim_copy(typed);
    if (url.find("://") == std::string::npos)
        url = "http://" + url;
    if (boost::istarts_with(url, "http://") && !is_local_host(host_of(url)))
        url.insert(4, "s"); // the sign-in would cross the internet
    static const boost::regex form(R"((https?)://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?((?:/[^\s?#@\\]*)?))", boost::regex::icase);
    boost::smatch m;
    if (!boost::regex_match(url, m, form) || m[4].str().find("..") != std::string::npos)
        return {};
    const std::string scheme = boost::to_lower_copy(m[1].str());
    std::string       port   = m[3];
    if (!port.empty() && (std::stoi(port) < 1 || std::stoi(port) > 65535))
        return {};
    if (port.empty() || port == (scheme == "https" ? "443" : "80"))
        port.clear();
    else
        port = ":" + port;
    return scheme + "://" + boost::to_lower_copy(m[2].str()) + port + boost::trim_right_copy_if(m[4].str(), boost::is_any_of("/"));
}

bool is_farm_url(const std::string& url, const std::string& address)
{
    return !address.empty() && boost::starts_with(url, address) &&
           (url.size() == address.size() || std::string("/?#").find(url[address.size()]) != std::string::npos);
}

bool may_be_self_signed(const std::string& address)
{
    const std::string host = host_of(address);
    return boost::starts_with(address, "https://") && (host == "farm.local" || is_private_ip(host));
}

std::string sent_page(const std::string& address, const std::string& token) { return address + "/m/" CONNECTOR "/sent?job=" + token.substr(std::string("farm-").size()); }

std::string Credential::to_json() const
{
    return json{{"address", address}, {"id", id}, {"token", token}, {"user", user}, {"expires_at", int64_t(expires_at)}}.dump();
}

Credential Credential::from_json(const std::string& body)
{
    const json j = parse_json(body);
    Credential c;
    c.address = normalize_address(text(j, "address"));
    c.id      = text(j, "id");
    c.token   = text(j, "token");
    c.user    = text(j, "user");
    if (j.is_object() && j.contains("expires_at") && j["expires_at"].is_number_integer())
        c.expires_at = std::time_t(j["expires_at"].get<int64_t>());
    return c.address.empty() ? Credential() : c;
}

std::optional<Pairing> Pairing::parse(const std::string& body)
{
    const json j = parse_json(body);
    Pairing    p;
    p.device_code = text(j, "device_code");
    p.user_code   = text(j, "user_code");
    static const boost::regex code("[A-Za-z0-9-]{4,32}");
    if (p.device_code.empty() || !boost::regex_match(p.user_code, code))
        return {};
    if (j.contains("interval") && j["interval"].is_number_integer())
        p.interval = std::clamp(j["interval"].get<int>(), 1, 60);
    if (j.contains("expires_in") && j["expires_in"].is_number_integer())
        p.expires_in = std::clamp(j["expires_in"].get<int>(), 30, 3600);
    return p;
}

std::string Pairing::page(const std::string& address) const { return address + "/pair?code=" + user_code; }

// When the token ends: its "exp", because that is what the server checks. The date beside it is the second choice.
static std::time_t expiry_of(const std::string& token, const std::string& expires_at)
{
    std::vector<std::string> parts;
    boost::split(parts, token, boost::is_any_of("."));
    if (parts.size() == 3) {
        std::string part = parts[1];
        std::replace(part.begin(), part.end(), '-', '+');
        std::replace(part.begin(), part.end(), '_', '/');
        std::string plain(boost::beast::detail::base64::decoded_size(part.size()) + 3, '\0');
        plain.resize(boost::beast::detail::base64::decode(plain.data(), part.data(), part.size()).first);
        const json claims = parse_json(plain);
        if (claims.is_object() && claims.contains("exp") && claims["exp"].is_number_integer())
            return std::time_t(claims["exp"].get<int64_t>());
    }
    try {
        // "2027-03-21T10:00:00Z", with or without a fraction
        return boost::posix_time::to_time_t(boost::posix_time::from_iso_extended_string(expires_at.substr(0, 19)));
    } catch (const std::exception&) {
        return 0;
    }
}

PollResult parse_poll(unsigned status, const std::string& body, Credential& credential)
{
    const json j = parse_json(body);
    if (status >= 200 && status < 300) {
        const std::string token = text(j, "access_token");
        // Without this scope every send would be refused later, so say it now.
        const bool operate = j.is_object() && j.contains("scopes") && j["scopes"].is_array() &&
                             std::find(j["scopes"].begin(), j["scopes"].end(), "operate") != j["scopes"].end();
        credential.id    = text(j, "id");
        credential.token = token;
        if (token.empty() || !operate)
            return PollResult::Refused;
        credential.expires_at = expiry_of(token, text(j, "expires_at"));
        return PollResult::Approved;
    }
    if (status == 0 || status == 408 || status >= 500)
        return PollResult::Unreachable;
    const std::string code = text(j, "code");
    const auto        is   = [&code](const char* what) { return boost::ends_with(code, what); };
    if (is("APP_PAIRING_PENDING"))
        return PollResult::Pending;
    if (is("APP_PAIRING_SLOW_DOWN") || status == 429)
        return PollResult::SlowDown;
    if (is("APP_PAIRING_DENIED"))
        return PollResult::Denied;
    if (is("APP_PAIRING_EXPIRED") || is("APP_PAIRING_UNKNOWN"))
        return PollResult::Expired;
    return PollResult::Refused;
}

// "#RRGGBB" for a color the way the farm writes it: a code, or one of its color names. Empty for anything else.
static std::string farm_color(std::string color)
{
    static const boost::regex code("#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?");
    if (boost::regex_match(color, code))
        return boost::to_upper_copy(color.substr(0, 7));
    // The farm's own names and shades (printfarm, ui/src/words.ts). "Galaxy Black" is black.
    static const std::map<std::string, std::string> names{{"black", "#2B2B2B"}, {"white", "#F4F4F0"}, {"grey", "#9A9A9A"}, {"gray", "#9A9A9A"},
        {"red", "#D33B30"}, {"orange", "#FA6831"}, {"yellow", "#F2C230"}, {"green", "#3E9B4F"}, {"blue", "#3B6FD4"}, {"purple", "#8C56C9"},
        {"pink", "#E86FA8"}, {"brown", "#7A4A1C"}, {"natural", "#ECE4D0"}};
    boost::to_lower(color);
    boost::trim(color);
    const auto it = names.find(color.substr(color.find_last_of(' ') + 1));
    return it == names.end() ? std::string() : it->second;
}

std::vector<Printer> parse_printers(const std::string& body)
{
    std::vector<Printer> out;
    const json           j = parse_json(body);
    if (!j.is_object() || !j.contains("printers") || !j["printers"].is_array())
        return out;
    for (const json& p : j["printers"]) {
        Printer printer{text(p, "uuid"), text(p, "name"), text(p, "model")};
        if (printer.uuid.empty())
            continue;
        printer.offline = text(p, "connect_state") == "OFFLINE";
        if (p.contains("tools") && p["tools"].is_object())
            for (const auto& [key, tool] : p["tools"].items()) {
                static const boost::regex index("[0-9]{1,2}");
                if (!boost::regex_match(key, index) || !tool.is_object())
                    continue;
                const size_t head = std::stoul(key);
                if (head >= 16)
                    continue;
                if (printer.heads.size() <= head)
                    printer.heads.resize(head + 1);
                static const json none;
                const auto at = [](const json& from, const char* key) -> const json& {
                    const auto it = from.is_object() ? from.find(key) : from.end();
                    return from.is_object() && it != from.end() ? *it : none;
                };
                const json& nozzle = at(at(tool, "features"), "nozzle_diameter");
                if (nozzle.is_number() && printer.nozzle == 0)
                    printer.nozzle = nozzle.get<double>();
                const json& material = at(at(at(tool, "material_package_instance"), "package"), "material");
                std::string type     = text(material, "abbreviation");
                if (type.empty())
                    type = text(material, "type");
                printer.heads[head].type = boost::trim_copy(type);
                const std::string color  = text(at(material, "primary_color"), "color_rgba");
                printer.heads[head].color = farm_color(color);
            }
        out.push_back(std::move(printer));
    }
    return out;
}

bool queue_only(const DynamicPrintConfig& printer)
{
    const auto* notes = printer.option<ConfigOptionString>("printer_notes");
    return notes != nullptr && boost::contains(notes->value, "HIVE_FARM_QUEUE_ONLY");
}

void add_loads(std::vector<Printer>& printers, const std::string& body)
{
    const json j = parse_json(body);
    if (!j.is_object() || !j.contains("printers") || !j["printers"].is_array())
        return;
    for (const json& p : j["printers"]) {
        const std::string id = text(p, "id");
        const auto        at = std::find_if(printers.begin(), printers.end(), [&id](const Printer& printer) { return printer.uuid == id; });
        // The farm leaves out empty heads without saying which, so only a full list tells what is where.
        if (at == printers.end() || !p.contains("loaded") || !p["loaded"].is_array() || p["loaded"].size() != at->heads.size())
            continue;
        for (size_t i = 0; i < at->heads.size(); ++i) {
            Head&             head = at->heads[i];
            const std::string type = boost::trim_copy(text(p["loaded"][i], "type"));
            if (head.type.empty())
                head.type = type;
            if (head.color.empty() && boost::iequals(head.type, type))
                head.color = farm_color(text(p["loaded"][i], "colour"));
        }
    }
}

std::string farm_model(const DynamicPrintConfig& printer)
{
    if (const auto* start = printer.option<ConfigOptionString>("machine_start_gcode")) {
        static const boost::regex check(R"re(^\s*M862\.3\s+P\s*"([A-Za-z0-9]+)")re");
        boost::smatch m;
        if (boost::regex_search(start->value, m, check))
            return m[1];
    }
    const auto* model = printer.option<ConfigOptionString>("printer_model");
    if (model == nullptr)
        return {};
    return model->value == "Snapmaker U1" ? "U1" : model->value;
}

int filament_rank(const std::string& name, const std::string& type, const std::string& wanted, bool visible)
{
    if (wanted.empty() || !boost::iequals(type, wanted))
        return 0;
    const std::string generic = "Generic " + type;
    if (boost::istarts_with(name, generic + " @") || boost::iequals(name, generic))
        return visible ? 4 : 2;
    return visible ? 3 : 1;
}

std::string plainer_type(const std::string& type)
{
    if (boost::iequals(type, "FLEX"))
        return "TPU";
    const size_t end = type.find_first_of(" +-");
    return end == std::string::npos ? std::string() : type.substr(0, end);
}

std::optional<Cookie> Cookie::parse_session(const std::string& body)
{
    const json j = parse_json(body);
    if (!j.is_object() || !j.contains("cookie"))
        return {};
    const json& c = j["cookie"];
    Cookie out{text(c, "name"), text(c, "value"), text(c, "path"), text(c, "same_site")};
    if (out.name.empty() || out.value.empty())
        return {};
    if (out.path.empty())
        out.path = "/";
    if (c.contains("http_only") && c["http_only"].is_boolean())
        out.http_only = c["http_only"].get<bool>();
    if (c.contains("secure") && c["secure"].is_boolean())
        out.secure = c["secure"].get<bool>();
    return out;
}

std::string untrusted_text()
{
    return _u8L("This computer doesn't trust the certificate at the farm's address, so OrcaSlicer didn't connect. The network isn't the problem. "
                "Check the address, or ask the person who runs the farm.");
}

std::string unknown_text(const std::string& name)
{
    return (boost::format(_u8L("The farm didn't answer, so %1% may already be in its queue. Check Orders on the farm before you send it again.")) % name).str();
}

std::string error_text(unsigned status, const std::string& body)
{
    if (status == 0)
        return _u8L("The connection to the farm was lost. Check that this computer is on the network and try again.");
    if (status == 401)
        return _u8L("Your farm sign-in has expired. Sign in again.");
    const json j = parse_json(body);
    for (const char* key : {"message", "detail", "title"})
        if (const std::string said = text(j, key); !said.empty())
            return said;
    // A refused file comes back as plain text. A web page is some proxy's, not the farm's.
    const std::string plain = boost::trim_copy(body);
    if (j.is_discarded() && !plain.empty() && plain.size() <= 500 && plain.front() != '<')
        return plain;
    if (status == 413)
        return _u8L("This file is too big for the farm.");
    if (status == 502 || status == 503 || status == 504)
        return _u8L("The farm is starting or busy. Try again in a minute.");
    return (boost::format(_u8L("The farm refused this (HTTP %1%).")) % status).str();
}

static std::atomic<bool> s_closing{false};
void close_requests(bool close) { s_closing = close; }
bool closing() { return s_closing; }

static Reply run(Http http, const std::string& address, const std::string& token, const Http::ProgressFn& progress = nullptr, bool while_closing = false)
{
    Reply reply;
    if (s_closing && !while_closing)
        return reply;
    if (!token.empty())
        http.header("Authorization", "Bearer " + token);
    http.header("Accept", "application/json")
        .tls_verify(!may_be_self_signed(address)) // off unless asked for, see Http::priv
        .follow_redirects(false)                  // the rule above is for this address only
        .on_complete([&](std::string body, unsigned status) { reply = {status, std::move(body)}; })
        .on_error([&](std::string body, std::string error, unsigned status) {
            // Http only passes curl's code on inside the text. 60 is CURLE_PEER_FAILED_VERIFICATION.
            reply = {status, std::move(body), status == 0 && boost::contains(error, "[Error 60]")};
        });
    http.on_progress([&](Http::Progress p, bool& cancel) {
        if (s_closing && !while_closing)
            cancel = true;
        else if (progress)
            progress(std::move(p), cancel);
    });
    http.perform_sync();
    return reply;
}

static Reply get(const Credential& c, const std::string& path)
{
    Http http = Http::get(c.address + path);
    http.timeout_connect(10).timeout_max(30);
    return run(std::move(http), c.address, c.token);
}

static Reply post(const std::string& address, const std::string& path, const json& body, const std::string& token, const Http::ProgressFn& progress = nullptr)
{
    Http http = Http::post(address + path);
    http.header("Content-Type", "application/json").set_post_body(body.dump()).timeout_connect(10).timeout_max(30);
    return run(std::move(http), address, token, progress);
}

Reply start_pairing(const std::string& address)
{
    return post(address, PAIRINGS, json::object({{"app_name", "OrcaSlicer Hive"}, {"scopes", json::array({"operate"})}}), {});
}

Reply poll_pairing(const std::string& address, const std::string& device_code)
{
    return post(address, std::string(PAIRINGS) + "/token", json::object({{"device_code", device_code}}), {});
}

Reply account(const Credential& c) { return get(c, std::string(API) + "/account/api/v1/me/"); }
Reply printers(const Credential& c) { return get(c, std::string(API) + "/connect/slicer/v2/printers"); }
Reply loads(const Credential& c, const std::string& model) { return get(c, std::string(API) + "/farm?model=" + Http::url_encode(model)); }
Reply page_session(const Credential& c) { return post(c.address, std::string(PAIRINGS) + "/session", json::object(), c.token); }

bool page_session_works(const std::string& address, const Cookie& session)
{
    Http http = Http::get(address + API + "/account/api/v1/me/");
    http.header("Cookie", session.name + "=" + session.value).timeout_connect(10).timeout_max(30);
    return run(std::move(http), address, {}).ok();
}

Reply revoke(const Credential& c)
{
    Http http = Http::del(c.address + "/api/v1/auth/credentials/" + Http::url_encode(c.id));
    http.timeout_connect(3).timeout_max(5);
    return run(std::move(http), c.address, c.token, nullptr, true);
}

// ---- sends without an answer ----

static std::mutex            s_sends_mutex;
static std::set<std::string> s_sending; // shortcut: this run only, so a second OrcaSlicer that starts during a send takes it for an unanswered one

static boost::filesystem::path sends_file() { return boost::filesystem::path(data_dir()) / "hive_sends.json"; }

// `damaged` = something in the file isn't a record.
static std::vector<Send> load_sends(bool& damaged)
{
    std::vector<Send>       out;
    boost::nowide::ifstream in(sends_file().string());
    const json              j = in ? json::parse(in, nullptr, false) : json::array();
    damaged = !j.is_array() || (!in.is_open() && boost::filesystem::exists(sends_file()));
    if (j.is_array())
        for (const json& s : j) {
            Send send{text(s, "token"), text(s, "address"), text(s, "user"), text(s, "name")};
            if (FarmHost::is_queue_token(send.token))
                out.push_back(std::move(send));
            else
                damaged = true;
        }
    return out;
}

static bool save_sends(const std::vector<Send>& sends)
{
    const std::string next = sends_file().string() + ".new";
    json j = json::array();
    for (const Send& s : sends)
        j.push_back({{"token", s.token}, {"address", s.address}, {"user", s.user}, {"name", s.name}});
    boost::nowide::ofstream out(next);
    out << j.dump(1, ' ', false, json::error_handler_t::replace);
    out.close();
    if (!out)
        return false;
    // Replaces an existing file, on Windows too. rename_file() may delete the old one first, and then a failure loses it.
    boost::system::error_code ec;
    for (int i = 0; i < 10; ++i) {
        boost::filesystem::rename(next, sends_file(), ec);
        if (!ec)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50)); // a virus scanner may hold it for a moment
    }
    return false;
}

// False when the record on disk isn't what it should be now.
static bool change_sends(const std::string& token, const Send* added)
{
    std::lock_guard<std::mutex> lock(s_sends_mutex);
    try {
        bool              damaged = false;
        std::vector<Send> sends   = load_sends(damaged);
        const auto        same    = std::remove_if(sends.begin(), sends.end(), [&](const Send& s) { return s.token == token; });
        if (added == nullptr && same == sends.end())
            return true;
        sends.erase(same, sends.end());
        if (added != nullptr)
            sends.push_back(*added);
        if (damaged && boost::filesystem::is_regular_file(sends_file())) // it may name a print somebody still has to look for
            boost::filesystem::copy_file(sends_file(), boost::filesystem::unique_path(sends_file().string() + ".damaged-%%%%%%%%"));
        if (save_sends(sends))
            return true;
        BOOST_LOG_TRIVIAL(error) << "Hive farm: the record of sends can't be written";
    } catch (const std::exception& e) {
        BOOST_LOG_TRIVIAL(error) << "Hive farm: the record of sends can't be written: " << e.what();
    }
    return false;
}

bool remember_send(const Send& send) { return change_sends(send.token, &send); }
void forget_send(const std::string& token) { change_sends(token, nullptr); }

std::vector<Send> unanswered_sends()
{
    std::lock_guard<std::mutex> lock(s_sends_mutex);
    bool              damaged = false;
    std::vector<Send> sends   = load_sends(damaged);
    sends.erase(std::remove_if(sends.begin(), sends.end(), [](const Send& s) { return s_sending.count(s.token) > 0; }), sends.end());
    for (Send& s : sends)
        s.old = true;
    return sends;
}

bool in_queue(const Credential& c, const std::string& token)
{
    if (!FarmHost::is_queue_token(token))
        return false;
    Http http = Http::get(c.address + API + "/farm/sent/" + token.substr(std::string("farm-").size()));
    http.timeout_connect(3).timeout_max(5);
    const Reply reply  = run(std::move(http), c.address, c.token);
    const json  body   = reply.ok() ? parse_json(reply.body) : json();
    const auto  prints = body.is_object() ? body.find("prints") : body.end();
    return body.is_object() && prints != body.end() && prints->is_array() &&
           std::any_of(prints->begin(), prints->end(), [](const json& print) { return !text(print, "order_id").empty(); });
}

FarmHost::FarmHost(Credential credential, const json& print, DoneFn on_done)
    : m_credential(std::move(credential)), m_print(print.dump()), m_on_done(std::move(on_done))
{}

bool FarmHost::is_queue_token(const std::string& uuid)
{
    static const boost::regex form("farm-[0-9a-f]{32}");
    return boost::regex_match(uuid, form);
}

bool FarmHost::upload(PrintHostUpload data, ProgressFn progress_fn, ErrorFn error_fn, InfoFn) const
{
    json print = parse_json(m_print);
    // The window answers with the fields twice, flat and under "data". The farm reads the flat ones.
    if (print.is_object())
        print.erase("data");
    boost::system::error_code ec;
    const auto size = boost::filesystem::file_size(data.source_path, ec);
    if (ec || !is_queue_token(text(print, "printer_uuid"))) {
        error_fn(ec ? _L("The sliced file can't be read. Slice the plate again.") : _L("The farm's send window gave an answer OrcaSlicer doesn't know. Nothing was sent."));
        return false;
    }
    const std::string token = text(print, "printer_uuid"), name = data.upload_path.filename().string();
    {
        std::lock_guard<std::mutex> lock(s_sends_mutex);
        s_sending.insert(token);
    }
    const ScopeGuard done([&token] {
        std::lock_guard<std::mutex> lock(s_sends_mutex);
        s_sending.erase(token);
    });
    // First the record, then the file. Without it a crash would hide that the print may be in the queue.
    if (!remember_send({token, m_credential.address, m_credential.user, name})) {
        error_fn(wxString::FromUTF8((boost::format(_u8L("OrcaSlicer couldn't write to its settings folder, so it didn't send %1%. It has to note the print there first, so nobody sends it twice by accident. "
                                                        "Check that the disk isn't full, then try again.")) % name).str()));
        return false;
    }
    print["filename"] = name;
    print["size"]     = size;
    const int team    = print.contains("team_id") && print["team_id"].is_number_integer() ? print["team_id"].get<int>() : 1;

    using Clock = std::chrono::steady_clock;
    static const std::string nothing;
    bool              cancelled = false, stalled = false;
    bool              whole = false;    // all of the request that runs now went out
    bool              may_have = false; // the farm may have the whole file, and nothing said what it did with it
    bool              queued = false;
    std::string       odd;              // an answer to registering that isn't one
    size_t            moved = 0;
    Clock::time_point last_move, first_failure;
    // Http calls this once more with cancel = true after it stopped a request.
    const auto progress = [&](Http::Progress p, bool& cancel) {
        if (stalled)
            return;
        if (p.ulnow != moved) {
            moved     = p.ulnow;
            last_move = Clock::now();
        }
        whole = whole || (p.ultotal > 0 && p.ulnow >= p.ultotal);
        // OrcaSlicer calls 100% completed, and it isn't before the farm took the file.
        progress_fn(p.ultotal > 0 && p.ulnow >= p.ultotal ? Http::Progress(0, 0, 100, 99, nothing) : std::move(p), cancel);
        cancelled = cancelled || cancel;
        // A pulled cable doesn't end a transfer by itself.
        if (!cancel && Clock::now() - last_move > std::chrono::seconds(stall_seconds))
            stalled = cancel = true;
    };
    const auto check_cancel = [&](Http::Progress, bool& cancel) { progress(Http::Progress(0, 0, 0, 0, nothing), cancel); };
    Reply reply;
    for (;;) {
        // Asking again with the same token gives the same place in the queue, so a retry never sends it twice.
        stalled   = false;
        last_move = Clock::now();
        reply = post(m_credential.address, std::string(API) + "/connect/app/users/teams/" + std::to_string(team) + "/uploads", print, m_credential.token, check_cancel);
        if (reply.ok() && !cancelled) {
            const json j = parse_json(reply.body);
            if (!j.is_object() || !j.contains("id") || !j["id"].is_number_integer()) {
                odd = _u8L("The farm gave an answer OrcaSlicer doesn't know. Nothing was sent.");
                break;
            }
            last_move = Clock::now();
            moved     = 0;
            whole     = false;
            Http http = Http::put(m_credential.address + API + "/connect/app/teams/" + std::to_string(team) + "/files/raw?upload_id=" + std::to_string(j["id"].get<int64_t>()));
            http.header("Content-Type", "text/x.gcode").set_put_body(data.source_path).timeout_connect(10);
            reply = run(std::move(http), m_credential.address, m_credential.token, progress);
            queued = reply.ok();
            // A file that was cut short here is no print. When the connection broke, nobody knows how much arrived.
            const bool refused = reply.status >= 300 && reply.status < 500 && reply.status != 401 && reply.status != 408 && reply.status != 429;
            may_have = !queued && (may_have || (!refused && (whole || (reply.status == 0 && moved > 0 && !cancelled && !closing()))));
        }
        cancelled = cancelled || closing();
        const bool again = (reply.status == 0 && !reply.untrusted) || reply.status == 502 || reply.status == 503 || reply.status == 504;
        if (reply.ok() || cancelled || !again)
            break;
        if (first_failure == Clock::time_point())
            first_failure = Clock::now();
        else if (Clock::now() - first_failure > std::chrono::seconds(retry_seconds))
            break;
        BOOST_LOG_TRIVIAL(info) << "Hive farm: HTTP " << reply.status << " while sending, trying again";
        stalled = false;
        last_move = Clock::now();
        for (int i = 0; i < 12 && !cancelled; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            bool cancel = false;
            progress(Http::Progress(0, 0, 0, 0, nothing), cancel);
        }
        if (cancelled) { // no request is running that would tell the queue
            bool cancel = true;
            progress_fn(Http::Progress(0, 0, 0, 0, nothing), cancel);
            break;
        }
    }
    BOOST_LOG_TRIVIAL(info) << "Hive farm: upload ended, HTTP " << reply.status << (cancelled ? ", cancelled" : "");
    Result result = queued ? Result::Queued : may_have ? Result::Unknown : Result::NotSent;
    // The farm knows this send by its token. It may need a moment to take in the file.
    for (int i = 0; result == Result::Unknown && i < 3 && !closing(); ++i) {
        if (i > 0)
            std::this_thread::sleep_for(std::chrono::seconds(1));
        if (in_queue(m_credential, token))
            result = Result::Queued;
    }
    if (result == Result::NotSent)
        forget_send(token);
    if (result != Result::Queued && !cancelled)
        error_fn(wxString::FromUTF8(result == Result::Unknown ? unknown_text(name) : odd.empty() ? reply.error() : odd));
    m_on_done(result, cancelled, reply.status);
    return result == Result::Queued && !cancelled;
}

}} // namespace Slic3r::Hive
