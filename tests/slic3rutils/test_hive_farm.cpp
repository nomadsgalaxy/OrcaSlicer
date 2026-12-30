#include <catch2/catch_all.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http.hpp>
#include <boost/filesystem/fstream.hpp>
#include <nlohmann/json.hpp>

#include "libslic3r/PrintConfig.hpp"
#include "libslic3r/Utils.hpp"
#include "slic3r/Utils/HiveFarm.hpp"
#include "test_utils.hpp"

using namespace Slic3r;
using namespace Slic3r::Hive;
using nlohmann::json;
namespace http = boost::beast::http;
using boost::asio::ip::tcp;

TEST_CASE("Hive farm: the address a person types", "[HiveFarm]")
{
    CHECK(normalize_address(" farm.local ") == "http://farm.local");
    CHECK(normalize_address("HTTP://Farm.Local:80/") == "http://farm.local");
    CHECK(normalize_address("https://farm.example:443") == "https://farm.example");
    CHECK(normalize_address("192.168.1.20:8081/local//") == "http://192.168.1.20:8081/local");
    CHECK(normalize_address("http://[fe80::1]:8081") == "http://[fe80::1]:8081");
    CHECK(normalize_address("farm") == "http://farm");
    CHECK(normalize_address("Farm.example.com/") == "https://farm.example.com");
    // The key would travel in the clear, so only the local network gets http.
    CHECK(normalize_address("http://farm.example.com") == "https://farm.example.com");
    CHECK(normalize_address("HTTP://8.8.8.8:8080/x") == "https://8.8.8.8:8080/x");
    CHECK(normalize_address("134744072") == "https://134744072"); // 8.8.8.8 as one number
    CHECK(normalize_address("http://[2606:4700::1]") == "https://[2606:4700::1]");
    CHECK(normalize_address("http://10.76.0.104") == "http://10.76.0.104");
    CHECK(normalize_address("farm.local.example.com") == "https://farm.local.example.com");
    for (const char* bad : {"", "   ", "ftp://farm", "http://", "farm local", "http://me:secret@farm", "farm?x", "farm#x", "farm:0", "farm:99999", "farm\\x", "farm\nx", "farm/a/../b"})
        CHECK(normalize_address(bad).empty());

    CHECK(is_farm_url("http://farm.local/m/x", "http://farm.local"));
    CHECK(is_farm_url("http://farm.local", "http://farm.local"));
    CHECK_FALSE(is_farm_url("http://farm.local.evil.example/", "http://farm.local"));
    CHECK_FALSE(is_farm_url("http://farm.local:8080/", "http://farm.local"));
    CHECK_FALSE(is_farm_url("http://farm.local/", ""));
    CHECK(sent_page("http://farm.local", "farm-0123456789abcdef0123456789abcdef") == "http://farm.local/m/com.github.aux.prusa3d.prusaslicer3-connector/sent?job=0123456789abcdef0123456789abcdef");
}

TEST_CASE("Hive farm: where a certificate of its own is fine", "[HiveFarm]")
{
    for (const char* ok : {"https://farm.local", "https://farm.local:8443", "https://10.76.0.104", "https://192.168.1.20:8443/x", "https://172.31.0.1", "https://127.0.0.1:1", "https://[fe80::1]", "https://[fd00::1]:8443"})
        CHECK(may_be_self_signed(ok));
    for (const char* no : {"http://farm.local", "https://farm.nomadsgalaxy.com", "https://farm.local.example.com", "https://xfarm.local", "https://8.8.8.8", "https://172.32.0.1", "https://10.example.com", "https://[2606:4700::1]", ""})
        CHECK_FALSE(may_be_self_signed(no));
}

TEST_CASE("Hive farm: signing in with a code", "[HiveFarm]")
{
    const auto pairing = Pairing::parse(R"({"device_code":"secret","user_code":"ABCD-1234","interval":2})");
    REQUIRE(pairing);
    CHECK(pairing->interval == 2);
    CHECK(pairing->expires_in == 600);
    CHECK(pairing->page("http://farm") == "http://farm/pair?code=ABCD-1234");
    CHECK_FALSE(Pairing::parse(R"({"device_code":"secret","user_code":"A&next=//evil"})"));
    CHECK_FALSE(Pairing::parse("<html>"));

    Credential c;
    CHECK(parse_poll(400, R"({"code":"core.auth/APP_PAIRING_PENDING"})", c) == PollResult::Pending);
    CHECK(parse_poll(400, R"({"code":"core.auth/APP_PAIRING_SLOW_DOWN"})", c) == PollResult::SlowDown);
    CHECK(parse_poll(400, R"({"code":"core.auth/APP_PAIRING_DENIED"})", c) == PollResult::Denied);
    CHECK(parse_poll(400, R"({"code":"core.auth/APP_PAIRING_EXPIRED"})", c) == PollResult::Expired);
    CHECK(parse_poll(404, R"({"code":"core.auth/APP_PAIRING_UNKNOWN"})", c) == PollResult::Expired);
    CHECK(parse_poll(0, "", c) == PollResult::Unreachable);
    CHECK(parse_poll(502, "<html>", c) == PollResult::Unreachable);
    CHECK_FALSE(c.valid());

    // {"exp":1900000000} in the token wins over the date next to it
    CHECK(parse_poll(200, R"({"id":"1","access_token":"e30.eyJleHAiOjE5MDAwMDAwMDB9.x","expires_at":"2027-03-21T10:00:00Z","scopes":["operate"]})", c) == PollResult::Approved);
    CHECK(c.expires_at == 1900000000);
    CHECK(parse_poll(200, R"({"id":"1","access_token":"plain","expires_at":"2027-03-21T10:00:00.5Z","scopes":["operate"]})", c) == PollResult::Approved);
    CHECK(c.expires_at == 1805623200);
    CHECK(parse_poll(200, R"({"id":"1","access_token":"t","scopes":["read"]})", c) == PollResult::Refused);

    c.address = "http://farm"; c.user = "Zoë";
    const Credential again = Credential::from_json(c.to_json());
    CHECK((again.valid() && again.address == c.address && again.token == c.token && again.user == c.user && again.id == c.id && again.expires_at == c.expires_at));
    CHECK_FALSE(Credential::from_json("not json").valid());
    CHECK_FALSE(Credential::from_json(R"({"address":"file:///etc","token":"t"})").valid());
}

TEST_CASE("Hive farm: printers and what is on their heads", "[HiveFarm]")
{
    auto printers = parse_printers(R"({"printers":[{"uuid":"u","name":"U1 left","model":"U1","tools":{
        "1":{"features":{"nozzle_diameter":0.4},"material_package_instance":{"package":{"material":{"type":"PETG","primary_color":{"color_rgba":"#ff8800FF"}}}}},
        "0":{"features":null,"material_package_instance":null},
        "0.4":{}, "99":{}}}, {"name":"no id"}, 7,
        {"uuid":"m","model":"MK4S","connect_state":"OFFLINE","tools":{"0":{"material_package_instance":{"package":{"material":{"abbreviation":"PLA"}}}}}}]})");
    REQUIRE(printers.size() == 2);
    CHECK(!printers[0].offline);
    // A Prusa reports its material and no color.
    CHECK((printers[1].offline && printers[1].heads.size() == 1 && printers[1].heads[0].type == "PLA" && printers[1].heads[0].color.empty()));
    CHECK((printers[0].model == "U1" && printers[0].nozzle == 0.4));
    REQUIRE(printers[0].heads.size() == 2);
    CHECK(printers[0].heads[0].type.empty());
    CHECK((printers[0].heads[1].type == "PETG" && printers[0].heads[1].color == "#FF8800"));
    CHECK(parse_printers("<html>").empty());
    // What somebody told the farm fills the gaps. A list that is short doesn't say which head is empty, so it says nothing.
    add_loads(printers, R"({"printers":[{"id":"m","loaded":[{"type":"PLA","colour":"Galaxy Black"}]},{"id":"u","loaded":[{"type":"PETG","colour":"red"}]},{"id":"x"},7]})");
    CHECK(printers[1].heads[0].color == "#2B2B2B");
    CHECK((printers[0].heads[0].type.empty() && printers[0].heads[1].color == "#FF8800"));
    add_loads(printers, R"({"printers":[{"id":"u","loaded":[{"type":"PLA","colour":"#00FF00FF"},{"type":"PETG","colour":"white"}]}]})");
    CHECK((printers[0].heads[0].type == "PLA" && printers[0].heads[0].color == "#00FF00"));
    CHECK(printers[0].heads[1].color == "#FF8800"); // the printer's own word wins
    add_loads(printers, "<html>");

    DynamicPrintConfig config;
    config.set_key_value("printer_model", new ConfigOptionString("Prusa MK4S HF"));
    config.set_key_value("machine_start_gcode", new ConfigOptionString("M17\n  M862.3 P \"MK4S\" ; model check\n"));
    CHECK(farm_model(config) == "MK4S");
    config.set_key_value("machine_start_gcode", new ConfigOptionString("G28"));
    config.set_key_value("printer_model", new ConfigOptionString("Snapmaker U1"));
    CHECK(farm_model(config) == "U1");

    CHECK(filament_rank("Generic PLA @U1 0.4 nozzle", "PLA", "PLA", true) > filament_rank("Generic PLA Silk @U1 0.4 nozzle", "PLA", "PLA", true));
    CHECK(filament_rank("Snapmaker PLA @U1", "PLA", "pla", true) > filament_rank("Generic PLA @U1 0.4 nozzle", "PLA", "PLA", false));
    CHECK(filament_rank("Generic PETG @U1", "PETG", "PLA", true) == 0);
    CHECK(filament_rank("No type", "", "", true) == 0);
    CHECK(plainer_type("PLA-CF") == "PLA");
    CHECK(plainer_type("PETG HF") == "PETG");
    CHECK(plainer_type("FLEX") == "TPU");
    CHECK(plainer_type("PLA").empty());
}

TEST_CASE("Hive farm: a farm preset has no way past the queue", "[HiveFarm]")
{
    DynamicPrintConfig config = DynamicPrintConfig::full_print_config();
    config.set_key_value("print_host", new ConfigOptionString("192.168.1.30"));
    for (const char* key : {"printhost_apikey", "printhost_cafile", "printhost_port"})
        config.set_key_value(key, new ConfigOptionString());
    config.set_key_value("printhost_ssl_ignore_revoke", new ConfigOptionBool(false));
    CHECK_FALSE(queue_only(config));
    CHECK(std::unique_ptr<PrintHost>(PrintHost::get_print_host(&config)) != nullptr);
    config.set_key_value("printer_notes", new ConfigOptionString("PRINTER_MODEL_MK4S\nHIVE_FARM_QUEUE_ONLY"));
    CHECK(queue_only(config));
    CHECK(PrintHost::get_print_host(&config) == nullptr);
    CHECK_FALSE(queue_only(DynamicPrintConfig()));
}

TEST_CASE("Hive farm: the page session and the error texts", "[HiveFarm]")
{
    const auto cookie = Cookie::parse_session(R"({"cookie":{"name":"pcl_session","value":"v","path":"/","http_only":true,"secure":false,"same_site":"Lax"}})");
    REQUIRE(cookie);
    CHECK((cookie->name == "pcl_session" && cookie->http_only && !cookie->secure && cookie->same_site == "Lax"));
    CHECK_FALSE(Cookie::parse_session("{}"));
    CHECK_FALSE(Cookie::parse_session(R"({"cookie":7})"));

    CHECK(error_text(409, R"({"message":"This file is for another printer.","code":"REFUSED"})") == "This file is for another printer.");
    CHECK(error_text(403, R"({"title":"Forbidden","detail":"You may not send prints."})") == "You may not send prints.");
    CHECK(error_text(422, "The file has no printer model in it.\n") == "The file has no printer model in it.");
    CHECK(error_text(500, "<html>nginx</html>").find("500") != std::string::npos);
    CHECK(error_text(0, "").find("lost") != std::string::npos);
    CHECK(error_text(401, R"({"message":"x"})").find("expired") != std::string::npos);
    CHECK_FALSE(error_text(503, "").empty());
}

namespace {
// A farm on loopback. `answer` gets the request and how many came before it.
struct Farm
{
    using Request = http::request<http::string_body>;
    struct Answer { unsigned status; std::string body; bool hang_up = false; };

    std::function<Answer(const Request&, size_t)> answer;
    std::vector<Request>     requests;
    std::vector<std::string> errors;
    unsigned                 last_status = 0;
    FarmHost::Result         result = FarmHost::Result::NotSent;
    bool                     cancelled = false;
    std::string              address;
    // The record of unanswered sends goes here.
    const std::string        old_data_dir = data_dir();
    const boost::filesystem::path folder = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("hive-farm-%%%%%%%%");

    Farm() { boost::filesystem::create_directories(folder); set_data_dir(folder.string()); }
    ~Farm() { set_data_dir(old_data_dir); boost::filesystem::remove_all(folder); }
    bool                     cancel_told = false, said_completed = false;

    bool send(const std::string& uuid, std::function<bool(size_t)> cancel = nullptr)
    {
        boost::asio::io_context io;
        tcp::acceptor acceptor(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
        accept(acceptor);
        std::thread server([&] { io.run(); });
        const ScopeGuard stop([&] { io.stop(); server.join(); });

        const ScopedTemporaryFile file;
        boost::filesystem::ofstream(file.path(), std::ios::binary) << "; test plate\n";
        PrintHostUpload data;
        data.source_path = file.path();
        data.upload_path = "cube.gcode";
        Credential c;
        c.address = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());
        c.token   = "synthetic";
        c.user    = "sam";
        address   = c.address;
        FarmHost host(c, {{"action", "PRINT"}, {"printer_uuid", uuid}, {"sender", "Sam"}, {"team_id", 1}, {"data", {{"sender", "Sam"}}}}, [this](FarmHost::Result r, bool stopped, unsigned status) { result = r; cancelled = stopped; last_status = status; });
        host.retry_seconds = 5;
        return host.upload(data, [&](Http::Progress p, bool& stop_it) {
            if (p.ultotal > 0 && p.ulnow >= p.ultotal) said_completed = true;
            if (stop_it) cancel_told = true;
            else if (cancel && cancel(requests.size())) stop_it = true;
        }, [this](wxString error) { errors.push_back(error.ToStdString()); }, nullptr);
    }

private:
    void accept(tcp::acceptor& acceptor)
    {
        acceptor.async_accept([this, &acceptor](boost::beast::error_code ec, tcp::socket socket) {
            if (ec) return;
            accept(acceptor);
            boost::beast::flat_buffer buffer;
            Request request;
            http::read(socket, buffer, request, ec);
            if (ec) return;
            const Answer a = answer(request, requests.size());
            requests.push_back(request);
            if (a.hang_up) return;
            http::response<http::string_body> reply{http::status(a.status), request.version()};
            if (a.status == 307) reply.set(http::field::location, "/elsewhere");
            reply.body() = a.body;
            reply.keep_alive(false);
            reply.prepare_payload();
            http::write(socket, reply, ec);
        });
    }
};
const std::string TOKEN = "farm-0123456789abcdef0123456789abcdef";
}

TEST_CASE("Hive farm: a file goes to the queue and nowhere else", "[HiveFarm]")
{
    Farm farm;
    farm.answer = [](const Farm::Request& r, size_t) { return Farm::Answer{unsigned(r.method() == http::verb::post ? 201 : 200), R"({"id":7})"}; };

    SECTION("the farm gets what its window answered, then the file") {
        REQUIRE(farm.send(TOKEN));
        REQUIRE(farm.requests.size() == 2);
        CHECK_FALSE(farm.said_completed); // the queue says so itself when upload() returns true
        const json body = json::parse(farm.requests[0].body());
        CHECK(farm.requests[0].target() == "/api/v1/modules/com.github.aux.prusa3d.prusaslicer3-connector/connect/app/users/teams/1/uploads");
        CHECK((body["printer_uuid"] == TOKEN && body["sender"] == "Sam" && body["filename"] == "cube.gcode" && body["size"] == 13 && !body.contains("data")));
        CHECK(farm.requests[1].target() == "/api/v1/modules/com.github.aux.prusa3d.prusaslicer3-connector/connect/app/teams/1/files/raw?upload_id=7");
        CHECK(farm.requests[1].method() == http::verb::put);
        CHECK(farm.requests[1].body() == "; test plate\n");
        for (const auto& r : farm.requests)
            CHECK(r[http::field::authorization] == "Bearer synthetic");
    }
    SECTION("a printer's own id is never sent") {
        CHECK_FALSE(farm.send("3f1c9d5e-0000-4000-8000-000000000001"));
        CHECK_FALSE(farm.send(""));
        CHECK(farm.requests.empty());
        CHECK(farm.errors.size() == 2);
    }
}

TEST_CASE("Hive farm: when sending goes wrong", "[HiveFarm]")
{
    Farm farm;
    SECTION("a restart in the middle: the same token again") {
        farm.answer = [](const Farm::Request& r, size_t n) {
            if (n == 1) return Farm::Answer{0, {}, true};
            if (n == 2) return Farm::Answer{503, ""};
            return Farm::Answer{unsigned(r.method() == http::verb::post ? 201 : 200), R"({"id":7})"};
        };
        CHECK(farm.send(TOKEN));
        REQUIRE(farm.requests.size() == 5);
        CHECK(json::parse(farm.requests[0].body()) == json::parse(farm.requests[3].body()));
        CHECK(farm.errors.empty());
    }
    SECTION("the farm refuses the file") {
        farm.answer = [](const Farm::Request& r, size_t) { return r.method() == http::verb::post ? Farm::Answer{201, R"({"id":7})"} : Farm::Answer{422, "This file is for a MINI."}; };
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.errors == std::vector<std::string>{"This file is for a MINI."});
        CHECK(farm.requests.size() == 2);
    }
    SECTION("the sign-in ended") {
        farm.answer = [](const Farm::Request&, size_t) { return Farm::Answer{401, "{}"}; };
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.last_status == 401);
        CHECK(farm.requests.size() == 1);
        CHECK(farm.errors.size() == 1);
    }
    SECTION("the sign-in and the file don't follow a redirect") {
        farm.answer = [](const Farm::Request&, size_t) { return Farm::Answer{307, ""}; };
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.requests.size() == 1);
        CHECK(farm.errors.size() == 1);
    }
    SECTION("the farm stays away") {
        farm.answer = [](const Farm::Request&, size_t) { return Farm::Answer{503, ""}; };
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.errors.size() == 1);
    }
    SECTION("cancelled while it waits for the farm") {
        farm.answer = [](const Farm::Request&, size_t) { return Farm::Answer{503, ""}; };
        CHECK_FALSE(farm.send(TOKEN, [](size_t requests) { return requests == 1; }));
        CHECK(farm.cancel_told);
        CHECK(farm.errors.empty());
        CHECK(farm.requests.size() == 1);
    }
}

TEST_CASE("Hive farm: a send without an answer may be in the queue", "[HiveFarm]")
{
    using Result = FarmHost::Result;
    Farm farm;
    bool in_queue_now = false, checks_answer = true;
    // The farm takes the file, and the answer never arrives.
    farm.answer = [&](const Farm::Request& r, size_t) {
        if (r.method() == http::verb::get)
            return checks_answer ? Farm::Answer{200, in_queue_now ? R"({"prints":[{"name":"cube.gcode","order_id":"A-1"}]})" : R"({"prints":[{"name":"cube.gcode","order_id":""}]})"} : Farm::Answer{503, ""};
        return r.method() == http::verb::post ? Farm::Answer{farm.requests.empty() ? 201u : 403u, R"({"id":7})"} : Farm::Answer{0, {}, true};
    };
    const auto asked = [&] { return std::count_if(farm.requests.begin(), farm.requests.end(), [](const Farm::Request& r) { return r.method() == http::verb::get; }); };

    SECTION("the farm knows the print by its token") {
        in_queue_now = true;
        CHECK(farm.send(TOKEN));
        CHECK(farm.result == Result::Queued);
        CHECK(farm.errors.empty());
        CHECK(farm.requests.back().target() == "/api/v1/modules/com.github.aux.prusa3d.prusaslicer3-connector/farm/sent/0123456789abcdef0123456789abcdef");
        CHECK(unanswered_sends().size() == 1); // until the person was told
        forget_send(TOKEN);
        CHECK(unanswered_sends().empty());
    }
    SECTION("nobody knows, so the person has to look") {
        checks_answer = GENERATE(true, false);
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.result == Result::Unknown);
        REQUIRE(farm.errors.size() == 1);
        CHECK(farm.errors[0].find("may already be in its queue") != std::string::npos);
        CHECK(asked() == 3);
        const auto left = unanswered_sends();
        REQUIRE(left.size() == 1);
        CHECK((left[0].token == TOKEN && left[0].address == farm.address && left[0].user == "sam" && left[0].name == "cube.gcode" && left[0].old));
        boost::filesystem::ifstream in(farm.folder / "hive_sends.json");
        CHECK(std::string(std::istreambuf_iterator<char>(in), {}).find("synthetic") == std::string::npos); // no key on disk
    }
    SECTION("cancelled after the file went out") {
        in_queue_now = GENERATE(true, false);
        farm.answer = [&, before = farm.answer](const Farm::Request& r, size_t n) {
            if (r.method() == http::verb::put)
                std::this_thread::sleep_for(std::chrono::seconds(3)); // the farm still reads it
            return before(r, n);
        };
        // requests.size() == 1: the file's request is running, and only its body is left to wait for
        std::chrono::steady_clock::time_point since;
        CHECK_FALSE(farm.send(TOKEN, [&](size_t n) {
            if (n == 1 && since == std::chrono::steady_clock::time_point()) since = std::chrono::steady_clock::now();
            return n == 1 && std::chrono::steady_clock::now() - since > std::chrono::milliseconds(800);
        }));
        CHECK(farm.cancelled);
        CHECK(farm.errors.empty());
        CHECK(farm.result == (in_queue_now ? Result::Queued : Result::Unknown));
        CHECK(unanswered_sends().size() == 1);
    }
    SECTION("the farm said no, or never got the file: nothing to look for") {
        const unsigned status = GENERATE(422u, 503u);
        farm.answer = [status](const Farm::Request& r, size_t) { return r.method() == http::verb::post && status == 422 ? Farm::Answer{201, R"({"id":7})"} : Farm::Answer{status, ""}; };
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.result == Result::NotSent);
        CHECK(unanswered_sends().empty());
        CHECK(asked() == 0);
    }
    SECTION("the program closes") {
        close_requests(true);
        CHECK_FALSE(farm.send(TOKEN));
        close_requests(false);
        CHECK(farm.requests.empty());
        CHECK(farm.errors.empty());
    }
}

TEST_CASE("Hive farm: the record of unanswered sends", "[HiveFarm]")
{
    Farm farm;
    farm.answer = [](const Farm::Request& r, size_t) { return Farm::Answer{unsigned(r.method() == http::verb::post ? 201 : 200), R"({"id":7})"}; };
    const auto file = farm.folder / "hive_sends.json", next = farm.folder / "hive_sends.json.new";
    const auto read = [](const boost::filesystem::path& p) { boost::filesystem::ifstream in(p); return std::string(std::istreambuf_iterator<char>(in), {}); };
    // The copies kept aside.
    const auto aside = [&] {
        std::vector<std::string> out;
        for (const auto& f : boost::filesystem::directory_iterator(farm.folder))
            if (f.path().filename().string().find("damaged") != std::string::npos) out.push_back(read(f.path()));
        return out;
    };
    CHECK(unanswered_sends().empty());

    SECTION("nothing goes out when the record can't be written") {
        SECTION("the file can't be made") { boost::filesystem::create_directories(next / "x"); }
#ifdef __linux__
        SECTION("the disk is full") { boost::filesystem::create_symlink("/dev/full", next); }
#endif
        SECTION("the old file can't be replaced") { boost::filesystem::create_directories(file / "x"); }
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.requests.empty());
        REQUIRE(farm.errors.size() == 1);
        CHECK(farm.errors[0].find("settings folder") != std::string::npos);
    }
    SECTION("an older record survives a send that can't be written") {
        remember_send({"farm-00000000000000000000000000000001", "http://farm", "sam", "x"});
        boost::filesystem::create_directories(next / "x");
        CHECK_FALSE(farm.send(TOKEN));
        CHECK(farm.requests.empty());
        CHECK(unanswered_sends().size() == 1);
    }
    SECTION("no record is dropped to save space, and an existing file is replaced") {
        for (int i = 10; i < 50; ++i)
            remember_send({"farm-000000000000000000000000000000" + std::to_string(i), "http://farm", "sam", "x"});
        CHECK(farm.send(TOKEN));
        CHECK(unanswered_sends().size() == 41);
    }
    SECTION("a damaged file is kept aside") {
        const std::string damaged = GENERATE(std::string("half a fi"), std::string(R"([{"token":"farm-../../x"}, 7, {"token":"farm-00000000000000000000000000000001","name":"Zo\u00eb"}])"));
        const size_t      good    = damaged.front() == '[' ? 1 : 0;
        { boost::filesystem::ofstream(file) << damaged; }
        CHECK(unanswered_sends().size() == good);
        if (good) CHECK(unanswered_sends()[0].name == "Zoë");
        CHECK(aside().empty()); // looking changes nothing
        CHECK(farm.send(TOKEN));
        CHECK(aside() == std::vector<std::string>{damaged});
        CHECK(unanswered_sends().size() == good + 1);
    }
}

TEST_CASE("Hive farm: closing ends a request that waits", "[HiveFarm]")
{
    boost::asio::io_context io;
    tcp::acceptor silent(io, {boost::asio::ip::make_address("127.0.0.1"), 0}); // takes the connection and never answers
    Credential c;
    c.address = "http://127.0.0.1:" + std::to_string(silent.local_endpoint().port());
    c.token   = "synthetic";
    const auto  start = std::chrono::steady_clock::now();
    std::thread closer([] { std::this_thread::sleep_for(std::chrono::milliseconds(300)); close_requests(true); });
    CHECK(printers(c).status == 0);
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(3));
    closer.join();
    close_requests(false);
}
