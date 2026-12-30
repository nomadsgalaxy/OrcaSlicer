#include <catch2/catch_all.hpp>

#include <functional>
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
    CHECK(normalize_address("http://farm.example.com") == "http://farm.example.com");
    for (const char* bad : {"", "   ", "ftp://farm", "http://", "farm local", "http://me:secret@farm", "farm?x", "farm#x", "farm:0", "farm:99999", "farm\\x", "farm\nx"})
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
    const auto printers = parse_printers(R"({"printers":[{"uuid":"u","name":"U1 left","model":"U1","tools":{
        "1":{"features":{"nozzle_diameter":0.4},"material_package_instance":{"package":{"material":{"type":"PETG","primary_color":{"color_rgba":"#ff8800FF"}}}}},
        "0":{"features":null,"material_package_instance":null},
        "0.4":{}, "99":{}}}, {"name":"no id"}, 7]})");
    REQUIRE(printers.size() == 1);
    CHECK((printers[0].model == "U1" && printers[0].nozzle == 0.4));
    REQUIRE(printers[0].heads.size() == 2);
    CHECK(printers[0].heads[0].type.empty());
    CHECK((printers[0].heads[1].type == "PETG" && printers[0].heads[1].color == "#FF8800"));
    CHECK(parse_printers("<html>").empty());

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
    bool                     cancel_told = false, said_completed = false;

    bool send(const std::string& uuid, std::function<bool(size_t)> cancel = nullptr)
    {
        boost::asio::io_context io;
        tcp::acceptor acceptor(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
        accept(acceptor);
        std::thread server([&] { io.run(); });
        const ScopeGuard stop([&] { io.stop(); server.join(); });

        const ScopedTemporaryFile file;
        boost::filesystem::ofstream(file.path()) << "; test plate\n";
        PrintHostUpload data;
        data.source_path = file.path();
        data.upload_path = "cube.gcode";
        Credential c;
        c.address = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());
        c.token   = "synthetic";
        FarmHost host(c, {{"action", "PRINT"}, {"printer_uuid", uuid}, {"sender", "Sam"}, {"team_id", 1}, {"data", {{"sender", "Sam"}}}}, [this](bool, unsigned status) { last_status = status; });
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
