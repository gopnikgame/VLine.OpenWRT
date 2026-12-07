local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local host = "router.example.test"

assert(core.ipv4_number("0.0.0.0") == 0)
assert(core.ipv4_number("255.255.255.255") == 4294967295)
assert(core.ipv4_number("192.168.1.1") == 3232235777)
for _, malformed in ipairs({ true, {}, "1.02.3.4", "256.0.0.0", "1.2.3", "::1" }) do
    assert(core.ipv4_number(malformed) == nil)
    assert(core.https_resolve(host, { "1.1.1.1", malformed }) == nil)
end
assert(core.https_resolve(host, { "1.1.1.1", "8.8.8.8" }) == host .. ":443:1.1.1.1,8.8.8.8")
assert(core.https_resolve(host, { "1.1.1.1", "192.168.1.1" }) == nil)
assert(core.https_resolve(host, {}) == nil)

-- HTTPS downloads and Xray server resolution have different existing answer limits.
local answers = {}
for index = 1, 16 do answers[index] = "8.8.8." .. index end
assert(core.https_resolve(host, answers))
answers[17] = "1.1.1.1"
assert(core.https_resolve(host, answers) == nil)
assert(core.public_ipv4_list(answers, 32) == answers)
