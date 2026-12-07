local json = dofile("route_json.lua")
local reply = "{}"
local config_present = false
local config = "/var/run/vpn-routing/xray.json"
local xray = "/usr/libexec/vpn-routing/deps/xray"
local platform = {
    runtime_dir = "/var/run/vpn-routing",
    dependency = function() return xray end,
    run = function(argv)
        assert(argv[5] == '{"name":"vpn-routing-xray","verbose":true}')
        return 0
    end,
    read = function(path)
        assert(path == "/tmp/work/service")
        return reply
    end,
    lstat = function(path)
        assert(path == config)
        return config_present
    end,
}
local service = dofile("luci/runtime/service.lua")(json, platform, 61229)

assert(service.can_start("/tmp/work"))
reply = '{"vpn-routing-xray":{}}'
assert(service.inspect("/tmp/work") == "absent")
assert(service.can_start("/tmp/work"))
reply = '{"vpn-routing-xray":{"triggers":[]}}'
assert(service.can_start("/tmp/work"))
reply = '{"vpn-routing-xray":{"triggers":[["config.change"]]}}'
assert(not service.can_start("/tmp/work"))

reply = '{"vpn-routing-xray":{"triggers":[]}}'
config_present = true
assert(not service.can_start("/tmp/work"))
config_present = false

reply = '{"vpn-routing-xray":false}'
assert(not service.can_start("/tmp/work"))
reply = '{"vpn-routing-xray":{"instances":{"main":{"command":["/bin/other"]}}}}'
assert(service.inspect("/tmp/work") == nil)
assert(not service.can_start("/tmp/work"))

reply = json.encode(json.object({
    ["vpn-routing-xray"] = json.object({ instances = json.object({
        main = json.object({ command = json.array({ xray, "run", "-config", config }) }),
    }) }),
}))
assert(service.inspect("/tmp/work") == "partial")
assert(not service.can_start("/tmp/work"))
