local directory = "/usr/lib/vpn-routing/"
local worker = "luci/runtime/failover.lua"
local duration, secret = 3, "private-probe-credential"

local function run(args, outcomes, expected_sleeps, expected_exit)
    local calls, sleeps, now, flushed = 0, 0, 100, 0
    local output, errors, halted = {}, {}, {}
    local exit_code
    local platform = {
        uptime = function() return now end,
        sleep = function(seconds)
            sleeps = sleeps + 1
            assert(seconds == expected_sleeps[sleeps], "unexpected delay: " .. seconds)
            now = now + seconds
            if sleeps == #expected_sleeps then error(halted, 0) end
        end,
    }
    local backend = {
        handle = function(action, params)
            assert(action == "failover_tick" and next(params) == nil)
            calls = calls + 1
            now = now + duration
            local outcome = assert(outcomes[calls], "unexpected tick")
            if outcome.state then
                return { state = outcome.state, transition = outcome.transition, link = secret }
            end
            return nil, outcome.err
        end,
    }
    local env = setmetatable({
        arg = args,
        print = function(message) output[#output + 1] = message end,
        io = {
            stdout = { flush = function() flushed = flushed + 1 end },
            stderr = { write = function(_, message) errors[#errors + 1] = message end },
        },
        os = { exit = function(code)
            exit_code = code
            error(halted, 0)
        end },
        loadfile = function(path)
            assert(path == directory .. "route_core.lua")
            return function() return {} end
        end,
        dofile = function(path)
            if path == directory .. "route_json.lua" then return {} end
            assert(path == directory .. "backend.lua")
            return function() return backend, platform end
        end,
    }, { __index = _G })

    local ok, failure = pcall(setfenv(assert(loadfile(worker)), env))
    assert(not ok and failure == halted, tostring(failure))
    assert(exit_code == expected_exit and calls == #outcomes and sleeps == #expected_sleeps)
    assert(flushed == #output)
    assert(not (table.concat(output) .. table.concat(errors)):find(secret, 1, true))
    return output, errors
end

local stdout, stderr = run({}, {
    { state = "idle" },
    { state = "unavailable" },
    { state = "unavailable" },
    { state = "unavailable" },
    { state = "unavailable" },
    { err = "operation_pending" },
    { state = "standby", transition = "failure" },
    { state = "standby" },
    { state = "monitoring", transition = "return" },
    { err = "memory_pressure" },
    { err = "memory_pressure" },
    { err = secret },
    { state = secret },
    { state = "paused" },
    { state = "unavailable" },
}, { 10, 27, 27, 57, 117, 117, 2, 27, 27, 27, 27, 57, 117, 117, 27, 27 })
assert(#stdout == 4 and #stderr == 2)
assert(stdout[1] == "VPN Routing failover (unavailable).")
assert(stdout[2] == "VPN Routing failover (switched to reserve).")
assert(stdout[3] == "VPN Routing failover (returned to primary).")
assert(stdout[4] == "VPN Routing failover (unavailable).")
assert(stderr[1] == "VPN Routing failover (deferred for memory pressure).\n")
assert(stderr[2] == "VPN Routing failover (failed).\n")

stdout, stderr = run({ "once" }, { { state = "monitoring", transition = secret } }, {}, 0)
assert(#stdout == 1 and #stderr == 0 and stdout[1] == "VPN Routing failover (monitoring).")

stdout, stderr = run({ "once" }, { { err = "operation_pending" } }, {}, 1)
assert(#stdout == 0 and #stderr == 1 and stderr[1] == "VPN Routing failover (busy).\n")

print("failover worker tests passed")
