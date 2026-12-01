local directory = "/usr/lib/vpn-routing/"
local json = dofile(directory .. "route_json.lua")
local core = assert(loadfile(directory .. "route_core.lua"))(json)
local backend, platform = dofile(directory .. "backend.lua")(directory, json, core)

local interval, retry_limit = 30, 120
local states = { idle = true, monitoring = true, standby = true, unavailable = true, paused = true }
local transitions = { failure = "switched to reserve", ["return"] = "returned to primary" }
local failures = {
    operation_pending = "busy",
    memory_pressure = "deferred for memory pressure",
    rollback_failed = "recovery pending",
}

local once = arg and arg[1] == "once"
local retry_delay, last_report = interval, nil
if not once then platform.sleep(10) end

while true do
    local started = platform.uptime()
    local result, err = backend.handle("failover_tick", {})
    local state = result and result.state
    local delay = interval

    if states[state] then
        if state == "unavailable" then
            delay = retry_delay
            retry_delay = math.min(retry_delay * 2, retry_limit)
        else
            retry_delay = interval
        end
        local transition = transitions[result.transition]
        if transition or once or (state == "unavailable" and last_report ~= state) then
            print("VPN Routing failover (" .. (transition or state) .. ").")
            io.stdout:flush()
        end
        last_report = state
        if once then os.exit(0) end
    elseif err == "operation_pending" and not once then
        delay = 5
    else
        local report = failures[err] or "failed"
        if once or last_report ~= report then
            io.stderr:write("VPN Routing failover (" .. report .. ").\n")
        end
        last_report = report
        if once then os.exit(1) end
        delay = retry_delay
        retry_delay = math.min(retry_delay * 2, retry_limit)
    end

    platform.sleep(math.max(1, delay - (platform.uptime() - started)))
end
