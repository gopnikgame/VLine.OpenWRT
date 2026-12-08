return function(directory, json, core)
    local platform = dofile(directory .. "platform.lua")
    local connection, dns

    local function load_connection()
        local device = dofile(directory .. "device.lua")(platform)
        local shares = dofile(directory .. "server_protocols.lua")(json, core)
        local tunnels = dofile(directory .. "tunnel_profiles.lua")(json, core)
        local subscription = dofile(directory .. "subscription.lua")(json, platform, core, device, shares, tunnels)
        local probe = dofile(directory .. "probe.lua")(json, platform, core, subscription.hysteria_auth, shares, tunnels)
        local capture = dofile(directory .. "capture.lua")(json, platform, core)
        local service = dofile(directory .. "service.lua")(json, platform, capture.port)
        local geodata = dofile(directory .. "geodata.lua")(json, platform, core)
        local routing = dofile(directory .. "routing.lua")(json, platform, core, geodata)
        local guard = dofile(directory .. "guard.lua")(json, platform, capture.validate, core.ipv4_number)
        return dofile(directory .. "connection.lua")(json, platform, core, subscription, probe, capture,
            service, routing, guard, device, directory)
    end

    local function handle(action, params)
        if action == "dns_settings" or action == "check_dns" or action == "apply_dns" then
            if not dns then
                local profiles = dofile(directory .. "dns_profiles.lua")(core)
                dns = dofile(directory .. "dns.lua")(json, platform, profiles)
            end
            return platform.with_lock(function()
                return platform.with_workspace(function(dir) return dns.handle(dir, action, params) end)
            end)
        end
        if not connection then connection = load_connection() end
        return connection.handle(action, params)
    end

    return { handle = handle }, platform
end
