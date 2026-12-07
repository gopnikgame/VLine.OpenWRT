-- Parse DNS upstreams and recognize the exact dnsproxy configuration owned by this package.
local PROXY_PORT = 61230
local PROXY_TARGET = "127.0.0.1#" .. PROXY_PORT
local DNSCRYPT = "127.0.0.10"
local PRESETS = {
    dnscrypt = { servers = { DNSCRYPT } },
    yandex = { servers = { "77.88.8.8", "77.88.8.1" } },
    adguard_doh = { address = "https://dns.adguard-dns.com/dns-query", bootstrap = "94.140.14.14" },
    adguard_dot = { address = "tls://dns.adguard-dns.com", bootstrap = "94.140.14.14" },
    adguard_doq = { address = "quic://dns.adguard-dns.com", bootstrap = "94.140.14.14" },
    cloudflare_doh = { address = "https://cloudflare-dns.com/dns-query", bootstrap = "1.1.1.1" },
    cloudflare_dot = { address = "tls://one.one.one.one", bootstrap = "1.1.1.1" },
}

local function port_number(value)
    if not value or not value:match("^[1-9]%d*$") or #value > 5 then return nil end
    local port = tonumber(value)
    if port <= 65535 then return port end
end

return function(core)
    local function unicast(value)
        local octets = core.ipv4_octets(value)
        if octets and octets[1] > 0 and octets[1] < 224
            and not (octets[1] == 169 and octets[2] == 254) then
            return octets
        end
    end

    local function plain_target(value)
        local host, raw_port = value:match("^([%d.]+)#(%d+)$")
        host = host or value
        local port = raw_port and port_number(raw_port) or not raw_port and 53
        if port and unicast(host) then
            return port == 53 and host or host .. "#" .. port, host, port
        end
    end

    local function encrypted_target(value)
        local scheme, authority, path = value:match("^(%a+)://([^/]+)(.*)$")
        if scheme ~= "https" and scheme ~= "tls" and scheme ~= "quic" then return nil end
        local host, raw_port = authority:match("^([%w%.%-]+):(%d+)$")
        host = host or authority
        local numeric = unicast(host)
        if not numeric and (not core.valid_domain(host) or not host:match("%.[%a][%w%-]*$")) then
            return nil
        end
        if (raw_port and not port_number(raw_port)) or (scheme == "https" and not path:match("^/[%w/_%.~%-]+$"))
            or (scheme ~= "https" and path ~= "") then
            return nil
        end
        return host, numeric ~= nil
    end

    local function requested(params)
        local id = params.profile
        if PRESETS[id] then
            if params.address ~= nil or params.bootstrap ~= nil then return nil end
            local preset = PRESETS[id]
            return { profile = id, servers = preset.servers or { PROXY_TARGET },
                address = preset.address, bootstrap = preset.bootstrap, encrypted = preset.address ~= nil }
        end
        if id ~= "custom" or type(params.address) ~= "string" or #params.address > 384 then return nil end
        local address, bootstrap = params.address, params.bootstrap
        local plain = plain_target(address)
        if plain then
            if bootstrap ~= nil or plain == PROXY_TARGET or plain == "127.0.0.1" then return nil end
            return { profile = id, servers = { plain }, address = plain }
        end
        local host, numeric = encrypted_target(address)
        if not host then return nil end
        if bootstrap ~= nil then
            if type(bootstrap) ~= "string" or not unicast(bootstrap) or bootstrap == "127.0.0.1" then return nil end
        elseif not numeric then
            bootstrap = "1.1.1.1"
        end
        return { profile = id, servers = { PROXY_TARGET }, encrypted = true,
            address = address, bootstrap = bootstrap }
    end

    local function proxy_config(config, enabled)
        local lines = {
            "config dnsproxy 'global'",
            "\toption vpn_profile '" .. config.profile .. "'",
            "\toption enabled '" .. (enabled and "1" or "0") .. "'",
            "\tlist listen_addr '127.0.0.1'",
            "\tlist listen_port '" .. PROXY_PORT .. "'",
            "\toption timeout '3s'",
            "",
            "config dnsproxy 'servers'",
            "\tlist upstream '" .. config.address .. "'",
        }
        if config.bootstrap then lines[#lines + 1] = "\tlist bootstrap '" .. config.bootstrap .. "'" end
        return table.concat(lines, "\n") .. "\n"
    end

    local function owned_proxy(bytes)
        local id = bytes and bytes:match("\n\toption vpn_profile '([%w_]+)'\n")
        if not id then return nil end
        local params = { profile = id }
        if id == "custom" then
            params.address = bytes:match("\n\tlist upstream '([^'\n]+)'\n")
            params.bootstrap = bytes:match("\n\tlist bootstrap '([^'\n]+)'\n")
        end
        local config = requested(params)
        if not config or not config.encrypted then return nil end
        if bytes == proxy_config(config, true) then return config, true end
        if bytes == proxy_config(config, false) then return config, false end
    end

    return {
        presets = PRESETS, dnscrypt = DNSCRYPT, proxy_target = PROXY_TARGET, proxy_port = PROXY_PORT,
        port_number = port_number, unicast = unicast, plain_target = plain_target,
        requested = requested, proxy_config = proxy_config, owned_proxy = owned_proxy,
    }
end
