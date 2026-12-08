-- A subscription response is data. Only supported share links can become candidates.
local BODY_LIMIT = 512 * 1024
local URL_LIMIT = 8192
local SERVER_LIMIT = 256
local NAME_LIMIT = 160
local SUPPORT_ID_LIMIT = 64
local DEFAULT_USER_AGENT = "Happ/1.0"
local MAX_EXACT_INTEGER = 9007199254740991
local UUID_PATTERN = "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$"
local URI_CHARS = "^[A-Za-z0-9%-._~:/?%[%]@!$&'()*+,;=%%]*$"
local function uri_bytes(value)
    return value:match(URI_CHARS) and not value:gsub("%%%x%x", ""):find("%", 1, true)
end

local function percent_decode(value)
    return (value:gsub("%%(%x%x)", function(byte)
        return string.char(tonumber(byte, 16))
    end))
end

local function dns_name(host, core)
    -- A public DNS suffix excludes libcurl's alternative spellings of IPv4 literals.
    return core.valid_domain(host) and host:match("%.[A-Za-z][A-Za-z0-9%-]*$")
end

local function subscription_url(url, core)
    if type(url) ~= "string" or #url > URL_LIMIT or not uri_bytes(url) then return nil end
    local authority, suffix = url:match("^[Hh][Tt][Tt][Pp][Ss]://([^/?]+)(.*)$")
    if not authority then return nil end
    local host, port = authority:match("^([A-Za-z0-9.%-]+):?(%d*)$")
    if not host or not dns_name(host, core) or (port ~= "" and port ~= "443") then return nil end
    host = host:lower()
    if authority:lower() ~= host and authority:lower() ~= host .. ":443" then return nil end
    return host, "https://" .. host .. suffix
end

local function ascii_space(byte)
    return byte == 32 or (byte >= 9 and byte <= 13)
end

local function trim(value)
    local first, last = 1, #value
    while first <= last and ascii_space(value:byte(first)) do first = first + 1 end
    while last >= first and ascii_space(value:byte(last)) do last = last - 1 end
    return value:sub(first, last)
end

local function safe_utf8(value)
    local pos = 1
    while pos <= #value do
        local first = value:byte(pos)
        local width, code, minimum
        if first < 0x80 then
            width, code, minimum = 1, first, 0
        elseif first >= 0xc2 and first <= 0xdf then
            width, code, minimum = 2, first - 0xc0, 0x80
        elseif first >= 0xe0 and first <= 0xef then
            width, code, minimum = 3, first - 0xe0, 0x800
        elseif first >= 0xf0 and first <= 0xf4 then
            width, code, minimum = 4, first - 0xf0, 0x10000
        else
            return false
        end
        for offset = 1, width - 1 do
            local next_byte = value:byte(pos + offset)
            if not next_byte or next_byte < 0x80 or next_byte > 0xbf then return false end
            code = code * 64 + next_byte - 0x80
        end
        if code < minimum or code > 0x10ffff or (code >= 0xd800 and code <= 0xdfff)
            or code < 0x20 or (code >= 0x7f and code <= 0x9f) or code == 0x61c
            or code == 0x200e or code == 0x200f or code == 0x2028 or code == 0x2029
            or (code >= 0x202a and code <= 0x202e) or (code >= 0x2066 and code <= 0x2069) then
            return false
        end
        pos = pos + width
    end
    return true
end

local function contains_credentials(name, credentials)
    local lower = name:lower()
    for _, secret in ipairs(credentials or {}) do
        if secret ~= "" then
            local term = secret:lower()
            local pos = 1
            while true do
                local first, last = lower:find(term, pos, true)
                if not first then break end
                -- A short login such as "ca" can also occur inside an ordinary name like Canada.
                local left = first > 1 and lower:sub(first - 1, first - 1) or ""
                local right = lower:sub(last + 1, last + 1)
                if #term >= 4 or (not left:match("[%w\128-\255]") and not right:match("[%w\128-\255]")) then return true end
                pos = last + 1
            end
        end
    end
    return false
end

local function safe_name(name, credentials)
    return name ~= "" and #name <= NAME_LIMIT and safe_utf8(name)
        and not name:find("[<>]") and not percent_decode(name):find("://", 1, true)
        and not contains_credentials(name, credentials) and not contains_credentials(percent_decode(name), credentials)
end

local function display_name(fragment, node, position)
    local name = node.name
    if fragment ~= "" then
        name = nil
        if #fragment <= NAME_LIMIT * 3 and not fragment:gsub("%%%x%x", ""):find("%", 1, true) then
            name = trim(percent_decode(fragment))
            if node.protocol ~= "vless" and name:find("%%%x%x") then name = nil end
        end
    end
    if name and safe_name(name, node.credentials) then return name end
    return "Сервер " .. position
end

local function public_node(host, port, core)
    return #port <= 5 and tonumber(port) <= 65535
        and (core.public_ipv4(host) or dns_name(host, core))
end

local function hysteria_auth(link, core)
    if not uri_bytes(link) then return nil end
    local scheme, userinfo, hostport, suffix = link:match("^([a-z0-9]+)://([^@/?]+)@([^/?]+)(.*)$")
    if scheme ~= "hysteria2" and scheme ~= "hy2" then return nil end
    local host, port = hostport:match("^([A-Za-z0-9.%-]+):([1-9]%d*)$")
    if not host then host, port = hostport:match("^([A-Za-z0-9.%-]+)$"), "443" end
    if not host or not public_node(host, port, core) then return nil end
    local query = suffix:match("^/?%?(.*)$")
    if not query and suffix ~= "" and suffix ~= "/" then return nil end
    local params = {}
    if query and query ~= "" then
        for pair in (query .. "&"):gmatch("([^&]*)&") do
            local key, value = pair:match("^([^=]+)=(.*)$")
            if not key then return nil end
            key, value = percent_decode(key), percent_decode(value)
            if params[key] ~= nil or (key ~= "sni" and key ~= "alpn" and key ~= "insecure") then return nil end
            params[key] = value
        end
    end
    if (params.sni and not core.valid_domain(params.sni))
        or (params.alpn and params.alpn ~= "h3")
        or (params.insecure and params.insecure ~= "0" and params.insecure ~= "false") then return nil end
    local auth = percent_decode(userinfo)
    if #auth > 512 or not safe_utf8(auth) then return nil end
    return auth
end

local function query_field(link, field)
    for name, value in link:gmatch("[?&]([^=&?#]+)=([^&#]*)") do
        if percent_decode(name) == field then return percent_decode(value):lower() end
    end
end

local function parse_link(line, core, shares, tunnels)
    if type(line) ~= "string" or #line > URL_LIMIT then return nil end
    local link, fragment = line:match("^([^#]*)#?(.*)$")
    if not link or not uri_bytes(link) then return nil end
    local uuid, host, port, tail = link:match("^vless://([%x%-]+)@([A-Za-z0-9.%-]+):([1-9]%d*)(.*)$")
    local node
    if uuid and uuid:match(UUID_PATTERN) and public_node(host, port, core)
        and (tail == "" or tail:sub(1, 1) == "?") then
        node = { protocol = "vless", transport = query_field(link, "type") or "tcp",
            security = query_field(link, "security"), host = host, port = tonumber(port), credentials = { uuid } }
    elseif link:match("^hy2://") or link:match("^hysteria2://") then
        local auth = hysteria_auth(link, core)
        if auth then
            host, port = link:match("^[^:]+://[^@/?]+@([A-Za-z0-9.%-]+):?(%d*)")
            node = { protocol = "hysteria2", transport = "quic", security = "tls", host = host,
                port = tonumber(port) or 443, credentials = { auth, auth:match("^[^:]+:(.+)$") } }
        end
    elseif tunnels and link:match("^xray%-profile://") then
        node = tunnels.parse(link)
    elseif shares then
        node = shares.parse(link)
    end
    if node then return link, fragment, node end
end

local protocol_labels = { vless = "VLESS", vmess = "VMess", hysteria2 = "Hysteria2", trojan = "Trojan",
    shadowsocks = "Shadowsocks", socks = "SOCKS5", socks5 = "SOCKS5", http = "HTTP", https = "HTTPS",
    masque = "MASQUE", wireguard = "WireGuard" }
local transport_labels = { tcp = "TCP", raw = "TCP", udp = "UDP", ws = "WebSocket", websocket = "WebSocket",
    httpupgrade = "HTTPUpgrade", xhttp = "XHTTP", splithttp = "XHTTP", grpc = "gRPC", quic = "QUIC",
    h2 = "HTTP/2", h3 = "HTTP/3" }
local security_labels = { tls = "TLS", reality = "REALITY", aead = "AEAD", ["aead-2022"] = "AEAD-2022",
    ["2022"] = "AEAD-2022", wireguard = "Noise", noise = "Noise", none = "Без TLS" }

local function server_details(node, format, json)
    if not node or not protocol_labels[node.protocol] then return nil end
    local http = node.protocol == "http" or node.protocol == "https"
    local protocol = http and node.security == "tls" and "HTTPS" or protocol_labels[node.protocol]
    return json.object({ protocol = protocol, transport = transport_labels[node.transport],
        security = security_labels[node.security], tcpOnly = http or nil,
        format = (format == "JSON" or format == "CONF") and format or nil })
end

local function routing_offer(line, core)
    local payload = line:match("^happ://routing/onadd/(.+)$") or line:match("^happ://routing/add/(.+)$")
    if payload then
        if #payload > 4 * math.ceil(core.profile_limit / 3) then return nil end
        local ok = pcall(core.decode_base64, payload, core.profile_limit)
        if ok then return "happ", "happ://routing/onadd/" .. payload end
        return nil
    end
    local url = line:match("^incy://autorouting/onadd/(.+)$") or line:match("^incy://autorouting/add/(.+)$")
        or line:match("^://autorouting/onadd/(.+)$") or line:match("^://autorouting/add/(.+)$")
    if url and #url <= 512 then
        -- Match the compiler's exact-URL policy, including its plain-path restriction.
        local host, path = url:match("^https://([a-z0-9.%-]+)(/[A-Za-z0-9._~/%-]+)$")
        if not host or not dns_name(host, core) then return nil end
        for segment in path:gmatch("[^/]+") do
            if segment == "." or segment == ".." then return nil end
        end
        return "incy", "incy://autorouting/onadd/" .. url
    end
end

local function add_offer(offers, line, core)
    local source, value = routing_offer(line, core)
    if not source then return nil, "routing_invalid" end
    if offers[source] and offers[source] ~= value then return nil, "routing_ambiguous" end
    offers[source] = value
    return true
end

local METADATA_NAMES = {
    ["profile-title"] = "title", ["subscription-userinfo"] = "traffic", announce = "announce",
    ["support-id"] = "support_id", ["x-support-id"] = "support_id",
}

local function header_text(value, core, limit)
    if type(value) ~= "string" then return nil end
    if value:sub(1, 7):lower() == "base64:" then
        local ok, decoded = pcall(core.decode_base64, value:sub(8), limit)
        if not ok then return nil end
        value = decoded
    end
    if #value <= limit then return trim(value) end
end

local function provider_name(value, core)
    local name = header_text(value, core, NAME_LIMIT)
    if name and name ~= "" and safe_utf8(name) and not name:find("[<>]")
        and not percent_decode(name):find("://", 1, true) then
        return name
    end
end

local function traffic_integer(value)
    if #value > 16 or not value:match("^[0-9]+$") then return nil end
    local number = tonumber(value)
    if number <= MAX_EXACT_INTEGER then return number end
end

local function traffic_values(value)
    if type(value) ~= "string" or #value > 1024 then return nil end
    local counters = {}
    for item in value:gmatch("[^;]+") do
        local key, amount = item:match("^[ \t]*([A-Za-z]+)[ \t]*=[ \t]*(.-)[ \t]*$")
        key = key and key:lower()
        if key == "upload" or key == "download" or key == "total" then
            counters[key] = counters[key] == nil and traffic_integer(amount) or false
        end
    end
    local used
    if counters.upload and counters.download and counters.upload <= MAX_EXACT_INTEGER - counters.download then
        used = counters.upload + counters.download
    end
    return used, counters.total or nil
end

local function valid_support_id(value)
    return type(value) == "string" and #value <= SUPPORT_ID_LIMIT and value:match("^[A-Za-z0-9][A-Za-z0-9._%-]*$") ~= nil
end

local function announcement_id(value, core)
    local announcement = header_text(value, core, 4096)
    if not announcement then return nil end
    local support_id
    for start_pos, candidate, next_pos in announcement:gmatch("()Ваш[ \t]+ID[ \t]*:[ \t]*([A-Za-z0-9._%-]+)()") do
        if valid_support_id(candidate) and (start_pos == 1 or ascii_space(announcement:byte(start_pos - 1)))
            and (next_pos > #announcement or ascii_space(announcement:byte(next_pos))) then
            if support_id then return nil end
            support_id = candidate
        end
    end
    return support_id
end

local function subscription_metadata(values, core, json)
    local provider = provider_name(values.title, core)
    local used, limit = traffic_values(values.traffic)
    local support_id = valid_support_id(values.support_id) and values.support_id or announcement_id(values.announce, core)
    if provider or used or limit or support_id then
        return json.object({ provider = provider, usedBytes = used, limitBytes = limit, supportId = support_id })
    end
end

local function response_headers(input, core)
    if type(input) ~= "string" or #input > core.headers_limit then return nil, "routing_invalid" end
    input = input:gsub("\r\n", "\n")
    if input:find("[%z\1-\8\11-\31\127]") then return nil, "routing_invalid" end
    local offers, metadata, status, final, closed = {}, {}, nil, false, true
    for line in input:gmatch("([^\n]*)\n") do
        if closed then
            local version, code, reason = line:match("^HTTP/([0-9.]+) (%d%d%d)(.*)$")
            if final or not ({ ["1.0"] = true, ["1.1"] = true, ["2"] = true, ["3"] = true })[version]
                or (code ~= "200" and code:sub(1, 1) ~= "1")
                or (reason ~= "" and reason:sub(1, 1) ~= " ") then return nil, "routing_invalid" end
            status, closed = code, false
        elseif line == "" then
            closed, final = true, status == "200"
        else
            local name, value = line:match("^([!#$%%&'*+.^_\96|~0-9A-Za-z%-]+):[ \t]*(.-)[ \t]*$")
            if not name then return nil, "routing_invalid" end
            if status == "200" then
                name = name:lower()
                if name == "routing" or name == "autorouting" then
                    local expected = name == "routing" and "happ" or "incy"
                    local source = routing_offer(value, core)
                    if source ~= expected then return nil, "routing_invalid" end
                    local ok, err = add_offer(offers, value, core)
                    if not ok then return nil, err end
                elseif METADATA_NAMES[name] then
                    local field = METADATA_NAMES[name]
                    metadata[field] = metadata[field] == nil and value or false
                end
            end
        end
    end
    if not final or not closed or input:sub(-2) ~= "\n\n" then return nil, "routing_invalid" end
    return offers, nil, metadata
end

local function object_fields(value, fields, json)
    if not json.is_object(value) then return false end
    for field in pairs(value) do
        if not fields[field] then return false end
    end
    return true
end

local function single_object(value, json)
    if json.is_array(value) and #value == 1 and json.is_object(value[1]) then return value[1] end
end

local function option_text(value, limit)
    return type(value) == "string" and #value <= limit
        and not value:find("[%z\1-\31\127]") and value == trim(value)
end

local function default(value, fallback)
    if value == nil then return fallback end
    return value
end

local function percent_encode(value)
    return (value:gsub("[^A-Za-z0-9._~%-]", function(byte) return ("%%%02X"):format(byte:byte()) end))
end

local transport_settings = { ws = "wsSettings", grpc = "grpcSettings", xhttp = "xhttpSettings",
    httpupgrade = "httpupgradeSettings", splithttp = "splithttpSettings" }

local function stream_options(stream, address, core, json, plain)
    if stream == nil and plain then stream = json.object() end
    if not json.is_object(stream) then return nil end
    local network, security = default(stream.network, "tcp"), default(stream.security, "none")
    local options = { type = network, security = security }
    local allowed = { network = true, security = true, tlsSettings = true, realitySettings = true }
    if network == "tcp" or network == "raw" then
        allowed.tcpSettings, allowed.rawSettings = true, true
        if stream.tcpSettings ~= nil and stream.rawSettings ~= nil then return nil end
        local tcp = default(stream.tcpSettings, stream.rawSettings)
        if tcp ~= nil then
            if not object_fields(tcp, { header = true }, json) then return nil end
            local header = tcp.header
            if header ~= nil and (not object_fields(header, { type = true }, json)
                or (header.type ~= nil and header.type ~= "none")) then return nil end
        end
    elseif transport_settings[network] then
        local field = transport_settings[network]
        allowed[field] = true
        local settings = default(stream[field], json.object())
        if network == "grpc" then
            if not object_fields(settings, { serviceName = true, authority = true, multiMode = true }, json)
                or (settings.multiMode ~= nil and type(settings.multiMode) ~= "boolean") then return nil end
            options.serviceName, options.authority = settings.serviceName, settings.authority
            if settings.multiMode then options.mode = "multi" end
        else
            local xhttp = network == "xhttp" or network == "splithttp"
            if not object_fields(settings, { host = true, path = true, headers = network == "ws", mode = xhttp }, json) then return nil end
            options.host, options.path, options.mode = settings.host, settings.path, settings.mode
            if settings.headers then
                if not object_fields(settings.headers, { Host = true, host = true }, json) then return nil end
                for _, host in pairs(settings.headers) do
                    if options.host and host ~= options.host then return nil end
                    options.host = host
                end
            end
        end
        for _, value in pairs(options) do if not option_text(value, 2048) then return nil end end
    else
        return nil
    end
    if not object_fields(stream, allowed, json) then return nil end
    if security == "none" and plain and not stream.tlsSettings and not stream.realitySettings then return options end
    if stream.security == "tls" and stream.realitySettings == nil then
        local tls = default(stream.tlsSettings, json.object())
        if not object_fields(tls, { serverName = true, fingerprint = true, alpn = true,
            allowInsecure = true, useSystemCA = true }, json)
            or (tls.allowInsecure ~= nil and tls.allowInsecure ~= false)
            or (tls.useSystemCA ~= nil and tls.useSystemCA ~= true) then return nil end
        options.sni, options.fp = default(tls.serverName, ""), default(tls.fingerprint, "")
        if options.sni == "" then options.sni = address end
        if tls.alpn ~= nil then
            if not json.is_array(tls.alpn) or #tls.alpn > 8 then return nil end
            for _, token in ipairs(tls.alpn) do
                if not option_text(token, 32) or token == "" or token:find(",", 1, true) then return nil end
            end
            if #tls.alpn > 0 then options.alpn = table.concat(tls.alpn, ",") end
        end
    elseif stream.security == "reality" and stream.tlsSettings == nil then
        local reality = stream.realitySettings
        if not object_fields(reality, { serverName = true, fingerprint = true, publicKey = true,
            password = true, shortId = true, spiderX = true, show = true }, json)
            or (reality.show ~= nil and reality.show ~= false)
            or (reality.publicKey ~= nil and reality.password ~= nil and reality.publicKey ~= reality.password) then
            return nil
        end
        options.sni, options.fp = reality.serverName, default(reality.fingerprint, "")
        options.pbk = default(reality.publicKey, reality.password)
        options.sid, options.spx = default(reality.shortId, ""), default(reality.spiderX, "/")
        if options.spx == "" then options.spx = "/" end
        if type(options.pbk) ~= "string" or #options.pbk ~= 43 or not options.pbk:match("^[A-Za-z0-9_%-]+$")
            or not option_text(options.sid, 16) or #options.sid % 2 ~= 0 or options.sid:find("[^%x]")
            or not option_text(options.spx, 1024) or not options.spx:match("^/[^?]*$") then return nil end
    else
        return nil
    end
    if type(options.sni) ~= "string" or not core.valid_domain(options.sni)
        or not option_text(options.fp, 32) then return nil end
    return options
end

local function profile_outbound(profile, json)
    if not json.is_object(profile) then return nil end
    if profile.outbounds == nil then return profile end
    if not json.is_array(profile.outbounds) then return nil end
    -- A second proxy cannot be represented by a single selected server.
    for index = 2, #profile.outbounds do
        local other = profile.outbounds[index]
        if not json.is_object(other) or (other.protocol ~= "freedom" and other.protocol ~= "blackhole"
            and other.protocol ~= "dns") then return nil end
    end
    return profile.outbounds[1]
end

local function account_fields(value, json)
    if not json.is_object(value) then return nil end
    if (value.level ~= nil and json.integer(value.level) ~= 0)
        or (value.email ~= nil and not option_text(value.email, 256)) then return nil end
    if value.level == nil and value.email == nil then return value end
    local account = json.object()
    for key, item in pairs(value) do
        if key ~= "level" and key ~= "email" then account[key] = item end
    end
    return account
end

-- Current Xray accepts a single endpoint directly in settings as well as the
-- older servers/vnext arrays. Normalize both before applying the same field checks.
local function peer_settings(proto, settings, json)
    if not json.is_object(settings) or settings.address == nil then return settings end
    if proto == "hysteria" or proto == "wireguard" or proto == "masque" then return settings end
    local address, port = settings.address, settings.port
    local fields = json.object()
    for key, item in pairs(settings) do
        if key ~= "address" and key ~= "port" then fields[key] = item end
    end
    local peer = json.object({ address = address, port = port })
    if proto == "vless" or proto == "vmess" then
        peer.users = json.array({ fields })
        return json.object({ vnext = json.array({ peer }) })
    elseif proto == "http" or proto == "socks" then
        fields = account_fields(fields, json)
        if not object_fields(fields, { user = true, pass = true }, json) then return nil end
        if fields.user ~= nil or fields.pass ~= nil then
            if fields.user ~= "" or fields.pass ~= "" then peer.users = json.array({ fields }) end
        end
    else
        for key, item in pairs(fields) do peer[key] = item end
    end
    return json.object({ servers = json.array({ peer }) })
end

local function xray_profile_link(profile, core, json)
    local outbound = profile_outbound(profile, json)
    if not object_fields(outbound, { tag = true, remarks = true, protocol = true, settings = true, streamSettings = true }, json) then return nil end
    local proto, peer, userinfo, account = outbound.protocol
    local settings = peer_settings(proto, outbound.settings, json)
    local auth = proto == "vless" or proto == "vmess"
    if proto == "hysteria" then
        if not object_fields(settings, { version = true, address = true, port = true }, json)
            or json.integer(settings.version) ~= 2 then return nil end
        local stream = outbound.streamSettings
        if not object_fields(stream, { network = true, security = true, hysteriaSettings = true, tlsSettings = true }, json)
            or stream.network ~= "hysteria" or stream.security ~= "tls"
            or not object_fields(stream.hysteriaSettings, { version = true, auth = true }, json)
            or json.integer(stream.hysteriaSettings.version) ~= 2 then return nil end
        local options = stream_options(json.object({ security = "tls", tlsSettings = stream.tlsSettings }), settings.address, core, json)
        local secret, p = stream.hysteriaSettings.auth, json.integer(settings.port)
        if not options or options.fp ~= "" or (options.alpn and options.alpn ~= "h3")
            or not option_text(secret, 512) or secret == "" or not p or p < 1 or p > 65535
            or type(settings.address) ~= "string" or not public_node(settings.address, tostring(p), core) then return nil end
        return "hy2://" .. percent_encode(secret) .. "@" .. settings.address .. ":" .. p .. "?sni=" .. percent_encode(options.sni)
    elseif auth then
        if not object_fields(settings, { vnext = true }, json) then return nil end
        peer = single_object(settings.vnext, json)
        if not object_fields(peer, { address = true, port = true, users = true }, json) then return nil end
        account = account_fields(single_object(peer.users, json), json)
        if not object_fields(account, { id = true, encryption = proto == "vless", flow = proto == "vless",
            alterId = proto == "vmess", security = proto == "vmess" }, json)
            or type(account.id) ~= "string" or not account.id:match(UUID_PATTERN) then return nil end
        userinfo = account.id
    else
        if not object_fields(settings, { servers = true }, json) then return nil end
        peer = account_fields(single_object(settings.servers, json), json)
        if proto == "shadowsocks" then
            if not object_fields(peer, { address = true, port = true, method = true, password = true }, json)
                or not option_text(peer.method, 64) or not option_text(peer.password, 512) then return nil end
            userinfo = percent_encode(peer.method) .. ":" .. percent_encode(peer.password)
        elseif proto == "trojan" then
            if not object_fields(peer, { address = true, port = true, password = true, flow = true }, json)
                or (peer.flow ~= nil and peer.flow ~= "") or not option_text(peer.password, 512) then return nil end
            userinfo = percent_encode(peer.password)
        elseif proto == "http" or proto == "socks" then
            if not object_fields(peer, { address = true, port = true, users = true }, json) then return nil end
            if peer.users ~= nil and not (json.is_array(peer.users) and #peer.users == 0) then
                account = account_fields(single_object(peer.users, json), json)
                if not object_fields(account, { user = true, pass = true }, json)
                    or not option_text(account.user, 255) or not option_text(account.pass, 255) then return nil end
                userinfo = percent_encode(account.user) .. ":" .. percent_encode(account.pass)
            end
        else
            return nil
        end
    end
    local port = json.integer(peer.port)
    if type(peer.address) ~= "string" or not port or port < 1 or port > 65535
        or not public_node(peer.address, tostring(port), core) then return nil end
    local options = stream_options(outbound.streamSettings, peer.address, core, json, proto ~= "vless" and proto ~= "trojan")
    if not options then return nil end
    local scheme = proto
    if proto == "vless" then
        options.flow, options.encryption = default(account.flow, ""), default(account.encryption, "none")
        if not option_text(options.flow, 64) or not option_text(options.encryption, 512) then return nil end
    elseif proto == "vmess" then
        options.encryption = default(account.security, "auto")
        if not option_text(options.encryption, 64) or (account.alterId ~= nil and json.integer(account.alterId) ~= 0) then return nil end
    elseif proto ~= "trojan" then
        if options.type ~= "raw" and options.type ~= "tcp" then return nil end
        options.type = nil
        if options.security == "tls" and proto == "http" then scheme = "https"
        elseif options.security ~= "none" then return nil end
        options.security = nil
        if proto == "shadowsocks" then scheme = "ss" end
    end
    local query = {}
    for name, value in pairs(options) do
        if value ~= "" then query[#query + 1] = name .. "=" .. percent_encode(value) end
    end
    table.sort(query)
    return scheme .. "://" .. (userinfo and userinfo .. "@" or "") .. peer.address .. ":" .. port
        .. (#query > 0 and "?" .. table.concat(query, "&") or "")
end

local known_schemes = { vless = true, hy2 = true, hysteria2 = true, ss = true, vmess = true,
    trojan = true, socks = true, socks5 = true, http = true, https = true, ["xray-profile"] = true }

local function profile_uri(profile, core, json, tunnels)
    local uri = xray_profile_link(profile, core, json)
    if uri then return uri end
    if tunnels then return tunnels.from_text(profile) end
end

local function parse_reserve(name, line, core, json, shares, tunnels)
    if type(line) ~= "string" or #line > 65536 then return nil, "invalid_server" end
    line = trim((line:gsub("^\239\187\191", "")))
    local format
    if (line:match("^%[Interface%]") or line:sub(1, 1) == "#") and tunnels then
        line, format = tunnels.from_text(line), "CONF"
    elseif line:match("^[%[{]") then
        local ok, value = pcall(json.decode, line)
        if not ok then return nil, "invalid_server" end
        if json.is_array(value) and #value == 1 then value = value[1] end
        line, format = profile_uri(value, core, json, tunnels), "JSON"
    end
    if not line or line:find("[%c]") then return nil, "invalid_server" end
    local link, fragment, node = parse_link(line, core, shares, tunnels)
    if not link or fragment:find("://", 1, true) then return nil, "invalid_server" end
    if type(name) ~= "string" or #name > NAME_LIMIT or not safe_utf8(name) or not safe_name(trim(name), node.credentials) then
        return nil, "invalid_reserve_name"
    end
    return { name = trim(name), link = link, format = format }
end

local function parse_subscription(body, core, json, shares, tunnels)
    body = trim((body:gsub("^\239\187\191", "")))
    if not body:match("^[<%[{]") and not body:find("://", 1, true) then
        local encoded = body:gsub("[ \t\r\n]", ""):gsub("%-", "+"):gsub("_", "/")
        if not encoded:find("=", 1, true) then encoded = encoded .. string.rep("=", (4 - #encoded % 4) % 4) end
        local ok, decoded = pcall(core.decode_base64, encoded, BODY_LIMIT)
        if not ok then return nil end
        body = trim((decoded:gsub("^\239\187\191", "")))
    end
    if body:sub(1, 1) == "<" then return nil end
    local servers, seen, offers, skipped = {}, {}, {}, json.object()
    local function skip(reason)
        skipped[reason] = (skipped[reason] or 0) + 1
    end
    local function add(uri, format, remarks, reason)
        local link, fragment, node = parse_link(uri, core, shares, tunnels)
        if not link then return skip(reason or "invalid") end
        if seen[link] then return end
        if #servers >= SERVER_LIMIT then return skip("limit") end
        seen[link] = true
        if type(remarks) == "string" then node.name = remarks end
        -- Status polling on a small router should not repeatedly unpack every profile.
        -- Keep only known, displayable codes alongside the private canonical link.
        local summary = json.object({ protocol = node.protocol,
            transport = transport_labels[node.transport] and node.transport or nil,
            security = security_labels[node.security] and node.security or nil })
        servers[#servers + 1] = { name = display_name(fragment, node, #servers + 1), link = link,
            format = format, summary = summary }
    end
    if body:match("^[%[{]") then
        local ok, profiles = pcall(json.decode, body)
        if not ok then return nil end
        if json.is_object(profiles) then profiles = { profiles } elseif not json.is_array(profiles) then return nil end
        for _, profile in ipairs(profiles) do
            local uri, name = profile_uri(profile, core, json, tunnels)
            local first = json.is_object(profile) and
                (json.is_array(profile.outbounds) and profile.outbounds[1] or profile)
            local protocol = json.is_object(first) and first.protocol
            add(uri, "JSON", name or (json.is_object(profile) and profile.remarks),
                protocol and not protocol_labels[protocol] and "unsupported" or "invalid")
        end
    else
        for raw_line in body:gmatch("[^\r\n]+") do
            local line = trim(raw_line)
            if line:match("^happ://routing/") or line:match("^incy://autorouting/") or line:match("^://autorouting/") then
                local ok, err = add_offer(offers, line, core)
                if not ok then return nil, err end
            elseif line ~= "" and line:sub(1, 1) ~= "#" then
                local scheme = line:match("^([%w+%.%-]+)://")
                add(line, nil, nil, scheme and not known_schemes[scheme] and "unsupported" or "invalid")
            end
        end
    end
    if #servers > 0 then return servers, nil, offers, next(skipped) and skipped or nil end
end

local function valid_user_agent(value)
    return type(value) == "string" and #value > 0 and #value <= 128
        and not value:find("[^ -~]") and value == trim(value)
end

return function(json, platform, core, device, shares, tunnels)
    local function permitted(url, allowed_hosts, approved_host)
        local host, normalized = subscription_url(url, core)
        if not host then return nil, "invalid_url" end
        if approved_host ~= nil then
            if type(approved_host) ~= "string" or approved_host:lower() ~= host then
                return nil, "source_not_allowed"
            end
        elseif type(allowed_hosts) ~= "table" or rawget(allowed_hosts, host) ~= true then
            return nil, "source_not_allowed"
        end
        return host, normalized
    end

    local function fetch(url, allowed_hosts, approved_host, user_agent)
        if user_agent == nil then user_agent = DEFAULT_USER_AGENT end
        if not valid_user_agent(user_agent) then return nil, "invalid_user_agent" end
        local host, normalized = permitted(url, allowed_hosts, approved_host)
        if not host then return nil, normalized end
        local pins = core.https_resolve(host, platform.resolve4(host))
        if not pins then return nil, "subscription_unavailable" end
        local hwid = device.get()
        if not hwid then return nil, "hwid_unavailable" end

        local response_data, outcome = platform.with_workspace(function(dir)
            local config = dir .. "/curl.conf"
            local body_file, status_file = dir .. "/body", dir .. "/status"
            -- URI_CHARS excludes config quote escapes and all line separators.
            local request = 'url = "' .. normalized .. '"\n'
                .. 'header = "x-hwid: ' .. hwid .. '"\nheader = "x-device-os: OpenWrt"\n'
            if not platform.write(config, request) then return nil end
            local argv = {
                "/usr/bin/curl", "-q", "--silent", "--globoff", "--path-as-is", "--ipv4", "--request", "GET",
                "--proto", "=https", "--noproxy", "*", "--proxy", "", "--max-redirs", "0",
                "--resolve", pins, "--connect-timeout", "4", "--max-time", "10",
                "--max-filesize", tostring(BODY_LIMIT), "--header", "Accept: text/plain",
                "--user-agent", user_agent,
                "--output", body_file, "--write-out", "%{http_code}\t%header{x-hwid-max-devices-reached}"
                    .. "\t%header{x-hwid-limit}\t%header{x-hwid-not-supported}", "--config", config,
            }
            local headers_file = dir .. "/headers"
            argv[#argv + 1], argv[#argv + 2] = "--dump-header", headers_file
            local exit_code = platform.run(argv, { timeout = 11, stdout = status_file })
            if exit_code ~= 0 then return nil end
            local response = platform.read(status_file, 256) or ""
            local status, max_devices, limit, rejected = response:match("^(%d%d%d)\t([^\t\r\n]*)\t([^\t\r\n]*)\t([^\t\r\n]*)$")
            if status == "200" or (status and status:sub(1, 1) == "4") then
                if max_devices:lower() == "true" or limit:lower() == "true" then return nil, "hwid_limit_reached" end
                if rejected:lower() == "true" then return nil, "hwid_rejected" end
            end
            if status ~= "200" then return nil end
            local body = platform.read(body_file, BODY_LIMIT)
            if not body then return nil end
            local parsed, parse_error, offers, skipped = parse_subscription(body, core, json, shares, tunnels)
            if not parsed then return nil, parse_error or "unsupported_subscription" end
            local from_headers, header_error, metadata = response_headers(platform.read(headers_file, core.headers_limit), core)
            if not from_headers then return nil, header_error end
            for _, offer in pairs(from_headers) do
                local ok, err = add_offer(offers, offer, core)
                if not ok then return nil, err end
            end
            return { servers = parsed, offers = json.object(offers), metadata = subscription_metadata(metadata, core, json),
                skipped = skipped }
        end)
        if response_data then return response_data.servers, nil, response_data.offers, response_data.metadata, response_data.skipped end
        if outcome == "unsupported_subscription" or outcome == "hwid_limit_reached" or outcome == "hwid_rejected"
            or outcome == "routing_invalid" or outcome == "routing_ambiguous" then
            return nil, outcome
        end
        return nil, "subscription_unavailable"
    end

    local function valid_offers(offers)
        if offers == nil then return true end
        if not json.is_object(offers) then return false end
        for source, offer in pairs(offers) do
            if type(offer) ~= "string" then return false end
            local format, normalized = routing_offer(offer, core)
            if format ~= source or normalized ~= offer then return false end
        end
        return true
    end

    local function routing_params(offers, source, dir)
        if not valid_offers(offers) or not offers or not offers[source] then return nil, "routing_missing" end
        local policy = json.object({ inboundTag = "vpn-routing-tproxy", routeOrder = "block-proxy-direct" })
        local params = { source = source, policy = "", profile = "" }
        if source == "happ" then
            params.headers = "routing: " .. offers.happ
        elseif source == "incy" then
            local url = offers.incy:match("^incy://autorouting/onadd/(.+)$")
            local host = subscription_url(url, core)
            local pins = host and core.https_resolve(host, platform.resolve4(host))
            if not pins then return nil, "routing_download" end
            local config, body, status = dir .. "/routing-curl.conf", dir .. "/routing-profile", dir .. "/routing-status"
            if not platform.write(config, 'url = "' .. url .. '"\n') then return nil, "storage_error" end
            -- Routing sources receive no subscription credentials or device identifiers.
            local code = platform.run({ "/usr/bin/curl", "-q", "--silent", "--globoff", "--path-as-is", "--ipv4",
                "--proto", "=https", "--noproxy", "*", "--proxy", "", "--max-redirs", "0",
                "--resolve", pins, "--connect-timeout", "4", "--max-time", "10",
                "--max-filesize", tostring(core.profile_limit), "--output", body,
                "--write-out", "%{http_code}", "--config", config,
            }, { timeout = 11, stdout = status })
            if code ~= 0 or platform.read(status, 3) ~= "200" then return nil, "routing_download" end
            params.profile = platform.read(body, core.profile_limit)
            if not params.profile or params.profile == "" then return nil, "routing_download" end
            params.headers = "autorouting: " .. offers.incy
            policy.incySource = json.object({ url = url })
        else
            return nil, "routing_invalid"
        end
        params.policy = json.encode(policy)
        return params
    end

    return {
        fetch = fetch, permitted = permitted,
        valid_offers = valid_offers, routing_params = routing_params,
        default_user_agent = DEFAULT_USER_AGENT,
        valid_user_agent = valid_user_agent,
        valid_url = function(url) return subscription_url(url, core) ~= nil end,
        parse_reserve = function(name, line) return parse_reserve(name, line, core, json, shares, tunnels) end,
        details = function(link, format, summary)
            if json.is_object(summary) and protocol_labels[summary.protocol] then
                return server_details(summary, format, json)
            end
            local _, _, node = parse_link(link, core, shares, tunnels)
            return server_details(node, format, json)
        end,
        endpoint = function(link)
            local _, _, node = parse_link(link, core, shares, tunnels)
            if node then
                -- A credential can rotate in place. A different transport or security mode is a new choice.
                local transport = transport_labels[node.transport] or ""
                return table.concat({ node.protocol, transport, node.security or "", node.host:lower(), node.port }, "|")
            end
        end,
        hysteria_auth = function(link) return hysteria_auth(link, core) end,
    }
end
