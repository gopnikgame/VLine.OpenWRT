-- Parse share links without DNS. Build one outbound from validated fields and a pinned public address.
-- Wire formats: XTLS/Xray-core discussion 716, v2rayN VMess QR v2, and Shadowsocks SIP002/SIP022.
return function(json, core)
    local object, array = json.object, json.array
    local function check(value)
        if not value then error("invalid server link", 0) end
        return value
    end

    local function set(words)
        local values = {}
        for word in words:gmatch("%S+") do values[word] = true end
        return values
    end

    local fingerprints = set("chrome firefox safari ios android edge 360 qq random randomized randomizednoalpn")
    local vmess_ciphers = set("auto aes-128-gcm chacha20-poly1305")
    local shadowsocks_ciphers = set("aes-128-gcm aes-256-gcm chacha20-poly1305 chacha20-ietf-poly1305 xchacha20-poly1305 xchacha20-ietf-poly1305")
    local ss2022_key_size = {
        ["2022-blake3-aes-128-gcm"] = 16, ["2022-blake3-aes-256-gcm"] = 32,
        ["2022-blake3-chacha20-poly1305"] = 32,
    }
    local uuid = "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$"

    local function text(value, limit)
        check(type(value) == "string" and #value <= limit and not value:find("[%z\1-\31\127]"))
        if value:find("[\128-\255]") then json.encode(value) end -- Uses the shared strict UTF-8 validator.
        return value
    end

    local function secret(value, limit)
        check(text(value, limit) ~= "")
        return value
    end

    local function unescape(value)
        check(not value:gsub("%%%x%x", ""):find("%%"))
        return (value:gsub("%%(%x%x)", function(byte) return string.char(tonumber(byte, 16)) end))
    end

    local function base64(value, limit)
        check(type(value) == "string" and #value <= 4 * math.ceil(limit / 3))
        check(not (value:find("[+/]") and value:find("[_%-]")))
        value = value:gsub("-", "+"):gsub("_", "/")
        if not value:find("=", 1, true) then value = value .. string.rep("=", -#value % 4) end
        return core.decode_base64(value, limit)
    end

    local function remember(credentials, value)
        if not value or value == "" then return end
        for _, existing in ipairs(credentials) do
            if existing == value then return end
        end
        credentials[#credentials + 1] = value
    end

    -- A provider may use the exact reversible link component as a display name.
    -- A padding-free match also catches the padded form in either Base64 alphabet.
    local function remember_base64(credentials, value)
        remember(credentials, value)
        local bare = value:gsub("=+$", ""):gsub("-", "+"):gsub("_", "/")
        remember(credentials, bare)
        remember(credentials, (bare:gsub("%+", "-"):gsub("/", "_")))
    end

    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local function encode_userinfo(value)
        local parts = {}
        for i = 1, #value, 3 do
            local a, b, c = value:byte(i, i + 2)
            local bits = a * 65536 + (b or 0) * 256 + (c or 0)
            for shift = 18, 0, -6 do
                if shift >= 12 or (shift == 6 and b) or (shift == 0 and c) then
                    local index = math.floor(bits / 2 ^ shift) % 64 + 1
                    parts[#parts + 1] = alphabet:sub(index, index)
                end
            end
        end
        return table.concat(parts)
    end

    local function port(value)
        if type(value) == "string" then
            check(value:match("^[1-9]%d*$") and #value <= 5)
            value = tonumber(value)
        else
            value = json.integer(value)
        end
        return check(value and value >= 1 and value <= 65535 and value)
    end

    local function host(value)
        check(type(value) == "string")
        check(core.public_ipv4(value) or (value:find(".", 1, true) and not value:match("^[%d.]+$")
            and core.valid_domain(value)))
        return value:lower()
    end

    local function endpoint(authority, default_port)
        local name, number = authority:match("^([^:]+):([^:]*)$")
        if not name then name, number = authority, default_port end
        return host(name), port(number)
    end

    local function header_host(value)
        local name, number = value:match("^([^:]+):([^:]+)$")
        if name then port(number) else name = value end
        check(core.valid_domain(name))
        return value
    end

    local function path(value)
        check(type(value) == "string" and #value <= 2048 and value:sub(1, 1) == "/"
            and not value:find("[^!-~]") and not value:find("[#\\]"))
        return value
    end

    local aliases = {
        peer = "sni", allowInsecure = "insecure", allowinsecure = "insecure", alterId = "aid",
    }
    local function query_options(query)
        local opts = {}
        if query ~= nil then
            local count = 0
            for item in (query .. "&"):gmatch("([^&]*)&") do
                local key, value = item:match("^([^=]+)=(.*)$")
                check(key)
                key = unescape(key)
                key = aliases[key] or key
                count = count + 1
                check(count <= 32 and key:match("^[a-zA-Z][a-zA-Z0-9]*$") and opts[key] == nil)
                opts[key] = text(unescape(value), 2048)
            end
        end
        return opts
    end

    -- Consuming known fields leaves all unknown or inapplicable settings for the final rejection.
    local function take(opts, key, default)
        local value = opts[key]
        opts[key] = nil
        if value ~= nil then return value end
        return default
    end

    local function tls_protocols(value)
        local result, used = array(), {}
        for name in (value .. ","):gmatch("([^,]*),") do
            check(#result < 8 and #name <= 32 and name:match("^[a-zA-Z0-9./_%-]+$") and not used[name])
            result[#result + 1], used[name] = name, true
        end
        return result
    end

    local function stream_options(opts, name, default_security)
        local transport = take(opts, "type", "raw")
        if transport == "tcp" then transport = "raw"
        elseif transport == "websocket" then transport = "ws"
        elseif transport == "splithttp" then transport = "xhttp" end
        local stream = object({ network = transport })
        local header = take(opts, "headerType")
        if header ~= nil then check(header == "none") end
        if transport == "grpc" then
            local mode = take(opts, "mode", "gun")
            check(mode == "gun" or mode == "multi")
            local service = text(take(opts, "serviceName", ""), 255)
            check(not service:find("[^!-~]"))
            stream.grpcSettings = object({
                authority = header_host(take(opts, "authority", name)), serviceName = service, multiMode = mode == "multi",
            })
        elseif transport == "ws" or transport == "xhttp" or transport == "httpupgrade" then
            local settings = object({ host = header_host(take(opts, "host", name)), path = path(take(opts, "path", "/")) })
            if transport == "xhttp" then
                settings.mode = take(opts, "mode", "auto")
                check(settings.mode == "auto" or settings.mode == "packet-up"
                    or settings.mode == "stream-up" or settings.mode == "stream-one")
            end
            stream[transport .. "Settings"] = settings
        else
            check(transport == "raw")
        end

        local security = take(opts, "security", default_security)
        local insecure = take(opts, "insecure", "0")
        check(insecure == "0" or insecure == "false")
        if security == "tls" or security == "reality" then
            local server_name = take(opts, "sni", name)
            check(core.valid_domain(server_name))
            local fp = take(opts, "fp", "chrome")
            check(fingerprints[fp])
            if security == "tls" then
                local settings = object({ serverName = server_name, useSystemCA = true, fingerprint = fp })
                local alpn = take(opts, "alpn")
                if alpn then settings.alpn = tls_protocols(alpn) end
                stream.tlsSettings = settings
            else
                check(transport == "raw" or transport == "grpc" or transport == "xhttp")
                local key, sid = take(opts, "pbk"), take(opts, "sid", "")
                check(type(key) == "string" and #key == 43 and key:match("^[A-Za-z0-9_%-]+$"))
                local raw = base64(key, 32)
                check(#raw == 32 and raw ~= string.rep("\0", 32))
                check(#sid <= 16 and #sid % 2 == 0 and not sid:find("[^%x]"))
                stream.realitySettings = object({
                    serverName = server_name, fingerprint = fp, publicKey = key, shortId = sid,
                    spiderX = path(take(opts, "spx", "/")),
                })
            end
        else
            check(security == "none")
        end
        stream.security = security
        return stream
    end

    local function descriptor(protocol, name, number, stream, credentials, security)
        return { protocol = protocol, host = name, port = number, transport = stream.network,
            security = security or stream.security, credentials = credentials }
    end

    local function vmess(name, number, id, opts, display)
        check(type(id) == "string" and id:match(uuid))
        local aid = take(opts, "aid", "0")
        check(aid == "0" or json.integer(aid) == 0)
        local cipher = take(opts, "encryption", "auto")
        -- This pinned Xray maps other VMess payload ciphers (including zero/none) to auto.
        check(vmess_ciphers[cipher])
        local stream = stream_options(opts, name, "none")
        local desc = descriptor("vmess", name, number, stream, { id })
        desc.name = display
        local peer = object({ port = number, users = array({ object({ id = id, security = cipher }) }) })
        return desc, stream, peer
    end

    local json_fields = set("v ps add port id aid scy net type host path tls sni alpn fp insecure allowInsecure vcn pcs")
    local function vmess_json(body)
        local share = json.decode(base64(body, 6144))
        check(json.is_object(share))
        for key in pairs(share) do check(json_fields[key]) end
        check(share.v == "2" or json.integer(share.v) == 2 or share.v == nil)
        local function optional(key)
            local value = share[key]
            if value ~= nil then
                value = text(value, 2048)
                if value ~= "" then return value end
            end
        end
        check(not optional("vcn") and not optional("pcs"))
        check(share.insecure == nil or share.allowInsecure == nil)
        local insecure = share.insecure
        if insecure == nil then insecure = share.allowInsecure end
        if insecure ~= nil then
            check(insecure == false or insecure == "false" or insecure == "0" or insecure == "" or json.integer(insecure) == 0)
        end
        local opts = { type = optional("net"), encryption = optional("scy"), aid = share.aid,
            security = optional("tls"), sni = optional("sni"), alpn = optional("alpn"), fp = optional("fp") }
        local mode, authority, resource = optional("type"), optional("host"), optional("path")
        if opts.type == "grpc" then
            if mode ~= "none" then opts.mode = mode end
            opts.authority, opts.serviceName = authority, resource
        else
            if mode and mode ~= "none" then
                if opts.type == "xhttp" or opts.type == "splithttp" then opts.mode = mode
                else opts.headerType = mode end
            end
            -- Some VMess QR encoders leave the default HTTP path in a RAW profile.
            if (not opts.type or opts.type == "tcp" or opts.type == "raw") and resource == "/" then resource = nil end
            opts.host, opts.path = authority, resource
        end
        local display = optional("ps")
        if display then text(display, 256) end
        local desc, stream, peer = vmess(host(share.add), port(share.port), share.id, opts, display)
        check(not next(opts))
        remember_base64(desc.credentials, body)
        return desc, stream, peer
    end

    local function shadowsocks(body)
        local user, address = body:match("^([^@]+)@([^@]+)$")
        local method, password, encoded, wire_password
        if user then
            address = address:gsub("/$", "")
            if user:find(":", 1, true) then
                check(not user:find("/", 1, true))
                local raw_method
                raw_method, wire_password = user:match("^([^:]+):(.*)$")
                method, password = unescape(check(raw_method)), unescape(wire_password)
            else
                encoded = true
                method, password = base64(user, 1024):match("^([^:]+):(.+)$")
            end
        else
            encoded = true
            -- Legacy whole-URI form permits @ and colons inside the decoded password.
            local decoded = base64(body, 1536)
            method, password, address = decoded:match("^([^:]+):(.+)@([^@]+)$")
        end
        check(shadowsocks_ciphers[method] or ss2022_key_size[method])
        secret(password, 512)
        local name, number = endpoint(check(address))
        local size = ss2022_key_size[method]
        local credentials = { password }
        if size then
            check(not encoded) -- SIP002 requires unencoded userinfo for AEAD-2022.
            local count = 0
            for key in (password .. ":"):gmatch("([^:]*):") do
                check(#key == 4 * math.ceil(size / 3) and key:match("^[A-Za-z0-9+/]+=+$") and #base64(key, size) == size)
                count = count + 1
                check(count <= 8)
                if key ~= password then credentials[#credentials + 1] = key end
            end
            check(count == 1 or method ~= "2022-blake3-chacha20-poly1305")
            for key in (password .. ":"):gmatch("([^:]+):") do remember_base64(credentials, key) end
        end
        if encoded then remember_base64(credentials, user or body) end
        -- Providers can reuse either Shadowsocks representation as a label.
        local account = method .. ":" .. password
        if not user or not encoded then remember_base64(credentials, encode_userinfo(account)) end
        if user then remember_base64(credentials, encode_userinfo(account .. "@" .. address)) end
        remember(credentials, user)
        remember(credentials, wire_password)
        local stream = object({ network = "raw", security = "none" })
        local desc = descriptor("shadowsocks", name, number, stream, credentials, size and "aead-2022" or "aead")
        return desc, stream, object({ port = number, method = method, password = password })
    end

    local simple = { socks = "socks", socks5 = "socks", http = "http", https = "http" }
    local function decode(link)
        check(type(link) == "string" and #link <= 8192 and not link:find("[^!-~]") and not link:find("#", 1, true))
        local scheme, body = link:match("^([A-Za-z][A-Za-z0-9+%.%-]*)://(.+)$")
        scheme = check(scheme):lower()
        local main, query = body:match("^([^?]*)%?(.*)$")
        main = main or body
        local opts = query_options(query)
        if scheme == "ss" then
            check(not next(opts))
            return shadowsocks(main)
        end
        if scheme == "vmess" and not main:find("@", 1, true) then
            check(query == nil)
            return vmess_json(main)
        end
        check(scheme == "vmess" or scheme == "trojan" or simple[scheme])
        local user, authority = main:match("^([^@]+)@([^@]+)$")
        authority = (authority or main):gsub("/$", "")
        check(not authority:find("[/@]") and (not user or not user:find("[/?]")))
        local number = ({ http = 80, https = 443, socks = 1080, socks5 = 1080, trojan = 443 })[scheme]
        local name
        name, number = endpoint(authority, number)
        local desc, stream, peer
        if scheme == "vmess" then
            desc, stream, peer = vmess(name, number, unescape(check(user)), opts)
        elseif scheme == "trojan" then
            local password = secret(unescape(check(user)), 512)
            stream = stream_options(opts, name, "tls")
            check(stream.security ~= "none")
            desc = descriptor("trojan", name, number, stream, { password })
            peer = object({ port = number, password = password })
        else
            local tls = scheme == "https"
            check(not opts.type and not opts.headerType)
            stream = stream_options(opts, name, tls and "tls" or "none")
            check(stream.security == (tls and "tls" or "none"))
            local credentials = {}
            peer = object({ port = number })
            if user then
                local wire_login, wire_password = user:match("^([^:]+):(.+)$")
                local login, password = secret(unescape(check(wire_login)), 255), secret(unescape(wire_password), 255)
                check(not login:find(":", 1, true))
                credentials = { login, password }
                remember(credentials, wire_login)
                remember(credentials, wire_password)
                remember_base64(credentials, encode_userinfo(login .. ":" .. password))
                peer.users = array({ object({ user = login, pass = password }) })
            end
            desc = descriptor(simple[scheme], name, number, stream, credentials)
        end
        remember(desc.credentials, user)
        check(not next(opts))
        return desc, stream, peer
    end

    local function parse(link)
        local ok, desc = pcall(decode, link)
        if ok then return desc end
    end

    local function outbound(link, pin)
        local ok, desc, stream, peer = pcall(decode, link)
        if not ok or type(pin) ~= "function" then return nil end
        local pinned, address = pcall(pin, desc.host)
        if not pinned or not core.public_ipv4(address) or (core.public_ipv4(desc.host) and desc.host ~= address) then return nil end
        peer.address = address
        local targets = desc.protocol == "vmess" and "vnext" or "servers"
        return object({ tag = "proxy", protocol = desc.protocol, settings = object({ [targets] = array({ peer }) }),
            streamSettings = stream })
    end

    return { parse = parse, outbound = outbound }
end
