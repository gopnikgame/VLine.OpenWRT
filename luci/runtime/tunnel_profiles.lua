-- Import only the settings of a single userspace tunnel. The canonical link is a secret.
return function(json, core)
    local prefix = "xray-profile://"
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local obj, arr = json.object, json.array

    local function check(ok)
        if not ok then error("invalid tunnel profile", 0) end
        return ok
    end

    local function fields(value, allowed)
        check(json.is_object(value))
        for key in pairs(value) do check(allowed[key]) end
    end

    local function trim(text)
        return (text:gsub("^%s+", ""):gsub("%s+$", ""))
    end

    local function list(value, limit, convert)
        check(json.is_array(value) and #value >= 1 and #value <= limit)
        local result = arr()
        for i, entry in ipairs(value) do result[i] = convert(entry) end
        return result
    end

    local function integer(value, low, high)
        local n = json.integer(value)
        check(n and n >= low and n <= high)
        return n
    end

    local function decimal(text)
        check(type(text) == "string" and #text <= 5 and text:match("^%d+$"))
        return tonumber(text)
    end

    local function safe_text(value, limit)
        check(type(value) == "string" and #value > 0 and #value <= limit and not value:find("[%z\1-\31\127]"))
        return value
    end

    local function hostname(value)
        local host = safe_text(value, 253):lower()
        check(core.public_ipv4(host) or (core.valid_domain(host) and host:match("%.[a-z][a-z0-9%-]*$")))
        return host
    end

    local function ip(value)
        check(type(value) == "string" and #value <= 45)
        check(core.ipv4_octets(value) or (value:find(":", 1, true) and value:match("^[%x:]+$")
            and core.valid_compiled_rule(value, false)))
        return value:lower()
    end

    local function prefix_address(value, optional_mask)
        check(type(value) == "string")
        local host, bits = value:match("^([^/]+)/(%d+)$")
        if not host then check(optional_mask); return ip(value) end
        host = ip(host)
        check(#bits <= 3 and (bits == "0" or bits:sub(1, 1) ~= "0"))
        check(tonumber(bits) <= (host:find(":", 1, true) and 128 or 32))
        return host .. "/" .. bits
    end

    local function base64(value)
        local parts = {}
        for i = 1, #value, 3 do
            local a, b, c = value:byte(i, i + 2)
            local x = math.floor(a / 4) + 1
            local y = (a % 4) * 16 + math.floor((b or 0) / 16) + 1
            local z = ((b or 0) % 16) * 4 + math.floor((c or 0) / 64) + 1
            local w = (c or 0) % 64 + 1
            parts[#parts + 1] = alphabet:sub(x,x) .. alphabet:sub(y,y) ..
                (b and alphabet:sub(z,z) or "=") .. (c and alphabet:sub(w,w) or "=")
        end
        return table.concat(parts)
    end

    local function decode64(value, limit)
        local standard = value:gsub("%-", "+"):gsub("_", "/")
        return core.decode_base64(standard .. string.rep("=", (4 - #standard % 4) % 4), limit)
    end

    local function wire_key(value, secrets)
        check(type(value) == "string")
        local raw
        if #value == 64 and value:match("^%x+$") then
            raw = value:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end)
        else
            check((#value == 43 or #value == 44) and value:match("^[A-Za-z0-9+/_%-]+=*$"))
            raw = decode64(value, 32)
        end
        check(#raw == 32 and raw ~= string.rep("\0", 32))
        local encoded = base64(raw)
        secrets[#secrets + 1] = value
        secrets[#secrets + 1] = encoded
        secrets[#secrets + 1] = encoded:sub(1,-2)
        secrets[#secrets + 1] = encoded:sub(1,-2):gsub("%+", "-"):gsub("/", "_")
        secrets[#secrets + 1] = (raw:gsub(".", function(ch) return string.format("%02x", ch:byte()) end))
        return encoded
    end

    local function endpoint(value)
        local host, port = safe_text(value, 260):match("^([^:]+):(%d+)$")
        check(host)
        return hostname(host), integer(decimal(port), 1, 65535)
    end

    local function wireguard(input, secrets)
        local s = input.settings
        fields(s, { secretKey=true, address=true, peers=true, mtu=true, reserved=true, noKernelTun=true, remoteDNS=true })
        if input.streamSettings ~= nil then
            fields(input.streamSettings, { network=true, security=true })
            local net, sec = input.streamSettings.network, input.streamSettings.security
            check((net == nil or net == "raw" or net == "tcp") and (sec == nil or sec == "none"))
        end
        check(s.noKernelTun == nil or s.noKernelTun == true)
        check(json.is_array(s.peers) and #s.peers == 1)
        local peer = s.peers[1]
        fields(peer, { publicKey=true, preSharedKey=true, endpoint=true, keepAlive=true, allowedIPs=true })
        local host, port = endpoint(peer.endpoint)
        local p = obj({ publicKey=wire_key(peer.publicKey, secrets), endpoint=host .. ":" .. port })
        local settings = obj({ secretKey=wire_key(s.secretKey, secrets), peers=arr({p}), noKernelTun=true })
        if s.address ~= nil then
            settings.address = list(s.address, 8, function(v) return prefix_address(v, true) end)
        end
        if s.mtu ~= nil and json.integer(s.mtu) ~= 0 then
            settings.mtu = integer(s.mtu, 576, 65535)
            for _, local_ip in ipairs(settings.address or {"::"}) do
                check(not local_ip:find(":", 1, true) or settings.mtu >= 1280)
            end
        end
        if s.remoteDNS ~= nil then
            check(json.is_array(s.remoteDNS))
            if #s.remoteDNS > 0 then settings.remoteDNS = list(s.remoteDNS, 8, ip) end
        end
        if s.reserved ~= nil then
            check(json.is_array(s.reserved) and (#s.reserved == 0 or #s.reserved == 3))
            if #s.reserved == 3 then
                settings.reserved = list(s.reserved, 3, function(n) return integer(n, 0, 255) end)
            end
        end
        if peer.preSharedKey ~= nil and peer.preSharedKey ~= "" then p.preSharedKey = wire_key(peer.preSharedKey, secrets) end
        if peer.keepAlive ~= nil then p.keepAlive = integer(peer.keepAlive, 0, 65535) end
        if peer.allowedIPs ~= nil then p.allowedIPs = list(peer.allowedIPs, 128, prefix_address) end
        return obj({ protocol="wireguard", settings=settings }), host, port, "udp", "wireguard"
    end

    local function csv(text, convert)
        local result = arr()
        for part in (text .. ","):gmatch("(.-),") do
            part = trim(part)
            check(part ~= "")
            result[#result + 1] = convert and convert(part) or part
        end
        return result
    end

    local function pins(value)
        local function clean(text)
            if text:find(":", 1, true) then
                check(#text == 95 and (text .. ":"):gsub("%x%x:", "") == "")
                text = text:gsub(":", "")
            end
            check(#text == 64 and text:match("^%x+$"))
            return text:lower()
        end
        local digests = csv(safe_text(value, 800), clean)
        check(#digests <= 8)
        return table.concat(digests, ",")
    end

    local function authority(value)
        local host, port = safe_text(value, 259):match("^([^:]+):(%d+)$")
        if host then return hostname(host) .. ":" .. integer(decimal(port), 1, 65535) end
        return hostname(value)
    end

    local function masque_path(value)
        local path = safe_text(value, 1024)
        check(path:sub(1,1) == "/" and path:sub(1,2) ~= "//" and not path:find("[^!-~]")
            and not path:find("[\\#]") and not path:find("://", 1, true))
        local unexpanded = path:gsub("{target}", "*"):gsub("{ipproto}", "*")
        unexpanded = unexpanded:gsub("{[?&]target,ipproto}", ""):gsub("{[?&]ipproto,target}", "")
        check(not unexpanded:find("[{}]") and not path:gsub("%%%x%x", ""):find("%%"))
        return path
    end

    local function masque_auth(input, secrets)
        fields(input, { host=true, path=true, user=true, pass=true, headers=true })
        local result = obj()
        if input.host ~= nil and input.host ~= "" then result.host = authority(input.host) end
        if input.path ~= nil and input.path ~= "" then
            result.path = masque_path(input.path)
            secrets[#secrets + 1] = input.path
            for part in input.path:gmatch("[^/?&=]+") do secrets[#secrets + 1] = part end
        end
        for _, name in ipairs({"user", "pass"}) do
            if input[name] ~= nil and input[name] ~= "" then
                result[name] = safe_text(input[name], 512)
                secrets[#secrets + 1] = input[name]
            end
        end
        check(not result.user or not result.user:find(":", 1, true))
        if input.headers ~= nil then
            check(json.is_object(input.headers))
            local headers, count = obj(), 0
            for key, v in pairs(input.headers) do
                check(type(key) == "string" and #key <= 64 and key:match("^[%w!#$%%&'*+.^_`|~%-]+$"))
                local lower = key:lower()
                check(not headers[lower] and lower ~= "host" and lower ~= "capsule-protocol"
                    and lower ~= "connection" and lower ~= "content-length" and lower ~= "transfer-encoding")
                check(lower ~= "authorization" or (not result.user and not result.pass))
                count = count + 1
                check(count <= 16)
                headers[lower] = safe_text(v, 1024)
                secrets[#secrets + 1] = v
                local token = v:match("^%S+%s+(.+)$")
                if token then secrets[#secrets + 1] = token end
                if lower == "authorization" and token and v:lower():match("^basic%s") then
                    local ok, decoded = pcall(decode64, token, 768)
                    if ok then
                        local user, pass = decoded:match("^([^:]*):(.*)$")
                        if user and user ~= "" then secrets[#secrets + 1] = user end
                        if pass and pass ~= "" then secrets[#secrets + 1] = pass end
                    end
                end
            end
            result.headers = headers
        end
        return result
    end

    local function masque(input, secrets)
        local s, stream = input.settings, input.streamSettings
        fields(s, { address=true, port=true, remoteDNS=true })
        fields(stream, { network=true, security=true, tlsSettings=true, masqueSettings=true })
        check(stream.network == "masque" and stream.security == "tls")
        local host, port = hostname(s.address), integer(s.port, 1, 65535)
        local t = stream.tlsSettings
        if t == nil then t = obj() end
        fields(t, { serverName=true, alpn=true, allowInsecure=true, pinnedPeerCertSha256=true,
            verifyPeerCertByName=true, fingerprint=true })
        check(t.allowInsecure == nil or t.allowInsecure == false)
        local server_name = host
        if t.serverName ~= nil and t.serverName ~= "" then server_name = hostname(t.serverName) end
        local tls = obj({ serverName=server_name, alpn=arr({"h3"}) })
        local transport = "h3"
        if t.alpn ~= nil then check(json.is_array(t.alpn)) end
        if t.alpn ~= nil and #t.alpn > 0 then
            local seen = {}
            tls.alpn = list(t.alpn, 2, function(protocol)
                check((protocol == "h2" or protocol == "h3") and not seen[protocol])
                seen[protocol] = true
                return protocol
            end)
            if not seen.h3 then transport = "h2" end
        end
        if t.pinnedPeerCertSha256 ~= nil then tls.pinnedPeerCertSha256 = pins(t.pinnedPeerCertSha256) end
        if t.verifyPeerCertByName ~= nil then
            local names = csv(safe_text(t.verifyPeerCertByName, 1024), hostname)
            check(#names <= 8)
            tls.verifyPeerCertByName = table.concat(names, ",")
        end
        if t.fingerprint ~= nil and t.fingerprint ~= "" then
            local fingerprints = { chrome=true, firefox=true, safari=true, edge=true, ios=true, android=true,
                randomized=true, random=true }
            check(fingerprints[t.fingerprint])
            tls.fingerprint = t.fingerprint
        end
        local settings = obj({address=host, port=port})
        if s.remoteDNS ~= nil then
            check(json.is_array(s.remoteDNS))
            if #s.remoteDNS > 0 then settings.remoteDNS = list(s.remoteDNS, 8, ip) end
        end
        local options = stream.masqueSettings
        if options == nil then options = obj() end
        local rendered = obj({ network="masque", security="tls", tlsSettings=tls,
            masqueSettings=masque_auth(options, secrets) })
        return obj({ protocol="masque", settings=settings, streamSettings=rendered }), host, port, transport, "tls"
    end

    local function normalize(input)
        fields(input, { protocol=true, settings=true, streamSettings=true, tag=true, remarks=true, mux=true })
        if input.mux ~= nil then
            fields(input.mux, {enabled=true})
            check(input.mux.enabled == false)
        end
        local secrets = {}
        local cleaner = ({ wireguard=wireguard, masque=masque })[input.protocol]
        check(cleaner)
        local outbound, host, port, transport, security = cleaner(input, secrets)
        return outbound, { protocol=input.protocol, transport=transport, security=security, host=host,
            port=port, credentials=secrets }
    end

    local function quick(text)
        local settings, peer = obj(), obj()
        local section, had_interface, had_peer
        local names = {
            Interface={PrivateKey="secretKey", Address="address", MTU="mtu", DNS="remoteDNS"},
            Peer={PublicKey="publicKey", PresharedKey="preSharedKey", Endpoint="endpoint",
                AllowedIPs="allowedIPs", PersistentKeepalive="keepAlive"},
        }
        for line in (text .. "\n"):gmatch("([^\n]*)\n") do
            line = trim((line:gsub("#.*$", "")))
            if line == "[Interface]" then
                check(not had_interface and not had_peer)
                section, had_interface = "Interface", true
            elseif line == "[Peer]" then
                check(had_interface and not had_peer)
                section, had_peer = "Peer", true
            elseif line ~= "" then
                local key, value = line:match("^([A-Za-z]+)%s*=%s*(.+)$")
                local field = section and names[section][key]
                check(field)
                local dest = section == "Interface" and settings or peer
                if field == "address" or field == "allowedIPs" or field == "remoteDNS" then
                    dest[field] = dest[field] or arr()
                    for _, v in ipairs(csv(value)) do dest[field][#dest[field] + 1] = v end
                else
                    check(dest[field] == nil)
                    dest[field] = (field == "mtu" or field == "keepAlive") and decimal(value) or value
                    if field == "mtu" then check(dest[field] >= 576) end
                end
            end
        end
        check(had_peer and settings.address and peer.allowedIPs)
        settings.peers = arr({peer})
        return obj({protocol="wireguard", settings=settings})
    end

    local function profile(input)
        if json.is_array(input) then check(#input == 1); input = input[1] end
        check(json.is_object(input))
        local name = input.remarks
        if input.outbounds ~= nil then
            local outbounds = input.outbounds
            check(input.protocol == nil and json.is_array(outbounds) and #outbounds >= 1 and #outbounds <= 64)
            local allowed = { freedom=true, blackhole=true, dns=true }
            for i = 2, #outbounds do
                local outbound = outbounds[i]
                check(json.is_object(outbound) and allowed[outbound.protocol]
                    and outbound.proxySettings == nil and outbound.sendThrough == nil)
            end
            input = outbounds[1]
        end
        return input, name or input.remarks
    end

    local function link_for(outbound)
        local payload = base64(json.encode(outbound)):gsub("=+$", ""):gsub("%+", "-"):gsub("/", "_")
        check(#prefix + #payload <= 8192)
        return prefix .. payload
    end

    local function from_text(text)
        if type(text) == "string" then
            check(#text <= 512 * 1024)
            text = text:gsub("^\239\187\191", "")
            text = trim(text)
            if text:match("^[%[{]") and not text:match("^%[Interface%]") then
                text = json.decode(text)
            else
                check(#text <= 65536)
                text = quick(text)
            end
        end
        local input, name = profile(text)
        local outbound, meta = normalize(input)
        -- The display name is optional and deliberately outside the canonical identity.
        if type(name) ~= "string" or #name > 160 or not pcall(json.encode, name)
            or name:gsub("[\128-\255]", ""):find("[^%w _().%-]") or name:find("\194[\128-\159]")
            or name:find("\216\156", 1, true) or name:find("\226\128[\142\143\168-\174]")
            or name:find("\226\129[\166-\169]") then name = nil end
        if name then
            name = trim(name)
            for _, secret in ipairs(meta.credentials) do
                if name:lower():find(secret:lower(), 1, true) then name = nil; break end
            end
            if name == "" then name = nil end
        end
        return link_for(outbound), name
    end

    local function unpack_link(link)
        check(type(link) == "string" and #link <= 8192 and link:sub(1, #prefix) == prefix)
        local token = link:sub(#prefix + 1)
        check(token:match("^[A-Za-z0-9_%-]+$") and #token % 4 ~= 1)
        local outbound, meta = normalize(json.decode(decode64(token, 6144)))
        check(link_for(outbound) == link)
        return outbound, meta
    end

    local function protected(fn, ...)
        local ok, value, extra = pcall(fn, ...)
        if ok then return value, extra end
    end

    return {
        from_text=function(text) return protected(from_text, text) end,
        parse=function(link)
            local _, meta = protected(unpack_link, link)
            return meta
        end,
        outbound=function(link, pin)
            local outbound, meta = protected(unpack_link, link)
            if not outbound or type(pin) ~= "function" then return nil end
            local addr = protected(pin, meta.host)
            if not core.public_ipv4(addr) or (core.public_ipv4(meta.host) and addr ~= meta.host) then return nil end
            outbound.tag = "proxy"
            if meta.protocol == "wireguard" then
                outbound.settings.peers[1].endpoint = addr .. ":" .. meta.port
            else
                outbound.settings.address = addr
            end
            return outbound
        end,
    }
end
