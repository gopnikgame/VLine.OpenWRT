local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local protocols = dofile("luci/runtime/server_protocols.lua")(json, core)
local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local uuid = "22222222-3333-4444-8555-666666666666"
local host, address = "edge.example.test", "8.8.8.8"
local export = arg and arg[1] == "--xray-configs"
local count = 0

local function base64(value, url)
    local out = {}
    for i = 1, #value, 3 do
        local a, b, c = value:byte(i, i + 2)
        local bits = a * 65536 + (b or 0) * 256 + (c or 0)
        for index, shift in ipairs({ 18, 12, 6, 0 }) do
            local char = math.floor(bits / 2 ^ shift) % 64 + 1
            out[#out + 1] = (index == 3 and not b or index == 4 and not c) and "=" or alphabet:sub(char, char)
        end
    end
    local encoded = table.concat(out)
    if url then encoded = encoded:gsub("%+", "-"):gsub("/", "_"):gsub("=+$", "") end
    return encoded
end

local function escape(value)
    return (value:gsub("[^A-Za-z0-9_.~-]", function(char) return string.format("%%%02X", char:byte()) end))
end

local function vmess_json(values)
    return "vmess://" .. base64(json.encode(json.object(values)))
end

local function accepts(link, protocol, transport, security)
    local desc = assert(protocols.parse(link), "rejected valid " .. protocol .. " #" .. (count + 1))
    assert(desc.protocol == protocol and desc.transport == transport and desc.security == security and desc.host == host)
    assert(type(desc.credentials) == "table" and type(desc.port) == "number")
    local calls = 0
    local out = assert(protocols.outbound(link, function(name)
        calls = calls + 1
        assert(name == host)
        return address
    end))
    local targets = out.settings[protocol == "vmess" and "vnext" or "servers"]
    assert(out.tag == "proxy" and out.protocol == protocol and calls == 1 and #targets == 1)
    assert(targets[1].address == address and targets[1].port == desc.port and out.streamSettings.network == transport)
    local encoded = json.encode(json.object({outbounds = json.array({out})}))
    assert(not out.credentials and not out.name)
    if export then io.write((encoded:gsub("\n", "")), "\n") end
    count = count + 1
    return desc, out.streamSettings, targets[1]
end

local function rejects(link)
    assert(protocols.parse(link) == nil, "accepted invalid fixture #" .. (count + 1))
    local called = false
    assert(protocols.outbound(link, function() called = true end) == nil and not called)
    count = count + 1
end

local trojan = "trojan://pa%40ss%3A%2B@" .. host
local desc, stream, peer = accepts(trojan, "trojan", "raw", "tls")
assert(peer.password == "pa@ss:+" and desc.credentials[1] == peer.password and desc.port == 443)
assert(stream.tlsSettings.serverName == host and stream.tlsSettings.useSystemCA == true)
desc, stream = accepts(trojan .. ":8443?type=ws&path=%2Fweb%3Fed%3D1024&sni=front.example.test"
    .. "&host=cdn.example.test%3A444&alpn=http%2F1.1&allowInsecure=0", "trojan", "ws", "tls")
assert(desc.port == 8443 and stream.wsSettings.path == "/web?ed=1024" and stream.wsSettings.host == "cdn.example.test:444")
assert(stream.tlsSettings.serverName == "front.example.test" and stream.tlsSettings.alpn[1] == "http/1.1")
local pbk = base64(string.rep("\123", 32), true)
desc, stream = accepts(trojan .. "?security=reality&pbk=" .. pbk .. "&sid=0b0c&type=grpc"
    .. "&serviceName=stream&mode=multi&authority=front.example.test&fp=firefox", "trojan", "grpc", "reality")
assert(stream.realitySettings.publicKey == pbk and stream.realitySettings.shortId == "0b0c")
assert(stream.grpcSettings.multiMode and stream.grpcSettings.serviceName == "stream")
desc, stream = accepts(trojan .. "?type=xhttp&mode=stream-up&path=%2Ftransaction", "trojan", "xhttp", "tls")
assert(stream.xhttpSettings.host == host and stream.xhttpSettings.mode == "stream-up")

local vmess = "vmess://" .. uuid .. "@" .. host .. ":9443"
desc, stream, peer = accepts(vmess, "vmess", "raw", "none")
assert(peer.users[1].id == uuid and peer.users[1].security == "auto" and desc.credentials[1] == uuid)
desc, stream, peer = accepts(vmess .. "?type=httpupgrade&security=tls&encryption=aes-128-gcm&aid=0",
    "vmess", "httpupgrade", "tls")
assert(stream.httpupgradeSettings.host == host and peer.users[1].security == "aes-128-gcm")
local old = { v = "2", ps = "Тест VMess", add = host, port = 8443, id = uuid, aid = 0, scy = "chacha20-poly1305",
    net = "ws", type = "none", host = "cdn.example.test", path = "/v", tls = "tls", sni = host, insecure = false }
desc, stream, peer = accepts(vmess_json(old), "vmess", "ws", "tls")
assert(desc.name == "Тест VMess" and stream.wsSettings.path == "/v" and peer.users[1].security == old.scy)
old.net, old.type, old.host, old.path = "grpc", "multi", host, "edge.Service"
desc, stream = accepts(vmess_json(old), "vmess", "grpc", "tls")
assert(stream.grpcSettings.serviceName == "edge.Service" and stream.grpcSettings.multiMode)
old.net, old.type, old.host, old.path = "tcp", "none", "", "/"
accepts(vmess_json(old), "vmess", "raw", "tls")

local pass = "p@ss+w:ord"
local key = base64(string.rep("\251", 16))
local function ss(userinfo) return "ss://" .. userinfo .. "@" .. host .. ":8388" end
desc, stream, peer = accepts(ss(base64("aes-128-gcm:" .. pass, true)) .. "/", "shadowsocks", "raw", "aead")
assert(peer.method == "aes-128-gcm" and peer.password == pass and desc.credentials[1] == pass)
desc, stream, peer = accepts("ss://" .. base64("chacha20-ietf-poly1305:" .. pass .. "@" .. host .. ":8388"),
    "shadowsocks", "raw", "aead")
assert(peer.password == pass)
desc, stream, peer = accepts(ss("aes-256-gcm:" .. escape(pass)), "shadowsocks", "raw", "aead")
assert(peer.password == pass)
desc, stream, peer = accepts(ss("2022-blake3-aes-128-gcm:" .. escape(key)), "shadowsocks", "raw", "aead-2022")
assert(peer.password == key)
local second = base64(string.rep("\241", 16))
desc, stream, peer = accepts(ss("2022-blake3-aes-128-gcm:" .. escape(key .. ":" .. second)), "shadowsocks", "raw", "aead-2022")
assert(peer.password == key .. ":" .. second and desc.credentials[2] == key and desc.credentials[3] == second)
for _, method in ipairs({ "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305" }) do
    accepts(ss(method .. ":" .. escape(base64(string.rep("\251", 32)))), "shadowsocks", "raw", "aead-2022")
end

for _, scheme in ipairs({ "socks", "socks5", "http", "https" }) do
    local is_socks = scheme == "socks" or scheme == "socks5"
    local protocol, security = is_socks and "socks" or "http", scheme == "https" and "tls" or "none"
    desc, stream, peer = accepts(scheme .. "://" .. host, protocol, "raw", security)
    assert(desc.port == (is_socks and 1080 or scheme == "https" and 443 or 80) and #desc.credentials == 0 and not peer.users)
    desc, stream, peer = accepts(scheme .. "://unit:" .. escape(pass) .. "@" .. host .. ":8888/", protocol, "raw", security)
    assert(peer.users[1].user == "unit" and peer.users[1].pass == pass and desc.credentials[1] == "unit" and desc.credentials[2] == pass)
end

for _, link in ipairs({
    trojan .. "?insecure=1", trojan .. "?security=none", trojan .. "?security=tls&security=reality",
    trojan .. "?sni=front.example.test&peer=other.example.test", trojan .. "?allowInsecure=0&insecure=false",
    trojan .. "?fp=madeup", trojan .. "?alpn=h2,,h3", trojan .. "?sni=http%3A%2F%2Fevil.example",
    trojan .. "?type=ws&security=reality&pbk=" .. pbk, trojan .. "?security=reality&pbk=broken",
    trojan .. "?security=reality&pbk=" .. pbk .. "&sid=f", trojan .. "?security=reality&pbk=" .. base64(string.rep("\0", 32), true),
    trojan .. "?type=tcp&headerType=http", trojan .. "?host=other.example", trojan .. "?type=grpc&mode=unknown",
    trojan .. "?type=ws&path=relative", trojan .. "?type=xhttp&extra=%7B%7D", trojan .. "?type=ws&host=cdn%0AProxy",
    "trojan://%zz@" .. host, "trojan://%AB@" .. host, "trojan://%09@" .. host, trojan .. "#label",
    "trojan://bad@127.0.0.1", "trojan://bad@192.168.1.1", "trojan://bad@127.1", "trojan://bad@[::1]:443",
    "trojan://bad@single", "trojan://bad@" .. host .. ":65536", "trojan://bad@" .. host .. ":0",
    vmess .. "?aid=1", vmess .. "?aid=0&alterId=0", vmess .. "?encryption=zero", vmess .. "?encryption=none",
    vmess .. "?unknown=true", "vmess://not-a-uuid@" .. host .. ":443", "vmess://e30=", "vmess://invalid~~",
    vmess_json({ v = "2", add = host, port = 443, id = uuid, aid = "2" }),
    vmess_json({ add = host, port = 443, id = uuid, vcn = "verify-elsewhere.example" }),
    "vmess://" .. base64('{"id":"a","id":"b"}'), "vmess://" .. base64('{"outbounds":[]}'),
    ss("aes-256-cfb:pass"), ss("none:pass"), ss("aes-128-gcm:"), ss("aes-128-gcm:raw/slash"),
    ss("2022-blake3-aes-128-gcm:very-short"),
    ss(base64("2022-blake3-aes-128-gcm:" .. key, true)), ss("aes-128-gcm:good") .. "/?plugin=v2ray-plugin",
    ss("2022-blake3-aes-128-gcm:" .. escape(key .. ":")), ss("2022-blake3-aes-256-gcm:" .. escape(key)),
    ss("2022-blake3-chacha20-poly1305:" .. escape(base64(string.rep("*", 32)) .. ":" .. base64(string.rep("+", 32)))),
    "http://user@" .. host, "https://" .. host .. "/subscription/key", "http://" .. host .. "?security=tls",
    "https://" .. host .. "?security=none", "socks4://" .. host, "socks://" .. host .. "?type=ws",
    "http://u%3Ag:p@" .. host, "http://a:b@c@" .. host, "https://" .. host .. "?alpn=h2&",
    string.rep("X", 8193), "vless://" .. uuid .. "@" .. host .. ":443",
}) do rejects(link) end
for _, value in ipairs({ false, 1, {}, json.array() }) do rejects(value) end
assert(not protocols.parse(nil))
for _, value in ipairs({ false, {}, "127.0.0.1", "192.168.1.1", "2001:db8::1", host }) do
    assert(not protocols.outbound(trojan, function() return value end))
end
assert(not protocols.outbound(trojan, function() error("DNS unavailable") end))
assert(not protocols.outbound(trojan, nil))
local literal = "socks5://1.1.1.1"
assert(protocols.outbound(literal, function(original) return original end))
assert(not protocols.outbound(literal, function() return "8.8.8.8" end))
-- Exercise the actual private/public name filters with a synthetic subscription response.
local fixture_body
local platform = {
    resolve4 = function() return { address } end,
    with_workspace = function(callback) return callback("/fixture") end,
    write = function() return true end,
    run = function() return 0 end,
    read = function(filename)
        if filename == "/fixture/body" then return fixture_body end
        if filename == "/fixture/status" then return "200\t\t\t" end
        if filename == "/fixture/headers" then return "HTTP/2 200\r\n\r\n" end
    end,
}
local subscriptions = dofile("luci/runtime/subscription.lua")(json, platform, core,
    { get = function() return ("11"):rep(16) end }, protocols)
local function displayed(link, label)
    fixture_body = link .. "#" .. escape(label)
    local servers = assert(subscriptions.fetch("https://" .. host .. "/fixture", { [host] = true }))
    assert(#servers == 1)
    return servers[1].name
end
local function hidden_labels(link, variants)
    local details = assert(protocols.parse(link))
    for _, variant in ipairs(variants) do
        local matched = false
        for _, credential in ipairs(details.credentials) do
            if variant:find(credential, 1, true) then matched = true end
        end
        assert(matched, "missing encoded credential")
        local label = "Node " .. variant
        local reserve, reason = subscriptions.parse_reserve(label, link)
        assert(reserve == nil and reason == "invalid_reserve_name")
        assert(displayed(link, label) == "Сервер 1")
        count = count + 1
    end
    assert(subscriptions.parse_reserve("North edge", link).name == "North edge")
    assert(displayed(link, "North edge") == "North edge")
end

local guarded = "r~?word!"
local sip002 = "aes-128-gcm:" .. guarded
local standard = base64(sip002)
local url_form = base64(sip002, true)
local legacy = base64(sip002 .. "@" .. host .. ":8388")
local legacy_url = base64(sip002 .. "@" .. host .. ":8388", true)
assert(standard:find("/", 1, true) and standard:find("=", 1, true) and url_form:find("_", 1, true))
hidden_labels(ss(standard), { standard, standard:gsub("=+$", ""), url_form, url_form .. "=", legacy, legacy_url })
hidden_labels("ss://" .. legacy, { legacy, legacy_url, standard, url_form })
hidden_labels(ss("aes-128-gcm:" .. escape(guarded)), { standard, url_form, escape(guarded) })
hidden_labels(ss("2022-blake3-aes-128-gcm:" .. escape(key)), { key, (key:gsub("=+$", "")) })
local wire_login, wire_pass = "test%3Bname", "auth%2B%2Fword"
for _, scheme in ipairs({ "http", "https", "socks5" }) do
    hidden_labels(scheme .. "://" .. wire_login .. ":" .. wire_pass .. "@" .. host,
        { wire_login, wire_pass, wire_login .. ":" .. wire_pass, base64("test;name:auth+/word") })
end
hidden_labels("trojan://" .. wire_pass .. "@" .. host, { wire_pass })
local qr_body = base64('{"add":"edge.example.test","port":443,"id":"' .. uuid .. '"}')
hidden_labels("vmess://" .. qr_body, { qr_body, (qr_body:gsub("=+$", "")) })
if not export then print("Server share links and pinned Xray outbounds passed (" .. count .. " examples)") end
