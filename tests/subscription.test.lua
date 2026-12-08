local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local subscription = dofile("luci/runtime/subscription.lua")

local HOST = "sub.example.test"
local SOURCE = "https://" .. HOST .. "/fixture?key=synthetic-test-value"
local ALLOWED = { [HOST] = true }
local ID = "00000000-0000-4000-8000-000000000001"
local VLESS = "vless://" .. ID .. "@node.example.test:443?type=xhttp&security=reality&path=%2Ffixture"
local BODY_LIMIT = 512 * 1024
local HWID = ("ab"):rep(16)
local WORKSPACE = "/tmp/vpn-routing-fixture"
local function equal(actual, expected, message)
    assert(actual == expected, message or ("expected " .. tostring(expected) .. ", got " .. tostring(actual)))
end

local function option(argv, flag)
    for i, value in ipairs(argv) do
        if value == flag then return argv[i + 1], true end
    end
    return nil, false
end

local function fixture(body, options)
    options = options or {}
    local files = {}
    local calls = { dns = 0, curl = 0, identity = 0, reads = {} }
    local platform = {}
    function platform.resolve4(host)
        equal(host, options.host or HOST)
        calls.dns = calls.dns + 1
        return options.addresses or { "1.1.1.1", "8.8.8.8" }
    end
    function platform.with_workspace(callback)
        local value, err = callback(WORKSPACE)
        files = {}
        return value, err
    end
    function platform.write(path, data)
        if options.write_failed then return false end
        files[path] = data
        return true
    end
    function platform.read(path, limit)
        calls.reads[path] = limit
        local data = files[path]
        if data and #data <= limit then return data end
    end
    function platform.run(argv, run_options)
        calls.curl = calls.curl + 1
        calls.argv = argv
        calls.timeout = run_options.timeout
        calls.private_config = files[option(argv, "--config")]
        files[option(argv, "--output")] = body
        local dump = option(argv, "--dump-header")
        if dump then files[dump] = options.headers or "HTTP/2 200\r\n\r\n" end
        local status = options.status or "200"
        if option(argv, "--write-out") == "%{http_code}" then
            files[run_options.stdout] = status
        else
            files[run_options.stdout] = table.concat({ status, options.max_devices or "",
                options.limit or "", options.rejected or "" }, "\t")
        end
        return options.exit_code or 0
    end
    local device = {
        get = function()
            calls.identity = calls.identity + 1
            if not options.identity_failed then return HWID end
        end,
    }
    return subscription(json, platform, core, device,
        dofile("luci/runtime/server_protocols.lua")(json, core), dofile("luci/runtime/tunnel_profiles.lua")(json, core)), calls
end

local function rejects(source, allowed, reason, options, approved_host)
    local backend, calls = fixture(VLESS, options)
    local result, err = backend.fetch(source, allowed, approved_host)
    equal(result, nil)
    equal(err, reason)
    equal(calls.curl, 0)
    return calls
end

local function base64(value)
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local out = {}
    local function char(n) return alphabet:sub(n + 1, n + 1) end
    for i = 1, #value, 3 do
        local a, b, c = value:byte(i, i + 2)
        out[#out + 1] = char(math.floor(a / 4))
        out[#out + 1] = char((a % 4) * 16 + math.floor((b or 0) / 16))
        out[#out + 1] = b and char((b % 16) * 4 + math.floor((c or 0) / 64)) or "="
        out[#out + 1] = c and char(c % 64) or "="
    end
    return table.concat(out)
end

-- The input is kept in a private config. TLS and transport options never depend on it.
local backend, calls = fixture("\239\187\191  \r\n# fixture\r\nss://ignored\r\n" .. VLESS .. "#%D0%A3%D0%B7%D0%B5%D0%BB%20A\r\n")
local servers = assert(backend.fetch("HTTPS://SUB.EXAMPLE.TEST:443/fixture?key=synthetic-test-value", ALLOWED))
equal(#servers, 1)
equal(servers[1].name, "Узел A")
equal(servers[1].link, VLESS)
equal(calls.dns, 1)
equal(calls.curl, 1)
equal(calls.identity, 1)
assert(calls.private_config == 'url = "' .. SOURCE .. '"\n'
    .. 'header = "x-hwid: ' .. HWID .. '"\nheader = "x-device-os: OpenWrt"\n', "invalid private curl headers")
equal(calls.argv[1], "/usr/bin/curl")
equal(calls.argv[2], "-q")
equal(option(calls.argv, "--request"), "GET")
equal(option(calls.argv, "--proto"), "=https")
equal(option(calls.argv, "--noproxy"), "*")
equal(option(calls.argv, "--proxy"), "")
equal(option(calls.argv, "--max-redirs"), "0")
equal(option(calls.argv, "--resolve"), HOST .. ":443:1.1.1.1,8.8.8.8")
equal(option(calls.argv, "--max-filesize"), tostring(BODY_LIMIT))
equal(option(calls.argv, "--max-time"), "10")
equal(option(calls.argv, "--user-agent"), "Happ/1.0")
equal(calls.timeout, 11)
for _, flag in ipairs({ "--location", "--follow", "--insecure", "--show-error", "--verbose" }) do
    local _, present = option(calls.argv, flag)
    equal(present, false)
end
for _, arg in ipairs(calls.argv) do
    assert(not arg:find("synthetic-test-value", 1, true), "subscription value leaked into curl argv")
    assert(not arg:find(HWID, 1, true), "device identity leaked into curl argv")
end

do
    local custom, observed = fixture(VLESS)
    local agent = "ExampleClient/2.0 (OpenWrt)"
    assert(custom.fetch(SOURCE, ALLOWED, nil, agent))
    equal(option(observed.argv, "--user-agent"), agent)
    equal(observed.private_config, calls.private_config)
end

for _, agent in ipairs({ "", " leading", "trailing ", "two\r\nlines", "one\0line", ("x"):rep(129) }) do
    local invalid, observed = fixture(VLESS)
    local result, err = invalid.fetch(SOURCE, ALLOWED, nil, agent)
    equal(result, nil)
    equal(err, "invalid_user_agent")
    equal(observed.dns, 0)
    equal(observed.curl, 0)
end

for _, source in ipairs({
    "http://" .. HOST .. "/fixture",
    "https://user@" .. HOST .. "/fixture",
    "https://" .. HOST .. ":444/fixture",
    "https://" .. HOST .. ":/fixture",
    "https://" .. HOST .. "/fixture#fragment",
    "https://" .. HOST .. "/fixture%2",
    "https://" .. HOST .. '/fixture"\\',
    "https://" .. HOST .. "/fixture\nurl = evil",
    "https://" .. HOST .. "./fixture",
    "https://127.0.0.1/fixture",
    "https://0x7f.0.0.0x1/fixture",
    "https://[::1]/fixture",
    "https://" .. HOST .. "/" .. string.rep("a", 8192),
}) do
    equal(rejects(source, ALLOWED, "invalid_url").dns, 0)
end
local denied = rejects("https://outside.example.test/fixture", ALLOWED, "source_not_allowed")
equal(denied.dns, 0)
equal(denied.identity, 0)
equal(rejects(SOURCE, ALLOWED, "hwid_unavailable", { identity_failed = true }).identity, 1)
equal(rejects(SOURCE, { [HOST] = "true" }, "source_not_allowed").dns, 0)
equal(rejects(SOURCE, nil, "source_not_allowed").dns, 0)
local other_host = "outside.example.test"
local other_source = "https://" .. other_host .. "/fixture"
backend, calls = fixture(VLESS, { host = other_host })
servers = assert(backend.fetch(other_source, ALLOWED, other_host:upper()))
equal(servers[1].link, VLESS)
equal(calls.dns, 1)
equal(option(calls.argv, "--resolve"), other_host .. ":443:1.1.1.1,8.8.8.8")
for _, wrong in ipairs({ "example.test", other_host .. ".", HOST, true }) do
    equal(rejects(other_source, ALLOWED, "source_not_allowed", nil, wrong).dns, 0)
end
equal(rejects(SOURCE, ALLOWED, "source_not_allowed", nil, other_host).dns, 0)
equal(rejects(other_source, ALLOWED, "subscription_unavailable",
    { host = other_host, addresses = { "1.1.1.1", "10.0.0.1" } }, other_host).dns, 1)
equal(rejects("https://127.0.0.1/fixture", ALLOWED, "invalid_url", nil, "127.0.0.1").dns, 0)
for _, addresses in ipairs({
    {}, { "1.1.1.1", "10.0.0.1" }, { "127.0.0.1" }, { "169.254.169.254" },
    { "100.64.0.1" }, { "192.0.2.1" }, { "8.008.8.8" }, { "::ffff:127.0.0.1" },
}) do
    local unsafe = rejects(SOURCE, ALLOWED, "subscription_unavailable", { addresses = addresses })
    equal(unsafe.dns, 1)
    equal(unsafe.identity, 0)
end

local raw = VLESS .. "#Узел 🧪?\n"
local standard = base64(raw)
local urlsafe = standard:gsub("%+", "-"):gsub("/", "_"):gsub("=+$", "")
for _, body in ipairs({ standard, " " .. standard:sub(1, 40) .. "\r\n" .. standard:sub(41), urlsafe }) do
    backend = fixture(body)
    servers = assert(backend.fetch(SOURCE, ALLOWED))
    equal(servers[1].name, "Узел 🧪?")
    equal(servers[1].link, VLESS)
end

for _, name in ipairs({ "", "%C0%80", "x%00y", "x%E2%80%AEy", "x%0Ay", "%ZZ", ID, "vless%3A%2F%2Ffixture" }) do
    backend = fixture(VLESS .. "#" .. name .. "\n" .. VLESS .. "#duplicate")
    servers = assert(backend.fetch(SOURCE, ALLOWED))
    equal(#servers, 1)
    equal(servers[1].name, "Сервер 1")
end

local hy2 = "hysteria2://fixture%3Apass%2Bword@node.example.test:443/?sni=tls.example.test"
local alias = "hy2://other+fixture@node.example.test/?alpn=h3&insecure=0"
local mixed = VLESS .. "#VLESS\n" .. hy2 .. "#Hysteria%202\n" .. alias .. "#Alias"
for _, body in ipairs({ mixed, base64(mixed) }) do
    backend = fixture(body)
    servers = assert(backend.fetch(SOURCE, ALLOWED))
    equal(#servers, 3)
    equal(servers[2].link, hy2)
    equal(servers[2].name, "Hysteria 2")
    equal(servers[3].link, alias)
    equal(servers[3].name, "Alias")
    equal(backend.hysteria_auth(hy2), "fixture:pass+word")
    equal(backend.hysteria_auth(alias), "other+fixture")
end

for _, name in ipairs({ "fixture%3Apass%2Bword", "pass%2Bword", "fixture%253Apass%252Bword" }) do
    backend = fixture(hy2 .. "#" .. name)
    servers = assert(backend.fetch(SOURCE, ALLOWED))
    equal(servers[1].name, "Сервер 1")
end

do
    local function profile(name)
        return json.object({
            remarks = name,
            outbounds = json.array({
                json.object({
                    tag = "proxy", protocol = "vless",
                    settings = json.object({ vnext = json.array({ json.object({
                        address = "node.example.test", port = 443,
                        users = json.array({ json.object({ id = ID, flow = "xtls-rprx-vision", encryption = "none" }) }),
                    }) }) }),
                    streamSettings = json.object({
                        network = "tcp", security = "reality",
                        tcpSettings = json.object({ header = json.object({ type = "none" }) }),
                        realitySettings = json.object({ serverName = "cover.example.test", fingerprint = "chrome",
                            publicKey = ("K"):rep(43), shortId = "ab12", spiderX = "/path+fixture" }),
                    }),
                }),
                json.object({ tag = "direct", protocol = "freedom" }),
                json.object({ tag = "block", protocol = "blackhole" }),
            }),
        })
    end

    local standalone = profile("Узел #1 + TCP")
    standalone.routing = json.object({ balancers = json.array({ json.object({
        tag = "pool", selector = json.array({ "proxy" }), fallbackTag = "direct",
    }) }) })
    local composite = profile("Составной")
    composite.outbounds[#composite.outbounds + 1] = profile("Резерв").outbounds[1]
    local chained = profile("Цепочка")
    chained.outbounds[1].proxySettings = json.object({ tag = "direct" })
    local pinned = profile("Привязанный сертификат")
    local stream = pinned.outbounds[1].streamSettings
    stream.security, stream.realitySettings = "tls", nil
    stream.tlsSettings = json.object({ serverName = "cover.example.test",
        pinnedPeerCertSha256 = json.array({ ("a"):rep(64) }) })

    local encoded = json.encode(json.array({ standalone, composite, chained, pinned }))
    for _, body in ipairs({ encoded, base64(encoded), json.encode(standalone) }) do
        backend = fixture(body)
        servers = assert(backend.fetch(SOURCE, ALLOWED))
        equal(#servers, 1)
        equal(servers[1].name, "Узел #1 + TCP")
        local uri = servers[1].link
        assert(uri:find("vless://" .. ID .. "@node.example.test:443?", 1, true))
        assert(uri:find("security=reality", 1, true))
        assert(uri:find("pbk=" .. ("K"):rep(43), 1, true))
        assert(uri:find("flow=xtls-rprx-vision", 1, true))
        assert(uri:find("spx=%2Fpath%2Bfixture", 1, true))
    end
end

for _, body in ipairs({
    "", "====", "a", "QQ==junk", "<html>\n" .. VLESS .. "\n</html>", "[\n" .. VLESS .. "\n]",
    "vmess://ignored", (VLESS:gsub("node.example.test", "10.0.0.1")),
    (VLESS:gsub(":443", ":65536")), (VLESS:gsub(":443", ":0443")),
    "hysteria2://node.example.test:443/", "hy2://fixture@192.168.1.1/",
    "hy2://fixture@node.example.test:443,444/", "hy2://fixture@node.example.test:65536/",
    "hy2://fixture@node.example.test:443/path", "hy2://fixture@node.example.test:/",
    "hy2://fixture%00@node.example.test/", "hy2://fixture%FF@node.example.test/",
    "hy2://fixture%ZZ@node.example.test/", "hy2://fixture@node.example.test/?sni=",
    "hy2://fixture@node.example.test/?alpn=h2",
    hy2 .. "&insecure=1", hy2 .. "&insecure=true", hy2 .. "&pinSHA256=deadbeef",
    hy2 .. "&obfs=salamander", hy2 .. "&%73ni=another.example.test", hy2 .. "&fm=%7B%7D",
}) do
    backend = fixture(body)
    local value, err = backend.fetch(SOURCE, ALLOWED)
    equal(value, nil)
    equal(err, "unsupported_subscription")
end

for _, options in ipairs({
    { status = "302", max_devices = "true" }, { status = "204" }, { status = "403" },
    { status = "2000" }, { exit_code = 28 }, { write_failed = true },
}) do
    backend = fixture(VLESS, options)
    local value, err = backend.fetch(SOURCE, ALLOWED)
    equal(value, nil)
    equal(err, "subscription_unavailable")
end
for _, case in ipairs({
    { status = "403", max_devices = "true", error = "hwid_limit_reached" },
    { limit = "TRUE", error = "hwid_limit_reached" },
    { rejected = "true", error = "hwid_rejected" },
}) do
    backend = fixture(VLESS, case)
    local value, err = backend.fetch(SOURCE, ALLOWED)
    equal(value, nil)
    equal(err, case.error)
end
backend = fixture(string.rep("a", BODY_LIMIT + 1))
local large, error_code = backend.fetch(SOURCE, ALLOWED)
equal(large, nil)
equal(error_code, "subscription_unavailable")

local many = {}
for i = 1, 257 do
    many[i] = VLESS:gsub("node.example.test", "node" .. i .. ".example.test") .. "#" .. i
end
backend = fixture(table.concat(many, "\n"))
servers = assert(backend.fetch(SOURCE, ALLOWED))
equal(#servers, 256)
equal(servers[1].name, "1")
equal(servers[256].name, "256")

-- Routing arrives with the response, in headers or the plain/base64 subscription body.
local profile_json = '{"GlobalProxy":"true","DomainStrategy":"AsIs","DirectSites":["domain:domestic.example.test"]}'
local happ = "happ://routing/onadd/" .. base64(profile_json)
local incy = "incy://autorouting/onadd/https://profiles.example.test/policy.json"
local function fetched(body, headers)
    local client = fixture(body, { headers = headers })
    return client.fetch(SOURCE, ALLOWED)
end
local list, err, offers = fetched(VLESS, "HTTP/1.1 103 Early Hints\r\nrouting: ignored\r\n\r\nHTTP/2 200\r\nRouting: " .. happ .. "\r\nAutorouting: " .. incy .. "\r\n\r\n")
assert(list and not err and #list == 1 and offers.happ == happ and offers.incy == incy)
list, err, offers = fetched(base64(VLESS .. "\n" .. happ .. "\n" .. incy))
assert(list and offers.happ == happ and offers.incy == incy)
local compiled = dofile("luci/runtime/routing.lua")(json, {}, core)
backend = fixture("")
local params = assert(backend.routing_params(offers, "happ", WORKSPACE))
local rules = assert(compiled.compile(params)).rules.rules
assert(#rules == 2 and rules[1].outboundTag == "direct" and rules[2].outboundTag == "proxy")
-- One format never implicitly wins over another. Conflicting profiles of one format fail closed.
local conflict = "happ://routing/onadd/" .. base64(profile_json:gsub("domestic", "other"))
list, err = fetched(VLESS .. "\n" .. conflict, "HTTP/2 200\r\nrouting: " .. happ .. "\r\n\r\n")
assert(not list and err == "routing_ambiguous")
list, err, offers = fetched(table.concat(many, "\n") .. "\n" .. happ)
assert(#list == 256 and offers.happ == happ, "routing after server 256 must still be examined")
for _, headers in ipairs({
    "HTTP/2 200\r\nautorouting: https://profiles.example.test/policy.json\r\n\r\n",
    "HTTP/2 200\r\nrouting: " .. happ .. "\r\n folded\r\n\r\n",
    "HTTP/2 200\r\n\r\nHTTP/2 200\r\n\r\n",
    "HTTP/2 200\r\nx: bad\rvalue\r\n\r\n",
    "HTTP/2 200\r\nrouting: " .. happ .. "\r\n", -- truncated dump
}) do
    list, err = fetched(VLESS, headers)
    assert(not list and err == "routing_invalid")
end
for _, url in ipairs({
    "http://profiles.example.test/policy.json", "https://127.0.0.1/policy.json",
    "https://profiles.example.test:443/policy.json", "https://profiles.example.test/../policy.json",
    "https://profiles.example.test/policy.json?token=synthetic", "https://user@profiles.example.test/policy.json",
}) do
    list, err = fetched(VLESS .. "\nincy://autorouting/onadd/" .. url)
    assert(not list and err == "routing_invalid")
end
-- INCY fetch uses the source supplied by this subscription, with public-IP pinning and no HWID.
backend, calls = fixture(profile_json, { host = "profiles.example.test" })
params = assert(backend.routing_params(json.object({ incy = incy }), "incy", WORKSPACE))
assert(compiled.compile(params).source == "incy")
assert(calls.identity == 0 and calls.curl == 1 and not calls.private_config:find(HWID, 1, true))
assert(not table.concat(calls.argv, " "):find("https://", 1, true))
equal(option(calls.argv, "--max-redirs"), "0")
equal(option(calls.argv, "--resolve"), "profiles.example.test:443:1.1.1.1,8.8.8.8")
for _, addresses in ipairs({ { "192.168.1.1" }, { "1.1.1.1", "127.0.0.1" }, { "169.254.169.254" } }) do
    backend, calls = fixture(profile_json, { host = "profiles.example.test", addresses = addresses })
    params, err = backend.routing_params(json.object({ incy = incy }), "incy", WORKSPACE)
    assert(not params and err == "routing_download" and calls.curl == 0)
end
for _, options in ipairs({ { status = "302" }, { exit_code = 28 }, { status = "500" } }) do
    options.host = "profiles.example.test"
    backend = fixture(profile_json, options)
    params, err = backend.routing_params(json.object({ incy = incy }), "incy", WORKSPACE)
    assert(not params and err == "routing_download")
end
backend = fixture(string.rep("x", core.profile_limit + 1), { host = "profiles.example.test" })
params, err = backend.routing_params(json.object({ incy = incy }), "incy", WORKSPACE)
assert(not params and err == "routing_download")
assert(not backend.valid_offers(json.object({ happ = happ, extra = "ignored" })))
assert(not backend.routing_params(json.object({ happ = happ }), "incy", WORKSPACE))

local function metadata(headers)
    local server_list, fetch_error, _, info = fetched(VLESS, "HTTP/2 200\r\n" .. headers .. "\r\n")
    assert(server_list and #server_list == 1 and not fetch_error, "optional metadata must not prevent import")
    return info
end

local title = "★ Тестовый провайдер"
local notice = "Использовано: 42 GiB Ваш ID: test-user_24\nhttps://example.test/private"
local parsed, metadata_error, routed, info = fetched(VLESS,
    "HTTP/1.1 103 Early Hints\r\nProfile-Title: ignored\r\nSupport-Id: ignored\r\n\r\nHTTP/2 200\r\n"
    .. "PROFILE-TITLE: base64:" .. base64(title) .. "\r\n"
    .. "subscription-userinfo: download=17179869184; upload=3; total=0; expire=0\r\n"
    .. "announce: base64:" .. base64(notice) .. "\r\nsupport-url: https://example.test/private\r\n"
    .. "Routing: " .. happ .. "\r\n\r\n")
assert(parsed and not metadata_error and routed.happ == happ)
assert(json.is_object(info) and json.equal(info, json.object({ provider = title, usedBytes = 17179869187,
    limitBytes = 0, supportId = "test-user_24" })))

info = metadata("Profile-Title: Example Provider  \r\n"
    .. "Subscription-Userinfo: upload = 0; download=0; total=1024; custom=ignored\r\n"
    .. "X-Support-ID: account.A-17\r\nannounce: Ваш ID: lower-priority\r\n")
equal(info.provider, "Example Provider")
equal(info.usedBytes, 0)
equal(info.limitBytes, 1024)
equal(info.supportId, "account.A-17")

for _, headers in ipairs({
    "", "profile-title: base64:invalid!!\r\n", "profile-title: " .. string.rep("X", 161) .. "\r\n",
    "profile-title: https%3A%2F%2Fexample.test/private\r\n",
    "profile-title: base64:" .. base64("fake\226\128\174provider") .. "\r\n",
    "profile-title: one\r\nProfile-Title: two\r\n",
    "support-id: ambiguous-1\r\nx-support-id: ambiguous-2\r\n",
    "announce: Ваш ID: test-user/private\r\n", "announce: prefixВаш ID: test-user\r\n",
    "announce: Ваш ID: first Ваш ID: second\r\n", "announce: Ваш ID: " .. string.rep("x", 65) .. "\r\n",
    "subscription-userinfo: upload=3; download=9007199254740991; total=-1\r\n",
    "subscription-userinfo: upload=NaN; download=1; total=9007199254740992\r\n",
    "subscription-userinfo: upload=2; upload=2; download=7; total=1; total=0\r\n",
}) do
    equal(metadata(headers), nil)
end

info = metadata("subscription-userinfo: upload=1; download=9007199254740990\r\n"
    .. "support-id: https://example.test/private\r\nannounce: Ваш ID: fallback-user\r\n")
equal(info.usedBytes, 9007199254740991)
equal(info.limitBytes, nil)
equal(info.supportId, "fallback-user")

print("subscription runtime tests passed")

do
    local mixed = table.concat({ "trojan://fixture-pass@relay.example.test:443#Мой%20узел",
        "socks5://alice:fixture-pass@proxy.example.test:1080#Дом",
        "unsupported-protocol://fixture", "trojan://bad@127.0.0.1", "# subscription comment" }, "\n")
    local api = fixture(base64(mixed))
    local list, _, _, _, skipped = api.fetch(SOURCE, ALLOWED)
    assert(#list == 2 and skipped.unsupported == 1 and skipped.invalid == 1 and not skipped.limit)
    assert(list[1].name == "Мой узел" and list[2].name == "Дом")
    local display = api.details(list[1].link, list[1].format, list[1].summary)
    assert(display.protocol == "Trojan" and display.transport == "TCP" and display.security == "TLS" and not display.format)
    assert(not json.encode(display):find("fixture", 1, true))
    assert(not json.encode(list[2].summary):find("alice", 1, true))
    local https = assert(api.parse_reserve("Защищённый прокси", "https://alice:fixture-pass@relay.example.test:444"))
    assert(api.details(https.link).tcpOnly and api.details(https.link).protocol == "HTTPS")
    assert(api.endpoint(https.link) ~= api.endpoint("http://alice:fixture-pass@relay.example.test:443"))
    assert(api.endpoint(https.link) ~= api.endpoint("http://alice:fixture-pass@relay.example.test:444"))
    assert(api.endpoint(VLESS) ~= api.endpoint(VLESS:gsub("reality","tls")))
    local short_login = "socks5://ca:fixture-pass@proxy.example.test:1080"
    assert(api.parse_reserve("Canada", short_login))
    assert(not api.parse_reserve("Cuenta ca", short_login))
    assert(not api.parse_reserve("fixture-pass", https.link))
    assert(not api.parse_reserve("Два сервера", https.link .. "\n" .. https.link))
    assert(api.parse_reserve("QUIC", "hy2://fixture-pass@node.example.test:443"))
    assert(not api.parse_reserve("Сервис", "happ://crypt/example"))

    local function profile(proto, cfg, stream)
        return json.object({ protocol = proto, settings = json.decode(cfg), streamSettings = stream and json.decode(stream) })
    end
    local ss = profile("shadowsocks", '{"servers":[{"address":"ss.example.test","port":8388,"method":"aes-128-gcm","password":"fixture-secret"}]}')
    local trojan = profile("trojan", '{"servers":[{"address":"tls.example.test","port":443,"password":"fixture-secret"}]}',
        '{"network":"ws","wsSettings":{"path":"/app","headers":{"Host":"cdn.example.test"}},"security":"tls","tlsSettings":{"serverName":"tls.example.test"}}')
    local vmess = profile("vmess", '{"vnext":[{"address":"vm.example.test","port":8888,"users":[{"id":"' .. ID .. '","alterId":0}]}]}')
    local simple = profile("http", '{"servers":[{"address":"http.example.test","port":3128,"users":[{"user":"alice","pass":"fixture-password"}]}]}')
    local socks = profile("socks", '{"servers":[{"address":"socks.example.test","port":1080}]}')
    local hy = profile("hysteria", '{"version":2,"address":"hy.example.test","port":443}',
        '{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"fixture-secret"},"tlsSettings":{"serverName":"hy.example.test"}}')
    local profiles = { ss, trojan, vmess, simple, socks, hy }
    local expected = { "Shadowsocks", "Trojan", "VMess", "HTTP", "SOCKS5", "Hysteria2" }
    for i,p in ipairs(profiles) do
        local json_text = json.encode(p)
        local parsed = assert(api.parse_reserve("Ручной сервер", json_text))
        assert(parsed.format == "JSON" and api.details(parsed.link, parsed.format).protocol == expected[i])
    end
    local flat = {
        profile("vless", '{"address":"v.example.test","port":443,"id":"' .. ID .. '","encryption":"none","level":0,"email":"fixture@example.test"}',
            '{"network":"raw","security":"tls"}'),
        profile("vmess", '{"address":"vm.example.test","port":443,"id":"' .. ID .. '","security":"auto","level":0}'),
        profile("trojan", '{"address":"tls.example.test","port":443,"password":"fixture-secret","flow":"","level":0}',
            '{"network":"tcp","security":"tls"}'),
        profile("shadowsocks", '{"address":"ss.example.test","port":8388,"method":"aes-128-gcm","password":"fixture-secret"}'),
        profile("socks", '{"address":"socks.example.test","port":1080,"user":"alice","pass":"fixture-password"}'),
        profile("http", '{"address":"http.example.test","port":3128,"user":"","pass":""}'),
    }
    for _, p in ipairs(flat) do assert(api.parse_reserve("Один сервер", json.encode(p))) end
    flat[1].settings.vnext = json.array()
    assert(not api.parse_reserve("Двусмысленный", json.encode(flat[1])))
    flat[3].settings.level = 10
    assert(not api.parse_reserve("Другой уровень", json.encode(flat[3])))
    vmess.settings.vnext[1].users[1].email = "fixture@example.test"
    vmess.settings.vnext[1].users[1].level = 0
    profiles[#profiles+1] = json.object({ outbounds = json.array({ simple, trojan }) })
    api = fixture(json.encode(json.array(profiles)))
    list, _, _, _, skipped = api.fetch(SOURCE, ALLOWED)
    assert(#list == 6 and skipped.invalid == 1)
    assert(api.details(list[2].link, list[2].format).transport == "WebSocket")
    local insecure = json.decode(json.encode(trojan))
    insecure.streamSettings.tlsSettings.allowInsecure = true
    assert(not api.parse_reserve("Проверка", json.encode(insecure)))
    simple.remarks = "fixture-password"
    list = assert(fixture(json.encode(simple)).fetch(SOURCE, ALLOWED))
    assert(list[1].name == "Сервер 1")
    local wg = "# created in a router UI\r\n[Interface]\r\nPrivateKey = " .. ("11"):rep(32) ..
        "\r\nAddress = 10.0.0.2/32\r\n[Peer]\r\nPublicKey = " .. ("22"):rep(32) ..
        "\r\nAllowedIPs = 0.0.0.0/0\r\nEndpoint = wg.example.test:51820\r\n"
    local reserve = assert(api.parse_reserve("Домашний выход", wg))
    assert(reserve.format == "CONF" and api.details(reserve.link, reserve.format).protocol == "WireGuard")
    assert(api.parse_reserve(reserve.name, reserve.link).link == reserve.link)
    assert(not json.encode(api.details(reserve.link)):find("xray-profile", 1, true))
end
