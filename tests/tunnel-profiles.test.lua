local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local profiles = dofile("luci/runtime/tunnel_profiles.lua")(json, core)
local obj, arr = json.object, json.array
local secret = string.rep("11", 32)
local peer = string.rep("22", 32)
local psk = string.rep("33", 32)
local quick = ([[
[Interface]
PrivateKey = %s
Address = 10.4.0.2/24
Address = fd00::2/128 # second address in the virtual stack
DNS = 10.4.0.1, fd00::1
MTU = 1380
[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = WG.Example.Net:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
]]):format(secret, peer, psk)

local function clone(value) return json.decode(json.encode(value)) end
local function pin(host)
    assert(host == "wg.example.net" or host == "masque.example.net")
    return "1.1.1.1"
end
local wg_link = assert(profiles.from_text(quick))
assert(profiles.from_text("\239\187\191\r\n# tunnel at home\r\n" .. quick:gsub("\n", "\r\n")) == wg_link)
assert(wg_link:match("^xray%-profile://[A-Za-z0-9_%-]+$") and #wg_link <= 8192)
assert(profiles.from_text("#" .. string.rep("x", 54000) .. "\n" .. quick) == wg_link)
local wm = assert(profiles.parse(wg_link))
assert(wm.protocol == "wireguard" and wm.transport == "udp" and wm.security == "wireguard")
assert(wm.host == "wg.example.net" and wm.port == 51820)
assert(not wm.link and not wm.settings and not wm.secretKey and #wm.credentials >= 3)
local wg = assert(profiles.outbound(wg_link, pin))
assert(wg.tag == "proxy" and wg.settings.noKernelTun and wg.settings.mtu == 1380)
assert(wg.settings.peers[1].endpoint == "1.1.1.1:51820" and wg.settings.peers[1].keepAlive == 25)
assert(wg.settings.address[2] == "fd00::2/128" and wg.settings.peers[1].allowedIPs[2] == "::/0")
assert(wg.settings.remoteDNS[2] == "fd00::1" and wg.settings.peers[1].preSharedKey)
assert(#core.decode_base64(wg.settings.secretKey, 32) == 32)
assert(not wg.streamSettings and not wg.mux and not wg.sendThrough)

local wg_input = clone(wg)
wg_input.settings.peers[1].endpoint = "wg.example.net:51820"
assert(profiles.from_text(wg_input) == wg_link)
wg_input.settings.reserved = arr({0, 7, 255})
local reserved = assert(profiles.from_text(wg_input))
assert(profiles.outbound(reserved, pin).settings.reserved[3] == 255)
local split = clone(wg_input)
split.settings.peers[1].allowedIPs = arr({"172.22.0.0/16"})
assert(profiles.outbound(assert(profiles.from_text(split)),pin).settings.peers[1].allowedIPs[1] == "172.22.0.0/16")
local with_source = obj({remarks="Test relay", outbounds=arr({wg_input, obj({protocol="freedom"})}),
    inbounds=arr({obj({port=22})}), routing=obj({rules=arr()}), dns=obj({servers=arr({"127.0.0.1"})})})
local scoped, name = profiles.from_text(with_source)
assert(scoped == reserved and name == "Test relay")
assert(profiles.from_text(json.encode(arr({with_source}))) == reserved)
with_source.remarks = "🇫🇮 Хельсинки"
assert(select(2,profiles.from_text(with_source)) == with_source.remarks)
with_source.remarks = "abc\226\128\174hidden"
assert(select(2,profiles.from_text(with_source)) == nil)
with_source.remarks = secret
assert(select(2,profiles.from_text(with_source)) == nil)
with_source.outbounds[3] = wg_input
assert(not profiles.from_text(with_source))
assert(not profiles.from_text(arr({wg_input, wg_input})))
for _, extra in ipairs({obj({protocol="socks"}),obj({protocol="http"}),
    obj({protocol="freedom",proxySettings=obj({tag="nested"})}),obj({protocol="freedom",sendThrough="1.2.3.4"})}) do
    assert(not profiles.from_text(obj({outbounds=arr({wg_input,extra})})))
end
assert(not profiles.from_text(obj({outbounds=arr({obj({protocol="freedom"}),wg_input})})))

for _, bad in ipairs({
    quick .. "PostUp = touch /tmp/unused\n",
    quick:gsub("MTU = 1380", "Table = auto"), quick:gsub("MTU = 1380", "MTU = 1"),
    quick:gsub("MTU = 1380", "PreDown = bad"), quick:gsub("MTU = 1380", "ListenPort = 4444"),
    quick:gsub("MTU = 1380", "FwMark = 17"), quick:gsub("MTU = 1380", "SaveConfig = true"),
    quick:gsub("fd00::1\n", "example.invalid\n"), quick:gsub("10.4.0.2/24", "10.4.0.999/24"),
    quick:gsub("10.4.0.2/24", "0.0.0.0/999"), quick:gsub("fd00::2/128", "fd00:::2/128"),
    quick:gsub("WG.Example.Net", "192.168.1.1"), quick:gsub("WG.Example.Net", "localhost"),
    quick:gsub("WG.Example.Net", "[2001:db8::2]"), quick:gsub(secret, string.rep("0",64)),
    quick:gsub(peer, "wrong"), quick:gsub("PersistentKeepalive = 25", "PersistentKeepalive = 999999"),
    quick .. "[Peer]\n", quick .. "AllowedIPs =\n",
    "https://node.example.net/config", "abc", "{}"
}) do
    assert(not profiles.from_text(bad), "unexpected accepted profile")
end
local invalid_wg = clone(wg_input)
invalid_wg.settings.noKernelTun = false
assert(not profiles.from_text(invalid_wg))
invalid_wg = clone(wg_input)
invalid_wg.settings.reserved[1] = 256
assert(not profiles.from_text(invalid_wg))
invalid_wg = clone(wg_input)
invalid_wg.settings.peers[2] = invalid_wg.settings.peers[1]
assert(not profiles.from_text(invalid_wg))
invalid_wg = clone(wg_input)
invalid_wg.settings.peers[1].allowedIPs = false
assert(not profiles.from_text(invalid_wg))

local h3 = obj({ protocol="masque", tag="arbitrary-tag", settings=obj({address="MASQUE.example.net", port=443,
    remoteDNS=arr({"1.1.1.1","2606:4700:4700::1111"})}), streamSettings=obj({network="masque",security="tls",
    tlsSettings=obj({alpn=arr({"h3"}), pinnedPeerCertSha256=string.rep("A1:",31) .. "A1"}),
    masqueSettings=obj({host="Gateway.Example.Net:443",path="/.well-known/masque/ip/{target}/{ipproto}/",
        user="alice",pass="test-password"})}) })
local h3_link = assert(profiles.from_text(h3))
local h3meta = assert(profiles.parse(h3_link))
assert(h3meta.protocol == "masque" and h3meta.transport == "h3" and h3meta.security == "tls")
assert(h3meta.host == "masque.example.net" and h3meta.port == 443)
local masque = assert(profiles.outbound(h3_link,pin))
assert(masque.settings.address == "1.1.1.1" and masque.tag == "proxy")
assert(masque.streamSettings.tlsSettings.serverName == "masque.example.net")
assert(masque.streamSettings.tlsSettings.pinnedPeerCertSha256 == string.rep("a1",32))
assert(masque.streamSettings.masqueSettings.user == "alice" and masque.streamSettings.masqueSettings.pass == "test-password")
assert(masque.streamSettings.masqueSettings.host == "gateway.example.net:443")
local h2 = clone(h3)
h2.streamSettings.tlsSettings = obj({alpn=arr({"h2"}),serverName="SNI.Example.Net",fingerprint="chrome"})
h2.streamSettings.masqueSettings = obj({headers=obj({Authorization="Basic YWxpY2U6c2VjcmV0",["X-Extra"]="extra-auth"})})
h2.remarks = "secret"
local h2_link, leaked = profiles.from_text(h2)
assert(h2_link and not leaked)
assert(profiles.parse(h2_link).transport == "h2")
local path_secret = clone(h3)
path_secret.streamSettings.masqueSettings.path = "/path?token=private-access"
path_secret.remarks = "private-access"
assert(select(2,profiles.from_text(path_secret)) == nil)
local alternate = clone(h3)
alternate.streamSettings.tlsSettings.alpn = arr({"h2","h3"})
assert(profiles.parse(assert(profiles.from_text(alternate))).transport == "h3")
local bare = clone(h3)
bare.streamSettings.masqueSettings, bare.streamSettings.tlsSettings = nil, nil
assert(profiles.parse(assert(profiles.from_text(bare))).transport == "h3")
local defaults = clone(bare)
defaults.streamSettings.tlsSettings = obj({alpn=arr(),serverName=""})
defaults.streamSettings.masqueSettings = obj({user="",pass="",host="",path=""})
assert(profiles.from_text(defaults) == profiles.from_text(bare))

for _, mutate in ipairs({
    function(p) p.settings.address="127.0.0.1" end,
    function(p) p.settings.port=65536 end,
    function(p) p.settings.remoteDNS=arr({"bad.invalid"}) end,
    function(p) p.streamSettings.tlsSettings.allowInsecure=true end,
    function(p) p.streamSettings.tlsSettings.masterKeyLog="/tmp/key" end,
    function(p) p.streamSettings.tlsSettings.certificates=arr({obj({keyFile="/etc/key"})}) end,
    function(p) p.streamSettings.tlsSettings.pinnedPeerCertSha256="bad" end,
    function(p) p.streamSettings.tlsSettings.alpn=arr({"http/1.1"}) end,
    function(p) p.streamSettings.tlsSettings.alpn=false end,
    function(p) p.streamSettings.tlsSettings.serverName="https://other.example" end,
    function(p) p.streamSettings.security="none" end,
    function(p) p.streamSettings.network="raw" end,
    function(p) p.streamSettings.sockopt=obj({mark=10}) end,
    function(p) p.streamSettings.masqueSettings.path="https://other.example/a" end,
    function(p) p.streamSettings.masqueSettings.path="//other.example/a" end,
    function(p) p.streamSettings.masqueSettings.path="/x/{unsupported}" end,
    function(p) p.streamSettings.masqueSettings.user="x:y" end,
    function(p) p.streamSettings.masqueSettings.headers=obj({Authorization="Bearer token"}) end,
    function(p) p.streamSettings.masqueSettings.headers=obj({Host="bad.example"}) end,
    function(p) p.streamSettings.masqueSettings.headers=obj({["X-Header"]="bad\r\nX: injected"}) end,
    function(p) p.sendThrough="127.0.0.1" end,
    function(p) p.proxySettings=obj({tag="foreign"}) end,
    function(p) p.mux=obj({enabled=true}) end
}) do
    local candidate = clone(h3)
    mutate(candidate)
    assert(not profiles.from_text(candidate), "unexpected accepted MASQUE setting")
end
for _, link in ipairs({wg_link,h3_link}) do
    assert(not profiles.outbound(link,function() return "127.0.0.1" end))
    assert(not profiles.outbound(link,function() return "host.example" end))
    assert(not profiles.outbound(link,function() error("private error") end))
    assert(not profiles.parse(link .. "#name") and not profiles.parse(link .. "="))
end
assert(not profiles.parse("xray-profile://A") and not profiles.parse("xray-profile://" .. string.rep("A",8192)))
local huge = clone(h3)
huge.streamSettings.masqueSettings.headers = obj()
for i=1,12 do huge.streamSettings.masqueSettings.headers["x-"..i] = string.rep("a",800) end
assert(not profiles.from_text(huge))

if arg[1] == "--render" then
    local generated = assert(({wireguard=wg, h3=masque, h2=profiles.outbound(h2_link,pin)})[arg[2]])
    io.write(json.encode(obj({outbounds=arr({generated})})))
else
    print("tunnel profiles ok")
end
