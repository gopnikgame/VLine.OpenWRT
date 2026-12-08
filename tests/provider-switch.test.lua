local fixture = assert(loadfile("tests/subscription-routing.test.lua"))("provider_fixture")
local json = fixture.json
local e = fixture.new()
local third = fixture.first .. "-third"
e.extra_subscription_urls = e.extra_subscription_urls or {}
e.extra_subscription_urls[third] = true

local function call(action, params)
    local result, err = e.handle(action, params or {})
    assert(result, action .. ": " .. tostring(err))
    return result
end

local function response(url, server_name, rules_name)
    local link = fixture.link:gsub("node%.", server_name .. ".")
    local headers = rules_name and "routing: happ://routing/onadd/" .. fixture.base64(fixture.profile(rules_name)) .. "\r\n" or ""
    e.responses[url] = { body = link .. "#Gateway", headers = headers }
    return link
end

local function add(url, name)
    return call("provider_add", { url = url, name = name, confirmHost = url:match("^https://([^/]+)") })
end

local function connect(view, mode, owner)
    local status = call("status")
    local params = { providerId = view.providerId, server = view.servers[1].id, snapshot = view.snapshot,
        routingMode = mode, routingProviderId = owner }
    if status.state == "connected" then
        params.activeServer, params.activeProviderId = status.serverId, status.activeProviderId
    end
    return call("connect", params)
end

-- An upgraded UI reads status before the provider list. Its very first optimistic token must work.
local registry_path = e.platform.config_dir .. "/providers.json"
assert(call("status").state == "disconnected" and not e.files[registry_path])
local single = call("save_reserve", { name = "Separate", link = fixture.link }).reserve
assert(single and not call("status").savedProviderId and not e.files[registry_path])
call("remove_reserve", { snapshot = single.snapshot })
e:response({ "happ" }, fixture.profile("old"))
e:load()
assert(not call("status").activeProviderId and not e.files[registry_path])
assert(e:connect("happ").state == "connected")
local legacy = call("status")
assert(not e.files[registry_path], "a legacy status unexpectedly activated provider management")
local imported = call("providers")
assert(legacy.activeProviderId and legacy.activeProviderId == imported.providers[1].id,
    "first status omitted the identity of the saved legacy subscription")
response(fixture.second, "edge-upgrade", "upgrade")
local newer = add(fixture.second, "Another")
local after_upgrade = call("connect", { providerId = newer.providerId, snapshot = newer.snapshot, server = newer.servers[1].id,
    activeProviderId = legacy.activeProviderId, activeServer = legacy.serverId, routingMode = "own" })
assert(after_upgrade.activeProviderId == newer.providerId)

local function replacement_base(managed)
    e = fixture.new()
    e:response({ "happ" }, fixture.profile("before"))
    local id
    if managed then
        local view = add(fixture.first, "Primary")
        id = view.providerId
        assert(connect(view, "own").activeProviderId == id)
    else
        e:load()
        assert(e:connect("happ").state == "connected")
        assert(not e:get(fixture.settings).providerId)
        id = call("providers").activeProviderId
        assert(id)
    end
    local rotated = fixture.link:gsub("000000000001@", "000000000002@")
    local function candidate(link)
        e.responses[fixture.second] = { body = link .. "#Synthetic", headers = "routing: happ://routing/onadd/"
            .. fixture.base64(fixture.profile("after")) .. "\r\n" }
    end
    candidate(rotated)
    local params = { providerId = id, url = fixture.second, confirmHost = fixture.second:match("^https://([^/]+)") }
    return id, rotated, params, candidate
end

-- A bad replacement must leave the original credential URL, catalog, settings and working tunnel together.
for _, managed in ipairs({ false, true }) do
    local id, rotated, params, candidate = replacement_base(managed)
    local before = e:snapshot()
    local accepted = e.files[registry_path]
    candidate(fixture.link:gsub("node%.", "unknown."))
    e:reject("provider_replace", params, "connection_changed")
    assert(e.files[registry_path] == accepted and call("provider_link", { providerId = id }).url == fixture.first)
    candidate(rotated)
    e.fail_link = rotated
    e:reject("provider_replace", params, "check_failed")
    assert(e.files[registry_path] == accepted and not e.files[fixture.journal])
    e:retained(before, true)
    assert(e.active_link == fixture.link and call("provider_link", { providerId = id }).url == fixture.first)
    e.fail_link = nil
    e.responses[fixture.second].headers = ""
    e:reject("provider_replace", params, "routing_choice_required")
    assert(e.files[registry_path] == accepted and e:get(fixture.settings).url == fixture.first)
    candidate(rotated)
    local changed = call("provider_replace", params)
    assert(changed.refreshState == "reconnected" and e.active_link == rotated and e:get(fixture.settings).providerId == id)
    assert(call("provider_link", { providerId = id }).url == fixture.second and e:get(fixture.settings).url == fixture.second)
    assert(fixture.direct_name(e.active_routes) == "domain:after.example.test")
end

-- An interrupted replacement rolls back the registry even if the new runtime and credentials had already been written.
for _, point in ipairs({ { operation = "written", path = registry_path },
        { operation = "written", path = fixture.policy }, { operation = "removing", path = fixture.journal } }) do
    local id, _, params = replacement_base(true)
    e.extra_subscription_urls = e.extra_subscription_urls or {}
    e.extra_subscription_urls[third] = true
    response(third, "other", "other")
    local other = add(third, "Old name")
    e.on_fetch = function(url)
        if url == fixture.second then
            e.on_fetch = nil
            call("provider_rename", { providerId = other.providerId, name = "New name" })
            e.cut_trigger = point
        end
    end
    assert(call("provider_replace", params).refreshState == "reconnected")
    e:restore_cut(point.operation ~= "written" or point.path == registry_path)
    assert(e:get(fixture.journal).providers)
    local fetches = e.subscription_fetches
    assert(call("restore").state == "connected" and e.subscription_fetches == fetches)
    assert(call("provider_link", { providerId = id }).url == fixture.first and e:get(fixture.settings).url == fixture.first)
    assert(call("providers").providers[2].name == "New name")
    assert(not e.files[fixture.journal] and e.active_link == fixture.link and e.guarded and e.captured)
end

-- A listening old Xray with the right config may have lost egress while the new policy was being written.
for _, failover in ipairs({ false, true }) do
    local id = replacement_base(true)
    local before = call("status")
    if failover then
        local reserve = call("save_reserve", { name = "Backup", link = fixture.link:gsub("node%.", "standby.") }).reserve
        call("save_failover", { providerId = id, enabled = "1", autoReturn = "0", snapshot = before.subscription.snapshot,
            servers = before.serverId .. " " .. reserve.id })
    end
    response(fixture.second, "second", "new")
    local other = add(fixture.second, "Other")
    e.cut_trigger = { operation = "written", path = fixture.policy }
    assert(connect(other, "own").state == "connected")
    e:restore_cut(false)
    assert(e.running and e.captured and e.guarded and e.active_link == fixture.link)
    e.fail_link = fixture.link
    e:reject("status", {}, "rollback_failed")
    assert(e.files[fixture.journal] and e.guarded and not e.captured)
    if failover then
        for _ = 1, 3 do call("failover_tick") end
        assert(call("status").activeSource == "reserve" and e.guarded and e.captured and not e.files[fixture.journal])
    else
        e.fail_link = nil
        assert(call("status").activeProviderId == id and e.running and e.captured and not e.files[fixture.journal])
    end
end

-- A legacy URL preview and probe after migration read the same scoped snapshot. Stale straight-through
-- selections and ambiguous accountless requests cannot bring back the singleton's old credentials.
do
    e = fixture.new()
    e:response({ "happ" }, fixture.profile("before"))
    local old = e:load()
    assert(e:connect("happ").state == "connected")
    local id = call("providers").activeProviderId
    response(fixture.second, "other", "other")
    local other = add(fixture.second, "Other")
    local rotated = fixture.link:gsub("000000000001@", "000000000002@")
    e.responses[fixture.first].body = rotated .. "#Synthetic"
    local start_count = e.starts
    e.on_fetch = function() assert(e.downloading and not e.locked) end
    local fresh = call("subscription", { saved = "1" })
    assert(fresh.providerId == id and fresh.snapshot ~= old.snapshot and e.active_link == fixture.link and e.starts == start_count)
    assert(call("provider_view", { providerId = id }).snapshot == fresh.snapshot)
    e:reject("probe", { snapshot = old.snapshot, server = old.servers[1].id }, "stale_snapshot")
    assert(call("probe", { snapshot = fresh.snapshot, server = fresh.servers[1].id }).providerId == id)
    local other_view = call("subscription", { url = fixture.second })
    e:reject("connect", { snapshot = other_view.snapshot, server = other_view.servers[1].id,
        activeServer = old.servers[1].id }, "connection_changed")
    assert(call("probe", { snapshot = other_view.snapshot, server = other_view.servers[1].id }).providerId == other.providerId)
    e:reject("subscription", { url = third }, "provider_missing")
    assert(e.active_link == fixture.link and e.starts == start_count)
    call("disconnect")
    e:reject("connect", { snapshot = old.snapshot, server = old.servers[1].id }, "stale_snapshot")
    assert(call("connect", { snapshot = fresh.snapshot, server = fresh.servers[1].id }).activeProviderId == id)
    assert(e.active_link == rotated)
end

-- A replacement of the borrowed rules owner is transactional, even though its server is inactive.
do
    local owner = replacement_base(true)
    e.extra_subscription_urls = { [third] = true }
    local worker_link = response(third, "borrower", "other")
    local worker = add(third, "Worker")
    assert(connect(worker, "provider", owner).routingProviderId == owner)
    local before = e.files[registry_path]
    e.fail_head_for = "domain:after.example.test"
    local params = { providerId = owner, url = fixture.second, confirmHost = fixture.second:match("^https://([^/]+)") }
    e:reject("provider_replace", params, "check_failed")
    assert(e.files[registry_path] == before and e.active_link == worker_link and e.guarded)
    assert(call("provider_link", { providerId = owner }).url == fixture.first)
    e.fail_head_for = nil
    assert(call("provider_replace", params).refreshState == "reconnected")
    local running = call("status")
    assert(running.activeProviderId == worker.providerId and running.routingProviderId == owner)
    assert(e.active_link == worker_link and fixture.direct_name(e.active_routes) == "domain:after.example.test")
end

-- The manual profile and the effective settings share the same commit point on failure and interruption.
do
    local id = replacement_base(true)
    local tag = e.active_routes.rules[1].inboundTag[1]
    call("disconnect")
    local function manual(name)
        return { source = "happ", headers = "routing: happ://routing/add/" .. fixture.base64(fixture.profile(name)),
            profile = "", policy = json.encode(json.object({ inboundTag = tag, routeOrder = "block-proxy-direct" })) }
    end
    call("save_routing", manual("manual-old"))
    local policy, index = e.files[fixture.policy], e.files[registry_path]
    local function unchanged()
        assert(e.files[fixture.policy] == policy and e.files[registry_path] == index and not e.files[fixture.journal])
    end
    e.fail_policy_once = true
    e:reject("save_routing", manual("manual-new"), "storage_error")
    unchanged()
    local remove = e.platform.remove
    local failed_sync
    e.platform.remove = function(path, durable)
        local ok = remove(path, durable)
        if ok and path == fixture.journal and not failed_sync then failed_sync = true; return nil end
        return ok
    end
    e:reject("save_routing", { source = "none" }, "storage_error")
    assert(failed_sync)
    unchanged()
    e.platform.remove = remove
    e.cut_trigger = { operation = "written", path = registry_path }
    call("save_routing", manual("manual-new"))
    e:restore_cut(true)
    assert(e.files[fixture.journal] and call("status").state == "disconnected")
    unchanged()
    local view = call("provider_view", { providerId = id })
    assert(connect(view, "manual").routingMode == "manual")
    assert(fixture.direct_name(e.active_routes) == "domain:manual-old.example.test")
end

e = fixture.new()
e.extra_subscription_urls = { [third] = true }
local link_a = response(fixture.first, "edge-a", "policy-a")
local link_b = response(fixture.second, "edge-b", "policy-b")
response(third, "edge-c", "policy-c")
local a = add(fixture.first, "Home")
local b = add(fixture.second, "Work")
local c = add(third, "Other")
assert(a.cached and b.cached and c.cached and a.providerId ~= b.providerId)
-- Opaque server IDs are local to a provider. Reproduce a collision without changing either link.
local index = e:get(e.platform.config_dir .. "/providers.json")
for _, row in ipairs(index.providers) do
    if row.id == b.providerId then
        local path = e.platform.runtime_dir .. "/provider-catalogs/catalog-" .. row.catalog .. ".json"
        local cached = e:get(path)
        cached.servers[1].id = a.servers[1].id
        e.files[path] = json.encode(cached) .. "\n"
    end
end
b = call("provider_view", { providerId = b.providerId })
assert(b.servers[1].id == a.servers[1].id)
assert(not e.running and e.starts == 0)
assert(call("providers").providers[1].id == a.providerId)
assert(connect(a, "own").routingSource == "happ")
assert(e.active_link == link_a and fixture.direct_name(e.active_routes) == "domain:policy-a.example.test")
local capture_tag = e.active_routes.rules[1].inboundTag[1]

e:reject("connect", { providerId = b.providerId, server = b.servers[1].id, snapshot = b.snapshot,
    routingMode = "provider", routingProviderId = a.providerId, activeProviderId = c.providerId,
    activeServer = a.servers[1].id }, "connection_changed")
local status = connect(b, "provider", a.providerId)
assert(status.activeProviderId == b.providerId and status.routingProviderId == a.providerId)
assert(status.providerName == "Work" and status.routingProviderName == "Home")
assert(e.active_link == link_b and fixture.direct_name(e.active_routes) == "domain:policy-a.example.test")
local starts = e.starts
e.on_fetch = function(url)
    if url == third then
        assert(e.downloading and not e.locked, "provider network request held the connection lock")
        assert(call("status").activeProviderId == b.providerId)
    end
end
call("provider_refresh", { providerId = c.providerId })
e.on_fetch = nil
assert(e.starts == starts)
call("provider_rename", { providerId = a.providerId, name = "Primary" })
assert(call("status").routingProviderName == "Primary")
assert(call("provider_remove", { providerId = a.providerId }).blocked)
-- A's personal selection may point to C. B still uses A's own published rules.
call("provider_routing", { providerId = a.providerId, routingMode = "provider", routingProviderId = c.providerId })
response(third, "edge-c")
call("provider_refresh", { providerId = c.providerId })
assert(call("provider_view", { providerId = a.providerId }).rulesMissing)

e.responses[fixture.first].status = "503"
e:reject("provider_refresh", { providerId = a.providerId }, "subscription_unavailable")
assert(e.starts == starts and e.running and e.guarded)
response(fixture.first, "edge-a", "new-a")
e.fail_routing_check = true
local invalid = call("provider_refresh", { providerId = a.providerId })
assert(invalid.profileErrors.happ and e.starts == starts)
e.fail_routing_check = false
local changed = call("provider_refresh", { providerId = a.providerId })
assert(changed.refreshState == "reconnected" and e.starts == starts + 1)
assert(e.active_link == link_b and fixture.direct_name(e.active_routes) == "domain:new-a.example.test")

e.fail_head_for = "domain:policy-b.example.test"
e:reject("connect", { providerId = b.providerId, snapshot = b.snapshot, server = b.servers[1].id,
    activeProviderId = b.providerId, activeServer = b.servers[1].id, routingMode = "own" }, "check_failed")
assert(call("status").routingProviderId == a.providerId and e.active_link == link_b and e.guarded)
e.fail_head_for = nil
local reserved = call("save_reserve", { name = "Standalone", link = fixture.link:gsub("node%.", "standalone.") }).reserve
call("save_reserve_routing", { snapshot = reserved.snapshot, routingLink = "happ://routing/add/" ..
    fixture.base64(fixture.profile("reserve")) })
call("save_failover", { providerId = b.providerId, enabled = "1", autoReturn = "1",
    snapshot = b.snapshot, servers = b.servers[1].id .. " " .. reserved.id })
e.fail_link = link_b
for _ = 1, 3 do call("failover_tick") end
status = call("status")
assert(status.activeSource == "reserve" and not status.activeProviderId and status.savedProviderId == b.providerId)
assert(status.failover.providerId == b.providerId and status.routingMode == "reserve")
assert(fixture.direct_name(e.active_routes) == "domain:reserve.example.test")
e.fail_link = nil
for _ = 1, 3 do call("failover_tick") end
status = call("status")
assert(status.activeProviderId == b.providerId and status.routingProviderId == a.providerId)
assert(e.active_link == link_b and fixture.direct_name(e.active_routes) == "domain:new-a.example.test")

-- A crash after persisting the new policy must recover both halves of the prior choice.
e.cut_trigger = { operation = "written", path = fixture.policy }
connect(b, "own")
assert(e.cut_state)
e:restore_cut(true)
local fetched = e.subscription_fetches
assert(call("restore").state == "connected")
status = call("status")
assert(status.activeProviderId == b.providerId and status.routingProviderId == a.providerId)
assert(e.subscription_fetches == fetched and e.active_link == link_b)
assert(fixture.direct_name(e.active_routes) == "domain:new-a.example.test" and e.guarded)
starts = e.starts
response(fixture.first, "edge-a", "preview-only")
assert(call("provider_view", { providerId = a.providerId }).cached)
assert(e.starts == starts and fixture.direct_name(e.active_routes) == "domain:new-a.example.test")
local text = json.encode(json.object(status))
assert(not text:find("vless://", 1, true) and not text:find(fixture.first, 1, true))
assert(call("disconnect").state == "disconnected")
local full = call("provider_routing", { providerId = b.providerId, routingMode = "none" })
assert(full.routingChoice.mode == "none")
assert(not call("provider_remove", { providerId = a.providerId }).blocked)
assert(e:get(fixture.settings).routingMode == "none" and not e:get(fixture.policy).routing)
call("save_routing", { source = "happ", headers = "routing: happ://routing/add/" .. fixture.base64(fixture.profile("local")),
    profile = "", policy = json.encode(json.object({ inboundTag = capture_tag, routeOrder = "block-proxy-direct" })) })
b = call("provider_view", { providerId = b.providerId })
status = connect(b, "manual")
assert(status.routingMode == "manual" and status.routingSource == "happ" and not status.routingProviderId)
assert(fixture.direct_name(e.active_routes) == "domain:local.example.test")
-- A changed private URL with the same endpoint preserves the running proxy and the provider's failover plan.
local replaced_url = fixture.second .. "-replacement"
e.extra_subscription_urls[replaced_url] = true
response(replaced_url, "edge-b", "replacement")
starts = e.starts
b = call("provider_replace", { providerId = b.providerId, url = replaced_url,
    confirmHost = replaced_url:match("^https://([^/]+)") })
assert(e.starts == starts and e:get(fixture.settings).url == replaced_url)
assert(call("provider_link", { providerId = b.providerId }).url == replaced_url)
assert(call("status").failover.providerId == b.providerId)
-- A late response cannot reintroduce a provider after the owner removes it during download.
e.on_fetch = function(url)
    if url == third then
        e.on_fetch = nil
        assert(not call("provider_remove", { providerId = c.providerId }).blocked)
    end
end
e:reject("provider_refresh", { providerId = c.providerId }, "provider_changed")
assert(call("status").activeProviderId == b.providerId and e.starts == starts)
assert(call("disconnect").state == "disconnected")
e:reboot()
assert(call("restore").state == "disconnected" and not e.running)

-- An unavailable provider has its own retry deadline; another due provider can still update immediately.
e = fixture.new()
local now = 1700000000
e.platform.now = function() return now end
response(fixture.first, "timer-a", "timer-a")
response(fixture.second, "timer-b", "timer-b")
add(fixture.first, "First")
add(fixture.second, "Second")
now = now + 7 * 3600
e.responses[fixture.first].status = "503"
local fetched_urls = {}
e.on_fetch = function(url)
    assert(not e.locked and e.downloading)
    fetched_urls[url] = (fetched_urls[url] or 0) + 1
end
call("refresh_subscription")
call("refresh_subscription")
local idle = call("refresh_subscription")
assert(idle.state == "idle" and idle.nextPollSeconds > 0 and idle.nextPollSeconds <= 900)
assert(fetched_urls[fixture.first] == 1 and fetched_urls[fixture.second] == 1 and e.starts == 0)
print("provider switch, refresh, reserve and recovery tests passed")
