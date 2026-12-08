-- Exercises real JSON, state records, subscription permission checks, and catalog matching.
-- All filesystem and network operations use isolated fixtures.
local json = dofile("route_json.lua")
local core = assert(loadfile("route_core.lua"))(json)
local runtime, config_dir = "/run/fixture", "/etc/fixture"
local index_path = config_dir .. "/providers.json"
local host, url_root = "sub.example.test", "https://sub.example.test/"
local secret_a, secret_b = "fixture-token-a", "fixture-token-b"
local A, B = url_root .. secret_a, url_root .. secret_b
local fixture_clock = 1730100000
local function fixture()
    local f = { files = {}, dirs = {}, seq = 0, now = fixture_clock, up = 45, writes = {}, configs = {},
        config = { hosts = { [host] = true }, value = json.object() } }
    local platform = { runtime_dir = runtime, config_dir = config_dir,
        uptime = function() return f.up end, now = function() return f.now end,
        random_hex = function() f.seq = f.seq + 1; return string.format("%032x", f.seq) end,
        lstat = function(path)
            if path == f.foreign then return { type = "lnk", uid = 0, modestr = "rwxrwxrwx" } end
            if f.files[path] then return { type = "reg", uid = 0, modestr = "rw-------", size = #f.files[path] } end
            if f.dirs[path] then return { type = "dir", uid = 0, modestr = "rwx------" } end
        end,
        private_dir = function(path) f.dirs[path] = true; return true end,
        read = function(path, limit)
            local bytes = f.files[path]
            return bytes and #bytes <= limit and bytes or nil
        end,
        write = function(path, bytes, durable)
            assert(durable == (path:sub(1, 5) == "/etc/"))
            if f.failure == path then return nil end
            f.files[path], f.writes[path] = bytes, (f.writes[path] or 0) + 1
            return true
        end,
        remove = function(path) f.files[path] = nil; return true end,
        list = function(dir)
            local out = {}
            local prefix = dir .. "/"
            for path in pairs(f.files) do
                local file = path:sub(#prefix + 1)
                if path:sub(1, #prefix) == prefix and not file:find("/", 1, true) then out[#out + 1] = file end
            end
            local i = 0
            return function() i = i + 1; return out[i] end
        end,
    }
    local sub = dofile("luci/runtime/subscription.lua")(json, platform, core, {})
    local routing = dofile("luci/runtime/routing.lua")(json, platform, core)
    local store = dofile("luci/runtime/state.lua")(json, platform, core, sub, { validate = function(v) return v end }, routing)
    local cat = dofile("luci/runtime/catalog.lua")(json, platform, core, sub, store, {})
    local make = dofile("luci/runtime/providers.lua")
    f.p, f.store, f.sub = make(json, platform, core, sub, store, cat, routing), store, sub
    f.reopen = function() return make(json, platform, core, sub, store, cat, routing) end
    return f
end
local function node(name, token, endpoint)
    return { name = name, link = "vless://" .. token .. "@node.example.test:" .. (endpoint or 443) .. "?security=tls" }
end
local uuid = "11111111-1111-4111-8111-111111111111"
local next_uuid = "22222222-2222-4222-8222-222222222222"
local function profile(source, marker, geo)
    local domain = geo and "geosite:private" or "full:" .. marker .. ".example.test"
    return json.object({ source = source, rules = json.object({ domainStrategy = "IPIfNonMatch", rules = json.array({
        json.object({ type = "field", ruleTag = "vpn-routing-direct-domain", outboundTag = "direct",
            inboundTag = json.array({ "vpn-routing-tproxy" }), domain = json.array({ domain }) }),
    }) }), geo = geo and json.object({ managed = true, geoip = string.rep(marker, 64), geosite = string.rep("d", 64) }) or nil })
end
local function fetch_data(token, offers, source_profiles)
    return { servers = { node("Riga", token or uuid) }, offers = offers, profiles = source_profiles }
end
local function load(f, params, data, previous)
    local ticket = assert(f.p.begin(params, f.config, previous))
    return assert(f.p.commit(ticket, data, previous, f.config))
end
local function fails(code, response, err)
    assert(response == nil and err == code, "expected " .. code .. ", received " .. tostring(err))
end
local function private_count(f, dir, kind)
    local n = 0
    for path in pairs(f.files) do if path:find(dir .. "/" .. kind .. "-", 1, true) then n = n + 1 end end
    return n
end
local f = fixture()
local p, config = f.p, f.config
assert(not p.exists())
local empty = assert(p.list(nil, config))
assert(#empty.providers == 0 and p.exists() and not empty.hasManualRouting)
local empty_writes = f.writes[index_path]
assert(#f.reopen().list(nil, config).providers == 0 and f.writes[index_path] == empty_writes)
local retry_fixture = fixture()
local retry_ticket = assert(retry_fixture.p.begin({ url = A }, retry_fixture.config))
retry_fixture.failure = index_path
fails("storage_error", retry_fixture.p.commit(retry_ticket, fetch_data(), nil, retry_fixture.config))
retry_fixture.failure = nil
load(retry_fixture, { url = B }, fetch_data())
local retry_result = assert(retry_fixture.p.commit(retry_ticket, fetch_data(), nil, retry_fixture.config))
assert(retry_result.providerId == retry_ticket.id and #retry_fixture.p.list(nil, retry_fixture.config).providers == 2)
local c = node("Riga", uuid)
local h_offer = "happ://routing/on/eyJEZW1vIjp0cnVlfQ=="
local i_offer = "https://rules.example.test/route"
-- Actual parsers cover encodings in subscription-routing.test.lua. Use typed synthetic
-- fixtures here so both editions exercise storage for both approved source formats.
f.sub.valid_offers = function(v)
    return v == nil or (json.is_object(v) and (not v.happ or v.happ == h_offer) and (not v.incy or v.incy == i_offer))
end
local offers = json.object({ happ = h_offer, incy = i_offer })
local h, i = profile("happ", "a", true), profile("incy", "b", true)
local partial = fixture()
partial.sub.valid_offers = f.sub.valid_offers
local one = fetch_data(uuid, offers, { happ = h })
one.profileErrors = { incy = "storage_full" }
local pv = load(partial, { url = A }, one)
assert(pv.profileErrors.incy == "storage_full" and partial.p.choose(pv.providerId, nil, nil, partial.config).profile.source == "happ")
fails("storage_full", partial.p.choose(pv.providerId, { mode = "own", source = "incy" }, nil, partial.config))
local d = fetch_data(uuid, offers, { happ = h, incy = i })
d.metadata = json.object({ provider = secret_a, supportId = secret_a, usedBytes = 333, link = A })
local a = load(f, { url = A, name = "Домашняя" }, d)
local b = load(f, { url = B, name = "Рабочая" }, fetch_data())
assert(a.providerId ~= b.providerId and a.snapshot ~= b.snapshot and a.servers[1].id ~= b.servers[1].id)
assert(a.metadata.usedBytes == 333 and not a.metadata.provider and not a.metadata.supportId)
local list = assert(p.list(nil, config))
assert(list.providers[1].id == a.providerId and list.providers[2].id == b.providerId)
assert(a.host == host and list.providers[1].name == "Домашняя" and #a.verifiedSources == 2)
assert(not json.encode(list):find(secret_a, 1, true) and not json.encode(a):find(uuid, 1, true)
    and not json.encode(list):find("happ://", 1, true) and not json.encode(a):find(A, 1, true))
assert(p.link(a.providerId, nil, config).url == A)
assert(p.by_url("HTTPS://SUB.EXAMPLE.TEST:443/" .. secret_a, nil, config) == a.providerId)
fails("provider_name_invalid", p.rename(a.providerId, "account " .. secret_a, nil, config))
assert(p.rename(a.providerId, string.rep("Я", 80), nil, config).providers[1].name == string.rep("Я", 80))
fails("provider_name_invalid", p.rename(a.providerId, string.rep("Я", 81), nil, config))
fails("provider_duplicate", p.begin({ providerId = a.providerId, url = B }, config))
fails("source_not_allowed", p.begin({ url = "https://file.example.test/other" }, config))
assert(p.begin({ url = "https://file.example.test/other", confirmHost = "file.example.test" }, config))
fails("stale_snapshot", p.select(a.providerId, b.snapshot, b.servers[1].id, config))
fails("stale_snapshot", p.select(b.providerId, a.snapshot, a.servers[1].id, config))
fails("stale_snapshot", p.select(a.providerId, a.snapshot, b.servers[1].id, config))
local selected = assert(p.select(a.providerId, a.snapshot, a.servers[1].id, config))
assert(selected.url == A and selected.link == c.link)
assert(p.remember(a.providerId, selected, { mode = "own", providerId = a.providerId, source = "happ" }, nil, config))
assert(p.choose(a.providerId, nil, nil, config).profile.source == "happ")
fails("routing_choice_required", p.choose(a.providerId, { mode = "own" }, nil, config))
assert(p.choose(b.providerId, nil, nil, config).choice.mode == "none")
local external = { mode = "provider", providerId = a.providerId, source = "happ" }
local chosen = assert(p.choose(b.providerId, external, nil, config))
assert(chosen.ownerId == a.providerId and chosen.profile.geo.geoip == string.rep("a", 64))
assert(p.set_choice(b.providerId, external, nil, config))
assert(p.rename(a.providerId, "Первый", nil, config).providers[1].name == "Первый")
assert(p.choose(b.providerId, nil, nil, config).revision == chosen.revision)
assert(chosen.verifiedAt == fixture_clock)
local blocked = assert(p.remove(a.providerId, nil, config))
assert(blocked.reason == "provider_referenced" and blocked.dependents[1].id == b.providerId)
local active = { providerId = b.providerId, url = B, resume = true, serverId = b.servers[1].id, link = c.link,
    serverName = "Riga", generation = b.snapshot, routingProviderId = a.providerId }
assert(p.can_remove(b.providerId, active, config).reason == "provider_in_use")
assert(p.can_remove(a.providerId, active, config).reason == "provider_in_use")
assert(p.list(active, config).activeProviderId == b.providerId)

-- Failed and missing sources preserve separate last-good files and never inherit another subscription.
local refreshed = load(f, { providerId = a.providerId }, fetch_data(uuid, offers, { happ = h, incy = i }))
assert(refreshed.servers[1].id == selected.id and refreshed.snapshot == a.snapshot)
assert(p.choose(b.providerId, nil, nil, config).revision == chosen.revision)
local bad = fetch_data(uuid, offers, {})
bad.profileErrors = { happ = "routing_assets", incy = "untrusted diagnostic with credentials" }
local verification = load(f, { providerId = a.providerId }, bad)
assert(verification.profileErrors.happ == "routing_assets" and verification.profileErrors.incy == "routing_invalid")
assert(p.choose(b.providerId, nil, nil, config).revision == chosen.revision)
local gone = load(f, { providerId = a.providerId }, fetch_data())
assert(gone.rulesMissing and #gone.verifiedSources == 2)
fails("routing_choice_required", p.choose(b.providerId, nil, nil, config))
assert(p.view(b.providerId, nil, config).rulesMissing)
assert(p.choose(b.providerId, { mode = "none" }, nil, config))
local restored = load(f, { providerId = a.providerId }, fetch_data(next_uuid, offers, { happ = h, incy = i }))
assert(restored.servers[1].id == selected.id and restored.snapshot ~= a.snapshot)
assert(p.choose(b.providerId, nil, nil, config).ownerId == a.providerId)
assert(p.manual(profile("happ", "manual"), nil, config))
assert(p.view(a.providerId, nil, config).hasManualRouting)
assert(p.set_choice(a.providerId, { mode = "manual" }, nil, config))
assert(not p.choose(a.providerId, nil, nil, config).ownerId and p.choose(b.providerId, nil, nil, config).ownerId == a.providerId)
local refs = assert(p.dat_refs(nil, config))
assert(refs[string.rep("a", 64) .. "-" .. string.rep("d", 64)] and refs[string.rep("b", 64) .. "-" .. string.rep("d", 64)])
local profile_path = config_dir .. "/provider-profiles/profile-" .. chosen.revision .. ".json"
local intact = f.files[profile_path]
f.files[profile_path] = json.encode(profile("happ", "c", true))
fails("storage_error", p.dat_refs(nil, config))
f.files[profile_path] = intact

-- A URL replacement shares the outer connection journal. The old index is the latest
-- one under the lock, so a change to a different service during HTTP survives rollback.
for _, end_state in ipairs({ "failure", "restart", "success" }) do
    local tx = fixture()
    tx.sub.valid_offers = f.sub.valid_offers
    local old_data = fetch_data(uuid, json.object({ happ = h_offer }), { happ = h })
    local primary = load(tx, { url = A }, old_data)
    local other = load(tx, { url = B }, fetch_data())
    local new_url = url_root .. "replaced-url-token"
    local ticket = assert(tx.p.begin({ providerId = primary.providerId, url = new_url }, tx.config))
    assert(tx.p.rename(other.providerId, "New unrelated name", nil, tx.config))
    local old_index = tx.files[index_path]
    assert(tx.p.begin_replace(ticket, nil, tx.config))
    local journal = assert(tx.store.rollback.read())
    assert(journal.providers.providers[2].name == "New unrelated name")
    local changed = fetch_data(next_uuid, json.object({ happ = h_offer }), { happ = profile("happ", "c", true) })
    local proposed = assert(tx.p.commit(ticket, changed, nil, tx.config))
    assert(proposed.snapshot ~= primary.snapshot and tx.p.link(primary.providerId, nil, tx.config).url == new_url)
    local old_dat = string.rep("a", 64) .. "-" .. string.rep("d", 64)
    local new_dat = string.rep("c", 64) .. "-" .. string.rep("d", 64)
    local both = assert(tx.p.dat_refs(nil, tx.config))
    assert(both[old_dat] and both[new_dat] and private_count(tx, config_dir .. "/provider-profiles", "profile") == 2)
    assert(private_count(tx, runtime .. "/provider-catalogs", "catalog") == 3)
    if end_state == "restart" then
        tx.p = tx.reopen()
        for path in pairs(tx.files) do
            if path:sub(1, #runtime) == runtime then tx.files[path] = nil end
        end
    end
    if end_state ~= "success" then
        assert(tx.p.restore_registry(assert(tx.store.rollback.read()).providers))
        assert(tx.files[index_path] == old_index and tx.p.link(primary.providerId, nil, tx.config).url == A)
        assert(tx.p.view(primary.providerId, nil, tx.config).cached == (end_state ~= "restart"))
    end
    assert(tx.store.rollback.remove() and tx.p.sweep(nil, tx.config))
    local retained = assert(tx.p.dat_refs(nil, tx.config))
    assert((retained[old_dat] == true) == (end_state ~= "success") and (retained[new_dat] == true) == (end_state == "success"))
    assert(private_count(tx, config_dir .. "/provider-profiles", "profile") == 1)
    assert(tx.p.view(other.providerId, nil, tx.config).name == "New unrelated name")
end

-- Failed publication leaves the previous complete URL, catalog, and both verified generations.
local old_index = f.files[index_path]
local stale = assert(p.begin({ providerId = a.providerId }, config))
f.failure = index_path
fails("storage_error", p.commit(stale, fetch_data(next_uuid, offers, { happ = profile("happ", "c", true), incy = i }), nil, config))
assert(f.files[index_path] == old_index and p.choose(b.providerId, nil, nil, config).revision == chosen.revision)
f.failure = nil
local outdated = assert(p.begin({ providerId = b.providerId }, config))
assert(p.rename(b.providerId, "Вторая", nil, config))
fails("provider_changed", p.commit(outdated, fetch_data(), nil, config))
local late = assert(p.begin({ providerId = b.providerId }, config))
local a_renamed = assert(p.rename(a.providerId, "A renamed", nil, config))
assert(p.commit(late, fetch_data(), nil, config) and a_renamed.providers[2].name == "Вторая")
local replacement = assert(p.begin({ providerId = b.providerId, url = url_root .. "replacement-private" }, config))
assert(p.link(b.providerId, nil, config).url == B)
local unmatched = fetch_data(next_uuid)
unmatched.servers[1].name = "Different server"
fails("connection_changed", p.commit(replacement, unmatched, active, config))
assert(p.link(b.providerId, nil, config).url == B)
assert(p.commit(replacement, fetch_data(next_uuid), nil, config))
assert(p.link(b.providerId, nil, config).url == replacement.url)
assert(p.set_choice(b.providerId, { mode = "none" }, nil, config))
assert(#p.remove(a.providerId, nil, config).providers == 1)
assert(not p.dat_refs(nil, config)[string.rep("a", 64) .. "-" .. string.rep("d", 64)])
assert(private_count(f, config_dir .. "/provider-profiles", "profile") == 1)
local manual_tx = fixture()
assert(manual_tx.p.list(nil, manual_tx.config))
assert(manual_tx.p.manual(h, nil, manual_tx.config) and manual_tx.p.begin_manual(nil, manual_tx.config))
assert(manual_tx.p.manual(profile("happ", "c", true), nil, manual_tx.config))
manual_tx.failure = config_dir .. "/policy.json"
assert(not manual_tx.store.policy.write(json.object({ routing = h })))
assert(manual_tx.p.restore_registry(manual_tx.store.rollback.read().providers))
assert(manual_tx.store.rollback.remove() and manual_tx.p.sweep(nil, manual_tx.config))
assert(manual_tx.p.dat_refs(nil, manual_tx.config)[string.rep("a", 64) .. "-" .. string.rep("d", 64)])
assert(private_count(manual_tx, config_dir .. "/provider-profiles", "profile") == 1)

-- Only recognized private generation files and their atomic-write leftovers are collected.
local folder = config_dir .. "/provider-profiles/"
local orphan = folder .. "profile-" .. string.rep("f", 32) .. ".json"
local temporary = orphan .. "." .. string.rep("a", 24)
local registry_temp = index_path .. "." .. string.rep("e", 24)
f.foreign = folder .. "server-" .. string.rep("e", 32) .. ".json"
for _, file in ipairs({ f.foreign, orphan, temporary, registry_temp, orphan .. ".other" }) do f.files[file] = "fixture" end
assert(p.rename(b.providerId, "Б", nil, config))
assert(f.files[f.foreign] and f.files[orphan .. ".other"] and not f.files[orphan] and not f.files[temporary] and not f.files[registry_temp])
local leaked = fetch_data()
leaked.servers[1].name = "Profile " .. "replacement-private"
local safe = load(f, { providerId = b.providerId }, leaked)
assert(safe.servers[1].name == "Сервер 1"
    and p.select(b.providerId, safe.snapshot, safe.servers[1].id, config).name == "Сервер 1")

-- Preserve stable remembered IDs after tmpfs loss, bounded LRU, exact ownership, and delayed retries.
local fb = fixture()
local first = load(fb, { url = A }, fetch_data())
local s = assert(fb.p.select(first.providerId, first.snapshot, first.servers[1].id, fb.config))
assert(fb.p.remember(first.providerId, s, { mode = "none" }, nil, fb.config))
for j = 1, 7 do load(fb, { url = url_root .. "other-" .. j }, fetch_data()) end
assert(#fb.p.list(nil, fb.config).providers == 8 and private_count(fb, runtime .. "/provider-catalogs", "catalog") == 3)
fails("provider_limit", fb.p.begin({ url = url_root .. "ninth" }, fb.config))
local evicted = assert(fb.p.view(first.providerId, nil, fb.config))
assert(evicted.cached == false and evicted.preferredServerId == s.id)
local reloaded = load(fb, { providerId = first.providerId }, fetch_data(next_uuid))
assert(reloaded.servers[1].id == s.id)
fb.now = fb.now + 21601
local tick = assert(fb.p.next_due(nil, fb.config))
local failed = assert(fb.p.begin({ providerId = tick.providerId }, fb.config))
local writes = fb.writes[index_path]
assert(fb.p.failed(failed, "untrusted externally supplied message"))
assert(fb.writes[index_path] == writes and fb.p.view(tick.providerId, nil, fb.config).lastError == "subscription_unavailable")
assert(fb.p.next_due(nil, fb.config).providerId ~= tick.providerId)
local before = fb.p.link(first.providerId, nil, fb.config)
fb.files[index_path] = "{}"
fails("storage_error", fb.p.dat_refs(nil, fb.config))
assert(before.url == A)

-- Upgrade from a detached 0.4 policy is idempotent and leaves the saved connection and reserve untouched.
local function old_connection()
    return { url = A, sourceHost = host, serverId = "old-1", serverName = "Riga", link = c.link,
        primarySnapshot = "old-snapshot", generation = "old-gen", resume = false,
        failover = json.object({ revision = "old-plan", enabled = true, autoReturn = true, servers = json.array({
            json.object({ id = "old-1", name = "Riga", link = c.link, available = true }),
            json.object({ id = "old-2", source = "reserve", name = "Reserve", available = true }),
        }) }) }
end
for _, mode in ipairs({ "none", "happ", "manual" }) do
    local fm = fixture()
    local prev = old_connection()
    prev.failover.servers[2].id = "reserve-" .. string.rep("a", 32)
    assert(fm.store.settings.write(json.object(prev)))
    local recorded = fm.files[config_dir .. "/connection.json"]
    local cfg = { value = json.object(), hosts = { [host] = true },
        binding = mode ~= "manual" and { url = A, source = mode } or nil,
        routing = mode ~= "none" and profile("happ", "legacy") or nil }
    fm.files[config_dir .. "/routing-update.json"] = "{}"
    fails("busy", fm.p.ensure(prev, cfg))
    assert(not fm.p.exists())
    fm.files[config_dir .. "/routing-update.json"] = nil
    fm.failure = index_path
    fails("storage_error", fm.p.ensure(prev, cfg))
    assert(not fm.p.exists())
    fm.failure = nil
    local listed_before_migration = fm.p.legacy_saved_id(prev)
    local migrated = assert(fm.p.list(prev, cfg))
    local item = migrated.providers[1]
    assert(item.id == listed_before_migration)
    assert(#migrated.providers == 1 and not migrated.activeProviderId and item.preferredServerId == prev.serverId)
    assert(item.routingChoice.mode == (mode == "happ" and "own" or mode))
    assert(fm.p.view(item.id, prev, cfg).savedOnly and fm.p.plan(item.id, prev, cfg).revision == prev.failover.revision)
    assert(fm.p.select(item.id, prev.primarySnapshot, prev.serverId, cfg, prev).link == c.link)
    assert(fm.reopen().list(prev, cfg).providers[1].id == item.id and fm.files[config_dir .. "/connection.json"] == recorded)
    assert(fm.p.remove(item.id, prev, cfg).providers[1] == nil)
    assert(#fm.p.list(prev, cfg).providers == 0)
end
local preview = fixture()
local preview_value = json.object({ created = preview.up, url = A, snapshot = "preview", sourceHost = host,
    servers = json.array({ json.object({ id = "preview-1", name = "Riga", link = c.link }) }),
    skipped = json.object({ invalid = 1, untrusted = A }) })
preview.files[runtime .. "/subscription.json"] = json.encode(preview_value)
local preview_item = assert(preview.p.list(nil, preview.config)).providers[1]
local preview_view = assert(preview.p.view(preview_item.id, nil, preview.config))
assert(preview_view.snapshot == "preview" and preview_view.servers[1].id == "preview-1"
    and not preview_view.skipped.untrusted and not json.encode(preview_view):find(secret_a, 1, true))

-- The combined undo buffer also fits independently near-limit, heavily indented
-- JSON records. This tests the storage primitive separately from policy validation.
local function near_limit(bytes)
    local entries = json.array()
    for j = 1, math.floor((bytes - 64) / 9) do entries[j] = "x" end
    local value = json.object({ items = entries })
    local encoded = #json.encode(value)
    assert(encoded <= bytes and encoded > bytes * 0.98)
    return value
end
local large = fixture()
local old_settings, old_policy, old_registry = near_limit(128 * 1024), near_limit(128 * 1024), near_limit(96 * 1024)
assert(large.store.settings.write(old_settings) and large.store.rollback.begin(old_policy, old_registry))
assert(#large.files[config_dir .. "/routing-update.json"] > 352 * 1024 and large.store.rollback.read().providers)

local cross = fixture()
local prev = old_connection()
prev.failover = nil
local cross_config = { hosts = cross.config.hosts, value = json.object(), binding = { url = B, source = "happ" },
    routing = profile("happ", "bound") }
local migrated = assert(cross.p.list(prev, cross_config))
assert(#migrated.providers == 2 and migrated.providers[1].routingChoice.providerId == migrated.providers[2].id
    and cross.p.choose(migrated.providers[1].id, nil, prev, cross_config).ownerId == migrated.providers[2].id)
prev.primarySnapshot = "saved-" .. string.rep("2", 32)
assert(cross.p.legacy_saved_id(prev) == "provider-" .. string.rep("2", 32))
print("provider registry, migration, limits, privacy, revisions, last-good and dependencies passed")
