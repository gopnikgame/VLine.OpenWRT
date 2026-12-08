-- The registry is the commit point. Large catalogs live in tmpfs; durable immutable
-- files contain only verified profiles and user-selected failover members.
return function(json, platform, core, subscription, state, catalog, routing)
    local M = {}
    local formats = { "happ", "incy" }
    local provider_limit, cache_limit = 8, 3
    local function hex(value, length)
        return type(value) == "string" and #value == length and value:match("^[0-9a-f]+$") ~= nil
    end
    local function provider_id(id)
        return type(id) == "string" and id:sub(1, 9) == "provider-" and hex(id:sub(10), 32)
    end
    local function source(value) return value == "happ" or value == "incy" end
    local function now() return platform.now and platform.now() or os.time() end
    local function nonce() return platform.random_hex(16) end
    local function normalized(url)
        local host = type(url) == "string" and url:match("^[Hh][Tt][Tt][Pp][Ss]://([A-Za-z0-9.%-]+)")
        if not host then return nil end
        host = host:lower()
        local allowed, canonical = subscription.permitted(url, {}, host)
        if allowed == host then return canonical, host end
    end
    local function find(index, id, url)
        for pos, row in ipairs(index.providers) do
            if (id and row.id == id) or (url and normalized(row.url) == url) then return row, pos end
        end
    end
    local function same_url(left, right)
        return left and right and normalized(left) == normalized(right)
    end
    local function active(index, previous, resumed)
        if not previous or (resumed and not previous.resume) then return nil end
        if previous.providerId then return find(index, previous.providerId) end
        return find(index, nil, normalized(previous.url))
    end
    local private_label = state.private_label
    local function safe_names(servers, url)
        for pos, entry in ipairs(servers) do
            if private_label(entry.name, url) then entry.name = "Сервер " .. pos end
        end
    end
    local function label(value, url)
        if type(value) ~= "string" then return nil end
        value = value:match("^%s*(.-)%s*$")
        if #value <= 160 and not private_label(value, url) then return value end
    end
    local function metadata(raw, url)
        local value = catalog.metadata(raw)
        if not value then return nil end
        if private_label(value.provider, url) then value.provider = nil end
        if private_label(value.supportId, url) then value.supportId = nil end
        if next(value) then return value end
    end
    local function display(row)
        local _, host = normalized(row.url)
        local meta = metadata(row.metadata, row.url)
        return label(row.name, row.url) or (meta and meta.provider) or host
    end
    local function date(value)
        local n = json.integer(value)
        return n and n >= 0 and n or nil
    end
    local errors = { routing_invalid = true, routing_missing = true, routing_assets = true, routing_download = true,
        routing_assets_download = true, routing_assets_invalid = true, routing_ambiguous = true, storage_full = true,
        storage_error = true, memory_pressure = true, subscription_unavailable = true, hwid_unavailable = true,
        hwid_limit_reached = true, hwid_rejected = true, unsupported_subscription = true, source_not_allowed = true,
        dependency_missing = true, routing_unsupported = true, routing_fetch_failed = true,
        routing_assets_unavailable = true, timeout = true }
    local function safe_error(err) return errors[err] and err or nil end

    local function choice(value, self)
        if type(value) ~= "table" then return nil end
        local mode, owner, fmt = value.mode, value.providerId, value.source
        if mode == "provider" then
            if not provider_id(owner) or owner == self then return nil end
        elseif mode == "own" or mode == "manual" or mode == "none" then
            if owner ~= nil and (mode ~= "own" or owner ~= self) then return nil end
            owner = nil
        else return nil end
        if fmt ~= nil and (not source(fmt) or mode == "manual" or mode == "none") then return nil end
        return json.object({ mode = mode, providerId = owner, source = fmt })
    end
    local function profile_ref(ref)
        if not json.is_object(ref) or not hex(ref.revision, 32) or not source(ref.source) or not date(ref.at) then return false end
        if ref.dat ~= nil then
            if type(ref.dat) ~= "string" then return false end
            local a, b = ref.dat:match("^([0-9a-f]+)%-([0-9a-f]+)$")
            if not hex(a, 64) or not hex(b, 64) then return false end
        end
        return true
    end
    local function valid(index)
        if not json.is_object(index) or json.integer(index.version) ~= 1 or not json.is_array(index.providers)
            or #index.providers > provider_limit or (index.manual and not profile_ref(index.manual)) then return nil end
        local ids, urls = {}, {}
        for _, row in ipairs(index.providers) do
            if not json.is_object(row) or not provider_id(row.id) or not hex(row.revision, 32) then return nil end
            local url, host = normalized(row.url)
            local saved_choice = choice(row.routingChoice, row.id)
            if not url or ids[row.id] or urls[url] or (row.sourceHost ~= nil and row.sourceHost ~= host)
                or (row.name ~= nil and not label(row.name, row.url)) or not saved_choice
                or not json.is_object(row.profiles) or not json.is_object(row.offers)
                or not json.is_object(row.profileErrors) or (row.catalog and (not hex(row.catalog, 32) or not row.snapshot))
                or (row.server and (not hex(row.server, 32) or not row.preferredServerId)) or (row.plan and not hex(row.plan, 32))
                or (row.updatedAt ~= nil and not date(row.updatedAt))
                or (row.preferredServerId and not state.valid_id(row.preferredServerId))
                or (row.snapshot and not state.valid_id(row.snapshot)) then return nil end
            row.routingChoice = saved_choice
            row.serverCount = json.integer(row.serverCount)
            if not row.serverCount or row.serverCount < 0 or row.serverCount > 256 then return nil end
            for fmt, ref in pairs(row.profiles) do
                if not source(fmt) or not profile_ref(ref) or ref.source ~= fmt then return nil end
            end
            for fmt, offered in pairs(row.offers) do if not source(fmt) or offered ~= true then return nil end end
            for fmt, err in pairs(row.profileErrors) do if not source(fmt) or not safe_error(err) then return nil end end
            row.updatedAt = date(row.updatedAt)
            ids[row.id], urls[url] = true, true
        end
        for _, row in ipairs(index.providers) do
            if row.routingChoice.mode == "provider" and not ids[row.routingChoice.providerId] then return nil end
        end
        return index
    end
    local function get_index()
        local value, err = state.registry.read()
        if not value then return nil, err end
        if not valid(value) then return nil, "storage_error" end
        return value
    end
    local function rollback_index()
        if not state.rollback.exists() then return nil end
        local undo, err = state.rollback.read()
        if not undo then return nil, err or "storage_error" end
        if undo.providers and not valid(undo.providers) then return nil, "storage_error" end
        return undo.providers
    end
    local function keep_files(index, live)
        if index.manual then live["profile-" .. index.manual.revision] = true end
        for _, row in ipairs(index.providers) do
            if row.catalog then live["catalog-" .. row.catalog] = true end
            if row.plan then live["plan-" .. row.plan] = true end
            if row.server then live["server-" .. row.server] = true end
            live["attempt-" .. row.id:sub(10)] = true
            for _, ref in pairs(row.profiles) do live["profile-" .. ref.revision] = true end
        end
    end
    local function collect(index)
        local old, err = rollback_index()
        if err then return nil, err end
        local live = {}
        keep_files(index, live)
        if old then keep_files(old, live) end
        state.collect_provider_files(live)
        return true
    end
    local function publish(index)
        if not valid(index) or not state.registry.write(index) then return nil, "storage_error" end
        return collect(index)
    end
    local function read_profile(ref)
        if not ref then return nil, "routing_missing" end
        local v = state.provider_file("profile", ref.revision).read()
        local p = v and routing.validate(v)
        local key = p and p.geo and p.geo.managed and (p.geo.geoip .. "-" .. p.geo.geosite) or nil
        if not p or p.source ~= ref.source or key ~= ref.dat then return nil, "storage_error" end
        return p
    end
    local function write_profile(profile, old)
        local p = routing.validate(profile)
        if not p then return nil, "routing_invalid" end
        if old then
            local prior, err = read_profile(old)
            if not prior then return nil, err end
            if json.equal(prior, p) then return old end
        end
        local rev = nonce()
        if not rev or not state.provider_file("profile", rev).write(p) then return nil, "storage_error" end
        local dat = p.geo and p.geo.managed and (p.geo.geoip .. "-" .. p.geo.geosite) or nil
        return json.object({ revision = rev, source = p.source, at = now(), dat = dat })
    end
    local function read_plan(row)
        if not row.plan then return nil end
        local value = state.provider_file("plan", row.plan).read()
        if not value or not state.valid_failover(value) then return nil, "storage_error" end
        safe_names(value.servers, row.url)
        return value
    end
    local function write_plan(row, plan)
        if not plan then row.plan = nil; return true end
        if not state.valid_failover(plan) then return nil, "invalid_request" end
        safe_names(plan.servers, row.url)
        if row.plan then
            local old, err = read_plan(row)
            if err then return nil, err end
            if json.equal(old, plan) then return true end
        end
        local rev = nonce()
        if not rev or not state.provider_file("plan", rev).write(plan) then return nil, "storage_error" end
        row.plan = rev
        return true
    end
    local function stored_server(row)
        if not row.server then return nil end
        local value = state.provider_file("server", row.server).read()
        if not value or not state.valid_id(value.id) or value.id ~= row.preferredServerId or type(value.link) ~= "string"
            or #value.link > 8192 or type(value.name) ~= "string" then return nil, "storage_error" end
        return value
    end
    local function remember_server(row, server)
        if not server or not state.valid_id(server.id) or type(server.link) ~= "string" or #server.link > 8192
            or type(server.name) ~= "string" then return nil, "invalid_request" end
        local name = private_label(server.name, row.url) and "Сервер 1" or server.name
        local saved = json.object({ id = server.id, name = name, link = server.link, format = server.format })
        local old, err = stored_server(row)
        if err then return nil, err end
        if not json.equal(saved, old) then
            local id = nonce()
            if not id or not state.provider_file("server", id).write(saved) then return nil, "storage_error" end
            row.server = id
        end
        row.preferredServerId = saved.id
        return true
    end
    local function new_row(url, approved, name)
        local id, revision = nonce(), nonce()
        if not id or not revision then return nil, "storage_error" end
        return json.object({ id = "provider-" .. id, revision = revision, url = url, sourceHost = approved, name = name,
            serverCount = 0, profiles = json.object(), offers = json.object(), profileErrors = json.object(),
            routingChoice = json.object({ mode = "own" }) })
    end
    local function cache(row)
        if not row.catalog then return nil end
        local value, err = catalog.read_record(state.provider_file("catalog", row.catalog), row.url)
        if value and (value.providerId ~= row.id or value.snapshot ~= row.snapshot or value.url ~= row.url
            or value.sourceHost ~= row.sourceHost) then return nil, "storage_error" end
        return value, err
    end
    local function offers_of(value)
        local out = json.object()
        for _, fmt in ipairs(formats) do if value and value[fmt] then out[fmt] = true end end
        return out
    end
    function M.exists() return state.registry.exists() end
    function M.legacy_saved_id(previous)
        if not previous or not normalized(previous.url) then return nil end
        local saved = type(previous.primarySnapshot) == "string" and previous.primarySnapshot:match("^saved%-([a-f0-9]+)$")
        local token = hex(saved, 32) and saved or previous.generation
        -- A hand-written 0.4 record can have an older opaque generation. The
        -- singleton is still uniquely identifiable before the registry exists.
        return "provider-" .. (hex(token, 32) and token or string.rep("0", 32))
    end

    function M.ensure(previous, config)
        local index, err = get_index()
        if index or err then return index, err end
        if state.rollback.exists() then return nil, "busy" end
        if previous and previous.providerId then return nil, "storage_error" end
        config = config or {}
        index = json.object({ version = 1, providers = json.array() })
        -- No registry has been published. Reclaim only our exact generation
        -- names from an interrupted initial migration before retrying writes.
        collect(index)
        local old, automatic, cache_err = catalog.snapshots(previous)
        if cache_err and not ((previous and previous.url) or config.binding) then return nil, cache_err end
        if not old and not automatic and previous and previous.url then
            local saved = catalog.read_record(state.manual, previous.url)
            if saved and same_url(saved.url, previous.url) then old = saved end
        end
        local binding = config.binding
        local url = (previous and previous.url) or (binding and binding.url) or (automatic or old or {}).url
        local row
        if url then
            if not normalized(url) then return nil, "storage_error" end
            local saved = automatic and same_url(automatic.url, url) and automatic or old and same_url(old.url, url) and old
            local selected = previous and same_url(previous.url, url) and previous
            local approved = (selected and selected.sourceHost) or (saved and saved.sourceHost)
            row, err = new_row(url, approved)
            if not row then return nil, err end
            index.providers[1] = row
            if selected then
                row.id = M.legacy_saved_id(selected)
                local kept, save_error = remember_server(row, { id = selected.serverId, link = selected.link,
                    name = selected.serverName, format = selected.serverFormat })
                if not kept then return nil, save_error end
                row.snapshot = selected.primarySnapshot or selected.generation
                row.serverCount, row.metadata = 1, metadata(selected.metadata, url)
                if selected.failover then
                    local ok
                    ok, err = write_plan(row, selected.failover)
                    if not ok then return nil, err end
                end
            end
            if saved then
                local gen = nonce()
                saved.url, saved.sourceHost, saved.providerId = url, approved, row.id
                safe_names(saved.servers, url)
                if not gen or not state.provider_file("catalog", gen).write(saved) then return nil, "storage_error" end
                row.catalog, row.snapshot, row.serverCount = gen, saved.snapshot, #saved.servers
                row.metadata, row.offers = metadata(saved.metadata, url), offers_of(saved.routingOffers)
            end
            if not binding and selected and config.routing and config.routing.fromSubscription and subscription.legacy_offers then
                local legacy = subscription.legacy_offers(url)
                if legacy and legacy.incy then binding = { url = url, source = "incy" } end
            end
            if binding and same_url(binding.url, url) then
                if binding.source == "none" then row.routingChoice = json.object({ mode = "none" })
                elseif source(binding.source) and config.routing then
                    local ref
                    ref, err = write_profile(config.routing)
                    if not ref or ref.source ~= binding.source then return nil, err or "routing_invalid" end
                    row.profiles[ref.source], row.offers[ref.source] = ref, true
                    row.routingChoice = json.object({ mode = "own", source = ref.source })
                end
            end
        end
        if binding and row and not same_url(row.url, binding.url) then
            -- Some legacy operations could leave the active policy bound to a different URL.
            -- Its verified rules must retain that owner on the first boot.
            if not normalized(binding.url) then return nil, "storage_error" end
            local owner
            owner, err = new_row(binding.url)
            if not owner then return nil, err end
            index.providers[2] = owner
            if binding.source == "none" then
                owner.routingChoice, row.routingChoice = json.object({ mode = "none" }), json.object({ mode = "none" })
            else
                local ref
                ref, err = write_profile(config.routing)
                if not ref or ref.source ~= binding.source then return nil, err or "routing_invalid" end
                owner.profiles[ref.source], owner.offers[ref.source] = ref, true
                row.routingChoice = json.object({ mode = "provider", providerId = owner.id, source = ref.source })
            end
        elseif config.routing and not binding then
            index.manual, err = write_profile(config.routing)
            if not index.manual then return nil, err end
            if row then row.routingChoice = json.object({ mode = "manual" }) end
        end
        local ok
        ok, err = publish(index)
        if ok then return index end
        return nil, err
    end
    local function lookup(id, previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, nil, err end
        local row = find(index, id)
        if not row then return nil, nil, "provider_missing" end
        return row, index
    end
    local function sources(map)
        local out = json.array()
        for _, fmt in ipairs(formats) do if map[fmt] then out[#out + 1] = fmt end end
        return out
    end
    local function missing(row, index)
        local c = row.routingChoice
        local owner = c.mode == "own" and row or c.mode == "provider" and find(index, c.providerId)
        if not owner then return nil end
        if c.source then return not owner.offers[c.source] or nil end
        return next(owner.profiles) and not next(owner.offers) or nil
    end
    local function attempt(row)
        local saved = state.provider_file("attempt", row.id:sub(10)).read()
        if saved and saved.revision == row.revision and date(saved.at) and safe_error(saved.error) then return saved end
    end
    local function summary(row, index, previous)
        local a = previous and previous.activeSource ~= "reserve" and active(index, previous, true)
        local times = json.object()
        for fmt, ref in pairs(row.profiles) do times[fmt] = date(ref.at) end
        local latest = attempt(row)
        return json.object({ id = row.id, name = display(row), active = a and a.id == row.id or false,
            serverCount = row.serverCount, updatedAt = row.updatedAt, metadata = metadata(row.metadata, row.url),
            preferredServerId = row.preferredServerId, routingChoice = row.routingChoice,
            routingSources = sources(row.offers), verifiedSources = sources(row.profiles), verifiedAt = times,
            profileErrors = row.profileErrors, rulesMissing = missing(row, index), lastError = latest and latest.error })
    end
    local function list(index, previous)
        local items = json.array()
        local primary = active(index, previous, true)
        for _, row in ipairs(index.providers) do items[#items + 1] = summary(row, index, previous) end
        local owner = previous and previous.resume and previous.routingProviderId or nil
        if not owner and primary and primary.routingChoice.mode == "own" and primary.routingChoice.source then owner = primary.id end
        if previous and previous.activeSource == "reserve" and previous.reserve and previous.reserve.routing then owner = nil end
        return json.object({ providers = items, activeProviderId = primary and previous.activeSource ~= "reserve" and primary.id or nil,
            routingProviderId = owner and find(index, owner) and owner or nil, hasManualRouting = index.manual ~= nil })
    end
    function M.list(previous, config)
        local index, err = M.ensure(previous, config)
        if index then return list(index, previous) end
        return nil, err
    end
    local function view(row, index, previous, cached_value)
        local response = summary(row, index, previous)
        response.providerId, response.id = row.id, nil
        response.host = select(2, normalized(row.url))
        response.hasManualRouting = index.manual ~= nil
        local value, err = cached_value
        if not value then value, err = cache(row) end
        if err then return nil, err end
        response.servers, response.cached = json.array(), value ~= nil
        if value then
            response.snapshot, response.servers, response.skipped = value.snapshot, catalog.public_servers(value), catalog.skipped(value.skipped)
        elseif previous and same_url(previous.url, row.url) and (not previous.providerId or previous.providerId == row.id) then
            response.snapshot, response.savedOnly = previous.primarySnapshot or previous.generation, true
            response.servers[1] = json.object({ id = previous.serverId, name = previous.serverName,
                details = subscription.details(previous.link, previous.serverFormat) })
        end
        safe_names(response.servers, row.url)
        return response
    end
    function M.view(id, previous, config)
        local row, index, err = lookup(id, previous, config)
        if row then return view(row, index, previous) end
        return nil, err
    end
    function M.current(id, previous, config)
        local row, _, err = lookup(id, previous, config)
        if row then return cache(row) end
        return nil, err
    end
    function M.by_url(url, previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local row = find(index, nil, normalized(url))
        return row and row.id
    end
    function M.link(id, previous, config)
        local row, _, err = lookup(id, previous, config)
        if row then return json.object({ url = row.url }) end
        return nil, err
    end
    function M.begin(params, config, previous)
        if type(params) ~= "table" or not config then return nil, "invalid_request" end
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local row = params.providerId and find(index, params.providerId)
        if params.providerId and not row then return nil, "provider_missing" end
        local url = params.url or (row and row.url)
        local canonical, host = normalized(url)
        if not canonical then return nil, "invalid_url" end
        local duplicate = find(index, nil, canonical)
        if row and duplicate and duplicate.id ~= row.id then return nil, "provider_duplicate" end
        row = row or duplicate
        if not row and #index.providers >= provider_limit then return nil, "provider_limit" end
        local approved = params.confirmHost
        if approved == "" then approved = nil end
        if not approved and row and row.sourceHost == host then approved = row.sourceHost end
        local allowed, denied = subscription.permitted(url, config.hosts, approved)
        if not allowed then return nil, denied end
        local name = params.name
        if name ~= nil and name ~= "" then
            name = label(name, canonical)
            if not name then return nil, "provider_name_invalid" end
        else name = nil end
        local old = row
        if not row then
            row, err = new_row(canonical, approved and host, name)
            if not row then return nil, err end
        end
        return { id = row.id, providerId = row.id, existing = old ~= nil, revision = row.revision, url = canonical,
            sourceHost = approved and host or nil, replacement = old and not same_url(old.url, canonical) or false,
            initial = not old and row or nil }
    end
    function M.fetch(ticket, config)
        local servers, err, offers, meta, skipped = subscription.fetch(ticket.url, config.hosts, ticket.sourceHost,
            config.value and config.value.subscriptionUserAgent)
        if not servers then return nil, err end
        return { servers = servers, offers = offers, metadata = meta, skipped = skipped }
    end
    function M.failed(ticket, failure)
        if not ticket.existing then return true end
        local index, err = get_index()
        if not index then return nil, err or "provider_changed" end
        local row = find(index, ticket.id)
        if not row or row.revision ~= ticket.revision then return nil, "provider_changed" end
        local record = state.provider_file("attempt", row.id:sub(10))
        if not record.write(json.object({ at = now(), revision = row.revision,
            error = safe_error(failure) or "subscription_unavailable" })) then return nil, "storage_error" end
        return true
    end
    function M.cancel() return true end

    -- Caller holds the connection lock through begin, apply, and closing the
    -- outer journal. The captured index includes unrelated changes made while
    -- this provider was downloading. Reboot replays this same restore.
    function M.begin_replace(ticket, previous, config)
        if type(ticket) ~= "table" or not ticket.existing or not ticket.replacement then return nil, "invalid_request" end
        if state.rollback.exists() then return nil, "busy" end
        local row, index, err = lookup(ticket.id, previous, config)
        if not row then return nil, err end
        if row.revision ~= ticket.revision then return nil, "provider_changed" end
        return state.rollback.begin(config.value, index)
    end
    function M.begin_manual(previous, config)
        if state.rollback.exists() then return nil, "busy" end
        local index, err = get_index()
        if not index then return nil, err or "storage_error" end
        return state.rollback.begin(config.value, index)
    end
    function M.restore_registry(index)
        if not valid(index) then return nil, "storage_error" end
        -- The journal remains durable until recovery finishes. Release failed
        -- candidate generations first so an ENOSPC failure can also roll back.
        local swept, err = collect(index)
        if not swept then return nil, err end
        local current = get_index()
        if current and json.equal(current, index) then return true end
        if state.registry.write(index) then return true end
        return nil, "storage_error"
    end
    function M.sweep(previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        return collect(index)
    end

    local function trim_caches(index, protected, selected)
        local candidates = {}
        local count = 0
        for _, row in ipairs(index.providers) do
            if row.catalog then
                count = count + 1
                if row ~= protected and row ~= selected then candidates[#candidates + 1] = row end
            end
        end
        table.sort(candidates, function(a, b)
            if a.updatedAt == b.updatedAt then return a.id < b.id end
            return (a.updatedAt or 0) < (b.updatedAt or 0)
        end)
        for i = 1, count - cache_limit do candidates[i].catalog = nil end
    end
    local function touch(row)
        local revision = nonce()
        if not revision then return nil, "storage_error" end
        row.revision = revision
        return true
    end
    local function changed(index, row)
        local ok, err = touch(row)
        if not ok then return nil, err end
        return publish(index)
    end

    function M.commit(ticket, data, previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local row = find(index, ticket.id)
        if (ticket.existing and (not row or row.revision ~= ticket.revision)) or (not ticket.existing and row) then
            return nil, "provider_changed"
        end
        local duplicate = find(index, nil, normalized(ticket.url))
        if duplicate and duplicate ~= row then return nil, "provider_duplicate" end
        if not row and #index.providers >= provider_limit then return nil, "provider_limit" end
        local allowed, denied = subscription.permitted(ticket.url, config.hosts, ticket.sourceHost)
        if not allowed then return nil, denied end
        if type(data) ~= "table" or type(data.servers) ~= "table" or #data.servers == 0 or #data.servers > 256
            or not subscription.valid_offers(data.offers) then return nil, "unsupported_subscription" end
        if not row then
            -- The fetch ticket can be retried after a failed durable write.
            row = json.decode(json.encode(ticket.initial))
            index.providers[#index.providers + 1] = row
        end
        -- A previous failed transaction may have left immutable files unattached.
        local cleaned, clean_error = collect(index)
        if not cleaned then return nil, clean_error end
        local current, cache_error = cache(row)
        if cache_error then return nil, cache_error end
        local selected = active(index, previous)
        local prior, prior_error = stored_server(row)
        if prior_error then return nil, prior_error end
        local preferred = prior and { serverId = prior.id, serverName = prior.name, link = prior.link }
        if previous and selected == row and previous.link then preferred = previous end
        safe_names(data.servers, ticket.url)
        local matched = preferred and catalog.match(data.servers, preferred, true)
        if ticket.replacement and selected == row and previous and previous.resume and not matched then
            return nil, "connection_changed"
        end
        local file_id = nonce()
        if not file_id then return nil, "storage_error" end
        local file = state.provider_file("catalog", file_id)
        -- Compare same-payload snapshots only within the very same credential URL.
        if ticket.replacement then current = nil end
        local persisted_url = ticket.replacement and ticket.url or row.url
        local clean_meta = metadata(data.metadata, persisted_url)
        local function save(value)
            value.providerId = row.id
            return file.write(value)
        end
        local next_snapshot = catalog.save_record({ write = save }, persisted_url, ticket.sourceHost, data.servers,
            preferred, matched, (current and json.integer(current.revision) or 0) + 1, current, data.offers,
            clean_meta, data.skipped)
        if not next_snapshot then return nil, "storage_error" end
        row.url, row.sourceHost, row.metadata = persisted_url, ticket.sourceHost, clean_meta
        row.catalog, row.snapshot, row.serverCount, row.updatedAt = file_id, next_snapshot.snapshot, #data.servers, now()
        row.offers, row.profileErrors = offers_of(data.offers), json.object()
        if row.name and not label(row.name, row.url) then row.name = nil end
        for _, fmt in ipairs(formats) do
            if row.offers[fmt] then
                local candidate = data.profiles and data.profiles[fmt]
                if candidate then
                    if candidate.source ~= fmt then return nil, "routing_invalid" end
                    local ref
                    ref, err = write_profile(candidate, row.profiles[fmt])
                    if not ref then return nil, err end
                    row.profiles[fmt] = ref
                else
                    row.profileErrors[fmt] = safe_error(data.profileErrors and data.profileErrors[fmt]) or "routing_invalid"
                end
            end
        end
        local plan, plan_error = read_plan(row)
        if plan_error then return nil, plan_error end
        if plan then
            local saved_plan = { url = row.url, sourceHost = row.sourceHost, failover = plan }
            local synced, sync_error = catalog.update_failover(saved_plan, next_snapshot, false)
            if not synced then return nil, sync_error end
            if saved_plan.failover ~= plan then
                local recorded
                recorded, err = write_plan(row, saved_plan.failover)
                if not recorded then return nil, err end
            end
        end
        trim_caches(index, row, selected)
        local ok
        ok, err = changed(index, row)
        if not ok then return nil, err end
        if selected == row and previous and previous.url == row.url then
            ok, err = catalog.sync(previous, next_snapshot)
            if not ok then return nil, err end
        end
        return view(row, index, previous, next_snapshot)
    end

    function M.select(id, snapshot, server_id, config, previous)
        local row, _, err = lookup(id, previous, config)
        if not row then return nil, err end
        local allowed, denied = subscription.permitted(row.url, config.hosts, row.sourceHost)
        if not allowed then return nil, denied end
        local current, read_error = cache(row)
        if read_error then return nil, read_error end
        if current and current.snapshot == snapshot then
            for _, server in ipairs(current.servers) do
                if server.id == server_id then
                    return { id = server.id, name = server.name, link = server.link, format = server.format,
                        providerId = id, url = row.url, sourceHost = row.sourceHost, routingOffers = current.routingOffers,
                        metadata = metadata(row.metadata, row.url) }
                end
            end
        elseif not current and previous and same_url(previous.url, row.url) and (not previous.providerId or previous.providerId == id)
            and server_id == previous.serverId and snapshot == (previous.primarySnapshot or previous.generation) then
            return { id = server_id, name = private_label(previous.serverName, row.url) and "Сервер 1" or previous.serverName,
                link = previous.link, format = previous.serverFormat,
                providerId = id, url = row.url, sourceHost = row.sourceHost, metadata = metadata(row.metadata, row.url) }
        end
        return nil, "stale_snapshot"
    end

    function M.choose(id, requested, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        local c = choice(requested or row.routingChoice, id)
        if not c then return nil, "routing_invalid" end
        local owner, ref
        if c.mode == "manual" then
            ref = index.manual
            if not ref then return nil, "routing_missing" end
        elseif c.mode ~= "none" then
            owner = c.mode == "own" and row or find(index, c.providerId)
            if not owner then return nil, "provider_missing" end
            local fmt = c.source
            if not fmt then
                local options = sources(owner.offers)
                if #options > 1 then
                    for _, offered in ipairs(options) do
                        if owner.profiles[offered] then
                            if fmt then return nil, "routing_choice_required" end
                            fmt = offered
                        end
                    end
                    if not fmt then return nil, "routing_invalid" end
                else
                    fmt = options[1]
                end
                if not fmt then
                    if next(owner.profiles) then return nil, "routing_choice_required" end
                    if c.mode == "provider" then return nil, "routing_missing" end
                    return { choice = json.object({ mode = "none" }) }
                end
            end
            if not owner.offers[fmt] then return nil, owner.profiles[fmt] and "routing_choice_required" or "routing_missing" end
            ref = owner.profiles[fmt]
            if not ref then return nil, owner.profileErrors[fmt] or "routing_missing" end
            c.source = fmt
        end
        local profile
        if ref then
            profile, err = read_profile(ref)
            if not profile then return nil, err end
        end
        return { choice = c, ownerId = owner and owner.id, profile = profile, revision = ref and ref.revision,
            verifiedAt = ref and date(ref.at) }
    end
    function M.remember(id, server, requested, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        local c = choice(requested or row.routingChoice, id)
        if not c or (c.mode == "provider" and not find(index, c.providerId)) then return nil, "routing_invalid" end
        if not same_url(server and server.url or row.url, row.url) then return nil, "provider_changed" end
        local prior_server, prior_choice = row.server, row.routingChoice
        local ok
        ok, err = remember_server(row, server)
        if not ok then return nil, err end
        if prior_server == row.server and json.equal(prior_choice, c) then return true end
        row.routingChoice = c
        return changed(index, row)
    end
    function M.set_choice(id, requested, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        local resolved
        resolved, err = M.choose(id, requested, previous, config)
        if not resolved then return nil, err end
        if not json.equal(row.routingChoice, resolved.choice) then
            row.routingChoice = resolved.choice
            local ok
            ok, err = changed(index, row)
            if not ok then return nil, err end
        end
        return view(row, index, previous)
    end
    function M.manual(profile, previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local ref
        if profile then
            ref, err = write_profile(profile, index.manual)
            if not ref then return nil, err end
        end
        if ref == index.manual then return true end
        index.manual = ref
        return publish(index)
    end
    function M.save_profile(id, fmt, profile, snapshot, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        if row.snapshot ~= snapshot then return nil, "stale_snapshot" end
        if not source(fmt) or not row.offers[fmt] or not profile or profile.source ~= fmt then return nil, "routing_invalid" end
        local ref
        ref, err = write_profile(profile, row.profiles[fmt])
        if not ref then return nil, err end
        if ref ~= row.profiles[fmt] or row.profileErrors[fmt] then
            row.profiles[fmt], row.profileErrors[fmt] = ref, nil
            local ok
            ok, err = changed(index, row)
            if not ok then return nil, err end
        end
        return ref.revision
    end
    function M.plan(id, previous, config)
        local row, _, err = lookup(id, previous, config)
        if not row then return nil, err end
        return read_plan(row)
    end
    function M.set_plan(id, plan, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        local old = row.plan
        local ok
        ok, err = write_plan(row, plan)
        if not ok then return nil, err end
        if row.plan == old then return true end
        return changed(index, row)
    end
    function M.rename(id, name, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        name = label(name, row.url)
        if not name then return nil, "provider_name_invalid" end
        if row.name ~= name then
            row.name = name
            local ok
            ok, err = changed(index, row)
            if not ok then return nil, err end
        end
        return list(index, previous)
    end
    local function removal(row, index, previous)
        local dependents = json.array()
        for _, user in ipairs(index.providers) do
            if user.routingChoice.mode == "provider" and user.routingChoice.providerId == row.id then
                dependents[#dependents + 1] = json.object({ id = user.id, name = display(user) })
            end
        end
        local current = active(index, previous, true)
        if current == row or (previous and previous.resume and previous.routingProviderId == row.id) then
            return json.object({ blocked = true, reason = "provider_in_use", dependents = dependents })
        end
        if #dependents > 0 then return json.object({ blocked = true, reason = "provider_referenced", dependents = dependents }) end
        return json.object({ allowed = true })
    end
    function M.can_remove(id, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        return removal(row, index, previous)
    end
    function M.remove(id, previous, config)
        local row, index, err = lookup(id, previous, config)
        if not row then return nil, err end
        local guard = removal(row, index, previous)
        if guard.blocked then return guard end
        local _, pos = find(index, id)
        table.remove(index.providers, pos)
        local ok
        ok, err = publish(index)
        if not ok then return nil, err end
        return list(index, previous)
    end
    function M.dat_refs(previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local old, undo_error = rollback_index()
        if undo_error then return nil, undo_error end
        local retained, seen = {}, {}
        local function keep(ref)
            local signature = ref.source .. ":" .. (ref.dat or "")
            if seen[ref.revision] then return seen[ref.revision] == signature end
            local checked = read_profile(ref)
            if not checked then return nil end
            seen[ref.revision] = signature
            if ref.dat then retained[ref.dat] = true end
            return true
        end
        for _, registry in ipairs({ index, old }) do
            if registry.manual and not keep(registry.manual) then return nil, "storage_error" end
            for _, row in ipairs(registry.providers) do
                -- Read one immutable file at a time. A damaged index or profile
                -- must never authorize collection of a pair still in use.
                for _, ref in pairs(row.profiles) do
                    if not keep(ref) then return nil, "storage_error" end
                    collectgarbage("step", 128)
                end
            end
        end
        return retained
    end
    function M.next_due(previous, config)
        local index, err = M.ensure(previous, config)
        if not index then return nil, err end
        local timestamp, earliest, candidate = now(), nil, nil
        for _, row in ipairs(index.providers) do
            -- Stable phase per subscription. Each phase occurs exactly once in a six-hour period.
            local phase = tonumber(row.id:sub(-4), 16) % 21600
            local last = row.updatedAt
            if last and last > timestamp then last = nil end
            local due = last and (math.floor((last - phase) / 21600) + 1) * 21600 + phase or 0
            local tried = attempt(row)
            if tried then
                local at = date(tried.at)
                if at <= timestamp then due = math.max(due, at + 900) end
            end
            if not earliest or due < earliest then earliest, candidate = due, row end
        end
        if candidate and earliest <= timestamp then return { providerId = candidate.id, revision = candidate.revision } end
        return { retryAfter = earliest and math.max(1, math.min(21600, earliest - timestamp)) or 21600 }
    end
    return M
end
