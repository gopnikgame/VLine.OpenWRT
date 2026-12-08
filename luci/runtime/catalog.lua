return function(json, platform, core, subscription, state, policy)
    local manual_cache, refresh_cache = state.manual, state.automatic
    local cache_lifetime = 1800

    local function subscription_metadata(value)
        if not json.is_object(value) then return nil end
        local result = json.object()
        local provider, support_id = value.provider, value.supportId
        if type(provider) == "string" and #provider > 0 and #provider <= 256 and not provider:find("[%c]")
            and not provider:find("://", 1, true) then result.provider = provider end
        if type(support_id) == "string" and #support_id <= 64 and support_id:match("^[A-Za-z0-9_.%-]+$") then
            result.supportId = support_id
        end
        for _, field in ipairs({ "usedBytes", "limitBytes" }) do
            local bytes = json.integer(value[field])
            if bytes and bytes >= 0 then result[field] = bytes end
        end
        if next(result) then return result end
    end

    local function skipped_counts(value)
        if not json.is_object(value) then return nil end
        local result = json.object()
        for _, field in ipairs({ "invalid", "unsupported", "limit" }) do
            local count = json.integer(value[field])
            if count and count > 0 then result[field] = count end
        end
        if next(result) then return result end
    end

    local function subscription_host(value)
        local host = value.url:match("^[Hh][Tt][Tt][Pp][Ss]://([A-Za-z0-9.%-]+)")
        if host and core.valid_domain(host) then return host:lower() end
    end

    local function cache(record, saved_url)
        record = record or manual_cache
        local value, err = record.read()
        if not value then return nil, err end
        local created = json.integer(value.created)
        local now = platform.uptime()
        if not created or created < 0 or created > now then return nil end
        if record == manual_cache and now - created >= cache_lifetime and (not saved_url or value.url ~= saved_url) then
            return nil
        end
        if not state.valid_id(value.snapshot) or type(value.url) ~= "string" or not json.is_array(value.servers)
            or not state.valid_source(value.sourceHost)
            or (value.routingOffers ~= nil and not subscription.valid_offers(value.routingOffers)) then
            return nil, "storage_error"
        end
        for _, server in ipairs(value.servers) do
            if not json.is_object(server) or not state.valid_id(server.id) or type(server.name) ~= "string"
                or type(server.link) ~= "string" then return nil, "storage_error" end
        end
        return value
    end

    local function refreshed(previous)
        if not previous or not previous.url then return nil end
        local value, err = cache(refresh_cache)
        if value and value.url == previous.url and value.sourceHost == previous.sourceHost then return value end
        return nil, err
    end

    local function revision(value)
        return value and json.integer(value.revision) or 0
    end

    local function snapshots(previous)
        local automatic, automatic_error = refreshed(previous)
        local manual, manual_error = cache(manual_cache, automatic and automatic.url)
        if manual and automatic and manual.url == automatic.url then
            if revision(manual) > revision(automatic) then automatic = nil else manual = nil end
        end
        return manual, automatic, manual_error or automatic_error
    end

    local function displayed_subscription(previous)
        local manual, automatic, err = snapshots(previous)
        local current = automatic or manual
        return previous and previous.url and previous or current, current, err
    end

    local function reserve_server(reserve)
        return { id = reserve.id, name = reserve.name, link = reserve.link, format = reserve.format, source = "reserve", routing = reserve.routing }
    end

    local function selected_server(previous)
        if previous and previous.activeSource == "reserve" then
            return reserve_server(previous.reserve)
        elseif previous and previous.url then
            return { id = previous.serverId, name = previous.serverName, link = previous.link, format = previous.serverFormat,
                url = previous.url, sourceHost = previous.sourceHost, providerId = previous.providerId }
        end
    end

    local function public_servers(value)
        local list = json.array()
        for _, entry in ipairs(value.servers) do
            list[#list + 1] = json.object({ id = entry.id, name = entry.name,
                details = subscription.details(entry.link, entry.format, entry.summary) })
        end
        return list
    end

    local function match_server(servers, previous, allow_changed)
        if not previous then return nil end
        for _, server in ipairs(servers) do
            if server.link == previous.link then return server end
        end
        if not allow_changed or previous.serverName:match("^Сервер %d+$") then return nil end
        local endpoint = subscription.endpoint(previous.link)
        if not endpoint then return nil end
        local match
        for _, server in ipairs(servers) do
            if server.name == previous.serverName and subscription.endpoint(server.link) == endpoint then
                if match then return nil end
                match = server
            end
        end
        return match
    end

    local function update_failover(previous, current, persist)
        if not previous or not previous.failover or previous.url ~= current.url
            or previous.sourceHost ~= current.sourceHost then return true end
        local plan = previous.failover
        local members, used_ids, used_links = json.array(), {}, {}
        -- Match exact links first. A rotation may retain the name and endpoint, but must be unambiguous.
        for _, entry in ipairs(plan.servers) do
            used_ids[entry.id] = true
            if entry.link then used_links[entry.link] = true end
        end
        for i, entry in ipairs(plan.servers) do
            if entry.source then
                members[i] = entry
            else
                local server = match_server(current.servers, { link = entry.link, serverName = entry.name }, true)
                local usable = server and (server.id == entry.id or not used_ids[server.id])
                    and (server.link == entry.link or not used_links[server.link])
                if usable then
                    used_ids[server.id], used_links[server.link] = true, true
                    members[i] = json.object({ id = server.id, name = server.name, link = server.link, format = server.format, available = true })
                else
                    members[i] = json.object({ id = entry.id, name = entry.name, link = entry.link, format = entry.format, available = false })
                end
            end
        end
        if json.equal(members, plan.servers) then return true end
        local revision = platform.random_hex(16)
        if not revision then return nil, "storage_error" end
        previous.failover = json.object({ revision = revision, enabled = plan.enabled,
            autoReturn = plan.autoReturn, servers = members })
        if persist ~= false and not state.settings.write(previous) then return nil, "storage_error" end
        return true
    end

    local function save_subscription(record, url, source_host, servers, previous, preferred, next_revision, current, offers, metadata, skipped)
        if current and json.equal(current.routingOffers, offers) and #current.servers == #servers then
            local same = true
            for index, server in ipairs(servers) do
                local old = current.servers[index]
                if old.name ~= server.name or old.link ~= server.link or old.format ~= server.format
                    or (server == preferred and old.id ~= previous.serverId) then same = false; break end
            end
            if same then
                current.created, current.revision, current.metadata = platform.uptime(), next_revision, metadata
                for index, server in ipairs(servers) do current.servers[index].summary = server.summary end
                current.skipped = skipped_counts(skipped)
                if not record.write(current) then return nil end
                return current
            end
        end
        local snapshot = platform.random_hex(16)
        if not snapshot then return nil end
        local ids, selected_id = {}, previous and previous.serverId
        for _, server in ipairs(current and current.servers or {}) do
            if server.id ~= selected_id then ids[server.link] = server.id end
        end
        for index, server in ipairs(servers) do
            server.id = server == preferred and selected_id or ids[server.link] or snapshot .. "-" .. index
            servers[index] = json.object(server)
        end
        local value = { snapshot = snapshot, url = url, servers = json.array(servers), created = platform.uptime(),
            sourceHost = source_host, revision = next_revision, routingOffers = offers, metadata = metadata, skipped = skipped_counts(skipped) }
        if record.write(value) then return value end
    end

    local function sync(previous, value)
        local synced, err = update_failover(previous, value)
        if not synced then return nil, err end
        if not previous or previous.url ~= value.url or json.equal(previous.metadata, value.metadata) then return true end
        previous.metadata = value.metadata
        if not state.settings.write(previous) then return nil, "storage_error" end
        return true
    end

    local function load_subscription(url, config, confirm_host, use_saved)
        local previous, err = state.settings.read()
        if err then return nil, err end
        if use_saved then
            local displayed, _, snapshot_error = displayed_subscription(previous)
            if not displayed then return nil, snapshot_error or "subscription_missing" end
            url = displayed.url
        end
        local current = cache()
        local source_host = confirm_host
            or (previous and previous.url == url and previous.sourceHost)
            or (current and current.url == url and current.sourceHost) or nil
        local servers, fetch_error, offers, metadata, skipped = subscription.fetch(
            url, config.hosts, source_host, config.value.subscriptionUserAgent)
        if not servers then return nil, fetch_error end
        local preferred = previous and previous.url == url and match_server(servers, previous, true)
        local next_revision = math.max(revision(current), revision(cache(refresh_cache))) + 1
        local record = manual_cache
        if previous and previous.url == url and subscription.permitted(url, config.hosts, previous.sourceHost) then
            record, source_host = refresh_cache, previous.sourceHost
        end
        local value = save_subscription(record, url, source_host, servers, previous, preferred, next_revision,
            nil, offers, subscription_metadata(metadata), skipped)
        if not value then return nil, "storage_error" end
        local synced, sync_error = sync(previous, value)
        if not synced then return nil, sync_error end
        local response = policy.choices(value, config)
        response.snapshot, response.servers = value.snapshot, public_servers(value)
        response.host, response.metadata, response.skipped = subscription_host(value), value.metadata, value.skipped
        response.preferredServerId = preferred and previous.serverId or nil
        return response
    end

    local function select_server(params, hosts, previous)
        local reserve = previous and previous.reserve
        if reserve and reserve.id == params.snapshot and reserve.id == params.server then
            return reserve_server(reserve)
        end
        local manual, automatic, err = snapshots(previous)
        local current = automatic or manual
        if previous and previous.url and (not current or current.url ~= previous.url)
            and params.snapshot == (previous.primarySnapshot or previous.generation)
            and params.server == previous.serverId then
            local allowed, denied = subscription.permitted(previous.url, hosts, previous.sourceHost)
            if not allowed then return nil, denied end
            return { id = previous.serverId, name = previous.serverName, link = previous.link, format = previous.serverFormat,
                url = previous.url, sourceHost = previous.sourceHost, metadata = previous.metadata, providerId = previous.providerId }
        end
        if err then return nil, err end
        local value = manual and manual.snapshot == params.snapshot and manual or automatic
        if value and value.snapshot == params.snapshot then
            local allowed, denied = subscription.permitted(value.url, hosts, value.sourceHost)
            if not allowed then return nil, denied end
            for _, server in ipairs(value.servers) do
                if server.id == params.server then
                    return { id = server.id, name = server.name, link = server.link, format = server.format,
                        url = value.url, sourceHost = value.sourceHost, routingOffers = value.routingOffers,
                        metadata = subscription_metadata(value.metadata) }
                end
            end
        end
        return nil, "stale_snapshot"
    end

    local function current_snapshot(previous)
        local manual, automatic, err = snapshots(previous)
        return automatic or manual, err
    end

    local function info(previous)
        local displayed, current = displayed_subscription(previous)
        if not displayed then return nil end
        local info = json.object({ host = subscription_host(displayed) })
        if current and current.url == displayed.url then
            info.snapshot = current.snapshot
            info.servers = public_servers(current)
            info.skipped = skipped_counts(current.skipped)
            info.metadata = subscription_metadata(current.metadata)
            local config = policy.read()
            if config then
                for key, value in pairs(policy.choices(current, config)) do info[key] = value end
            end
        elseif previous and previous.url then
            info.snapshot = previous.primarySnapshot or previous.generation
            info.servers = json.array({ json.object({ id = previous.serverId, name = previous.serverName,
                details = subscription.details(previous.link, previous.serverFormat) }) })
            info.savedOnly = true
            info.metadata = subscription_metadata(previous.metadata)
        end
        return info
    end

    local function fetch_refresh(previous, config)
        local servers, fetch_error, offers, metadata, skipped = subscription.fetch(
            previous.url, config.hosts, previous.sourceHost, config.value.subscriptionUserAgent)
        if not servers then return nil, fetch_error end
        local selected = match_server(servers, previous, true)
        local current = refreshed(previous)
        local next_revision = math.max(revision(current), revision(cache(manual_cache, previous.url))) + 1
        return { servers = servers, selected = selected, current = current, revision = next_revision,
            offers = offers, metadata = metadata, skipped = skipped }
    end

    local function save_refresh(previous, refresh)
        return save_subscription(refresh_cache, previous.url, previous.sourceHost, refresh.servers, previous,
            refresh.selected, refresh.revision, refresh.current, refresh.offers, subscription_metadata(refresh.metadata), refresh.skipped)
    end

    local function clear()
        if manual_cache.exists() and not manual_cache.remove() then return nil, "storage_error" end
        if refresh_cache.exists() and not refresh_cache.remove() then return nil, "storage_error" end
        return true
    end

    return {
        load = load_subscription, select = select_server, selected = selected_server, reserve = reserve_server,
        current = current_snapshot, displayed = displayed_subscription, info = info, metadata = subscription_metadata,
        fetch_refresh = fetch_refresh, save_refresh = save_refresh, sync = sync,
        read_record = cache, save_record = save_subscription, public_servers = public_servers,
        snapshots = snapshots, match = match_server, update_failover = update_failover, skipped = skipped_counts,
        has_cached = manual_cache.exists, clear = clear,
    }
end
