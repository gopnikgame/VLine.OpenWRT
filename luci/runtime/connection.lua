return function(json, platform, core, subscription, probe, capture, service, routing, guard, device)
    local root = platform.runtime_dir
    local settings_path = platform.config_dir .. "/connection.json"
    local policy_path = platform.config_dir .. "/policy.json"
    local routing_update_path = platform.config_dir .. "/routing-update.json"
    local cache_path = root .. "/subscription.json"
    local refresh_path = root .. "/subscription-refresh.json"
    local journal_path = root .. "/operation.json"
    local failover_path = root .. "/failover-health.json"
    local cache_lifetime = 1800
    local recovery_delay = 45
    local settings_limit = 128 * 1024
    local policy_limit = 128 * 1024
    local routing_update_limit = policy_limit + settings_limit + 1024
    local failover_limit = 4
    local failure_threshold = 3
    local recovery_threshold = 3
    local alternate_probe_url = "https://cp.cloudflare.com/generate_204"
    local default_capture = json.object({ mode = "all", interface = "br-lan" })
    local recover_routing

    local function load(path, limit)
        local info = platform.lstat(path)
        if not info then return nil end
        if info.type ~= "reg" or info.uid ~= 0 or info.modestr ~= "rw-------" then return nil, "storage_error" end
        local bytes = platform.read(path, limit)
        local ok, value = pcall(json.decode, bytes or "")
        if not ok or not json.is_object(value) then return nil, "storage_error" end
        return value
    end

    local function save(path, value, durable)
        local bytes = json.encode(json.object(value)) .. "\n"
        if path == settings_path and #bytes > settings_limit then return nil end
        return platform.write(path, bytes, durable)
    end

    local function policy()
        if platform.lstat(policy_path) and not platform.private_dir(platform.config_dir) then return nil, "policy_invalid" end
        local value, err = load(policy_path, policy_limit)
        if err then return nil, "policy_invalid" end
        local result = {
            hosts = {}, probe_url = "https://www.gstatic.com/generate_204",
            value = value or json.object(), capture = default_capture,
        }
        if not value then return result end
        for key in pairs(value) do
            if key ~= "subscriptionHosts" and key ~= "probeUrl" and key ~= "capture" and key ~= "routing"
                and key ~= "routingSubscription" and key ~= "visionUdp443" and key ~= "subscriptionUserAgent" then
                return nil, "policy_invalid"
            end
        end
        if value.visionUdp443 ~= nil and type(value.visionUdp443) ~= "boolean" then return nil, "policy_invalid" end
        if value.subscriptionUserAgent ~= nil and not subscription.valid_user_agent(value.subscriptionUserAgent) then
            return nil, "policy_invalid"
        end
        if value.subscriptionHosts ~= nil then
            local hosts = value.subscriptionHosts
            if not json.is_array(hosts) or #hosts == 0 or #hosts > 16 then return nil, "policy_invalid" end
            result.hosts = {}
            for _, host in ipairs(hosts) do
                if type(host) ~= "string" or not core.valid_domain(host) then return nil, "policy_invalid" end
                result.hosts[host:lower()] = true
            end
        end
        if value.probeUrl ~= nil then
            if type(value.probeUrl) ~= "string" or #value.probeUrl > 2048 or not value.probeUrl:match("^https://") then
                return nil, "policy_invalid"
            end
            result.probe_url = value.probeUrl
        end
        if value.capture ~= nil then
            result.capture = capture.validate(value.capture)
            if not result.capture then return nil, "policy_invalid" end
        end
        if value.routing ~= nil then
            result.routing = routing and routing.validate(value.routing)
            if not result.routing then return nil, "policy_invalid" end
        end
        if value.routingSubscription ~= nil then
            local binding = value.routingSubscription
            if not json.is_object(binding) or not subscription.valid_url(binding.url)
                or (binding.source ~= "happ" and binding.source ~= "incy" and binding.source ~= "none") then
                return nil, "policy_invalid"
            end
            for key in pairs(binding) do
                if key ~= "url" and key ~= "source" then return nil, "policy_invalid" end
            end
            if (binding.source == "none" and result.routing)
                or (binding.source ~= "none" and (not result.routing or result.routing.source ~= binding.source)) then
                return nil, "policy_invalid"
            end
            result.binding = binding
        end
        return result
    end

    local function routing_sources(offers)
        local sources = json.array()
        for _, source in ipairs({ "happ", "incy" }) do
            if offers and offers[source] then sources[#sources + 1] = source end
        end
        return sources
    end

    local function routing_choice(value, config)
        local binding = config.binding
        return { routingSources = routing_sources(value.routingOffers),
            routingSource = binding and binding.url == value.url and binding.source or nil,
            hasManualRouting = config.routing ~= nil and binding == nil }
    end

    local function configured_routing(config, profile, binding)
        local result = {}
        for key, value in pairs(config) do result[key] = value end
        result.value = json.decode(json.encode(config.value))
        result.routing, result.binding = profile, binding
        result.value.routing, result.value.routingSubscription = profile, binding
        return result
    end

    local function subscription_routing(dir, config, server, requested)
        if server.source then
            if requested then return nil, "invalid_request" end
            return config
        end
        if requested and requested ~= "happ" and requested ~= "incy" and requested ~= "none" then
            return nil, "routing_invalid"
        end
        local binding = config.binding
        if not requested and binding and binding.url == server.url then
            requested = binding.source
            -- A saved server can reconnect without a new HTTP response. Boot restore never fetches routing.
            if not server.routingOffers then return config end
        elseif not requested and config.routing and not binding then
            return config
        end
        if not requested then
            local sources = routing_sources(server.routingOffers)
            if #sources > 1 then return nil, "routing_choice_required" end
            requested = sources[1]
        end
        local profile, err
        if requested and requested ~= "none" then
            if not platform.xray_check_allowed() then return nil, "memory_pressure" end
            local params
            params, err = subscription.routing_params(server.routingOffers, requested, dir)
            if not params then return nil, err end
            profile, err = routing.import(params, dir, service.validate_routing)
            if not profile then return nil, err end
        end
        local next_binding = requested and json.object({ url = server.url, source = requested }) or nil
        return configured_routing(config, profile, next_binding)
    end

    local function write_policy(config)
        local bytes = json.encode(config.value) .. "\n"
        if #bytes > policy_limit then return nil, "routing_invalid" end
        if not platform.private_dir(platform.config_dir) or not platform.write(policy_path, bytes, true) then
            return nil, "storage_error"
        end
        return true
    end

    local function with_routing(previous_config, config, callback)
        if json.equal(previous_config.value, config.value) then return callback() end
        local previous_settings, read_error = load(settings_path, settings_limit)
        if read_error then return nil, read_error end
        local rollback = json.object({ policy = previous_config.value, settings = previous_settings or false })
        local rollback_bytes = json.encode(rollback) .. "\n"
        if #rollback_bytes > routing_update_limit or not platform.private_dir(platform.config_dir)
            or not platform.write(routing_update_path, rollback_bytes, true) then return nil, "storage_error" end
        -- Candidate rules/DAT have passed the compiler and Xray before they become boot intent.
        local written, err = write_policy(config)
        if not written then
            if not recover_routing() then return nil, "rollback_failed" end
            return nil, err
        end
        local ok, result, failure, committed = pcall(callback)
        if not ok or (not result and not committed) then
            if not recover_routing() then return nil, "rollback_failed" end
        elseif not platform.remove(routing_update_path, true) then
            return nil, "storage_error"
        end
        if not ok then return nil, "apply_failed" end
        return result, failure
    end

    local function stable(operation, previous)
        return previous and operation.generation == previous.generation
            and operation.activeSource == previous.activeSource and not operation.stopping
    end

    local function connection_ready(dir, operation, previous, asset_dir)
        return operation and stable(operation, previous) and previous.resume
            and operation.serviceArmed and operation.captureArmed
            and service.inspect(dir, operation.healthPort, asset_dir) == "ready"
            and capture.inspect(operation.scope, dir) == "active" and guard.inspect(operation.scope, dir) == "active"
    end

    local function active_reserve_routing(previous)
        if previous and previous.activeSource == "reserve" and previous.reserve then
            return previous.reserve.routing
        end
    end

    local function settings_action(dir, action, params, operation, previous)
        local locked = operation or (previous and previous.resume) or guard.inspect(nil, dir) == "conflict"
        if locked and action ~= "settings" and action ~= "save_subscription_user_agent" then return nil, "settings_busy" end
        local config, err = policy()
        if not config then return nil, err end
        local networks, inventory = capture.networks(dir)
        if not networks then return nil, "settings_unavailable" end

        if action == "save_capture" then
            local requested = json.object({ interface = params.interface, mode = params.mode })
            if params.sources ~= nil then
                requested.sources = json.array()
                for address in params.sources:gmatch("%S+") do requested.sources[#requested.sources + 1] = address end
            end
            local scope = capture.validate(requested)
            if not scope or not capture.scope_on_network(scope, inventory) then return nil, "capture_policy" end
            config.capture, config.value.capture = scope, scope
        elseif action == "save_routing" then
            local profile
            if params.source ~= "none" then
                profile, err = routing.import(params, dir, service.validate_routing)
                if not profile then return nil, err end
            end
            config.routing, config.value.routing = profile, profile
            config.binding, config.value.routingSubscription = nil, nil
        elseif action == "save_subscription_user_agent" then
            if not subscription.valid_user_agent(params.userAgent) then return nil, "invalid_user_agent" end
            config.value.subscriptionUserAgent = params.userAgent
        end

        if action ~= "settings" then
            local written, write_error = write_policy(config)
            if not written then return nil, write_error end
        end
        local routing_status = json.object({ state = locked and "unverified" or "inactive" })
        local reserve_routing = active_reserve_routing(previous)
        local profile = reserve_routing or config.routing
        local asset_dir = profile and routing.asset_path(profile)
        if connection_ready(dir, operation, previous, asset_dir)
            and service.routing_matches(profile and profile.rules, operation.healthPort) then
            if profile then
                routing_status.state = "applied"
                routing_status.counts, routing_status.rules = routing.summary(profile)
                routing_status.domainStrategy = profile.rules.domainStrategy
            else
                routing_status.state = "default"
            end
        end
        return {
            editable = not locked, capture = config.capture, networks = networks, hwid = device.get(),
            visionUdp443 = config.value.visionUdp443 == true,
            subscriptionUserAgent = config.value.subscriptionUserAgent or subscription.default_user_agent,
            routing = profile and json.object({ source = profile.source, managedGeo = asset_dir and true or nil,
                fromSubscription = not reserve_routing and config.binding and true or nil,
                fromReserve = reserve_routing and true or nil }) or nil,
            routingStatus = routing_status,
        }
    end

    local function valid_id(id)
        return type(id) == "string" and #id <= 128 and id:match("^[a-zA-Z0-9_.%-]+$")
    end

    local function valid_failover(plan)
        if not json.is_object(plan) or not valid_id(plan.revision) or type(plan.enabled) ~= "boolean"
            or type(plan.autoReturn) ~= "boolean" or not json.is_array(plan.servers)
            or #plan.servers < 2 or #plan.servers > failover_limit then return false end
        local ids, links = {}, {}
        for _, entry in ipairs(plan.servers) do
            if not json.is_object(entry) or not valid_id(entry.id) or ids[entry.id]
                or type(entry.name) ~= "string" or type(entry.available) ~= "boolean" then return false end
            if entry.source == "reserve" then
                if entry.link ~= nil or not entry.id:match("^reserve%-%x+$") then return false end
            elseif entry.source ~= nil or type(entry.link) ~= "string" or #entry.link > 8192
                or links[entry.link] then return false
            else
                links[entry.link] = true
            end
            ids[entry.id] = true
        end
        return true
    end

    local function valid_source(host)
        return host == nil or (type(host) == "string" and host == host:lower() and core.valid_domain(host))
    end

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

    local function subscription_host(value)
        local host = value.url:match("^[Hh][Tt][Tt][Pp][Ss]://([A-Za-z0-9.%-]+)")
        if host and core.valid_domain(host) then return host:lower() end
    end

    local function cache(path, saved_url)
        path = path or cache_path
        local value, err = load(path, 2 * 1024 * 1024)
        if not value then return nil, err end
        local created = json.integer(value.created)
        local now = platform.uptime()
        if not created or created < 0 or created > now then return nil end
        if path == cache_path and now - created >= cache_lifetime and (not saved_url or value.url ~= saved_url) then
            return nil
        end
        if not valid_id(value.snapshot) or type(value.url) ~= "string" or not json.is_array(value.servers)
            or not valid_source(value.sourceHost)
            or (value.routingOffers ~= nil and not subscription.valid_offers(value.routingOffers)) then
            return nil, "storage_error"
        end
        for _, server in ipairs(value.servers) do
            if not json.is_object(server) or not valid_id(server.id) or type(server.name) ~= "string"
                or type(server.link) ~= "string" then return nil, "storage_error" end
        end
        return value
    end

    local function refreshed(previous)
        if not previous or not previous.url then return nil end
        local value, err = cache(refresh_path)
        if value and value.url == previous.url and value.sourceHost == previous.sourceHost then return value end
        return nil, err
    end

    local function revision(value)
        return value and json.integer(value.revision) or 0
    end

    local function snapshots(previous)
        local automatic, automatic_error = refreshed(previous)
        local manual, manual_error = cache(cache_path, automatic and automatic.url)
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

    local function saved()
        if platform.lstat(settings_path) and not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
        local value, err = load(settings_path, settings_limit)
        if not value then return nil, err end
        local scope = value.scope ~= nil and capture.validate(value.scope)
        if value.url ~= nil then
            if type(value.url) ~= "string" or not valid_id(value.serverId) or type(value.serverName) ~= "string"
                or type(value.link) ~= "string" or not valid_source(value.sourceHost)
                or (value.primarySnapshot ~= nil and not valid_id(value.primarySnapshot)) then
                return nil, "storage_error"
            end
        elseif value.serverId ~= nil or value.serverName ~= nil or value.link ~= nil
            or value.sourceHost ~= nil or value.primarySnapshot ~= nil then
            return nil, "storage_error"
        end
        if value.reserve ~= nil then
            local reserve = value.reserve
            if not json.is_object(reserve) or not valid_id(reserve.id)
                or not reserve.id:match("^reserve%-%x+$") or #reserve.id ~= 40 then return nil, "storage_error" end
            local parsed = subscription.parse_reserve(reserve.name, reserve.link)
            if not parsed or parsed.name ~= reserve.name or parsed.link ~= reserve.link then return nil, "storage_error" end
            if reserve.routing ~= nil and (not routing.validate(reserve.routing) or reserve.routing.source ~= "happ") then
                return nil, "storage_error"
            end
        end
        local selected = value.url or value.activeSource == "reserve"
        if (value.activeSource ~= nil and (value.activeSource ~= "reserve" or not value.reserve))
            or (not selected and not value.reserve) or (value.resume and not selected)
            or ((selected or value.generation ~= nil) and not valid_id(value.generation))
            or (value.scope ~= nil and not scope) or (value.resume ~= nil and type(value.resume) ~= "boolean") then
            return nil, "storage_error"
        end
        if not value.url or not valid_failover(value.failover) then value.failover = nil end
        value.scope = scope or nil
        return value
    end

    local function reserve_server(reserve)
        return { id = reserve.id, name = reserve.name, link = reserve.link, source = "reserve", routing = reserve.routing }
    end

    local function selected_server(previous)
        if previous and previous.activeSource == "reserve" then
            return reserve_server(previous.reserve)
        elseif previous and previous.url then
            return { id = previous.serverId, name = previous.serverName, link = previous.link,
                url = previous.url, sourceHost = previous.sourceHost }
        end
    end

    local function failover_position(plan, selected)
        if not selected then return nil end
        for index, entry in ipairs(plan.servers) do
            if entry.source == selected.source and (entry.id == selected.id
                or (entry.link and entry.link == selected.link)) then return index end
        end
    end

    local function failover_health(previous, selected)
        local state = load(failover_path, 2048)
        if state and state.revision == previous.failover.revision and state.generation == previous.generation
            and state.serverId == selected.id then return state end
        return { revision = previous.failover.revision, generation = previous.generation, serverId = selected.id }
    end

    local function public_failover(previous)
        local plan = previous and previous.failover
        if not plan then return nil end
        local selected = selected_server(previous)
        local position = failover_position(plan, selected)
        local state, reason = "idle"
        if plan.enabled and previous.resume then
            if position then
                local health = failover_health(previous, selected)
                state = health.unavailable == true and "unavailable" or (position == 1 and "monitoring" or "standby")
                if health.reason == "failure" or health.reason == "return" then reason = health.reason end
            else
                state = "paused"
            end
        end
        local servers = json.array()
        for i, entry in ipairs(plan.servers) do
            local available = entry.available
            if entry.source == "reserve" then available = previous.reserve ~= nil and previous.reserve.id == entry.id end
            servers[i] = json.object({ id = entry.id, name = entry.name, available = available })
        end
        return json.object({ revision = plan.revision, enabled = plan.enabled, autoReturn = plan.autoReturn,
            servers = servers, state = state, reason = reason })
    end

    local function journal()
        local value, err = load(journal_path, 16384)
        if not value then return nil, err end
        local started = json.integer(value.startedAt)
        local health_port = json.integer(value.healthPort)
        local scope = capture.validate(value.scope)
        if not started or started < 0 or not health_port or health_port < 1024 or health_port > 65535
            or not scope or not valid_id(value.generation)
            or not valid_id(value.serverId) or type(value.serverName) ~= "string"
            or (value.activeSource ~= nil and value.activeSource ~= "reserve")
            or type(value.serviceArmed) ~= "boolean" or type(value.captureArmed) ~= "boolean"
            or type(value.stopping) ~= "boolean"
            or (value.visionUdp443 ~= nil and type(value.visionUdp443) ~= "boolean") then
            return nil, "storage_error"
        end
        value.startedAt, value.scope, value.healthPort = started, scope, health_port
        return value
    end

    local function public_servers(value)
        local list = json.array()
        for _, entry in ipairs(value.servers) do
            list[#list + 1] = json.object({ id = entry.id, name = entry.name })
        end
        return list
    end

    local function server_endpoint(link)
        local scheme, authority = link:match("^([a-z0-9]+)://[^@/?#]+@([^/?#]+)")
        if not authority then return nil end
        if scheme == "hy2" then scheme = "hysteria2" end
        local host, port = authority:match("^([A-Za-z0-9.%-]+):([1-9]%d*)$")
        if not host and scheme == "hysteria2" then host, port = authority:match("^([A-Za-z0-9.%-]+)$"), "443" end
        if host then return scheme .. "://" .. host:lower() .. ":" .. port end
    end

    local function match_server(servers, previous, allow_changed)
        if not previous then return nil end
        for _, server in ipairs(servers) do
            if server.link == previous.link then return server end
        end
        if not allow_changed or previous.serverName:match("^Сервер %d+$") then return nil end
        local endpoint = server_endpoint(previous.link)
        if not endpoint then return nil end
        local match
        for _, server in ipairs(servers) do
            if server.name == previous.serverName and server_endpoint(server.link) == endpoint then
                if match then return nil end
                match = server
            end
        end
        return match
    end

    local function update_failover(previous, current)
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
                    members[i] = json.object({ id = server.id, name = server.name, link = server.link, available = true })
                else
                    members[i] = json.object({ id = entry.id, name = entry.name, link = entry.link, available = false })
                end
            end
        end
        if json.equal(members, plan.servers) then return true end
        local revision = platform.random_hex(16)
        if not revision then return nil, "storage_error" end
        previous.failover = json.object({ revision = revision, enabled = plan.enabled,
            autoReturn = plan.autoReturn, servers = members })
        if not save(settings_path, previous, true) then return nil, "storage_error" end
        return true
    end

    local function save_subscription(path, url, source_host, servers, previous, preferred, next_revision, current, offers, metadata)
        if current and json.equal(current.routingOffers, offers) and #current.servers == #servers then
            local same = true
            for index, server in ipairs(servers) do
                local old = current.servers[index]
                if old.name ~= server.name or old.link ~= server.link
                    or (server == preferred and old.id ~= previous.serverId) then same = false; break end
            end
            if same then
                current.created, current.revision, current.metadata = platform.uptime(), next_revision, metadata
                if not save(path, current) then return nil end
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
            sourceHost = source_host, revision = next_revision, routingOffers = offers, metadata = metadata }
        if save(path, value) then return value end
    end

    local function remember_metadata(previous, value)
        if not previous or previous.url ~= value.url or json.equal(previous.metadata, value.metadata) then return true end
        previous.metadata = value.metadata
        return save(settings_path, previous, true)
    end

    local function load_subscription(url, config, confirm_host, use_saved)
        local previous, err = saved()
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
        local servers, fetch_error, offers, metadata = subscription.fetch(
            url, config.hosts, source_host, config.value.subscriptionUserAgent)
        if not servers then return nil, fetch_error end
        local preferred = previous and previous.url == url and match_server(servers, previous, true)
        local next_revision = math.max(revision(current), revision(cache(refresh_path))) + 1
        local path = cache_path
        if previous and previous.url == url and subscription.permitted(url, config.hosts, previous.sourceHost) then
            path, source_host = refresh_path, previous.sourceHost
        end
        local value = save_subscription(path, url, source_host, servers, previous, preferred, next_revision,
            nil, offers, subscription_metadata(metadata))
        if not value then return nil, "storage_error" end
        local synced, sync_error = update_failover(previous, value)
        if not synced then return nil, sync_error end
        if not remember_metadata(previous, value) then return nil, "storage_error" end
        local response = routing_choice(value, config)
        response.snapshot, response.servers = value.snapshot, public_servers(value)
        response.host, response.metadata = subscription_host(value), value.metadata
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
            return { id = previous.serverId, name = previous.serverName, link = previous.link,
                url = previous.url, sourceHost = previous.sourceHost, metadata = previous.metadata }
        end
        if err then return nil, err end
        local value = manual and manual.snapshot == params.snapshot and manual or automatic
        if value and value.snapshot == params.snapshot then
            local allowed, denied = subscription.permitted(value.url, hosts, value.sourceHost)
            if not allowed then return nil, denied end
            for _, server in ipairs(value.servers) do
                if server.id == params.server then
                    return { id = server.id, name = server.name, link = server.link,
                        url = value.url, sourceHost = value.sourceHost, routingOffers = value.routingOffers,
                        metadata = subscription_metadata(value.metadata) }
                end
            end
        end
        return nil, "stale_snapshot"
    end

    local function pending(operation, previous)
        if stable(operation, previous) or operation.startedAt == 0 then return false end
        return platform.uptime() - operation.startedAt < recovery_delay
    end

    local function saved_scope(previous)
        if previous and previous.scope then return previous.scope end
        local config, err = policy()
        if not config then return nil, err end
        if previous and previous.resume and not config.value.capture then return nil, "capture_not_configured" end
        return config.capture
    end

    local function protect_saved(dir, previous)
        local scope, err = saved_scope(previous)
        if not scope then return nil, err end
        local protected, protect_error = guard.start(scope, dir)
        if not protected then return nil, protect_error end
        return scope
    end

    local function connection_details(result, previous)
        local reserve = previous and previous.reserve
        result.hasSavedSubscription = previous ~= nil and previous.url ~= nil
        result.hasSubscription = result.hasSavedSubscription or platform.lstat(cache_path) ~= nil
        if reserve then
            result.reserve = json.object({ id = reserve.id, name = reserve.name, snapshot = reserve.id,
                hasRouting = reserve.routing and true or nil })
        end
        result.failover = public_failover(previous)
        return result
    end

    local function status(dir, operation, previous)
        local result = connection_details({ state = "disconnected" }, previous)
        local selected = selected_server(previous)
        if operation then
            if pending(operation, previous) then return nil, "operation_pending" end
            result.serverId, result.serverName = operation.serverId, operation.serverName
            result.activeSource = operation.activeSource or "subscription"
            if connection_ready(dir, operation, previous) then
                result.state = "connected"
                result.serverName = selected.name
            else
                result.state = "degraded"
            end
        elseif previous and previous.resume then
            result.state = "restoring"
        else
            local config, err = policy()
            local scope = (previous and previous.scope) or (config and config.capture)
            local guarded, guard_error = guard.inspect(scope, dir)
            if selected and (guarded == "active" or guarded == "conflict") then
                result.state = "degraded"
            elseif guarded ~= "absent" then
                result.runtimeReason = guard_error or "guard_conflict"
            elseif not config then
                result.runtimeReason = err
            elseif not config.capture then
                result.runtimeReason = "capture_not_configured"
            elseif not service.available() then
                result.runtimeReason = "dependency_missing"
            end
            result.canConnect = not result.runtimeReason
        end
        if selected and not operation then
            result.serverId, result.activeSource = selected.id, selected.source or "subscription"
            if result.state ~= "disconnected" then result.serverName = selected.name end
        end
        if result.failover and result.failover.state == "unavailable" and result.state ~= "disconnected" then
            result.state = "degraded"
        end
        local displayed, current = displayed_subscription(previous)
        if displayed then
            local info = json.object({ host = subscription_host(displayed) })
            if current and current.url == displayed.url then
                info.snapshot = current.snapshot
                info.servers = public_servers(current)
                info.metadata = subscription_metadata(current.metadata)
                local config = policy()
                if config then
                    for key, value in pairs(routing_choice(current, config)) do info[key] = value end
                end
            elseif result.hasSavedSubscription then
                info.snapshot = previous.primarySnapshot or previous.generation
                info.servers = json.array({ json.object({ id = previous.serverId, name = previous.serverName }) })
                info.savedOnly = true
                info.metadata = subscription_metadata(previous.metadata)
            end
            result.subscription = info
        end
        return result
    end

    local function cleanup(dir, operation, remove_guard)
        -- Keep the proxy alive if removing our capture cannot be confirmed.
        if operation.captureArmed and not capture.stop(operation.scope, dir) then return nil end
        if operation.serviceArmed and not service.stop(dir) then return nil end
        if remove_guard and not guard.stop(operation.scope, dir) then return nil end
        return platform.remove(journal_path)
    end

    local function disconnect(dir, operation, previous)
        if operation and pending(operation, previous) then return nil, "operation_pending" end
        local storage_failure
        if previous and previous.resume then
            -- Cancel future boots even if power is lost before the runtime cleanup finishes.
            previous.resume = false
            local written, reason = save(settings_path, previous, true)
            if not written and reason ~= "not_synced" then return nil, "storage_error" end
            storage_failure = not written
        end
        if operation then
            operation.stopping = true
            operation.startedAt = platform.uptime()
            if not save(journal_path, operation) then return nil, "storage_error" end
            if not cleanup(dir, operation, true) then
                operation.startedAt = 0
                save(journal_path, operation)
                return nil, "disconnect_failed"
            end
        elseif not guard.stop(saved_scope(previous), dir) then
            return nil, "disconnect_failed"
        end
        if storage_failure then return nil, "storage_error" end
        return status(dir, nil, previous)
    end

    local function remove_subscription(dir, operation, previous)
        local config, policy_error = policy()
        if not config then return nil, policy_error end
        if config.binding and operation then return nil, "subscription_busy" end
        if operation or (previous and previous.resume) then
            if not previous or not previous.resume or previous.activeSource ~= "reserve"
                or (operation and not stable(operation, previous)) then return nil, "subscription_busy" end
        else
            local state, err = guard.inspect(saved_scope(previous), dir)
            if not state then return nil, err end
            if state ~= "absent" then return nil, "subscription_busy" end
        end
        if config.binding then
            config.value.routing, config.value.routingSubscription = nil, nil
            local written, write_error = write_policy(config)
            if not written then return nil, write_error end
        end
        if platform.lstat(cache_path) and not platform.remove(cache_path) then return nil, "storage_error" end
        if platform.lstat(refresh_path) and not platform.remove(refresh_path) then return nil, "storage_error" end
        if previous and previous.url then
            if previous.reserve then
                previous.url, previous.sourceHost, previous.link = nil, nil, nil
                previous.serverId, previous.serverName, previous.primarySnapshot = nil, nil, nil
                previous.failover, previous.metadata = nil, nil
                if not save(settings_path, previous, true) then return nil, "storage_error" end
            elseif not platform.remove(settings_path, true) then
                return nil, "storage_error"
            else
                previous = nil
            end
        end
        return status(dir, operation, previous)
    end

    local function reserve_action(dir, action, params, operation, previous)
        local reserve = previous and previous.reserve
        if operation and operation.activeSource == "reserve" then return nil, "reserve_busy" end
        if previous and previous.activeSource == "reserve" then
            if previous.resume then return nil, "reserve_busy" end
            local state, err = guard.inspect(saved_scope(previous), dir)
            if not state then return nil, err end
            if state ~= "absent" then return nil, "reserve_busy" end
        end
        if operation and pending(operation, previous) then return nil, "operation_pending" end

        local adding = action == "save_reserve"
        if params.snapshot ~= (reserve and reserve.id) or (not reserve and not adding) then return nil, "stale_snapshot" end
        if action == "save_reserve_routing" then
            local profile, err
            if params.routingLink ~= nil then
                if not platform.xray_check_allowed() then return nil, "memory_pressure" end
                profile, err = routing.import_happ(params.routingLink, dir, service.validate_routing)
                if not profile then return nil, err end
            end
            reserve.routing = profile
            if not save(settings_path, previous, true) then return nil, "storage_error" end
        elseif adding then
            local parsed, err = subscription.parse_reserve(params.name, params.link)
            if not parsed then return nil, err end
            local id = platform.random_hex(16)
            if not id or not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
            parsed.id = "reserve-" .. id
            if reserve and parsed.link == reserve.link then parsed.routing = reserve.routing end
            previous = previous or {}
            previous.reserve = json.object(parsed)
            if not save(settings_path, previous, true) then return nil, "storage_error" end
        elseif previous.url then
            previous.reserve, previous.activeSource = nil, nil
            if not save(settings_path, previous, true) then return nil, "storage_error" end
        elseif not platform.remove(settings_path, true) then
            return nil, "storage_error"
        else
            previous = nil
        end
        return status(dir, operation, previous)
    end

    local function save_failover(dir, params, operation, previous)
        local old = previous and previous.failover
        if params.revision ~= (old and old.revision) then return nil, "stale_snapshot" end
        if params.enabled == "0" and not old then return status(dir, operation, previous) end
        if not previous or not previous.url then return nil, "failover_unavailable" end
        if operation and pending(operation, previous) then return nil, "operation_pending" end

        local members, auto_return
        if params.enabled == "0" then
            members, auto_return = old.servers, old.autoReturn
        elseif params.enabled == "1" and type(params.servers) == "string"
            and (params.autoReturn == "0" or params.autoReturn == "1") then
            local manual, automatic, err = snapshots(previous)
            if err then return nil, err end
            local current = automatic or manual
            if not current or current.snapshot ~= params.snapshot or current.url ~= previous.url
                or current.sourceHost ~= previous.sourceHost then return nil, "stale_snapshot" end
            local config, policy_error = policy()
            if not config then return nil, policy_error end
            local allowed, denied = subscription.permitted(previous.url, config.hosts, previous.sourceHost)
            if not allowed then return nil, denied end
            local by_id, used_ids, used_links = {}, {}, {}
            for _, entry in ipairs(current.servers) do by_id[entry.id] = entry end
            local reserve = previous.reserve
            if reserve then by_id[reserve.id] = reserve end
            members, auto_return = json.array(), params.autoReturn == "1"
            for id in params.servers:gmatch("%S+") do
                local entry = by_id[id]
                if #members >= failover_limit or not entry or used_ids[id] or used_links[entry.link] then
                    return nil, "failover_invalid"
                end
                local member = { id = id, name = entry.name, available = true }
                if entry == reserve then member.source = "reserve" else member.link = entry.link end
                members[#members + 1] = json.object(member)
                used_ids[id], used_links[entry.link] = true, true
            end
            if #members < 2 then return nil, "failover_invalid" end
        else
            return nil, "failover_invalid"
        end
        local revision = platform.random_hex(16)
        if not revision then return nil, "storage_error" end
        previous.failover = json.object({ revision = revision, enabled = params.enabled == "1",
            autoReturn = auto_return, servers = members })
        if not valid_failover(previous.failover) then return nil, "failover_invalid" end
        if not save(settings_path, previous, true) then return nil, "storage_error" end
        return status(dir, operation, previous)
    end

    local function healthy(response)
        return response and response.result == "response" and response.httpCode >= 200 and response.httpCode < 300
    end

    local function head_on_tunnel(port, password, url, dir, confirm_alternate)
        local response, err = probe.head(port, service.control_user, password, url, dir)
        if not response or healthy(response) or not confirm_alternate then return response, err end
        local alternate = url == alternate_probe_url and "https://www.gstatic.com/generate_204" or alternate_probe_url
        return probe.head(port, service.control_user, password, alternate, dir)
    end

    local function prepare(dir, config, server, precheck, outbound)
        local routes, err, asset_dir
        local profile = server.routing or config.routing
        if profile then
            routes, err, asset_dir = routing.configure(profile, dir)
            if not routes then return nil, err end
        end
        if not outbound then
            outbound, err = probe.outbound(dir, server.link, config.value.visionUdp443)
            if not outbound then return nil, err end
        end
        if precheck then
            local response, check_error = probe.check(outbound, config.probe_url)
            if not healthy(response) then
                return nil, check_error == "memory_pressure" and check_error or "check_failed"
            end
        end
        return service.stage(dir, outbound, routes, asset_dir)
    end

    local function connect(dir, config, server, previous, restore_generation, replacement, confirm_alternate)
        if not config.capture then return nil, "capture_not_configured" end
        if not service.available() then return nil, "dependency_missing" end
        if not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
        local capture_state, capture_error = capture.inspect(config.capture, dir)
        if not capture_state or capture_error then return nil, capture_error end
        if capture_state ~= "absent" or not service.can_start(dir) then return nil, "capture_conflict" end
        local guarded, guard_error = guard.inspect(config.capture, dir)
        if not guarded then return nil, guard_error end
        if guarded ~= (restore_generation and "active" or "absent") then return nil, "guard_conflict" end
        local candidate, validation_error = replacement
        if not candidate then
            candidate, validation_error = prepare(dir, config, server)
            if not candidate then return nil, validation_error end
        end
        local generation = restore_generation or platform.random_hex(16)
        if not generation then return nil, "storage_error" end
        local new_settings
        if not restore_generation or replacement then
            new_settings = {}
            for key, value in pairs(previous or {}) do new_settings[key] = value end
            new_settings.generation, new_settings.resume, new_settings.scope = generation, true, config.capture
            new_settings.activeSource = server.source
            if not server.source then
                if previous and (previous.url ~= server.url or previous.sourceHost ~= server.sourceHost) then
                    new_settings.failover = nil
                end
                local unchanged = previous and previous.url == server.url and previous.sourceHost == server.sourceHost
                    and previous.serverId == server.id and previous.link == server.link
                if unchanged then
                    new_settings.primarySnapshot = previous.primarySnapshot or previous.generation
                else
                    local snapshot = platform.random_hex(16)
                    if not snapshot then return nil, "storage_error" end
                    new_settings.primarySnapshot = "saved-" .. snapshot
                end
                new_settings.url, new_settings.sourceHost = server.url, server.sourceHost
                new_settings.serverId, new_settings.serverName, new_settings.link = server.id, server.name, server.link
                if server.metadata or not previous or previous.url ~= server.url then
                    new_settings.metadata = subscription_metadata(server.metadata)
                end
            end
        end
        local operation = {
            generation = generation, scope = config.capture, serverId = server.id, serverName = server.name,
            activeSource = server.source,
            visionUdp443 = config.value.visionUdp443,
            startedAt = platform.uptime(), serviceArmed = false, captureArmed = false, stopping = restore_generation ~= nil,
            healthPort = candidate.health_port,
        }
        if not save(journal_path, operation) then return nil, "storage_error" end

        local function arm(field)
            operation[field] = true
            operation.startedAt = platform.uptime()
            if save(journal_path, operation) then return true end
            operation[field] = false
        end

        local remove_guard
        local function apply()
            local started, start_error = service.start(dir, candidate, function() return arm("serviceArmed") end)
            if not started then return nil, start_error end
            local health = head_on_tunnel(candidate.health_port, candidate.password, config.probe_url, dir, confirm_alternate)
            if not healthy(health) then return nil, "check_failed" end
            if not restore_generation then
                remove_guard = true
                local protected, protect_error = guard.start(operation.scope, dir)
                if not protected then return nil, protect_error end
            end
            local applied, apply_error = capture.start(operation.scope, dir, function() return arm("captureArmed") end)
            if not applied then return nil, apply_error end
            if service.inspect(dir, candidate.health_port, candidate.asset_dir) ~= "ready" then return nil, "apply_failed" end
            if guard.inspect(operation.scope, dir) ~= "active" then return nil, "guard_failed" end
            local connected = connection_details({
                state = "connected", serverId = server.id, serverName = server.name,
                activeSource = server.source or "subscription",
            }, new_settings or previous)
            local storage_error
            if new_settings then
                local written, reason = save(settings_path, new_settings, true)
                -- A visible rename is already the live intent. Keep the runtime consistent with it.
                if not written and reason ~= "not_synced" then return nil, "storage_error" end
                if not written then storage_error = "storage_error" end
            end
            if restore_generation then
                operation.stopping = false
                if not save(journal_path, operation) then return connected, "rollback_failed" end
            end
            return connected, storage_error
        end

        local ok, result, failure = pcall(apply)
        if ok and result then
            if failure then return nil, failure, true end
            return result
        end
        operation.stopping = true
        if not cleanup(dir, operation, remove_guard) then
            operation.startedAt = 0
            save(journal_path, operation)
            return nil, "rollback_failed"
        end
        return nil, ok and failure or "apply_failed"
    end

    local function restore(dir, operation, previous, guard_only, rollback_config)
        local protected_scope, protect_error = protect_saved(dir, previous)
        if not protected_scope then return nil, protect_error end
        if guard_only then return { state = "restoring" } end
        if operation then
            if not operation.stopping or operation.generation ~= previous.generation then
                return status(dir, operation, previous)
            end
            if not cleanup(dir, operation) then return nil, "rollback_failed" end
        end
        local config, config_error = rollback_config, nil
        if not config then config, config_error = policy() end
        if not config then return nil, config_error end
        config.capture = protected_scope
        local server = selected_server(previous)
        if not server.source then
            local allowed, denied = subscription.permitted(server.url, config.hosts, server.sourceHost)
            if not allowed then return nil, denied end
        end
        return connect(dir, config, server, previous, previous.generation)
    end

    local function stop_under_guard(dir, scope, operation)
        local protected, protect_error = guard.start(scope, dir)
        if not protected then return nil, protect_error end
        if operation then
            operation.stopping, operation.startedAt = true, platform.uptime()
            if not save(journal_path, operation) then return nil, "storage_error" end
            if not cleanup(dir, operation) then return nil, "rollback_failed" end
        end
        return true
    end

    local function replace_server(dir, config, operation, previous, server, rollback_config, outbound)
        local scope, scope_error = saved_scope(previous)
        if not scope then return nil, scope_error end
        config.capture = scope
        local candidate, validation_error = prepare(dir, config, server, true, outbound)
        if not candidate then return nil, validation_error end
        local stopped, stop_error = stop_under_guard(dir, scope, operation)
        if not stopped then return nil, stop_error end
        local connected, err, committed = connect(dir, config, server, previous, previous.generation, candidate)
        if connected then return connected end
        if committed then return nil, err, true end
        local saved_now, saved_error = saved()
        if saved_error or not saved_now then return nil, "rollback_failed" end
        local interrupted, journal_error = journal()
        if journal_error then return nil, "rollback_failed" end
        local restored = restore(dir, interrupted, previous, false, rollback_config)
        if not restored or restored.state ~= "connected" or restored.serverId ~= selected_server(previous).id then
            return nil, "rollback_failed"
        end
        return nil, err
    end

    local function save_quic(dir, params, operation, previous)
        if params.enabled ~= "0" and params.enabled ~= "1" then return nil, "invalid_request" end
        local config, err = policy()
        if not config then return nil, err end
        local enabled = params.enabled == "1"
        if enabled == (config.value.visionUdp443 == true) then
            return settings_action(dir, "settings", {}, operation, previous)
        end
        if operation and pending(operation, previous) then return nil, "operation_pending" end

        local updated = configured_routing(config, config.routing, config.binding)
        updated.value.visionUdp443 = enabled or nil
        local applied
        if operation and previous and previous.resume then
            local server = selected_server(previous)
            local outbound, convert_error, adjustable = probe.outbound(dir, server.link, enabled)
            if not outbound then return nil, convert_error end
            if adjustable then
                applied, err = with_routing(config, updated, function()
                    return replace_server(dir, updated, operation, previous, server, config, outbound)
                end)
                if not applied then return nil, err end
                operation, err = journal()
                if err then return nil, err end
            end
        end
        if not applied then
            local written, write_error = write_policy(updated)
            if not written then return nil, write_error end
        end
        return settings_action(dir, "settings", {}, operation, previous)
    end

    local function failover_server(previous, entry, config)
        if entry.source == "reserve" then
            local reserve = previous.reserve
            if reserve and reserve.id == entry.id then
                return reserve_server(reserve)
            end
        elseif entry.available and subscription.permitted(previous.url, config.hosts, previous.sourceHost) then
            return { id = entry.id, name = entry.name, link = entry.link, url = previous.url,
                sourceHost = previous.sourceHost }
        end
    end

    local function active_health(dir, config, operation, previous)
        if not connection_ready(dir, operation, previous) then return false end
        local password = service.health_password(operation.healthPort)
        if not password then return nil, "probe_failed" end
        local response, err = head_on_tunnel(operation.healthPort, password, config.probe_url, dir, true)
        if not response then return nil, err end
        return healthy(response)
    end

    local function record_health(health, state, transition)
        if not save(failover_path, health) then return nil, "storage_error" end
        return { state = state, transition = transition }
    end

    local function record_switch(previous, server, state, transition)
        return record_health({
            generation = previous.generation, revision = previous.failover.revision,
            serverId = server.id, reason = transition,
        }, state, transition)
    end

    local function switch_after_failure(dir, config, operation, previous, selected, position, health)
        local scope, scope_error = saved_scope(previous)
        if not scope then return nil, scope_error end
        config.capture = scope
        -- Once the current tunnel has failed, release it under the LAN guard before validating a candidate.
        local stopped, stop_error = stop_under_guard(dir, scope, operation)
        if not stopped then return nil, stop_error end

        local candidates = {}
        for i, entry in ipairs(previous.failover.servers) do
            if i ~= position then
                local server = failover_server(previous, entry, config)
                if server then candidates[#candidates + 1] = { server = server, position = i } end
            end
        end
        local last = failover_server(previous, previous.failover.servers[position], config)
        if not last and (selected.source or subscription.permitted(selected.url, config.hosts, selected.sourceHost)) then
            last = selected
        end
        if last then candidates[#candidates + 1] = { server = last, position = position } end

        health.unavailable = true
        if not save(failover_path, health) then return nil, "storage_error" end
        for _, item in ipairs(candidates) do
            local server = item.server
            local candidate, err = prepare(dir, config, server)
            if candidate then
                local connected, committed
                connected, err, committed = connect(dir, config, server, previous, previous.generation, candidate, true)
                if connected then
                    local state = item.position == 1 and "monitoring" or "standby"
                    return record_switch(previous, server, state, item.position ~= position and "failure" or nil)
                end
                if committed then return nil, err end
            end
            if err ~= "check_failed" and err ~= "invalid_server" and err ~= "apply_failed"
                and err ~= "routing_check_failed" and not (server.routing and err == "routing_assets") then
                return nil, err
            end
        end
        return { state = "unavailable" }
    end

    local function failover_tick(dir, operation, previous)
        local plan = previous and previous.failover
        if not plan or not plan.enabled or not previous.resume then return { state = "idle" } end
        local selected = selected_server(previous)
        local position = failover_position(plan, selected)
        if not position then return { state = "paused" } end
        if operation and pending(operation, previous) then return nil, "operation_pending" end
        local config, err = policy()
        if not config then return nil, err end
        local reachable, probe_error = active_health(dir, config, operation, previous)
        if reachable == nil then return nil, probe_error or "probe_failed" end

        local health = failover_health(previous, selected)
        local port = operation and operation.healthPort
        if port and json.integer(health.healthPort) ~= port then
            -- A freshly started tunnel has its own health streak, even on the same server.
            health.healthPort = port
            health.failures, health.recoveries, health.unavailable = nil, nil, nil
        end
        local state = position == 1 and "monitoring" or "standby"
        if not reachable then
            health.recoveries = nil
            health.failures = math.min((json.integer(health.failures) or 0) + 1, failure_threshold)
            if health.failures >= failure_threshold then
                return switch_after_failure(dir, config, operation, previous, selected, position, health)
            end
            return record_health(health, state)
        end
        health.failures, health.unavailable = nil, nil
        local primary = position > 1 and plan.autoReturn and failover_server(previous, plan.servers[1], config)
        if not primary then
            health.recoveries = nil
            return record_health(health, state)
        end
        if not platform.xray_check_allowed() then
            health.recoveries = nil
            return record_health(health, state)
        end
        local outbound = probe.outbound(dir, primary.link, config.value.visionUdp443)
        local response = outbound and probe.check(outbound, config.probe_url)
        health.recoveries = healthy(response) and ((json.integer(health.recoveries) or 0) + 1) or nil
        if (health.recoveries or 0) < recovery_threshold then return record_health(health, state) end
        health.recoveries = nil
        if not save(failover_path, health) then return nil, "storage_error" end
        local connected, switch_error = replace_server(dir, config, operation, previous, primary)
        if not connected then return nil, switch_error end
        return record_switch(previous, primary, "monitoring", "return")
    end

    recover_routing = function(cancel_restore, failover_recovery)
        if not platform.lstat(routing_update_path) then return true end
        local transaction, err = load(routing_update_path, routing_update_limit)
        if not transaction then return nil, err or "storage_error" end
        if not json.is_object(transaction.policy)
            or (transaction.settings ~= false and not json.is_object(transaction.settings)) then
            return nil, "storage_error"
        end
        for key in pairs(transaction) do
            if key ~= "policy" and key ~= "settings" then return nil, "storage_error" end
        end
        if cancel_restore and transaction.settings ~= false then
            -- Explicit Disconnect must remain possible when the rollback server is unreachable.
            -- Persist cancellation in the undo record before cleanup, so another interruption cannot re-enable it.
            transaction.settings.resume = false
            if not save(routing_update_path, transaction, true) then return nil, "rollback_failed" end
        end
        return platform.with_workspace(function(dir)
            local operation, journal_error = journal()
            if journal_error then return nil, "rollback_failed" end
            local previous = transaction.settings ~= false and transaction.settings or nil
            local current_settings = load(settings_path, settings_limit)
            local unchanged_intent = json.equal(current_settings, previous)
            local scope = operation and operation.scope
                or (previous and previous.scope) or transaction.policy.capture or default_capture
            scope = capture.validate(scope)
            if not scope then return nil, "rollback_failed" end
            -- A durable rollback record survives process death and power loss at any subsequent write.
            if operation or (previous and previous.resume) then
                if not guard.start(scope, dir) then return nil, "rollback_failed" end
            end
            if not write_policy({ value = transaction.policy }) then return nil, "rollback_failed" end
            if previous then
                if not save(settings_path, previous, true) then return nil, "rollback_failed" end
            elseif platform.lstat(settings_path) and not platform.remove(settings_path, true) then
                return nil, "rollback_failed"
            end
            if previous and previous.resume then
                local checked, saved_error = saved()
                if saved_error or not checked then return nil, "rollback_failed" end
                local config = policy()
                if not config then return nil, "rollback_failed" end
                local profile = active_reserve_routing(checked) or config.routing
                local assets = profile and routing.asset_path(profile)
                local ready = unchanged_intent and operation and operation.serverId == selected_server(checked).id
                    and (operation.visionUdp443 == true) == (config.value.visionUdp443 == true)
                    and connection_ready(dir, operation, checked, assets)
                    and service.routing_matches(profile and profile.rules, operation.healthPort)
                if not ready then
                    if operation and not cleanup(dir, operation) then return nil, "rollback_failed" end
                    local plan = checked.failover
                    local monitored = failover_recovery and plan and plan.enabled
                        and failover_position(plan, selected_server(checked))
                    -- The old policy and boot intent are durable under the guard. The
                    -- failover worker can now recover through any member of that plan.
                    if not monitored then
                        local restored = restore(dir, nil, checked)
                        if not restored or restored.state ~= "connected" then return nil, "rollback_failed" end
                    end
                end
            else
                if operation and not cleanup(dir, operation) then return nil, "rollback_failed" end
                if not guard.stop(scope, dir) then return nil, "rollback_failed" end
            end
            if not platform.remove(routing_update_path, true) then return nil, "rollback_failed" end
            return true
        end)
    end

    local function refresh_subscription(dir, operation, previous)
        if not previous then return { state = "idle" } end
        if operation and (not previous.resume or operation.generation ~= previous.generation
            or pending(operation, previous)) then return nil, "operation_pending" end
        local restore_error
        if previous.resume and (not operation or operation.stopping) then
            local restored
            restored, restore_error = restore(dir, operation, previous)
            local journal_error
            operation, journal_error = journal()
            if journal_error or (operation and not restored) then return nil, "rollback_failed" end
        end
        if not previous.url then
            if restore_error then return nil, restore_error end
            return { state = "idle" }
        end
        local config, config_error = policy()
        if not config then return nil, config_error end
        local servers, fetch_error, offers, metadata = subscription.fetch(
            previous.url, config.hosts, previous.sourceHost, config.value.subscriptionUserAgent)
        if not servers then return nil, fetch_error end
        local selected = match_server(servers, previous, true)
        local current = refreshed(previous)
        local next_revision = math.max(revision(current), revision(cache(cache_path, previous.url))) + 1
        local reconnected, apply_error = false, nil
        local waiting_for_failover = not operation and previous.resume and previous.failover and previous.failover.enabled
            and failover_position(previous.failover, selected_server(previous))
        if selected and not previous.activeSource and not waiting_for_failover then
            local server = { id = previous.serverId, name = selected.name, link = selected.link,
                url = previous.url, sourceHost = previous.sourceHost, routingOffers = offers }
            local next_config, routing_error = subscription_routing(dir, config, server)
            if not next_config then
                apply_error = routing_error
            else
                local changed = not json.equal(config.value, next_config.value)
                local applied
                applied, apply_error = with_routing(config, next_config, function()
                    if previous.resume and (selected.link ~= previous.link or changed) then
                        reconnected = true
                        return replace_server(dir, next_config, operation, previous, server, config)
                    end
                    return { state = "updated" }
                end)
                if not applied then reconnected = false end
            end
        end
        if apply_error and (not previous.failover or platform.lstat(routing_update_path)) then return nil, apply_error end
        local value = save_subscription(refresh_path, previous.url, previous.sourceHost, servers, previous, selected,
            next_revision, current, offers, subscription_metadata(metadata))
        if not value then return nil, "storage_error" end
        if reconnected or apply_error then
            local active, read_error = saved()
            if not active then return nil, read_error or "storage_error" end
            local synced, sync_error = update_failover(active, value)
            if not synced then return nil, sync_error end
            if not remember_metadata(active, value) then return nil, "storage_error" end
            if apply_error then return nil, apply_error end
            return { state = "reconnected" }
        end
        if selected and selected.link == previous.link and selected.name ~= previous.serverName then
            previous.serverName = selected.name
            if not save(settings_path, previous, true) then return nil, "storage_error" end
        end
        local synced, sync_error = update_failover(previous, value)
        if not synced then return nil, sync_error end
        if not remember_metadata(previous, value) then return nil, "storage_error" end
        if restore_error then return nil, restore_error end
        if not selected then return { state = "retained" } end
        return { state = current and current.snapshot == value.snapshot and "unchanged" or "updated" }
    end

    local function handle(action, params)
        local recovered, recovery_error = recover_routing(action == "disconnect", action == "failover_tick")
        if not recovered then return nil, recovery_error end
        if action == "subscription" or action == "probe" then
            local config, err = policy()
            if not config then return nil, err end
            if action == "subscription" then return load_subscription(params.url, config, params.confirmHost, params.saved == "1") end
            local previous, saved_error = saved()
            if saved_error then return nil, saved_error end
            local server, select_error = select_server(params, config.hosts, previous)
            if not server then return nil, select_error end
            return platform.with_workspace(function(dir)
                local outbound, render_error = probe.outbound(dir, server.link, config.value.visionUdp443)
                if not outbound then return nil, render_error end
                local checked, check_error = probe.check(outbound, config.probe_url)
                if not checked then return nil, check_error end
                return { method = "HEAD", serverId = server.id, result = checked.result,
                    httpCode = checked.httpCode, elapsedMs = checked.elapsedMs }
            end)
        end

        local operation, journal_error = journal()
        if journal_error then return nil, journal_error end
        local previous, previous_error = saved()
        local resume = previous and previous.resume
        if action == "settings" or action == "save_capture" or action == "save_routing"
            or action == "save_subscription_user_agent" then
            return platform.with_workspace(function(dir)
                return settings_action(dir, action, params, operation, previous)
            end)
        end
        if previous_error and action ~= "disconnect" then return nil, previous_error end
        if action == "subscription_link" then
            local displayed, _, err = displayed_subscription(previous)
            if not displayed then return nil, err or "subscription_missing" end
            return { url = displayed.url }
        end
        if (action == "restore" or action == "arm_guard") and not resume then return { state = "disconnected" } end
        return platform.with_workspace(function(dir)
            if action == "status" then return status(dir, operation, previous) end
            if action == "save_quic" then return save_quic(dir, params, operation, previous) end
            if action == "save_failover" then return save_failover(dir, params, operation, previous) end
            if action == "failover_tick" then return failover_tick(dir, operation, previous) end
            if action == "disconnect" then return disconnect(dir, operation, previous) end
            if action == "remove_subscription" then return remove_subscription(dir, operation, previous) end
            if action == "save_reserve" or action == "remove_reserve" or action == "save_reserve_routing" then
                return reserve_action(dir, action, params, operation, previous)
            end
            if action == "refresh_subscription" then return refresh_subscription(dir, operation, previous) end
            if action == "restore" or action == "arm_guard" then
                return restore(dir, operation, previous, action == "arm_guard")
            end
            if action ~= "connect" then return nil, "invalid_request" end
            local switching = params.activeServer ~= nil
            if switching then
                local active = selected_server(previous)
                if not resume or not operation or not stable(operation, previous)
                    or not operation.serviceArmed or not operation.captureArmed
                    or operation.serverId ~= active.id or params.activeServer ~= active.id
                    or params.server == active.id then return nil, "connection_changed" end
            elseif operation or resume then
                return nil, "operation_pending"
            end
            local config, config_error = policy()
            if not config then return nil, config_error end
            local server, select_error = select_server(params, config.hosts, previous)
            if not server then return nil, select_error end
            local next_config, routing_error = subscription_routing(dir, config, server, params.routingSource)
            if not next_config then return nil, routing_error end
            if switching then
                if not server.source and previous.url
                    and (server.url ~= previous.url or server.sourceHost ~= previous.sourceHost) then
                    return nil, "connection_changed"
                end
                return with_routing(config, next_config, function()
                    return replace_server(dir, next_config, operation, previous, server, config)
                end)
            end
            return with_routing(config, next_config, function() return connect(dir, next_config, server, previous) end)
        end)
    end

    return {
        handle = function(action, params)
            return platform.with_lock(function() return handle(action, params) end)
        end,
    }
end
