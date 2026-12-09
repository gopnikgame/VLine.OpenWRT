return function(json, platform, core, subscription, probe, capture, service, routing, guard, device, directory)
    local store = dofile(directory .. "state.lua")(json, platform, core, subscription, capture, routing)
    local policy = dofile(directory .. "policy.lua")(json, platform, core, subscription, capture, routing, service, store)
    local catalog = dofile(directory .. "catalog.lua")(json, platform, core, subscription, store, policy)
    local providers = dofile(directory .. "providers.lua")(json, platform, core, subscription, store, catalog, routing)
    local multi = dofile(directory .. "provider_connection.lua")(json, platform, subscription, routing, service,
        device, store, policy, providers)
    local recovery_delay = 45
    local failure_threshold = 3
    local recovery_threshold = 3
    local alternate_probe_url = "https://cp.cloudflare.com/generate_204"
    local recover_routing

    local function with_routing(previous_config, config, callback, protect_selection, outer_rollback)
        local unchanged = json.equal(previous_config.value, config.value)
        if unchanged and not protect_selection then return callback() end
        if not outer_rollback then
            local recorded, record_error = store.rollback.begin(previous_config.value)
            if not recorded then return nil, record_error end
        end
        -- Candidate rules/DAT have passed the compiler and Xray before they become boot intent.
        local written, err = true, nil
        if not unchanged then written, err = store.policy.write(config.value) end
        if not written then
            if not outer_rollback and not recover_routing() then return nil, "rollback_failed" end
            return nil, err
        end
        local ok, result, failure, committed = pcall(callback)
        if not outer_rollback then
            if not ok or (not result and not committed) then
                if not recover_routing() then return nil, "rollback_failed" end
            elseif not store.rollback.remove() then
                return nil, "storage_error"
            end
        end
        if not ok then return nil, "apply_failed" end
        return result, failure
    end

    local function stable(operation, previous)
        return previous and operation.generation == previous.generation
            and operation.activeSource == previous.activeSource and not operation.stopping
            and (not operation.providerId or operation.providerId == previous.providerId)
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

    local function import_routing(dir, params)
        if not params.routingLink then return routing.import(params, dir, service.validate_routing) end
        if not platform.xray_check_allowed() then return nil, "memory_pressure" end
        if params.source == "happ" then return routing.import_happ(params.routingLink, dir, service.validate_routing) end
        if params.source ~= "incy" then return nil, "routing_invalid" end
        local link = params.routingLink:match("^%s*(.-)%s*$"):gsub("^://", "incy://")
        local kind, mode, url = link:match("^incy://([a-z]+)/([a-z]+)/(https://.+)$")
        if (kind == "routing" or kind == "autorouting") and (mode == "add" or mode == "onadd") then link = url end
        local offer = json.object({ incy = "incy://autorouting/onadd/" .. link })
        if not subscription.valid_offers(offer) then return nil, "routing_invalid" end
        local spec, err = subscription.routing_params(offer, "incy", dir)
        if not spec then return nil, err end
        return routing.import(spec, dir, service.validate_routing)
    end

    local function settings_action(dir, action, params, operation, previous)
        local locked = operation or (previous and previous.resume) or guard.inspect(nil, dir) == "conflict"
        if locked and action ~= "settings" and action ~= "save_subscription_user_agent" then return nil, "settings_busy" end
        local config, err = policy.read()
        if not config then return nil, err end
        local networks, inventory = capture.networks(dir)
        if not networks then return nil, "settings_unavailable" end

        local policy_written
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
                profile, err = import_routing(dir, params)
                if not profile then return nil, err end
            end
            local next_config = policy.with_profile(config, profile)
            if providers.exists() then
                local recorded, record_error = providers.begin_manual(previous, config)
                if not recorded then return nil, record_error end
                local written, write_error = multi.commit_transaction(previous, config, function()
                    local saved, save_error = providers.manual(profile, previous, config)
                    if not saved then return nil, save_error end
                    return store.policy.write(next_config.value)
                end, recover_routing)
                if not written then return nil, write_error end
                policy_written = true
                local collected, collect_error = multi.collect(previous, next_config)
                if not collected then return nil, collect_error end
            end
            config = next_config
        elseif action == "save_subscription_user_agent" then
            if not subscription.valid_user_agent(params.userAgent) then return nil, "invalid_user_agent" end
            config.value.subscriptionUserAgent = params.userAgent ~= subscription.default_user_agent and params.userAgent or nil
        end

        if action ~= "settings" and not policy_written then
            local written, write_error = store.policy.write(config.value)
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

    local function failover_position(plan, selected)
        if not selected then return nil end
        for index, entry in ipairs(plan.servers) do
            if entry.source == selected.source and (entry.id == selected.id
                or (entry.link and entry.link == selected.link)) then return index end
        end
    end

    local function failover_health(previous, selected)
        local state = store.health.read()
        if state and state.revision == previous.failover.revision and state.generation == previous.generation
            and state.providerId == previous.providerId and state.serverId == selected.id then return state end
        return { revision = previous.failover.revision, generation = previous.generation,
            providerId = previous.providerId, serverId = selected.id }
    end

    local function public_failover(previous)
        local plan = previous and previous.failover
        if not plan then return nil end
        local selected = catalog.selected(previous)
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
            local source = entry.source == "reserve" and available and previous.reserve or entry
            servers[i] = json.object({ id = entry.id, name = entry.name, available = available,
                details = subscription.details(source.link, source.format) })
        end
        return json.object({ revision = plan.revision, enabled = plan.enabled, autoReturn = plan.autoReturn,
            servers = servers, state = state, reason = reason })
    end

    local function pending(operation, previous)
        if stable(operation, previous) or operation.startedAt == 0 then return false end
        return platform.uptime() - operation.startedAt < recovery_delay
    end

    local function saved_scope(previous)
        if previous and previous.scope then return previous.scope end
        local config, err = policy.read()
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
        result.hasSubscription = result.hasSavedSubscription or catalog.has_cached()
        if reserve then
            result.reserve = json.object({ id = reserve.id, name = reserve.name, snapshot = reserve.id,
                details = subscription.details(reserve.link, reserve.format), hasRouting = reserve.routing and true or nil })
        end
        result.failover = public_failover(previous)
        return result
    end

    local function status(dir, operation, previous)
        local result = connection_details({ state = "disconnected" }, previous)
        local selected = catalog.selected(previous)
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
            local config, err = policy.read()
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
        if selected and selected.id == result.serverId then
            result.serverDetails = subscription.details(selected.link, selected.format)
        end
        if result.failover and result.failover.state == "unavailable" and result.state ~= "disconnected" then
            result.state = "degraded"
        end
        if providers.exists() then
            local config, err = policy.read()
            if not config then return nil, err end
            local decorated, provider_error = multi.decorate(result, previous, config)
            if not decorated then return nil, provider_error end
            if result.savedProviderId then
                result.subscription, err = providers.view(result.savedProviderId, previous, config)
                if err then return nil, err end
            end
        else
            result.subscription = catalog.info(previous)
            local id = providers.legacy_saved_id(previous)
            if id then
                result.savedProviderId = id
                if result.failover then result.failover.providerId = id end
                if previous.resume and previous.activeSource ~= "reserve" then result.activeProviderId = id end
            end
        end
        return result
    end

    local function cleanup(dir, operation, remove_guard)
        -- Keep the proxy alive if removing our capture cannot be confirmed.
        if operation.captureArmed and not capture.stop(operation.scope, dir) then return nil end
        if operation.serviceArmed and not service.stop(dir) then return nil end
        if remove_guard and not guard.stop(operation.scope, dir) then return nil end
        return store.operation.remove()
    end

    local function disconnect(dir, operation, previous)
        if operation and pending(operation, previous) then return nil, "operation_pending" end
        local storage_failure
        if previous and previous.resume then
            -- Cancel future boots even if power is lost before the runtime cleanup finishes.
            previous.resume = false
            local written, reason = store.settings.write(previous)
            if not written and reason ~= "not_synced" then return nil, "storage_error" end
            storage_failure = not written
        end
        if operation then
            operation.stopping = true
            operation.startedAt = platform.uptime()
            if not store.operation.write(operation) then return nil, "storage_error" end
            if not cleanup(dir, operation, true) then
                operation.startedAt = 0
                store.operation.write(operation)
                return nil, "disconnect_failed"
            end
        elseif not guard.stop(saved_scope(previous), dir) then
            return nil, "disconnect_failed"
        end
        if storage_failure then return nil, "storage_error" end
        return status(dir, nil, previous)
    end

    local function remove_subscription(dir, operation, previous)
        local config, policy_error = policy.read()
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
            local written, write_error = store.policy.write(config.value)
            if not written then return nil, write_error end
        end
        local cleared, clear_error = catalog.clear()
        if not cleared then return nil, clear_error end
        if previous and previous.url then
            if previous.reserve then
                previous.url, previous.sourceHost, previous.link = nil, nil, nil
                previous.serverId, previous.serverName, previous.primarySnapshot, previous.serverFormat = nil, nil, nil, nil
                previous.failover, previous.metadata = nil, nil
                if not store.settings.write(previous) then return nil, "storage_error" end
            elseif not store.settings.remove() then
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
            if not store.settings.write(previous) then return nil, "storage_error" end
        elseif adding then
            local parsed, err = subscription.parse_reserve(params.name, params.link)
            if not parsed then return nil, err end
            local id = platform.random_hex(16)
            if not id or not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
            parsed.id = "reserve-" .. id
            if reserve and parsed.link == reserve.link then parsed.routing = reserve.routing end
            previous = previous or {}
            previous.reserve = json.object(parsed)
            if not store.settings.write(previous) then return nil, "storage_error" end
        elseif previous.url then
            previous.reserve, previous.activeSource = nil, nil
            if not store.settings.write(previous) then return nil, "storage_error" end
        elseif not store.settings.remove() then
            return nil, "storage_error"
        else
            previous = nil
        end
        return status(dir, operation, previous)
    end

    local function save_failover(dir, params, operation, previous)
        local config, config_error = policy.read()
        if not config then return nil, config_error end
        local owner = providers.exists() and multi.active_id(previous, config)
        if params.providerId and params.providerId ~= owner then return nil, "stale_snapshot" end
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
            local current, err
            if owner then current, err = providers.current(owner, previous, config)
            else current, err = catalog.current(previous) end
            if err then return nil, err end
            if not current or current.snapshot ~= params.snapshot or current.url ~= previous.url
                or current.sourceHost ~= previous.sourceHost then return nil, "stale_snapshot" end
            local config, policy_error = policy.read()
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
                if #members >= store.failover_limit or not entry or used_ids[id] or used_links[entry.link] then
                    return nil, "failover_invalid"
                end
                local member = { id = id, name = entry.name, available = true }
                if entry == reserve then member.source = "reserve" else member.link, member.format = entry.link, entry.format end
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
        if not store.valid_failover(previous.failover) then return nil, "failover_invalid" end
        if not store.settings.write(previous) then return nil, "storage_error" end
        if owner then
            local saved, save_error = providers.set_plan(owner, previous.failover, previous, config)
            if not saved then return nil, save_error end
        end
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
            multi.apply_selection(new_settings, config)
            if not server.source then
                if previous and (previous.url ~= server.url or previous.sourceHost ~= server.sourceHost) then
                    new_settings.failover = nil
                end
                if server.providerId and (not previous or previous.providerId ~= server.providerId
                    or previous.url ~= server.url or previous.sourceHost ~= server.sourceHost) then
                    local plan, plan_error = providers.plan(server.providerId, previous, config)
                    if plan_error then return nil, plan_error end
                    new_settings.failover = plan
                end
                new_settings.providerId = server.providerId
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
                new_settings.serverFormat = server.format
                new_settings.serverId, new_settings.serverName, new_settings.link = server.id, server.name, server.link
                if server.metadata or not previous or previous.url ~= server.url then
                    new_settings.metadata = catalog.metadata(server.metadata)
                end
            end
        end
        local operation = {
            generation = generation, scope = config.capture, serverId = server.id, serverName = server.name,
            activeSource = server.source,
            providerId = server.providerId or (server.source and previous and previous.providerId) or nil,
            visionUdp443 = config.value.visionUdp443,
            startedAt = platform.uptime(), serviceArmed = false, captureArmed = false, stopping = restore_generation ~= nil,
            healthPort = candidate.health_port,
        }
        if not store.operation.write(operation) then return nil, "storage_error" end

        local function arm(field)
            operation[field] = true
            operation.startedAt = platform.uptime()
            if store.operation.write(operation) then return true end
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
                serverDetails = subscription.details(server.link, server.format),
                activeSource = server.source or "subscription",
            }, new_settings or previous)
            local storage_error
            if new_settings then
                local written, reason = store.settings.write(new_settings)
                -- A visible rename is already the live intent. Keep the runtime consistent with it.
                if not written and reason ~= "not_synced" then return nil, "storage_error" end
                if not written then storage_error = "storage_error" end
            end
            if restore_generation then
                operation.stopping = false
                if not store.operation.write(operation) then return connected, "rollback_failed" end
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
            store.operation.write(operation)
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
        if not config then config, config_error = policy.read() end
        if not config then return nil, config_error end
        config.capture = protected_scope
        local server = catalog.selected(previous)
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
            if not store.operation.write(operation) then return nil, "storage_error" end
            if not cleanup(dir, operation) then return nil, "rollback_failed" end
        end
        return true
    end

    local function replace_server(dir, config, operation, previous, server, rollback_config, outbound, primary)
        local scope, scope_error = saved_scope(previous)
        if not scope then return nil, scope_error end
        config.capture = scope
        local candidate, validation_error = prepare(dir, config, server, true, outbound)
        if not candidate then return nil, validation_error end
        local stopped, stop_error = stop_under_guard(dir, scope, operation)
        if not stopped then return nil, stop_error end
        local connected, err, committed = connect(dir, config, server, primary or previous, previous.generation, candidate)
        if connected then return connected end
        if committed then return nil, err, true end
        local saved_now, saved_error = store.settings.read()
        if saved_error or not saved_now then return nil, "rollback_failed" end
        local interrupted, journal_error = store.operation.read()
        if journal_error then return nil, "rollback_failed" end
        local restored = restore(dir, interrupted, previous, false, rollback_config)
        if not restored or restored.state ~= "connected" or restored.serverId ~= catalog.selected(previous).id then
            return nil, "rollback_failed"
        end
        return nil, err
    end

    local function save_quic(dir, params, operation, previous)
        if params.enabled ~= "0" and params.enabled ~= "1" then return nil, "invalid_request" end
        local config, err = policy.read()
        if not config then return nil, err end
        local enabled = params.enabled == "1"
        if enabled == (config.value.visionUdp443 == true) then
            return settings_action(dir, "settings", {}, operation, previous)
        end
        if operation and pending(operation, previous) then return nil, "operation_pending" end

        local updated = policy.with_profile(config, config.routing, config.binding)
        updated.value.visionUdp443 = enabled or nil
        local applied
        if operation and previous and previous.resume then
            local server = catalog.selected(previous)
            local outbound, convert_error, adjustable = probe.outbound(dir, server.link, enabled)
            if not outbound then return nil, convert_error end
            if adjustable then
                applied, err = with_routing(config, updated, function()
                    return replace_server(dir, updated, operation, previous, server, config, outbound)
                end)
                if not applied then return nil, err end
                operation, err = store.operation.read()
                if err then return nil, err end
            end
        end
        if not applied then
            local written, write_error = store.policy.write(updated.value)
            if not written then return nil, write_error end
        end
        return settings_action(dir, "settings", {}, operation, previous)
    end

    local function failover_server(previous, entry, config)
        if entry.source == "reserve" then
            local reserve = previous.reserve
            if reserve and reserve.id == entry.id then
                return catalog.reserve(reserve)
            end
        elseif entry.available and subscription.permitted(previous.url, config.hosts, previous.sourceHost) then
            return { id = entry.id, name = entry.name, link = entry.link, format = entry.format, url = previous.url,
                sourceHost = previous.sourceHost, providerId = previous.providerId }
        end
    end

    local function tunnel_health(dir, config, port)
        local password = service.health_password(port)
        if not password then return nil, "probe_failed" end
        local response, err = head_on_tunnel(port, password, config.probe_url, dir, true)
        if not response then return nil, err end
        return healthy(response)
    end

    local function record_health(health, state, transition)
        if not store.health.write(health) then return nil, "storage_error" end
        return { state = state, transition = transition }
    end

    local function record_switch(previous, server, state, transition)
        return record_health({
            generation = previous.generation, revision = previous.failover.revision,
            serverId = server.id, providerId = previous.providerId, reason = transition,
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
        if not store.health.write(health) then return nil, "storage_error" end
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
                and err ~= "routing_check_failed" and err ~= "routing_assets" and err ~= "timeout" then
                return nil, err
            end
        end
        return { state = "unavailable" }
    end

    local function failover_tick(dir, operation, previous)
        local plan = previous and previous.failover
        if not plan or not plan.enabled or not previous.resume then return { state = "idle" } end
        local selected = catalog.selected(previous)
        local position = failover_position(plan, selected)
        if not position then return { state = "paused" } end
        if operation and pending(operation, previous) then return nil, "operation_pending" end
        local config, err = policy.read()
        if not config then return nil, err end
        local reachable, probe_error = false, nil
        if connection_ready(dir, operation, previous) then
            reachable, probe_error = tunnel_health(dir, config, operation.healthPort)
        end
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
        if not store.health.write(health) then return nil, "storage_error" end
        local connected, switch_error = replace_server(dir, config, operation, previous, primary)
        if not connected then return nil, switch_error end
        return record_switch(previous, primary, "monitoring", "return")
    end

    recover_routing = function(cancel_restore, failover_recovery)
        if not store.rollback.exists() then return true end
        local transaction, err = store.rollback.read()
        if not transaction then return nil, err end
        if cancel_restore and transaction.settings ~= false then
            -- Explicit Disconnect must remain possible when the rollback server is unreachable.
            -- Persist cancellation in the undo record before cleanup, so another interruption cannot re-enable it.
            transaction.settings.resume = false
            if not store.rollback.write(transaction) then return nil, "rollback_failed" end
        end
        return platform.with_workspace(function(dir)
            local operation, journal_error = store.operation.read()
            if journal_error then return nil, "rollback_failed" end
            local previous = transaction.settings ~= false and transaction.settings or nil
            local current_settings = store.settings.read_raw()
            local unchanged_intent = json.equal(current_settings, previous)
            local scope = operation and operation.scope
                or (previous and previous.scope) or transaction.policy.capture or policy.default_capture
            scope = capture.validate(scope)
            if not scope then return nil, "rollback_failed" end
            -- A durable rollback record survives process death and power loss at any subsequent write.
            if operation or (previous and previous.resume) then
                if not guard.start(scope, dir) then return nil, "rollback_failed" end
            end
            if transaction.providers and not providers.restore_registry(transaction.providers) then return nil, "rollback_failed" end
            if not store.policy.write(transaction.policy) then return nil, "rollback_failed" end
            if previous then
                if not store.settings.write(previous) then return nil, "rollback_failed" end
            elseif store.settings.exists() and not store.settings.remove() then
                return nil, "rollback_failed"
            end
            if previous and previous.resume then
                local checked, saved_error = store.settings.read()
                if saved_error or not checked then return nil, "rollback_failed" end
                local config = policy.read()
                if not config then return nil, "rollback_failed" end
                local profile = active_reserve_routing(checked) or config.routing
                local assets = profile and routing.asset_path(profile)
                local ready = unchanged_intent and operation and operation.serverId == catalog.selected(checked).id
                    and (operation.visionUdp443 == true) == (config.value.visionUdp443 == true)
                    and connection_ready(dir, operation, checked, assets)
                    and service.routing_matches(profile and profile.rules, operation.healthPort)
                if ready then ready = tunnel_health(dir, config, operation.healthPort) end
                if not ready then
                    if operation and not cleanup(dir, operation) then return nil, "rollback_failed" end
                    local plan = checked.failover
                    local monitored = failover_recovery and plan and plan.enabled
                        and failover_position(plan, catalog.selected(checked))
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
            if not store.rollback.remove() then return nil, "rollback_failed" end
            if providers.exists() then
                local config, config_error = policy.read()
                if not config then return nil, config_error end
                if transaction.providers and not providers.sweep(previous, config) then return nil, "storage_error" end
                local retained, gc_error = multi.collect(previous, config)
                if not retained then return nil, gc_error end
            end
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
            operation, journal_error = store.operation.read()
            if journal_error or (operation and not restored) then return nil, "rollback_failed" end
        end
        if not previous.url then
            if restore_error then return nil, restore_error end
            return { state = "idle" }
        end
        local config, config_error = policy.read()
        if not config then return nil, config_error end
        local refresh, fetch_error = catalog.fetch_refresh(previous, config)
        if not refresh then return nil, fetch_error end
        local selected = refresh.selected
        local reconnected, apply_error = false, nil
        local waiting_for_failover = not operation and previous.resume and previous.failover and previous.failover.enabled
            and failover_position(previous.failover, catalog.selected(previous))
        if selected and not previous.activeSource and not waiting_for_failover then
            local server = { id = previous.serverId, name = selected.name, link = selected.link, format = selected.format,
                url = previous.url, sourceHost = previous.sourceHost, routingOffers = refresh.offers }
            local next_config, routing_error = policy.for_server(dir, config, server)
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
        if apply_error and (not previous.failover or store.rollback.exists()) then return nil, apply_error end
        local value = catalog.save_refresh(previous, refresh)
        if not value then return nil, "storage_error" end
        if reconnected or apply_error then
            local active, read_error = store.settings.read()
            if not active then return nil, read_error or "storage_error" end
            local synced, sync_error = catalog.sync(active, value)
            if not synced then return nil, sync_error end
            if apply_error then return nil, apply_error end
            return { state = "reconnected" }
        end
        if selected and selected.link == previous.link
            and (selected.name ~= previous.serverName or selected.format ~= previous.serverFormat) then
            previous.serverName, previous.serverFormat = selected.name, selected.format
            if not store.settings.write(previous) then return nil, "storage_error" end
        end
        local synced, sync_error = catalog.sync(previous, value)
        if not synced then return nil, sync_error end
        if restore_error then return nil, restore_error end
        if not selected then return { state = "retained" } end
        return { state = refresh.current and refresh.current.snapshot == value.snapshot and "unchanged" or "updated" }
    end

    local function select_server(params, config, previous)
        if params.providerId then
            return providers.select(params.providerId, params.snapshot, params.server, config, previous)
        end
        if not providers.exists() then return catalog.select(params, config.hosts, previous) end
        if previous and previous.reserve and previous.reserve.id == params.server and params.server == params.snapshot then
            return catalog.reserve(previous.reserve)
        end
        -- An older client only sends a snapshot and server. Resolve both inside one
        -- current provider catalog; a retired URL's singleton cache cannot select a server.
        local index, err = providers.ensure(previous, config)
        if not index then return nil, err end
        local saved = previous and previous.url and params.snapshot == (previous.primarySnapshot or previous.generation)
            and multi.active_id(previous, config)
        local owner
        for _, row in ipairs(index.providers) do
            if row.snapshot == params.snapshot or row.id == saved then
                if owner then return nil, "stale_snapshot" end
                owner = row.id
            end
        end
        if not owner then return nil, "stale_snapshot" end
        return providers.select(owner, params.snapshot, params.server, config, previous)
    end

    local function apply_refresh(dir, view, refreshed_id, previous, config, replacing)
        if not previous or not previous.url then return "updated" end
        local id = replacing and replacing.id or multi.active_id(previous, config)
        if not id then return "updated" end
        refreshed_id = refreshed_id or view.providerId or view.id
        local choice = replacing and replacing.choice or multi.saved_choice(previous, config)
        local owner = choice.mode == "own" and id or (choice.mode == "provider" and choice.providerId)
        if id ~= refreshed_id and owner ~= refreshed_id then return "updated" end
        local operation, read_error = store.operation.read()
        if read_error then return nil, read_error end
        if operation and pending(operation, previous) then return nil, "operation_pending" end
        local selected = { providerId = id, id = previous.serverId, name = previous.serverName,
            format = previous.serverFormat, link = previous.link, url = previous.url, sourceHost = previous.sourceHost }
        local found
        if id == refreshed_id then
            local selection_error
            found, selection_error = providers.select(id, view.snapshot, previous.serverId, config, previous)
            if not found and selection_error ~= "stale_snapshot" then return nil, selection_error end
            if found then selected = found end
        end
        local next_config = config
        if owner == refreshed_id or (replacing and id == refreshed_id and choice.mode == "none") then
            local source = choice.source or config.routing and config.routing.source
            local offered
            for _, format in ipairs(view.routingSources or {}) do if format == source then offered = true end end
            if source and (not offered or view.profileErrors and view.profileErrors[source]) then
                if replacing then return nil, (view.profileErrors or {})[source] or "routing_choice_required" end
                if not found then return "retained" end
            else
                local next_error
                next_config, next_error = multi.configure(id, choice, previous, config)
                if not next_config then return nil, next_error end
            end
        end
        local changed_rules = not json.equal(config.routing, next_config.routing)
        local changed_policy = not json.equal(config.value, next_config.value)
        local changed_server = found and found.link ~= previous.link
        local changed_url = found and (found.url ~= previous.url or found.sourceHost ~= previous.sourceHost)
        local standalone = previous.activeSource == "reserve"
        local waiting = not operation and previous.resume and previous.failover and previous.failover.enabled
            and failover_position(previous.failover, catalog.selected(previous))
        if waiting then
            if replacing then return nil, "operation_pending" end
            return "retained"
        end
        local reconfigure = previous.resume and ((not standalone and changed_server)
            or (changed_rules and not active_reserve_routing(previous)))
        local changed_metadata = found and (found.name ~= previous.serverName or found.format ~= previous.serverFormat)
        if not changed_policy and not changed_server and not changed_url and not changed_metadata then
            return id == refreshed_id and not found and "retained" or "unchanged"
        end
        local updated = json.decode(json.encode(previous))
        updated.providerId = id
        if found then
            updated.serverName, updated.serverFormat, updated.link = found.name, found.format, found.link
            updated.url, updated.sourceHost = found.url, found.sourceHost
            if changed_url then
                local plan, plan_error = providers.plan(id, previous, config)
                if plan_error then return nil, plan_error end
                updated.failover, updated.metadata = plan, catalog.metadata(found.metadata)
            end
        end
        multi.apply_selection(updated, next_config)
        local outcome, err = with_routing(config, next_config, function()
            if reconfigure then
                local target = standalone and catalog.reserve(previous.reserve) or selected
                return replace_server(dir, next_config, operation, previous, target, config, nil, standalone and updated)
            end
            if not json.equal(updated, previous) and not store.settings.write(updated) then return nil, "storage_error" end
            return { state = "updated" }
        end, changed_server or changed_url or changed_policy, replacing)
        if not outcome then return nil, err end
        local committed, saved_error = store.settings.read()
        if saved_error then return nil, saved_error end
        local saved, remember_error = multi.remember(committed, next_config)
        if not saved then return nil, remember_error end
        return reconfigure and "reconnected" or "updated"
    end

    local function provider_action(dir, action, params, operation, previous)
        local config, err = policy.read()
        if not config then return nil, err end
        local id = params.providerId
        if action == "providers" then
            if previous and previous.providerId then
                local saved, save_error = multi.remember(previous, config)
                if not saved then return nil, save_error end
            end
            local list, list_error = providers.list(previous, config)
            if not list then return nil, list_error end
            return multi.decorate(list, previous, config, list)
        elseif action == "provider_link" then
            return providers.link(id, previous, config)
        elseif action == "provider_rename" then
            return providers.rename(id, params.name, previous, config)
        elseif action == "provider_routing" then
            if (operation or previous and previous.resume) and id == multi.active_id(previous, config) then
                return nil, "settings_busy"
            end
            local requested = multi.request_choice(params)
            if not requested then return nil, "invalid_request" end
            local resolved, choice_error = providers.choose(id, requested, previous, config)
            if not resolved then return nil, choice_error end
            if previous and not previous.resume and id == multi.active_id(previous, config) then
                local updated_config, config_error = multi.configure(id, resolved.choice, previous, config)
                if not updated_config then return nil, config_error end
                local updated = json.decode(json.encode(previous))
                updated.providerId = id
                multi.apply_selection(updated, updated_config)
                local applied, apply_error = with_routing(config, updated_config, function()
                    return store.settings.write(updated)
                end, true)
                if not applied then return nil, apply_error or "storage_error" end
                previous, config = updated, updated_config
            end
            local saved, save_error = providers.set_choice(id, resolved.choice, previous, config)
            if not saved then return nil, save_error end
            local cleaned, clean_error = multi.collect(previous, config)
            if not cleaned then return nil, clean_error end
            return providers.view(id, previous, config)
        elseif action ~= "provider_remove" then
            return nil, "invalid_request"
        end

        local allowed, remove_error = providers.can_remove(id, previous, config)
        if not allowed or allowed.blocked then return allowed, remove_error end
        if previous and id == multi.active_id(previous, config) then
            if operation or previous.resume then return nil, "subscription_busy" end
            if guard.inspect(saved_scope(previous), dir) ~= "absent" then return nil, "subscription_busy" end
            local detached = previous.reserve and json.object({ reserve = previous.reserve, generation = previous.generation,
                activeSource = previous.activeSource, resume = false, scope = previous.scope }) or nil
            local next_config = config.binding and policy.with_profile(config, nil, nil) or config
            local removed, detach_error = with_routing(config, next_config, function()
                if detached then return store.settings.write(detached) end
                return store.settings.remove()
            end, true)
            if not removed then return nil, detach_error or "storage_error" end
            previous, config = detached, next_config
        end
        local response, delete_error = providers.remove(id, previous, config)
        if not response or response.blocked then return response, delete_error end
        local cleaned, clean_error = multi.collect(previous, config)
        if not cleaned then return nil, clean_error end
        return response
    end

    local function handle(action, params)
        local recovered, recovery_error = recover_routing(action == "disconnect", action == "failover_tick")
        if not recovered then return nil, recovery_error end
        if action == "subscription" or action == "probe" then
            local config, err = policy.read()
            if not config then return nil, err end
            if action == "subscription" then
                if providers.exists() then return nil, "operation_pending" end
                return catalog.load(params.url, config, params.confirmHost, params.saved == "1")
            end
            local previous, saved_error = store.settings.read()
            if saved_error then return nil, saved_error end
            local server, select_error = select_server(params, config, previous)
            if not server then return nil, select_error end
            return platform.with_workspace(function(dir)
                local outbound, render_error = probe.outbound(dir, server.link, config.value.visionUdp443)
                if not outbound then return nil, render_error end
                local checked, check_error = probe.check(outbound, config.probe_url)
                if not checked then return nil, check_error end
                return { method = "HEAD", serverId = server.id, providerId = server.providerId, result = checked.result,
                    httpCode = checked.httpCode, elapsedMs = checked.elapsedMs }
            end)
        end

        local operation, journal_error = store.operation.read()
        if journal_error then return nil, journal_error end
        local previous, previous_error = store.settings.read()
        local resume = previous and previous.resume
        if action == "settings" or action == "save_capture" or action == "save_routing"
            or action == "save_subscription_user_agent" then
            return platform.with_workspace(function(dir)
                return settings_action(dir, action, params, operation, previous)
            end)
        end
        if previous_error and action ~= "disconnect" then return nil, previous_error end
        if action == "subscription_link" then
            if providers.exists() then
                local config, config_error = policy.read()
                if not config then return nil, config_error end
                local id, id_error = multi.legacy_id(previous, config)
                if not id then return nil, id_error end
                return providers.link(id, previous, config)
            end
            local displayed, _, err = catalog.displayed(previous)
            if not displayed then return nil, err or "subscription_missing" end
            return { url = displayed.url }
        end
        if (action == "restore" or action == "arm_guard") and not resume then return { state = "disconnected" } end
        return platform.with_workspace(function(dir)
            if action == "providers" or action:match("^provider_") then
                return provider_action(dir, action, params, operation, previous)
            end
            if action == "status" then return status(dir, operation, previous) end
            if action == "save_quic" then return save_quic(dir, params, operation, previous) end
            if action == "save_failover" then return save_failover(dir, params, operation, previous) end
            if action == "failover_tick" then return failover_tick(dir, operation, previous) end
            if action == "disconnect" then return disconnect(dir, operation, previous) end
            if action == "remove_subscription" then
                if not providers.exists() then return remove_subscription(dir, operation, previous) end
                local config, policy_error = policy.read()
                if not config then return nil, policy_error end
                local id, id_error = multi.legacy_id(previous, config)
                if not id then return nil, id_error end
                local changed, remove_error = provider_action(dir, "provider_remove", { providerId = id }, operation, previous)
                if not changed or changed.blocked then return nil, remove_error or "subscription_busy" end
                local saved, saved_error = store.settings.read()
                if saved_error then return nil, saved_error end
                return status(dir, operation, saved)
            end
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
                local active = catalog.selected(previous)
                if not resume or not operation or not stable(operation, previous)
                    or not operation.serviceArmed or not operation.captureArmed
                    or operation.serverId ~= active.id or params.activeServer ~= active.id then return nil, "connection_changed" end
                if params.activeProviderId or params.providerId then
                    local active_config, config_error = policy.read()
                    if not active_config then return nil, config_error end
                    local active_id = not active.source and multi.active_id(previous, active_config) or nil
                    if params.activeProviderId ~= active_id then return nil, "connection_changed" end
                    if params.server == active.id and params.providerId == active_id
                        and not params.routingMode and not params.routingSource then return nil, "connection_changed" end
                elseif params.server == active.id then return nil, "connection_changed" end
            elseif operation or resume then
                return nil, "operation_pending"
            end
            local config, config_error = policy.read()
            if not config then return nil, config_error end
            local server, select_error = select_server(params, config, previous)
            if not server then return nil, select_error end
            local next_config, routing_error
            if server.providerId then
                local requested = multi.request_choice(params)
                if not requested and previous and previous.providerId == server.providerId and previous.routingMode then
                    requested = multi.saved_choice(previous, config)
                end
                next_config, routing_error = multi.configure(server.providerId, requested, previous, config)
            else
                next_config, routing_error = policy.for_server(dir, config, server, params.routingSource)
            end
            if not next_config then return nil, routing_error end
            if server.providerId and previous and previous.providerId and previous.resume then
                local saved, save_error = multi.remember(previous, config)
                if not saved then return nil, save_error end
            end
            if switching then
                if not params.providerId and not server.source and previous.url
                    and (server.url ~= previous.url or server.sourceHost ~= previous.sourceHost) then
                    return nil, "connection_changed"
                end
            end
            local result, apply_error = with_routing(config, next_config, function()
                if switching then return replace_server(dir, next_config, operation, previous, server, config) end
                return connect(dir, next_config, server, previous)
            end, server.providerId ~= nil)
            if not result or not providers.exists() then return result, apply_error end
            local committed, read_error = store.settings.read()
            if read_error then return nil, read_error end
            local saved, save_error = multi.remember(committed, next_config)
            if not saved then return nil, save_error end
            local cleaned, clean_error = multi.collect(committed, next_config)
            if not cleaned then return nil, clean_error end
            return multi.decorate(result, committed, next_config)
        end)
    end

    return {
        handle = function(action, params)
            if action == "provider_add" or action == "provider_refresh" or action == "provider_replace"
                or action == "provider_view" or ((action == "refresh_subscription" or action == "subscription") and providers.exists()) then
                return multi.download(action, params, recover_routing, apply_refresh)
            end
            return platform.with_lock(function() return handle(action, params) end)
        end,
    }
end
