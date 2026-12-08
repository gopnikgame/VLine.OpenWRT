return function(json, platform, subscription, routing, service, device, store, policy, providers)
    local function active_id(previous, config)
        if previous and previous.url then
            return previous.providerId or providers.by_url(previous.url, previous, config)
        end
    end

    local function saved_choice(previous, config)
        if previous.routingMode then
            local managed = previous.routingMode == "own" or previous.routingMode == "provider"
            return { mode = previous.routingMode, providerId = managed and previous.routingProviderId or nil,
                source = managed and previous.routingSource or nil }
        end
        if config.binding then
            if config.binding.source == "none" then return { mode = "none" } end
            local owner = providers.by_url(config.binding.url, previous, config)
            return { mode = owner == active_id(previous, config) and "own" or "provider",
                providerId = owner, source = config.binding.source }
        end
        if config.routing and not config.routing.fromSubscription then return { mode = "manual" } end
        return { mode = "own", source = config.routing and config.routing.source }
    end

    local function legacy_id(previous, config)
        local id = active_id(previous, config)
        if id then return id end
        local list, err = providers.list(previous, config)
        if not list then return nil, err end
        if #list.providers == 1 then return list.providers[1].id end
        return nil, "subscription_missing"
    end

    local function request_choice(params)
        local mode, source = params.routingMode, params.routingSource
        if not mode and source then mode = source == "none" and "none" or "own" end
        if mode or params.routingProviderId then
            return { mode = mode, providerId = params.routingProviderId, source = source ~= "none" and source or nil }
        end
    end

    local function configure(id, request, previous, config)
        local resolved, err = providers.choose(id, request, previous, config)
        if not resolved then return nil, err end
        local choice = resolved.choice
        local owner = resolved.ownerId or (choice.mode == "provider" and choice.providerId)
            or (choice.mode == "own" and id) or nil
        local binding
        if choice.mode ~= "manual" then
            local link, link_error = providers.link(owner or id, previous, config)
            if not link then return nil, link_error end
            binding = json.object({ url = link.url, source = resolved.profile and resolved.profile.source or "none" })
        end
        local next_config = policy.with_profile(config, resolved.profile, binding)
        next_config.selection = { mode = choice.mode, providerId = owner, revision = resolved.revision,
            verifiedAt = resolved.verifiedAt, source = resolved.profile and resolved.profile.source or nil }
        return next_config
    end

    local function remember(previous, config)
        if not previous or not previous.providerId or not previous.routingMode then return true end
        local owner, owner_error = providers.by_url(previous.url, previous, config)
        if owner_error then return nil, owner_error end
        if owner ~= previous.providerId then return true end
        local choice = saved_choice(previous, config)
        local server = { id = previous.serverId, link = previous.link, name = previous.serverName,
            format = previous.serverFormat, url = previous.url, sourceHost = previous.sourceHost }
        if previous.failover then
            local saved, err = providers.set_plan(previous.providerId, previous.failover, previous, config)
            if not saved then return nil, err end
        end
        return providers.remember(previous.providerId, server, choice, previous, config)
    end

    local function apply_selection(settings, config)
        local selection = config.selection
        if selection then
            settings.routingMode, settings.routingSource = selection.mode, selection.source
            settings.routingProviderId, settings.routingRevision = selection.providerId, selection.revision
            settings.routingVerifiedAt = selection.verifiedAt
        end
    end

    local function decorate(result, previous, config, list)
        if not providers.exists() then return result end
        local err
        if not list then list, err = providers.list(previous, config) end
        if not list then return nil, err end
        result.hasManualRouting = list.hasManualRouting
        result.hasSubscription = result.hasSubscription or #list.providers > 0
        result.hasSavedSubscription = result.hasSavedSubscription or #list.providers > 0
        result.savedProviderId = active_id(previous, config)
        if result.failover then result.failover.providerId = result.savedProviderId end
        if not previous or not previous.resume then return result end
        local id, choice = active_id(previous, config), saved_choice(previous, config)
        if previous.activeSource ~= "reserve" then result.activeProviderId = id end
        if previous.activeSource == "reserve" and previous.reserve and previous.reserve.routing then
            result.routingMode, result.routingSource = "reserve", previous.reserve.routing.source
        else
            result.routingMode, result.routingSource = choice.mode, previous.routingSource
                or (config.routing and config.routing.source) or choice.source
            result.routingProviderId = choice.mode == "own" and id or choice.providerId
            result.routingRevision = previous.routingRevision
            result.rulesVerifiedAt = previous.routingVerifiedAt
        end
        for _, item in ipairs(list.providers) do
            local provider_id = item.id or item.providerId
            if provider_id == result.activeProviderId then result.providerName = item.name end
            if provider_id == result.routingProviderId then result.routingProviderName = item.name end
        end
        return result
    end

    local function stage_profiles(dir, data)
        data.profiles, data.profileErrors = {}, {}
        for _, source in ipairs({ "happ", "incy" }) do
            if data.offers and data.offers[source] then
                local profile, err
                if platform.xray_check_allowed() then
                    local params
                    params, err = subscription.routing_params(data.offers, source, dir)
                    if params then profile, err = routing.stage(params, dir, service.validate_routing) end
                else
                    err = "memory_pressure"
                end
                data.profiles[source], data.profileErrors[source] = profile, err
            end
        end
    end

    local function collect(previous, config)
        if not routing.collect or not providers.exists() then return true end
        local retained, err = providers.dat_refs(previous, config)
        if not retained then return nil, err end
        local function keep(profile)
            local geo = profile and profile.geo
            if geo and geo.managed then retained[geo.geoip .. "-" .. geo.geosite] = true end
        end
        keep(config.routing)
        keep(previous and previous.reserve and previous.reserve.routing)
        if store.rollback.exists() then
            local undo, undo_error = store.rollback.read()
            if not undo then return nil, undo_error end
            keep(undo.policy.routing)
            keep(undo.settings and undo.settings.reserve and undo.settings.reserve.routing)
        end
        return routing.collect(retained)
    end

    local function context(recover)
        local ok, err = recover()
        if not ok then return nil, err end
        local config, policy_error = policy.read()
        if not config then return nil, policy_error end
        local previous, saved_error = store.settings.read()
        if saved_error then return nil, saved_error end
        return { config = config, previous = previous }
    end

    local function commit_transaction(previous, config, update, recover)
        local undo, undo_error = store.rollback.read()
        if not undo then return nil, undo_error end
        local ok, result, detail = pcall(update)
        if not ok or not result then
            local recovered, err = recover()
            if not recovered then return nil, err end
            return nil, ok and detail or "apply_failed"
        end
        if not store.rollback.remove() then
            -- A directory sync can fail after unlink. Reinstate the undo before retrying recovery.
            if not store.rollback.exists() and not store.rollback.write(undo) then return nil, "rollback_failed" end
            if not recover() then return nil, "rollback_failed" end
            return nil, "storage_error"
        end
        local swept, err = providers.sweep(previous, config)
        if not swept then return nil, err end
        return result, detail
    end

    local function publish_download(dir, ticket, data, previous, config, action, apply, recover)
        local replacing
        if ticket.replacement and previous and previous.url then
            -- Resolve legacy links before publishing the new URL. A replacement can own
            -- either the saved server or the effective rules for a different server.
            local id = active_id(previous, config)
            local choice = saved_choice(previous, config)
            if id == ticket.id or (choice.mode == "provider" and choice.providerId == ticket.id) then
                local recorded, err = providers.begin_replace(ticket, previous, config)
                if not recorded then return nil, err end
                replacing = { id = id, choice = choice }
            end
        end
        local function update()
            local view, err = providers.commit(ticket, data, previous, config)
            if not view then return nil, err end
            if action == "provider_view" or action == "subscription" then return view, "updated" end
            local outcome, apply_error = apply(dir, view, ticket.id, previous, config, replacing)
            if not outcome then return nil, apply_error end
            return view, outcome
        end
        if not replacing then return update() end
        return commit_transaction(previous, config, update, recover)
    end

    local function download(action, params, recover, apply)
        local scheduled = action == "refresh_subscription"
        local prepared, prepare_error = platform.with_lock(function()
            local current, err = context(recover)
            if not current then return nil, err end
            local previous, config = current.previous, current.config
            if action == "subscription" then
                local id, lookup_error
                if params.saved == "1" then
                    id, lookup_error = legacy_id(previous, config)
                    if not id then return nil, lookup_error end
                else
                    id, lookup_error = providers.by_url(params.url, previous, config)
                    if lookup_error then return nil, lookup_error end
                    if not id then
                        local list, list_error = providers.list(previous, config)
                        if not list then return nil, list_error end
                        if #list.providers > 0 then return nil, "provider_missing" end
                    end
                end
                params = { providerId = id, url = params.url, confirmHost = params.confirmHost }
            elseif action == "provider_view" then
                local view, view_error = providers.view(params.providerId, previous, config)
                if not view then return nil, view_error end
                if view.cached ~= false then return { reply = view } end
                current.fallback = view
            elseif scheduled then
                local next_provider, next_error = providers.next_due(previous, config)
                if next_error then return nil, next_error end
                if not next_provider or not next_provider.providerId then
                    return { reply = { state = "idle", nextPollSeconds = next_provider and next_provider.retryAfter or 60 } }
                end
                params = { providerId = next_provider.providerId }
            end
            local ticket, ticket_error = providers.begin(params, config, previous)
            if not ticket then return nil, ticket_error end
            -- Create a new device identity under the same lock as the settings API.
            if not device.get() then return nil, "hwid_unavailable" end
            current.ticket = ticket
            return current
        end)
        if not prepared then return nil, prepare_error end
        if prepared.reply then return prepared.reply end

        return platform.with_provider_download(function()
            return platform.with_workspace(function(dir)
                local data, fetch_error = providers.fetch(prepared.ticket, prepared.config)
                if data then stage_profiles(dir, data) end
                return platform.with_lock(function()
                    local state, err = context(recover)
                    if not state then return nil, err end
                    local config, previous = state.config, state.previous
                    if not data then
                        local recorded, record_error = providers.failed(prepared.ticket, fetch_error)
                        if not recorded then return nil, record_error end
                        if prepared.fallback then
                            local view, view_error = providers.view(params.providerId, previous, config)
                            if not view then return nil, view_error end
                            view.lastError = fetch_error
                            return view
                        end
                        if scheduled then return { state = "retained", nextPollSeconds = 60 } end
                        return nil, fetch_error
                    end
                    if config.value.subscriptionUserAgent ~= prepared.config.value.subscriptionUserAgent
                        or not json.equal(config.value.subscriptionHosts, prepared.config.value.subscriptionHosts) then
                        return nil, "stale_snapshot"
                    end
                    for _, profile in pairs(data.profiles) do
                        local stored, store_error = routing.commit_staged(dir, profile)
                        if not stored then
                            collect(previous, config)
                            return nil, store_error or "storage_error"
                        end
                    end
                    local view, outcome = publish_download(dir, prepared.ticket, data, previous, config, action, apply, recover)
                    if not view then
                        collect(previous, config)
                        return nil, outcome
                    end
                    local after, read_error = store.settings.read()
                    if read_error then return nil, read_error end
                    local effective, effective_error = policy.read()
                    if not effective then return nil, effective_error end
                    local cleaned, clean_error = collect(after, effective)
                    if not cleaned then return nil, clean_error end
                    if scheduled then return { state = outcome, nextPollSeconds = 60 } end
                    view.refreshState = outcome
                    return view
                end)
            end)
        end)
    end

    return {
        active_id = active_id, legacy_id = legacy_id, saved_choice = saved_choice, request_choice = request_choice, configure = configure,
        apply_selection = apply_selection, decorate = decorate, remember = remember, download = download,
        collect = collect, commit_transaction = commit_transaction,
    }
end
