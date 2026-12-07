return function(json, platform, core, subscription, capture, routing, service, state)
    local default_capture = json.object({ mode = "all", interface = "br-lan" })

    local function policy()
        local value, err = state.policy.read()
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

    return {
        read = policy, default_capture = default_capture,
        choices = routing_choice, for_server = subscription_routing, with_profile = configured_routing,
    }
end
