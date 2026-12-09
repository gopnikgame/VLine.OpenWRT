local http = require("luci.http")
local dispatcher = require("luci.dispatcher")

local directory = "/usr/lib/vpn-routing/"
local body_limit = 96 * 1024
local routing_link_limit = 88 * 1024
local policy_limit = 16 * 1024
local fields = { token = true, source = true, headers = true, policy = true, profile = true }

local function respond(status, body)
    http.status(status, ({
        [200] = "OK", [400] = "Bad Request", [403] = "Forbidden",
        [405] = "Method Not Allowed", [409] = "Conflict", [413] = "Content Too Large",
        [422] = "Unprocessable Content", [500] = "Internal Server Error", [504] = "Gateway Timeout",
        [502] = "Bad Gateway", [503] = "Service Unavailable",
    })[status])
    http.header("Cache-Control", "no-store")
    http.header("X-Content-Type-Options", "nosniff")
    http.prepare_content("application/json; charset=utf-8")
    http.write(body)
end

local function load_compiler()
    local json = dofile(directory .. "route_json.lua")
    return json, assert(loadfile(directory .. "route_core.lua"))(json)
end

local function compile(params)
    local loaded, json, core = pcall(load_compiler)
    if not loaded then return respond(500, '{"ok":false,"error":"internal_error"}') end
    if #params.headers > core.headers_limit or #params.profile > core.profile_limit or #params.policy > policy_limit then
        return respond(413, '{"ok":false,"error":"too_large"}')
    end
    local read_incy = params.source == "incy" and function() return params.profile end or nil
    local ok, candidate, _counts, _dat_refs, _policy, urls = pcall(function()
        local geodata = dofile(directory .. "geodata.lua")(json, nil, core)
        return core.preview(params.source, params.headers, params.policy, read_incy, nil, geodata.authorize)
    end)
    if not ok then
        if type(candidate) ~= "table" or type(candidate.message) ~= "string" then
            return respond(500, '{"ok":false,"error":"internal_error"}')
        end
        local rejected = json.encode(json.object({
            ok = false, error = "rejected", detail = candidate.message,
        }))
        respond(200, rejected)
        return
    end
    return respond(200, json.encode(json.object({
        ok = true, candidate = json.encode(candidate) .. "\n", managedGeo = urls and true or nil,
    })))
end

local function authorized_form()
    -- The LuCI dispatcher already applies admin login and the POST token gate.
    -- Keep the same requirements at the endpoint before reaching the compiler.
    local context = dispatcher.context
    if not context or context.authuser ~= "root" or type(context.authsession) ~= "string"
        or context.authsession == "" or type(context.authtoken) ~= "string" or context.authtoken == "" then
        respond(403, '{"ok":false,"error":"forbidden"}')
        return nil
    end
    if http.getenv("REQUEST_METHOD") ~= "POST" then
        http.header("Allow", "POST")
        respond(405, '{"ok":false,"error":"invalid_request"}')
        return nil
    end

    local content_type = (http.getenv("CONTENT_TYPE") or ""):match("^([^;]+)")
    local raw_length = http.getenv("CONTENT_LENGTH") or ""
    local length = raw_length:match("^%d+$") and tonumber(raw_length)
    if content_type ~= "application/x-www-form-urlencoded" or (http.getenv("QUERY_STRING") or "") ~= ""
        or not length or length < 1 then
        respond(400, '{"ok":false,"error":"invalid_request"}')
        return nil
    end
    if length > body_limit then
        respond(413, '{"ok":false,"error":"too_large"}')
        return nil
    end

    local params = http.formvalue()
    if type(params) ~= "table" or params.token ~= context.authtoken then
        respond(403, '{"ok":false,"error":"forbidden"}')
        return nil
    end
    return params
end

local function routing_form(params)
    for key in pairs(params) do
        if not fields[key] then return false end
    end
    for key in pairs(fields) do
        if type(params[key]) ~= "string" then return false end
    end
    return (params.source == "happ" and params.profile == "") or params.source == "incy"
end

local function preview()
    local params = authorized_form()
    if not params then return end
    if not routing_form(params) then return respond(400, '{"ok":false,"error":"invalid_request"}') end
    return compile(params)
end

local actions = {
    status = {},
    providers = {},
    provider_view = { providerId = 128 },
    provider_link = { providerId = 128 },
    provider_add = { name = 160, url = 8192, confirmHost = 253 },
    provider_rename = { providerId = 128, name = 160 },
    provider_remove = { providerId = 128 },
    provider_refresh = { providerId = 128 },
    provider_replace = { providerId = 128, url = 8192, confirmHost = 253 },
    provider_routing = { providerId = 128, routingMode = 12, routingProviderId = 128, routingSource = 12 },
    subscription = { url = 8192, confirmHost = 253 },
    subscription_link = {},
    remove_subscription = {},
    save_reserve = { name = 160, link = 65536, snapshot = 128 },
    remove_reserve = { snapshot = 128 },
    save_reserve_routing = { snapshot = 128, routingLink = routing_link_limit },
    save_failover = { enabled = 1, snapshot = 128, revision = 128, servers = 515, autoReturn = 1, providerId = 128 },
    connect = { server = 128, snapshot = 128, activeServer = 128, providerId = 128, activeProviderId = 128,
        routingMode = 12, routingProviderId = 128, routingSource = 12 },
    disconnect = {},
    probe = { server = 128, snapshot = 128, providerId = 128 },
    settings = {},
    save_quic = { enabled = 1 },
    save_subscription_user_agent = { userAgent = 128 },
    dns_settings = {},
    check_dns = {},
    apply_dns = { profile = 20 },
    save_capture = {
        all = { interface = 15, mode = 3 },
        selected = { interface = 15, mode = 8, sources = 640 },
        legacy = { interface = 15, sources = 640 },
    },
    save_routing = { source = 12, routingLink = routing_link_limit },
}
local failures = {
    provider_missing = 409, provider_changed = 409, provider_duplicate = 409, provider_busy = 409,
    provider_in_use = 409, provider_referenced = 409, provider_limit = 422, provider_name_invalid = 422, storage_full = 503,
    invalid_request = 400, invalid_url = 400, source_not_allowed = 400,
    hwid_limit_reached = 403,
    operation_pending = 409, stale_snapshot = 409, connection_changed = 409, capture_conflict = 409, settings_busy = 409,
    subscription_busy = 409, subscription_missing = 409, reserve_busy = 409, guard_conflict = 409, failover_unavailable = 409,
    too_large = 413,
    unsupported_subscription = 422, invalid_user_agent = 422,
    invalid_server = 422, invalid_reserve_name = 422, failover_invalid = 422,
    capture_policy = 422, policy_invalid = 422,
    routing_invalid = 422, routing_assets = 422, routing_assets_invalid = 422, routing_check_failed = 422, timeout = 504,
    routing_choice_required = 409, routing_missing = 422, routing_ambiguous = 422, routing_download = 502,
    internal_error = 500, storage_error = 500, rollback_failed = 500, disconnect_failed = 500,
    apply_failed = 502, capture_failed = 502, check_failed = 502, subscription_unavailable = 502, probe_failed = 502,
    guard_failed = 502, hwid_rejected = 502, routing_assets_download = 502,
    capture_not_configured = 503, capture_unavailable = 503, dependency_missing = 503, settings_unavailable = 503,
    hwid_unavailable = 503, memory_pressure = 503,
    dns_invalid = 422, dns_conflict = 409, dns_unavailable = 503, dns_dependency = 503,
    dns_check_failed = 502, dns_apply_failed = 502, dns_rollback_failed = 500,
}

local text_fields = {
    url = true, sources = true, address = true, name = true, link = true, servers = true, routingLink = true,
    userAgent = true,
}

local function action_form(params, action)
    local required = actions[action]
    if action == "save_capture" then
        required = required[params.mode or "legacy"]
        if not required then return false end
    elseif action == "apply_dns" and params.profile == "custom" then
        required = { profile = 20, address = 512, bootstrap = 15 }
    elseif action == "save_failover" and params.enabled == "0" then
        required = { enabled = 1, revision = 128, providerId = 128 }
    elseif action == "subscription" and params.saved == "1" then
        required = { saved = 1 }
    end
    for key in pairs(params) do
        if key ~= "token" and not required[key] then
            return false
        end
    end
    for key, limit in pairs(required) do
        local value = params[key]
        if action == "save_reserve" and key == "link" and type(value) == "string" and value:sub(1, 10) == "base64url:" then
            limit = 87400
        end
        local optional = key == "activeServer" or key == "routingSource" or key == "bootstrap" or key == "routingLink"
            or key == "confirmHost" or key == "activeProviderId" or key == "routingProviderId"
            or (key == "routingMode" and action == "connect")
            or (key == "providerId" and (action == "connect" or action == "probe" or action == "save_failover"))
            or (key == "name" and action == "provider_add")
            or (key == "snapshot" and action == "save_reserve")
            or (key == "revision" and action == "save_failover")
        local omitted = optional and value == nil
        if not omitted and (type(value) ~= "string" or value == "" or #value > limit
            or (key == "address" and value:find("[%c%s]"))
            or (key == "name" and value:find("[%c]"))
            or (key == "link" and value:find("[%z\1-\8\11\12\14-\31\127]"))
            or (key == "servers" and value:find("[^a-zA-Z0-9_.%-%s]"))
            or (not text_fields[key] and not value:match("^[a-zA-Z0-9_.%-]+$"))) then
            return false
        end
    end
    if action == "connect" or action == "provider_routing" then
        local mode, source = params.routingMode, params.routingSource
        if source and source ~= "happ" and source ~= "incy" and source ~= "none" then return false end
        if mode and mode ~= "own" and mode ~= "provider" and mode ~= "manual" and mode ~= "none" then return false end
        if (mode == "provider") ~= (params.routingProviderId ~= nil) then return false end
        if mode and not params.providerId then return false end
        if mode == "provider" and (params.routingProviderId == params.providerId or source == "none") then return false end
        if (mode == "manual" or mode == "none") and source and source ~= "none" then return false end
        if params.activeProviderId and not params.activeServer then return false end
    end
    if action == "save_routing" then
        return (params.source == "none" and params.routingLink == nil)
            or ((params.source == "happ" or params.source == "incy") and params.routingLink ~= nil)
    end
    if action == "save_quic" then return params.enabled == "0" or params.enabled == "1" end
    return true
end

local function connection(action)
    local params = authorized_form()
    if not params then return end
    local importing = action == "save_routing" and params.source ~= "none" and params.routingLink == nil
    if (importing and not routing_form(params)) or (not importing and not action_form(params, action)) then
        return respond(400, '{"ok":false,"error":"invalid_request"}')
    end

    local ok, body, reason = pcall(function()
        local json, core = load_compiler()
        -- Percent-encoded files can exceed LuCI's 100 KiB form limit. The browser uses
        -- unpadded Base64url for those transfers, so a 64 KiB file fits in the same POST.
        if action == "save_reserve" and params.link:sub(1, 10) == "base64url:" then
            local payload = params.link:sub(11)
            if not payload:match("^[A-Za-z0-9_%-]+$") then return nil, "invalid_server" end
            payload = payload:gsub("%-", "+"):gsub("_", "/") .. string.rep("=", (4 - #payload % 4) % 4)
            local valid, decoded = pcall(core.decode_base64, payload, 65536)
            if not valid then return nil, "invalid_server" end
            params.link = decoded
        end
        if importing and (#params.headers > core.headers_limit or #params.profile > core.profile_limit
            or #params.policy > policy_limit) then return nil, "too_large" end
        if params.confirmHost ~= nil then
            local host = params.confirmHost
            if type(host) ~= "string" or not core.valid_domain(host) or not host:match("%.[A-Za-z][A-Za-z0-9%-]*$") then
                return nil, "invalid_request"
            end
            params.confirmHost = host:lower()
        end
        local backend = dofile(directory .. "backend.lua")(directory, json, core)
        local value, err = backend.handle(action, params)
        if not value then return nil, err end
        value.ok = true
        return json.encode(json.object(value))
    end)
    if ok and body then return respond(200, body) end
    local error_code = ok and failures[reason] and reason or "internal_error"
    return respond(failures[error_code], '{"ok":false,"error":"' .. error_code .. '"}')
end

return {
    preview = preview,
    providers = function() return connection("providers") end,
    provider_view = function() return connection("provider_view") end,
    provider_add = function() return connection("provider_add") end,
    provider_link = function() return connection("provider_link") end,
    provider_rename = function() return connection("provider_rename") end,
    provider_remove = function() return connection("provider_remove") end,
    provider_refresh = function() return connection("provider_refresh") end,
    provider_replace = function() return connection("provider_replace") end,
    provider_routing = function() return connection("provider_routing") end,
    status = function() return connection("status") end,
    subscription = function() return connection("subscription") end,
    subscription_link = function() return connection("subscription_link") end,
    remove_subscription = function() return connection("remove_subscription") end,
    save_reserve = function() return connection("save_reserve") end,
    remove_reserve = function() return connection("remove_reserve") end,
    save_reserve_routing = function() return connection("save_reserve_routing") end,
    save_failover = function() return connection("save_failover") end,
    probe = function() return connection("probe") end,
    connect = function() return connection("connect") end,
    disconnect = function() return connection("disconnect") end,
    settings = function() return connection("settings") end,
    save_quic = function() return connection("save_quic") end,
    save_subscription_user_agent = function() return connection("save_subscription_user_agent") end,
    dns_settings = function() return connection("dns_settings") end,
    check_dns = function() return connection("check_dns") end,
    apply_dns = function() return connection("apply_dns") end,
    save_capture = function() return connection("save_capture") end,
    save_routing = function() return connection("save_routing") end,
}
