return function(json, platform, core, subscription, capture, routing)
    local settings_limit = 128 * 1024
    local policy_limit = 128 * 1024
    local rollback_limit = policy_limit + settings_limit + 1024
    local failover_limit = 4

    local function read(path, limit)
        local info = platform.lstat(path)
        if not info then return nil end
        if info.type ~= "reg" or info.uid ~= 0 or info.modestr ~= "rw-------" then return nil, "storage_error" end
        local bytes = platform.read(path, limit)
        local ok, value = pcall(json.decode, bytes or "")
        if not ok or not json.is_object(value) then return nil, "storage_error" end
        return value
    end

    local function record(path, read_limit, durable, write_limit)
        local function write(value)
            local bytes = json.encode(json.object(value)) .. "\n"
            if write_limit and #bytes > write_limit then return nil end
            return platform.write(path, bytes, durable)
        end
        return {
            read = function() return read(path, read_limit) end,
            write = write,
            exists = function() return platform.lstat(path) ~= nil end,
            remove = function()
                if durable then return platform.remove(path, true) end
                return platform.remove(path)
            end,
        }
    end

    local function write_config(path, value, limit, size_error)
        local bytes = json.encode(value) .. "\n"
        if #bytes > limit then return nil, size_error end
        if not platform.private_dir(platform.config_dir) or not platform.write(path, bytes, true) then
            return nil, "storage_error"
        end
        return true
    end

    local root = platform.runtime_dir
    local policy_path = platform.config_dir .. "/policy.json"
    local rollback_path = platform.config_dir .. "/routing-update.json"
    local settings = record(platform.config_dir .. "/connection.json", settings_limit, true, settings_limit)
    local operation = record(root .. "/operation.json", 16384)
    local rollback = record(rollback_path, rollback_limit, true)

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

    local function saved()
        if settings.exists() and not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
        local value, err = settings.read()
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

    local function journal()
        local value, err = operation.read()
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

    local function read_policy()
        if platform.lstat(policy_path) and not platform.private_dir(platform.config_dir) then return nil, "storage_error" end
        return read(policy_path, policy_limit)
    end

    local function begin_rollback(policy)
        local previous, err = settings.read()
        if err then return nil, err end
        local value = json.object({ policy = policy, settings = previous or false })
        return write_config(rollback_path, value, rollback_limit, "storage_error")
    end

    local function read_rollback()
        local transaction, err = rollback.read()
        if not transaction then return nil, err or "storage_error" end
        if not json.is_object(transaction.policy)
            or (transaction.settings ~= false and not json.is_object(transaction.settings)) then
            return nil, "storage_error"
        end
        for key in pairs(transaction) do
            if key ~= "policy" and key ~= "settings" then return nil, "storage_error" end
        end
        return transaction
    end

    return {
        settings = { read = saved, read_raw = settings.read, write = settings.write,
            exists = settings.exists, remove = settings.remove },
        operation = { read = journal, write = operation.write, remove = operation.remove },
        rollback = { read = read_rollback, begin = begin_rollback, write = rollback.write,
            exists = rollback.exists, remove = rollback.remove },
        policy = {
            read = read_policy,
            write = function(value) return write_config(policy_path, value, policy_limit, "routing_invalid") end,
        },
        manual = record(root .. "/subscription.json", 2 * 1024 * 1024),
        automatic = record(root .. "/subscription-refresh.json", 2 * 1024 * 1024),
        health = record(root .. "/failover-health.json", 2048),
        valid_id = valid_id, valid_source = valid_source, valid_failover = valid_failover,
        failover_limit = failover_limit,
    }
end
