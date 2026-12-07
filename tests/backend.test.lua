local directory = "/modules/"
local loaded, locks, workspaces = {}, 0, 0
local platform = {
    with_lock = function(fn)
        locks = locks + 1
        return fn()
    end,
    with_workspace = function(fn)
        workspaces = workspaces + 1
        return fn("/work")
    end,
}
local params = {}
local function load_module(path)
    local name = assert(path:match("^/modules/([a-z_]+)%.lua$"))
    loaded[name] = (loaded[name] or 0) + 1
    if name == "platform" then return platform end
    if name == "dns" then
        return function()
            return { handle = function(dir, action, supplied)
                assert(dir == "/work" and supplied == params)
                return action, "dns-return"
            end }
        end
    end
    if name == "connection" then
        return function()
            return { handle = function(action, supplied)
                assert(supplied == params)
                return action, "connection-return"
            end }
        end
    end
    return function() return {} end
end
local factory = assert(loadfile("luci/runtime/backend.lua"))
setfenv(factory, setmetatable({ dofile = load_module }, { __index = _G }))
local backend, actual_platform = factory()(directory, {}, {})
assert(actual_platform == platform and loaded.platform == 1 and next(loaded, "platform") == nil)
for _, action in ipairs({ "dns_settings", "check_dns", "apply_dns" }) do
    local result, reason = backend.handle(action, params)
    assert(result == action and reason == "dns-return")
end
assert(locks == 3 and workspaces == 3)
for name, count in pairs(loaded) do
    assert(count == 1 and (name == "platform" or name == "dns_profiles" or name == "dns"))
end
for _, action in ipairs({ "status", "refresh_subscription" }) do
    local result, reason = backend.handle(action, params)
    assert(result == action and reason == "connection-return")
end
assert(loaded.connection == 1 and loaded.guard == 1 and loaded.service == 1)
for _, count in pairs(loaded) do assert(count == 1) end
