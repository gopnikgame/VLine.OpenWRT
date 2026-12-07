saved_state_inactive() {
    local state=$1 decoder=$2
    local size
    [ -e "$state" ] || { [ ! -L "$state" ]; return; }
    [ -f "$state" ] && [ ! -L "$state" ] && [ -r "$state" ] || return 1
    size=$(wc -c < "$state") || return 1
    [ "$size" -gt 0 ] && [ "$size" -le 131072 ] || return 1

    if [ -e "$decoder" ] || [ -L "$decoder" ]; then
        [ -f "$decoder" ] && [ ! -L "$decoder" ] || return 1
        # Use the installed application's strict parser, including its object and null types.
        lua - "$decoder" "$state" <<'STATE_LUA'
local ok, inactive = pcall(function()
    local json = dofile(arg[1])
    local file = assert(io.open(arg[2], "rb"))
    local data = file:read(131073) or ""
    file:close()
    if #data > 131072 then return false end
    local value = json.decode(data)
    return json.is_object(value) and (value.resume == nil or value.resume == false)
end)
os.exit(ok and inactive and 0 or 1)
STATE_LUA
        return $?
    fi

    # Restored settings can predate the Lua installation. LuCI ships ucode.
    # Use its JSON decoder and reject json-c extensions and duplicate object members.
    ucode -e '
let fs = require("fs");
let layout = function(text) {
    let fields = replace(text, /"([^"\\]|\\(["\\\/bfnrt]|u[0-9a-fA-F]{4}))*"/g, function(s) {
        let escaped = replace(s, /\\\\/g, "");
        escaped = replace(escaped, /\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}/g, "");
        if (match(escaped, /\\u[dD][89a-fA-F][0-9a-fA-F]{2}/)) return "?";
        for (let i = 0; i < length(s); i++) if (ord(s, i) < 32) return "?";
        return "@";
    });
    fields = replace(fields, /[-+.0-9a-zA-Z]+/g, function(token) {
        return match(token, /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)$/) ? "#" : "?";
    });
    return replace(fields, /[ \t\r\n]/g, "");
};
try {
    let data = fs.stdin.read(131073);
    if (!data || length(data) > 131072) exit(1);
    let value = json(data);
    if (type(value) != "object" || (exists(value, "resume") && value.resume !== false)) exit(1);
    let tokens = layout(data);
    // Only JSON delimiters may remain between string (@) and scalar (#) tokens.
    if (length(replace(tokens, /[][{}@#,:]/g, "")) || index(tokens, ",}") >= 0 || index(tokens, ",]") >= 0) exit(1);
    // Native parsing discards overwritten keys. Comparing counts also handles escaped key names.
    let canonical = layout(sprintf("%J", value));
    exit(length(split(tokens, "@:")) == length(split(canonical, "@:")) ? 0 : 1);
} catch (e) {
    exit(1);
}
' < "$state"
}
