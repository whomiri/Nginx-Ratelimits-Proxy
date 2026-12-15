local rate_limit = require("rate_limit")
local ngx = ngx

local status, err = pcall(function()
    rate_limit.throttle(ngx, _G.rules, _G.ignored_ips, _G.ignored_users, _G.ignored_urls)
end)

if not status then
    ngx.log(ngx.ERR, "lua rate limit exception: ", err)

    local fail_mode = string.lower(os.getenv("RATE_LIMIT_FAIL_MODE") or "open")
    if fail_mode == "closed" then
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
end
