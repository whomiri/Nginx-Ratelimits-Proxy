local _M = {}
local CACHE_THRESHOLD = 0.001

function _M.throttle(ngx, cache_key, rule)
    if not rule or not rule.limit or not rule.window then
        ngx.log(ngx.ERR, "Invalid rate limit rule for memcached")
        return false
    end

    local host = os.getenv("CACHE_HOST")
    local port = tonumber(os.getenv("CACHE_PORT") or "")
    if not host or host == "" or not port then
        ngx.log(ngx.ERR, "Failed to use cache provider, please set both CACHE_HOST and CACHE_PORT")
        return false
    end

    local cache = ngx.shared.global_throttle_cache
    local ok_mod, global_throttle = pcall(require, "resty.global_throttle")
    if not ok_mod or not global_throttle then
        ngx.log(ngx.ERR, "Failed to load resty.global_throttle")
        return false
    end

    local throttle = global_throttle.new("local", rule.limit, rule.window, {
        provider = "memcached",
        host = host,
        port = port,
        connect_timeout = 50,
        max_idle_timeout = 50,
        pool_size = 50
    })

    local _, desired_delay, err = throttle:process(cache_key)
    if err then
        ngx.log(ngx.ERR, "error while throttling: ", err)
    end

    if desired_delay then
        if desired_delay > CACHE_THRESHOLD and cache then
            require("util").add_to_local_cache(ngx, cache, cache_key, 1, desired_delay)
        end
        return true
    end

    return false
end

return _M
