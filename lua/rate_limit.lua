local resty_ipmatcher = require("resty.ipmatcher")
local util = require("util")

local _M = {}

local ALL_IPS_RANGE = "0.0.0.0/0"
local GLOBAL_PATH = "/"
local DEFAULT_CACHE_TTL = 60

local function safe_ip_match(ip_list, ip)
    if not ip or not ip_list then
        return nil
    end

    local ok, matcher = pcall(resty_ipmatcher.new, ip_list)
    if not ok or not matcher then
        ngx.log(ngx.ERR, "failed to initialize ipmatcher")
        return nil
    end

    return matcher:match(ip)
end

function _M.apply_rate_limiting(ngx, path, key, rule)
    local provider = os.getenv("CACHE_PROVIDER") or "memcached"
    local cache_key = util.build_cache_key(path .. ":" .. key)

    if provider == "memcached" then
        return require("memcached.main").throttle(ngx, cache_key, rule)
    end

    if provider == "redis" then
        return require("redis.main").throttle(ngx, cache_key, rule)
    end

    return false
end

local function is_rate_limited(ngx, path, remote_ip, username, rules)
    if not rules then
        return false
    end

    local path_rules = util.find_path_rules(ngx, path, rules) or rules[GLOBAL_PATH]
    if not path_rules then
        return false
    end

    if remote_ip and path_rules["ips"] and path_rules["ips"][remote_ip] then
        return _M.apply_rate_limiting(ngx, path, remote_ip, path_rules["ips"][remote_ip])
    end

    if username and path_rules["users"] and path_rules["users"][username] then
        return _M.apply_rate_limiting(ngx, path, username, path_rules["users"][username])
    end

    if remote_ip and path_rules["ips"] then
        local matched_range = safe_ip_match(util.extract_ips(path_rules["ips"]), remote_ip)
        if matched_range and path_rules["ips"][matched_range] then
            return _M.apply_rate_limiting(ngx, path, remote_ip, path_rules["ips"][matched_range])
        end
    end

    if remote_ip and path_rules["ips"] and path_rules["ips"][ALL_IPS_RANGE] then
        return _M.apply_rate_limiting(ngx, path, remote_ip, path_rules["ips"][ALL_IPS_RANGE])
    end

    return false
end

local function is_ignored(ngx, ip, user, request_path, ignored_ips, ignored_users, ignored_urls)
    local cache = ngx.shared.global_throttle_cache

    if cache then
        if (ip and cache:get(util.build_cache_key(request_path .. ":" .. ip)) == 2) or
           (user and cache:get(util.build_cache_key(request_path .. ":" .. user)) == 2) or
           (cache:get(util.build_cache_key(request_path)) == 2) then
            return true
        end
    end

    if ip and ignored_ips and #ignored_ips > 0 then
        if safe_ip_match(ignored_ips, ip) then
            util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path .. ":" .. ip), 2, DEFAULT_CACHE_TTL)
            return true
        end
    end

    if user and ignored_users then
        for _, ignored_user in ipairs(ignored_users) do
            if user == ignored_user then
                util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path .. ":" .. user), 2, DEFAULT_CACHE_TTL)
                return true
            end
        end
    end

    if ignored_urls then
        for _, ignored_url in ipairs(ignored_urls) do
            if util.matchPath(ngx, ignored_url, request_path) then
                util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path), 2, DEFAULT_CACHE_TTL)
                return true
            end
        end
    end

    return false
end

local function reject_request(ngx)
    local retry_after = os.getenv("RATE_LIMIT_RETRY_AFTER") or "60"
    util.set_rate_limit_headers(ngx, retry_after)
    return ngx.exit(ngx.HTTP_TOO_MANY_REQUESTS)
end

function _M.throttle(ngx, rules, ignored_ips, ignored_users, ignored_urls)
    local remote_ip = util.get_real_ip(ngx)
    local username = util.get_remote_user(ngx)

    if not remote_ip and not username then
        return
    end

    local cache = ngx.shared.global_throttle_cache
    local request_path = ngx.var.uri

    if cache then
        if (remote_ip and cache:get(util.build_cache_key(request_path .. ":" .. remote_ip)) == 1) or
           (username and cache:get(util.build_cache_key(request_path .. ":" .. username)) == 1) then
            return reject_request(ngx)
        end
    end

    if is_ignored(ngx, remote_ip, username, request_path, ignored_ips, ignored_users, ignored_urls) then
        return
    end

    if is_rate_limited(ngx, request_path, remote_ip, username, rules) then
        return reject_request(ngx)
    end
end

return _M
