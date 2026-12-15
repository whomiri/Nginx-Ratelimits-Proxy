local resty_ipmatcher = require("resty.ipmatcher")

local _M = {}
local ALL_IPS_RANGE = "0.0.0.0/0"
local GLOBAL_PATH = "/"

local function extract_remote_user_from_authorization_header(header)
    if not header then
        return nil
    end

    local auth_type, credentials = header:match("^%s*(%S+)%s+(%S+)%s*$")
    if auth_type and auth_type:lower() == "basic" and credentials then
        local decoded = ngx.decode_base64(credentials)
        if decoded then
            local pos = string.find(decoded, ":", 1, true)
            return pos and string.sub(decoded, 1, pos - 1) or decoded
        end
    end

    local pos = string.find(header, ":", 1, true)
    return pos and string.sub(header, 1, pos - 1) or nil
end

function _M.matchPath(ngx, pattern, path)
    if not pattern or not path then
        return nil
    end
    return ngx.re.match(path, pattern, "jo")
end

function _M.find_path_rules(ngx, path, rules)
    if not rules then
        return nil
    end

    local patterns = {}
    for pattern in pairs(rules) do
        if pattern ~= GLOBAL_PATH then
            table.insert(patterns, pattern)
        end
    end
    table.sort(patterns)

    for _, pattern in ipairs(patterns) do
        if _M.matchPath(ngx, pattern, path) then
            return rules[pattern]
        end
    end

    return nil
end

function _M.build_cache_key(cache_key)
    local cache_prefix = os.getenv("CACHE_PREFIX") or ""
    return string.format("{%s}:ratelimits:%s", cache_prefix, cache_key)
end

local function is_trusted_proxy(ip)
    local cidrs_env = os.getenv("TRUSTED_PROXY_CIDRS")
    if not cidrs_env or cidrs_env == "" or not ip then
        return true
    end

    local cidrs = {}
    for cidr in cidrs_env:gmatch("[^,%s]+") do
        table.insert(cidrs, cidr)
    end

    if #cidrs == 0 then
        return true
    end

    local ok, matcher = pcall(resty_ipmatcher.new, cidrs)
    if not ok or not matcher then
        return false
    end

    return matcher:match(ip) and true or false
end

function _M.get_real_ip(ngx)
    local remote_ip_key = os.getenv("REMOTE_IP_KEY") or "remote_addr"
    local direct_ip = ngx.var.remote_addr

    if remote_ip_key == "http_x_forwarded_for" and ngx.var.http_x_forwarded_for then
        if not is_trusted_proxy(direct_ip) then
            return direct_ip
        end
        local first_ip = ngx.var.http_x_forwarded_for:match("^%s*([^,%s]+)")
        return first_ip or direct_ip
    end

    if remote_ip_key == "http_cf_connecting_ip" and ngx.var.http_cf_connecting_ip then
        if not is_trusted_proxy(direct_ip) then
            return direct_ip
        end
        return ngx.var.http_cf_connecting_ip
    end

    if remote_ip_key == "remote_addr" and direct_ip then
        return direct_ip
    end

    return nil
end

function _M.add_to_local_cache(ngx, cache, cache_key, value, exptime)
    if not cache or not cache_key then
        return
    end
    local ok, err = cache:safe_add(cache_key, value, exptime or 0)
    if not ok and err ~= "exists" then
        ngx.log(ngx.ERR, "failed to cache decision: ", err)
    end
end

function _M.get_remote_user(ngx)
    if ngx.var.remote_user and ngx.var.remote_user ~= "" then
        return ngx.var.remote_user
    end

    local headers = ngx.req and ngx.req.get_headers()
    if headers and headers["Authorization"] then
        return extract_remote_user_from_authorization_header(headers["Authorization"])
    end

    return nil
end

function _M.extract_ips(rate_limits)
    local rate_limit_ips = {}
    if not rate_limits then
        return rate_limit_ips
    end

    for key, value in pairs(rate_limits) do
        if key ~= ALL_IPS_RANGE then
            rate_limit_ips[key] = value
        end
    end
    return rate_limit_ips
end

function _M.set_rate_limit_headers(ngx, retry_after)
    ngx.header["X-RateLimit-Remaining"] = "0"
    if retry_after then
        ngx.header["Retry-After"] = tostring(retry_after)
    end
end

return _M
```[cite: 15]

---

### 2. Geliştirilmiş `rate_limit.lua`

```lua
local resty_ipmatcher = require("resty.ipmatcher")
local util = require("util")

local _M = {}

local ALL_IPS_RANGE = "0.0.0.0/0"
local GLOBAL_PATH = "/"

local function safe_ip_match(ip_list, ip)
    if not ip or not ip_list then
        return nil
    end
    local ok, matcher = pcall(resty_ipmatcher.new, ip_list)
    if not ok or not matcher then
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
            util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path .. ":" .. ip), 2, 60)
            return true
        end
    end

    if user and ignored_users then
        for _, ignored_user in ipairs(ignored_users) do
            if user == ignored_user then
                util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path .. ":" .. user), 2, 60)
                return true
            end
        end
    end

    if ignored_urls then
        for _, ignored_url in ipairs(ignored_urls) do
            if util.matchPath(ngx, ignored_url, request_path) then
                util.add_to_local_cache(ngx, cache, util.build_cache_key(request_path), 2, 60)
                return true
            end
        end
    end

    return false
end

local function reject_request(ngx)
    util.set_rate_limit_headers(ngx, os.getenv("RATE_LIMIT_RETRY_AFTER") or "60")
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
```[cite: 14, 15]

---

### 3. Geliştirilmiş `main.lua`

```lua
local rate_limit = require("rate_limit")
local ngx = ngx

local status, err = pcall(function()
    rate_limit.throttle(ngx, _G.rules, _G.ignored_ips, _G.ignored_users, _G.ignored_urls)
end)

if not status then
    ngx.log(ngx.ERR, "lua rate limit exception: ", err)
    local fail_mode = (os.getenv("RATE_LIMIT_FAIL_MODE") or "open"):lower()
    if fail_mode == "closed" then
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
end
```[cite: 17]

---

### 4. `nginx.conf` Üzerine Eklenen Sağlık Ucu ve Ortam Değişkenleri

`nginx.conf` içindeki `env` listesine `TRUSTED_PROXY_CIDRS`, `RATE_LIMIT_FAIL_MODE` ve `RATE_LIMIT_RETRY_AFTER` satırlarını ekleyip ana `server` bloğuna `/healthz` eklediğinde monitoring/orchestration tarafı da tamamlanır[cite: 10, 12, 13]:

```nginx
env TRUSTED_PROXY_CIDRS;
env RATE_LIMIT_FAIL_MODE;
env RATE_LIMIT_RETRY_AFTER;
