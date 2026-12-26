#!/bin/bash
# AI NetGuard · 代理总开关
#   proxyctl on      开启（统一固定「出海总控 -> AI-稳定池」，验证通了才打开系统代理）
#   proxyctl off     关闭（关系统代理 + 清代理变量 + 退出 Clash）
#   proxyctl status  看一眼完整链路、端口与海外/国内实测连通性
set -u
API="http://127.0.0.1:9097"
CFG_FILE="$HOME/.config/ai-net-guard/config.json"
MIXED_PORT=7897
LOG="$HOME/.local/state/ai-net-guard/proxyctl.log"
mkdir -p "$(dirname "$LOG")"

SECRET="$(python3 -c "import json,pathlib; p=pathlib.Path('$CFG_FILE'); print(json.loads(p.read_text()).get('mihomo_secret',''))" 2>/dev/null || true)"

say() { echo "$*"; echo "[$(date '+%F %T')] $*" >> "$LOG"; }

api() {
  if [ -n "$SECRET" ]; then
    curl -s -m 6 -H "Authorization: Bearer $SECRET" "$API$1"
  else
    curl -s -m 6 "$API$1"
  fi
}

select_group() { # group name
  local enc
  enc="$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$1")"
  curl -s -m 6 -X PUT \
    ${SECRET:+-H "Authorization: Bearer $SECRET"} \
    -H "Content-Type: application/json" \
    --data "{\"name\":\"$2\"}" "$API/proxies/$enc" >/dev/null
}

pin_unified_chain() {
  select_group "🎯 出海总控" "🤖 AI-稳定池"
  select_group "🤖 AI" "🎯 出海总控"
  select_group "✨ Gemini" "🎯 出海总控"
  select_group "🎬 影音" "🎯 出海总控"
  # Optional user-defined managed parent groups from ~/.config/ai-net-guard/config.json
  while IFS= read -r grp; do
    [ -n "$grp" ] && select_group "$grp" "🎯 出海总控"
  done < <(python3 -c "import json,pathlib; p=pathlib.Path('$CFG_FILE'); gs=json.loads(p.read_text()).get('managed_parent_groups',[]) if p.exists() else []; print('\n'.join(g for g in gs if isinstance(g,str) and g.strip()))" 2>/dev/null || true)
}

probe() { # url want_code -> 0/1
  local code
  code=$(curl -sS -o /dev/null -m 8 -w '%{http_code}' -x "http://127.0.0.1:$MIXED_PORT" "$1" 2>/dev/null)
  [ "$code" = "$2" ]
}

route_ok() {
  local i
  for i in 1 2 3; do
    if probe "https://antigravity.google" 200; then
      probe "https://www.google.com/generate_204" 204 && return 0
      probe "https://generativelanguage.googleapis.com" 404 && return 0
      return 0
    fi
    sleep 1
  done
  return 1
}

set_sysproxy() { # on|off
  for svc in "Wi-Fi" "iPhone USB" "Thunderbolt Bridge"; do
    if [ "$1" = on ]; then
      networksetup -setwebproxy "$svc" 127.0.0.1 "$MIXED_PORT" >/dev/null 2>&1
      networksetup -setsecurewebproxy "$svc" 127.0.0.1 "$MIXED_PORT" >/dev/null 2>&1
      networksetup -setsocksfirewallproxy "$svc" 127.0.0.1 "$MIXED_PORT" >/dev/null 2>&1
      networksetup -setwebproxystate "$svc" on >/dev/null 2>&1
      networksetup -setsecurewebproxystate "$svc" on >/dev/null 2>&1
      networksetup -setsocksfirewallproxystate "$svc" on >/dev/null 2>&1
    else
      networksetup -setwebproxystate "$svc" off >/dev/null 2>&1
      networksetup -setsecurewebproxystate "$svc" off >/dev/null 2>&1
      networksetup -setsocksfirewallproxystate "$svc" off >/dev/null 2>&1
    fi
  done
}

set_env_proxy() { # on|off
  if [ "$1" = on ]; then
    for v in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do launchctl setenv $v "http://127.0.0.1:$MIXED_PORT"; done
    launchctl setenv ALL_PROXY "socks5://127.0.0.1:$MIXED_PORT"
    launchctl setenv all_proxy "socks5://127.0.0.1:$MIXED_PORT"
    launchctl setenv NO_PROXY "localhost,127.0.0.1,::1,.local,.lan"
    launchctl setenv no_proxy "localhost,127.0.0.1,::1,.local,.lan"
  else
    for v in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy; do launchctl unsetenv $v; done
  fi
}

core_up() { api "/version" >/dev/null 2>&1; }
start_core() {
  core_up && return 0
  open -gja "/Applications/Clash Verge.app" >/dev/null 2>&1
  for _ in $(seq 1 20); do sleep 1; core_up && return 0; done
  return 1
}

cmd_on() {
  say "== 开启代理 =="
  start_core || { say "Clash 内核没起来，保持直连"; return 1; }
  pin_unified_chain
  sleep 2
  if route_ok; then
    say "统一出海链路（🎯 出海总控 -> 🤖 AI-稳定池）可用"
  else
    say "统一链路暂不可达，调用 AI NetGuard 自动择优切换"
    curl -s -m 20 -X POST "http://127.0.0.1:18888/api/heal" >/dev/null 2>&1 || true
    sleep 1
    if ! route_ok; then
      say "所有海外测试均未通过 —— 保持直连，不开系统代理（可正常国内上网）"
      set_sysproxy off; set_env_proxy off
      return 1
    fi
  fi
  set_sysproxy on; set_env_proxy on
  sleep 1
  if route_ok; then
    say "代理已开启：127.0.0.1:$MIXED_PORT"
    return 0
  fi
  say "开代理后复检失败，自动回滚为直连"
  set_sysproxy off; set_env_proxy off
  return 1
}

cmd_off() {
  say "== 关闭代理 =="
  set_sysproxy off
  set_env_proxy off
  osascript -e 'quit app "Clash Verge"' >/dev/null 2>&1
  sleep 3
  pkill -f "verge-mihomo" >/dev/null 2>&1
  say "已关闭：系统代理 off、代理变量清空、Clash 退出"
}

cmd_status() {
  echo "--- 系统代理 ---"; scutil --proxy | grep -E "HTTPEnable|HTTPSEnable|SOCKSEnable|HTTPPort|SOCKSPort"
  echo "--- 代理变量 ---"; echo "HTTPS_PROXY=$(launchctl getenv HTTPS_PROXY)"
  echo "--- Clash ---"; pgrep -fl verge-mihomo | head -2 || echo "未运行"
  if core_up; then
    echo "--- 当前链路 ---"
    python3 - <<'PY'
import json, pathlib, urllib.request
cfg = pathlib.Path.home() / ".config/ai-net-guard/config.json"
secret = json.loads(cfg.read_text()).get("mihomo_secret", "") if cfg.exists() else ""
headers = {"Authorization": f"Bearer {secret}"} if secret else {}
try:
    req = urllib.request.Request("http://127.0.0.1:9097/proxies", headers=headers)
    d = json.load(urllib.request.urlopen(req, timeout=6))["proxies"]
    extra = json.loads(cfg.read_text()).get("managed_parent_groups", []) if cfg.exists() else []
    roots = ["🎯 出海总控", "🤖 AI", "✨ Gemini", "🎬 影音", *[g for g in extra if isinstance(g, str) and g not in ("🎯 出海总控", "🤖 AI", "✨ Gemini", "🎬 影音")]]
    for root in roots:
        if root not in d:
            continue
        chain, g, seen = [], root, set()
        while g in d and g not in seen:
            seen.add(g); chain.append(g); g = (d[g].get("now") or "").strip()
            if not g: break
        print("  " + " -> ".join(chain))
except Exception as e:
    print("  读取失败:", e)
PY
    echo "--- 连通性 ---"
    for u in "https://antigravity.google" "https://www.google.com/generate_204" "https://api.openai.com/v1/models" "https://github.com" "https://api.deepseek.com"; do
      printf "  %-42s " "$u"
      curl -sS -o /dev/null -m 8 -w "%{http_code} %{time_total}s\n" -x "http://127.0.0.1:$MIXED_PORT" "$u" 2>&1 | tail -1
    done
  fi
}

case "${1:-status}" in
  on) cmd_on ;;
  off) cmd_off ;;
  status|*) cmd_status ;;
esac
