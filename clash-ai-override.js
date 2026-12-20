// Clash Verge Rev 全局扩展脚本（移动热点 + AI 防断连统一分流方案）
// 职责：
// 1. 清除订阅自带的环形海外 DoH DNS，统一使用国内高速 DoH + 开启 IPv6 DNS 与 TCP 长连接保活；
// 2. 自动按「非家宽 IPv6 -> IPv4 AnyTLS -> IPv4 VLESS/TCP -> 家宽 IPv6」排序构建「🤖 AI-稳定池（fallback）」与「🎯 出海总控（select）」；
// 3. 屏蔽香港/中国大陆/俄等 AI 受限节点及提示信息行，剔除热点下高丢包的 IPv4 Hysteria2 节点；
// 4. 统一接管「天机 TIANJI / 🤖 AI / ✨ Gemini / 🎬 影音」，并置顶国内直连与海外 AI/开发规则。

function main(config, profileName) {
  config["mode"] = "rule";
  config["ipv6"] = true;
  config["tcp-concurrent"] = true;
  config["unified-delay"] = true;
  config["keep-alive-idle"] = 15;
  config["keep-alive-interval"] = 15;

  // 1. 修复 DNS：国内域名优先走本机系统 DNS 与阿里云/腾讯公共 UDP DNS（避免移动热点下 DoH TLS 握手卡顿）
  const existingDns = config.dns && typeof config.dns === "object" ? config.dns : {};
  const existingFakeIpFilter = Array.isArray(existingDns["fake-ip-filter"])
    ? existingDns["fake-ip-filter"]
    : [
        "*.lan",
        "*.local",
        "*.localhost",
        "*.test",
        "localhost.ptlogin2.qq.com",
        "+.stun.*.*",
        "+.stun.*.*.*",
        "+.stun.*.*.*.*",
        "lens.l.google.com",
        "*.srv.nintendo.net",
        "+.stun.playstation.net",
        "xbox.*.*.microsoft.com",
        "*.*.xboxlive.com",
        "+.msftncsi.com",
        "+.msftconnecttest.com",
      ];

  config.dns = {
    enable: true,
    ipv6: true,
    "enhanced-mode": "redir-host",
    "use-hosts": true,
    "respect-rules": false,
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29", "system"],
    "direct-nameserver": ["system", "223.5.5.5", "119.29.29.29"],
    nameserver: ["system", "223.5.5.5", "119.29.29.29"],
    "nameserver-policy": {},
    "fake-ip-filter": existingFakeIpFilter,
  };

  // 2. 从订阅节点筛选并分层排序，构建热点优先故障转移池
  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  const INFO_REGEX =
    /剩余|流量|过期|到期|官网|网址|群|通知|维护|重置|套餐|距离|客服|返利|购买|试用|\bDIRECT\b|\bREJECT\b|\bPASS(?:-RULE)?\b/i;
  const RESTRICTED_REGEX = /香港|港|\bHK\b|Hong\s*Kong|中国|\bCN\b|澳门|\bMO\b|Macau|俄|\bRU\b|Russia/i;

  function regionRank(name) {
    if (/新加坡|狮城|\bSG\b|Singapore/i.test(name)) return 0;
    if (/东京|大阪|日本|\bJP\b|Japan/i.test(name)) return 1;
    if (/台湾|台北|\bTW\b|Taiwan/i.test(name)) return 2;
    if (/洛杉矶|圣何塞|硅谷|美国|\bUS\b|America|USA/i.test(name)) return 3;
    if (/韩国|首尔|\bKR\b|Korea/i.test(name)) return 4;
    if (/德国|法兰克福|\bDE\b|法国|巴黎|\bFR\b|英国|\bUK\b/i.test(name)) return 5;
    return 6;
  }

  function ipv6PinRank(name) {
    if (/新加坡.*01.*IPv6/i.test(name)) return 0;
    if (/东京.*10.*IPv6/i.test(name)) return 1;
    if (/台湾.*01.*IPv6/i.test(name)) return 2;
    if (/东京.*14.*IPv6/i.test(name)) return 3;
    return 4 + regionRank(name);
  }

  function isIpv6Proxy(p) {
    const name = String((p && p.name) || "");
    const server = String((p && p.server) || "");
    return /ipv6/i.test(name) || server.includes(":");
  }

  const usableProxies = proxies.filter(
    (p) => p && typeof p.name === "string" && p.name.trim().length > 0 && !INFO_REGEX.test(p.name)
  );
  const cleanProxies = usableProxies.filter((p) => !RESTRICTED_REGEX.test(p.name));

  const primaryIpv6 = [];
  const anytlsIpv4 = [];
  const vlessIpv4 = [];
  const homeIpv6 = [];

  for (const p of cleanProxies) {
    const name = p.name;
    const ptype = String(p.type || "").toLowerCase();
    const isHome = /家宽/.test(name);
    const isV6 = isIpv6Proxy(p);

    if (isV6 && !isHome) {
      primaryIpv6.push(p);
    } else if (isV6 && isHome) {
      homeIpv6.push(p);
    } else if (ptype === "anytls") {
      anytlsIpv4.push(p);
    } else if (ptype === "vless") {
      vlessIpv4.push(p);
    }
    // 非 IPv6 的 Hysteria2 在手机热点 UDP 限流下存活率极低，不放入主 AI 稳定池
  }

  primaryIpv6.sort((a, b) => ipv6PinRank(a.name) - ipv6PinRank(b.name) || a.name.localeCompare(b.name));
  anytlsIpv4.sort((a, b) => {
    const homeDiff = (/家宽/.test(a.name) ? 1 : 0) - (/家宽/.test(b.name) ? 1 : 0);
    if (homeDiff !== 0) return homeDiff;
    return regionRank(a.name) - regionRank(b.name) || a.name.localeCompare(b.name);
  });
  vlessIpv4.sort((a, b) => {
    const subA = /家宽/.test(a.name) ? 1 : /优选|备用/.test(a.name) ? 2 : 0;
    const subB = /家宽/.test(b.name) ? 1 : /优选|备用/.test(b.name) ? 2 : 0;
    if (subA !== subB) return subA - subB;
    return regionRank(a.name) - regionRank(b.name) || a.name.localeCompare(b.name);
  });
  homeIpv6.sort((a, b) => regionRank(a.name) - regionRank(b.name) || a.name.localeCompare(b.name));

  const seenNames = new Set();
  const tieredNodes = [];
  for (const bucket of [primaryIpv6, anytlsIpv4, vlessIpv4, homeIpv6]) {
    for (const p of bucket) {
      if (!seenNames.has(p.name)) {
        seenNames.add(p.name);
        tieredNodes.push(p.name);
      }
    }
  }

  if (tieredNodes.length === 0) {
    for (const p of cleanProxies.length > 0 ? cleanProxies : usableProxies) {
      if (!seenNames.has(p.name)) {
        seenNames.add(p.name);
        tieredNodes.push(p.name);
      }
    }
  }
  if (tieredNodes.length === 0) {
    tieredNodes.push("DIRECT");
  }

  // ===== 2026-12-19 三端统一实测分组（谷歌地区判定）：只让「测试通过且无家宽/无失效优选」的节点进入可用池 =====
  // 剔除：全部家宽（已下线）、⚡ 优选 🇯🇵 · 01..10（死节点）、香港/CN/MO/RU、新加坡 01（飘移 Vietnam）、备用死节点与 IPv4 Hy2。
  // <<AI_NET_GUARD_POOL_START>>
  const GEMINI_OK = [
    "🇸🇬 新加坡 · 优化 · AnyTLS",
    "🇯🇵 东京 · 15 · AnyTLS",
    "🇯🇵 东京 · 13 · AnyTLS",
    "🇯🇵 东京 · 16 · AnyTLS",
    "🇯🇵 东京 · 11 · AnyTLS",
    "🇺🇸 圣何塞 · 07 · AnyTLS",
    "🇯🇵 东京 · 14 · AnyTLS",
    "🇯🇵 东京 · 10 · AnyTLS",
    "🇯🇵 东京 · 19 · AnyTLS",
    "🇺🇸 洛杉矶 · 08 · AnyTLS",
    "🇯🇵 东京 · 15 · TCP",
    "🇯🇵 东京 · 13 · TCP",
    "🇯🇵 东京 · 16 · TCP",
    "🇯🇵 东京 · 11 · TCP",
    "🇩🇪 德国 · 01 · TCP",
    "🇺🇸 圣何塞 · 07 · TCP",
    "🇯🇵 东京 · 14 · TCP",
    "🇹🇼 台湾 · 01 · TCP",
    "🇯🇵 东京 · 10 · TCP",
    "🇯🇵 东京 · 19 · TCP",
    "🇺🇸 洛杉矶 · 08 · TCP",
  ];
  // <<AI_NET_GUARD_POOL_END>>
  const okSet = new Set(GEMINI_OK);
  const okNodes = GEMINI_OK.filter((n) => usableProxies.some((p) => p.name === n));
  const badNodes = usableProxies.map((p) => p.name).filter((n) => !okSet.has(n));
  const poolNodes = okNodes.length > 0 ? okNodes : tieredNodes;

  // 全量应急（人工直选）：包含除公告行外的全部节点，紧急情况下随时人工接管
  const emergencySeen = new Set();
  const emergencyNodes = [];
  for (const name of [...tieredNodes, ...usableProxies.map((p) => p.name)]) {
    if (!emergencySeen.has(name)) {
      emergencySeen.add(name);
      emergencyNodes.push(name);
    }
  }
  if (emergencyNodes.length === 0) emergencyNodes.push("DIRECT");

  const aiFallbackGroup = {
    name: "🤖 AI-稳定池",
    type: "select",
    proxies: poolNodes,
  };

  const mainSelectGroup = {
    name: "🎯 出海总控",
    type: "select",
    proxies: poolNodes,
  };

  const emergencyGroup = {
    name: "🛟 全量应急（人工直选）",
    type: "select",
    proxies: emergencyNodes,
  };

  const blockedGroup = {
    name: "🚫 不可用",
    type: "select",
    proxies: badNodes.length > 0 ? badNodes : ["REJECT"],
  };

  // 3. 统一接管原有顶层分组，并修复自带 http:// 测速告警
  const managedParents = new Set(["天机 TIANJI", "🤖 AI", "✨ Gemini", "🎬 影音"]);
  const customNames = new Set([mainSelectGroup.name, aiFallbackGroup.name, emergencyGroup.name, blockedGroup.name]);
  const existingGroups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const filteredGroups = existingGroups
    .filter((g) => g && g.name && !customNames.has(g.name))
    .map((g) => {
      const next = Object.assign({}, g);
      if (typeof next.url === "string" && next.url.startsWith("http://")) {
        next.url = "https://www.gstatic.com/generate_204";
      }
      if (managedParents.has(next.name) && Array.isArray(next.proxies)) {
        const rest = next.proxies.filter((item) => item !== "🎯 出海总控" && item !== "🛟 全量应急（人工直选）");
        next.proxies = ["🎯 出海总控", "🛟 全量应急（人工直选）", ...rest];
      }
      return next;
    });

  config["proxy-groups"] = [mainSelectGroup, aiFallbackGroup, emergencyGroup, ...filteredGroups, blockedGroup];

  // 4. 置顶强分流规则：三端统一（Mac / Windows / iPhone）
  const directRules = [
    "DOMAIN-SUFFIX,deepseek.com,DIRECT",
    "DOMAIN-SUFFIX,deepseek.ai,DIRECT",
    "DOMAIN-SUFFIX,moonshot.cn,DIRECT",
    "DOMAIN-SUFFIX,kimi.ai,DIRECT",
    "DOMAIN-SUFFIX,doubao.com,DIRECT",
    "DOMAIN-SUFFIX,volces.com,DIRECT",
    "DOMAIN-SUFFIX,qwen.ai,DIRECT",
    "DOMAIN-SUFFIX,dashscope.aliyuncs.com,DIRECT",
    "DOMAIN-SUFFIX,aliyuncs.com,DIRECT",
    "DOMAIN-SUFFIX,bigmodel.cn,DIRECT",
    "DOMAIN-SUFFIX,qishui.com,DIRECT",
    "DOMAIN-SUFFIX,douyin.com,DIRECT",
    "DOMAIN-SUFFIX,douyinvod.com,DIRECT",
    "DOMAIN-SUFFIX,douyinpic.com,DIRECT",
    "DOMAIN-SUFFIX,douyinstatic.com,DIRECT",
    "DOMAIN-SUFFIX,snssdk.com,DIRECT",
    "DOMAIN-SUFFIX,ctobsnssdk.com,DIRECT",
    "DOMAIN-SUFFIX,zijieapi.com,DIRECT",
    "DOMAIN-SUFFIX,pstatp.com,DIRECT",
    "DOMAIN-SUFFIX,ibytedtos.com,DIRECT",
    "DOMAIN-SUFFIX,byteimg.com,DIRECT",
    "DOMAIN-SUFFIX,bytegoofy.com,DIRECT",
    "DOMAIN-SUFFIX,bytescm.com,DIRECT",
    "DOMAIN-SUFFIX,bytednsdoc.com,DIRECT",
    "DOMAIN-SUFFIX,zjcdn.com,DIRECT",
    "DOMAIN-SUFFIX,amemv.com,DIRECT",
    "DOMAIN-SUFFIX,bytecdn.cn,DIRECT",
    "DOMAIN-SUFFIX,bytedance.com,DIRECT",
    "DOMAIN-SUFFIX,feishu.cn,DIRECT",
    "DOMAIN-SUFFIX,xiaohongshu.com,DIRECT",
    "DOMAIN-SUFFIX,xhscdn.com,DIRECT",
    "DOMAIN-SUFFIX,bilibili.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
    "DOMAIN-SUFFIX,hdslb.com,DIRECT",
    "DOMAIN-SUFFIX,zhihu.com,DIRECT",
    "DOMAIN-SUFFIX,zhimg.com,DIRECT",
    "DOMAIN-SUFFIX,taobao.com,DIRECT",
    "DOMAIN-SUFFIX,tmall.com,DIRECT",
    "DOMAIN-SUFFIX,alicdn.com,DIRECT",
    "DOMAIN-SUFFIX,alipay.com,DIRECT",
    "DOMAIN-SUFFIX,jd.com,DIRECT",
    "DOMAIN-SUFFIX,360buyimg.com,DIRECT",
    "DOMAIN-SUFFIX,weibo.com,DIRECT",
    "DOMAIN-SUFFIX,sinaimg.cn,DIRECT",
    "DOMAIN-SUFFIX,163.com,DIRECT",
    "DOMAIN-SUFFIX,126.net,DIRECT",
    "DOMAIN-SUFFIX,netease.com,DIRECT",
    "DOMAIN-SUFFIX,baidu.com,DIRECT",
    "DOMAIN-SUFFIX,bdstatic.com,DIRECT",
    "DOMAIN-SUFFIX,bcebos.com,DIRECT",
    "DOMAIN-SUFFIX,meituan.com,DIRECT",
    "DOMAIN-SUFFIX,dianping.com,DIRECT",
    "DOMAIN-SUFFIX,pinduoduo.com,DIRECT",
    "DOMAIN-SUFFIX,yangkeduo.com,DIRECT",
    "DOMAIN-SUFFIX,csdn.net,DIRECT",
    "DOMAIN-SUFFIX,gitee.com,DIRECT",
    "DOMAIN-SUFFIX,wps.cn,DIRECT",
    "DOMAIN-SUFFIX,mihoyo.com,DIRECT",
    "DOMAIN-SUFFIX,tencent.com,DIRECT",
    "DOMAIN-SUFFIX,gtimg.com,DIRECT",
    "DOMAIN-SUFFIX,qpic.cn,DIRECT",
    "DOMAIN-SUFFIX,myapp.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,weixin.qq.com,DIRECT",
    "DOMAIN-SUFFIX,wechat.com,DIRECT",
    "DOMAIN-SUFFIX,edu.cn,DIRECT",
    "DOMAIN,sub1.tianjiyun.org,DIRECT",
    "DOMAIN,bslvn.divinations.top,DIRECT",
    "GEOIP,LAN,DIRECT,no-resolve",
    // <<AI_NET_GUARD_CUSTOM_DIRECT_START>>
    // <<AI_NET_GUARD_CUSTOM_DIRECT_END>>
  ];

  const proxyRules = [
    // 阻断 QUIC UDP 443（三端统一，防止 Google / Gemini / YouTube 断流或地区泄露）
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "DOMAIN-SUFFIX,antigravity.google,🎯 出海总控",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,🎯 出海总控",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,🎯 出海总控",
    "DOMAIN-SUFFIX,aicode.googleapis.com,🎯 出海总控",
    "DOMAIN-SUFFIX,googleapis.com,🎯 出海总控",
    "DOMAIN-SUFFIX,google.com,🎯 出海总控",
    "DOMAIN-SUFFIX,google.com.hk,🎯 出海总控",
    "DOMAIN-SUFFIX,gstatic.com,🎯 出海总控",
    "DOMAIN-SUFFIX,gemini.google.com,🎯 出海总控",
    "DOMAIN-SUFFIX,gemini.app.google,🎯 出海总控",
    "DOMAIN-SUFFIX,gemini.gstatic.com,🎯 出海总控",
    "DOMAIN-SUFFIX,clients6.google.com,🎯 出海总控",
    "DOMAIN-SUFFIX,notebooklm.google.com,🎯 出海总控",
    "DOMAIN-SUFFIX,aistudio.google.com,🎯 出海总控",
    "DOMAIN-SUFFIX,openai.com,🎯 出海总控",
    "DOMAIN-SUFFIX,chatgpt.com,🎯 出海总控",
    "DOMAIN-SUFFIX,oaistatic.com,🎯 出海总控",
    "DOMAIN-SUFFIX,oaiusercontent.com,🎯 出海总控",
    "DOMAIN-SUFFIX,anthropic.com,🎯 出海总控",
    "DOMAIN-SUFFIX,claude.ai,🎯 出海总控",
    "DOMAIN-SUFFIX,cursor.com,🎯 出海总控",
    "DOMAIN-SUFFIX,cursor.sh,🎯 出海总控",
    "DOMAIN-SUFFIX,github.com,🎯 出海总控",
    "DOMAIN-SUFFIX,githubusercontent.com,🎯 出海总控",
    "DOMAIN-SUFFIX,notion.so,🎯 出海总控",
    "DOMAIN-SUFFIX,notion.site,🎯 出海总控",
    "DOMAIN-SUFFIX,youtube.com,🎯 出海总控",
    "DOMAIN-SUFFIX,googlevideo.com,🎯 出海总控",
    "DOMAIN-SUFFIX,x.com,🎯 出海总控",
    "DOMAIN-SUFFIX,twitter.com,🎯 出海总控",
    "DOMAIN-SUFFIX,telegram.org,🎯 出海总控",
    "DOMAIN-SUFFIX,t.me,🎯 出海总控",
    "DOMAIN-SUFFIX,cloudflare.com,🎯 出海总控",
    "DOMAIN-SUFFIX,npmjs.org,🎯 出海总控",
    "DOMAIN-SUFFIX,pypi.org,🎯 出海总控",
    // <<AI_NET_GUARD_CUSTOM_PROXY_START>>
    // <<AI_NET_GUARD_CUSTOM_PROXY_END>>
  ];

  const cnTailRules = ["GEOSITE,cn,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT"];
  const topRuleSet = new Set([...directRules, ...proxyRules, ...cnTailRules]);
  const existingRules = Array.isArray(config.rules)
    ? config.rules.filter(
        (r) =>
          typeof r === "string" &&
          !topRuleSet.has(r) &&
          !/^MATCH\s*,/i.test(r) &&
          !/^GEOIP\s*,\s*CN\s*,/i.test(r)
      )
    : [];

  config.rules = [
    ...directRules,
    ...proxyRules,
    ...existingRules,
    ...cnTailRules,
    "GEOIP,CN,DIRECT",
    "MATCH,🎯 出海总控",
  ];
  return config;
}
