//! AI 服务智能分流与虚拟网卡 DNS / 嗅探增强。
//!
//! - 生成「Weige AI 专线」策略组：自动剔除香港 / 内地 / 澳门 / 俄罗斯等 AI 服务不支持地区的节点，
//!   并按 美国 > 日本 > 新加坡 > 台湾 > 英国 ... 的优先级排序；
//! - 将 Claude / Anthropic、Antigravity / Gemini、ChatGPT 相关域名与进程分流到该组；
//! - 虚拟网卡模式下强制开启 fake-ip DNS 与域名嗅探，保证 TUN 流量也能按域名规则匹配。

use crate::models::{AiNodeCandidate, AppConfig, ProxyChainItem};
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const AI_GROUP_NAME: &str = "Weige AI 专线";
pub const AI_AUTO_GROUP_NAME: &str = "Weige AI 自动优选";
pub const SUNLOGIN_GROUP_NAME: &str = "Weige 向日葵专线";

pub const SUNLOGIN_PROCESS_NAMES: &[&str] = &[
    "AweSun.exe",
    "awesun_guard.exe",
    "SunloginClient.exe",
    "SunloginService.exe",
    "OrayService.exe",
];

pub const SUNLOGIN_DOMAIN_SUFFIXES: &[&str] = &[
    "oray.com",
    "oray.net",
    "oray.cn",
    "sunlogin.net",
];

/// 常用中国大陆桌面软件进程名（Windows 虚拟网卡模式下直连 DIRECT，避免音视频/协同工具走海外绕路或卡顿）
pub const DOMESTIC_PROCESS_NAMES: &[&str] = &[
    // 飞书（主程序及音视频/守护子进程）
    "Feishu.exe",
    "Lark.exe",
    "video_conference_sdk.exe",
    "ttdaemon.exe",
    "file_search_host.exe",
    "file_utils_host.exe",
    "pc_sandbox_oracle_worker.exe",
    // 企业微信 / 微信开发者工具 / QQ（个人微信 Weixin.exe/WeChat.exe 不再整进程强制 DIRECT，
    // 避免海外版 WeChat / 43.160.* / wechat.com 入口及内置浏览器外链在规则模式下无法走代理）
    "wechatdevtools.exe",
    "WXWork.exe",
    "WXWorkLocal.exe",
    "XnnExternal.exe",
    "WMExternal.exe",
    "WXWorkLocalUpgrader.exe",
    "WXWorkLocalUpgradeService.exe",
    "WeMailNode.exe",
    "WeMailNode_V12.exe",
    "wwmapp.exe",
    "QQ.exe",
    "QQEX.exe",
    "TIM.exe",
    // 会议与协同办公（腾讯会议、钉钉、WPS、ToDesk）
    "wemeetapp.exe",
    "WeMeetApp.exe",
    "TranscodeBridge.exe",
    "WemeetUpdateSvc.exe",
    "DingTalk.exe",
    // WPS（wps.exe / wpscloudsvr.exe 等不再整进程强制 DIRECT，避免国际版或海外接口 ap.wps.com / global.wps.com
    // 在规则模式下无法走代理导致超时；WPS 国内云文档与账号域仍通过 wps.cn / kdocs.cn / wpscdn.cn 走 DIRECT）
    "ToDesk.exe",
    "ToDesk_Service.exe",
    // 国内 AI 与语音助手
    "Doubao.exe",
    "WorkBuddy.exe",
    "WorkBuddyAI.exe",
    "iFLYAssistant.exe",
    "iFLYAIService.exe",
    "iFLYTranslator.exe",
    // 网盘、下载、影音与常用工具
    "BaiduNetdisk.exe",
    "baidunetdisk.exe",
    "BaiduNetdiskRender.exe",
    "baidunetdiskhost.exe",
    "YunDetectService.exe",
    "aDrive.exe",
    "Quark.exe",
    "Thunder.exe",
    "ThunderService.exe",
    "cloudmusic.exe",
    "QQMusic.exe",
    "Kugou.exe",
    "kwmusic.exe",
    "Bilibili.exe",
    "JianyingPro.exe",
    "i4Tools.exe",
    "i4Service.exe",
    "i4ToolsService.exe",
];

/// 中国大陆主流软件与服务域名后缀（全平台生效，强制走 DIRECT，覆盖部分订阅误将国内 SDK 划入 Tiktok 等海外组的规则）
pub const DOMESTIC_DOMAIN_SUFFIXES: &[&str] = &[
    // 飞书与字节国内业务/上报域名（不包含 tiktok.com / capcut.com 等纯海外域名）
    "feishu.cn",
    "feishu.net",
    "feishucdn.com",
    "feishupkg.com",
    "larkoffice.com",
    "larksuitecdn.com",
    "bytedapm.com",
    "ibytedapm.com",
    "snssdk.com",
    "isnssdk.com",
    "ibytedtos.com",
    "bytedance.com",
    "bytedance.net",
    "bytedanceapi.com",
    "bytedns.net",
    "bytedns1.com",
    "bytednsdoc.com",
    "bytefcdn.com",
    "bytegecko.com",
    "bytegoofy.com",
    "bytegslb.com",
    "byteimg.com",
    "bytelb.net",
    "volces.com",
    "volccdn.com",
    "volceapplog.com",
    "volcvod.com",
    // 微信大陆业务 / 企业微信 / QQ / 腾讯会议 / 腾讯系（不包含 wechat.com / weixin.com / wechatos.net 等海外微信入口）
    "weixin.qq.com",
    "wx.qq.com",
    "wxs.qq.com",
    "dns.weixin.qq.com.cn",
    "servicewechat.com",
    "work.weixin.qq.com",
    "wemeet.qq.com",
    "meeting.qq.com",
    "wemeet.tencent.com",
    "qq.com",
    "tenpay.com",
    "wechatpay.cn",
    "gtimg.cn",
    "wx.gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "qcloud.com",
    "tencent.com",
    "tencent-cloud.net",
    "iot-tencent.com",
    "map.qq.com",
    // 邮e联 / 邮政及企业微信私有化协同
    "psbc.com",
    "psbc.cn",
    "chinapost.com.cn",
    "ems.com.cn",
    "woa.com",
    // 钉钉 / 阿里 / 淘宝 / 支付宝 / 阿里云盘 / 夸克
    "dingtalk.com",
    "dingtalkapps.com",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipan.com",
    "aliyundrive.com",
    "alipay.com",
    "alipayobjects.com",
    "taobao.com",
    "tmall.com",
    "quark.cn",
    // WPS / 百度 / 远控 / 剪映 / 爱思 / 讯飞
    "wps.cn",
    "kdocs.cn",
    "wpscdn.cn",
    "baidu.com",
    "bdstatic.com",
    "baidupcs.com",
    "baidubce.com",
    "todesk.com",
    "jianying.com",
    "i4.cn",
    "xfyun.cn",
    "iflytek.com",
    // 国内 AI 大模型
    "doubao.com",
    "deepseek.com",
    "moonshot.cn",
    "kimi.com",
    "qianwen.com",
    "zhipuai.cn",
    "bigmodel.cn",
    "baichuan-ai.com",
    "minimax.chat",
    "minimaxi.com",
    // 高频娱乐 / 直播 / 社区 / 电商 / 出行 / 内容 / 网易 / 小米 / 国内开发镜像
    "bilibili.com",
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "biliapi.net",
    "biliapi.com",
    "acg.tv",
    "biligame.com",
    "im9.com",
    "163.com",
    "126.com",
    "163yun.com",
    "163jiasu.com",
    "netease.com",
    "netease.im",
    "laiqukankan.com",
    "music.163.com",
    "music.126.com",
    "126.net",
    "weibo.com",
    "weibo.cn",
    "weibocdn.com",
    "kuaishou.com",
    "gifshow.com",
    "ksapisrv.com",
    "toutiao.com",
    "toutiaoapi.com",
    "ixigua.com",
    "huya.com",
    "douyu.com",
    "douyucdn.cn",
    "douban.com",
    "doubanio.com",
    "coolapk.com",
    "dongqiudi.com",
    "ngabbs.com",
    "nga.cn",
    "taptap.cn",
    "taptapdada.com",
    "wenshushu.cn",
    "mihoyo.com",
    "miyoushe.com",
    "mi.com",
    "miui.com",
    "xiaomi.com",
    "iqiyi.com",
    "youku.com",
    "douyin.com",
    "douyinvod.com",
    "douyinpic.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "zhihu.com",
    "zhimg.com",
    "jd.com",
    "360buyimg.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "meituan.com",
    "sankuai.com",
    "dianping.com",
    "12306.cn",
    "ctrip.com",
    "amap.com",
    "gitee.com",
    "npmmirror.com",
    "10099.com.cn",
    "cmpassport.com",
    "jegotrip.com.cn",
    "icitymobile.mobi",
    "id6.me",
    "pingan.com.cn",
];

/// 需要返回真实国内 IP（跳过 fake-ip）并固定由国内 DoH 解析的实时音视频 / 即时通讯 / 支付域名
const DOMESTIC_REALTIME_DOMAINS: &[&str] = &[
    "feishu.cn",
    "feishu.net",
    "feishucdn.com",
    "feishupkg.com",
    "larkoffice.com",
    "larksuitecdn.com",
    "wemeet.qq.com",
    "meeting.qq.com",
    "wemeet.tencent.com",
    "weixin.qq.com",
    "dns.weixin.qq.com",
    "dns.weixin.qq.com.cn",
    "wx.qq.com",
    "wxs.qq.com",
    "work.weixin.qq.com",
    "servicewechat.com",
    "qpic.cn",
    "qlogo.cn",
    "gtimg.cn",
    "psbc.com",
    "psbc.cn",
    "chinapost.com.cn",
    "ems.com.cn",
    "woa.com",
    "ww.qq.com",
    "im.qq.com",
    "cgi.connect.qq.com",
    "dingtalk.com",
    "dingtalkapps.com",
    "todesk.com",
    "wps.cn",
    "kdocs.cn",
    "alipay.com",
    "tenpay.com",
    "wechatpay.cn",
    "12306.cn",
    "doubao.com",
    "deepseek.com",
    "moonshot.cn",
    "baidu.com",
    "pan.baidu.com",
    "10099.com.cn",
    "cmpassport.com",
    "jegotrip.com.cn",
    "icitymobile.mobi",
    "id6.me",
    "pingan.com.cn",
];

/// 去广告防误杀白名单域名（参考 ddgksf2013 Unbreak.list，优先级高于 ADBLOCK_REJECT_DOMAINS，避免误杀正常 App 入口/统计前置校验）
const ADBLOCK_UNBREAK_DOMAINS: &[&str] = &[
    "umiwi.com",
    "bdtj.tagtic.cn",
    "log.mmstat.com",
    "sycm.mmstat.com",
    "msg.umeng.com",
    "msg.umengcloud.com",
    "stats.qiumibao.com",
    "dns.weixin.qq.com",
    "dns.weixin.qq.com.cn",
];

/// 移动端/DNS 域名级基础去广告域名列表（聚焦纯广告联盟与追踪 SDK，避免整域拦截正常业务 API）
pub const ADBLOCK_REJECT_DOMAINS: &[&str] = &[
    // 字节穿山甲 / Pangle
    "pangolin-sdk-toutiao.com",
    "pangolin-sdk-toutiao1.com",
    "pangolin-sdk-toutiao2.com",
    "pangolin-sdk-toutiao3.com",
    "pangolin-sdk-toutiao4.com",
    "pangolin-sdk-toutiao5.com",
    "pangolin-sdk-toutiao-b.com",
    "pangolin.snssdk.com",
    "pangle-ads.com",
    "pangle.io",
    "pangle-b.io",
    "csjplatform.com",
    "tobid.cn",
    // 腾讯优量汇 / 广点通（GDT）
    "e.qq.com",
    "gdt.qq.com",
    "adsmind.gdtimg.com",
    "adsmind.tc.qq.com",
    "adsmind.apdcdn.tc.qq.com",
    "adsfile.qq.com",
    "adslvfile.qq.com",
    "pgdt.ugdtimg.com",
    "mi.gdt.qq.com",
    "win.gdt.qq.com",
    "v.gdt.qq.com",
    "c.gdt.qq.com",
    "btrace.qq.com",
    // 百度百青藤 / Mobads
    "pos.baidu.com",
    "mobads.baidu.com",
    "mobads-logs.baidu.com",
    "mobads-logs.baidu.cn",
    "mobads-logs.bcebos.com",
    "mobads-pre-config.cdn.bcebos.com",
    "cpro.baidu.com",
    "hm.baidu.com",
    // 阿里妈妈 / Tanx
    "atanx.alicdn.com",
    "atanx2.alicdn.com",
    "alimama.alicdn.com",
    "alimama.cn",
    "tanx.com",
    "adash.man.aliyuncs.com",
    "adashbc.ut.taobao.com",
    // 快手联盟 / 移动聚合广告 SDK
    "open.e.kuaishou.com",
    "sigmob.cn",
    "sigmob.com",
    "mintegral.com",
    "mintegral.net",
    "rayjump.com",
    "anythinktech.com",
    "toponad.com",
    "talkingdata.com",
    "talkingdata.net",
    // 手机厂商精准广告域（不动正常 HMS / 系统更新域名）
    "ad.xiaomi.com",
    "ad1.xiaomi.com",
    "admob.xiaomi.com",
    "sdkconfig.ad.xiaomi.com",
    "sdkconfig.ad.intl.xiaomi.com",
    "data.mistat.xiaomi.com",
    "ads.oppomobile.com",
    "adsfs.oppomobile.com",
    "adx.ads.oppomobile.com",
    "ck.ads.oppomobile.com",
    "ads-marketing-vivofs.vivo.com.cn",
    "adsdk.vivo.com.cn",
    "adxlog-adnet.vivo.com.cn",
    "stsdk.vivoglobal.com",
    "adx-drcn.platform.hicloud.com",
    "ads-drcn.platform.hicloud.com",
    "metrics.data.hicloud.com",
    // 海外移动广告 SDK 与追踪（不影响 Google 搜索/账号/AI 服务）
    "doubleclick.net",
    "doubleclick-cn.net",
    "doubleclick.com",
    "googlesyndication.com",
    "googlesyndication-cn.com",
    "googleadservices.com",
    "googleadservices-cn.com",
    "pagead2.googlesyndication.com",
    "adservice.google.com",
    "app-measurement.com",
    "applovin.com",
    "applvn.com",
    "unityads.unity3d.com",
    "unityads.unity.cn",
    "unityads.unitychina.cn",
    "vungle.com",
    "vungle.cn",
    "ironsrc.com",
    "mopub.com",
    "chartboost.com",
    "adcolony.com",
];

/// 私有局域网与保留网段（防止精简订阅遗漏 Lan 规则导致内网或路由器管理页面误走代理）
const PRIVATE_LAN_IPV4_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
];

const PRIVATE_LAN_IPV6_CIDRS: &[&str] = &["fc00::/7", "fe80::/10"];

/// 走 AI 专线的域名后缀
pub const AI_DOMAIN_SUFFIXES: &[&str] = &[
    // Anthropic / Claude / Claude Code
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "statsigapi.net",
    "featuregates.org",
    "sentry.io",
    // Google Antigravity / Gemini / AI Studio / Google OAuth 统一同出口，防止登录会话跨节点跳区失败
    "google.com",
    "accounts.youtube.com",
    "antigravity.google",
    "googleapis.com",
    "googleusercontent.com",
    "withgoogle.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "g.co",
    "goo.gl",
    "gemini.google.com",
    "aistudio.google.com",
    "ai.google.dev",
    "generativeai.google",
    "makersuite.google.com",
    "notebooklm.google",
    "notebooklm.google.com",
    "labs.google",
    "deepmind.google",
    "deepmind.com",
    "bard.google.com",
    "clients6.google.com",
    "accounts.google.com",
    "google.dev",
    "pki.goog",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    // OpenAI / ChatGPT
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    // 出口检测（保证检测到的就是 AI 专线出口）
    "ipify.org",
    "ipwho.is",
    "ip.net.coffee",
];

/// 走 AI 专线的进程（虚拟网卡模式下生效）。
/// Antigravity 的 language_server、Claude Code CLI 都不读取系统代理，只能依赖虚拟网卡接管。
pub const AI_PROCESS_NAMES: &[&str] = &[
    "Antigravity.exe",
    "language_server.exe",
    "language_server_windows_x64.exe",
    "Claude.exe",
    "claude.exe",
];

/// AI 服务不支持的出口地区
const UNSUPPORTED_REGIONS: &[&str] = &["HK", "MO", "CN", "RU"];

struct RegionRule {
    code: &'static str,
    keywords: &'static [&'static str],
    tokens: &'static [&'static str],
}

const REGION_RULES: &[RegionRule] = &[
    RegionRule { code: "HK", keywords: &["香港", "hong kong", "hongkong", "\u{1F1ED}\u{1F1F0}"], tokens: &["HK", "HKG"] },
    RegionRule { code: "TW", keywords: &["台湾", "台灣", "台北", "新北", "taiwan", "taipei", "\u{1F1F9}\u{1F1FC}"], tokens: &["TW", "TWN"] },
    RegionRule { code: "MO", keywords: &["澳门", "澳門", "macau", "macao", "\u{1F1F2}\u{1F1F4}"], tokens: &["MO", "MAC"] },
    RegionRule { code: "JP", keywords: &["日本", "东京", "東京", "大阪", "埼玉", "tokyo", "osaka", "japan", "\u{1F1EF}\u{1F1F5}"], tokens: &["JP", "JPN"] },
    RegionRule { code: "SG", keywords: &["新加坡", "狮城", "singapore", "\u{1F1F8}\u{1F1EC}"], tokens: &["SG", "SGP"] },
    RegionRule { code: "US", keywords: &["美国", "美國", "洛杉矶", "硅谷", "圣何塞", "西雅图", "纽约", "芝加哥", "达拉斯", "凤凰城", "united states", "america", "los angeles", "san jose", "seattle", "\u{1F1FA}\u{1F1F8}"], tokens: &["US", "USA"] },
    RegionRule { code: "KR", keywords: &["韩国", "韓國", "首尔", "korea", "seoul", "\u{1F1F0}\u{1F1F7}"], tokens: &["KR", "KOR"] },
    RegionRule { code: "GB", keywords: &["英国", "伦敦", "united kingdom", "britain", "london", "\u{1F1EC}\u{1F1E7}"], tokens: &["UK", "GB", "GBR"] },
    RegionRule { code: "DE", keywords: &["德国", "法兰克福", "germany", "frankfurt", "\u{1F1E9}\u{1F1EA}"], tokens: &["DE", "DEU"] },
    RegionRule { code: "FR", keywords: &["法国", "巴黎", "france", "paris", "\u{1F1EB}\u{1F1F7}"], tokens: &["FR", "FRA"] },
    RegionRule { code: "CA", keywords: &["加拿大", "多伦多", "温哥华", "canada", "toronto", "vancouver", "\u{1F1E8}\u{1F1E6}"], tokens: &["CA", "CAN"] },
    RegionRule { code: "AU", keywords: &["澳大利亚", "澳洲", "悉尼", "墨尔本", "australia", "sydney", "\u{1F1E6}\u{1F1FA}"], tokens: &["AU", "AUS"] },
    RegionRule { code: "NL", keywords: &["荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "\u{1F1F3}\u{1F1F1}"], tokens: &["NL", "NLD"] },
    RegionRule { code: "RU", keywords: &["俄罗斯", "莫斯科", "russia", "moscow", "\u{1F1F7}\u{1F1FA}"], tokens: &["RU", "RUS"] },
    RegionRule { code: "IN", keywords: &["印度", "孟买", "india", "mumbai", "\u{1F1EE}\u{1F1F3}"], tokens: &["IN", "IND"] },
    RegionRule { code: "TR", keywords: &["土耳其", "伊斯坦布尔", "turkey", "istanbul", "\u{1F1F9}\u{1F1F7}"], tokens: &["TR", "TUR"] },
    RegionRule { code: "MY", keywords: &["马来西亚", "吉隆坡", "malaysia", "\u{1F1F2}\u{1F1FE}"], tokens: &["MY", "MYS"] },
    RegionRule { code: "TH", keywords: &["泰国", "曼谷", "thailand", "bangkok", "\u{1F1F9}\u{1F1ED}"], tokens: &["TH", "THA"] },
    RegionRule { code: "VN", keywords: &["越南", "胡志明", "vietnam", "\u{1F1FB}\u{1F1F3}"], tokens: &["VN", "VNM"] },
    RegionRule { code: "BR", keywords: &["巴西", "圣保罗", "brazil", "sao paulo", "\u{1F1E7}\u{1F1F7}"], tokens: &["BR", "BRA"] },
    RegionRule { code: "ID", keywords: &["印尼", "印度尼西亚", "雅加达", "indonesia", "jakarta", "\u{1F1EE}\u{1F1E9}"], tokens: &["ID", "IDN"] },
    RegionRule { code: "CN", keywords: &["中国", "回国", "国内", "china", "\u{1F1E8}\u{1F1F3}"], tokens: &["CN", "CHN"] },
];

/// 根据地区代码与节点名称中的城市线索推导标准 IANA 时区
pub fn region_timezone_hint(region_code: &str, node_name: &str) -> &'static str {
    let lower = node_name.to_lowercase();
    match region_code.to_ascii_uppercase().as_str() {
        "US" => {
            if ["纽约", "new york", "nyc", "弗吉尼亚", "virginia", "ashburn", "波士顿", "boston", "迈阿密", "miami", "华盛顿", "washington", "亚特兰大", "atlanta", "美东"]
                .iter()
                .any(|k| lower.contains(k))
            {
                "America/New_York"
            } else if ["芝加哥", "chicago", "达拉斯", "dallas", "休斯顿", "houston", "美中"]
                .iter()
                .any(|k| lower.contains(k))
            {
                "America/Chicago"
            } else if ["丹佛", "denver", "凤凰城", "phoenix"]
                .iter()
                .any(|k| lower.contains(k))
            {
                "America/Denver"
            } else {
                "America/Los_Angeles"
            }
        }
        "CA" => {
            if lower.contains("温哥华") || lower.contains("vancouver") {
                "America/Vancouver"
            } else {
                "America/Toronto"
            }
        }
        "JP" => "Asia/Tokyo",
        "SG" => "Asia/Singapore",
        "TW" => "Asia/Taipei",
        "HK" => "Asia/Hong_Kong",
        "MO" => "Asia/Macau",
        "CN" => "Asia/Shanghai",
        "KR" => "Asia/Seoul",
        "GB" | "UK" => "Europe/London",
        "DE" => "Europe/Berlin",
        "FR" => "Europe/Paris",
        "NL" => "Europe/Amsterdam",
        "RU" => "Europe/Moscow",
        "IN" => "Asia/Kolkata",
        "TR" => "Europe/Istanbul",
        "MY" => "Asia/Kuala_Lumpur",
        "TH" => "Asia/Bangkok",
        "VN" => "Asia/Ho_Chi_Minh",
        "AU" => "Australia/Sydney",
        "BR" => "America/Sao_Paulo",
        "ID" => "Asia/Jakarta",
        _ => "America/Los_Angeles",
    }
}

const INFO_NODE_KEYWORDS: &[&str] = &[
    "剩余", "到期", "过期", "官网", "套餐", "重置", "距离下次", "最新网址", "expire", "traffic",
];

/// 根据节点名识别地区代码
pub fn detect_region(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    let tokens: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_uppercase())
        .collect();
    for rule in REGION_RULES {
        if rule.keywords.iter().any(|k| lower.contains(k)) {
            return Some(rule.code);
        }
        if rule.tokens.iter().any(|t| tokens.iter().any(|x| x == t)) {
            return Some(rule.code);
        }
    }
    None
}

pub fn is_info_node(name: &str) -> bool {
    let lower = name.to_lowercase();
    INFO_NODE_KEYWORDS.iter().any(|k| lower.contains(k))
}

/// 识别纯底层穿透隧道节点（例如无 `exit-node` 的 Tailscale 节点，仅作 `dialer-proxy` 跳板，不应进入自动测速/AI 选路）
pub fn is_transport_only_proxy_mapping(pm: &Mapping) -> bool {
    let ptype = pm
        .get("type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if ptype.eq_ignore_ascii_case("tailscale") {
        let has_exit = pm
            .get("exit-node")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        return !has_exit;
    }
    false
}

fn collect_transport_only_names(map: &Mapping) -> HashSet<String> {
    map.get(key("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| {
                    let pm = p.as_mapping()?;
                    if is_transport_only_proxy_mapping(pm) {
                        pm.get("name").and_then(|n| n.as_str()).map(str::to_string)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 清理 url-test / fallback / load-balance 等自动选路组中的流量/到期信息节点，防止被误选为出口；
/// 同时为订阅自带的 QUIC/大数量自动测速组补充 `lazy: true`，避免开机同时向同一入口并发百路 UDP 握手触发限流
pub fn sanitize_auto_proxy_groups(doc: &mut Value) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    let transport_only = collect_transport_only_names(map);
    let quic_nodes: HashSet<String> = map
        .get(key("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| {
                    let ptype = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if ptype.eq_ignore_ascii_case("hysteria2") || ptype.eq_ignore_ascii_case("tuic")
                    {
                        p.get("name")
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let Some(Value::Sequence(ref mut groups)) = map.get_mut(key("proxy-groups")) else {
        return;
    };
    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else {
            continue;
        };
        let is_ai_auto = gm.get(key("name")).and_then(|v| v.as_str()) == Some(AI_AUTO_GROUP_NAME);
        let gtype = gm
            .get(key("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !matches!(gtype, "url-test" | "fallback" | "load-balance") {
            continue;
        }
        let mut has_quic_or_many = false;
        if let Some(Value::Sequence(ref mut members)) = gm.get_mut(key("proxies")) {
            let filtered: Vec<Value> = members
                .iter()
                .filter(|v| {
                    v.as_str()
                        .map(|s| !is_info_node(s) && !transport_only.contains(s))
                        .unwrap_or(true)
                })
                .cloned()
                .collect();
            if !filtered.is_empty() && filtered.len() < members.len() {
                *members = filtered;
            }
            has_quic_or_many = members.len() > 8
                || members
                    .iter()
                    .filter_map(|v| v.as_str())
                    .any(|n| quic_nodes.contains(n));
        }
        if !is_ai_auto && has_quic_or_many && !gm.contains_key(key("lazy")) {
            gm.insert(key("lazy"), Value::Bool(true));
        }
    }
}

/// 为「Weige AI 自动优选」筛选兼顾多地区且不会引发百节点并发握手风暴的候选列表
fn pick_auto_candidates(ordered: &[String], max_total: usize) -> Vec<String> {
    if ordered.len() <= max_total {
        return ordered.to_vec();
    }
    const MAX_PER_REGION: usize = 3;
    let mut per_region: HashMap<&'static str, usize> = HashMap::new();
    let mut picked = Vec::with_capacity(max_total);
    let mut picked_set = HashSet::new();

    for name in ordered {
        if picked.len() >= max_total {
            break;
        }
        let region_key = detect_region(name).unwrap_or("OTHER");
        let count = per_region.entry(region_key).or_insert(0);
        if *count < MAX_PER_REGION {
            *count += 1;
            picked.push(name.clone());
            picked_set.insert(name.as_str());
        }
    }
    if picked.len() < max_total {
        for name in ordered {
            if picked.len() >= max_total {
                break;
            }
            if !picked_set.contains(name.as_str()) {
                picked.push(name.clone());
                picked_set.insert(name.as_str());
            }
        }
    }
    picked
}

pub fn is_region_supported(code: Option<&str>) -> bool {
    match code {
        Some(c) => !UNSUPPORTED_REGIONS.contains(&c.to_ascii_uppercase().as_str()),
        None => true,
    }
}

fn region_priority(code: Option<&str>) -> usize {
    match code {
        Some("US") => 0,
        Some("JP") => 1,
        Some("SG") => 2,
        Some("TW") => 3,
        Some("GB") => 4,
        Some("KR") => 5,
        Some("CA") => 6,
        Some("DE") => 7,
        Some("FR") => 8,
        Some("NL") => 9,
        Some("AU") => 10,
        Some(_) => 20,
        None => 30,
    }
}

/// 将节点按 AI 可用性与地区优先级排序（剔除流量/到期等信息节点）
pub fn classify_nodes(names: &[String]) -> Vec<AiNodeCandidate> {
    let mut items: Vec<(bool, usize, usize, AiNodeCandidate)> = Vec::new();
    for (idx, n) in names.iter().enumerate() {
        if is_info_node(n) {
            continue;
        }
        let region = detect_region(n);
        let eligible = is_region_supported(region);
        items.push((
            !eligible,
            region_priority(region),
            idx,
            AiNodeCandidate {
                name: n.clone(),
                region: region.map(|s| s.to_string()),
                eligible,
                is_chain: false,
            },
        ));
    }
    items.sort_by_key(|a| (a.0, a.1, a.2));
    items.into_iter().map(|(_, _, _, c)| c).collect()
}

/// 计算可用的链式代理（入口与出口节点都存在）
pub fn valid_chain_names(chains: &[ProxyChainItem], node_names: &HashSet<&str>) -> Vec<String> {
    chains
        .iter()
        .filter(|c| {
            node_names.contains(c.entry_proxy.as_str())
                && node_names.contains(c.exit_proxy.as_str())
                && !node_names.contains(c.name.as_str())
        })
        .map(|c| c.name.clone())
        .collect()
}

/// 生成 AI 分流规则文本（确保 localhost OAuth 回调与常用国内 DoH/DoT IP 直连，防止回环与登录回调失灵）
pub fn ai_rule_lines(group: &str, include_process: bool) -> Vec<String> {
    let mut v = vec![
        "DOMAIN,localhost,DIRECT".to_string(),
        "DOMAIN-SUFFIX,localhost,DIRECT".to_string(),
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve".to_string(),
    ];
    if include_process {
        for p in AI_PROCESS_NAMES {
            v.push(format!("PROCESS-NAME,{},{}", p, group));
        }
    }
    for d in AI_DOMAIN_SUFFIXES {
        v.push(format!("DOMAIN-SUFFIX,{},{}", d, group));
    }
    v
}

fn key(s: &str) -> Value {
    Value::String(s.to_string())
}

/// 判断策略组是否属于国内/直连/拦截/专用直连分流组（合并节点时不应篡改这类组）
pub fn is_domestic_or_direct_group(group_name: &str, first_member: Option<&str>) -> bool {
    let gl = group_name.to_lowercase();
    if [
        "国内", "直连", "拦截", "广告", "adblock", "direct", "reject",
        "bilibili", "哔哩", "巴哈", "steam", "apple", "微软", "microsoft",
    ]
    .iter()
    .any(|k| gl.contains(k))
    {
        return true;
    }
    matches!(
        first_member.map(|s| s.trim().to_ascii_uppercase()).as_deref(),
        Some("DIRECT" | "REJECT" | "🎯DIRECT" | "PASS")
    )
}

/// 将运行配置中所有非国内/直连的 `select` 策略组默认首选同步为「AI 节点」（或 Weige AI 自动优选），
/// 实现“只需选择 AI 节点，当前主节点即随 AI 节点联动变化”
pub fn sync_main_selectors_to_ai_node(
    doc: &mut Value,
    cfg: &AppConfig,
    chains: &[ProxyChainItem],
) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };

    let node_names: HashSet<String> = map
        .get(key("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if node_names.is_empty() {
        return;
    }

    let name_refs: HashSet<&str> = node_names.iter().map(|s| s.as_str()).collect();
    let chain_names = valid_chain_names(chains, &name_refs);

    let pref = cfg
        .ai_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let preferred_target: Option<String> = match pref {
        Some(p) if node_names.contains(p) || chain_names.iter().any(|c| c == p) => {
            Some(p.to_string())
        }
        _ if cfg.ai_route_enabled => Some(AI_AUTO_GROUP_NAME.to_string()),
        _ => None,
    };

    let Some(target) = preferred_target else {
        return;
    };

    let Some(Value::Sequence(ref mut groups)) = map.get_mut(key("proxy-groups")) else {
        return;
    };

    let has_auto_group = groups
        .iter()
        .any(|g| g.get("name").and_then(|v| v.as_str()) == Some(AI_AUTO_GROUP_NAME));
    if target == AI_AUTO_GROUP_NAME && !has_auto_group {
        return;
    }

    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else {
            continue;
        };
        let gname = gm.get(key("name")).and_then(|v| v.as_str()).unwrap_or("");
        let gtype = gm.get(key("type")).and_then(|v| v.as_str()).unwrap_or("");
        if gtype != "select"
            || gname == AI_GROUP_NAME
            || gname == AI_AUTO_GROUP_NAME
            || gname == SUNLOGIN_GROUP_NAME
        {
            continue;
        }
        let first_member = gm
            .get(key("proxies"))
            .and_then(|v| v.as_sequence())
            .and_then(|seq| seq.first())
            .and_then(|v| v.as_str());
        if is_domestic_or_direct_group(gname, first_member) {
            continue;
        }
        if let Some(Value::Sequence(ref mut members)) = gm.get_mut(key("proxies")) {
            members.retain(|v| v.as_str() != Some(target.as_str()));
            members.insert(0, Value::String(target.clone()));
        }
    }
}

/// 在运行配置中注入「Weige AI 专线」策略组与对应分流规则（置于订阅规则之前）
pub fn inject_ai_routing(doc: &mut Value, cfg: &AppConfig, chains: &[ProxyChainItem]) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };

    let transport_only = collect_transport_only_names(map);
    let names: Vec<String> = map
        .get(key("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| {
                    let n = p.get("name").and_then(|n| n.as_str())?;
                    (!transport_only.contains(n)).then(|| n.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        return;
    }
    let name_set: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();

    let candidates = classify_nodes(&names);
    let ordered: Vec<String> = candidates
        .iter()
        .filter(|c| c.eligible)
        .map(|c| c.name.clone())
        .collect();
    if ordered.is_empty() {
        // 严禁在没有合规海外节点时静默回退到香港/内地/俄罗斯节点，避免 AI 服务账号被误封或持续报错
        return;
    }

    let pinned_pref = cfg
        .ai_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let chain_names = valid_chain_names(chains, &name_set);
    let pref_eligible = pinned_pref.is_some_and(|pref| {
        ordered.iter().any(|n| n == pref) || chain_names.iter().any(|c| c == pref)
    });
    // 仅当手动指定节点有效且实际置顶成功（且不是自动优选组本身）时才开启 lazy=true；
    // 若指定了 HK/CN 等受限节点被拒绝置顶而回退到自动优选组，必须保持 lazy=false 主动剔除超时节点
    let auto_lazy = pref_eligible && pinned_pref != Some(AI_AUTO_GROUP_NAME);

    // 自动优选组抽样最多 8 个跨地区节点；未实际置顶手动节点时关闭 lazy 保证断线及时恢复
    let auto_members = pick_auto_candidates(&ordered, 8);
    let all_eligible: Vec<String> = ordered.clone();
    let mut select_members: Vec<Value> = vec![key(AI_AUTO_GROUP_NAME)];
    for cname in &chain_names {
        select_members.push(Value::String(cname.clone()));
    }
    for n in &all_eligible {
        select_members.push(Value::String(n.clone()));
    }

    if let Some(pref) = pinned_pref {
        if pref_eligible {
            select_members.retain(|v| v.as_str() != Some(pref));
            select_members.insert(0, key(pref));
        } else if pref != AI_AUTO_GROUP_NAME {
            eprintln!(
                "[ai_route][WARNING] 手动指定的 AI 节点 '{}' 属于受限地区（如 HK/CN/RU）或不在当前订阅节点列表，已拒绝置顶以防 AI 服务不可用/风控",
                pref
            );
        }
    }

    let mut auto_group = Mapping::new();
    auto_group.insert(key("name"), key(AI_AUTO_GROUP_NAME));
    auto_group.insert(key("type"), key("url-test"));
    auto_group.insert(key("url"), key("https://www.gstatic.com/generate_204"));
    auto_group.insert(key("interval"), Value::Number(90.into()));
    auto_group.insert(key("timeout"), Value::Number(4500.into()));
    auto_group.insert(key("tolerance"), Value::Number(80.into()));
    auto_group.insert(key("lazy"), Value::Bool(auto_lazy));
    auto_group.insert(
        key("proxies"),
        Value::Sequence(auto_members.into_iter().map(Value::String).collect()),
    );

    let mut group = Mapping::new();
    group.insert(key("name"), key(AI_GROUP_NAME));
    group.insert(key("type"), key("select"));
    group.insert(key("proxies"), Value::Sequence(select_members));

    let groups_key = key("proxy-groups");
    let mut groups = map
        .get(&groups_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    groups.retain(|g| {
        let gname = g.get("name").and_then(|n| n.as_str());
        gname != Some(AI_GROUP_NAME) && gname != Some(AI_AUTO_GROUP_NAME)
    });
    groups.insert(0, Value::Mapping(auto_group));
    groups.insert(0, Value::Mapping(group));
    map.insert(groups_key, Value::Sequence(groups));

    let include_process = !cfg!(target_os = "android");
    let ai_rules = ai_rule_lines(AI_GROUP_NAME, include_process);
    prepend_unique_rules(map, &ai_rules);
}

/// 将规则列表去重后前置到 `rules` 最前（保证优先于订阅原有规则匹配）
fn prepend_unique_rules(map: &mut Mapping, new_rules: &[String]) {
    if new_rules.is_empty() {
        return;
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(new_rules.len());
    let mut merged: Vec<Value> = Vec::with_capacity(new_rules.len());
    for r in new_rules {
        if seen.insert(r.as_str()) {
            merged.push(Value::String(r.clone()));
        }
    }
    let rules_key = key("rules");
    let existing = map
        .get(&rules_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    for r in existing {
        if let Some(s) = r.as_str() {
            if seen.contains(s) {
                continue;
            }
        }
        merged.push(r);
    }
    map.insert(rules_key, Value::Sequence(merged));
}

/// 生成并前置常用中国大陆软件（飞书、微信/企微/QQ、钉钉、腾讯会议、WPS、百度网盘、豆包、哔哩哔哩等）的 DIRECT 直连规则，
/// 避免音视频/协同与国内软件被订阅误送入海外或 Tiktok 分组导致卡顿与高抖动。
pub fn inject_domestic_routing(doc: &mut Value) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    let mut domestic_rules = Vec::new();
    if !cfg!(target_os = "android") {
        for p in DOMESTIC_PROCESS_NAMES {
            domestic_rules.push(format!("PROCESS-NAME,{},DIRECT", p));
        }
    }
    for d in DOMESTIC_DOMAIN_SUFFIXES {
        domestic_rules.push(format!("DOMAIN-SUFFIX,{},DIRECT", d));
    }
    for cidr in PRIVATE_LAN_IPV4_CIDRS {
        domestic_rules.push(format!("IP-CIDR,{},DIRECT,no-resolve", cidr));
    }
    for cidr6 in PRIVATE_LAN_IPV6_CIDRS {
        domestic_rules.push(format!("IP-CIDR6,{},DIRECT,no-resolve", cidr6));
    }
    prepend_unique_rules(map, &domestic_rules);
}

/// 生成并前置移动端/域名级基础去广告规则（Unbreak 白名单优先 DIRECT，常见广告 SDK 走 REJECT）。
/// 建议紧随 `inject_domestic_routing` 之后调用，确保如 `e.qq.com` / `pos.baidu.com` / `pangolin.snssdk.com`
/// 优先命中 `REJECT`，同时正常业务域名仍落入 `DIRECT`。
pub fn inject_ad_block_routing(doc: &mut Value) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    let mut ad_rules = Vec::with_capacity(ADBLOCK_UNBREAK_DOMAINS.len() + ADBLOCK_REJECT_DOMAINS.len());
    for d in ADBLOCK_UNBREAK_DOMAINS {
        ad_rules.push(format!("DOMAIN-SUFFIX,{},DIRECT", d));
    }
    for d in ADBLOCK_REJECT_DOMAINS {
        ad_rules.push(format!("DOMAIN-SUFFIX,{},REJECT", d));
    }
    prepend_unique_rules(map, &ad_rules);
}

fn sunlogin_node_priority(name: &str) -> usize {
    match detect_region(name) {
        Some("CN") => return 0,
        Some("HK") => return 1,
        Some("MO") => return 2,
        Some("TW") => return 3,
        Some("SG" | "JP" | "KR") => return 4,
        Some(_) => return 20,
        None => {}
    }
    let lower = name.to_lowercase();
    if [
        "国内", "中国", "回国", "家宽", "回家", "中转", "深圳", "广州", "上海", "北京", "杭州", "成都",
    ]
    .iter()
    .any(|k| lower.contains(k))
        || name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|t| t.eq_ignore_ascii_case("CN") || t.eq_ignore_ascii_case("CHN"))
    {
        return 0;
    }
    10
}

/// 生成并前置「Weige 向日葵专线」策略组与分流规则（优先选择国内/港澳台等近端非海外节点，
/// 末尾保留 DIRECT 供在家等无需穿透环境时一键切回直连）。
pub fn inject_sunlogin_routing(doc: &mut Value, chains: &[ProxyChainItem]) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };

    let transport_only = collect_transport_only_names(map);
    let names: Vec<String> = map
        .get(key("proxies"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| {
                    let n = p.get("name").and_then(|n| n.as_str())?;
                    (!transport_only.contains(n)).then(|| n.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        return;
    }

    let name_set: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();
    let chain_names = valid_chain_names(chains, &name_set);

    let mut ranked: Vec<(usize, usize, String)> = names
        .iter()
        .enumerate()
        .filter(|(_, n)| !is_info_node(n))
        .map(|(idx, n)| (sunlogin_node_priority(n), idx, n.clone()))
        .collect();
    if ranked.is_empty() {
        return;
    }
    ranked.sort_by_key(|a| (a.0, a.1));

    let mut members: Vec<Value> = Vec::with_capacity(ranked.len() + chain_names.len() + 1);
    for (_, _, n) in ranked {
        members.push(Value::String(n));
    }
    for cname in &chain_names {
        members.push(Value::String(cname.clone()));
    }
    members.push(key("DIRECT"));

    let mut group_map = Mapping::new();
    group_map.insert(key("name"), key(SUNLOGIN_GROUP_NAME));
    group_map.insert(key("type"), key("select"));
    group_map.insert(key("proxies"), Value::Sequence(members));

    let groups_key = key("proxy-groups");
    let mut groups = map
        .get(&groups_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    groups.retain(|g| g.get("name").and_then(|v| v.as_str()) != Some(SUNLOGIN_GROUP_NAME));
    let insert_idx = groups
        .iter()
        .position(|g| g.get("name").and_then(|v| v.as_str()) == Some(AI_GROUP_NAME))
        .map(|i| i + 1)
        .unwrap_or(0);
    groups.insert(insert_idx.min(groups.len()), Value::Mapping(group_map));
    map.insert(groups_key, Value::Sequence(groups));

    let mut sunlogin_rules = Vec::new();
    if !cfg!(target_os = "android") {
        for p in SUNLOGIN_PROCESS_NAMES {
            sunlogin_rules.push(format!("PROCESS-NAME,{},{}", p, SUNLOGIN_GROUP_NAME));
        }
    }
    for d in SUNLOGIN_DOMAIN_SUFFIXES {
        sunlogin_rules.push(format!("DOMAIN-SUFFIX,{},{}", d, SUNLOGIN_GROUP_NAME));
    }
    prepend_unique_rules(map, &sunlogin_rules);
}

fn collect_proxy_server_domains(map: &Mapping) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(proxies) = map.get(key("proxies")).and_then(|v| v.as_sequence()) else {
        return out;
    };
    for p in proxies {
        let Some(srv) = p.get("server").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if srv.is_empty() || srv.parse::<IpAddr>().is_ok() {
            continue;
        }
        let host = srv.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        if !host.is_empty() && seen.insert(host.clone()) {
            out.push(host);
        }
    }
    out
}

fn append_unique_strings(seq: &mut Vec<Value>, extras: &[String]) {
    let mut seen: HashSet<String> = seq
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    for item in extras {
        if seen.insert(item.clone()) {
            seq.push(key(item));
        }
    }
}

fn ensure_domestic_nameserver_policy(dns: &mut Mapping) {
    let policy_key = key("nameserver-policy");
    let mut policy = match dns.remove(&policy_key) {
        Some(Value::Mapping(m)) => m,
        _ => Mapping::new(),
    };
    let domestic_doh = || {
        Value::Sequence(vec![
            key("https://223.5.5.5/dns-query"),
            key("https://223.6.6.6/dns-query"),
            key("tls://223.5.5.5:853"),
        ])
    };
    for domain in DOMESTIC_DOMAIN_SUFFIXES {
        let pat = format!("+.{}", domain);
        policy.entry(key(&pat)).or_insert_with(domestic_doh);
    }
    dns.insert(policy_key, Value::Mapping(policy));
}

fn ensure_dns_base(map: &mut Mapping, ipv6: bool) -> Mapping {
    let proxy_domains = collect_proxy_server_domains(map);
    let has_profile_hosts = map
        .get(key("hosts"))
        .and_then(|v| v.as_mapping())
        .map(|h| !h.is_empty())
        .unwrap_or(false);
    let dns_key = key("dns");
    let mut dns = map
        .get(&dns_key)
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();

    dns.insert(key("enable"), Value::Bool(true));
    dns.insert(key("ipv6"), Value::Bool(ipv6));
    if !dns.contains_key(key("use-hosts")) {
        dns.insert(key("use-hosts"), Value::Bool(has_profile_hosts));
    }
    // 强制关闭 respect-rules，避免订阅自带 respect-rules: true 时产生 DNS 引导回环死锁
    dns.insert(key("respect-rules"), Value::Bool(false));
    if !dns.contains_key(key("enhanced-mode")) {
        dns.insert(key("enhanced-mode"), key("fake-ip"));
    }
    let is_fake_ip = dns.get(key("enhanced-mode")).and_then(|v| v.as_str()) == Some("fake-ip");
    if is_fake_ip {
        if !dns.contains_key(key("fake-ip-range")) {
            dns.insert(key("fake-ip-range"), key("198.18.0.1/16"));
        }
        if ipv6 && !dns.contains_key(key("fake-ip-range6")) {
            dns.insert(key("fake-ip-range6"), key("fc00::/18"));
        }
        let default_filters = [
            "localhost",
            "*.localhost",
            "127.0.0.1",
            "::1",
            "*.lan",
            "*.local",
            "*.localdomain",
            "*.home.arpa",
            "localhost.ptlogin2.qq.com",
            "+.msftconnecttest.com",
            "+.msftncsi.com",
            "time.*.com",
            "ntp.*.com",
            "+.pool.ntp.org",
            "+.stun.*.*",
            "stun.*.*",
            "+.xboxlive.com",
            "+.srv.nintendo.net",
            "*.battlenet.com.cn",
            "*.battlenet.com",
            "*.blzstatic.cn",
            "*.battle.net",
        ];
        let mut realtime_filters: Vec<String> = DOMESTIC_REALTIME_DOMAINS
            .iter()
            .map(|d| format!("+.{}", d))
            .collect();
        realtime_filters.extend(
            [
                "*.battlenet.com.cn",
                "*.battlenet.com",
                "*.blzstatic.cn",
                "*.battle.net",
            ]
            .iter()
            .map(|s| (*s).to_string()),
        );
        if let Some(Value::Sequence(ref mut seq)) = dns.get_mut(key("fake-ip-filter")) {
            let mut merged_extras: Vec<String> = vec![
                "localhost".to_string(),
                "*.localhost".to_string(),
                "127.0.0.1".to_string(),
            ];
            merged_extras.extend(realtime_filters);
            merged_extras.extend(proxy_domains);
            append_unique_strings(seq, &merged_extras);
        } else {
            let mut filters: Vec<Value> = default_filters.iter().map(|s| key(s)).collect();
            append_unique_strings(&mut filters, &realtime_filters);
            append_unique_strings(&mut filters, &proxy_domains);
            dns.insert(key("fake-ip-filter"), Value::Sequence(filters));
        }
    }
    ensure_domestic_nameserver_policy(&mut dns);
    if !dns.contains_key(key("default-nameserver")) {
        // 使用 IP 直连 AliDNS DoT + 常规 DNS IP，避免部分网络对 1.12.12.12/UDP:53 复位或拦截
        dns.insert(
            key("default-nameserver"),
            Value::Sequence(vec![
                key("tls://223.5.5.5:853"),
                key("tls://223.6.6.6:853"),
                key("223.5.5.5"),
                key("119.29.29.29"),
            ]),
        );
    }
    let has_ns = dns
        .get(key("nameserver"))
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    if !has_ns {
        // 使用纯 IP 加密 DoH/DoT，避免域名型 DoH 在 53 端口受限时引导超时
        dns.insert(
            key("nameserver"),
            Value::Sequence(vec![
                key("https://223.5.5.5/dns-query"),
                key("https://223.6.6.6/dns-query"),
                key("tls://223.5.5.5:853"),
                key("223.5.5.5"),
            ]),
        );
    }
    dns
}

fn is_risky_foreign_or_plain_resolver(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.contains("1.1.1.1")
        || lower.contains("1.0.0.1")
        || lower.contains("8.8.8.8")
        || lower.contains("8.8.4.4")
        || lower.contains("9.9.9.9")
        || (!lower.starts_with("https://")
            && !lower.starts_with("tls://")
            && !lower.starts_with("quic://"))
}

/// 判断是否为可信的国内加密 DNS 解析器（剔除部分机场自带的陌生海外私建 DoH，避免国内/企业域名解析超时）
fn is_trusted_domestic_encrypted_resolver(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("tls://") && !lower.starts_with("quic://") {
        return false;
    }
    let host_port = lower
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
        .unwrap_or("");
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(
        host,
        "223.5.5.5"
            | "223.6.6.6"
            | "dns.alidns.com"
            | "1.12.12.12"
            | "120.53.53.53"
            | "doh.pub"
            | "dot.pub"
            | "dns.pub"
            | "doh.360.cn"
            | "dot.360.cn"
    )
}

/// 清理订阅自带 `dns.fallback` 中的境外/明文解析器（无论是否开启海外防污染均生效，A2）
pub fn sanitize_dns_fallback(dns: &mut Mapping) {
    if let Some(Value::Sequence(ref mut fb)) = dns.get_mut(key("fallback")) {
        fb.retain(|v| {
            v.as_str()
                .map(|s| !is_risky_foreign_or_plain_resolver(s))
                .unwrap_or(false)
        });
        if fb.is_empty() {
            dns.remove(key("fallback"));
        }
    }
}

/// 虚拟网卡模式下保证 DNS 开启（fake-ip），否则 TUN 流量只剩 IP，域名分流规则会全部失效。
/// 即使订阅自带 dns 块，也会清理境外/明文 fallback 并注入国内加密 proxy-server-nameserver 防止 GeoDNS 误伤；
/// 若订阅显式指定 `enhanced-mode: redir-host` 且带有非空 `nameserver` 则保留并告警（M8）。
pub fn ensure_dns_for_tun(map: &mut Mapping, ipv6: bool) {
    let explicit_redir_host_with_ns = map
        .get(key("dns"))
        .and_then(|v| v.as_mapping())
        .is_some_and(|raw_dns| {
            let is_redir = raw_dns
                .get(key("enhanced-mode"))
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("redir-host"));
            let has_ns = raw_dns
                .get(key("nameserver"))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            is_redir && has_ns
        });

    let mut dns = ensure_dns_base(map, ipv6);
    if explicit_redir_host_with_ns {
        eprintln!("[dns][WARNING] 保留订阅显式配置的 enhanced-mode: redir-host（若发现分流异常建议切换为 fake-ip）");
    } else {
        dns.insert(key("enhanced-mode"), key("fake-ip"));
    }
    if !dns.contains_key(key("fake-ip-range")) {
        dns.insert(key("fake-ip-range"), key("198.18.0.1/16"));
    }
    if ipv6 && !dns.contains_key(key("fake-ip-range6")) {
        dns.insert(key("fake-ip-range6"), key("fc00::/18"));
    }

    let safe_proxy_ns = vec![
        key("https://223.5.5.5/dns-query"),
        key("https://223.6.6.6/dns-query"),
        key("tls://223.5.5.5:853"),
        key("tls://223.6.6.6:853"),
    ];
    let mut merged_proxy_ns = safe_proxy_ns;
    if let Some(Value::Sequence(existing)) = dns.get(key("proxy-server-nameserver")) {
        let extras: Vec<String> = existing
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !is_risky_foreign_or_plain_resolver(s))
            .map(|s| s.to_string())
            .collect();
        append_unique_strings(&mut merged_proxy_ns, &extras);
    }
    dns.insert(key("proxy-server-nameserver"), Value::Sequence(merged_proxy_ns));

    sanitize_dns_fallback(&mut dns);

    map.insert(key("dns"), Value::Mapping(dns));
}

/// 开启节点防污染加密 DNS：合并注入国内直连可达的加密 DoH/DoT（阿里 223.5.5.5 / 223.6.6.6）并保留用户自定义合法国内解析器（M7），
/// 严禁把境外 1.1.1.1 / 8.8.8.8 混入 default-nameserver / proxy-server-nameserver / fallback。
pub fn apply_overseas_proxy_dns(map: &mut Mapping, ipv6: bool) {
    apply_overseas_proxy_dns_with_probe(map, ipv6, false);
}

pub fn apply_overseas_proxy_dns_with_probe(
    map: &mut Mapping,
    ipv6: bool,
    _cf_dot_reachable: bool,
) {
    let mut dns = ensure_dns_base(map, ipv6);
    let mut merged_default = vec![
        key("tls://223.5.5.5:853"),
        key("tls://223.6.6.6:853"),
        key("223.5.5.5"),
        key("223.6.6.6"),
        key("119.29.29.29"),
    ];
    if let Some(Value::Sequence(existing)) = dns.get(key("default-nameserver")) {
        let extras: Vec<String> = existing
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| {
                let l = s.trim().to_ascii_lowercase();
                !l.is_empty()
                    && !l.contains("1.1.1.1")
                    && !l.contains("1.0.0.1")
                    && !l.contains("8.8.8.8")
                    && !l.contains("8.8.4.4")
                    && !l.contains("9.9.9.9")
            })
            .map(|s| s.to_string())
            .collect();
        append_unique_strings(&mut merged_default, &extras);
    }
    dns.insert(key("default-nameserver"), Value::Sequence(merged_default));

    let mut merged_proxy_ns = vec![
        key("https://223.5.5.5/dns-query"),
        key("https://223.6.6.6/dns-query"),
        key("tls://223.5.5.5:853"),
        key("tls://223.6.6.6:853"),
    ];
    if let Some(Value::Sequence(existing)) = dns.get(key("proxy-server-nameserver")) {
        let extras: Vec<String> = existing
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !is_risky_foreign_or_plain_resolver(s))
            .map(|s| s.to_string())
            .collect();
        append_unique_strings(&mut merged_proxy_ns, &extras);
    }
    dns.insert(key("proxy-server-nameserver"), Value::Sequence(merged_proxy_ns));

    // 移除订阅自带的 fallback 与不可信海外私建 DoH，优先注入阿里公共加密 DoH/DoT
    dns.remove(key("fallback"));
    let mut merged_ns = vec![
        key("https://223.5.5.5/dns-query"),
        key("https://223.6.6.6/dns-query"),
        key("tls://223.5.5.5:853"),
    ];
    if let Some(Value::Sequence(existing)) = dns.get(key("nameserver")) {
        let extras: Vec<String> = existing
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| is_trusted_domestic_encrypted_resolver(s))
            .map(|s| s.to_string())
            .collect();
        append_unique_strings(&mut merged_ns, &extras);
    }
    dns.insert(key("nameserver"), Value::Sequence(merged_ns));
    map.insert(key("dns"), Value::Mapping(dns));
}

/// 开启域名嗅探，还原直连 IP 连接的真实域名；若订阅/用户已显式配置 `sniffer` 子字段（如 `force-dns-mapping: false`）则保留原有字段仅补齐缺失默认值（M8）
pub fn ensure_sniffer(map: &mut Mapping) {
    let sniffer_key = key("sniffer");
    if map.contains_key(&sniffer_key) {
        if let Some(Value::Mapping(s)) = map.get_mut(&sniffer_key) {
            s.entry(key("enable")).or_insert(Value::Bool(true));
            s.entry(key("override-destination")).or_insert(Value::Bool(true));
            s.entry(key("force-dns-mapping")).or_insert(Value::Bool(true));
        }
        return;
    }
    let ports = |items: &[&str]| -> Value {
        Value::Sequence(
            items
                .iter()
                .map(|p| match p.parse::<u64>() {
                    Ok(n) => Value::Number(n.into()),
                    Err(_) => key(p),
                })
                .collect(),
        )
    };
    let mut http = Mapping::new();
    http.insert(key("ports"), ports(&["80", "8080-8880"]));
    http.insert(key("override-destination"), Value::Bool(true));
    let mut tls = Mapping::new();
    tls.insert(key("ports"), ports(&["443", "8443"]));
    tls.insert(key("override-destination"), Value::Bool(true));

    let mut sniff = Mapping::new();
    sniff.insert(key("HTTP"), Value::Mapping(http));
    sniff.insert(key("TLS"), Value::Mapping(tls));

    let mut sniffer = Mapping::new();
    sniffer.insert(key("enable"), Value::Bool(true));
    sniffer.insert(key("force-dns-mapping"), Value::Bool(true));
    sniffer.insert(key("parse-pure-ip"), Value::Bool(false));
    sniffer.insert(key("override-destination"), Value::Bool(true));
    sniffer.insert(key("sniff"), Value::Mapping(sniff));
    sniffer.insert(
        key("skip-domain"),
        Value::Sequence(vec![key("Mijia Cloud"), key("+.push.apple.com")]),
    );
    map.insert(sniffer_key, Value::Mapping(sniffer));
}

/// 将实测优选出的「域名 -> 可用入口 IP」写入运行配置的 `hosts`，并确保 `dns.use-hosts` 与 `fake-ip-filter` 联动生效
#[cfg(test)]
pub fn apply_pinned_hosts(doc: &mut Value, pinned: &HashMap<String, String>) -> usize {
    if pinned.is_empty() {
        return 0;
    }
    let Some(map) = doc.as_mapping_mut() else {
        return 0;
    };

    let hosts_key = key("hosts");
    let mut hosts_map = map
        .get(&hosts_key)
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();

    let mut applied = 0usize;
    let mut pinned_domains: Vec<String> = pinned.keys().cloned().collect();
    pinned_domains.sort();
    for domain in &pinned_domains {
        if let Some(ip) = pinned.get(domain) {
            hosts_map.insert(key(domain), key(ip));
            applied += 1;
        }
    }
    map.insert(hosts_key, Value::Mapping(hosts_map));

    let dns_key = key("dns");
    if let Some(Value::Mapping(ref mut dns)) = map.get_mut(&dns_key) {
        dns.insert(key("use-hosts"), Value::Bool(true));
        if let Some(Value::Sequence(ref mut filter)) = dns.get_mut(key("fake-ip-filter")) {
            append_unique_strings(filter, &pinned_domains);
        }
    }

    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_region_detection_and_classify() {
        assert_eq!(detect_region("\u{1F1ED}\u{1F1F0} 直连-V301-香港-1x-NF&Disney*"), Some("HK"));
        assert_eq!(detect_region("美国 洛杉矶 01"), Some("US"));
        assert_eq!(detect_region("JP-Tokyo-02"), Some("JP"));
        assert_eq!(detect_region("Russia Moscow"), Some("RU"));
        assert_eq!(detect_region("中国台湾 01"), Some("TW"));
        assert_eq!(detect_region("巴西 01"), Some("BR"));
        assert_eq!(detect_region("印尼 01"), Some("ID"));
        assert_eq!(region_timezone_hint("US", "美国 纽约 01"), "America/New_York");
        assert_eq!(region_timezone_hint("JP", "日本 东京 01"), "Asia/Tokyo");

        let names: Vec<String> = [
            "剩余流量：100GB",
            "香港 01",
            "日本 01",
            "美国 01",
            "新加坡 01",
            "未知节点",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let c = classify_nodes(&names);
        let order: Vec<&str> = c.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(order, vec!["美国 01", "日本 01", "新加坡 01", "未知节点", "香港 01"]);
        assert!(!c.last().unwrap().eligible);
    }

    #[test]
    fn test_inject_ai_routing_and_tun_dns() {
        let yaml = r#"
proxies:
  - { name: "香港 01", type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x }
  - { name: "美国 01", type: ss, server: 1.1.1.2, port: 1, cipher: aes-128-gcm, password: x }
  - { name: "日本 01", type: ss, server: 1.1.1.3, port: 1, cipher: aes-128-gcm, password: x }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["香港 01", "美国 01"] }
  - { name: "🎯 国内网站", type: select, proxies: ["DIRECT", "节点选择"] }
rules:
  - "MATCH,节点选择"
"#;
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        let cfg = AppConfig {
            ai_node: Some("日本 01".to_string()),
            ..Default::default()
        };
        inject_ai_routing(&mut doc, &cfg, &[]);
        sync_main_selectors_to_ai_node(&mut doc, &cfg, &[]);

        let groups = doc.get("proxy-groups").unwrap().as_sequence().unwrap();
        let ai = &groups[0];
        assert_eq!(ai.get("name").unwrap().as_str(), Some(AI_GROUP_NAME));
        let members: Vec<&str> = ai
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(members, vec!["日本 01", AI_AUTO_GROUP_NAME, "美国 01"]);
        let main_sel: Vec<&str> = groups[2]
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(main_sel[0], "日本 01");
        let domestic_sel: Vec<&str> = groups[3]
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(domestic_sel[0], "DIRECT");
        let auto = &groups[1];
        assert_eq!(auto.get("name").unwrap().as_str(), Some(AI_AUTO_GROUP_NAME));
        assert_eq!(auto.get("type").unwrap().as_str(), Some("url-test"));
        assert_eq!(auto.get("lazy").unwrap().as_bool(), Some(true));
        assert_eq!(auto.get("interval").unwrap().as_u64(), Some(90));

        // 未手动指定 ai_node 时，自动优选组必须为 lazy=false 主动故障转移
        let mut doc_auto: Value = serde_yaml::from_str(yaml).unwrap();
        let cfg_auto = AppConfig {
            ai_node: None,
            ..Default::default()
        };
        inject_ai_routing(&mut doc_auto, &cfg_auto, &[]);
        let auto_unpinned = &doc_auto.get("proxy-groups").unwrap().as_sequence().unwrap()[1];
        assert_eq!(auto_unpinned.get("lazy").and_then(|v| v.as_bool()), Some(false));

        // 若手动指定的 ai_node 是受限地区（如香港 01）而被拒绝置顶，也必须回退为 lazy=false
        let mut doc_hk: Value = serde_yaml::from_str(yaml).unwrap();
        let cfg_hk = AppConfig {
            ai_node: Some("香港 01".to_string()),
            ..Default::default()
        };
        inject_ai_routing(&mut doc_hk, &cfg_hk, &[]);
        let auto_hk = &doc_hk.get("proxy-groups").unwrap().as_sequence().unwrap()[1];
        assert_eq!(auto_hk.get("lazy").and_then(|v| v.as_bool()), Some(false));

        let rules = doc.get("rules").unwrap().as_sequence().unwrap();
        assert!(rules
            .iter()
            .any(|r| r.as_str() == Some("DOMAIN-SUFFIX,google.com,Weige AI 专线")));
        assert!(rules
            .iter()
            .any(|r| r.as_str() == Some("DOMAIN,localhost,DIRECT")));
        assert!(rules
            .iter()
            .any(|r| r.as_str() == Some("DOMAIN-SUFFIX,anthropic.com,Weige AI 专线")));
        assert!(!rules
            .iter()
            .any(|r| r.as_str() == Some("IP-CIDR,1.1.1.1/32,Weige AI 专线,no-resolve")));
        assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,节点选择"));

        {
            let map = doc.as_mapping_mut().unwrap();
            ensure_dns_for_tun(map, false);
            ensure_sniffer(map);
            apply_overseas_proxy_dns_with_probe(map, false, false);
        }

        let dns = doc.get("dns").unwrap();
        assert_eq!(dns.get("enable").unwrap().as_bool(), Some(true));
        assert_eq!(dns.get("enhanced-mode").unwrap().as_str(), Some("fake-ip"));
        assert!(doc.get("sniffer").unwrap().get("sniff").is_some());
        let ps_ns: Vec<&str> = dns
            .get("proxy-server-nameserver")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(ps_ns.contains(&"https://223.5.5.5/dns-query"));
        assert!(!ps_ns.contains(&"tls://1.1.1.1:853"));

        apply_overseas_proxy_dns_with_probe(doc.as_mapping_mut().unwrap(), false, true);
        let ps_ns_cf: Vec<&str> = doc
            .get("dns")
            .unwrap()
            .get("proxy-server-nameserver")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(ps_ns_cf[0], "https://223.5.5.5/dns-query");
        assert!(!ps_ns_cf.contains(&"tls://1.1.1.1:853"));

        // M7 & M8: 验证合并保留合法自定义 proxy-server-nameserver、显式 redir-host 与已有 sniffer 字段
        let custom_yaml = r#"
proxies:
  - { name: "🇯🇵 JP-01", type: vmess, server: example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
dns:
  enable: true
  enhanced-mode: redir-host
  nameserver:
    - https://223.5.5.5/dns-query
  proxy-server-nameserver:
    - https://doh.pub/dns-query
    - tls://1.1.1.1:853
  fallback:
    - 8.8.8.8
sniffer:
  enable: true
  force-dns-mapping: false
"#;
        let mut cdoc: Value = serde_yaml::from_str(custom_yaml).unwrap();
        {
            let cmap = cdoc.as_mapping_mut().unwrap();
            ensure_dns_for_tun(cmap, false);
            ensure_sniffer(cmap);
            apply_overseas_proxy_dns(cmap, false);
        }
        assert_eq!(cdoc["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert_eq!(cdoc["sniffer"]["force-dns-mapping"].as_bool(), Some(false));
        let merged_ps: Vec<&str> = cdoc["dns"]["proxy-server-nameserver"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(merged_ps.contains(&"https://doh.pub/dns-query"));
        assert!(!merged_ps.contains(&"tls://1.1.1.1:853"));

        // 验证第三方 QUIC 自动组会补充 lazy: true，且 apply_pinned_hosts 会写入 hosts 与 use-hosts
        let mx_yaml = r#"
proxies:
  - { name: "🇯🇵 V315", type: hysteria2, server: jw9r3arl.d33tqmk.cc, port: 11398, password: x }
  - { name: "🇭🇰 V301", type: hysteria2, server: fg7xl1div.d33tqmk.cc, port: 10030, password: x }
proxy-groups:
  - { name: "♻️ 自动选择", type: url-test, proxies: ["🇯🇵 V315", "🇭🇰 V301"] }
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter: ["localhost"]
"#;
        let mut mx_doc: Value = serde_yaml::from_str(mx_yaml).unwrap();
        sanitize_auto_proxy_groups(&mut mx_doc);
        let auto_lazy = mx_doc.get("proxy-groups").unwrap().as_sequence().unwrap()[0]
            .get("lazy")
            .and_then(|v| v.as_bool());
        assert_eq!(auto_lazy, Some(true));

        let mut pinned = HashMap::new();
        pinned.insert("jw9r3arl.d33tqmk.cc".to_string(), "13.208.38.248".to_string());
        assert_eq!(apply_pinned_hosts(&mut mx_doc, &pinned), 1);
        assert_eq!(
            mx_doc.get("hosts").unwrap().get("jw9r3arl.d33tqmk.cc").unwrap().as_str(),
            Some("13.208.38.248")
        );
        assert_eq!(
            mx_doc.get("dns").unwrap().get("use-hosts").unwrap().as_bool(),
            Some(true)
        );
        let filter: Vec<&str> = mx_doc
            .get("dns")
            .unwrap()
            .get("fake-ip-filter")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(filter.contains(&"jw9r3arl.d33tqmk.cc"));
    }

    #[test]
    fn test_tun_dns_hardening_and_no_hk_ai_fallback() {
        let hk_only_yaml = r#"
proxies:
  - { name: "🇭🇰 香港 01", type: hysteria2, server: hk.example.com, port: 443, password: x }
  - { name: "🇭🇰 香港 02", type: hysteria2, server: hk2.example.com, port: 443, password: x }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["🇭🇰 香港 01", "🇭🇰 香港 02"] }
dns:
  enable: true
  enhanced-mode: redir-host
  respect-rules: true
  proxy-server-nameserver: ["8.8.8.8", "1.1.1.1"]
  fallback: ["1.1.1.1", "8.8.8.8"]
rules:
  - "MATCH,节点选择"
"#;
        let mut doc: Value = serde_yaml::from_str(hk_only_yaml).unwrap();
        let cfg = AppConfig::default();
        inject_ai_routing(&mut doc, &cfg, &[]);
        // 无可用非 HK/CN/MO/RU 节点时绝不生成含香港节点的 Weige AI 专线
        let groups = doc.get("proxy-groups").unwrap().as_sequence().unwrap();
        assert!(!groups
            .iter()
            .any(|g| g.get("name").and_then(|v| v.as_str()) == Some(AI_GROUP_NAME)));

        ensure_dns_for_tun(doc.as_mapping_mut().unwrap(), true);
        let dns = doc.get("dns").unwrap();
        assert_eq!(dns.get("enhanced-mode").and_then(|v| v.as_str()), Some("fake-ip"));
        assert_eq!(dns.get("respect-rules").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(dns.get("fake-ip-range6").and_then(|v| v.as_str()), Some("fc00::/18"));
        assert!(dns.get("fallback").is_none());
        let ps: Vec<&str> = dns
            .get("proxy-server-nameserver")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(ps[0], "https://223.5.5.5/dns-query");
        assert!(!ps.contains(&"1.1.1.1"));
        assert!(!ps.contains(&"8.8.8.8"));
    }

    #[test]
    fn test_sunlogin_routing_prefers_domestic_and_hk_without_ai_override() {
        let yaml = r#"
proxies:
  - { name: "🇺🇸 美国 01", type: vmess, server: us.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
  - { name: "🇯🇵 日本 01", type: vmess, server: jp.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
  - { name: "🇭🇰 香港 01", type: vmess, server: hk.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
  - { name: "🇹🇼 台湾 01", type: vmess, server: tw.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
  - { name: "🏠 深圳中转", type: vmess, server: cn.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
  - { name: "剩余流量: 99GB", type: vmess, server: info.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["🇺🇸 美国 01", "🇭🇰 香港 01"] }
rules:
  - "GEOIP,CN,DIRECT,no-resolve"
  - "MATCH,节点选择"
"#;
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        let cfg = AppConfig {
            ai_node: Some("🇺🇸 美国 01".to_string()),
            ..Default::default()
        };
        inject_ai_routing(&mut doc, &cfg, &[]);
        inject_sunlogin_routing(&mut doc, &[]);
        sync_main_selectors_to_ai_node(&mut doc, &cfg, &[]);

        let groups = doc.get("proxy-groups").unwrap().as_sequence().unwrap();
        let sun = groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some(SUNLOGIN_GROUP_NAME))
            .expect("Weige 向日葵专线 group should exist");
        let members: Vec<&str> = sun
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // 国内中转 > 香港 > 台湾 > 日本 > 美国 > DIRECT，且不会被 sync_main_selectors_to_ai_node 改写为美国节点
        assert_eq!(members[0], "🏠 深圳中转");
        assert_eq!(members[1], "🇭🇰 香港 01");
        assert_eq!(members[2], "🇹🇼 台湾 01");
        assert_eq!(members[3], "🇯🇵 日本 01");
        assert_eq!(members[4], "🇺🇸 美国 01");
        assert_eq!(members.last().copied(), Some("DIRECT"));
        assert!(!members.iter().any(|m| m.contains("剩余流量")));

        let rules: Vec<&str> = doc
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        let pos_oray = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,oray.com,Weige 向日葵专线")
            .unwrap();
        let pos_proc = rules
            .iter()
            .position(|r| *r == "PROCESS-NAME,SunloginClient.exe,Weige 向日葵专线")
            .unwrap();
        let pos_cn = rules
            .iter()
            .position(|r| *r == "GEOIP,CN,DIRECT,no-resolve")
            .unwrap();
        assert!(pos_proc < pos_cn);
        assert!(pos_oray < pos_cn);
        assert!(rules.contains(&"DOMAIN-SUFFIX,sunlogin.net,Weige 向日葵专线"));
    }

    #[test]
    fn test_domestic_routing_and_realtime_dns_protection() {
        let yaml = r#"
proxies:
  - { name: "🇯🇵 日本 01", type: vmess, server: jp.example.com, port: 443, uuid: a, alterId: 0, cipher: auto }
proxy-groups:
  - { name: "Tiktok", type: select, proxies: ["🇯🇵 日本 01", "DIRECT"] }
  - { name: "✈️Final", type: select, proxies: ["🇯🇵 日本 01", "DIRECT"] }
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://iqsjp.com:44443/dns-query/test
    - https://223.5.5.5/dns-query
rules:
  - "DOMAIN-SUFFIX,bytedapm.com,Tiktok"
  - "DOMAIN-SUFFIX,snssdk.com,Tiktok"
  - "GEOIP,CN,DIRECT"
  - "MATCH,✈️Final"
"#;
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        let cfg = AppConfig::default();
        inject_ai_routing(&mut doc, &cfg, &[]);
        inject_sunlogin_routing(&mut doc, &[]);
        inject_domestic_routing(&mut doc);

        let rules: Vec<&str> = doc
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();

        let pos_feishu_proc = rules
            .iter()
            .position(|r| *r == "PROCESS-NAME,Feishu.exe,DIRECT")
            .unwrap();
        let pos_feishu_cn = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,feishu.cn,DIRECT")
            .unwrap();
        let pos_bytedapm_direct = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,bytedapm.com,DIRECT")
            .unwrap();
        let pos_bytedapm_tiktok = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,bytedapm.com,Tiktok")
            .unwrap();
        assert!(pos_feishu_proc < pos_bytedapm_tiktok);
        assert!(pos_feishu_cn < pos_bytedapm_tiktok);
        assert!(pos_bytedapm_direct < pos_bytedapm_tiktok);
        assert!(rules.contains(&"PROCESS-NAME,video_conference_sdk.exe,DIRECT"));
        assert!(!rules.contains(&"PROCESS-NAME,Weixin.exe,DIRECT"));
        assert!(!rules.contains(&"PROCESS-NAME,WeChat.exe,DIRECT"));
        assert!(!rules.contains(&"PROCESS-NAME,WeChatAppEx.exe,DIRECT"));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,wechat.com,DIRECT"));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,weixin.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,weixin.qq.com,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,WXWorkLocal.exe,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,XnnExternal.exe,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,WMExternal.exe,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,wemeetapp.exe,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,DingTalk.exe,DIRECT"));
        assert!(!rules.contains(&"PROCESS-NAME,wps.exe,DIRECT"));
        assert!(!rules.contains(&"PROCESS-NAME,wpscloudsvr.exe,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,wps.cn,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,kdocs.cn,DIRECT"));
        assert!(rules.contains(&"PROCESS-NAME,Doubao.exe,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,larkoffice.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,psbc.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,chinapost.com.cn,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,woa.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,weibo.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,kuaishou.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,toutiao.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,163.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,huya.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,dns.weixin.qq.com.cn,DIRECT"));
        assert!(rules.contains(&"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
        assert!(rules.contains(&"IP-CIDR6,fc00::/7,DIRECT,no-resolve"));
        assert!(!rules.iter().any(|r| r.contains("tiktok.com,DIRECT")));
        assert!(!rules.iter().any(|r| r.contains("claude.ai,DIRECT")));

        {
            let map = doc.as_mapping_mut().unwrap();
            ensure_dns_for_tun(map, false);
            apply_overseas_proxy_dns(map, false);
        }
        let filters: Vec<&str> = doc["dns"]["fake-ip-filter"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(filters.contains(&"+.feishu.cn"));
        assert!(filters.contains(&"+.wemeet.qq.com"));
        assert!(filters.contains(&"+.weixin.qq.com"));
        assert!(filters.contains(&"+.dns.weixin.qq.com.cn"));
        assert!(filters.contains(&"+.qpic.cn"));
        assert!(filters.contains(&"+.qlogo.cn"));
        assert!(!filters.contains(&"+.wechat.com"));
        assert!(filters.contains(&"+.psbc.com"));
        assert!(filters.contains(&"+.woa.com"));
        assert!(filters.contains(&"*.battlenet.com.cn"));
        let ns: Vec<&str> = doc["dns"]["nameserver"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(ns[0], "https://223.5.5.5/dns-query");
        assert!(!ns.iter().any(|s| s.contains("iqsjp.com")));

        inject_ad_block_routing(&mut doc);
        let rules_after_ad: Vec<&str> = doc
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        let pos_unbreak = rules_after_ad
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,log.mmstat.com,DIRECT")
            .unwrap();
        let pos_gdt_reject = rules_after_ad
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,e.qq.com,REJECT")
            .unwrap();
        let pos_qq_direct = rules_after_ad
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,qq.com,DIRECT")
            .unwrap();
        assert!(pos_unbreak < pos_gdt_reject);
        assert!(pos_gdt_reject < pos_qq_direct);
        assert!(rules_after_ad.contains(&"DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT"));
        assert!(rules_after_ad.contains(&"DOMAIN-SUFFIX,pos.baidu.com,REJECT"));
        assert!(rules_after_ad.contains(&"DOMAIN-SUFFIX,adsfs.oppomobile.com,REJECT"));
        assert!(rules_after_ad.contains(&"DOMAIN-SUFFIX,ad.xiaomi.com,REJECT"));
        assert!(rules_after_ad.contains(&"DOMAIN-SUFFIX,doubleclick.net,REJECT"));
        assert!(!rules_after_ad.iter().any(|r| r.contains("claude.ai,REJECT")));
        assert!(!rules_after_ad.iter().any(|r| r.contains("weixin.qq.com,REJECT")));

        let policy = doc["dns"]["nameserver-policy"].as_mapping().unwrap();
        let feishu_ns: Vec<&str> = policy
            .get(key("+.feishu.cn"))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(feishu_ns[0], "https://223.5.5.5/dns-query");
    }
}
