export interface RegionMatch {
  code: string;
  name: string;
  emoji: string;
}

interface RegionDef {
  code: string;
  name: string;
  emoji: string;
  pattern: RegExp;
}

const REGION_DEFS: RegionDef[] = [
  { code: "HK", name: "香港", emoji: "🇭🇰", pattern: /香港|Hong\s*Kong|\bHK\b|\bHKG\b|🇭🇰/i },
  { code: "TW", name: "台湾", emoji: "🇹🇼", pattern: /台湾|台灣|台北|新北|Taiwan|Taipei|\bTW\b|\bTWN\b|🇹🇼/i },
  { code: "JP", name: "日本", emoji: "🇯🇵", pattern: /日本|东京|大阪|埼玉|Tokyo|Osaka|Japan|\bJP\b|\bJPN\b|🇯🇵/i },
  { code: "SG", name: "新加坡", emoji: "🇸🇬", pattern: /新加坡|狮城|Singapore|\bSG\b|\bSGP\b|🇸🇬/i },
  { code: "US", name: "美国", emoji: "🇺🇸", pattern: /美国|洛杉矶|硅谷|圣何塞|西雅图|纽约|芝加哥|达拉斯|United\s*States|America|\bUS\b|\bUSA\b|🇺🇸/i },
  { code: "KR", name: "韩国", emoji: "🇰🇷", pattern: /韩国|首尔|Korea|Seoul|\bKR\b|\bKOR\b|🇰🇷/i },
  { code: "GB", name: "英国", emoji: "🇬🇧", pattern: /英国|伦敦|United\s*Kingdom|Britain|London|\bUK\b|\bGB\b|🇬🇧/i },
  { code: "DE", name: "德国", emoji: "🇩🇪", pattern: /德国|法兰克福|Germany|Frankfurt|\bDE\b|\bDEU\b|🇩🇪/i },
  { code: "FR", name: "法国", emoji: "🇫🇷", pattern: /法国|巴黎|France|Paris|\bFR\b|\bFRA\b|🇫🇷/i },
  { code: "CA", name: "加拿大", emoji: "🇨🇦", pattern: /加拿大|多伦多|温哥华|Canada|Toronto|Vancouver|\bCA\b|\bCAN\b|🇨🇦/i },
  { code: "AU", name: "澳大利亚", emoji: "🇦🇺", pattern: /澳大利亚|澳洲|悉尼|墨尔本|Australia|Sydney|\bAU\b|\bAUS\b|🇦🇺/i },
  { code: "NL", name: "荷兰", emoji: "🇳🇱", pattern: /荷兰|阿姆斯特丹|Netherlands|Amsterdam|\bNL\b|🇳🇱/i },
  { code: "RU", name: "俄罗斯", emoji: "🇷🇺", pattern: /俄罗斯|莫斯科|Russia|Moscow|\bRU\b|🇷🇺/i },
  { code: "IN", name: "印度", emoji: "🇮🇳", pattern: /印度|孟买|India|Mumbai|\bIN\b|\bIND\b|🇮🇳/i },
  { code: "TR", name: "土耳其", emoji: "🇹🇷", pattern: /土耳其|伊斯坦布尔|Turkey|Istanbul|\bTR\b|🇹🇷/i },
  { code: "MY", name: "马来西亚", emoji: "🇲🇾", pattern: /马来西亚|吉隆坡|Malaysia|\bMY\b|🇲🇾/i },
  { code: "TH", name: "泰国", emoji: "🇹🇭", pattern: /泰国|曼谷|Thailand|Bangkok|\bTH\b|🇹🇭/i },
  { code: "VN", name: "越南", emoji: "🇻🇳", pattern: /越南|胡志明|Vietnam|\bVN\b|🇻🇳/i },
  { code: "BR", name: "巴西", emoji: "🇧🇷", pattern: /巴西|圣保罗|Brazil|Sao\s*Paulo|\bBR\b|🇧🇷/i },
  { code: "ID", name: "印尼", emoji: "🇮🇩", pattern: /印尼|印度尼西亚|雅加达|Indonesia|Jakarta|\bID\b|🇮🇩/i },
];

export function detectNodeRegion(nodeName: string): RegionMatch | null {
  for (const def of REGION_DEFS) {
    if (def.pattern.test(nodeName)) {
      return { code: def.code, name: def.name, emoji: def.emoji };
    }
  }
  return null;
}
