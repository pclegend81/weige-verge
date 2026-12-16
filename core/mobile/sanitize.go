package main

import "strings"

func sanitizeText(s string) string {
	r := strings.NewReplacer(
		"Clash Verge", "Weige Verge",
		"clash-verge", "weige-verge",
		"Clash.Meta", "Weige Core",
		"Mihomo", "Weige Core",
		"mihomo", "weige-core",
		"Clash", "Weige",
		"clash", "weige",
	)
	return r.Replace(s)
}

func sanitizeErrText(s string) string {
	s = sanitizeText(s)
	// 脱敏 URL 中的 userinfo（如 https://user:token@host）
	for _, scheme := range []string{"https://", "http://", "socks5://"} {
		idx := 0
		for {
			pos := strings.Index(s[idx:], scheme)
			if pos < 0 {
				break
			}
			authStart := idx + pos + len(scheme)
			rest := s[authStart:]
			end := strings.IndexAny(rest, " \r\n\t\"'<>")
			seg := rest
			if end >= 0 {
				seg = rest[:end]
			}
			if slash := strings.IndexByte(seg, '/'); slash >= 0 {
				seg = seg[:slash]
			}
			if at := strings.LastIndexByte(seg, '@'); at >= 0 {
				s = s[:authStart] + "***" + s[authStart+at:]
			}
			idx = authStart
		}
	}
	for _, key := range []string{"password=", "token=", "secret=", "authorization:"} {
		searchFrom := 0
		for {
			lower := strings.ToLower(s[searchFrom:])
			rel := strings.Index(lower, key)
			if rel < 0 {
				break
			}
			valStart := searchFrom + rel + len(key)
			rest := s[valStart:]
			if key == "authorization:" {
				ws := 0
				for ws < len(rest) && (rest[ws] == ' ' || rest[ws] == '\t') {
					ws++
				}
				afterWs := rest[ws:]
				lowerAfter := strings.ToLower(afterWs)
				for _, scheme := range []string{"bearer ", "basic "} {
					if strings.HasPrefix(lowerAfter, scheme) {
						ws += len(scheme)
						for ws < len(rest) && (rest[ws] == ' ' || rest[ws] == '\t') {
							ws++
						}
						break
					}
				}
				valStart += ws
				rest = s[valStart:]
			}
			sp := strings.IndexAny(rest, " \r\n&;,\"'")
			if sp >= 0 {
				s = s[:valStart] + "***" + rest[sp:]
				searchFrom = valStart + 3
			} else {
				s = s[:valStart] + "***"
				break
			}
		}
	}
	return s
}
